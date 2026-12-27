//! BoringSSL-backed QUIC crypto for quinn (server side only).
//!
//! rustls has no server-side ECH, so Hy2/TUIC nodes configured
//! with ECH keys terminate QUIC TLS through BoringSSL instead:
//! quinn keeps transport/streams/datagrams, BoringSSL runs the
//! TLS 1.3 handshake (including ECH decryption) via its QUIC
//! method hooks, and packet/header protection keys are derived
//! here from the secrets BoringSSL releases per encryption level
//! (RFC 9001). Only used when ECH keys are configured; the
//! default path remains rustls.

use anyhow::{Context, Result, bail};
use bytes::BytesMut;
use foreign_types::ForeignType;
use quinn::crypto::{
    CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, Session,
};
use quinn::{ConnectionId, Side, TransportErrorCode};
use quinn_proto::TransportError;
use quinn_proto::transport_parameters::TransportParameters;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{self, KeyType, Salt};
use std::any::Any;
use std::ffi::{c_char, c_int, c_void};
use std::ptr;
use std::sync::Arc;

// ---------- BoringSSL FFI (QUIC hooks not exposed by boring-sys) ----------

#[repr(C)]
struct SslQuicMethod {
    set_read_secret:
        Option<unsafe extern "C" fn(*mut c_void, c_int, *const c_void, *const u8, usize) -> c_int>,
    set_write_secret:
        Option<unsafe extern "C" fn(*mut c_void, c_int, *const c_void, *const u8, usize) -> c_int>,
    add_handshake_data: Option<unsafe extern "C" fn(*mut c_void, c_int, *const u8, usize) -> c_int>,
    flush_flight: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    send_alert: Option<unsafe extern "C" fn(*mut c_void, c_int, u8) -> c_int>,
}

const LEVEL_INITIAL: c_int = 0;
const LEVEL_EARLY_DATA: c_int = 1;
const LEVEL_HANDSHAKE: c_int = 2;
const LEVEL_APPLICATION: c_int = 3;

unsafe extern "C" {
    fn SSL_new(ctx: *mut c_void) -> *mut c_void;
    fn SSL_free(ssl: *mut c_void);
    fn SSL_set_accept_state(ssl: *mut c_void);
    fn SSL_do_handshake(ssl: *mut c_void) -> c_int;
    fn SSL_is_init_finished(ssl: *const c_void) -> c_int;
    fn SSL_set_quic_method(ssl: *mut c_void, method: *const SslQuicMethod) -> c_int;
    fn SSL_set_quic_transport_params(ssl: *mut c_void, params: *const u8, len: usize) -> c_int;
    fn SSL_get_peer_quic_transport_params(
        ssl: *const c_void,
        out: *mut *const u8,
        out_len: *mut usize,
    );
    fn SSL_provide_quic_data(ssl: *mut c_void, level: c_int, data: *const u8, len: usize) -> c_int;
    fn SSL_process_quic_post_handshake(ssl: *mut c_void) -> c_int;
    fn SSL_get_ex_new_index(
        argl: std::ffi::c_long,
        argp: *mut c_void,
        new_func: Option<unsafe extern "C" fn()>,
        dup_func: Option<unsafe extern "C" fn()>,
        free_func: Option<unsafe extern "C" fn()>,
    ) -> c_int;
    fn SSL_set_ex_data(ssl: *mut c_void, idx: c_int, arg: *mut c_void) -> c_int;
    fn SSL_get_ex_data(ssl: *const c_void, idx: c_int) -> *mut c_void;
    fn SSL_CIPHER_get_id(cipher: *const c_void) -> u32;
    fn SSL_get0_alpn_selected(ssl: *const c_void, out: *mut *const u8, out_len: *mut u32);
    fn SSL_get_servername(ssl: *const c_void, ty: c_int) -> *const c_char;
    fn SSL_ech_accepted(ssl: *const c_void) -> c_int;
    fn SSL_export_keying_material(
        ssl: *mut c_void,
        out: *mut u8,
        out_len: usize,
        label: *const c_char,
        label_len: usize,
        context: *const u8,
        context_len: usize,
        use_context: c_int,
    ) -> c_int;
    fn ERR_get_error() -> u32;
    fn ERR_error_string_n(err: u32, buf: *mut c_char, len: usize);
}

fn ex_index() -> c_int {
    static INDEX: std::sync::OnceLock<c_int> = std::sync::OnceLock::new();
    *INDEX.get_or_init(|| unsafe { SSL_get_ex_new_index(0, ptr::null_mut(), None, None, None) })
}

fn last_error() -> String {
    unsafe {
        let err = ERR_get_error();
        if err == 0 {
            return "no BoringSSL error queued".to_string();
        }
        let mut buf = [0u8; 256];
        ERR_error_string_n(err, buf.as_mut_ptr() as *mut c_char, buf.len());
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    }
}

// ---------- Cipher / key derivation (RFC 9001) ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Cipher {
    fn from_id(id: u32) -> Option<Self> {
        // SSL_CIPHER_get_id returns 0x03000000 | TLS cipher id.
        match id & 0xffff {
            0x1301 => Some(Self::Aes128Gcm),
            0x1302 => Some(Self::Aes256Gcm),
            0x1303 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }
    fn hash(self) -> hkdf::Algorithm {
        match self {
            Self::Aes256Gcm => hkdf::HKDF_SHA384,
            _ => hkdf::HKDF_SHA256,
        }
    }
    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            _ => 32,
        }
    }
    fn aead(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128Gcm => &aead::AES_128_GCM,
            Self::Aes256Gcm => &aead::AES_256_GCM,
            Self::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        }
    }
}

struct SecretLen(usize);
impl KeyType for SecretLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label with the "tls13 " prefix (RFC 8446/9001).
fn expand_label(cipher: Cipher, secret: &[u8], label: &str, out_len: usize) -> Vec<u8> {
    let prk = hkdf::Prk::new_less_safe(cipher.hash(), secret);
    let full_label = format!("tls13 {label}");
    let mut info = Vec::with_capacity(2 + 1 + full_label.len() + 1);
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(0); // empty context
    let mut out = vec![0u8; out_len];
    prk.expand(&[&info], SecretLen(out_len))
        .expect("hkdf expand")
        .fill(&mut out)
        .expect("hkdf fill");
    out
}

struct BoringPacketKey {
    key: LessSafeKey,
    iv: [u8; 12],
}

impl BoringPacketKey {
    fn nonce(&self, packet: u64) -> Nonce {
        let mut nonce = self.iv;
        for (i, b) in packet.to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        Nonce::assume_unique_for_key(nonce)
    }
}

impl PacketKey for BoringPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload) = buf.split_at_mut(header_len);
        let tag_len = aead::MAX_TAG_LEN;
        let (plaintext, tag_slot) = payload.split_at_mut(payload.len() - tag_len);
        let tag = self
            .key
            .seal_in_place_separate_tag(self.nonce(packet), Aad::from(&*header), plaintext)
            .expect("packet seal");
        tag_slot.copy_from_slice(tag.as_ref());
    }
    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plaintext_len = self
            .key
            .open_in_place(self.nonce(packet), Aad::from(header), payload)
            .map_err(|_| CryptoError)?
            .len();
        payload.truncate(plaintext_len);
        Ok(())
    }
    fn tag_len(&self) -> usize {
        aead::MAX_TAG_LEN
    }
    fn confidentiality_limit(&self) -> u64 {
        // RFC 9001 §6.6 / AEAD limits, same order as quinn's ring impl.
        1 << 23
    }
    fn integrity_limit(&self) -> u64 {
        1 << 52
    }
}

struct BoringHeaderKey {
    cipher: Cipher,
    key: Vec<u8>,
}

impl BoringHeaderKey {
    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        match self.cipher {
            Cipher::ChaCha20Poly1305 => {
                // ChaCha20 block with counter = sample[0..4] LE,
                // nonce = sample[4..16]; mask = first 5 keystream bytes.
                let counter = u32::from_le_bytes(sample[0..4].try_into().unwrap());
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&sample[4..16]);
                let block = chacha20_block(&self.key, counter, &nonce);
                block[..5].try_into().unwrap()
            }
            _ => {
                use aes::cipher::{BlockEncrypt, KeyInit};
                let mut block = aes::Block::clone_from_slice(&sample[..16]);
                match self.cipher {
                    Cipher::Aes128Gcm => aes::Aes128::new_from_slice(&self.key)
                        .unwrap()
                        .encrypt_block(&mut block),
                    _ => aes::Aes256::new_from_slice(&self.key)
                        .unwrap()
                        .encrypt_block(&mut block),
                }
                block[..5].try_into().unwrap()
            }
        }
    }
    fn apply(&self, pn_offset: usize, packet: &mut [u8], encrypt: bool) {
        let sample_offset = pn_offset + 4;
        if packet.len() < sample_offset + 16 {
            return;
        }
        let mask = self.mask(&packet[sample_offset..sample_offset + 16]);
        let first_mask = if packet[0] & 0x80 != 0 { 0x0f } else { 0x1f };
        // Packet number length lives in the low two bits of the
        // first byte: read it before masking when encrypting,
        // after unmasking when decrypting.
        let pn_len = if encrypt {
            (packet[0] & 0x03) as usize + 1
        } else {
            ((packet[0] ^ (mask[0] & first_mask)) & 0x03) as usize + 1
        };
        packet[0] ^= mask[0] & first_mask;
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
    }
}

impl HeaderKey for BoringHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, false)
    }
    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, true)
    }
    fn sample_size(&self) -> usize {
        16
    }
}

fn chacha20_block(key: &[u8], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(7);
    }
    let mut state = [0u32; 16];
    state[0..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
    let mut work = state;
    for _ in 0..10 {
        qr(&mut work, 0, 4, 8, 12);
        qr(&mut work, 1, 5, 9, 13);
        qr(&mut work, 2, 6, 10, 14);
        qr(&mut work, 3, 7, 11, 15);
        qr(&mut work, 0, 5, 10, 15);
        qr(&mut work, 1, 6, 11, 12);
        qr(&mut work, 2, 7, 8, 13);
        qr(&mut work, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[i * 4..i * 4 + 4].copy_from_slice(&work[i].wrapping_add(state[i]).to_le_bytes());
    }
    out
}

fn keys_from_secret(cipher: Cipher, secret: &[u8]) -> (Box<dyn HeaderKey>, Box<dyn PacketKey>) {
    let key = expand_label(cipher, secret, "quic key", cipher.key_len());
    let iv = expand_label(cipher, secret, "quic iv", 12);
    let hp = expand_label(cipher, secret, "quic hp", cipher.key_len());
    let packet = BoringPacketKey {
        key: LessSafeKey::new(UnboundKey::new(cipher.aead(), &key).expect("aead key")),
        iv: iv.try_into().unwrap(),
    };
    let header = BoringHeaderKey { cipher, key: hp };
    (Box::new(header), Box::new(packet))
}

fn initial_secrets(dst_cid: &[u8]) -> (Vec<u8>, Vec<u8>) {
    // RFC 9001 §5.2 initial salt for QUIC v1.
    const SALT: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    let prk = Salt::new(hkdf::HKDF_SHA256, &SALT).extract(dst_cid);
    let expand = |label: &str| {
        let full = format!("tls13 {label}");
        let mut info = Vec::new();
        info.extend_from_slice(&32u16.to_be_bytes());
        info.push(full.len() as u8);
        info.extend_from_slice(full.as_bytes());
        info.push(0);
        let mut out = vec![0u8; 32];
        prk.expand(&[&info], SecretLen(32))
            .unwrap()
            .fill(&mut out)
            .unwrap();
        out
    };
    (expand("client in"), expand("server in"))
}

fn initial_keys(dst_cid: &ConnectionId, side: Side) -> Keys {
    let (client_secret, server_secret) = initial_secrets(dst_cid);
    let (local_secret, remote_secret) = match side {
        Side::Server => (server_secret, client_secret),
        Side::Client => (client_secret, server_secret),
    };
    let (local_header, local_packet) = keys_from_secret(Cipher::Aes128Gcm, &local_secret);
    let (remote_header, remote_packet) = keys_from_secret(Cipher::Aes128Gcm, &remote_secret);
    Keys {
        header: KeyPair {
            local: local_header,
            remote: remote_header,
        },
        packet: KeyPair {
            local: local_packet,
            remote: remote_packet,
        },
    }
}

fn retry_tag(orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
    // RFC 9001 §5.8 retry integrity tag.
    const KEY: [u8; 16] = [
        0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8,
        0x4e,
    ];
    const NONCE: [u8; 12] = [
        0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
    ];
    let key = LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, &KEY).unwrap());
    let mut aad = Vec::with_capacity(1 + orig_dst_cid.len() + packet.len());
    aad.push(orig_dst_cid.len() as u8);
    aad.extend_from_slice(orig_dst_cid);
    aad.extend_from_slice(packet);
    let mut empty: [u8; 0] = [];
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(NONCE),
            Aad::from(&aad),
            &mut empty,
        )
        .expect("retry tag");
    tag.as_ref().try_into().unwrap()
}

// ---------- Session state shared with BoringSSL callbacks ----------

#[derive(Default)]
struct LevelSecrets {
    read: Option<(Cipher, Vec<u8>)>,
    write: Option<(Cipher, Vec<u8>)>,
}

#[derive(Default)]
struct CallbackState {
    handshake: LevelSecrets,
    application: LevelSecrets,
    /// Handshake bytes queued per level: [initial, handshake, application].
    outgoing: [Vec<u8>; 3],
    alert: Option<u8>,
}

fn level_slot(level: c_int) -> Option<usize> {
    match level {
        LEVEL_INITIAL => Some(0),
        LEVEL_HANDSHAKE => Some(1),
        LEVEL_APPLICATION => Some(2),
        _ => None,
    }
}

unsafe fn state_mut<'a>(ssl: *mut c_void) -> Option<&'a mut CallbackState> {
    let ptr = unsafe { SSL_get_ex_data(ssl, ex_index()) } as *mut CallbackState;
    if ptr.is_null() {
        None
    } else {
        Some(unsafe { &mut *ptr })
    }
}

unsafe extern "C" fn cb_set_read_secret(
    ssl: *mut c_void,
    level: c_int,
    cipher: *const c_void,
    secret: *const u8,
    secret_len: usize,
) -> c_int {
    let Some(state) = (unsafe { state_mut(ssl) }) else {
        return 0;
    };
    let cipher_id = unsafe { SSL_CIPHER_get_id(cipher) };
    let Some(cipher) = Cipher::from_id(cipher_id) else {
        return 0;
    };
    let secret = unsafe { std::slice::from_raw_parts(secret, secret_len) }.to_vec();
    match level {
        LEVEL_HANDSHAKE => state.handshake.read = Some((cipher, secret)),
        LEVEL_APPLICATION => state.application.read = Some((cipher, secret)),
        // 0-RTT read keys: early data is not accepted (no
        // SSL_set_quic_early_data_context), ignore if offered.
        LEVEL_EARLY_DATA => {}
        _ => return 0,
    }
    1
}

unsafe extern "C" fn cb_set_write_secret(
    ssl: *mut c_void,
    level: c_int,
    cipher: *const c_void,
    secret: *const u8,
    secret_len: usize,
) -> c_int {
    let Some(state) = (unsafe { state_mut(ssl) }) else {
        return 0;
    };
    let cipher_id = unsafe { SSL_CIPHER_get_id(cipher) };
    let Some(cipher) = Cipher::from_id(cipher_id) else {
        return 0;
    };
    let secret = unsafe { std::slice::from_raw_parts(secret, secret_len) }.to_vec();
    match level {
        LEVEL_HANDSHAKE => state.handshake.write = Some((cipher, secret)),
        LEVEL_APPLICATION => state.application.write = Some((cipher, secret)),
        _ => return 0,
    }
    1
}

unsafe extern "C" fn cb_add_handshake_data(
    ssl: *mut c_void,
    level: c_int,
    data: *const u8,
    len: usize,
) -> c_int {
    let Some(state) = (unsafe { state_mut(ssl) }) else {
        return 0;
    };
    let Some(slot) = level_slot(level) else {
        return 0;
    };
    state.outgoing[slot].extend_from_slice(unsafe { std::slice::from_raw_parts(data, len) });
    1
}

unsafe extern "C" fn cb_flush_flight(_ssl: *mut c_void) -> c_int {
    1
}

unsafe extern "C" fn cb_send_alert(ssl: *mut c_void, _level: c_int, alert: u8) -> c_int {
    if let Some(state) = unsafe { state_mut(ssl) } {
        state.alert = Some(alert);
    }
    1
}

static QUIC_METHOD: SslQuicMethod = SslQuicMethod {
    set_read_secret: Some(cb_set_read_secret),
    set_write_secret: Some(cb_set_write_secret),
    add_handshake_data: Some(cb_add_handshake_data),
    flush_flight: Some(cb_flush_flight),
    send_alert: Some(cb_send_alert),
};

// ---------- quinn ServerConfig / Session ----------

pub struct BoringQuicServerConfig {
    ctx: boring::ssl::SslContext,
}

// SslContext is a refcounted SSL_CTX; BoringSSL contexts are
// thread-safe for creating SSL objects.
unsafe impl Send for BoringQuicServerConfig {}
unsafe impl Sync for BoringQuicServerConfig {}

impl BoringQuicServerConfig {
    pub fn new(ctx: boring::ssl::SslContext) -> Self {
        Self { ctx }
    }
}

impl quinn::crypto::ServerConfig for BoringQuicServerConfig {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, quinn::crypto::UnsupportedVersion> {
        if version != 1 {
            return Err(quinn::crypto::UnsupportedVersion);
        }
        Ok(initial_keys(dst_cid, Side::Server))
    }
    fn retry_tag(&self, _version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        retry_tag(orig_dst_cid, packet)
    }
    fn start_session(
        self: Arc<Self>,
        _version: u32,
        params: &TransportParameters,
    ) -> Box<dyn Session> {
        Box::new(BoringSession::new(&self.ctx, params))
    }
}

pub struct BoringHandshakeData {
    pub alpn: Option<Vec<u8>>,
    pub server_name: Option<String>,
    pub ech_accepted: bool,
}

struct BoringSession {
    ssl: *mut c_void,
    state: Box<CallbackState>,
    /// Next write stage: 0 initial, 1 handshake, 2 data.
    write_stage: usize,
    got_handshake_data: bool,
    logged_ech: bool,
    /// Current 1-RTT secrets for key updates.
    app_secrets: Option<((Cipher, Vec<u8>), (Cipher, Vec<u8>))>, // (local write, remote read)
}

// A session is only driven from one quinn connection task; the
// SSL object itself is not shared across threads concurrently.
unsafe impl Send for BoringSession {}
unsafe impl Sync for BoringSession {}

impl BoringSession {
    fn new(ctx: &boring::ssl::SslContext, params: &TransportParameters) -> Self {
        let mut state = Box::new(CallbackState::default());
        let ssl = unsafe { SSL_new(ctx.as_ptr() as *mut c_void) };
        assert!(!ssl.is_null(), "SSL_new failed: {}", last_error());
        unsafe {
            SSL_set_ex_data(
                ssl,
                ex_index(),
                &mut *state as *mut CallbackState as *mut c_void,
            );
            SSL_set_accept_state(ssl);
            assert_eq!(
                SSL_set_quic_method(ssl, &QUIC_METHOD),
                1,
                "SSL_set_quic_method failed: {}",
                last_error()
            );
            let mut encoded = Vec::new();
            params.write(&mut encoded);
            assert_eq!(
                SSL_set_quic_transport_params(ssl, encoded.as_ptr(), encoded.len()),
                1,
                "SSL_set_quic_transport_params failed: {}",
                last_error()
            );
        }
        Self {
            ssl,
            state,
            write_stage: 0,
            got_handshake_data: false,
            logged_ech: false,
            app_secrets: None,
        }
    }

    fn finished(&self) -> bool {
        unsafe { SSL_is_init_finished(self.ssl) == 1 }
    }

    fn take_keys(&mut self, level: usize) -> Option<Keys> {
        let secrets = match level {
            1 => &self.state.handshake,
            2 => &self.state.application,
            _ => return None,
        };
        let (write_cipher, write_secret) = secrets.write.as_ref()?;
        let (read_cipher, read_secret) = secrets.read.as_ref()?;
        let (local_header, local_packet) = keys_from_secret(*write_cipher, write_secret);
        let (remote_header, remote_packet) = keys_from_secret(*read_cipher, read_secret);
        if level == 2 {
            self.app_secrets = Some((
                (*write_cipher, write_secret.clone()),
                (*read_cipher, read_secret.clone()),
            ));
        }
        Some(Keys {
            header: KeyPair {
                local: local_header,
                remote: remote_header,
            },
            packet: KeyPair {
                local: local_packet,
                remote: remote_packet,
            },
        })
    }
}

impl Drop for BoringSession {
    fn drop(&mut self) {
        unsafe {
            SSL_set_ex_data(self.ssl, ex_index(), ptr::null_mut());
            SSL_free(self.ssl);
        }
    }
}

impl Session for BoringSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        let (alpn, server_name, ech_accepted) = unsafe {
            let mut out: *const u8 = ptr::null();
            let mut out_len: u32 = 0;
            SSL_get0_alpn_selected(self.ssl, &mut out, &mut out_len);
            let alpn = if out.is_null() || out_len == 0 {
                None
            } else {
                Some(std::slice::from_raw_parts(out, out_len as usize).to_vec())
            };
            // TLSEXT_NAMETYPE_host_name = 0
            let name = SSL_get_servername(self.ssl, 0);
            let server_name = if name.is_null() {
                None
            } else {
                Some(
                    std::ffi::CStr::from_ptr(name)
                        .to_string_lossy()
                        .into_owned(),
                )
            };
            (alpn, server_name, SSL_ech_accepted(self.ssl) == 1)
        };
        Some(Box::new(BoringHandshakeData {
            alpn,
            server_name,
            ech_accepted,
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        !self.finished()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let level = if self.finished() {
            LEVEL_APPLICATION
        } else if self.state.handshake.read.is_some() {
            LEVEL_HANDSHAKE
        } else {
            LEVEL_INITIAL
        };
        let ok = unsafe { SSL_provide_quic_data(self.ssl, level, buf.as_ptr(), buf.len()) };
        if ok != 1 {
            let alert = self.state.alert.take().unwrap_or(80); // internal_error
            return Err(TransportError {
                code: TransportErrorCode::crypto(alert),
                frame: None,
                reason: format!("BoringSSL QUIC handshake failed: {}", last_error()),
            });
        }
        if level == LEVEL_APPLICATION {
            let ok = unsafe { SSL_process_quic_post_handshake(self.ssl) };
            if ok != 1 {
                let alert = self.state.alert.take().unwrap_or(80);
                return Err(TransportError {
                    code: TransportErrorCode::crypto(alert),
                    frame: None,
                    reason: format!("BoringSSL post-handshake failed: {}", last_error()),
                });
            }
        } else {
            // Drive the handshake; WANT_READ is expected here.
            unsafe { SSL_do_handshake(self.ssl) };
            if let Some(alert) = self.state.alert {
                // Fatal alert queued at some level; surface it once
                // quinn has flushed outgoing data. BoringSSL also
                // fails provide on the next chunk, but a rejected
                // ClientHello (e.g. bad ECH) must not hang.
                if self.state.outgoing.iter().all(|q| q.is_empty()) {
                    self.state.alert = None;
                    return Err(TransportError {
                        code: TransportErrorCode::crypto(alert),
                        frame: None,
                        reason: format!("BoringSSL QUIC handshake alert: {}", last_error()),
                    });
                }
            }
        }
        if self.finished() && !self.logged_ech {
            self.logged_ech = true;
            let ech_accepted = unsafe { SSL_ech_accepted(self.ssl) == 1 };
            let alpn = unsafe {
                let mut out: *const u8 = ptr::null();
                let mut out_len: u32 = 0;
                SSL_get0_alpn_selected(self.ssl, &mut out, &mut out_len);
                if out.is_null() || out_len == 0 {
                    String::new()
                } else {
                    String::from_utf8_lossy(std::slice::from_raw_parts(out, out_len as usize))
                        .into_owned()
                }
            };
            tracing::debug!(ech_accepted, alpn, "BoringSSL QUIC handshake complete");
        }
        if !self.got_handshake_data {
            let have_alpn = unsafe {
                let mut out: *const u8 = ptr::null();
                let mut out_len: u32 = 0;
                SSL_get0_alpn_selected(self.ssl, &mut out, &mut out_len);
                !out.is_null() && out_len > 0
            };
            let have_sni = unsafe { !SSL_get_servername(self.ssl, 0).is_null() };
            if have_alpn || have_sni || self.finished() {
                self.got_handshake_data = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let (ptr_out, len) = unsafe {
            let mut out: *const u8 = ptr::null();
            let mut out_len: usize = 0;
            SSL_get_peer_quic_transport_params(self.ssl, &mut out, &mut out_len);
            (out, out_len)
        };
        if ptr_out.is_null() || len == 0 {
            return Ok(None);
        }
        let buf = unsafe { std::slice::from_raw_parts(ptr_out, len) };
        TransportParameters::read(Side::Server, &mut std::io::Cursor::new(buf))
            .map(Some)
            .map_err(TransportError::from)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        // quinn sends `buf` in the current space and upgrades to
        // the next space when keys are returned, so release one
        // level per call.
        match self.write_stage {
            0 => {
                buf.extend_from_slice(&std::mem::take(&mut self.state.outgoing[0]));
                if let Some(keys) = self.take_keys(1) {
                    self.write_stage = 1;
                    return Some(keys);
                }
                None
            }
            1 => {
                buf.extend_from_slice(&std::mem::take(&mut self.state.outgoing[1]));
                if let Some(keys) = self.take_keys(2) {
                    self.write_stage = 2;
                    return Some(keys);
                }
                None
            }
            _ => {
                buf.extend_from_slice(&std::mem::take(&mut self.state.outgoing[2]));
                None
            }
        }
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let ((write_cipher, write_secret), (read_cipher, read_secret)) =
            self.app_secrets.as_mut()?;
        *write_secret = expand_label(*write_cipher, write_secret, "quic ku", write_secret.len());
        *read_secret = expand_label(*read_cipher, read_secret, "quic ku", read_secret.len());
        let (_, local) = keys_from_secret(*write_cipher, write_secret);
        let (_, remote) = keys_from_secret(*read_cipher, read_secret);
        Some(KeyPair { local, remote })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some(tag_start) = payload.len().checked_sub(16) else {
            return false;
        };
        let mut pseudo = Vec::with_capacity(header.len() + tag_start);
        pseudo.extend_from_slice(header);
        pseudo.extend_from_slice(&payload[..tag_start]);
        retry_tag(orig_dst_cid, &pseudo) == payload[tag_start..]
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let ok = unsafe {
            SSL_export_keying_material(
                self.ssl,
                output.as_mut_ptr(),
                output.len(),
                label.as_ptr() as *const c_char,
                label.len(),
                context.as_ptr(),
                context.len(),
                1,
            )
        };
        if ok == 1 {
            Ok(())
        } else {
            Err(ExportKeyingMaterialError)
        }
    }
}

/// Build a quinn server crypto config terminating TLS (with ECH)
/// through BoringSSL.
pub fn build_boring_quic_server_config(
    cert_path: Option<&std::path::Path>,
    key_path: Option<&std::path::Path>,
    certificates: &[String],
    key_pem: Option<&str>,
    label: &str,
    alpn_protocols: &[Vec<u8>],
    ech: &crate::tls_ech::TlsEchServerKeys,
) -> Result<Arc<dyn quinn::crypto::ServerConfig>> {
    let ctx = crate::tls_ech::boring_backend::build_boring_quic_context(
        cert_path,
        key_path,
        certificates,
        key_pem,
        label,
        alpn_protocols,
        ech,
    )
    .context("build BoringSSL QUIC context")?;
    if !ech.is_configured() {
        bail!("BoringSSL QUIC path requires configured ECH keys");
    }
    Ok(Arc::new(BoringQuicServerConfig::new(ctx)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_packet_protection_matches_rustls() {
        let dst_cid_bytes = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let dst_cid = ConnectionId::new(&dst_cid_bytes);
        let ours = initial_keys(&dst_cid, Side::Server);
        let rustls::SupportedCipherSuite::Tls13(cs) =
            rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        else {
            panic!()
        };
        let suite = cs.quic_suite().unwrap();
        let theirs = suite.keys(
            &dst_cid_bytes,
            rustls::Side::Server,
            rustls::quic::Version::V1,
        );

        // Encrypt a fake Initial packet with ours, decrypt with rustls.
        let header = [
            0xc0u8, 0, 0, 0, 1, 8, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0, 0x40, 0x00,
        ];
        let pn_offset = header.len() - 1;
        let mut packet = header.to_vec();
        packet.extend_from_slice(b"hello quic world, this is a test payload!!");
        packet.extend_from_slice(&[0u8; 16]);
        ours.packet.local.encrypt(0, &mut packet, header.len());
        ours.header.local.encrypt(pn_offset, &mut packet);
        // rustls decrypt header
        let mut theirs_packet = packet.clone();
        let sample = theirs_packet[pn_offset + 4..pn_offset + 20].to_vec();
        let (first, rest) = theirs_packet.split_at_mut(1);
        theirs
            .local
            .header
            .decrypt_in_place(&sample, &mut first[0], &mut rest[pn_offset - 1..pn_offset])
            .unwrap();
        assert_eq!(theirs_packet[0], header[0]);
        let (hdr, payload) = theirs_packet.split_at(header.len());
        let mut payload = payload.to_vec();
        let plain = theirs
            .local
            .packet
            .decrypt_in_place(0, hdr, &mut payload)
            .unwrap();
        assert_eq!(plain, b"hello quic world, this is a test payload!!");
    }

    // ---- in-memory QUIC harness (no UDP needed) ----
    // Regression coverage for the BoringSSL QUIC path: stream
    // bytes must arrive intact and in order, including under
    // datagram reordering and pipelined stream opens, for both
    // raw streams and the Hy2 auth-then-proxy shape.
    use std::io::IoSliceMut;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::Mutex as StdMutex;
    use std::task::{Context as TaskContext, Poll};

    type Datagram = (SocketAddr, Vec<u8>);

    #[derive(Debug)]
    struct MemSocket {
        local: SocketAddr,
        tx: tokio::sync::mpsc::UnboundedSender<Datagram>,
        rx: StdMutex<tokio::sync::mpsc::UnboundedReceiver<Datagram>>,
        reorder: bool,
        counter: std::sync::atomic::AtomicU64,
    }

    #[derive(Debug)]
    struct MemPoller;
    impl quinn::UdpPoller for MemPoller {
        fn poll_writable(
            self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl quinn::AsyncUdpSocket for MemSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
            Box::pin(MemPoller)
        }
        fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> std::io::Result<()> {
            let contents = transmit.contents.to_vec();
            let local = self.local;
            if self.reorder {
                // Deterministic pseudo-random delay 0..4ms to
                // reorder datagrams (Finished vs 1-RTT races).
                let n = self
                    .counter
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let delay = (n.wrapping_mul(2654435761) >> 24) % 4;
                let tx = self.tx.clone();
                tokio::spawn(async move {
                    if delay > 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    }
                    let _ = tx.send((local, contents));
                });
            } else {
                let _ = self.tx.send((local, contents));
            }
            Ok(())
        }
        fn poll_recv(
            &self,
            cx: &mut TaskContext<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [quinn::udp::RecvMeta],
        ) -> Poll<std::io::Result<usize>> {
            let mut rx = self.rx.lock().unwrap();
            match rx.poll_recv(cx) {
                Poll::Ready(Some((addr, data))) => {
                    let len = data.len().min(bufs[0].len());
                    bufs[0][..len].copy_from_slice(&data[..len]);
                    meta[0] = quinn::udp::RecvMeta {
                        addr,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    Poll::Ready(Ok(1))
                }
                Poll::Ready(None) => Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "mem socket closed",
                ))),
                Poll::Pending => Poll::Pending,
            }
        }
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            Ok(self.local)
        }
    }

    fn mem_pair(reorder: bool) -> (Arc<MemSocket>, Arc<MemSocket>) {
        let (tx1, rx1) = tokio::sync::mpsc::unbounded_channel();
        let (tx2, rx2) = tokio::sync::mpsc::unbounded_channel();
        let a: SocketAddr = "127.0.0.1:10001".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:10002".parse().unwrap();
        (
            Arc::new(MemSocket {
                local: a,
                tx: tx2,
                rx: StdMutex::new(rx1),
                reorder,
                counter: Default::default(),
            }),
            Arc::new(MemSocket {
                local: b,
                tx: tx1,
                rx: StdMutex::new(rx2),
                reorder,
                counter: Default::default(),
            }),
        )
    }

    /// X25519 ECH server key (private key 0x01..=0x20) in Xray
    /// record encoding, public name example.com.
    const TEST_ECH_KEYS: &str = "ACABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIAA+/g0AOgAAIAAgB6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHwABAABAAEAC2V4YW1wbGUuY29tAAA=";

    fn test_endpoints(
        reorder: bool,
    ) -> Result<(
        quinn::Endpoint,
        quinn::Endpoint,
        rcgen::CertifiedKey<rcgen::KeyPair>,
    )> {
        crate::tls::init_crypto();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let ech = crate::tls_ech::tls_ech_from_inline(TEST_ECH_KEYS);
        let crypto = build_boring_quic_server_config(
            None,
            None,
            &[certificate.cert.pem()],
            Some(&certificate.signing_key.serialize_pem()),
            "test",
            &[b"h3".to_vec()],
            &ech,
        )?;
        let mut server_config = quinn::ServerConfig::with_crypto(crypto);
        server_config.transport_config(Arc::new(crate::quic::transport_config_with_idle_timeout(
            std::time::Duration::from_secs(10),
            "idle",
        )?));
        let (client_sock, server_sock) = mem_pair(reorder);
        let server_endpoint = quinn::Endpoint::new_with_abstract_socket(
            crate::quic::server_endpoint_config(),
            Some(server_config),
            server_sock,
            Arc::new(quinn::TokioRuntime),
        )?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.cert.der().clone())?;
        let mut client_tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
        client_config.transport_config(Arc::new(crate::quic::transport_config_with_idle_timeout(
            std::time::Duration::from_secs(10),
            "idle",
        )?));
        let mut client_endpoint = quinn::Endpoint::new_with_abstract_socket(
            crate::quic::server_endpoint_config(),
            None,
            client_sock,
            Arc::new(quinn::TokioRuntime),
        )?;
        client_endpoint.set_default_client_config(client_config);
        Ok((client_endpoint, server_endpoint, certificate))
    }

    #[tokio::test]
    async fn boring_quic_stream_bytes_intact() -> Result<()> {
        for (reorder, pipeline) in [(false, false), (false, true), (true, false), (true, true)] {
            let (client_endpoint, server_endpoint, _cert) = test_endpoints(reorder)?;
            let server_task = tokio::spawn(async move {
                let incoming = server_endpoint.accept().await.expect("incoming");
                let connection = incoming.await.expect("server handshake");
                let mut streams = Vec::new();
                for _ in 0..2 {
                    let (mut send, mut recv) = connection.accept_bi().await.expect("accept_bi");
                    let data = recv.read_to_end(65536).await.expect("read stream");
                    send.write_all(b"ok").await.expect("write ok");
                    send.finish().expect("finish");
                    streams.push(data);
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                streams
            });
            let connection: quinn::Connection = client_endpoint
                .connect("127.0.0.1:10002".parse().unwrap(), "localhost")?
                .await?;
            // Stream 0: auth-like HEADERS frame.
            let (mut send0, mut recv0) = connection.open_bi().await?;
            send0
                .write_all(&[0x01, 0x04, 0xaa, 0xbb, 0xcc, 0xdd])
                .await?;
            send0.finish()?;
            if !pipeline {
                assert_eq!(recv0.read_to_end(1024).await?, b"ok");
            }
            // Stream 4: Hy2 TCP request varint 0x401 = 0x44 0x01.
            let (mut send1, mut recv1) = connection.open_bi().await?;
            let mut req = vec![0x44, 0x01, 0x0f];
            req.extend_from_slice(b"example.com:443");
            req.push(0x00);
            send1.write_all(&req).await?;
            send1.finish()?;
            if pipeline {
                assert_eq!(recv0.read_to_end(1024).await?, b"ok");
            }
            assert_eq!(recv1.read_to_end(1024).await?, b"ok");
            let streams = tokio::time::timeout(std::time::Duration::from_secs(5), server_task)
                .await
                .context("server task timeout")??;
            assert_eq!(streams[0], vec![0x01, 0x04, 0xaa, 0xbb, 0xcc, 0xdd]);
            assert_eq!(streams[1], req);
        }
        Ok(())
    }

    #[tokio::test]
    async fn boring_hy2_auth_then_proxy_stream() -> Result<()> {
        for (reorder, pipeline) in [(false, false), (false, true), (true, true)] {
            let (client_endpoint, server_endpoint, _cert) = test_endpoints(reorder)?;
            let server_task = tokio::spawn(async move {
                let incoming = server_endpoint.accept().await.expect("incoming");
                let connection = incoming.await.expect("server handshake");
                // Replicate authenticate_server + accept_bi loop.
                let mut h3: h3::server::Connection<h3_quinn::Connection, bytes::Bytes> =
                    h3::server::builder()
                        .build(h3_quinn::Connection::new(connection.clone()))
                        .await
                        .expect("h3 server");
                let resolver = h3.accept().await.expect("h3 accept").expect("resolver");
                let (_request, mut stream) = resolver.resolve_request().await.expect("resolve");
                let response = http::Response::builder()
                    .status(http::StatusCode::from_u16(233).unwrap())
                    .header("Hysteria-UDP", "true")
                    .header("Hysteria-CC-RX", "0")
                    .header("Hysteria-Padding", "AAAAAAAAAAAAAAAA")
                    .body(())
                    .unwrap();
                stream.send_response(response).await.expect("send resp");
                stream.finish().await.expect("finish resp");
                let _keep = &mut h3;
                let (mut send, mut recv) = connection.accept_bi().await.expect("accept_bi");
                let mut first = [0u8; 64];
                let n = recv.read(&mut first).await.expect("read").unwrap_or(0);
                send.write_all(b"ok").await.expect("write ok");
                send.finish().expect("finish");
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                first[..n].to_vec()
            });
            let connection: quinn::Connection = client_endpoint
                .connect("127.0.0.1:10002".parse().unwrap(), "localhost")?
                .await?;
            let (mut h3_driver, mut h3_sender) =
                h3::client::new(h3_quinn::Connection::new(connection.clone())).await?;
            let driver = tokio::spawn(async move {
                let _ = h3_driver.wait_idle().await;
            });
            let request = http::Request::builder()
                .method(http::Method::POST)
                .uri("https://hysteria/auth")
                .header("Hysteria-Auth", "secret")
                .body(())
                .unwrap();
            let mut auth_stream = h3_sender.send_request(request).await?;
            auth_stream.finish().await?;
            let open_proxy = |connection: quinn::Connection| async move {
                let (mut send, mut recv) = connection.open_bi().await?;
                let mut req = vec![0x44, 0x01, 0x0f];
                req.extend_from_slice(b"example.com:443");
                req.push(0x00);
                send.write_all(&req).await?;
                send.finish()?;
                assert_eq!(recv.read_to_end(1024).await?, b"ok");
                Ok::<(), anyhow::Error>(())
            };
            if pipeline {
                open_proxy(connection.clone()).await?;
                assert_eq!(auth_stream.recv_response().await?.status().as_u16(), 233);
            } else {
                assert_eq!(auth_stream.recv_response().await?.status().as_u16(), 233);
                open_proxy(connection.clone()).await?;
            }
            let first = tokio::time::timeout(std::time::Duration::from_secs(5), server_task)
                .await
                .context("server task timeout")??;
            assert_eq!(&first[..2], &[0x44, 0x01], "first bytes {first:02x?}");
            driver.abort();
        }
        Ok(())
    }
}
