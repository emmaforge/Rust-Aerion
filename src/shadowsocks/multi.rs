//! Multi-user Shadowsocks for ciphers without an identity header:
//! legacy AEAD (aes-128/256-gcm, chacha20/xchacha20-poly1305) and
//! 2022-blake3-chacha20/chacha8-poly1305.
//!
//! sing-box serves these with a multi-user service that trial-
//! decrypts each connection/packet against every user's key; xray
//! rejects chacha multi-user outright. We do the same trial
//! decryption, but only to *identify* the user from the first
//! header chunk: the full stream is then handed to the shadowsocks
//! crate's `ProxyServerStream` with that user's key, so timestamp,
//! replay and framing validation stay in the audited crate code.
//! UDP has no such injection point, so UDP packets are decrypted,
//! relayed and re-encrypted here with the same wire formats,
//! including timestamp and replay checks for 2022.
//!
//! `none` multi-user is rejected explicitly: with no encryption
//! there is nothing on the wire to attribute traffic to a user, and
//! sing-box rejects it too (its multi inbound has no `none` case).
//! Billing attribution must never be guessed.

use anyhow::{Context, Result, bail, ensure};
use shadowsocks::crypto::CipherKind;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

use super::ShadowsocksServerRuntime;
use crate::core::CoreSession;
use crate::protocol::ProxyTarget;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MultiKind {
    Legacy,
    Chacha2022,
}

#[derive(Clone)]
pub(super) struct MultiUser {
    pub name: String,
    /// Core credential this user's traffic bills to.
    pub credential: String,
    /// Master key bytes (legacy: EVP-derived; 2022: decoded PSK).
    pub key: Vec<u8>,
}

#[derive(Clone)]
pub(super) struct MultiRuntime {
    pub kind: MultiKind,
    pub users: Vec<MultiUser>,
}

/// Decide whether `method` with multiple users goes through trial
/// decryption. `Ok(None)` = the crate's EIH path (2022 AES).
pub(super) fn multi_kind(method: CipherKind) -> Result<Option<MultiKind>> {
    match method {
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM | CipherKind::AEAD2022_BLAKE3_AES_256_GCM => {
            Ok(None)
        }
        CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305
        | CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 => Ok(Some(MultiKind::Chacha2022)),
        CipherKind::AES_128_GCM
        | CipherKind::AES_256_GCM
        | CipherKind::CHACHA20_POLY1305
        | CipherKind::XCHACHA20_POLY1305 => Ok(Some(MultiKind::Legacy)),
        CipherKind::NONE => bail!(
            "Shadowsocks multi-user with method none is impossible: unencrypted traffic \
             carries no user identity to bill (sing-box rejects it too); use a single user \
             or an AEAD cipher"
        ),
        other => bail!(
            "Shadowsocks multi-user is not implemented for cipher {other}; \
             supported multi-user ciphers are aes-128-gcm, aes-256-gcm, \
             chacha20-ietf-poly1305, xchacha20-ietf-poly1305, \
             2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, \
             2022-blake3-chacha20-poly1305 and 2022-blake3-chacha8-poly1305"
        ),
    }
}

/// Bytes needed from the start of a TCP stream to identify the user.
pub(super) fn tcp_prefix_len(method: CipherKind, kind: MultiKind) -> usize {
    match kind {
        // salt + AEAD(2-byte length)
        MultiKind::Legacy => method.salt_len() + 2 + method.tag_len(),
        // salt(32) + AEAD(type + timestamp + header length = 11)
        MultiKind::Chacha2022 => method.salt_len() + 11 + method.tag_len(),
    }
}

/// Trial-decrypt the first header chunk against every user.
/// Returns the matching user index. AEAD tag verification makes a
/// false positive cryptographically negligible; we still sanity-
/// check the plaintext shape.
pub(super) fn trial_tcp_user(
    method: CipherKind,
    kind: MultiKind,
    users: &[MultiUser],
    prefix: &[u8],
) -> Option<usize> {
    let salt_len = method.salt_len();
    if prefix.len() < tcp_prefix_len(method, kind) {
        return None;
    }
    let (salt, chunk) = prefix.split_at(salt_len);
    for (index, user) in users.iter().enumerate() {
        let plain = match kind {
            MultiKind::Legacy => {
                let subkey = legacy_subkey(&user.key, salt);
                aead_decrypt(method, &subkey, &zero_nonce(method), chunk)
            }
            MultiKind::Chacha2022 => {
                let subkey = session_subkey(&user.key, salt);
                aead_decrypt(method, &subkey, &zero_nonce(method), chunk)
            }
        };
        let Some(plain) = plain else { continue };
        let sane = match kind {
            MultiKind::Legacy => {
                plain.len() == 2 && usize::from(u16::from_be_bytes([plain[0], plain[1]])) <= 0x3fff
            }
            MultiKind::Chacha2022 => plain.len() == 11 && plain[0] == 0,
        };
        if sane {
            return Some(index);
        }
    }
    None
}

fn zero_nonce(method: CipherKind) -> Vec<u8> {
    vec![0u8; nonce_len(method)]
}

fn nonce_len(method: CipherKind) -> usize {
    match method {
        CipherKind::XCHACHA20_POLY1305 => 24,
        _ => 12,
    }
}

fn legacy_subkey(master_key: &[u8], salt: &[u8]) -> Vec<u8> {
    let hkdf = hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), master_key);
    let mut subkey = vec![0u8; master_key.len()];
    hkdf.expand(b"ss-subkey", &mut subkey)
        .expect("HKDF-SHA1 expand within length limits");
    subkey
}

fn session_subkey(psk: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    blake3::derive_key("shadowsocks 2022 session subkey", &material).to_vec()
}

fn aead_decrypt(
    method: CipherKind,
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit as _};
    match method {
        CipherKind::AES_128_GCM => aes_gcm::Aes128Gcm::new_from_slice(key)
            .ok()?
            .decrypt(aes_gcm::Nonce::from_slice(nonce), ciphertext)
            .ok(),
        CipherKind::AES_256_GCM => aes_gcm::Aes256Gcm::new_from_slice(key)
            .ok()?
            .decrypt(aes_gcm::Nonce::from_slice(nonce), ciphertext)
            .ok(),
        CipherKind::CHACHA20_POLY1305 | CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => {
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                .ok()?
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), ciphertext)
                .ok()
        }
        CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 => {
            chacha20poly1305::ChaCha8Poly1305::new_from_slice(key)
                .ok()?
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), ciphertext)
                .ok()
        }
        CipherKind::XCHACHA20_POLY1305 => chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
            .ok()?
            .decrypt(chacha20poly1305::XNonce::from_slice(nonce), ciphertext)
            .ok(),
        _ => None,
    }
}

fn aead_encrypt(method: CipherKind, key: &[u8], nonce: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit as _};
    match method {
        CipherKind::AES_128_GCM => aes_gcm::Aes128Gcm::new_from_slice(key)
            .ok()?
            .encrypt(aes_gcm::Nonce::from_slice(nonce), plaintext)
            .ok(),
        CipherKind::AES_256_GCM => aes_gcm::Aes256Gcm::new_from_slice(key)
            .ok()?
            .encrypt(aes_gcm::Nonce::from_slice(nonce), plaintext)
            .ok(),
        CipherKind::CHACHA20_POLY1305 | CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => {
            chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                .ok()?
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), plaintext)
                .ok()
        }
        CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 => {
            chacha20poly1305::ChaCha8Poly1305::new_from_slice(key)
                .ok()?
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), plaintext)
                .ok()
        }
        CipherKind::XCHACHA20_POLY1305 => chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
            .ok()?
            .encrypt(chacha20poly1305::XNonce::from_slice(nonce), plaintext)
            .ok(),
        _ => None,
    }
}

// ------------------------------------------------------------ UDP relay

const MAX_UDP_NAT: usize = 1024;
const REPLAY_CACHE_CAP: usize = 8192;
const UDP_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
const TIMESTAMP_MAX_DIFF_SECS: u64 = 30;

struct NatEntry {
    socket: Arc<crate::server_routing::RoutedUdpSocket>,
    server_session_id: u64,
    packet_id: std::sync::atomic::AtomicU64,
    last_seen: std::sync::Mutex<std::time::Instant>,
}

type NatTable = Arc<Mutex<HashMap<(usize, SocketAddr, u64), Arc<NatEntry>>>>;

/// Bounded replay cache: (user index, salt-or-session/packet key).
#[derive(Default)]
struct ReplayCache {
    seen: HashSet<(usize, u64, u64)>,
    order: VecDeque<(usize, u64, u64)>,
}

impl ReplayCache {
    /// Returns false when this packet was already seen.
    fn check_and_insert(&mut self, key: (usize, u64, u64)) -> bool {
        if self.seen.contains(&key) {
            return false;
        }
        if self.order.len() >= REPLAY_CACHE_CAP {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(key);
        self.order.push_back(key);
        true
    }
}

struct DecodedUdp {
    user_index: usize,
    client_session_id: u64,
    target: ProxyTarget,
    payload: Vec<u8>,
}

pub(super) async fn run_multi_udp_server(runtime: ShadowsocksServerRuntime) -> Result<()> {
    let multi = runtime
        .multi
        .clone()
        .context("multi-user UDP server requires multi runtime")?;
    let socket = Arc::new(UdpSocket::bind(runtime.listen).await.with_context(|| {
        format!(
            "bind Shadowsocks multi-user UDP socket on {}",
            runtime.listen
        )
    })?);
    tracing::info!(
        "Shadowsocks multi-user UDP server listening on {}",
        socket.local_addr()?
    );
    let nat: NatTable = Arc::new(Mutex::new(HashMap::new()));
    let replay = Arc::new(Mutex::new(ReplayCache::default()));
    let mut buffer = vec![0u8; u16::MAX as usize + 1024];
    loop {
        let (read, peer) = socket
            .recv_from(&mut buffer)
            .await
            .context("receive Shadowsocks multi-user UDP packet")?;
        let packet = buffer[..read].to_vec();
        let runtime = runtime.clone();
        let multi = multi.clone();
        let socket = socket.clone();
        let nat = nat.clone();
        let replay = replay.clone();
        tokio::spawn(async move {
            if let Err(error) =
                handle_multi_udp_packet(runtime, multi, socket, nat, replay, peer, packet).await
            {
                tracing::debug!(?error, %peer, "discard Shadowsocks multi-user UDP packet");
            }
        });
    }
}

async fn handle_multi_udp_packet(
    runtime: ShadowsocksServerRuntime,
    multi: MultiRuntime,
    socket: Arc<UdpSocket>,
    nat: NatTable,
    replay: Arc<Mutex<ReplayCache>>,
    peer: SocketAddr,
    packet: Vec<u8>,
) -> Result<()> {
    let decoded = decode_udp_packet(runtime.method, &multi, &packet, &replay).await?;
    let user = &multi.users[decoded.user_index];
    let session = runtime
        .core
        .authenticate_from(&user.credential, peer)
        .await?;
    let entry = get_or_create_nat(
        &runtime,
        &multi,
        nat,
        socket,
        decoded.user_index,
        peer,
        decoded.client_session_id,
        session.clone(),
    )
    .await?;
    *entry.last_seen.lock().expect("SS NAT time poisoned") = std::time::Instant::now();
    entry
        .socket
        .send_routed_counted(&session, &decoded.target, &decoded.payload)
        .await
        .context("send Shadowsocks UDP payload")?;
    Ok(())
}

async fn decode_udp_packet(
    method: CipherKind,
    multi: &MultiRuntime,
    packet: &[u8],
    replay: &Arc<Mutex<ReplayCache>>,
) -> Result<DecodedUdp> {
    match multi.kind {
        MultiKind::Legacy => {
            let salt_len = method.salt_len();
            ensure!(
                packet.len() > salt_len + method.tag_len(),
                "Shadowsocks UDP packet too short"
            );
            let (salt, ciphertext) = packet.split_at(salt_len);
            for (index, user) in multi.users.iter().enumerate() {
                let subkey = legacy_subkey(&user.key, salt);
                let Some(plain) = aead_decrypt(method, &subkey, &zero_nonce(method), ciphertext)
                else {
                    continue;
                };
                let (target, payload) = parse_socks_address(&plain)?;
                // Replay: same user + salt must not bill twice.
                let salt_key = hash_bytes(salt);
                if !replay.lock().await.check_and_insert((index, salt_key, 0)) {
                    bail!("replayed Shadowsocks UDP packet");
                }
                return Ok(DecodedUdp {
                    user_index: index,
                    client_session_id: 0,
                    target,
                    payload: payload.to_vec(),
                });
            }
            bail!("Shadowsocks UDP packet matches no user")
        }
        MultiKind::Chacha2022 => {
            // [24-byte XChaCha nonce][AEAD(plaintext)]
            ensure!(
                packet.len() > 24 + 16,
                "Shadowsocks 2022 UDP packet too short"
            );
            let (nonce, ciphertext) = packet.split_at(24);
            for (index, user) in multi.users.iter().enumerate() {
                let plain: Option<Vec<u8>> = match method {
                    CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 => {
                        use chacha20poly1305::aead::{Aead, KeyInit as _};
                        chacha20poly1305::XChaCha8Poly1305::new_from_slice(&user.key)
                            .ok()
                            .and_then(|cipher| {
                                cipher
                                    .decrypt(
                                        chacha20poly1305::XNonce::from_slice(nonce),
                                        ciphertext,
                                    )
                                    .ok()
                            })
                    }
                    _ => {
                        use chacha20poly1305::aead::{Aead, KeyInit as _};
                        chacha20poly1305::XChaCha20Poly1305::new_from_slice(&user.key)
                            .ok()
                            .and_then(|cipher| {
                                cipher
                                    .decrypt(
                                        chacha20poly1305::XNonce::from_slice(nonce),
                                        ciphertext,
                                    )
                                    .ok()
                            })
                    }
                };
                let Some(plain) = plain else { continue };
                return parse_2022_udp_plain(index, &plain, replay).await;
            }
            bail!("Shadowsocks 2022 UDP packet matches no user")
        }
    }
}

async fn parse_2022_udp_plain(
    user_index: usize,
    plain: &[u8],
    replay: &Arc<Mutex<ReplayCache>>,
) -> Result<DecodedUdp> {
    // session_id u64 + packet_id u64 + type u8 + timestamp u64 +
    // padding_len u16 + padding + address + payload
    ensure!(
        plain.len() >= 8 + 8 + 1 + 8 + 2,
        "Shadowsocks 2022 UDP plaintext too short"
    );
    let client_session_id = u64::from_be_bytes(plain[0..8].try_into().expect("8 bytes"));
    let packet_id = u64::from_be_bytes(plain[8..16].try_into().expect("8 bytes"));
    ensure!(
        plain[16] == 0,
        "Shadowsocks 2022 UDP packet is not a client packet"
    );
    let timestamp = u64::from_be_bytes(plain[17..25].try_into().expect("8 bytes"));
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    ensure!(
        now.abs_diff(timestamp) <= TIMESTAMP_MAX_DIFF_SECS,
        "Shadowsocks 2022 UDP timestamp out of range"
    );
    if !replay
        .lock()
        .await
        .check_and_insert((user_index, client_session_id, packet_id))
    {
        bail!("replayed Shadowsocks 2022 UDP packet");
    }
    let padding_len = usize::from(u16::from_be_bytes([plain[25], plain[26]]));
    let rest = plain
        .get(27 + padding_len..)
        .context("Shadowsocks 2022 UDP padding overruns packet")?;
    let (target, payload) = parse_socks_address(rest)?;
    Ok(DecodedUdp {
        user_index,
        client_session_id,
        target,
        payload: payload.to_vec(),
    })
}

fn hash_bytes(bytes: &[u8]) -> u64 {
    // FNV-1a; only a replay-cache key, not a security primitive
    // (the AEAD tag already authenticated the packet).
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[allow(clippy::too_many_arguments)]
async fn get_or_create_nat(
    runtime: &ShadowsocksServerRuntime,
    multi: &MultiRuntime,
    nat: NatTable,
    inbound: Arc<UdpSocket>,
    user_index: usize,
    peer: SocketAddr,
    client_session_id: u64,
    session: CoreSession,
) -> Result<Arc<NatEntry>> {
    let key = (user_index, peer, client_session_id);
    {
        let table = nat.lock().await;
        if let Some(entry) = table.get(&key) {
            return Ok(entry.clone());
        }
        ensure!(
            table.len() < MAX_UDP_NAT,
            "Shadowsocks UDP NAT table exceeds {MAX_UDP_NAT} sessions"
        );
    }
    let outbound = Arc::new(
        crate::server_routing::RoutedUdpSocket::bind_dual_stack()
            .await
            .context("bind Shadowsocks UDP NAT socket")?,
    );
    let mut session_id_buf = [0u8; 8];
    getrandom::fill(&mut session_id_buf).context("generate Shadowsocks UDP server session id")?;
    let entry = Arc::new(NatEntry {
        socket: outbound.clone(),
        server_session_id: u64::from_be_bytes(session_id_buf),
        packet_id: std::sync::atomic::AtomicU64::new(0),
        last_seen: std::sync::Mutex::new(std::time::Instant::now()),
    });
    {
        let mut table = nat.lock().await;
        if let Some(existing) = table.get(&key) {
            return Ok(existing.clone());
        }
        table.insert(key, entry.clone());
    }
    let method = runtime.method;
    let user = multi.users[user_index].clone();
    let kind = multi.kind;
    let response_entry = entry.clone();
    tokio::spawn(async move {
        if let Err(error) = relay_multi_udp_responses(
            method,
            kind,
            user,
            inbound,
            peer,
            client_session_id,
            session,
            response_entry,
        )
        .await
        {
            tracing::debug!(?error, %peer, "Shadowsocks multi-user UDP NAT closed");
        }
        nat.lock().await.remove(&key);
    });
    Ok(entry)
}

#[allow(clippy::too_many_arguments)]
async fn relay_multi_udp_responses(
    method: CipherKind,
    kind: MultiKind,
    user: MultiUser,
    inbound: Arc<UdpSocket>,
    peer: SocketAddr,
    client_session_id: u64,
    session: CoreSession,
    entry: Arc<NatEntry>,
) -> Result<()> {
    loop {
        let idle_for = entry
            .last_seen
            .lock()
            .expect("SS NAT time poisoned")
            .elapsed();
        if idle_for >= UDP_SESSION_TIMEOUT {
            return Ok(());
        }
        let (source, payload) = tokio::select! {
            _ = session.cancelled() => return Ok(()),
            result = tokio::time::timeout(UDP_SESSION_TIMEOUT - idle_for, entry.socket.recv()) => {
                match result {
                    Ok(result) => result.context("receive Shadowsocks UDP response")?,
                    Err(_) => continue,
                }
            }
        };
        let read = payload.len();
        *entry.last_seen.lock().expect("SS NAT time poisoned") = std::time::Instant::now();
        let source = match source {
            ProxyTarget::Ip(addr) => {
                ProxyTarget::Ip(crate::protocol::canonicalize_socket_addr(addr))
            }
            domain => domain,
        };
        let packet = encode_udp_response(
            method,
            kind,
            &user,
            &entry,
            client_session_id,
            &source,
            &payload,
        )?;
        session.record_download(read).await?;
        if let Err(error) = inbound.send_to(&packet, peer).await {
            // Transient send failure must not kill the NAT session.
            session.unrecord_download(read);
            tracing::debug!(?error, %peer, "send Shadowsocks UDP response failed");
        }
    }
}

fn encode_udp_response(
    method: CipherKind,
    kind: MultiKind,
    user: &MultiUser,
    entry: &NatEntry,
    client_session_id: u64,
    source: &ProxyTarget,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let address = encode_socks_address(source);
    match kind {
        MultiKind::Legacy => {
            let mut salt = vec![0u8; method.salt_len()];
            getrandom::fill(&mut salt).context("generate Shadowsocks UDP salt")?;
            let subkey = legacy_subkey(&user.key, &salt);
            let mut plain = address;
            plain.extend_from_slice(payload);
            let ciphertext = aead_encrypt(method, &subkey, &zero_nonce(method), &plain)
                .context("encrypt Shadowsocks UDP response")?;
            let mut packet = salt;
            packet.extend_from_slice(&ciphertext);
            Ok(packet)
        }
        MultiKind::Chacha2022 => {
            let packet_id = entry
                .packet_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            let mut plain =
                Vec::with_capacity(8 + 8 + 1 + 8 + 8 + 2 + address.len() + payload.len());
            plain.extend_from_slice(&entry.server_session_id.to_be_bytes());
            plain.extend_from_slice(&packet_id.to_be_bytes());
            plain.push(1); // server packet
            plain.extend_from_slice(&now.to_be_bytes());
            plain.extend_from_slice(&client_session_id.to_be_bytes());
            plain.extend_from_slice(&0u16.to_be_bytes()); // padding
            plain.extend_from_slice(&address);
            plain.extend_from_slice(payload);
            let mut nonce = [0u8; 24];
            getrandom::fill(&mut nonce).context("generate Shadowsocks 2022 UDP nonce")?;
            use chacha20poly1305::aead::{Aead, KeyInit as _};
            let ciphertext = match method {
                CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 => {
                    chacha20poly1305::XChaCha8Poly1305::new_from_slice(&user.key)
                        .map_err(|_| anyhow::anyhow!("invalid Shadowsocks user key length"))?
                        .encrypt(
                            chacha20poly1305::XNonce::from_slice(&nonce),
                            plain.as_slice(),
                        )
                }
                _ => chacha20poly1305::XChaCha20Poly1305::new_from_slice(&user.key)
                    .map_err(|_| anyhow::anyhow!("invalid Shadowsocks user key length"))?
                    .encrypt(
                        chacha20poly1305::XNonce::from_slice(&nonce),
                        plain.as_slice(),
                    ),
            }
            .map_err(|_| anyhow::anyhow!("encrypt Shadowsocks 2022 UDP response failed"))?;
            let mut packet = nonce.to_vec();
            packet.extend_from_slice(&ciphertext);
            Ok(packet)
        }
    }
}

pub(super) fn parse_socks_address(bytes: &[u8]) -> Result<(ProxyTarget, &[u8])> {
    ensure!(!bytes.is_empty(), "Shadowsocks address is empty");
    match bytes[0] {
        0x01 => {
            ensure!(bytes.len() >= 7, "Shadowsocks IPv4 address truncated");
            let ip = Ipv4Addr::new(bytes[1], bytes[2], bytes[3], bytes[4]);
            let port = u16::from_be_bytes([bytes[5], bytes[6]]);
            Ok((
                ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port)),
                &bytes[7..],
            ))
        }
        0x03 => {
            ensure!(bytes.len() >= 2, "Shadowsocks domain address truncated");
            let len = usize::from(bytes[1]);
            ensure!(
                len > 0 && bytes.len() >= 2 + len + 2,
                "Shadowsocks domain address truncated"
            );
            let host = std::str::from_utf8(&bytes[2..2 + len])
                .context("decode Shadowsocks domain address")?
                .to_string();
            let port = u16::from_be_bytes([bytes[2 + len], bytes[3 + len]]);
            Ok((ProxyTarget::Domain(host, port), &bytes[4 + len..]))
        }
        0x04 => {
            ensure!(bytes.len() >= 19, "Shadowsocks IPv6 address truncated");
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&bytes[1..17]);
            let port = u16::from_be_bytes([bytes[17], bytes[18]]);
            Ok((
                ProxyTarget::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port)),
                &bytes[19..],
            ))
        }
        other => bail!("unsupported Shadowsocks address type {other}"),
    }
}

pub(super) fn encode_socks_address(target: &ProxyTarget) -> Vec<u8> {
    match target {
        ProxyTarget::Ip(SocketAddr::V4(addr)) => {
            let mut bytes = vec![0x01];
            bytes.extend_from_slice(&addr.ip().octets());
            bytes.extend_from_slice(&addr.port().to_be_bytes());
            bytes
        }
        ProxyTarget::Ip(SocketAddr::V6(addr)) => {
            let mut bytes = vec![0x04];
            bytes.extend_from_slice(&addr.ip().octets());
            bytes.extend_from_slice(&addr.port().to_be_bytes());
            bytes
        }
        ProxyTarget::Domain(host, port) => {
            let mut bytes = vec![0x03, host.len() as u8];
            bytes.extend_from_slice(host.as_bytes());
            bytes.extend_from_slice(&port.to_be_bytes());
            bytes
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_user(password: &str) -> MultiUser {
        // EVP_BytesToKey equivalent is exercised through the crate
        // in integration tests; here derive a fixed 32-byte key.
        let mut key = vec![0u8; 32];
        key[..password.len().min(32)]
            .copy_from_slice(&password.as_bytes()[..password.len().min(32)]);
        MultiUser {
            name: password.into(),
            credential: password.into(),
            key,
        }
    }

    #[test]
    fn multi_kind_matrix() {
        assert_eq!(
            multi_kind(CipherKind::AES_256_GCM).unwrap(),
            Some(MultiKind::Legacy)
        );
        assert_eq!(
            multi_kind(CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305).unwrap(),
            Some(MultiKind::Chacha2022)
        );
        assert_eq!(
            multi_kind(CipherKind::AEAD2022_BLAKE3_AES_256_GCM).unwrap(),
            None
        );
        assert!(multi_kind(CipherKind::NONE).is_err());
    }

    #[test]
    fn trial_tcp_identifies_legacy_user() {
        let method = CipherKind::CHACHA20_POLY1305;
        let users = vec![legacy_user("alice"), legacy_user("bob")];
        let salt = [9u8; 32];
        let subkey = legacy_subkey(&users[1].key, &salt);
        let chunk = aead_encrypt(method, &subkey, &zero_nonce(method), &42u16.to_be_bytes())
            .expect("encrypt");
        let mut prefix = salt.to_vec();
        prefix.extend_from_slice(&chunk);
        assert_eq!(
            trial_tcp_user(method, MultiKind::Legacy, &users, &prefix),
            Some(1)
        );
        prefix[40] ^= 1;
        assert_eq!(
            trial_tcp_user(method, MultiKind::Legacy, &users, &prefix),
            None
        );
    }

    #[test]
    fn replay_cache_bounds_and_dedups() {
        let mut cache = ReplayCache::default();
        assert!(cache.check_and_insert((0, 1, 1)));
        assert!(!cache.check_and_insert((0, 1, 1)));
        assert!(cache.check_and_insert((1, 1, 1)));
    }
}
