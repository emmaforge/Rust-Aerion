//! VLESS Encryption (`mlkem768x25519plus`) server and client support.
//!
//! Wire-compatible with Xray-core's `proxy/vless/encryption` package
//! (verified against Xray 26.11.9, the version the panel targets):
//!
//! - Config strings: `mlkem768x25519plus.<native|xorpub|random>.<...>`
//!   where the server form carries ticket seconds (`600s`, `300-600s`,
//!   `0s` disables resumption) and the client form carries `0rtt`/`1rtt`,
//!   followed by optional padding segments and one or more base64url keys
//!   (server: 32-byte X25519 private key or 64-byte ML-KEM-768 seed;
//!   client: 32-byte X25519 public key or 1184-byte ML-KEM-768
//!   encapsulation key). Multiple keys form an ordered relay chain.
//! - Handshake: 16-byte IV, NFS relay material (ephemeral X25519 /
//!   ML-KEM-768 encapsulation to each static key), then an AEAD-sealed
//!   length. Length 32 is a 0-RTT ticket resumption; otherwise it is the
//!   client's ephemeral ML-KEM-768 + X25519 PFS public material and the
//!   server replies with its own PFS material, a session ticket, and
//!   padding. Both sides send authenticated padding.
//! - Record layer: TLS-1.3-shaped 5-byte headers (`17 03 03` + length)
//!   used as AEAD associated data, AES-256-GCM or ChaCha20-Poly1305
//!   (server detects the client's choice), increment-before-use nonces,
//!   rekey when the 96-bit nonce counter wraps. `xorpub` masks the NFS
//!   public material with AES-256-CTR; `random` additionally masks every
//!   record header with a continuous CTR stream.
//! - Vision: when a [`VisionControl`] is attached, the record layer is
//!   bypassed after Vision switches to direct copy, mirroring Xray's
//!   `UnwrapRawConn` rule (encryption layer removed, outer TLS kept;
//!   `random` keeps header masking on the direct stream).
//!
//! All key derivation is BLAKE3 `derive_key` with *binary* contexts
//! (Xray passes raw IV / key-exchange bytes as the context string), which
//! the `blake3` crate cannot express (`&str` only). The context-key step
//! is therefore implemented here from the BLAKE3 spec and cross-checked
//! against the crate in tests; the key-material step uses the crate's
//! hazmat `new_from_context_key`.

pub use crate::vless_vision::VisionControl;
use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit, generic_array::GenericArray};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use std::collections::{HashMap, HashSet};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};

const METHOD: &str = "mlkem768x25519plus";
const IV_LEN: usize = 16;
const TICKET_LEN: usize = 16;
const MLKEM_EK_LEN: usize = 1184;
const MLKEM_CT_LEN: usize = 1088;
const X25519_LEN: usize = 32;
const HASH32_LEN: usize = 32;
const AEAD_TAG_LEN: usize = 16;
const LENGTH_SEALED_LEN: usize = 2 + AEAD_TAG_LEN;
const CLIENT_PFS_LEN: usize = MLKEM_EK_LEN + X25519_LEN;
/// Sealed client PFS segment: exactly the PFS plaintext plus
/// one AEAD tag (1216 + 16 = 1232). audit31 M31-X1 root fix:
/// the server accept path checks equality, not a lower bound,
/// so an over-long sealed segment cannot be padded out to
/// fill pre-auth accounting thresholds (the 0-RTT ticket
/// length, 32, is handled before this check).
const CLIENT_PFS_SEALED_LEN: usize = CLIENT_PFS_LEN + AEAD_TAG_LEN;
const SERVER_PFS_LEN: usize = MLKEM_CT_LEN + X25519_LEN;
const MAX_RECORD_PLAINTEXT: usize = 8192;
const MAX_RECORD_CIPHERTEXT: usize = 16640;
const MAX_KEYS: usize = 8;
const MAX_PADDING_SEGMENTS: usize = 33;
// Resumption table bounds: sessions are stored pre-user-auth
// (anyone with the server public key can fill them), so the
// worst case must stay small on a 1 GiB node. 1024 sessions x
// 64 replay keys x 32 B = 2 MiB of key material; the old
// 4096 x 1024 allowed >128 MiB. A full table only costs the
// new client its 0-RTT ticket (full-handshake fallback).
const MAX_SESSIONS: usize = 1024;
const MAX_RESUMPTIONS_PER_SESSION: usize = 64;
/// Client-side handshake bound (protects the local dialer).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);
/// Server-side handshake bound, aligned with every other server
/// protocol (`io_util::HANDSHAKE_TIMEOUT`): the old shared 120s
/// let a slow-loris peer pin a connection and admission permit
/// eight times longer than any other inbound.
const SERVER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum XorMode {
    Native,
    XorPub,
    Random,
}

impl XorMode {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "native" => Ok(Self::Native),
            "xorpub" => Ok(Self::XorPub),
            "random" => Ok(Self::Random),
            other => bail!("unsupported VLESS encryption mode {other}"),
        }
    }
    fn masks_public_keys(self) -> bool {
        self != Self::Native
    }
    fn masks_headers(self) -> bool {
        self == Self::Random
    }
}

/// One padding length or gap segment: `probability-min-max`.
#[derive(Clone, Copy, Debug)]
struct PaddingSegment {
    probability: i64,
    min: i64,
    max: i64,
}

#[derive(Clone, Debug, Default)]
struct PaddingConfig {
    lens: Vec<PaddingSegment>,
    gaps: Vec<PaddingSegment>,
    /// Sum of per-segment maximum gaps (ms), for handshake
    /// timeout sizing.
    total_max_gap_ms: i64,
}

impl PaddingConfig {
    fn parse(padding: &str) -> Result<Self> {
        if padding.is_empty() {
            return Ok(Self::default());
        }
        let segments: Vec<&str> = padding.split('.').collect();
        ensure!(
            segments.len() <= MAX_PADDING_SEGMENTS,
            "VLESS encryption padding has too many segments"
        );
        let mut config = Self::default();
        let mut total_max_len: i64 = 0;
        let mut total_max_gap: i64 = 0;
        for (index, segment) in segments.iter().enumerate() {
            let parts: Vec<&str> = segment.split('-').collect();
            ensure!(
                parts.len() >= 3 && parts[..3].iter().all(|part| !part.is_empty()),
                "invalid VLESS encryption padding segment {segment}"
            );
            let parse_part = |part: &str| -> Result<i64> {
                part.parse::<i64>()
                    .with_context(|| format!("invalid VLESS encryption padding segment {segment}"))
            };
            let parsed = PaddingSegment {
                probability: parse_part(parts[0])?.min(100),
                min: parse_part(parts[1])?,
                max: parse_part(parts[2])?,
            };
            ensure!(
                parsed.probability >= 0 && parsed.min >= 0 && parsed.max >= 0,
                "invalid VLESS encryption padding segment {segment}"
            );
            if index == 0 {
                ensure!(
                    parsed.probability >= 100 && parsed.min >= 35 && parsed.max >= 35,
                    "first VLESS encryption padding length must not be smaller than 35"
                );
            }
            if index % 2 == 0 {
                ensure!(
                    parsed.min <= 65553 && parsed.max <= 65553,
                    "VLESS encryption padding length too large"
                );
                total_max_len += parsed.min.max(parsed.max);
                config.lens.push(parsed);
            } else {
                // Xray imposes no gap cap; cap it so a config cannot park
                // handshakes for unbounded time. Panel configs use ~111ms.
                ensure!(
                    parsed.min <= 30_000 && parsed.max <= 30_000,
                    "VLESS encryption padding gap too large"
                );
                total_max_gap += parsed.min.max(parsed.max);
                config.gaps.push(parsed);
            }
        }
        ensure!(
            total_max_len <= 18 + 65535,
            "total VLESS encryption padding length must not be larger than 65553"
        );
        ensure!(
            total_max_gap <= 60_000,
            "total VLESS encryption padding gap too large"
        );
        config.total_max_gap_ms = total_max_gap;
        Ok(config)
    }

    /// Handshake timeout covering this side's padding gaps plus
    /// a peer configured the same way (the usual panel setup
    /// mirrors padding on both ends). Without this, a config
    /// with total gaps over the base timeout parsed fine but
    /// every handshake timed out.
    fn handshake_timeout(&self, base: Duration) -> Duration {
        let gap = Duration::from_millis(self.total_max_gap_ms.max(0) as u64);
        base + gap * 2
    }

    /// Mirrors Xray `CreatPadding`, including its probability draw
    /// (`probability >= RandBetween(0, 100)`, so 0 still fires 1% of the
    /// time) and upper-exclusive length draws.
    fn create(&self) -> Result<(usize, Vec<usize>, Vec<Duration>)> {
        let (lens, gaps) = if self.lens.is_empty() {
            (
                vec![
                    PaddingSegment {
                        probability: 100,
                        min: 111,
                        max: 1111,
                    },
                    PaddingSegment {
                        probability: 50,
                        min: 0,
                        max: 3333,
                    },
                ],
                vec![PaddingSegment {
                    probability: 75,
                    min: 0,
                    max: 111,
                }],
            )
        } else {
            (self.lens.clone(), self.gaps.clone())
        };
        let mut total = 0usize;
        let mut lens_out = Vec::with_capacity(lens.len());
        for segment in &lens {
            let length = if segment.probability >= rand_between(0, 100)? {
                rand_between(segment.min, segment.max)?
            } else {
                0
            };
            let length = usize::try_from(length).context("negative padding length")?;
            lens_out.push(length);
            total += length;
        }
        let mut gaps_out = Vec::with_capacity(gaps.len());
        for segment in &gaps {
            let gap = if segment.probability >= rand_between(0, 100)? {
                rand_between(segment.min, segment.max)?
            } else {
                0
            };
            gaps_out.push(Duration::from_millis(
                u64::try_from(gap).context("negative padding gap")?,
            ));
        }
        Ok((total, lens_out, gaps_out))
    }
}

/// Xray `crypto.RandBetween`: uniform in `[from, to)`, swapped if
/// reversed, `from` when the span is 0 or 1.
fn rand_between(from: i64, to: i64) -> Result<i64> {
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let span = to - from;
    if span <= 1 {
        return Ok(from);
    }
    let span = u64::try_from(span).context("invalid random span")?;
    // Rejection sampling to avoid modulo bias.
    let limit = u64::MAX - (u64::MAX % span);
    loop {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).context("generate padding random")?;
        let value = u64::from_le_bytes(bytes);
        if value < limit {
            return Ok(from + i64::try_from(value % span).context("random draw overflow")?);
        }
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).context("generate VLESS encryption random")?;
    Ok(bytes)
}

struct ParsedConfig {
    mode: XorMode,
    /// Server: (seconds_from, seconds_to). Client: (1, 0) for 0rtt.
    seconds_from: i64,
    seconds_to: i64,
    padding: PaddingConfig,
    keys: Vec<Vec<u8>>,
}

/// Parses a `decryption` (server) or `encryption` (client) string the
/// same way Xray's `parseVLESSEncryption` does. Returns `None` for
/// empty/`none`.
fn parse_config(raw: &str, server: bool) -> Result<Option<ParsedConfig>> {
    let raw = raw.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    ensure!(raw.len() <= 16 * 1024, "VLESS encryption string too long");
    let segments: Vec<&str> = raw.split('.').collect();
    ensure!(
        segments.len() >= 4 && segments[0] == METHOD,
        "unsupported VLESS encryption string"
    );
    let mode = XorMode::parse(segments[1])?;
    let (seconds_from, seconds_to) = if server {
        let value = segments[2].strip_suffix('s').unwrap_or(segments[2]);
        let mut parts = value.splitn(2, '-');
        let from: i64 = parts
            .next()
            .unwrap_or_default()
            .parse()
            .with_context(|| format!("invalid VLESS decryption seconds {}", segments[2]))?;
        let to: i64 = match parts.next() {
            Some(part) => part
                .parse()
                .with_context(|| format!("invalid VLESS decryption seconds {}", segments[2]))?,
            None => 0,
        };
        ensure!(
            (0..=65535).contains(&from) && (0..=65535).contains(&to),
            "VLESS decryption seconds out of range"
        );
        if to > 0 && to < from {
            (to, from)
        } else {
            (from, to)
        }
    } else {
        match segments[2] {
            "1rtt" => (0, 0),
            "0rtt" => (1, 0),
            other => bail!("unsupported VLESS encryption rtt {other}"),
        }
    };
    let alt_key_len = if server { 64 } else { MLKEM_EK_LEN };
    let mut padding_segments: Vec<&str> = Vec::new();
    let mut keys: Vec<Vec<u8>> = Vec::new();
    for segment in &segments[3..] {
        if keys.is_empty() && segment.len() < 20 {
            padding_segments.push(segment);
            continue;
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(segment)
            .context("invalid VLESS encryption key segment")?;
        ensure!(
            decoded.len() == X25519_LEN || decoded.len() == alt_key_len,
            "invalid VLESS encryption key segment length"
        );
        keys.push(decoded);
    }
    ensure!(!keys.is_empty(), "missing VLESS encryption key segment");
    ensure!(keys.len() <= MAX_KEYS, "too many VLESS encryption keys");
    let padding = PaddingConfig::parse(&padding_segments.join("."))?;
    Ok(Some(ParsedConfig {
        mode,
        seconds_from,
        seconds_to,
        padding,
        keys,
    }))
}

// ---------------------------------------------------------------------------
// BLAKE3 derive-key with binary context (see module docs).
// ---------------------------------------------------------------------------

mod blake3_derive {
    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB,
        0x5BE0CD19,
    ];
    const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
    const CHUNK_START: u32 = 1 << 0;
    const CHUNK_END: u32 = 1 << 1;
    const PARENT: u32 = 1 << 2;
    const ROOT: u32 = 1 << 3;
    const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
    const BLOCK_LEN: usize = 64;
    const CHUNK_LEN: usize = 1024;

    fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
        state[d] = (state[d] ^ state[a]).rotate_right(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(12);
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
        state[d] = (state[d] ^ state[a]).rotate_right(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(7);
    }

    fn round(state: &mut [u32; 16], m: &[u32; 16]) {
        g(state, 0, 4, 8, 12, m[0], m[1]);
        g(state, 1, 5, 9, 13, m[2], m[3]);
        g(state, 2, 6, 10, 14, m[4], m[5]);
        g(state, 3, 7, 11, 15, m[6], m[7]);
        g(state, 0, 5, 10, 15, m[8], m[9]);
        g(state, 1, 6, 11, 12, m[10], m[11]);
        g(state, 2, 7, 8, 13, m[12], m[13]);
        g(state, 3, 4, 9, 14, m[14], m[15]);
    }

    fn permute(m: &mut [u32; 16]) {
        let mut out = [0u32; 16];
        for (i, &index) in MSG_PERMUTATION.iter().enumerate() {
            out[i] = m[index];
        }
        *m = out;
    }

    fn compress(
        cv: &[u32; 8],
        block: &[u8; BLOCK_LEN],
        counter: u64,
        block_len: u32,
        flags: u32,
    ) -> [u32; 16] {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        let mut state = [
            cv[0],
            cv[1],
            cv[2],
            cv[3],
            cv[4],
            cv[5],
            cv[6],
            cv[7],
            IV[0],
            IV[1],
            IV[2],
            IV[3],
            counter as u32,
            (counter >> 32) as u32,
            block_len,
            flags,
        ];
        round(&mut state, &m);
        for _ in 0..6 {
            permute(&mut m);
            round(&mut state, &m);
        }
        let mut out = [0u32; 16];
        for i in 0..8 {
            out[i] = state[i] ^ state[i + 8];
            out[i + 8] = state[i + 8] ^ cv[i];
        }
        out
    }

    struct Output {
        input_cv: [u32; 8],
        block: [u8; BLOCK_LEN],
        counter: u64,
        block_len: u32,
        flags: u32,
    }

    impl Output {
        fn chaining_value(&self) -> [u32; 8] {
            let words = compress(
                &self.input_cv,
                &self.block,
                self.counter,
                self.block_len,
                self.flags,
            );
            words[..8].try_into().expect("8 words")
        }

        fn root_bytes(&self) -> [u8; 32] {
            let words = compress(
                &self.input_cv,
                &self.block,
                0,
                self.block_len,
                self.flags | ROOT,
            );
            let mut out = [0u8; 32];
            for i in 0..8 {
                out[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
            }
            out
        }
    }

    fn chunk_output(input: &[u8], key: &[u32; 8], flags: u32, chunk_counter: u64) -> Output {
        debug_assert!(input.len() <= CHUNK_LEN);
        let mut cv = *key;
        let blocks = input.len().div_ceil(BLOCK_LEN).max(1);
        for block_index in 0..blocks {
            let start = block_index * BLOCK_LEN;
            let end = (start + BLOCK_LEN).min(input.len());
            let slice = if start < input.len() {
                &input[start..end]
            } else {
                &[]
            };
            let mut block = [0u8; BLOCK_LEN];
            block[..slice.len()].copy_from_slice(slice);
            let mut block_flags = flags;
            if block_index == 0 {
                block_flags |= CHUNK_START;
            }
            let is_last = block_index == blocks - 1;
            if is_last {
                block_flags |= CHUNK_END;
                return Output {
                    input_cv: cv,
                    block,
                    counter: chunk_counter,
                    block_len: slice.len() as u32,
                    flags: block_flags,
                };
            }
            let words = compress(&cv, &block, chunk_counter, BLOCK_LEN as u32, block_flags);
            cv = words[..8].try_into().expect("8 words");
        }
        unreachable!("at least one block")
    }

    fn subtree_output(input: &[u8], key: &[u32; 8], flags: u32, chunk_start: u64) -> Output {
        if input.len() <= CHUNK_LEN {
            return chunk_output(input, key, flags, chunk_start);
        }
        // Largest power-of-two chunk count strictly below the input, as in
        // the reference implementation's left_subtree_len.
        let left_len = input.len().div_ceil(2).next_power_of_two();
        let (left, right) = input.split_at(left_len);
        let left_cv = subtree_output(left, key, flags, chunk_start).chaining_value();
        let right_cv = subtree_output(
            right,
            key,
            flags,
            chunk_start + (left_len / CHUNK_LEN) as u64,
        )
        .chaining_value();
        let mut block = [0u8; BLOCK_LEN];
        for i in 0..8 {
            block[i * 4..i * 4 + 4].copy_from_slice(&left_cv[i].to_le_bytes());
            block[32 + i * 4..32 + i * 4 + 4].copy_from_slice(&right_cv[i].to_le_bytes());
        }
        Output {
            input_cv: *key,
            block,
            counter: 0,
            block_len: BLOCK_LEN as u32,
            flags: flags | PARENT,
        }
    }

    /// BLAKE3 hash of `input` under `flags` with the IV as key. Only used
    /// for the derive-key context step and cross-checked in tests.
    pub(super) fn hash_with_flags(input: &[u8], flags: u32) -> [u8; 32] {
        subtree_output(input, &IV, flags, 0).root_bytes()
    }

    /// `blake3.DeriveKey(out, string(context), key_material)` as Xray
    /// calls it, with a binary context.
    pub(super) fn derive_key(context: &[u8], key_material: &[u8]) -> [u8; 32] {
        let context_key = hash_with_flags(context, DERIVE_KEY_CONTEXT);
        use blake3::hazmat::HasherExt;
        *blake3::Hasher::new_from_context_key(&context_key)
            .update(key_material)
            .finalize()
            .as_bytes()
    }
}

// ---------------------------------------------------------------------------
// AES-256-CTR header/public-key masking (Xray `NewCTR`).
// ---------------------------------------------------------------------------

struct AesCtr {
    cipher: Aes256,
    counter: [u8; 16],
    keystream: [u8; 16],
    offset: usize,
}

impl AesCtr {
    /// Key is BLAKE3-derived with context `"VLESS"`; `iv` is the initial
    /// 128-bit big-endian counter, matching Go `cipher.NewCTR`.
    fn new(key_material: &[u8], iv: &[u8; 16]) -> Self {
        let key = blake3_derive::derive_key(b"VLESS", key_material);
        Self {
            cipher: Aes256::new(GenericArray::from_slice(&key)),
            counter: *iv,
            keystream: [0u8; 16],
            offset: 16,
        }
    }

    fn xor(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.offset == 16 {
                let mut block = GenericArray::clone_from_slice(&self.counter);
                self.cipher.encrypt_block(&mut block);
                self.keystream.copy_from_slice(&block);
                // Big-endian 128-bit increment, as in Go's CTR.
                for i in (0..16).rev() {
                    self.counter[i] = self.counter[i].wrapping_add(1);
                    if self.counter[i] != 0 {
                        break;
                    }
                }
                self.offset = 0;
            }
            *byte ^= self.keystream[self.offset];
            self.offset += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// AEAD with Xray nonce semantics: increment-before-use, explicit nonce does
// not advance the counter.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadKind {
    Aes256Gcm,
    ChaCha20Poly1305,
}

enum AeadCipher {
    Aes(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

struct AeadState {
    cipher: AeadCipher,
    nonce: [u8; 12],
}

impl AeadState {
    fn new(context: &[u8], key_material: &[u8], kind: AeadKind) -> Self {
        let key = blake3_derive::derive_key(context, key_material);
        let cipher = match kind {
            AeadKind::Aes256Gcm => AeadCipher::Aes(Box::new(
                Aes256Gcm::new_from_slice(&key).expect("32-byte key"),
            )),
            AeadKind::ChaCha20Poly1305 => AeadCipher::ChaCha(Box::new(
                ChaCha20Poly1305::new_from_slice(&key).expect("32-byte key"),
            )),
        };
        Self {
            cipher,
            nonce: [0u8; 12],
        }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        for i in (0..12).rev() {
            self.nonce[i] = self.nonce[i].wrapping_add(1);
            if self.nonce[i] != 0 {
                break;
            }
        }
        self.nonce
    }

    fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let nonce = self.next_nonce();
        self.seal_with_nonce(&nonce, plaintext, aad)
    }

    fn seal_with_nonce(&self, nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        match &self.cipher {
            AeadCipher::Aes(cipher) => cipher
                .encrypt(
                    AesNonce::from_slice(nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .expect("AEAD seal cannot fail for in-memory input"),
            AeadCipher::ChaCha(cipher) => cipher
                .encrypt(
                    ChaChaNonce::from_slice(nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .expect("AEAD seal cannot fail for in-memory input"),
        }
    }

    fn open(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.next_nonce();
        self.open_with_nonce(&nonce, ciphertext, aad)
    }

    fn open_with_nonce(&self, nonce: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let result = match &self.cipher {
            AeadCipher::Aes(cipher) => cipher.decrypt(
                AesNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            ),
            AeadCipher::ChaCha(cipher) => cipher.decrypt(
                ChaChaNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            ),
        };
        result.map_err(|_| anyhow::anyhow!("VLESS encryption AEAD authentication failed"))
    }

    fn nonce_is_max(&self) -> bool {
        self.nonce == [0xffu8; 12]
    }
}

fn seal_length(aead: &mut AeadState, length: usize) -> Vec<u8> {
    aead.seal(&(length as u16).to_be_bytes(), &[])
}

fn open_length(aead: &mut AeadState, sealed: &[u8]) -> Result<usize> {
    let plain = aead.open(sealed, &[])?;
    ensure!(plain.len() == 2, "invalid VLESS encryption length");
    Ok(usize::from(u16::from_be_bytes([plain[0], plain[1]])))
}

/// X25519 agreement with contributory check (Go `ecdh` rejects low-order
/// peer keys; dalek reports them via `was_contributory`).
fn x25519_agree(secret: &X25519Secret, peer_public: &[u8]) -> Result<[u8; 32]> {
    ensure!(peer_public.len() == X25519_LEN, "invalid X25519 public key");
    let mut peer = [0u8; 32];
    peer.copy_from_slice(peer_public);
    let shared = secret.diffie_hellman(&X25519PublicKey::from(peer));
    ensure!(
        shared.was_contributory(),
        "non-contributory X25519 peer public key"
    );
    Ok(shared.to_bytes())
}

fn mlkem_encapsulate(ek: &EncapsulationKey<MlKem768>) -> Result<([u8; 32], Vec<u8>)> {
    // `encapsulate_with_rng` is exactly `encapsulate_deterministic` over a
    // fresh random 32-byte `m`; generating `m` from the OS RNG here keeps
    // the failure path explicit instead of panicking inside an RNG shim.
    let m = random_bytes::<32>()?;
    let (ciphertext, shared) = ek.encapsulate_deterministic(&m.into());
    let shared: [u8; 32] = shared
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid ML-KEM-768 shared key"))?;
    Ok((shared, ciphertext.as_slice().to_vec()))
}

fn mlkem_decapsulate(dk: &DecapsulationKey<MlKem768>, ciphertext: &[u8]) -> Result<[u8; 32]> {
    ensure!(
        ciphertext.len() == MLKEM_CT_LEN,
        "invalid ML-KEM-768 ciphertext length"
    );
    let ciphertext: ml_kem::Ciphertext<MlKem768> = ciphertext
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid ML-KEM-768 ciphertext"))?;
    dk.decapsulate(&ciphertext)
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid ML-KEM-768 shared key"))
}

fn mlkem_encapsulation_key(bytes: &[u8]) -> Result<EncapsulationKey<MlKem768>> {
    ensure!(
        bytes.len() == MLKEM_EK_LEN,
        "invalid ML-KEM-768 encapsulation key length"
    );
    let key: ml_kem::Key<EncapsulationKey<MlKem768>> = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid ML-KEM-768 encapsulation key"))?;
    EncapsulationKey::<MlKem768>::new(&key)
        .map_err(|_| anyhow::anyhow!("invalid ML-KEM-768 encapsulation key"))
}

// ---------------------------------------------------------------------------
// Record layer stream.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadStage {
    /// Client 0-RTT: 16-byte server random precedes the first record.
    ServerRandom,
    /// Client 1-RTT: authenticated server padding ciphertext to consume.
    PeerPadding,
    Header,
    Body,
}

/// Header-masking state for Vision direct copy under `random` mode: the
/// inner TLS records' 5-byte headers stay masked by the CTR stream.
#[derive(Default)]
struct DirectMask {
    header: [u8; 5],
    header_len: usize,
    skip: usize,
}

impl DirectMask {
    /// Transforms `data` in place (masking and unmasking are the same XOR
    /// for headers; bodies pass through). For unmasking, the length is
    /// read from the unmasked header; for masking, from the plain header.
    fn apply(&mut self, ctr: &mut AesCtr, data: &mut [u8], unmask: bool) {
        let mut offset = 0;
        while offset < data.len() {
            if self.skip > 0 {
                let take = self.skip.min(data.len() - offset);
                self.skip -= take;
                offset += take;
                continue;
            }
            let need = 5 - self.header_len;
            let take = need.min(data.len() - offset);
            if unmask {
                ctr.xor(&mut data[offset..offset + take]);
                self.header[self.header_len..self.header_len + take]
                    .copy_from_slice(&data[offset..offset + take]);
            } else {
                self.header[self.header_len..self.header_len + take]
                    .copy_from_slice(&data[offset..offset + take]);
                ctr.xor(&mut data[offset..offset + take]);
            }
            self.header_len += take;
            offset += take;
            if self.header_len == 5 {
                self.skip = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                self.header_len = 0;
            }
        }
    }
}

pub struct VlessEncryptionStream<S> {
    inner: S,
    mode: XorMode,
    united_key: Vec<u8>,
    kind: AeadKind,
    write_aead: AeadState,
    read_aead: Option<AeadState>,
    write_ctr: Option<AesCtr>,
    read_ctr: Option<AesCtr>,
    /// Bytes to emit before the first record (0-RTT client hello / server
    /// random). Never header-masked.
    pre_write: Option<Vec<u8>>,
    read_stage: ReadStage,
    peer_padding_len: usize,
    raw_buf: Vec<u8>,
    raw_filled: usize,
    header: [u8; 5],
    plain_buf: Vec<u8>,
    plain_pos: usize,
    write_pending: Vec<u8>,
    write_pending_pos: usize,
    vision: Option<Arc<VisionControl>>,
    direct_read_mask: DirectMask,
    direct_write_mask: DirectMask,
    /// Client 0-RTT ticket in use, so a rejected resumption invalidates
    /// the cached session.
    resumption: Option<ResumptionGuard>,
    poisoned: bool,
}

struct ResumptionGuard {
    cache: Arc<Mutex<Option<CachedSession>>>,
    ticket: [u8; TICKET_LEN],
    /// Set once the first server record authenticates.
    confirmed: bool,
}

#[derive(Clone)]
struct CachedSession {
    pfs_key: Vec<u8>,
    ticket: [u8; TICKET_LEN],
    expires: Instant,
}

impl Drop for CachedSession {
    fn drop(&mut self) {
        self.pfs_key.fill(0);
        std::hint::black_box(&self.pfs_key);
    }
}

impl<S> std::fmt::Debug for VlessEncryptionStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessEncryptionStream")
            .field("mode", &self.mode)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl<S> VlessEncryptionStream<S> {
    fn invalidate_resumption(&mut self) {
        if let Some(guard) = &self.resumption
            && !guard.confirmed
        {
            let mut cache = lock_unpoisoned(&guard.cache);
            if cache
                .as_ref()
                .is_some_and(|cached| cached.ticket == guard.ticket)
            {
                *cache = None;
            }
        }
    }

    fn confirm_resumption(&mut self) {
        if let Some(guard) = &mut self.resumption {
            guard.confirmed = true;
        }
    }

    fn read_direct(&self) -> bool {
        self.vision
            .as_ref()
            .is_some_and(|vision| vision.read_direct())
    }

    fn write_direct(&self) -> bool {
        self.vision
            .as_ref()
            .is_some_and(|vision| vision.write_direct())
    }
}

impl<S> Drop for VlessEncryptionStream<S> {
    fn drop(&mut self) {
        self.united_key.fill(0);
        std::hint::black_box(&self.united_key);
    }
}

fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

impl<S> AsyncRead for VlessEncryptionStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.poisoned {
            return Poll::Ready(Err(invalid_data("VLESS encryption stream failed")));
        }
        loop {
            if self.plain_pos < self.plain_buf.len() {
                let take = (self.plain_buf.len() - self.plain_pos).min(buf.remaining());
                buf.put_slice(&self.plain_buf[self.plain_pos..self.plain_pos + take]);
                self.plain_pos += take;
                if self.plain_pos == self.plain_buf.len() {
                    self.plain_buf.clear();
                    self.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.read_direct() && self.read_stage == ReadStage::Header && self.raw_filled == 0 {
                // Vision direct: raw inner records, still header-masked
                // under `random`.
                let start = buf.filled().len();
                match Pin::new(&mut self.inner).poll_read(cx, buf) {
                    Poll::Ready(Ok(())) => {
                        if self.mode.masks_headers() {
                            let mut ctr = self
                                .read_ctr
                                .take()
                                .expect("random mode read CTR initialized");
                            let filled = buf.filled_mut();
                            self.direct_read_mask
                                .apply(&mut ctr, &mut filled[start..], true);
                            self.read_ctr = Some(ctr);
                        }
                        return Poll::Ready(Ok(()));
                    }
                    other => return other,
                }
            }
            // Determine how many raw bytes the current stage needs.
            let target = match self.read_stage {
                ReadStage::ServerRandom => IV_LEN,
                ReadStage::PeerPadding => self.peer_padding_len,
                ReadStage::Header => 5,
                ReadStage::Body => {
                    usize::from(u16::from_be_bytes([self.header[3], self.header[4]]))
                }
            };
            if self.raw_buf.len() < target {
                self.raw_buf.resize(target, 0);
            }
            while self.raw_filled < target {
                let filled_before = self.raw_filled;
                let poll = {
                    let Self { inner, raw_buf, .. } = &mut *self;
                    let mut read_buf = ReadBuf::new(&mut raw_buf[filled_before..target]);
                    let poll = Pin::new(inner).poll_read(cx, &mut read_buf);
                    let read = read_buf.filled().len();
                    (poll, read)
                };
                let (poll, read_len) = poll;
                match poll {
                    Poll::Ready(Ok(())) => {
                        let read = read_len;
                        if read == 0 {
                            if self.read_stage == ReadStage::Header && self.raw_filled == 0 {
                                // Clean EOF at a record boundary.
                                self.invalidate_resumption();
                                return Poll::Ready(Ok(()));
                            }
                            self.poisoned = true;
                            self.invalidate_resumption();
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated VLESS encryption record",
                            )));
                        }
                        if self.read_stage == ReadStage::Header && self.mode.masks_headers() {
                            let (start, end) = (self.raw_filled, self.raw_filled + read);
                            let mut ctr = self
                                .read_ctr
                                .take()
                                .expect("random mode read CTR initialized");
                            ctr.xor(&mut self.raw_buf[start..end]);
                            self.read_ctr = Some(ctr);
                        }
                        self.raw_filled += read;
                    }
                    Poll::Ready(Err(error)) => {
                        self.poisoned = true;
                        self.invalidate_resumption();
                        return Poll::Ready(Err(error));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            // Stage complete.
            let stage = self.read_stage;
            self.raw_filled = 0;
            match stage {
                ReadStage::ServerRandom => {
                    let server_random: [u8; IV_LEN] = self.raw_buf[..IV_LEN]
                        .try_into()
                        .expect("16-byte server random");
                    self.read_aead =
                        Some(AeadState::new(&server_random, &self.united_key, self.kind));
                    if self.mode.masks_headers() {
                        self.read_ctr = Some(AesCtr::new(&self.united_key, &server_random));
                    }
                    self.read_stage = ReadStage::Header;
                }
                ReadStage::PeerPadding => {
                    let ciphertext = self.raw_buf[..target].to_vec();
                    let aead = self
                        .read_aead
                        .as_mut()
                        .expect("read AEAD initialized before padding");
                    if aead.open(&ciphertext, &[]).is_err() {
                        self.poisoned = true;
                        return Poll::Ready(Err(invalid_data(
                            "VLESS encryption server padding authentication failed",
                        )));
                    }
                    self.read_stage = ReadStage::Header;
                }
                ReadStage::Header => {
                    let header: [u8; 5] = self.raw_buf[..5].try_into().expect("header");
                    self.header = header;
                    let length = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                    if self.header[..3] != [0x17, 0x03, 0x03]
                        || !(AEAD_TAG_LEN + 1..=MAX_RECORD_CIPHERTEXT).contains(&length)
                    {
                        self.poisoned = true;
                        self.invalidate_resumption();
                        return Poll::Ready(Err(invalid_data(
                            "invalid VLESS encryption record header",
                        )));
                    }
                    self.read_stage = ReadStage::Body;
                }
                ReadStage::Body => {
                    let ciphertext = self.raw_buf[..target].to_vec();
                    let header = self.header;
                    let rekey = self
                        .read_aead
                        .as_ref()
                        .expect("read AEAD initialized")
                        .nonce_is_max();
                    let opened = self
                        .read_aead
                        .as_mut()
                        .expect("read AEAD initialized")
                        .open(&ciphertext, &header);
                    match opened {
                        Ok(plain) => {
                            if rekey {
                                let mut context = header.to_vec();
                                context.extend_from_slice(&ciphertext);
                                self.read_aead =
                                    Some(AeadState::new(&context, &self.united_key, self.kind));
                            }
                            self.confirm_resumption();
                            self.plain_buf = plain;
                            self.plain_pos = 0;
                            self.read_stage = ReadStage::Header;
                        }
                        Err(_) => {
                            self.poisoned = true;
                            self.invalidate_resumption();
                            return Poll::Ready(Err(invalid_data(
                                "VLESS encryption record authentication failed",
                            )));
                        }
                    }
                }
            }
        }
    }
}

impl<S> AsyncWrite for VlessEncryptionStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.poisoned {
            return Poll::Ready(Err(invalid_data("VLESS encryption stream failed")));
        }
        // Flush any pending record first; never queue unboundedly.
        match self.as_mut().poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        }
        if self.write_direct() && self.pre_write.is_none() {
            if self.mode.masks_headers() {
                let mut masked = buf.to_vec();
                let mut ctr = self
                    .write_ctr
                    .take()
                    .expect("random mode write CTR initialized");
                self.direct_write_mask.apply(&mut ctr, &mut masked, false);
                self.write_ctr = Some(ctr);
                self.write_pending = masked;
                self.write_pending_pos = 0;
                let _ = self.as_mut().poll_flush_pending(cx);
                return Poll::Ready(Ok(buf.len()));
            }
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        let take = buf.len().min(MAX_RECORD_PLAINTEXT);
        let mut header = [0x17, 0x03, 0x03, 0, 0];
        let ciphertext_len = take + AEAD_TAG_LEN;
        header[3..5].copy_from_slice(&(ciphertext_len as u16).to_be_bytes());
        let rekey = self.write_aead.nonce_is_max();
        let ciphertext = self.write_aead.seal(&buf[..take], &header);
        if rekey {
            let mut context = header.to_vec();
            context.extend_from_slice(&ciphertext);
            self.write_aead = AeadState::new(&context, &self.united_key, self.kind);
        }
        let mut record =
            Vec::with_capacity(self.pre_write.as_ref().map_or(0, Vec::len) + 5 + ciphertext.len());
        if let Some(pre_write) = self.pre_write.take() {
            record.extend_from_slice(&pre_write);
        }
        let header_offset = record.len();
        record.extend_from_slice(&header);
        if self.mode.masks_headers() {
            let ctr = self
                .write_ctr
                .as_mut()
                .expect("random mode write CTR initialized");
            ctr.xor(&mut record[header_offset..header_offset + 5]);
        }
        record.extend_from_slice(&ciphertext);
        self.write_pending = record;
        self.write_pending_pos = 0;
        let _ = self.as_mut().poll_flush_pending(cx);
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl<S> VlessEncryptionStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_flush_pending(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        while self.write_pending_pos < self.write_pending.len() {
            let pos = self.write_pending_pos;
            let poll = {
                let Self {
                    inner,
                    write_pending,
                    ..
                } = &mut *self;
                Pin::new(inner).poll_write(cx, &write_pending[pos..])
            };
            match poll {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write VLESS encryption record",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    self.write_pending_pos += written;
                }
                Poll::Ready(Err(error)) => {
                    self.poisoned = true;
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_pending.clear();
        self.write_pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

/// Writes `data` in padding fragments with gaps, as Xray does: the first
/// fragment length already includes the handshake prefix.
async fn write_fragmented<S>(
    stream: &mut S,
    mut data: &[u8],
    lens: &[usize],
    gaps: &[Duration],
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    for (index, &length) in lens.iter().enumerate() {
        if length > 0 {
            let take = length.min(data.len());
            stream
                .write_all(&data[..take])
                .await
                .context("write VLESS encryption handshake")?;
            stream
                .flush()
                .await
                .context("flush VLESS encryption handshake")?;
            data = &data[take..];
        }
        if let Some(gap) = gaps.get(index)
            && !gap.is_zero()
        {
            tokio::time::sleep(*gap).await;
        }
    }
    if !data.is_empty() {
        stream
            .write_all(data)
            .await
            .context("write VLESS encryption handshake")?;
        stream
            .flush()
            .await
            .context("flush VLESS encryption handshake")?;
    }
    Ok(())
}

/// Locks without propagating poison: a panic while holding one of these
/// small state locks must not wedge every later handshake.
fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Server.
// ---------------------------------------------------------------------------

enum ServerKey {
    X25519 {
        secret: X25519Secret,
        public: Vec<u8>,
    },
    MlKem768 {
        decapsulation: Box<DecapsulationKey<MlKem768>>,
        public: Vec<u8>,
    },
}

impl ServerKey {
    fn public_bytes(&self) -> &[u8] {
        match self {
            Self::X25519 { public, .. } => public,
            Self::MlKem768 { public, .. } => public,
        }
    }
    fn relay_len(&self) -> usize {
        match self {
            Self::X25519 { .. } => X25519_LEN,
            Self::MlKem768 { .. } => MLKEM_CT_LEN,
        }
    }
    fn decapsulate(&self, relay: &[u8]) -> Result<[u8; 32]> {
        match self {
            Self::X25519 { secret, .. } => {
                // Xray rejects a peer public key with the top bit set so an
                // observer cannot flip even that bit undetected.
                ensure!(
                    relay.len() == X25519_LEN && relay[X25519_LEN - 1] <= 127,
                    "invalid X25519 NFS public key"
                );
                x25519_agree(secret, relay)
            }
            Self::MlKem768 { decapsulation, .. } => mlkem_decapsulate(decapsulation, relay),
        }
    }
}

struct ServerSession {
    pfs_key: Vec<u8>,
    nfs_keys: HashSet<[u8; 32]>,
    expires: Instant,
}

impl Drop for ServerSession {
    fn drop(&mut self) {
        self.pfs_key.fill(0);
        std::hint::black_box(&self.pfs_key);
    }
}

/// Server side of VLESS Encryption, parsed from a `decryption` string.
/// Holds 0-RTT session tickets; share one instance across connections.
pub struct VlessEncryptionServer {
    keys: Vec<ServerKey>,
    hash32s: Vec<[u8; 32]>,
    relays_len: usize,
    mode: XorMode,
    seconds_from: i64,
    seconds_to: i64,
    padding: PaddingConfig,
    sessions: Mutex<HashMap<[u8; TICKET_LEN], ServerSession>>,
}

impl std::fmt::Debug for VlessEncryptionServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessEncryptionServer")
            .field("mode", &self.mode)
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl VlessEncryptionServer {
    /// Parses a `decryption` string; `Ok(None)` for empty/`none`.
    pub fn parse(decryption: &str) -> Result<Option<Arc<Self>>> {
        let Some(parsed) = parse_config(decryption, true)? else {
            return Ok(None);
        };
        let mut keys = Vec::with_capacity(parsed.keys.len());
        let mut hash32s = Vec::with_capacity(parsed.keys.len());
        let mut relays_len = 0usize;
        for key in &parsed.keys {
            let server_key = if key.len() == X25519_LEN {
                let mut secret_bytes = [0u8; 32];
                secret_bytes.copy_from_slice(key);
                let secret = X25519Secret::from(secret_bytes);
                let public = X25519PublicKey::from(&secret).to_bytes().to_vec();
                ServerKey::X25519 { secret, public }
            } else {
                let seed: [u8; 64] = key
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid ML-KEM-768 seed"))?;
                let decapsulation = DecapsulationKey::<MlKem768>::from_seed(seed.into());
                let public = decapsulation
                    .encapsulation_key()
                    .to_bytes()
                    .as_slice()
                    .to_vec();
                ServerKey::MlKem768 {
                    decapsulation: Box::new(decapsulation),
                    public,
                }
            };
            relays_len += server_key.relay_len() + HASH32_LEN;
            hash32s.push(*blake3::hash(server_key.public_bytes()).as_bytes());
            keys.push(server_key);
        }
        relays_len -= HASH32_LEN;
        Ok(Some(Arc::new(Self {
            keys,
            hash32s,
            relays_len,
            mode: parsed.mode,
            seconds_from: parsed.seconds_from,
            seconds_to: parsed.seconds_to,
            padding: parsed.padding,
            sessions: Mutex::new(HashMap::new()),
        })))
    }

    fn ticket_seconds(&self) -> Result<i64> {
        if self.seconds_to == 0 {
            // Xray: secondsFrom * RandBetween(50, 100) / 100.
            Ok(self.seconds_from * rand_between(50, 100)? / 100)
        } else {
            rand_between(self.seconds_from, self.seconds_to)
        }
    }

    fn store_session(&self, ticket: [u8; TICKET_LEN], pfs_key: Vec<u8>, seconds: i64) {
        let mut sessions = lock_unpoisoned(&self.sessions);
        let now = Instant::now();
        // Only scan for expired entries when the table is full:
        // the retain was O(table) on every handshake, so a filled
        // table made each new handshake pay a full-table scan.
        // Expired entries below the cap are reaped on resumption
        // lookup or when the table next fills.
        if sessions.len() >= MAX_SESSIONS {
            sessions.retain(|_, session| session.expires > now);
        }
        if sessions.len() >= MAX_SESSIONS {
            // Full of unexpired tickets: do not evict an existing
            // ticket to store this one. Storing happens before
            // user authentication (anyone with the server public
            // key can complete this handshake), so evict-oldest
            // let an unauthenticated flood flush every legitimate
            // 0-RTT ticket. The new client simply gets no usable
            // ticket and falls back to a full handshake on
            // resumption, exactly as if its ticket had expired.
            return;
        }
        sessions.insert(
            ticket,
            ServerSession {
                pfs_key,
                nfs_keys: HashSet::new(),
                // Retain past the advertised ticket lifetime (Xray's
                // minute-bucket cleanup does the same) so a client
                // resuming near expiry does not race the server clock.
                expires: now
                    + Duration::from_secs(
                        (self.seconds_from.max(self.seconds_to).max(seconds) + 120) as u64,
                    ),
            },
        );
    }

    /// Runs the server handshake over an established transport stream
    /// (after TLS/Reality/transport, before the VLESS header).
    pub async fn accept<S>(
        &self,
        stream: S,
        vision: Option<Arc<VisionControl>>,
    ) -> Result<VlessEncryptionStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let timeout = self.padding.handshake_timeout(SERVER_HANDSHAKE_TIMEOUT);
        tokio::time::timeout(timeout, self.accept_inner(stream, vision))
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "VLESS encryption handshake timed out after {timeout:?} \
                     (padding gaps up to {}ms are included)",
                    self.padding.total_max_gap_ms
                )
            })?
    }

    async fn accept_inner<S>(
        &self,
        mut stream: S,
        vision: Option<Arc<VisionControl>>,
    ) -> Result<VlessEncryptionStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut iv_and_relays = vec![0u8; IV_LEN + self.relays_len];
        stream
            .read_exact(&mut iv_and_relays)
            .await
            .context("read VLESS encryption client hello")?;
        let iv: [u8; IV_LEN] = iv_and_relays[..IV_LEN].try_into().expect("IV length");
        let mut relays = &mut iv_and_relays[IV_LEN..];
        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<AesCtr> = None;
        for (index, key) in self.keys.iter().enumerate() {
            if let Some(ctr) = &mut last_ctr {
                ctr.xor(&mut relays[..HASH32_LEN]);
            }
            let relay_len = key.relay_len();
            if self.mode.masks_public_keys() {
                AesCtr::new(key.public_bytes(), &iv).xor(&mut relays[..relay_len]);
            }
            nfs_key = key.decapsulate(&relays[..relay_len])?;
            if index == self.keys.len() - 1 {
                break;
            }
            relays = &mut relays[relay_len..];
            let mut ctr = AesCtr::new(&nfs_key, &iv);
            ctr.xor(&mut relays[..HASH32_LEN]);
            ensure!(
                constant_time_eq(&relays[..HASH32_LEN], &self.hash32s[index + 1]),
                "unexpected VLESS encryption relay hash"
            );
            last_ctr = Some(ctr);
            relays = &mut relays[HASH32_LEN..];
        }

        // Detect the client's AEAD choice from the sealed length, as Xray
        // does: try AES-256-GCM, then ChaCha20-Poly1305.
        let mut encrypted_length = [0u8; LENGTH_SEALED_LEN];
        stream
            .read_exact(&mut encrypted_length)
            .await
            .context("read VLESS encryption length")?;
        let (kind, mut nfs_aead, length) = {
            let mut aes = AeadState::new(&iv, &nfs_key, AeadKind::Aes256Gcm);
            match open_length(&mut aes, &encrypted_length) {
                Ok(length) => (AeadKind::Aes256Gcm, aes, length),
                Err(_) => {
                    let mut chacha = AeadState::new(&iv, &nfs_key, AeadKind::ChaCha20Poly1305);
                    let length = open_length(&mut chacha, &encrypted_length)
                        .context("VLESS encryption handshake authentication failed")?;
                    (AeadKind::ChaCha20Poly1305, chacha, length)
                }
            }
        };

        if length == TICKET_LEN + AEAD_TAG_LEN {
            return self
                .accept_resumption(stream, vision, iv, nfs_key, kind, &mut nfs_aead)
                .await;
        }
        ensure!(
            length == CLIENT_PFS_SEALED_LEN,
            "invalid VLESS encryption client PFS material length {length}"
        );
        let mut encrypted_pfs = vec![0u8; length];
        stream
            .read_exact(&mut encrypted_pfs)
            .await
            .context("read VLESS encryption client PFS material")?;
        let client_pfs = nfs_aead.open(&encrypted_pfs, &[])?;
        ensure!(
            client_pfs.len() == CLIENT_PFS_LEN,
            "invalid VLESS encryption client PFS material length {}",
            client_pfs.len()
        );
        let client_ek = mlkem_encapsulation_key(&client_pfs[..MLKEM_EK_LEN])?;
        let (mlkem_shared, mlkem_ciphertext) = mlkem_encapsulate(&client_ek)?;
        let server_secret = X25519Secret::from(random_bytes::<32>()?);
        let server_public = X25519PublicKey::from(&server_secret).to_bytes();
        let x25519_shared =
            x25519_agree(&server_secret, &client_pfs[MLKEM_EK_LEN..CLIENT_PFS_LEN])?;
        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(&mlkem_shared);
        pfs_key.extend_from_slice(&x25519_shared);
        let mut server_pfs = mlkem_ciphertext;
        server_pfs.extend_from_slice(&server_public);
        debug_assert_eq!(server_pfs.len(), SERVER_PFS_LEN);
        let mut united_key = pfs_key.clone();
        united_key.extend_from_slice(&nfs_key);
        let mut write_aead = AeadState::new(&server_pfs, &united_key, kind);
        let read_aead = AeadState::new(&client_pfs[..CLIENT_PFS_LEN], &united_key, kind);

        let mut ticket = random_bytes::<TICKET_LEN>()?;
        let seconds = self.ticket_seconds()?;
        ticket[..2].copy_from_slice(&(seconds as u16).to_be_bytes());
        if seconds > 0 {
            self.store_session(ticket, pfs_key, seconds);
        }

        let (padding_total, mut padding_lens, padding_gaps) = self.padding.create()?;
        ensure!(
            padding_total >= 35,
            "VLESS encryption server padding too short"
        );
        let mut server_hello = Vec::with_capacity(
            SERVER_PFS_LEN + AEAD_TAG_LEN + TICKET_LEN + AEAD_TAG_LEN + padding_total,
        );
        server_hello.extend_from_slice(&nfs_aead.seal_with_nonce(&[0xffu8; 12], &server_pfs, &[]));
        server_hello.extend_from_slice(&write_aead.seal(&ticket, &[]));
        server_hello.extend_from_slice(&seal_length(&mut write_aead, padding_total - 18));
        let padding_plain = vec![0u8; padding_total - 18 - AEAD_TAG_LEN];
        server_hello.extend_from_slice(&write_aead.seal(&padding_plain, &[]));
        padding_lens[0] += SERVER_PFS_LEN + AEAD_TAG_LEN + TICKET_LEN + AEAD_TAG_LEN;
        write_fragmented(&mut stream, &server_hello, &padding_lens, &padding_gaps).await?;

        // Client padding, authenticated under the NFS AEAD (nonces 3, 4).
        let mut encrypted_padding_length = [0u8; LENGTH_SEALED_LEN];
        stream
            .read_exact(&mut encrypted_padding_length)
            .await
            .context("read VLESS encryption client padding length")?;
        let client_padding_len = open_length(&mut nfs_aead, &encrypted_padding_length)?;
        ensure!(
            (AEAD_TAG_LEN + 1..=65535).contains(&client_padding_len),
            "invalid VLESS encryption client padding length"
        );
        let mut encrypted_padding = vec![0u8; client_padding_len];
        stream
            .read_exact(&mut encrypted_padding)
            .await
            .context("read VLESS encryption client padding")?;
        nfs_aead.open(&encrypted_padding, &[])?;

        let (write_ctr, read_ctr) = if self.mode.masks_headers() {
            (
                Some(AesCtr::new(&united_key, &ticket)),
                Some(AesCtr::new(&united_key, &iv)),
            )
        } else {
            (None, None)
        };
        Ok(VlessEncryptionStream {
            inner: stream,
            mode: self.mode,
            united_key,
            kind,
            write_aead,
            read_aead: Some(read_aead),
            write_ctr,
            read_ctr,
            pre_write: None,
            read_stage: ReadStage::Header,
            peer_padding_len: 0,
            raw_buf: Vec::new(),
            raw_filled: 0,
            header: [0u8; 5],
            plain_buf: Vec::new(),
            plain_pos: 0,
            write_pending: Vec::new(),
            write_pending_pos: 0,
            vision,
            direct_read_mask: DirectMask::default(),
            direct_write_mask: DirectMask::default(),
            resumption: None,
            poisoned: false,
        })
    }

    async fn accept_resumption<S>(
        &self,
        mut stream: S,
        vision: Option<Arc<VisionControl>>,
        iv: [u8; IV_LEN],
        nfs_key: [u8; 32],
        kind: AeadKind,
        nfs_aead: &mut AeadState,
    ) -> Result<VlessEncryptionStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        ensure!(
            self.seconds_from > 0 || self.seconds_to > 0,
            "VLESS encryption 0-RTT is not allowed"
        );
        let mut encrypted_ticket = vec![0u8; TICKET_LEN + AEAD_TAG_LEN];
        stream
            .read_exact(&mut encrypted_ticket)
            .await
            .context("read VLESS encryption ticket")?;
        let ticket_plain = nfs_aead.open(&encrypted_ticket, &[])?;
        ensure!(
            ticket_plain.len() == TICKET_LEN,
            "invalid VLESS encryption ticket"
        );
        let ticket: [u8; TICKET_LEN] = ticket_plain
            .as_slice()
            .try_into()
            .expect("ticket length checked");
        let pfs_key = {
            let mut sessions = lock_unpoisoned(&self.sessions);
            let now = Instant::now();
            match sessions.get_mut(&ticket) {
                Some(session)
                    if session.expires > now
                        && session.nfs_keys.len() < MAX_RESUMPTIONS_PER_SESSION =>
                {
                    ensure!(
                        session.nfs_keys.insert(nfs_key),
                        "VLESS encryption 0-RTT replay detected"
                    );
                    Some(session.pfs_key.clone())
                }
                _ => {
                    sessions.remove(&ticket);
                    None
                }
            }
        };
        let Some(pfs_key) = pfs_key else {
            // Expired/unknown ticket: send random-looking noise so the
            // client abandons the cached session and re-handshakes,
            // instead of silently accepting stale 0-RTT state.
            let noise_len = usize::try_from(rand_between(1279, 2279)?).context("noise length")?;
            let mut noise = vec![0u8; noise_len];
            getrandom::fill(&mut noise).context("generate VLESS encryption noise")?;
            // Make sure neither the first bytes nor the bytes where the
            // client expects a record header (after a 16-byte random)
            // parse as a valid header.
            noise[0] = 0;
            if noise.len() > IV_LEN {
                noise[IV_LEN] = 0;
            }
            let _ = stream.write_all(&noise).await;
            let _ = stream.flush().await;
            bail!("VLESS encryption ticket expired")
        };
        let mut united_key = pfs_key;
        united_key.extend_from_slice(&nfs_key);
        let server_random = random_bytes::<IV_LEN>()?;
        let write_aead = AeadState::new(&server_random, &united_key, kind);
        let read_aead = AeadState::new(&encrypted_ticket, &united_key, kind);
        let (write_ctr, read_ctr) = if self.mode.masks_headers() {
            (
                Some(AesCtr::new(&united_key, &server_random)),
                Some(AesCtr::new(&united_key, &iv)),
            )
        } else {
            (None, None)
        };
        Ok(VlessEncryptionStream {
            inner: stream,
            mode: self.mode,
            united_key,
            kind,
            write_aead,
            read_aead: Some(read_aead),
            write_ctr,
            read_ctr,
            pre_write: Some(server_random.to_vec()),
            read_stage: ReadStage::Header,
            peer_padding_len: 0,
            raw_buf: Vec::new(),
            raw_filled: 0,
            header: [0u8; 5],
            plain_buf: Vec::new(),
            plain_pos: 0,
            write_pending: Vec::new(),
            write_pending_pos: 0,
            vision,
            direct_read_mask: DirectMask::default(),
            direct_write_mask: DirectMask::default(),
            resumption: None,
            poisoned: false,
        })
    }
}

// ---------------------------------------------------------------------------
// Client (used by tests and available for outbound wiring).
// ---------------------------------------------------------------------------

enum ClientKey {
    X25519 {
        public: Vec<u8>,
    },
    MlKem768 {
        encapsulation: Box<EncapsulationKey<MlKem768>>,
        public: Vec<u8>,
    },
}

impl ClientKey {
    fn public_bytes(&self) -> &[u8] {
        match self {
            Self::X25519 { public } => public,
            Self::MlKem768 { public, .. } => public,
        }
    }
    fn relay_len(&self) -> usize {
        match self {
            Self::X25519 { .. } => X25519_LEN,
            Self::MlKem768 { .. } => MLKEM_CT_LEN,
        }
    }
}

/// Client side of VLESS Encryption, parsed from an `encryption` string.
/// Retains at most one 0-RTT session in memory.
pub struct VlessEncryptionClient {
    keys: Vec<ClientKey>,
    hash32s: Vec<[u8; 32]>,
    relays_len: usize,
    mode: XorMode,
    zero_rtt: bool,
    padding: PaddingConfig,
    kind: AeadKind,
    cache: Arc<Mutex<Option<CachedSession>>>,
}

impl std::fmt::Debug for VlessEncryptionClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessEncryptionClient")
            .field("mode", &self.mode)
            .field("keys", &self.keys.len())
            .field("zero_rtt", &self.zero_rtt)
            .finish_non_exhaustive()
    }
}

impl VlessEncryptionClient {
    /// Parses an `encryption` string; `Ok(None)` for empty/`none`.
    /// AES-256-GCM is used when the CPU supports it, matching Xray;
    /// otherwise ChaCha20-Poly1305. The server detects either.
    pub fn parse(encryption: &str) -> Result<Option<Arc<Self>>> {
        Self::parse_with_aead(encryption, default_client_aead())
    }

    pub fn parse_with_aead(encryption: &str, kind: AeadKind) -> Result<Option<Arc<Self>>> {
        let Some(parsed) = parse_config(encryption, false)? else {
            return Ok(None);
        };
        let mut keys = Vec::with_capacity(parsed.keys.len());
        let mut hash32s = Vec::with_capacity(parsed.keys.len());
        let mut relays_len = 0usize;
        for key in &parsed.keys {
            let client_key = if key.len() == X25519_LEN {
                ensure!(
                    key[X25519_LEN - 1] <= 127,
                    "invalid X25519 VLESS encryption public key"
                );
                ClientKey::X25519 {
                    public: key.clone(),
                }
            } else {
                ClientKey::MlKem768 {
                    encapsulation: Box::new(mlkem_encapsulation_key(key)?),
                    public: key.clone(),
                }
            };
            relays_len += client_key.relay_len() + HASH32_LEN;
            hash32s.push(*blake3::hash(client_key.public_bytes()).as_bytes());
            keys.push(client_key);
        }
        relays_len -= HASH32_LEN;
        Ok(Some(Arc::new(Self {
            keys,
            hash32s,
            relays_len,
            mode: parsed.mode,
            zero_rtt: parsed.seconds_from > 0,
            padding: parsed.padding,
            kind,
            cache: Arc::new(Mutex::new(None)),
        })))
    }

    pub fn clear_cached_session(&self) {
        *lock_unpoisoned(&self.cache) = None;
    }

    /// Runs the client handshake. For a resumed 0-RTT connection the
    /// client hello is emitted as a prefix of the first write, exactly
    /// like Xray; callers must write before expecting a response.
    pub async fn connect<S>(
        &self,
        stream: S,
        vision: Option<Arc<VisionControl>>,
    ) -> Result<VlessEncryptionStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let timeout = self.padding.handshake_timeout(HANDSHAKE_TIMEOUT);
        tokio::time::timeout(timeout, self.connect_inner(stream, vision))
            .await
            .map_err(|_| anyhow::anyhow!("VLESS encryption handshake timed out"))?
    }

    async fn connect_inner<S>(
        &self,
        mut stream: S,
        vision: Option<Arc<VisionControl>>,
    ) -> Result<VlessEncryptionStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let iv = random_bytes::<IV_LEN>()?;
        let mut relays = vec![0u8; self.relays_len];
        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<AesCtr> = None;
        let mut offset = 0usize;
        for (index, key) in self.keys.iter().enumerate() {
            let relay_len = key.relay_len();
            match key {
                ClientKey::X25519 { public } => {
                    let secret = X25519Secret::from(random_bytes::<32>()?);
                    let public_key = X25519PublicKey::from(&secret).to_bytes();
                    relays[offset..offset + X25519_LEN].copy_from_slice(&public_key);
                    nfs_key = x25519_agree(&secret, public)?;
                }
                ClientKey::MlKem768 { encapsulation, .. } => {
                    let (shared, ciphertext) = mlkem_encapsulate(encapsulation)?;
                    relays[offset..offset + MLKEM_CT_LEN].copy_from_slice(&ciphertext);
                    nfs_key = shared;
                }
            }
            if self.mode.masks_public_keys() {
                AesCtr::new(key.public_bytes(), &iv).xor(&mut relays[offset..offset + relay_len]);
            }
            if let Some(ctr) = &mut last_ctr {
                ctr.xor(&mut relays[offset..offset + HASH32_LEN]);
            }
            if index == self.keys.len() - 1 {
                break;
            }
            let mut ctr = AesCtr::new(&nfs_key, &iv);
            let hash_start = offset + relay_len;
            relays[hash_start..hash_start + HASH32_LEN].copy_from_slice(&self.hash32s[index + 1]);
            ctr.xor(&mut relays[hash_start..hash_start + HASH32_LEN]);
            last_ctr = Some(ctr);
            offset = hash_start + HASH32_LEN;
        }
        let mut nfs_aead = AeadState::new(&iv, &nfs_key, self.kind);

        if self.zero_rtt {
            let cached = {
                let cache = lock_unpoisoned(&self.cache);
                cache
                    .as_ref()
                    .filter(|cached| cached.expires > Instant::now())
                    .cloned()
            };
            if let Some(cached) = cached {
                let mut united_key = cached.pfs_key.clone();
                united_key.extend_from_slice(&nfs_key);
                let mut pre_write = Vec::with_capacity(
                    IV_LEN + self.relays_len + LENGTH_SEALED_LEN + TICKET_LEN + AEAD_TAG_LEN,
                );
                pre_write.extend_from_slice(&iv);
                pre_write.extend_from_slice(&relays);
                pre_write.extend_from_slice(&seal_length(&mut nfs_aead, TICKET_LEN + AEAD_TAG_LEN));
                let encrypted_ticket = nfs_aead.seal(&cached.ticket, &[]);
                pre_write.extend_from_slice(&encrypted_ticket);
                let write_aead = AeadState::new(&encrypted_ticket, &united_key, self.kind);
                let write_ctr = self
                    .mode
                    .masks_headers()
                    .then(|| AesCtr::new(&united_key, &iv));
                return Ok(VlessEncryptionStream {
                    inner: stream,
                    mode: self.mode,
                    united_key,
                    kind: self.kind,
                    write_aead,
                    read_aead: None,
                    write_ctr,
                    read_ctr: None,
                    pre_write: Some(pre_write),
                    read_stage: ReadStage::ServerRandom,
                    peer_padding_len: 0,
                    raw_buf: Vec::new(),
                    raw_filled: 0,
                    header: [0u8; 5],
                    plain_buf: Vec::new(),
                    plain_pos: 0,
                    write_pending: Vec::new(),
                    write_pending_pos: 0,
                    vision,
                    direct_read_mask: DirectMask::default(),
                    direct_write_mask: DirectMask::default(),
                    resumption: Some(ResumptionGuard {
                        cache: self.cache.clone(),
                        ticket: cached.ticket,
                        confirmed: false,
                    }),
                    poisoned: false,
                });
            }
        }

        // 1-RTT: ephemeral ML-KEM-768 + X25519 PFS exchange.
        let pfs_seed = random_bytes::<64>()?;
        let pfs_decapsulation = DecapsulationKey::<MlKem768>::from_seed(pfs_seed.into());
        let pfs_secret = X25519Secret::from(random_bytes::<32>()?);
        let mut client_pfs = pfs_decapsulation
            .encapsulation_key()
            .to_bytes()
            .as_slice()
            .to_vec();
        client_pfs.extend_from_slice(&X25519PublicKey::from(&pfs_secret).to_bytes());
        debug_assert_eq!(client_pfs.len(), CLIENT_PFS_LEN);

        let (padding_total, mut padding_lens, padding_gaps) = self.padding.create()?;
        ensure!(
            padding_total >= 35,
            "VLESS encryption client padding too short"
        );
        let mut client_hello = Vec::with_capacity(
            IV_LEN
                + self.relays_len
                + LENGTH_SEALED_LEN
                + CLIENT_PFS_LEN
                + AEAD_TAG_LEN
                + padding_total,
        );
        client_hello.extend_from_slice(&iv);
        client_hello.extend_from_slice(&relays);
        client_hello.extend_from_slice(&seal_length(&mut nfs_aead, CLIENT_PFS_SEALED_LEN));
        client_hello.extend_from_slice(&nfs_aead.seal(&client_pfs, &[]));
        client_hello.extend_from_slice(&seal_length(&mut nfs_aead, padding_total - 18));
        let padding_plain = vec![0u8; padding_total - 18 - AEAD_TAG_LEN];
        client_hello.extend_from_slice(&nfs_aead.seal(&padding_plain, &[]));
        padding_lens[0] +=
            IV_LEN + self.relays_len + LENGTH_SEALED_LEN + CLIENT_PFS_LEN + AEAD_TAG_LEN;
        write_fragmented(&mut stream, &client_hello, &padding_lens, &padding_gaps).await?;

        let mut encrypted_server_pfs = vec![0u8; SERVER_PFS_LEN + AEAD_TAG_LEN];
        stream
            .read_exact(&mut encrypted_server_pfs)
            .await
            .context("read VLESS encryption server PFS material")?;
        // Unlike Xray's client, verify the tag before decapsulating.
        let server_pfs = nfs_aead.open_with_nonce(&[0xffu8; 12], &encrypted_server_pfs, &[])?;
        ensure!(
            server_pfs.len() == SERVER_PFS_LEN,
            "invalid VLESS encryption server PFS material"
        );
        let mlkem_shared = mlkem_decapsulate(&pfs_decapsulation, &server_pfs[..MLKEM_CT_LEN])?;
        let x25519_shared = x25519_agree(&pfs_secret, &server_pfs[MLKEM_CT_LEN..SERVER_PFS_LEN])?;
        let mut pfs_key = Vec::with_capacity(64);
        pfs_key.extend_from_slice(&mlkem_shared);
        pfs_key.extend_from_slice(&x25519_shared);
        let mut united_key = pfs_key.clone();
        united_key.extend_from_slice(&nfs_key);
        let write_aead = AeadState::new(&client_pfs, &united_key, self.kind);
        let mut read_aead = AeadState::new(&server_pfs, &united_key, self.kind);

        let mut encrypted_ticket = vec![0u8; TICKET_LEN + AEAD_TAG_LEN];
        stream
            .read_exact(&mut encrypted_ticket)
            .await
            .context("read VLESS encryption ticket")?;
        let ticket_plain = read_aead.open(&encrypted_ticket, &[])?;
        ensure!(
            ticket_plain.len() == TICKET_LEN,
            "invalid VLESS encryption ticket"
        );
        let seconds = usize::from(u16::from_be_bytes([ticket_plain[0], ticket_plain[1]]));
        if self.zero_rtt && seconds > 0 {
            let ticket: [u8; TICKET_LEN] = ticket_plain
                .as_slice()
                .try_into()
                .expect("ticket length checked");
            *lock_unpoisoned(&self.cache) = Some(CachedSession {
                pfs_key,
                ticket,
                expires: Instant::now() + Duration::from_secs(seconds as u64),
            });
        }
        let mut encrypted_padding_length = [0u8; LENGTH_SEALED_LEN];
        stream
            .read_exact(&mut encrypted_padding_length)
            .await
            .context("read VLESS encryption server padding length")?;
        let peer_padding_len = open_length(&mut read_aead, &encrypted_padding_length)?;
        ensure!(
            (AEAD_TAG_LEN + 1..=65535).contains(&peer_padding_len),
            "invalid VLESS encryption server padding length"
        );
        let (write_ctr, read_ctr) = if self.mode.masks_headers() {
            let ticket: [u8; TICKET_LEN] = ticket_plain
                .as_slice()
                .try_into()
                .expect("ticket length checked");
            (
                Some(AesCtr::new(&united_key, &iv)),
                Some(AesCtr::new(&united_key, &ticket)),
            )
        } else {
            (None, None)
        };
        Ok(VlessEncryptionStream {
            inner: stream,
            mode: self.mode,
            united_key,
            kind: self.kind,
            write_aead,
            read_aead: Some(read_aead),
            write_ctr,
            read_ctr,
            pre_write: None,
            read_stage: ReadStage::PeerPadding,
            peer_padding_len,
            raw_buf: Vec::new(),
            raw_filled: 0,
            header: [0u8; 5],
            plain_buf: Vec::new(),
            plain_pos: 0,
            write_pending: Vec::new(),
            write_pending_pos: 0,
            vision,
            direct_read_mask: DirectMask::default(),
            direct_write_mask: DirectMask::default(),
            resumption: None,
            poisoned: false,
        })
    }
}

fn default_client_aead() -> AeadKind {
    // Mirror Xray: AES-GCM with hardware support, ChaCha otherwise. The
    // `aes` crate's runtime detection is not exposed; use CPU features.
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
        {
            return AeadKind::Aes256Gcm;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
        {
            return AeadKind::Aes256Gcm;
        }
    }
    AeadKind::ChaCha20Poly1305
}

#[cfg(test)]
mod tests;
