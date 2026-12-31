//! SUDOKU-ASCII KIP proxy. Authentication uses independently verified PSKs;
//! the client-provided UserHash is metadata, never an authentication decision.
mod record;
mod table;
mod transport;

use crate::core::{CoreSession, ProxyCore};
use crate::protocol::ProxyTarget;
use crate::relay::relay_bidirectional_half_closed_counted;
use crate::{socket_protect, socks, uot};
use anyhow::{Context, Result, bail, ensure};
use record::{Receiver, Sender, bases};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use table::Table;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use x25519_dalek::{PublicKey, StaticSecret};

/// KIP feature bits defined upstream (OpenTCP | Mux | UoT |
/// Reverse | KeepAlive). They are advisory capability flags:
/// the official client sends all five (31), the official server
/// echoes `client & KIP_FEATURES_ALL`, and neither side rejects
/// unknown bits. Rejecting bits above the low three broke
/// official-client interop deterministically (audit11 stage1),
/// the same tightening-without-a-real-peer class as the h2mux
/// authority check.
const KIP_FEATURES_ALL: u32 = 0x1f;
/// Feature bits this implementation claims in its client hello
/// (OpenTCP | Mux | UoT).
const KIP_FEATURES_CLAIMED: u32 = 7;

/// Concurrent mux streams per Sudoku session.
const MAX_MUX_STREAMS: usize = 256;
/// Idle bound for UDP associations and mux sessions, matching
/// sing-mux's UDP idle timeout. Activity in either direction
/// refreshes it; a fully silent association/session is closed
/// instead of pinning its socket/tasks for the connection's
/// whole lifetime.
const SUDOKU_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
/// Once a mux frame's first byte arrives, the rest of the
/// frame must complete within this bound (a peer that stalls
/// mid-frame otherwise pins the session reader forever).
const MUX_FRAME_COMPLETION_TIMEOUT: Duration = Duration::from_secs(30);

/// Last-activity tracker shared by the two directions of an
/// association/session.
struct Activity {
    last: Mutex<Instant>,
}

impl Activity {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            last: Mutex::new(Instant::now()),
        })
    }
    fn touch(&self) {
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }
    /// Resolves once no activity has been seen for
    /// `SUDOKU_IDLE_TIMEOUT`.
    async fn idle_expired(&self) {
        // audit15 M-B: re-read `last` after sleeping. The old
        // check (`now >= deadline`) was tautologically true on
        // wake, so touch() never extended the deadline: UDP
        // associations died at exactly 180s regardless of
        // traffic and pure-download mux sessions were cut.
        loop {
            let last = *self.last.lock().unwrap_or_else(|e| e.into_inner());
            let deadline = last + SUDOKU_IDLE_TIMEOUT;
            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
            let last = *self.last.lock().unwrap_or_else(|e| e.into_inner());
            if Instant::now() >= last + SUDOKU_IDLE_TIMEOUT {
                return;
            }
        }
    }

    #[cfg(test)]
    async fn idle_expired_within(&self, timeout: Duration) {
        loop {
            let last = *self.last.lock().unwrap_or_else(|e| e.into_inner());
            let deadline = last + timeout;
            tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
            let last = *self.last.lock().unwrap_or_else(|e| e.into_inner());
            if Instant::now() >= last + timeout {
                return;
            }
        }
    }
}
/// Largest mux frame payload accepted in either direction.
const MAX_MUX_FRAME_PAYLOAD: usize = 256 * 1024;
/// Ping payloads echoed back as Pong are capped far below the
/// frame cap: a ping is a liveness probe, not a data channel,
/// and echoing 256 KiB per ping was free amplification.
const MUX_PING_ECHO_MAX: usize = 1024;
/// Per-stream queued uplink frames between the mux reader and
/// the stream's writer task.
const MUX_UPLINK_QUEUE_FRAMES: usize = 32;
/// Global queued-uplink byte budget per mux session, so 256
/// streams with full queues cannot multiply into unbounded
/// memory. Exhaustion resets only the offending stream.
const MUX_UPLINK_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// Bounded client-bound mux frame queue for the writer task.
const MUX_WRITER_QUEUE_FRAMES: usize = 128;
/// audit17 M1: single mux frame write bound (slow/non-reading
/// client) and reader invalidation wait bound. Without both, a
/// wedged writer pinned the reader inside invalidate forever,
/// bypassing the session idle timeout.
const MUX_WRITER_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const MUX_INVALIDATE_TIMEOUT: Duration = Duration::from_secs(5);
/// Trial-decode bounds: the server tries every credential x
/// table candidate against the first handshake chunk (the table
/// hint is inside the encrypted hello, so candidates cannot be
/// narrowed before decoding). Cap both factors and the total
/// handshake bytes so user/table count cannot amplify one
/// unauthenticated connection into unbounded CPU.
const MAX_CUSTOM_TABLES: usize = 32;
const MAX_TRIAL_CANDIDATES: usize = 16_384;
const MAX_HANDSHAKE_WIRE_BYTES: usize = 64 * 1024;

// audit20 L07: null placeholder = SudokuOptions field default.
fn sudoku_null_default<'de, D, T>(d: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + serde::de::DeserializeOwned,
{
    crate::config_compat::common::deserialize_null_default(d)
}
fn sudoku_placeholder<'de, D, T>(
    d: D,
    default: impl FnOnce() -> T,
) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    match Option::<serde_json::Value>::deserialize(d)? {
        None | Some(serde_json::Value::Null) => Ok(default()),
        Some(serde_json::Value::String(s)) if s.trim().is_empty() => Ok(default()),
        Some(serde_json::Value::String(s)) => {
            // YAML scalar cleaning may stringify numerics
            // (padding_min: 0 -> "0"); retry typed.
            match serde_json::from_value(serde_json::Value::String(s.clone())) {
                Ok(v) => Ok(v),
                Err(error) => {
                    let typed = s
                        .trim()
                        .parse::<i64>()
                        .map(serde_json::Value::from)
                        .or_else(|_| s.trim().parse::<f64>().map(serde_json::Value::from))
                        .or_else(|_| s.trim().parse::<bool>().map(serde_json::Value::from));
                    match typed {
                        Ok(v) => serde_json::from_value(v).map_err(serde::de::Error::custom),
                        Err(_) => Err(serde::de::Error::custom(error)),
                    }
                }
            }
        }
        Some(v) => serde_json::from_value(v).map_err(serde::de::Error::custom),
    }
}
fn sudoku_null_tables<'de, D>(d: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // custom_tables: [null, ""] drops placeholder elements.
    let items: Vec<Option<String>> = sudoku_placeholder(d, Vec::new)?;
    Ok(items
        .into_iter()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .collect())
}
fn sudoku_null_bool<'de, D>(d: D) -> std::result::Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    crate::config_compat::common::deserialize_bool_default(d)
}
fn sudoku_null_aead<'de, D>(d: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(d)?
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "chacha20-poly1305".into()))
}
fn sudoku_null_table_type<'de, D>(d: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(d)?
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "prefer_entropy".into()))
}
fn sudoku_null_padding_min<'de, D>(d: D) -> std::result::Result<u8, D::Error>
where
    D: serde::Deserializer<'de>,
{
    sudoku_placeholder(d, || 5)
}
fn sudoku_null_padding_max<'de, D>(d: D) -> std::result::Result<u8, D::Error>
where
    D: serde::Deserializer<'de>,
{
    sudoku_placeholder(d, || 15)
}
fn sudoku_null_multiplex<'de, D>(d: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(d)?
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "off".into()))
}
fn sudoku_null_mask_mode<'de, D>(d: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(d)?
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "legacy".into()))
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SudokuOptions {
    #[serde(alias = "aead-method", deserialize_with = "sudoku_null_aead")]
    pub aead: String,
    #[serde(
        alias = "table-type",
        alias = "ascii",
        deserialize_with = "sudoku_null_table_type"
    )]
    pub table_type: String,
    #[serde(alias = "padding-min", deserialize_with = "sudoku_null_padding_min")]
    pub padding_min: u8,
    #[serde(alias = "padding-max", deserialize_with = "sudoku_null_padding_max")]
    pub padding_max: u8,
    #[serde(alias = "enable-pure-downlink", deserialize_with = "sudoku_null_bool")]
    pub enable_pure_downlink: bool,
    #[serde(alias = "custom-table", deserialize_with = "sudoku_null_default")]
    pub custom_table: String,
    #[serde(alias = "custom-tables", deserialize_with = "sudoku_null_tables")]
    pub custom_tables: Vec<String>,
    #[serde(
        alias = "http-mask-multiplex",
        deserialize_with = "sudoku_null_multiplex"
    )]
    pub multiplex: String,
    #[serde(alias = "http-mask", deserialize_with = "sudoku_null_bool")]
    pub http_mask: bool,
    #[serde(alias = "http-mask-mode", deserialize_with = "sudoku_null_mask_mode")]
    pub http_mask_mode: String,
    #[serde(alias = "http-mask-tls", deserialize_with = "sudoku_null_bool")]
    pub http_mask_tls: bool,
    #[serde(alias = "http-mask-host", deserialize_with = "sudoku_null_default")]
    pub http_mask_host: String,
    #[serde(alias = "path-root", deserialize_with = "sudoku_null_default")]
    pub path_root: String,
}
impl Default for SudokuOptions {
    fn default() -> Self {
        Self {
            aead: "chacha20-poly1305".into(),
            table_type: "prefer_entropy".into(),
            padding_min: 5,
            padding_max: 15,
            enable_pure_downlink: false,
            custom_table: String::new(),
            custom_tables: Vec::new(),
            multiplex: "off".into(),
            http_mask: false,
            http_mask_mode: "legacy".into(),
            http_mask_tls: false,
            http_mask_host: String::new(),
            path_root: String::new(),
        }
    }
}
impl SudokuOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.custom_tables.len() <= MAX_CUSTOM_TABLES,
            "Sudoku custom_tables exceeds {MAX_CUSTOM_TABLES} entries"
        );
        self.tables("sudoku-options-validation")?;
        ensure!(
            self.http_mask_host.len() <= 255
                && self.http_mask_host.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | ':' | '[' | ']' | '_')
                })
                && !self.http_mask_host.starts_with(['.', '-'])
                && !self.http_mask_host.contains(".."),
            "invalid Sudoku HTTPMask host"
        );
        ensure!(
            self.path_root.len() <= 128
                && self
                    .path_root
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')),
            "invalid Sudoku HTTPMask path root"
        );
        ensure!(
            matches!(self.aead.as_str(), "chacha20-poly1305" | "aes-128-gcm"),
            "Sudoku requires authenticated AEAD (chacha20-poly1305 or aes-128-gcm)"
        );
        ensure!(
            self.padding_min <= self.padding_max && self.padding_max <= 100,
            "invalid Sudoku padding range"
        );
        ensure!(
            matches!(self.multiplex.as_str(), "off" | "on" | "auto"),
            "invalid Sudoku multiplex mode"
        );
        ensure!(
            !self.http_mask_tls || self.http_mask,
            "Sudoku HTTPMask TLS requires HTTPMask"
        );
        ensure!(
            !self.http_mask || matches!(self.http_mask_mode.as_str(), "legacy" | "ws"),
            "Aerion Sudoku HTTPMask supports legacy and ws; stream/poll require a separate HTTP session transport"
        );
        Ok(())
    }
    fn patterns(&self) -> Vec<String> {
        if self.custom_tables.is_empty() {
            vec![self.custom_table.clone()]
        } else {
            self.custom_tables.clone()
        }
    }
    fn tables(&self, key: &str) -> Result<Vec<Table>> {
        self.patterns()
            .iter()
            .map(|pattern| Table::new(key, &self.table_type, pattern))
            .collect()
    }
    fn padding(&self) -> Result<u8> {
        // Direct construction bypasses validate(); never panic
        // on an inverted range.
        ensure!(
            self.padding_min <= self.padding_max && self.padding_max <= 100,
            "invalid Sudoku padding range"
        );
        let span = u64::from(self.padding_max - self.padding_min) + 1;
        Ok(self.padding_min + crate::io_util::random_below(span)? as u8)
    }
}

#[derive(Clone)]
pub struct SudokuClientConfig {
    pub listen: SocketAddr,
    pub server_host: String,
    pub server_port: u16,
    pub key: String,
    pub options: SudokuOptions,
}
impl std::fmt::Debug for SudokuClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SudokuClientConfig").finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct SudokuServerConfig {
    pub listen: SocketAddr,
    /// Standalone servers block private/reserved destinations
    /// (SSRF guard) unless this is set. Ignored when an embedder
    /// installs its own router on the core (NodeRS path).
    pub allow_private_destinations: bool,
    pub key: String,
    pub users: Vec<String>,
    pub options: SudokuOptions,
}
impl std::fmt::Debug for SudokuServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SudokuServerConfig").finish_non_exhaustive()
    }
}

fn timestamp() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}
fn secret() -> Result<StaticSecret> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("Sudoku ECDH random: {e}"))?;
    Ok(StaticSecret::from(bytes))
}

/// Canonicalize official scalar/split keys while preserving ordinary PSKs.
pub fn sudoku_key_seed(key: &str) -> Result<String> {
    use curve25519_dalek::{
        constants::ED25519_BASEPOINT_POINT, edwards::CompressedEdwardsY, scalar::Scalar,
    };
    // Hex scalar/split keys are encodings (trimmed); an ordinary
    // PSK is a password and is preserved verbatim.
    let trimmed = key.trim();
    ensure!(!trimmed.is_empty(), "Sudoku key is empty");
    let Ok(raw) = hex::decode(trimmed) else {
        return Ok(key.into());
    };
    if raw.len() == 32 {
        let bytes: [u8; 32] = raw.try_into().unwrap();
        if let Some(point) = CompressedEdwardsY(bytes).decompress() {
            return Ok(hex::encode(point.compress().as_bytes()));
        }
        if let Some(scalar) = Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes)) {
            return Ok(hex::encode(
                (scalar * ED25519_BASEPOINT_POINT).compress().as_bytes(),
            ));
        }
    } else if raw.len() == 64 {
        let r = Option::<Scalar>::from(Scalar::from_canonical_bytes(raw[..32].try_into()?))
            .context("invalid Sudoku split scalar")?;
        let k = Option::<Scalar>::from(Scalar::from_canonical_bytes(raw[32..].try_into()?))
            .context("invalid Sudoku split scalar")?;
        return Ok(hex::encode(
            ((r + k) * ED25519_BASEPOINT_POINT).compress().as_bytes(),
        ));
    }
    Ok(key.into())
}

async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    key: &str,
    options: &SudokuOptions,
) -> Result<(Receiver, Sender)> {
    let seed = sudoku_key_seed(key)?;
    let tables = options.tables(&seed)?;
    let mut random = [0; 17];
    getrandom::fill(&mut random).map_err(|e| anyhow::anyhow!("Sudoku handshake random: {e}"))?;
    let table = tables[crate::io_util::random_below(tables.len() as u64)? as usize].clone();
    let ephemeral = secret()?;
    let (up, down) = bases(&seed, None, &[])?;
    let mut receiver = Receiver::new(
        table.clone(),
        true,
        !options.enable_pure_downlink,
        down,
        &options.aead,
    );
    let mut sender = Sender::new(
        table.clone(),
        false,
        false,
        up,
        &options.aead,
        options.padding()?,
    )?;
    let hash = if let Ok(raw) = hex::decode(key.trim()) {
        Sha256::digest(raw)
    } else {
        Sha256::digest(seed.as_bytes())
    };
    let mut hello = timestamp()?.to_be_bytes().to_vec();
    hello.extend(&hash[..8]);
    hello.extend(&random[..16]);
    hello.extend(PublicKey::from(&ephemeral).as_bytes());
    hello.extend(KIP_FEATURES_CLAIMED.to_be_bytes());
    hello.extend(table.hint.to_be_bytes());
    sender.kip(stream, 1, &hello).await?;
    let (kind, response) = receiver.kip(stream).await?;
    ensure!(
        kind == 2 && response.len() == 52,
        "invalid Sudoku server hello"
    );
    ensure!(
        response[..16] == random[..16],
        "Sudoku handshake nonce mismatch"
    );
    // Advisory flags: mask to the defined bits instead of
    // rejecting unknown ones (see KIP_FEATURES_ALL).
    let response_flags = u32::from_be_bytes(response[48..52].try_into()?) & KIP_FEATURES_ALL;
    if response_flags & KIP_FEATURES_CLAIMED != KIP_FEATURES_CLAIMED {
        // Advisory upstream, so do not fail the handshake; but
        // a server not echoing Mux/UoT may not serve mux/UoT
        // streams, and that must be visible in the log instead
        // of surfacing as a later stream timeout.
        tracing::warn!(
            response_flags,
            "Sudoku server hello does not echo all claimed feature flags (mux/uot may be unavailable)"
        );
    }
    let shared =
        ephemeral.diffie_hellman(&PublicKey::from(<[u8; 32]>::try_from(&response[16..48])?));
    ensure!(shared.was_contributory(), "invalid Sudoku server ECDH key");
    let (up, down) = bases(&seed, Some(shared.as_bytes()), &random[..16])?;
    sender.rekey(up)?;
    receiver.rekey(down);
    Ok((receiver, sender))
}

/// Handshake replay cache partitioned by credential seed: one
/// user minting hellos cannot fill the global table and lock
/// every other user out for the TTL.
struct HandshakeReplays {
    inner: Mutex<HandshakeReplayInner>,
}

#[derive(Default)]
struct HandshakeReplayInner {
    entries: HashMap<(String, [u8; 16]), Instant>,
    per_seed: HashMap<String, usize>,
    /// Last expired-entry prune; bounds the O(n) retain/recount
    /// to once a second even under a flood at the quota cap.
    last_prune: Option<Instant>,
}

const HANDSHAKE_REPLAY_TTL: Duration = Duration::from_secs(120);
const HANDSHAKE_REPLAY_MAX: usize = 65_536;
const HANDSHAKE_REPLAY_PER_SEED_MAX: usize = 4096;

impl HandshakeReplays {
    /// Replay check without burning the nonce: a hello that
    /// later fails hint/auth validation must not poison its
    /// own retry (audit11 A6-L27). The nonce is stored only
    /// after authentication succeeds.
    fn check(&self, seed: &str, nonce: [u8; 16]) -> Result<()> {
        let now = Instant::now();
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(stored_at) = inner.entries.get(&(seed.to_string(), nonce))
            && now.saturating_duration_since(*stored_at) < HANDSHAKE_REPLAY_TTL
        {
            bail!("replayed Sudoku handshake");
        }
        Ok(())
    }

    fn check_and_store(&self, seed: &str, nonce: [u8; 16]) -> Result<()> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let key = (seed.to_string(), nonce);
        if let Some(stored_at) = inner.entries.get(&key)
            && now.saturating_duration_since(*stored_at) < HANDSHAKE_REPLAY_TTL
        {
            bail!("replayed Sudoku handshake");
        }
        // Prune expired entries (and recount per-seed from what
        // remains) not only when the global table is full but
        // also when this seed is at its quota: otherwise a user
        // reconnecting over days, whose entries all expired long
        // ago, stays quota-blocked until the global table fills.
        let at_quota = inner
            .per_seed
            .get(seed)
            .is_some_and(|count| *count >= HANDSHAKE_REPLAY_PER_SEED_MAX);
        let prune_due = inner
            .last_prune
            .is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(1));
        if (inner.entries.len() >= HANDSHAKE_REPLAY_MAX || at_quota) && prune_due {
            inner.last_prune = Some(now);
            inner
                .entries
                .retain(|_, at| now.saturating_duration_since(*at) < HANDSHAKE_REPLAY_TTL);
            inner.per_seed.clear();
            let owners: Vec<_> = inner
                .entries
                .keys()
                .map(|(owner, _)| owner.clone())
                .collect();
            for owner in owners {
                *inner.per_seed.entry(owner).or_default() += 1;
            }
        }
        ensure!(
            inner.entries.len() < HANDSHAKE_REPLAY_MAX,
            "Sudoku replay cache is full"
        );
        let count = inner.per_seed.entry(seed.to_string()).or_default();
        ensure!(
            *count < HANDSHAKE_REPLAY_PER_SEED_MAX,
            "Sudoku replay cache user quota exceeded"
        );
        *count += 1;
        // Replacing an expired entry for the same nonce must
        // not double-count this seed.
        if inner.entries.insert(key, now).is_some()
            && let Some(count) = inner.per_seed.get_mut(seed)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                inner.per_seed.remove(seed);
            }
        }
        Ok(())
    }
}

fn handshake_replays() -> Arc<HandshakeReplays> {
    Arc::new(HandshakeReplays {
        inner: Mutex::new(HandshakeReplayInner::default()),
    })
}

struct Credential {
    value: String,
    seed: String,
    up: [u8; 32],
    down: [u8; 32],
    tables: Vec<Table>,
}

/// (credential values, credentials, seeds) — all Arc-shared so
/// a cache hit is three Arc clones, not O(users) string
/// compares + Vec clone under the lock (audit15 L-36).
type CredentialSnapshot = (Arc<[String]>, Arc<[Arc<Credential>]>, Arc<[String]>);

#[derive(Default)]
struct CredentialCache {
    entries: HashMap<String, Arc<Credential>>,
    /// Recently failed credentials, retried at most once a
    /// minute: one malformed entry must neither take down every
    /// other user nor cost a scalar multiplication per connection.
    failures: HashMap<String, Instant>,
    /// Last built snapshot + the credential set it was built
    /// from (audit14 L-30): unchanged user set reuses it
    /// instead of rebuilding O(users) under the cache lock on
    /// every (unauthenticated) connection, and the seed
    /// collision warn fires only when the set changes.
    cached: Option<CredentialSnapshot>,
}
impl CredentialCache {
    // This cache belongs to one listener with immutable protocol options.
    // Reconcile against current users, and still authenticate against Core
    // after verifying the PSK so concurrent revocation cannot use cached keys.
    // A credential that fails to build is skipped with a warning;
    // the rest keep working.
    fn snapshot(
        &mut self,
        core: &ProxyCore,
        options: &SudokuOptions,
    ) -> (Arc<[Arc<Credential>]>, Arc<[String]>) {
        let values = core.known_credentials();
        let failure_retry_due = self
            .failures
            .values()
            .any(|at| at.elapsed() >= Duration::from_secs(60));
        if !failure_retry_due
            && let Some((cached_values, snapshot, seeds)) = &self.cached
            && (Arc::ptr_eq(cached_values, &values)
                || (cached_values.len() == values.len() && cached_values.iter().eq(values.iter())))
        {
            return (snapshot.clone(), seeds.clone());
        }
        let active = values.iter().map(String::as_str).collect::<HashSet<_>>();
        self.entries
            .retain(|value, _| active.contains(value.as_str()));
        self.failures
            .retain(|value, _| active.contains(value.as_str()));
        let mut snapshot = Vec::new();
        for value in values.iter() {
            if let Some(entry) = self.entries.get(value) {
                snapshot.push(entry.clone());
                continue;
            }
            if self
                .failures
                .get(value)
                .is_some_and(|at| at.elapsed() < Duration::from_secs(60))
            {
                continue;
            }
            let built = (|| -> Result<Arc<Credential>> {
                let seed = sudoku_key_seed(value)?;
                let (up, down) = bases(&seed, None, &[])?;
                let tables = options.tables(&seed)?;
                Ok(Arc::new(Credential {
                    value: value.clone(),
                    seed,
                    up,
                    down,
                    tables,
                }))
            })();
            match built {
                Ok(entry) => {
                    self.failures.remove(value);
                    self.entries.insert(value.clone(), entry.clone());
                    snapshot.push(entry);
                }
                Err(error) => {
                    tracing::warn!("skipping unusable Sudoku credential: {error:#}");
                    self.failures.insert(value.clone(), Instant::now());
                }
            }
        }
        // Seed collisions (audit13 L-27): two credential
        // values deriving the same seed/up-key decode
        // identically, so trial-decode cannot tell them apart
        // and billing lands on the first candidate. Warn so
        // the operator can rotate one; do not log the seed.
        let mut seeds = HashSet::new();
        let mut warned = HashSet::new();
        for entry in &snapshot {
            if !seeds.insert(entry.seed.as_str()) && warned.insert(entry.seed.as_str()) {
                tracing::warn!(
                    "multiple Sudoku credentials derive the same seed; connections cannot be attributed between them (billing goes to the first) — rotate one credential"
                );
            }
        }
        let seeds: Arc<[String]> = snapshot.iter().map(|c| c.seed.clone()).collect();
        let snapshot: Arc<[Arc<Credential>]> = snapshot.into();
        self.cached = Some((values, snapshot.clone(), seeds.clone()));
        (snapshot, seeds)
    }
}

async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    options: &SudokuOptions,
    core: &ProxyCore,
    peer: SocketAddr,
    replays: &Arc<HandshakeReplays>,
    credentials: Arc<[Arc<Credential>]>,
) -> Result<(Receiver, Sender, CoreSession)> {
    // Count before building (audit14 L-31): an over-limit
    // user/table set must fail without O(users x tables)
    // allocation on every unauthenticated connection.
    let total_candidates: usize = credentials.iter().map(|c| c.tables.len()).sum();
    ensure!(
        total_candidates <= MAX_TRIAL_CANDIDATES,
        "Sudoku trial-decode candidates {total_candidates} exceed limit {MAX_TRIAL_CANDIDATES}; reduce users or custom tables"
    );
    let mut candidates = Vec::new();
    // Dedupe identical (up-key, table) receivers: they decode
    // identically, so trying both only burns CPU. Same-seed
    // credentials are indistinguishable on the wire and the
    // first candidate wins; snapshot() warns on seed
    // collisions (audit13 L-27).
    let mut seen = HashSet::new();
    for credential in credentials.iter() {
        for table in &credential.tables {
            if !seen.insert((credential.up, table.hint)) {
                continue;
            }
            candidates.push((
                credential.clone(),
                table.clone(),
                Receiver::new(table.clone(), false, false, credential.up, &options.aead),
            ));
        }
    }
    let mut wire_total = 0usize;
    let (credential, table, mut receiver) = loop {
        ensure!(
            !candidates.is_empty(),
            "Sudoku client credential did not authenticate"
        );
        let mut wire = [0; 1024];
        let n = stream.read(&mut wire).await?;
        ensure!(n > 0, "truncated Sudoku handshake");
        wire_total += n;
        ensure!(
            wire_total <= MAX_HANDSHAKE_WIRE_BYTES,
            "Sudoku handshake exceeds {MAX_HANDSHAKE_WIRE_BYTES} bytes"
        );
        let mut selected = None;
        let mut valid = Vec::new();
        for (credential, table, mut receiver) in candidates {
            if receiver
                .decoder
                .feed_into(&wire[..n], &mut receiver.decoded)
                .is_err()
            {
                continue;
            }
            match receiver.take_record() {
                Ok(Some(plain)) if plain.starts_with(b"kip\x01") => {
                    receiver.prepend(plain);
                    selected = Some((credential, table, receiver));
                    break;
                }
                Ok(None) => valid.push((credential, table, receiver)),
                _ => {}
            }
        }
        if let Some(selected) = selected {
            break selected;
        }
        candidates = valid;
    };
    let (kind, hello) = receiver.kip(stream).await?;
    ensure!(
        kind == 1 && matches!(hello.len(), 68 | 72),
        "invalid Sudoku client hello"
    );
    let now = timestamp()?;
    let ts = u64::from_be_bytes(hello[..8].try_into()?);
    ensure!(now.abs_diff(ts) <= 60, "expired Sudoku handshake");
    let nonce: [u8; 16] = hello[16..32].try_into()?;
    replays.check(&credential.seed, nonce)?;
    let table = if hello.len() == 72 {
        let hint = u32::from_be_bytes(hello[68..72].try_into()?);
        credential
            .tables
            .iter()
            .find(|table| table.hint == hint)
            .context("unknown Sudoku table hint")?
            .clone()
    } else {
        table
    };
    // Validate the ECDH contribution before authenticating or
    // burning the nonce: a low-order client key must not
    // consume replay state or create a core session on its way
    // to failing.
    let ephemeral = secret()?;
    let shared = ephemeral.diffie_hellman(&PublicKey::from(<[u8; 32]>::try_from(&hello[32..64])?));
    ensure!(shared.was_contributory(), "invalid Sudoku client ECDH key");
    // Authenticate the verified key. UserHash is intentionally ignored.
    let session = core.authenticate_from(&credential.value, peer).await?;
    // Burn the nonce only now: hint/auth failures above leave
    // the client's retry usable, while a replayed hello that
    // reaches this point is stored before the response is sent.
    replays.check_and_store(&credential.seed, nonce)?;
    let mut sender = Sender::new(
        table,
        true,
        !options.enable_pure_downlink,
        credential.down,
        &options.aead,
        options.padding()?,
    )?;
    let mut response = nonce.to_vec();
    response.extend(PublicKey::from(&ephemeral).as_bytes());
    // Advisory flags, upstream semantics: echo the defined
    // bits, ignore unknown ones, never reject (see
    // KIP_FEATURES_ALL; the official client sends 31).
    let client_flags = u32::from_be_bytes(hello[64..68].try_into()?);
    response.extend((client_flags & KIP_FEATURES_ALL).to_be_bytes());
    sender.kip(stream, 2, &response).await?;
    let (up, down) = bases(&credential.seed, Some(shared.as_bytes()), &nonce)?;
    receiver.rekey(up);
    sender.rekey(down)?;
    Ok((receiver, sender, session))
}

// Duplex adapters keep cryptography outside AsyncRead's poll method. The guard
// aborts the driver when a caller drops a stream, including cancelled sessions.
struct Tunnel {
    stream: tokio::io::DuplexStream,
    task: tokio::task::JoinHandle<()>,
    error: Arc<Mutex<Option<String>>>,
    progress: Arc<Progress>,
    written: u64,
    closed: bool,
}
#[derive(Default)]
struct Progress {
    sent: std::sync::atomic::AtomicU64,
    write_closed: std::sync::atomic::AtomicBool,
    waker: Mutex<Option<std::task::Waker>>,
}
impl Progress {
    fn advance(&self, n: usize) {
        self.sent
            .fetch_add(n as u64, std::sync::atomic::Ordering::Release);
        self.wake();
    }
    fn register(&self, waker: &std::task::Waker) {
        *self.waker.lock().unwrap_or_else(|e| e.into_inner()) = Some(waker.clone());
    }
    fn finish_write(&self) {
        self.write_closed
            .store(true, std::sync::atomic::Ordering::Release);
        self.wake();
    }
    fn wake(&self) {
        let waker = self.waker.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}
impl Drop for Tunnel {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl AsyncRead for Tunnel {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // Deliver already-buffered plaintext before surfacing a
        // driver error; the error only wins once nothing is left.
        match std::pin::Pin::new(&mut self.stream).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) if buf.filled().is_empty() => {
                if let Some(error) = self
                    .error
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                {
                    return std::task::Poll::Ready(Err(std::io::Error::other(error.clone())));
                }
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}
impl AsyncWrite for Tunnel {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if let Some(error) = self
            .error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return std::task::Poll::Ready(Err(std::io::Error::other(error.clone())));
        }
        match std::pin::Pin::new(&mut self.stream).poll_write(cx, buf) {
            std::task::Poll::Ready(Ok(n)) => {
                self.written += n as u64;
                std::task::Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::ready!(std::pin::Pin::new(&mut self.stream).poll_flush(cx))?;
        self.progress.register(cx.waker());
        if let Some(error) = self
            .error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return std::task::Poll::Ready(Err(std::io::Error::other(error.clone())));
        }
        if self
            .progress
            .sent
            .load(std::sync::atomic::Ordering::Acquire)
            >= self.written
        {
            std::task::Poll::Ready(Ok(()))
        } else if self.task.is_finished() {
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "Sudoku tunnel closed before flushing",
            )))
        } else {
            std::task::Poll::Pending
        }
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.closed {
            return std::task::Poll::Ready(Ok(()));
        }
        std::task::ready!(std::pin::Pin::new(&mut self.stream).poll_shutdown(cx))?;
        self.progress.register(cx.waker());
        if let Some(error) = self
            .error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            return std::task::Poll::Ready(Err(std::io::Error::other(error.clone())));
        }
        if self
            .progress
            .write_closed
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.closed = true;
            std::task::Poll::Ready(Ok(()))
        } else if self.task.is_finished() {
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "Sudoku tunnel closed before write shutdown",
            )))
        } else {
            std::task::Poll::Pending
        }
    }
}
fn tunnel<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    mut receiver: Receiver,
    mut sender: Sender,
) -> Tunnel {
    let (local, remote) = tokio::io::duplex(65536);
    let error = Arc::new(Mutex::new(None));
    let errors = error.clone();
    let progress = Arc::new(Progress::default());
    let sent = progress.clone();
    let task = crate::client_tasks::spawn_client_task(async move {
        let (mut read, mut write) = tokio::io::split(stream);
        let (mut plain_read, mut plain_write) = tokio::io::split(remote);
        let up = async {
            let mut buf = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
            loop {
                let n = plain_read.read(&mut buf).await?;
                if n == 0 {
                    write.shutdown().await?;
                    sent.finish_write();
                    return Ok::<_, anyhow::Error>(());
                }
                sender.write(&mut write, &buf[..n]).await?;
                sent.advance(n);
            }
        };
        let down = async {
            loop {
                let plain = receiver.read(&mut read).await?;
                if plain.is_empty() {
                    plain_write.shutdown().await?;
                    return Ok::<_, anyhow::Error>(());
                }
                plain_write.write_all(&plain).await?;
            }
        };
        let result = tokio::try_join!(up, down);
        if let Err(error) = result {
            *errors.lock().unwrap_or_else(|e| e.into_inner()) = Some(format!("{error:#}"));
            tracing::warn!("Sudoku tunnel: {error:#}");
        }
        let _ = plain_write.shutdown().await;
        sent.wake();
    });
    Tunnel {
        stream: local,
        task,
        error,
        progress,
        written: 0,
        closed: false,
    }
}

pub async fn run_sudoku_server(config: SudokuServerConfig) -> Result<()> {
    let core = ProxyCore::from_credentials(&config.key, &config.users);
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_sudoku_server_with_core(config, core).await
}
pub async fn run_sudoku_server_with_core(
    config: SudokuServerConfig,
    core: ProxyCore,
) -> Result<()> {
    let listener = TcpListener::bind(config.listen).await?;
    run_sudoku_server_listener_with_core(listener, config, core).await
}
pub async fn run_sudoku_server_listener_with_core(
    listener: TcpListener,
    config: SudokuServerConfig,
    core: ProxyCore,
) -> Result<()> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    config.options.validate()?;
    tracing::info!("Sudoku server listening on {}", listener.local_addr()?);
    let replays = handshake_replays();
    let token_replays = transport::WsTokenReplays::new();
    let credentials = Arc::new(Mutex::new(CredentialCache::default()));
    {
        let (snapshot, _seeds) = credentials
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot(&core, &config.options);
        ensure!(
            !snapshot.is_empty(),
            "Sudoku server has no usable credentials"
        );
    }
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener).await?;
        let Some(admission) = crate::admission::try_admit(peer) else {
            continue;
        };
        let options = config.options.clone();
        let core = core.clone();
        let replays = replays.clone();
        let token_replays = token_replays.clone();
        let credentials = credentials.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _admission = admission;
            let result=async {
                // Snapshot inside the connection task: building
                // credentials (scalar work for new users) must
                // not stall the accept loop for everyone.
                let (credentials, seeds) = credentials
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .snapshot(&core, &options);
                let transport_seeds: &[String] = if options.http_mask {
                    &seeds
                } else {
                    &[]
                };
                let mut stream=tokio::time::timeout(Duration::from_secs(5),transport::server(stream,&options,transport_seeds,&token_replays)).await??;
                let (mut receiver,sender,session)=tokio::time::timeout(Duration::from_secs(5),server_handshake(&mut stream,&options,&core,peer,&replays,credentials)).await??;
                let (kind,payload)=tokio::select! {
                    _=session.cancelled()=>return Ok(()),
                    result=tokio::time::timeout(Duration::from_secs(30),receiver.kip(&mut stream))=>result??,
                };
                let mut stream=tunnel(stream,receiver,sender);
                tokio::select! {
                    _=session.cancelled()=>Ok(()),
                    result=async {
                        match kind {
                            0x10=>{ let (target,tail)=uot::read_socks_address(&payload)?;ensure!(tail.is_empty(),"trailing Sudoku target bytes");
                                let mut outbound=crate::server_routing::dial_tcp_routed(&session,&target,&mut stream).await?;
                                relay_bidirectional_half_closed_counted(&mut stream,&mut outbound,session.clone(),"Sudoku").await
                            },
                            0x12=>udp_server(&mut stream,session.clone()).await,
                            0x11=>mux_server(stream,session.clone()).await,
                            _=>bail!("unsupported Sudoku command {kind:#x}"),
                        }
                    }=>result,
                }
            }.await;
            if let Err(error) = result {
                static WARN_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
                if WARN_GATE.allow(std::time::Duration::from_secs(1)) {
                    tracing::warn!("Sudoku server {peer}: {error:#}");
                }
            }
        });
    }
}

pub async fn run_sudoku_client(config: SudokuClientConfig) -> Result<()> {
    let listener = TcpListener::bind(config.listen).await?;
    run_sudoku_client_listener(listener, config).await
}
pub async fn run_sudoku_client_listener(
    listener: TcpListener,
    config: SudokuClientConfig,
) -> Result<()> {
    run_sudoku_client_listener_with_core(listener, config, None).await
}
pub async fn run_sudoku_client_listener_with_core(
    listener: TcpListener,
    config: SudokuClientConfig,
    core: Option<ProxyCore>,
) -> Result<()> {
    config.options.validate()?;
    // Validate the complete appearance configuration before accepting clients.
    config.options.tables(&sudoku_key_seed(&config.key)?)?;
    tracing::info!("Sudoku client listening on {}", listener.local_addr()?);
    if let Ok(addr) = listener.local_addr() {
        crate::listener::warn_if_non_loopback_client_listener("Sudoku", addr);
    }
    let admission = crate::listener::LocalClientAdmission::new();
    loop {
        let (local, peer) = crate::listener::accept_tcp(&listener).await?;
        let Some(permit) = admission.try_admit() else {
            continue;
        };
        let config = config.clone();
        let core = core.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _permit = permit;
            if let Err(error) = handle_sudoku_socks_client(local, &config, core, peer).await {
                static SUDOKU_CLIENT_GATE: crate::admission::WarnGate =
                    crate::admission::WarnGate::new();
                if SUDOKU_CLIENT_GATE.allow(std::time::Duration::from_secs(1)) {
                    tracing::warn!("Sudoku client {peer}: {error:#}");
                }
            }
        });
    }
}

async fn handle_sudoku_socks_client(
    mut local: TcpStream,
    config: &SudokuClientConfig,
    core: Option<ProxyCore>,
    peer: SocketAddr,
) -> Result<()> {
    let request = socks::read_request(&mut local).await?;
    let (mut upstream, receiver, mut sender, session) = match async {
        let mut upstream =
            match tokio::time::timeout(Duration::from_secs(5), transport::client(config)).await {
                Ok(res) => res?,
                Err(_) => {
                    let err = std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "Sudoku client connect timed out",
                    );
                    return Err(err.into());
                }
            };
        let (receiver, sender) = match tokio::time::timeout(
            Duration::from_secs(5),
            client_handshake(&mut upstream, &config.key, &config.options),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => {
                let err = std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "Sudoku client handshake timed out",
                );
                return Err(err.into());
            }
        };
        let session = if let Some(core) = core {
            // Carry the peer like every other client path (and
            // this file's server path): without a source the
            // session is invisible to the device limit and the
            // alive IP list when the core also serves real users.
            core.authenticate_from(&config.key, peer).await?
        } else {
            CoreSession::disabled()
        };
        Ok::<_, anyhow::Error>((upstream, receiver, sender, session))
    }
    .await
    {
        Ok(opened) => opened,
        Err(error) => {
            let _ = socks::write_reply(&mut local, socks::reply_code_for_proxy_error(&error)).await;
            return Err(error);
        }
    };
    match request {
        socks::SocksRequest::Connect(target) => {
            let mut address = Vec::new();
            uot::write_socks_address(&mut address, &target)?;
            let multiplex = config.options.multiplex == "on";
            // Command writes get the handshake deadline too: a
            // server that stops reading must not pin the local
            // client task on a small write forever.
            tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, async {
                if multiplex {
                    sender.kip(&mut upstream, 0x11, &[]).await
                } else {
                    sender.kip(&mut upstream, 0x10, &address).await
                }
            })
            .await
            .context("write Sudoku command timed out")??;
            tokio::time::timeout(
                crate::io_util::HANDSHAKE_TIMEOUT,
                socks::write_reply(&mut local, socks::REPLY_SUCCEEDED),
            )
            .await
            .context("write Sudoku SOCKS reply timed out")??;
            let mut upstream = tunnel(upstream, receiver, sender);
            let mut upstream = if multiplex {
                tokio::time::timeout(
                    crate::io_util::HANDSHAKE_TIMEOUT,
                    mux_frame(&mut upstream, 1, 1, &address),
                )
                .await
                .context("write Sudoku mux open frame timed out")??;
                mux_client(upstream)
            } else {
                upstream
            };
            tokio::select! {
                _ = session.cancelled() => Ok(()),
                result = relay_bidirectional_half_closed_counted(
                    &mut local,
                    &mut upstream,
                    session.clone(),
                    "Sudoku client",
                ) => result,
            }
        }
        socks::SocksRequest::UdpAssociate => {
            tokio::time::timeout(
                crate::io_util::HANDSHAKE_TIMEOUT,
                sender.kip(&mut upstream, 0x12, &[]),
            )
            .await
            .context("write Sudoku UDP command timed out")??;
            let mut upstream = tunnel(upstream, receiver, sender);
            udp_client(&mut local, &mut upstream, session).await
        }
    }
}

async fn read_datagram<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(ProxyTarget, Vec<u8>)> {
    // audit24 L26: frame completion bound like mux/AnyTLS/Flux
    // (30s from first byte); a half datagram plus downlink
    // activity refreshing idle must not wedge the association.
    // Address length is capped at the socks-address maximum
    // (1 + 255 + 2) instead of allocating a declared 64KiB.
    let mut first = [0u8; 1];
    reader.read_exact(&mut first).await?;
    let read_rest = async {
        let mut second = [0u8; 1];
        reader.read_exact(&mut second).await?;
        let address_len = u16::from_be_bytes([first[0], second[0]]) as usize;
        ensure!(
            address_len <= 258,
            "Sudoku UDP address length {address_len} exceeds socks address maximum"
        );
        let payload_len = reader.read_u16().await? as usize;
        let mut address = vec![0; address_len];
        reader.read_exact(&mut address).await?;
        let (target, tail) = uot::read_socks_address(&address)?;
        ensure!(tail.is_empty(), "trailing Sudoku UDP address");
        let mut payload = vec![0; payload_len];
        reader.read_exact(&mut payload).await?;
        Ok::<_, anyhow::Error>((target, payload))
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), read_rest)
        .await
        .context("Sudoku UDP datagram frame completion timed out")?
}
#[cfg(test)]
async fn write_datagram<W: AsyncWrite + Unpin>(
    writer: &mut W,
    target: &ProxyTarget,
    payload: &[u8],
) -> Result<()> {
    let mut address = Vec::new();
    uot::write_socks_address(&mut address, target)?;
    ensure!(payload.len() <= 65535, "Sudoku UDP datagram too large");
    let mut packet = (address.len() as u16).to_be_bytes().to_vec();
    packet.extend((payload.len() as u16).to_be_bytes());
    packet.extend(address);
    packet.extend(payload);
    writer.write_all(&packet).await?;
    Ok(())
}

fn build_datagram(target: &ProxyTarget, payload: &[u8]) -> Result<Vec<u8>> {
    let mut address = Vec::new();
    uot::write_socks_address(&mut address, target)?;
    ensure!(payload.len() <= 65535, "Sudoku UDP datagram too large");
    let mut packet = (address.len() as u16).to_be_bytes().to_vec();
    packet.extend((payload.len() as u16).to_be_bytes());
    packet.extend(address);
    packet.extend(payload);
    Ok(packet)
}
async fn udp_server(stream: &mut Tunnel, session: CoreSession) -> Result<()> {
    let socket = crate::server_routing::RoutedUdpSocket::bind_dual_stack().await?;
    // Reply-source validation is central: RoutedUdpSocket
    // registers every contacted destination (the full resolved
    // address set for domain targets, exact IP+port for IP
    // targets) before sending and drops replies from anywhere
    // else inside recv_tagged. A local allowed table here only
    // ever registered IP-literal targets, so replies to domain
    // targets — arriving from the resolved IP — were always
    // rejected: Sudoku UDP to a domain was send-only.
    let (mut reader, mut writer) = tokio::io::split(stream);
    let activity = Activity::new();
    let up_activity = activity.clone();
    let up = async {
        loop {
            let (target, payload) = read_datagram(&mut reader).await?;
            up_activity.touch();
            // One packet's DNS/send failure drops that packet
            // only; it must not kill the whole association.
            // (Framing errors in read_datagram above stay fatal:
            // the stream is desynchronized and cannot recover.)
            if let Err(error) = socket
                .send_routed_counted(&session, &target, &payload)
                .await
            {
                if session.is_cancelled() {
                    return Err(error);
                }
                static UDP_DROP_GATE: crate::admission::WarnGate =
                    crate::admission::WarnGate::new();
                if UDP_DROP_GATE.allow(std::time::Duration::from_secs(1)) {
                    tracing::debug!("Sudoku UDP packet dropped: {error:#}");
                }
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let down = async {
        loop {
            // recv_tagged already dropped any reply whose source
            // was never contacted (see above); whatever it
            // returns is forwarded, domain-target replies
            // included. Billing order unchanged: record before
            // write, refund if the write fails.
            let (source, payload, _via_proxy) = socket.recv_tagged().await?;
            activity.touch();
            let source = match source {
                ProxyTarget::Ip(addr) => {
                    ProxyTarget::Ip(crate::protocol::canonicalize_socket_addr(addr))
                }
                domain => domain,
            };
            let packet = build_datagram(&source, &payload)?;
            session.record_download(payload.len()).await?;
            crate::relay::write_frame_counted(&mut writer, &packet, payload.len(), &session, false)
                .await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    tokio::select! {_=session.cancelled()=>Ok(()),_=activity.idle_expired()=>{tracing::debug!("Sudoku UDP association idle timeout");Ok(())},result=up=>result,result=down=>result}
}
async fn udp_client(
    local: &mut TcpStream,
    upstream: &mut Tunnel,
    session: CoreSession,
) -> Result<()> {
    let bind = SocketAddr::new(
        crate::protocol::associate_bind_ip(local.local_addr()?.ip()),
        0,
    );
    let udp = socket_protect::bind_udp(bind).await?;
    tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        socks::write_reply_with_bind(local, 0, udp.local_addr()?),
    )
    .await
    .context("write Sudoku SOCKS bind reply timed out")??;
    let peer = tokio::sync::Mutex::new(None);
    let local_ip = local.peer_addr()?.ip();
    let (mut reader, mut writer) = tokio::io::split(upstream);
    let activity = Activity::new();
    let up_activity = activity.clone();
    let up = async {
        let mut buf = crate::relay::UdpBuffer::acquire(65535);
        loop {
            let (n, source) = udp.recv_from(&mut buf).await?;
            if !crate::protocol::udp_peer_allowed(Some(local_ip), source.ip()) {
                continue;
            }
            // A malformed local datagram drops alone; it must
            // not kill the association nor lock the reply peer.
            let Ok((target, payload)) = uot::parse_socks_udp_packet(&buf[..n]) else {
                continue;
            };
            {
                let mut guard = peer.lock().await;
                if guard.is_some_and(|p| p != source) {
                    continue;
                }
                *guard = Some(source);
            }
            // Only validated packets refresh activity
            // (audit14 L-33): unauthorized/malformed senders
            // must not keep the association alive forever.
            up_activity.touch();
            let packet = build_datagram(&target, payload)?;
            session.record_upload(payload.len()).await?;
            crate::relay::write_frame_counted(&mut writer, &packet, payload.len(), &session, true)
                .await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let down_activity = activity.clone();
    let down = async {
        loop {
            let (target, payload) = read_datagram(&mut reader).await?;
            down_activity.touch();
            if let Some(peer) = *peer.lock().await {
                session.record_download(payload.len()).await?;
                let response = match uot::encode_socks_udp_packet(&target, &payload) {
                    Ok(response) => response,
                    Err(_) => {
                        session.unrecord_download(payload.len());
                        continue;
                    }
                };
                if udp.send_to(&response, peer).await.is_err() {
                    session.unrecord_download(payload.len());
                }
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let mut control = [0];
    tokio::select! {_=session.cancelled()=>Ok(()),_=activity.idle_expired()=>{tracing::debug!("Sudoku UDP association idle timeout");Ok(())},result=local.read(&mut control)=>{result?;Ok(())},result=up=>result,result=down=>result}
}

fn mux_client(stream: Tunnel) -> Tunnel {
    let (local, remote) = tokio::io::duplex(65536);
    let error = Arc::new(Mutex::new(None));
    let errors = error.clone();
    let progress = Arc::new(Progress::default());
    let sent = progress.clone();
    let task = crate::client_tasks::spawn_client_task(async move {
        let (mut read, write) = tokio::io::split(stream);
        let write = tokio::sync::Mutex::new(write);
        let (mut plain_read, mut plain_write) = tokio::io::split(remote);
        let up = async {
            let mut buf = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
            loop {
                let n = plain_read.read(&mut buf).await?;
                if n == 0 {
                    mux_frame(&mut *write.lock().await, 3, 1, &[]).await?;
                    sent.finish_write();
                    return Ok::<_, anyhow::Error>(());
                }
                mux_frame(&mut *write.lock().await, 2, 1, &buf[..n]).await?;
                sent.advance(n);
            }
        };
        let down = async {
            // audit17 L29: Pong echo rate limit (100ms).
            let mut last_pong: Option<std::time::Instant> = None;
            loop {
                // Frame-completion deadline after the first
                // byte (audit13 L-25), matching the server:
                // a peer sending half a frame then going silent
                // must not pin the tunnel while keepalive pings
                // still succeed upstream.
                let kind = read.read_u8().await?;
                let (id, payload) = tokio::time::timeout(Duration::from_secs(30), async {
                    let id = read.read_u32().await?;
                    let n = read.read_u32().await? as usize;
                    ensure!(n <= MAX_MUX_FRAME_PAYLOAD, "oversized Sudoku mux frame");
                    let mut payload = vec![0; n];
                    read.read_exact(&mut payload).await?;
                    Ok::<_, anyhow::Error>((id, payload))
                })
                .await
                .context("Sudoku mux frame completion timed out")??;
                match kind {
                    2 if id == 1 => plain_write.write_all(&payload).await?,
                    3 if id == 1 => {
                        plain_write.shutdown().await?;
                        return Ok::<_, anyhow::Error>(());
                    }
                    4 if id == 1 => {
                        bail!("Sudoku mux reset: {}", String::from_utf8_lossy(&payload))
                    }
                    5 if payload.len() <= MUX_PING_ECHO_MAX => {
                        let now = std::time::Instant::now();
                        if last_pong.is_none_or(|last| {
                            now.duration_since(last) >= Duration::from_millis(100)
                        }) {
                            last_pong = Some(now);
                            mux_frame(&mut *write.lock().await, 6, id, &payload).await?;
                        }
                    }
                    // Oversized ping: answer with an empty pong
                    // so liveness still works without echo
                    // amplification; silence read as a dead peer.
                    5 => {
                        let now = std::time::Instant::now();
                        if last_pong.is_none_or(|last| {
                            now.duration_since(last) >= Duration::from_millis(100)
                        }) {
                            last_pong = Some(now);
                            mux_frame(&mut *write.lock().await, 6, id, &[]).await?;
                        }
                    }
                    6 => {}
                    // Stray/unknown frames (wrong id, unknown
                    // kind) are ignored, not fatal to the
                    // whole tunnel (audit13 L-25).
                    _ => {
                        // audit19 L17: gated debug.
                        static GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
                        if GATE.allow(Duration::from_secs(1)) {
                            tracing::debug!(kind, id, "ignoring unexpected Sudoku mux frame");
                        }
                    }
                }
            }
        };
        // Keepalive ping: the server closes a mux session
        // with no frame in either direction for
        // SUDOKU_IDLE_TIMEOUT (180s), so an idle-but-live
        // stream must ping well inside that bound or it dies
        // silently. Kind 5/6 ping/pong is protocol-defined;
        // pongs are ignored in `down` above.
        let ping = async {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                mux_frame(&mut *write.lock().await, 5, 0, &[]).await?;
            }
            #[allow(unreachable_code)]
            Ok::<_, anyhow::Error>(())
        };
        let result = tokio::select! {
            result = async { tokio::try_join!(up, down) } => result.map(|_| ()),
            result = ping => result,
        };
        if let Err(error) = result {
            *errors.lock().unwrap_or_else(|e| e.into_inner()) = Some(format!("{error:#}"));
        }
        let _ = plain_write.shutdown().await;
        sent.wake();
    });
    Tunnel {
        stream: local,
        task,
        error,
        progress,
        written: 0,
        closed: false,
    }
}

/// One queued uplink chunk for a mux stream's writer task.
/// The semaphore permit bounds total queued uplink bytes per
/// mux session; upload billing happens later in the relay pump,
/// so dropping a queued chunk on reset bills nothing.
struct MuxUplinkChunk {
    payload: Vec<u8>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

/// One client-bound mux frame for the writer task. Kind-2
/// (data) payloads were already billed as download by the
/// relay pump when written into the stream duplex; if the
/// writer cannot deliver them it refunds their length.
struct MuxOutboundFrame {
    kind: u8,
    id: u32,
    payload: Vec<u8>,
    /// Stream generation (audit15 L-35); 0 = reader-originated
    /// (reset/pong, always deliver). Stream-task frames carry
    /// their generation so frames queued by a replaced stream
    /// are dropped by the writer instead of leaking to the successor.
    generation: u64,
    /// audit20 L06: for gen-0 reader frames, the generation
    /// registered for this id at enqueue time. The writer drops
    /// the frame only if a DIFFERENT generation has since
    /// claimed the id; a still-registered old generation (its
    /// cleanup frame queued behind this reset) must still get
    /// its legitimate reset.
    observed_generation: Option<u64>,
    /// audit22 L04: id was already retired at enqueue time
    /// (reset queued after invalidation is legitimate; a
    /// reset queued before cleanup and retired since is
    /// stale and dropped by the writer).
    observed_retired: bool,
}

/// Current generation per stream id, shared reader -> writer
/// (audit16 M2/L01). Entries are removed, never tombstoned:
/// writer deletes after a terminal (kind 3/4) frame or an
/// internal kind-0 cleanup frame; reader removes on
/// duplicate/reset/abort after waiting out any in-flight write
/// of that id, so a frame being written cannot land after the
/// replacement stream registers. A missing entry drops stale
/// queued frames exactly like the old u64::MAX tombstone did,
/// without growing the table per distinct id forever.
#[derive(Default)]
struct MuxGenerationState {
    current: HashMap<u32, u64>,
    in_flight: Option<(u32, u64)>,
    /// audit22 L04: bounded tombstones of recently retired
    /// ids. A gen-0 reset enqueued after cleanup (observed
    /// None, current None) is indistinguishable from an
    /// unknown-stream reset without this; tombstoned ids'
    /// resets are dropped so they cannot land on a locally
    /// reused id. Claiming the id clears its tombstone.
    // audit24 L06: (id, seq) queue + id->seq map; claim/retire
    // are O(1), eviction only removes the map entry when its
    // seq is still the evicted one (no O(1024) retain under lock).
    retired: std::collections::VecDeque<(u32, u64)>,
    retired_set: std::collections::HashMap<u32, u64>,
    retired_seq: u64,
}

impl MuxGenerationState {
    fn retire(&mut self, id: u32) {
        self.current.remove(&id);
        // audit23 L04: deque and set stay in sync -- refresh
        // position instead of stacking duplicate entries whose
        // eviction would delete a still-live tombstone.
        self.retired_seq = self.retired_seq.wrapping_add(1);
        let seq = self.retired_seq;
        self.retired_set.insert(id, seq);
        self.retired.push_back((id, seq));
        // audit25 L10: capacity counts live tombstones, not
        // stale deque entries; single-id churn must not evict
        // other ids. Compact amortized so deque stays bounded.
        while self.retired_set.len() > 1024 {
            match self.retired.pop_front() {
                Some((old, old_seq)) if self.retired_set.get(&old) == Some(&old_seq) => {
                    self.retired_set.remove(&old);
                }
                Some(_) => continue,
                None => break,
            }
        }
        if self.retired.len() > 2 * self.retired_set.len() + 1024 {
            let set = &self.retired_set;
            self.retired.retain(|(id, seq)| set.get(id) == Some(seq));
        }
    }

    fn claim(&mut self, id: u32, generation: u64) {
        self.retired_set.remove(&id);
        self.current.insert(id, generation);
    }
}
type MuxGenerations = Arc<Mutex<MuxGenerationState>>;

/// Reader-side invalidation: wait (bounded, audit17 M1) for an
/// in-flight write of this id to finish (audit16 L01), then
/// remove the entry. Returns false on timeout: the writer is
/// wedged on a non-reading client and the caller must close the
/// session rather than let the reader (and idle timeout, stream
/// cap and global permits) stay pinned forever.
async fn invalidate_mux_generation(
    generations: &MuxGenerations,
    written: &tokio::sync::Notify,
    id: u32,
) -> bool {
    let deadline = tokio::time::Instant::now() + MUX_INVALIDATE_TIMEOUT;
    loop {
        let notified = written.notified();
        tokio::pin!(notified);
        let _ = notified.as_mut().enable();
        {
            let mut state = generations.lock().unwrap_or_else(|e| e.into_inner());
            if state.in_flight.is_none_or(|(flight_id, _)| flight_id != id) {
                state.retire(id);
                return true;
            }
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            return false;
        }
    }
}

struct MuxStreamEntry {
    generation: u64,
    uplink: Option<tokio::sync::mpsc::Sender<MuxUplinkChunk>>,
    task: tokio::task::AbortHandle,
    /// Global stream-budget permit, shared with the stream
    /// task so the stream stays counted until both are gone.
    _stream_permit: Arc<crate::admission::StreamPermit>,
}

/// Owns the client-bound half of a mux session: writes queued
/// frames atomically in FIFO order. On write failure or abort,
/// queued/in-flight data frames are refunded (download was
/// billed when the relay wrote them into the stream duplex).
async fn run_mux_writer(
    mut writer: tokio::io::WriteHalf<Tunnel>,
    frames: tokio::sync::mpsc::Receiver<MuxOutboundFrame>,
    session: CoreSession,
    activity: Arc<Activity>,
    generations: MuxGenerations,
    written: Arc<tokio::sync::Notify>,
) {
    // Refunds queued data frames if this task is aborted with
    // frames still in the channel.
    struct QueueRefund {
        frames: tokio::sync::mpsc::Receiver<MuxOutboundFrame>,
        session: CoreSession,
    }
    impl Drop for QueueRefund {
        fn drop(&mut self) {
            while let Ok(frame) = self.frames.try_recv() {
                if frame.kind == 2 {
                    self.session.unrecord_download(frame.payload.len());
                }
            }
        }
    }
    let mut queue = QueueRefund {
        frames,
        session: session.clone(),
    };
    while let Some(frame) = queue.frames.recv().await {
        if frame.kind == 0 {
            // Internal cleanup (audit16 M2): the stream task is
            // done and every frame it queued ahead of this one
            // has been processed; retire its generation entry.
            let mut state = generations.lock().unwrap_or_else(|e| e.into_inner());
            if state.current.get(&frame.id).copied() == Some(frame.generation) {
                state.retire(frame.id);
            }
            continue;
        }
        if frame.generation != 0 {
            let mut state = generations.lock().unwrap_or_else(|e| e.into_inner());
            if state.current.get(&frame.id).copied() != Some(frame.generation) {
                // Stale generation (replaced stream): drop,
                // refund billed data payload.
                drop(state);
                if frame.kind == 2 {
                    session.unrecord_download(frame.payload.len());
                }
                continue;
            }
            // Mark in-flight under the same lock as the check
            // (audit16 L01): reader invalidation of this id
            // waits until the write below completes.
            state.in_flight = Some((frame.id, frame.generation));
        } else {
            let mut state = generations.lock().unwrap_or_else(|e| e.into_inner());
            // audit19 L05: a queued gen-0 reset for an id that a
            // replacement stream has since claimed must not
            // land on the new stream.
            // audit21 L05: gen-0 frames (reset AND pong)
            // for an id whose generation moved on -- or was
            // cleaned up and not yet reclaimed -- must not
            // land on a locally reused id. observed None +
            // current None is the legit unknown-stream reset.
            if state.current.get(&frame.id).copied() != frame.observed_generation {
                continue;
            }
            if frame.observed_generation.is_none()
                && !frame.observed_retired
                && state.retired_set.contains_key(&frame.id)
            {
                continue;
            }
            // audit18 L02: reader-originated frames also mark
            // in-flight, so invalidation cannot release a
            // replacement stream behind a wedged gen-0 write.
            state.in_flight = Some((frame.id, 0));
        }
        // Refund the in-flight frame if this task is aborted
        // mid-write or the write fails.
        struct InflightRefund {
            session: CoreSession,
            charged: usize,
            armed: bool,
            // audit17 M1: if this task is aborted mid-write, clear
            // in_flight and wake the reader instead of leaving it
            // waiting on a notify that never comes.
            generations: MuxGenerations,
            written: Arc<tokio::sync::Notify>,
            flight: Option<(u32, u64)>,
        }
        impl Drop for InflightRefund {
            fn drop(&mut self) {
                if self.armed {
                    self.session.unrecord_download(self.charged);
                }
                if let Some(flight) = self.flight {
                    let mut state = self.generations.lock().unwrap_or_else(|e| e.into_inner());
                    if state.in_flight == Some(flight) {
                        state.in_flight = None;
                    }
                    drop(state);
                    self.written.notify_waiters();
                }
            }
        }
        let mut refund = InflightRefund {
            session: session.clone(),
            charged: if frame.kind == 2 {
                frame.payload.len()
            } else {
                0
            },
            armed: true,
            generations: generations.clone(),
            written: written.clone(),
            flight: Some((frame.id, frame.generation)),
        };
        let write_result = tokio::time::timeout(
            MUX_WRITER_WRITE_TIMEOUT,
            mux_frame(&mut writer, frame.kind, frame.id, &frame.payload),
        )
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("Sudoku mux writer write timed out")));
        {
            let mut state = generations.lock().unwrap_or_else(|e| e.into_inner());
            if state.in_flight == Some((frame.id, frame.generation)) {
                state.in_flight = None;
            }
            // Terminal frame delivered: retire the entry here,
            // after every earlier queued frame of this stream
            // (FIFO), so the table stays O(live streams).
            if write_result.is_ok()
                && matches!(frame.kind, 3 | 4)
                && (state.current.get(&frame.id).copied() == Some(frame.generation)
                    || (frame.generation == 0
                        && frame.observed_generation.is_some()
                        && state.current.get(&frame.id).copied() == frame.observed_generation))
            {
                state.retire(frame.id);
            }
            drop(state);
            written.notify_waiters();
        }
        if write_result.is_err() {
            return;
        }
        activity.touch();
        refund.armed = false;
    }
    let _ = writer.shutdown().await;
}

async fn mux_server(stream: Tunnel, session: CoreSession) -> Result<()> {
    let (mut reader, writer) = tokio::io::split(stream);
    let (outbound_tx, outbound_rx) =
        tokio::sync::mpsc::channel::<MuxOutboundFrame>(MUX_WRITER_QUEUE_FRAMES);
    let activity = Activity::new();
    let generations: MuxGenerations = Arc::new(Mutex::new(MuxGenerationState::default()));
    let generation_written = Arc::new(tokio::sync::Notify::new());
    let writer_task = crate::client_tasks::spawn_client_task(run_mux_writer(
        writer,
        outbound_rx,
        session.clone(),
        activity.clone(),
        generations.clone(),
        generation_written.clone(),
    ));
    let uplink_budget = Arc::new(tokio::sync::Semaphore::new(MUX_UPLINK_QUEUE_BYTES));
    let mut streams: HashMap<u32, MuxStreamEntry> = HashMap::new();
    let mut next_generation = 1u64;
    let mut last_unknown_reset: Option<std::time::Instant> = None;
    let mut last_pong: Option<std::time::Instant> = None;
    // JoinSet aborts every child on drop, including when the entire session is revoked.
    let mut tasks = tokio::task::JoinSet::new();
    let (completed, mut completion) = tokio::sync::mpsc::unbounded_channel::<(u32, u64)>();
    // Reader-originated frames (resets, pongs) never await the
    // writer queue: a full queue drops them instead of stalling
    // frame reading for every other stream. A dropped reset is
    // re-triggered by the client's next frame for that stream;
    // a dropped pong only ages one probe.
    let reader_frames_dropped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let queue_reader_frame = {
        let dropped = reader_frames_dropped.clone();
        let reader_tx = outbound_tx.clone();
        let generations = generations.clone();
        move |kind: u8, id: u32, payload: Vec<u8>| {
            let (observed_generation, observed_retired) = {
                let state = generations.lock().unwrap_or_else(|e| e.into_inner());
                (
                    state.current.get(&id).copied(),
                    state.retired_set.contains_key(&id),
                )
            };
            if reader_tx
                .try_send(MuxOutboundFrame {
                    kind,
                    id,
                    payload,
                    generation: 0,
                    observed_generation,
                    observed_retired,
                })
                .is_err()
            {
                // Congested writer: reset/pong drops are
                // counted (audit13 L-24) instead of vanishing;
                // the client's next frame re-triggers a reset.
                let count = dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                static DROP_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
                if DROP_GATE.allow(std::time::Duration::from_secs(1)) {
                    tracing::debug!(
                        count,
                        "Sudoku mux reader frames dropped (writer queue full)"
                    );
                }
            }
        }
    };
    let result = async {
        loop {
            // audit19 L05: check writer death outside the
            // biased select -- a client flooding frames kept
            // read_first ready and starved the closed branch.
            if outbound_tx.is_closed() {
                return Err(anyhow::anyhow!("Sudoku mux writer exited; closing session"));
            }
            while let Ok((id, generation)) = completion.try_recv() {
                // Generation guard: a stale completion from a
                // reset stream must not remove a successor that
                // reused the same id.
                if streams
                    .get(&id)
                    .is_some_and(|entry| entry.generation == generation)
                {
                    streams.remove(&id);
                }
            }
            while tasks.try_join_next().is_some() {}
            let mut kind = [0];
            // Session idle bound: no frame in either direction
            // for SUDOKU_IDLE_TIMEOUT closes the session (the
            // writer touches activity on every outbound frame,
            // so an active download is never cut). The read
            // future is pinned and polled first, so a byte that
            // arrives at the deadline is not lost.
            let read_first = reader.read(&mut kind);
            tokio::pin!(read_first);
            let first = tokio::select! {
                biased;
                result = &mut read_first => result?,
                // audit18 L02: writer death (write timeout /
                // failure) closes the session instead of a
                // half-live reader dialing targets whose
                // downlink black-holes, kept alive by pings.
                _ = outbound_tx.closed() => {
                    return Err(anyhow::anyhow!(
                        "Sudoku mux writer exited; closing session"
                    ));
                }
                _ = activity.idle_expired() => {
                    tracing::debug!("Sudoku mux session idle timeout");
                    return Ok::<(), anyhow::Error>(());
                }
            };
            if first == 0 {
                // A session FIN may follow DATA/CLOSE while a stream is still
                // draining its accepted payload to the destination.
                for entry in streams.values_mut() {
                    // Dropping the uplink sender lets the stream
                    // writer drain its queue, then half-close.
                    entry.uplink.take();
                }
                // Bounded drain: a destination that never reads
                // must not pin the session task forever; on
                // timeout the JoinSet drop aborts the rest
                // (audit9 auditor6 low).
                let _ = tokio::time::timeout(Duration::from_secs(30), async {
                    while tasks.join_next().await.is_some() {}
                })
                .await;
                return Ok::<(), anyhow::Error>(());
            }
            let kind = kind[0];
            // Frame-completion deadline: after the first byte
            // the header and payload must arrive promptly; a
            // mid-frame stall otherwise pins the reader (and
            // every stream behind it) forever.
            let (id, payload) = tokio::time::timeout(MUX_FRAME_COMPLETION_TIMEOUT, async {
                let id = reader.read_u32().await?;
                let length = reader.read_u32().await? as usize;
                // An oversized length cannot be skipped safely (the
                // peer could claim gigabytes), so this one stays
                // session-fatal; every other per-stream error below
                // resets only that stream.
                ensure!(
                    length <= MAX_MUX_FRAME_PAYLOAD,
                    "oversized Sudoku mux frame"
                );
                let mut payload = vec![0; length];
                reader.read_exact(&mut payload).await?;
                Ok::<_, anyhow::Error>((id, payload))
            })
            .await
            .context("Sudoku mux frame completion timed out")??;
            activity.touch();
            // Drain completions again before dispatch: a stream
            // that finished while this frame was being read must
            // not occupy the cap or trigger duplicate-id reset.
            while let Ok((id, generation)) = completion.try_recv() {
                if streams
                    .get(&id)
                    .is_some_and(|entry| entry.generation == generation)
                {
                    streams.remove(&id);
                }
            }
            while tasks.try_join_next().is_some() {}
            match kind {
                1 => {
                    if let Some(previous) = streams.remove(&id) {
                        // Duplicate stream id (audit14 L-32):
                        // abort the old stream and process this
                        // Open as the replacement, instead of
                        // resetting and forcing a retry. No
                        // reset frame: it would name the id the
                        // client just reopened.
                        previous.task.abort();
                        if !invalidate_mux_generation(&generations, &generation_written, id).await {
                            return Err(anyhow::anyhow!(
                                "Sudoku mux writer wedged; closing session"
                            ));
                        }
                    }
                    if generations
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .current
                        .len()
                        >= MAX_MUX_STREAMS + MUX_WRITER_QUEUE_FRAMES + 16
                    {
                        // audit16 M2 hard bound: live streams +
                        // queued terminal/cleanup frames only.
                        queue_reader_frame(4, id, b"too many streams".to_vec());
                        continue;
                    }
                    if streams.len() >= MAX_MUX_STREAMS {
                        // Refuse this stream with a reset frame
                        // instead of erroring the whole mux
                        // session: stream ids are client-chosen,
                        // so without a cap one client could pin
                        // unbounded tasks/sockets/duplex buffers.
                        queue_reader_frame(4, id, b"too many streams".to_vec());
                        continue;
                    }
                    let target = match uot::read_socks_address(&payload) {
                        Ok((target, [])) => target,
                        _ => {
                            // Illegal target / trailing bytes:
                            // reset only this stream.
                            queue_reader_frame(4, id, b"invalid target".to_vec());
                            continue;
                        }
                    };
                    let Some(stream_permit) = crate::admission::try_acquire_stream() else {
                        // audit19 L05: process-wide gate; per-
                        // session gates aggregate under flood.
                        static BUDGET_WARN: crate::admission::WarnGate =
                            crate::admission::WarnGate::new();
                        if BUDGET_WARN.allow(Duration::from_secs(1)) {
                            tracing::warn!(
                                "global stream budget exhausted; refusing Sudoku mux stream"
                            );
                        }
                        queue_reader_frame(4, id, b"too many streams".to_vec());
                        continue;
                    };
                    let stream_permit = Arc::new(stream_permit);
                    let task_permit = stream_permit.clone();
                    let (local, mut remote) = tokio::io::duplex(65536);
                    let (mut down, up) = tokio::io::split(local);
                    let (uplink_tx, mut uplink_rx) =
                        tokio::sync::mpsc::channel::<MuxUplinkChunk>(MUX_UPLINK_QUEUE_FRAMES);
                    let output = outbound_tx.clone();
                    let tracked = session.clone();
                    let completed = completed.clone();
                    let generation = next_generation;
                    next_generation += 1;
                    generations
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .claim(id, generation);
                    let generations_task = generations.clone();
                    let task = tasks.spawn(async move {
                        let _stream_permit = task_permit;
                        let relay = async move {
                            let mut outbound =
                                crate::server_routing::dial_tcp_routed_no_sniff(&tracked, &target)
                                    .await?;
                            relay_bidirectional_half_closed_counted(
                                &mut remote,
                                &mut outbound,
                                tracked,
                                "Sudoku mux",
                            )
                            .await
                        };
                        // Per-stream uplink writer: the mux reader
                        // only try_sends into the bounded queue, so
                        // a slow stream can no longer head-of-line
                        // block every mux frame behind a write_all
                        // into its 64 KiB duplex.
                        let uplink_write = async move {
                            let mut up = up;
                            while let Some(chunk) = uplink_rx.recv().await {
                                if up.write_all(&chunk.payload).await.is_err() {
                                    break;
                                }
                            }
                            let _ = up.shutdown().await;
                            Ok::<_, anyhow::Error>(())
                        };
                        let send_output = output.clone();
                        // audit23 L04: whether the terminal frame
                        // actually queued; cleanup-timeout direct
                        // retire must not drop it (writer retires
                        // after delivering terminal, FIFO).
                        let terminal_queued =
                            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                        let send_terminal = terminal_queued.clone();
                        let send = async move {
                            let mut buf = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
                            loop {
                                let n = down.read(&mut buf).await?;
                                if n == 0 {
                                    // Bounded close send
                                    // (audit13 L-24): a writer
                                    // wedged on a slow client
                                    // must not pin this stream's
                                    // cap slot forever.
                                    let queued = tokio::time::timeout(
                                        Duration::from_secs(5),
                                        send_output.send(MuxOutboundFrame {
                                            kind: 3,
                                            id,
                                            payload: Vec::new(),
                                            generation,
                                            observed_generation: None,
                                            observed_retired: false,
                                        }),
                                    )
                                    .await;
                                    if matches!(queued, Ok(Ok(()))) {
                                        send_terminal
                                            .store(true, std::sync::atomic::Ordering::Relaxed);
                                    }
                                    return Ok::<_, anyhow::Error>(());
                                }
                                send_output
                                    .send(MuxOutboundFrame {
                                        kind: 2,
                                        id,
                                        payload: buf[..n].to_vec(),
                                        generation,
                                        observed_generation: None,
                                        observed_retired: false,
                                    })
                                    .await
                                    .map_err(|_| anyhow::anyhow!("Sudoku mux writer ended"))?;
                            }
                        };
                        let result = tokio::try_join!(relay, uplink_write, send).map(|_| ());
                        if let Err(error) = result {
                            // Generic reset text only: the detail
                            // (target, outbound tag, DNS/routing
                            // internals) stays in the server log,
                            // matching every other reset here and
                            // the vague-prompts rule.
                            tracing::debug!(stream_id = id, "Sudoku mux stream failed: {error:#}");
                            let queued = tokio::time::timeout(
                                Duration::from_secs(5),
                                output.send(MuxOutboundFrame {
                                    kind: 4,
                                    id,
                                    payload: b"stream error".to_vec(),
                                    generation,
                                    observed_generation: None,
                                    observed_retired: false,
                                }),
                            )
                            .await;
                            if matches!(queued, Ok(Ok(()))) {
                                terminal_queued.store(true, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                        // audit16 M2: retire the generation
                        // entry in writer FIFO order. If the
                        // terminal frame already queued this is
                        // a no-op behind it; if it timed out,
                        // this still cleans up after the data
                        // frames ahead of it. Bounded like the
                        // terminal send.
                        let cleanup_queued = tokio::time::timeout(
                            Duration::from_secs(5),
                            output.send(MuxOutboundFrame {
                                kind: 0,
                                id,
                                payload: Vec::new(),
                                generation,
                                observed_generation: None,
                                observed_retired: false,
                            }),
                        )
                        .await;
                        if cleanup_queued.is_err()
                            && !terminal_queued.load(std::sync::atomic::Ordering::Relaxed)
                        {
                            // audit22 L04: cleanup frame lost to
                            // a wedged writer queue must not leak
                            // the generation entry forever (400
                            // leaks permanently refuse new streams).
                            // Direct retire is generation-checked,
                            // so a successor is never removed.
                            let mut state =
                                generations_task.lock().unwrap_or_else(|e| e.into_inner());
                            if state.current.get(&id).copied() == Some(generation) {
                                state.retire(id);
                            }
                        }
                        let _ = completed.send((id, generation));
                    });
                    streams.insert(
                        id,
                        MuxStreamEntry {
                            generation,
                            uplink: Some(uplink_tx),
                            task,
                            _stream_permit: stream_permit,
                        },
                    );
                }
                2 => {
                    if payload.is_empty() {
                        continue;
                    }
                    let queued = match streams.get(&id) {
                        Some(entry) => match &entry.uplink {
                            Some(uplink) => {
                                let permit = uplink_budget
                                    .clone()
                                    .try_acquire_many_owned(payload.len().max(1) as u32)
                                    .ok();
                                match permit {
                                    Some(permit) => uplink
                                        .try_send(MuxUplinkChunk {
                                            payload,
                                            _permit: permit,
                                        })
                                        .is_ok(),
                                    None => false,
                                }
                            }
                            None => false,
                        },
                        None => {
                            // Data for an unknown stream: reset
                            // it (rate-limited) so the client
                            // fails fast instead of hanging.
                            let now = std::time::Instant::now();
                            if last_unknown_reset.is_none_or(|last| {
                                now.duration_since(last) >= Duration::from_millis(100)
                            }) {
                                last_unknown_reset = Some(now);
                                queue_reader_frame(4, id, b"unknown stream".to_vec());
                            }
                            continue;
                        }
                    };
                    if !queued {
                        // Slow/full stream (or already half-closed):
                        // reset only it, keep reading other frames.
                        if let Some(entry) = streams.remove(&id) {
                            entry.task.abort();
                            if !invalidate_mux_generation(&generations, &generation_written, id)
                                .await
                            {
                                return Err(anyhow::anyhow!(
                                    "Sudoku mux writer wedged; closing session"
                                ));
                            }
                        }
                        queue_reader_frame(4, id, b"stream queue full".to_vec());
                    }
                }
                3 => {
                    if let Some(entry) = streams.get_mut(&id) {
                        entry.uplink.take();
                    }
                }
                4 => {
                    if let Some(entry) = streams.remove(&id) {
                        entry.task.abort();
                        if !invalidate_mux_generation(&generations, &generation_written, id).await {
                            return Err(anyhow::anyhow!(
                                "Sudoku mux writer wedged; closing session"
                            ));
                        }
                    }
                }
                5 => {
                    // audit17 L29: pong echo rate limit (100ms),
                    // same shape as AnyTLS heartbeat replies.
                    let now = std::time::Instant::now();
                    if last_pong
                        .is_some_and(|last| now.duration_since(last) < Duration::from_millis(100))
                    {
                        continue;
                    }
                    last_pong = Some(now);
                    if payload.len() <= MUX_PING_ECHO_MAX {
                        queue_reader_frame(6, id, payload);
                    } else {
                        // Empty pong: liveness without echo
                        // amplification (see MUX_PING_ECHO_MAX).
                        queue_reader_frame(6, id, Vec::new());
                    }
                }
                6 => {}
                _ => {
                    // Framing is intact (length was consumed), so
                    // an unknown kind resets only its stream.
                    if let Some(entry) = streams.remove(&id) {
                        entry.task.abort();
                        if !invalidate_mux_generation(&generations, &generation_written, id).await {
                            return Err(anyhow::anyhow!(
                                "Sudoku mux writer wedged; closing session"
                            ));
                        }
                    }
                    queue_reader_frame(4, id, b"invalid frame".to_vec());
                }
            }
        }
    }
    .await;
    for (_, entry) in streams {
        entry.task.abort();
    }
    drop(outbound_tx);
    // Let the writer flush queued frames (refunding any that
    // fail) before tearing it down; a client that stopped
    // reading must not pin the session forever.
    let mut writer_task = writer_task;
    if tokio::time::timeout(Duration::from_secs(2), &mut writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
    }
    result
}
async fn mux_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    kind: u8,
    id: u32,
    payload: &[u8],
) -> Result<()> {
    let mut header = [0u8; 9];
    header[0] = kind;
    header[1..5].copy_from_slice(&id.to_be_bytes());
    header[5..].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    // audit18 L02: bound every mux frame write (client mux
    // shared one write lock across up/down/ping with no
    // timeout; a slow-reading server pinned it forever).
    tokio::time::timeout(MUX_WRITER_WRITE_TIMEOUT, async {
        crate::io_util::write_frame_parts(writer, &header, payload).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| anyhow::anyhow!("Sudoku mux frame write timed out"))??;
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod replay_partition_tests {
    use super::*;

    #[tokio::test]
    async fn audit16_mux_generation_invalidate_removes_entry() {
        // M2: invalidation removes (no tombstone), so churn of
        // distinct ids cannot grow the table without bound.
        let generations: MuxGenerations = Arc::new(Mutex::new(MuxGenerationState::default()));
        let written = tokio::sync::Notify::new();
        for id in 0..10_000u32 {
            generations
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .current
                .insert(id, u64::from(id) + 1);
            assert!(invalidate_mux_generation(&generations, &written, id).await);
        }
        assert!(
            generations
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .current
                .is_empty()
        );
    }

    #[test]
    fn tombstone_survives_same_id_churn() {
        // audit23 L04: claim/retire churn on one id must not
        // stack duplicate deque entries that evict the live
        // tombstone early.
        let mut state = MuxGenerationState::default();
        for generation in 1..=600u64 {
            state.claim(7, generation);
            state.retire(7);
        }
        assert!(state.retired_set.contains_key(&7));
        assert_eq!(state.retired_set.len(), 1);
        state.retire(8);
        assert!(state.retired_set.contains_key(&7));
        // audit25 L10: third-party tombstone survives churn.
        state.retire(9);
        for generation in 1..=2000u64 {
            state.claim(7, generation);
            state.retire(7);
        }
        assert!(state.retired_set.contains_key(&9));
        assert!(state.retired.len() <= 2 * state.retired_set.len() + 1024);
    }

    #[test]
    fn replay_quota_is_per_seed() {
        let replays = handshake_replays();
        assert!(replays.check_and_store("seed-a", [1; 16]).is_ok());
        assert!(replays.check_and_store("seed-a", [1; 16]).is_err());
        // Same nonce under another credential is independent.
        assert!(replays.check_and_store("seed-b", [1; 16]).is_ok());
    }

    #[test]
    fn expired_entries_do_not_block_long_term_reconnects() {
        // Simulate days of reconnects: the per-seed count sits
        // at the cap but every entry behind it has expired.
        let replays = handshake_replays();
        {
            let mut inner = replays.inner.lock().unwrap_or_else(|e| e.into_inner());
            let old = Instant::now() - HANDSHAKE_REPLAY_TTL - Duration::from_secs(60);
            for i in 0..3u8 {
                inner.entries.insert(("seed-a".to_string(), [i; 16]), old);
            }
            inner
                .per_seed
                .insert("seed-a".to_string(), HANDSHAKE_REPLAY_PER_SEED_MAX);
        }
        assert!(replays.check_and_store("seed-a", [9; 16]).is_ok());
        let inner = replays.inner.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(inner.per_seed.get("seed-a"), Some(&1));
        assert_eq!(inner.entries.len(), 1);
    }

    #[test]
    fn replacing_expired_entry_does_not_double_count() {
        let replays = handshake_replays();
        assert!(replays.check_and_store("seed-a", [1; 16]).is_ok());
        for _ in 0..3 {
            {
                let mut inner = replays.inner.lock().unwrap_or_else(|e| e.into_inner());
                let old = Instant::now() - HANDSHAKE_REPLAY_TTL - Duration::from_secs(60);
                for at in inner.entries.values_mut() {
                    *at = old;
                }
            }
            assert!(replays.check_and_store("seed-a", [1; 16]).is_ok());
            let inner = replays.inner.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(inner.per_seed.get("seed-a"), Some(&1));
        }
    }
}

#[cfg(test)]
mod udp_domain_reply_tests {
    use super::*;

    /// Regression: the local allowed table only registered
    /// IP-literal targets, so a reply to a domain target
    /// (arriving from the resolved IP) was always dropped and
    /// Sudoku UDP to a domain was send-only. Reply-source
    /// validation is central in RoutedUdpSocket now.
    #[tokio::test]
    #[ignore = "sandbox blocks UDP send (EPERM); run on a real host"]
    async fn udp_server_forwards_domain_target_reply() {
        // Echo on both loopback families at one port: resolving
        // "localhost" may yield ::1 first, 127.0.0.1, or both.
        let echo_v4 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo_v4.local_addr().unwrap().port();
        let echo_v6 = tokio::net::UdpSocket::bind(("::1", port)).await.ok();
        for echo in std::iter::once(echo_v4).chain(echo_v6) {
            crate::client_tasks::spawn_client_task(async move {
                let mut buffer = vec![0u8; 65536];
                while let Ok((read, peer)) = echo.recv_from(&mut buffer).await {
                    let _ = echo.send_to(&buffer[..read], peer).await;
                }
            });
        }

        let (mut client, server_end) = tokio::io::duplex(65536);
        let mut tunnel = Tunnel {
            stream: server_end,
            task: crate::client_tasks::spawn_client_task(std::future::pending()),
            error: Arc::new(Mutex::new(None)),
            progress: Arc::new(Progress::default()),
            written: 0,
            closed: false,
        };
        let server = crate::client_tasks::spawn_client_task(async move {
            udp_server(&mut tunnel, CoreSession::disabled()).await
        });

        let target = ProxyTarget::Domain("localhost".into(), port);
        write_datagram(&mut client, &target, b"domain-query")
            .await
            .unwrap();
        let (source, payload) =
            tokio::time::timeout(Duration::from_secs(5), read_datagram(&mut client))
                .await
                .expect("domain-target UDP reply never forwarded")
                .unwrap();
        assert_eq!(payload, b"domain-query");
        match source {
            ProxyTarget::Ip(addr) => {
                assert!(addr.ip().is_loopback(), "unexpected reply source {addr}");
                assert_eq!(addr.port(), port);
            }
            other => panic!("unexpected reply source {other:?}"),
        }
        server.abort();
    }
}
