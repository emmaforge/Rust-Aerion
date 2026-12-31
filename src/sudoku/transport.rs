use super::{SudokuClientConfig, SudokuOptions, sudoku_key_seed, timestamp};
use crate::vless_transport::{BoxedTransportStream, VlessTransportConfig};
use crate::{socket_protect, tls, vless_http, vless_websocket};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// One-time WebSocket auth tokens (宝宝拍板 2026-12-28): a
/// token is valid for ts±60s, and within that window it was
/// replayable unlimited times. Each authenticated token is
/// burned on first use. Partitioned by credential seed with
/// the same caps as the handshake replay cache, so one user
/// cannot fill the table and lock others out.
///
/// Token versions the server accepts:
/// - v1/v2 (24 bytes, legacy clients): deterministic per
///   (seed, path, second), so one-time burning still limits a
///   legacy user to one new WebSocket connection per second.
///   That is inherent to the old format — a same-second
///   reconnect is byte-identical to a replay — and is the
///   reason v3 exists. Legacy clients keep working, they
///   just do not gain concurrency until they upgrade.
/// - v3 (41 bytes, current client): carries a fresh 128-bit
///   random nonce per dial, MAC-bound, so concurrent
///   connections in the same second mint distinct tokens and
///   none is mistaken for a replay, while replaying any one
///   captured token is still rejected.
///
/// Entries are keyed by the token's SHA-256 digest, not the
/// bearer token itself, so the cache never holds a usable
/// credential and both token lengths share one table.
#[derive(Default)]
pub(super) struct WsTokenReplays {
    inner: Mutex<WsTokenReplayInner>,
}

#[derive(Default)]
struct WsTokenReplayInner {
    entries: HashMap<(String, [u8; 32]), Instant>,
    per_seed: HashMap<String, usize>,
    last_prune: Option<Instant>,
}

const WS_TOKEN_REPLAY_TTL: Duration = Duration::from_secs(130);
const WS_TOKEN_REPLAY_MAX: usize = 65_536;
const WS_TOKEN_REPLAY_PER_SEED_MAX: usize = 4096;

impl WsTokenReplays {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(super) fn check_and_store(&self, seed: &str, token: &[u8]) -> Result<()> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let key = (seed.to_string(), Sha256::digest(token).into());
        if let Some(stored_at) = inner.entries.get(&key)
            && now.saturating_duration_since(*stored_at) < WS_TOKEN_REPLAY_TTL
        {
            anyhow::bail!("replayed Sudoku WebSocket authorization");
        }
        let at_quota = inner
            .per_seed
            .get(seed)
            .is_some_and(|count| *count >= WS_TOKEN_REPLAY_PER_SEED_MAX);
        let prune_due = inner
            .last_prune
            .is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(1));
        if (inner.entries.len() >= WS_TOKEN_REPLAY_MAX || at_quota) && prune_due {
            inner.last_prune = Some(now);
            inner
                .entries
                .retain(|_, at| now.saturating_duration_since(*at) < WS_TOKEN_REPLAY_TTL);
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
            inner.entries.len() < WS_TOKEN_REPLAY_MAX,
            "Sudoku WebSocket token replay cache is full"
        );
        let count = inner.per_seed.entry(seed.to_string()).or_default();
        ensure!(
            *count < WS_TOKEN_REPLAY_PER_SEED_MAX,
            "Sudoku WebSocket token replay cache user quota exceeded"
        );
        *count += 1;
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

/// Legacy token: MAC binds the fixed "/ws" path regardless of
/// the configured path root. Accepted during transition only.
pub(super) fn auth_v1(seed: &str, ts: u64) -> Vec<u8> {
    let key = Sha256::digest(format!("sudoku-httpmask-auth-v1:{seed}").as_bytes());
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
    mac.update(b"ws\0GET\0/ws\0");
    mac.update(&ts.to_be_bytes());
    let mut token = ts.to_be_bytes().to_vec();
    token.extend(&mac.finalize().into_bytes()[..16]);
    token
}

/// Previous token: MAC binds the actual configured path, so a
/// token minted for one path root cannot be replayed on another.
/// Still accepted for legacy clients; no longer minted, because
/// it is deterministic per second (see WsTokenReplays).
pub(super) fn auth_v2(seed: &str, path: &str, ts: u64) -> Vec<u8> {
    let key = Sha256::digest(format!("sudoku-httpmask-auth-v2:{seed}").as_bytes());
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
    mac.update(b"ws\0GET\0");
    mac.update(path.as_bytes());
    mac.update(b"\0");
    mac.update(&ts.to_be_bytes());
    let mut token = ts.to_be_bytes().to_vec();
    token.extend(&mac.finalize().into_bytes()[..16]);
    token
}

/// Current token: `0x03 || ts(8, BE) || nonce(16) || MAC(16)`.
/// The nonce is fresh randomness per dial and is MAC-bound
/// together with the path and timestamp under a v3-only key,
/// so a captured token cannot be re-minted with a new nonce
/// (that needs the seed) and cannot be downgraded to v1/v2.
/// 41 bytes vs the legacy 24 keeps the formats unambiguous.
pub(super) const AUTH_V3_LEN: usize = 41;
pub(super) const AUTH_LEGACY_LEN: usize = 24;

pub(super) fn auth_v3_with_nonce(seed: &str, path: &str, ts: u64, nonce: &[u8; 16]) -> Vec<u8> {
    let key = Sha256::digest(format!("sudoku-httpmask-auth-v3:{seed}").as_bytes());
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
    mac.update(b"ws\0GET\0");
    mac.update(path.as_bytes());
    mac.update(b"\0");
    mac.update(&ts.to_be_bytes());
    mac.update(nonce);
    let mut token = Vec::with_capacity(AUTH_V3_LEN);
    token.push(3);
    token.extend(&ts.to_be_bytes());
    token.extend(nonce);
    token.extend(&mac.finalize().into_bytes()[..16]);
    token
}

/// Mint a v3 token with a fresh random nonce. Fails closed:
/// if randomness is unavailable the dial errors out instead
/// of silently falling back to a deterministic legacy token.
pub(super) fn auth_v3(seed: &str, path: &str, ts: u64) -> Result<Vec<u8>> {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce)
        .map_err(|e| anyhow::anyhow!("Sudoku WebSocket auth nonce random: {e}"))?;
    Ok(auth_v3_with_nonce(seed, path, ts, &nonce))
}

/// Verify a presented token against every seed without
/// short-circuiting, returning the seed that matched (the
/// caller burns the token under that seed). Accepts v3 and
/// legacy v1/v2; anything else — wrong length, unknown
/// version byte, stale/future timestamp, MAC mismatch — is
/// rejected. `request_path` must already have been checked
/// against the configured path by the caller.
pub(super) fn verify_ws_auth<'a>(
    seeds: &'a [String],
    request_path: &str,
    token: &[u8],
    now: u64,
) -> Result<&'a String> {
    let ts = match token.len() {
        AUTH_LEGACY_LEN => u64::from_be_bytes(token[..8].try_into().unwrap()),
        AUTH_V3_LEN if token[0] == 3 => u64::from_be_bytes(token[1..9].try_into().unwrap()),
        _ => anyhow::bail!("invalid Sudoku WebSocket authorization"),
    };
    ensure!(
        now.abs_diff(ts) <= 60,
        "expired Sudoku WebSocket authorization"
    );
    let mut matched_seed: Option<&String> = None;
    for seed in seeds {
        let matched = if token.len() == AUTH_V3_LEN {
            let nonce: &[u8; 16] = token[9..25].try_into().unwrap();
            crate::protocol::constant_time_eq(
                &auth_v3_with_nonce(seed, request_path, ts, nonce),
                token,
            )
        } else {
            let v2 = crate::protocol::constant_time_eq(&auth_v2(seed, request_path, ts), token);
            let v1 = crate::protocol::constant_time_eq(&auth_v1(seed, ts), token);
            v2 || v1
        };
        if matched && matched_seed.is_none() {
            matched_seed = Some(seed);
        }
    }
    matched_seed.context("invalid Sudoku WebSocket authorization")
}
fn path(options: &SudokuOptions) -> String {
    if options.path_root.is_empty() {
        "/ws".into()
    } else {
        format!("/{}/ws", options.path_root.trim_matches('/'))
    }
}
pub(super) async fn client(config: &SudokuClientConfig) -> Result<BoxedTransportStream> {
    let stream =
        socket_protect::connect_tcp_host_port(&config.server_host, config.server_port).await?;
    let options = &config.options;
    if !options.http_mask {
        return Ok(Box::new(stream));
    }
    let host = if options.http_mask_host.is_empty() {
        &config.server_host
    } else {
        &options.http_mask_host
    };
    let mut stream: BoxedTransportStream = if options.http_mask_tls {
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .context("Sudoku HTTPMask TLS server name")?;
        Box::new(
            tokio_rustls::TlsConnector::from(tls::client_config(false))
                .connect(name, stream)
                .await?,
        )
    } else {
        Box::new(stream)
    };
    if options.http_mask_mode == "legacy" {
        // Fallback host is the configured server host; it must
        // never inject header lines.
        ensure!(
            !host.is_empty()
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric()
                        || matches!(c, '-' | '.' | ':' | '[' | ']' | '_')),
            "invalid Sudoku HTTPMask host"
        );
        stream
            .write_all(
                format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n")
                    .as_bytes(),
            )
            .await?;
        return Ok(stream);
    }
    let seed = sudoku_key_seed(&config.key)?;
    // v3 only: a fresh nonce per dial, so concurrent
    // connections from this client never collide with each
    // other under the server's one-time token burning.
    // Servers older than v3 (including the official Go peer)
    // reject this token; upgrade the server first — it
    // accepts v1/v2/v3, so old clients are not cut off.
    let header = (
        "Authorization".into(),
        format!(
            "Bearer {}",
            URL_SAFE_NO_PAD.encode(auth_v3(&seed, &path(options), timestamp()?)?)
        ),
    );
    let transport =
        VlessTransportConfig::websocket(Some(path(options)), Some(host.to_string()), vec![header]);
    Ok(Box::new(
        vless_websocket::client(stream, &transport, host).await?,
    ))
}
pub(super) async fn server(
    mut stream: TcpStream,
    options: &SudokuOptions,
    seeds: &[String],
    token_replays: &WsTokenReplays,
) -> Result<BoxedTransportStream> {
    if !options.http_mask {
        return Ok(Box::new(stream));
    }
    let mut probe = [0; 4];
    stream.read_exact(&mut probe).await?;
    let (reader, writer) = stream.into_split();
    let mut stream = tokio::io::join(std::io::Cursor::new(probe).chain(reader), writer);
    if !matches!(
        &probe,
        b"GET " | b"POST" | b"HEAD" | b"PUT " | b"OPTI" | b"PATC" | b"DELE"
    ) {
        return Ok(Box::new(stream));
    }
    let request = vless_http::read_http_head(&mut stream).await?;
    // Legacy's Upgrade header is camouflage: its body is still the raw
    // Sudoku stream, not WebSocket frames.
    if options.http_mask_mode == "legacy" {
        return Ok(Box::new(stream));
    }
    ensure!(
        vless_http::header_value(&request, "Upgrade")
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket")),
        "Sudoku requires a WebSocket upgrade"
    );
    ensure!(
        options.http_mask_mode == "ws",
        "Sudoku WebSocket mode is disabled"
    );
    let uri = request
        .split_whitespace()
        .nth(1)
        .context("Sudoku HTTP request URI missing")?;
    let query_token = uri
        .split_once('?')
        .and_then(|(_, query)| query.split('&').find_map(|part| part.strip_prefix("auth=")));
    let token = vless_http::header_value(&request, "Authorization")
        .or(query_token)
        .context("Sudoku WebSocket authorization missing")?;
    let token = URL_SAFE_NO_PAD.decode(token.strip_prefix("Bearer ").unwrap_or(token))?;
    // The request path must be the configured one; the v2/v3
    // MAC binds it too. Seeds arrive precomputed from the
    // credential cache (recomputing sudoku_key_seed per user
    // per connection was an unauthenticated
    // scalar-multiplication amplifier).
    let request_path = uri.split('?').next().unwrap_or(uri);
    ensure!(
        request_path == path(options),
        "invalid Sudoku WebSocket path"
    );
    // v1/v2 (legacy clients) and v3 (nonce, current client)
    // are all accepted; whichever matched is burned exactly
    // once, so replaying a captured token of any version is
    // rejected while fresh v3 dials never collide.
    let matched_seed = verify_ws_auth(seeds, request_path, &token, timestamp()?)?;
    token_replays.check_and_store(matched_seed, &token)?;
    let transport = VlessTransportConfig::websocket(Some(path(options)), None, Vec::new());
    let request = request.replacen(uri, uri.split('?').next().unwrap(), 1);
    Ok(Box::new(
        vless_websocket::server_with_head(stream, &transport, &request).await?,
    ))
}
