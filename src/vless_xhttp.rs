//! XHTTP (SplitHTTP) transport, server and client (stream-one,
//! stream-up and packet-up).
//!
//! Wire behavior follows Xray-core's SplitHTTP implementation,
//! verified against the real Xray 26.11.9 binary (mode matrix,
//! extra-field placements, padding validation):
//!
//! - `stream-one`: one request, upload body + download response body.
//! - `stream-up`: one download GET plus one (rotatable) upload
//!   request with a chunked/streaming body, joined by session id.
//! - `packet-up`: one download GET plus many sequenced upload
//!   requests, joined by session id, reordered by sequence number.
//! - `auto` (the Xray default when no mode is configured): server
//!   accepts all three; the Aerion client speaks stream-one.
//!
//! Server mode gating matches Xray's matrix: a `stream-one` server
//! accepts only stream-one, `stream-up` also accepts stream-one,
//! `packet-up` accepts only packet-up, `auto` accepts everything.
//! One deliberate deviation (improvement): a download GET against a
//! `stream-one` server is rejected immediately instead of being
//! held open forever as Xray does. Unknown `extra` fields are
//! warn-ignored (like Xray's JSON decoder) so a panel field this
//! build does not know yet cannot kill the node.

use crate::vless_transport::{BoxedTransportStream, VlessTransportConfig};
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf, WriteHalf,
    duplex, split,
};
use tokio::sync::{Notify, mpsc};

// 1 MiB: chunks are queued pre-auth (stream-one read task), so
// cap x queue depth is the per-connection memory bound. Real
// clients frame far smaller chunks (relay buffers are 128 KiB).
const MAX_XHTTP_CHUNK: usize = 1024 * 1024;
const MAX_XHTTP_LINE: usize = 4096;
// 1 MiB matches Go's default MaxHeaderBytes: header/cookie-placed
// packet-up data lives in the head, and a 100 KB post at a small
// uplinkChunkSize already exceeds 64 KiB of headers.
const MAX_HTTP_HEAD: usize = 1024 * 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// A session that never completes (no download, or no upload ever)
/// is reaped after this long. Established sessions may idle
/// indefinitely, like a plain TCP connection.
const INCOMPLETE_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 4096;
/// Pre-auth session limits. A session id is an unauthenticated
/// bearer token: anyone who can reach the inbound can create
/// sessions (spawning a handler that waits for VLESS auth) or, with
/// a known/guessed id, join someone else's session. The bounds
/// below keep that from filling the whole table or preempting a
/// legitimate session, while staying far above what a real client
/// needs (its legs join within a round-trip or two, so incomplete
/// sessions are transient):
///
/// - at most `MAX_INCOMPLETE_SESSIONS` sessions may be waiting for
///   their second leg at once, so established sessions keep the
///   rest of the table;
/// - at most `MAX_INCOMPLETE_PER_IP` of those from one source IP,
///   so a single source cannot saturate even the incomplete pool;
/// - at most `MAX_NEW_SESSIONS_PER_IP_PER_MIN` new sessions per
///   source IP per minute, bounding create/reap churn;
/// - a session is bound to the source IP of its first leg: later
///   legs from a different IP are rejected without touching the
///   session (known-id injection / download-leg preemption from
///   another address). Operators fronting XHTTP with a CDN whose
///   egress IP differs per connection can disable binding with
///   `AERION_XHTTP_BIND_SESSION_IP=0`.
const MAX_INCOMPLETE_SESSIONS: usize = 1024;
const MAX_INCOMPLETE_PER_IP: usize = 128;
const MAX_NEW_SESSIONS_PER_IP_PER_MIN: usize = 600;
/// Hard cap on out-of-order packet bytes buffered per session,
/// on top of the `scMaxBufferedPosts` packet-count limit.
const MAX_BUFFERED_PACKET_BYTES: usize = 32 * 1024 * 1024;
/// audit28 M07 + audit29 M06/M07: pre-auth buffered-byte
/// budgets. Out-of-order posts are unauthenticated memory
/// until the handler has plausibly authenticated: seq 0
/// alone does not prove that (a 1-byte seq 0 followed by a
/// gap used to exit the budget entirely), so accounting
/// continues while delivered bytes are below a full VLESS
/// header and the session is younger than the handshake
/// window. Backpressure waiters' bodies count against the
/// same per-IP/global budget while they wait. The global
/// and per-IP counters are process-wide, not per session
/// table (audit29 L11: multiple inbounds multiplied them).
const MAX_PREAUTH_BUFFERED_BYTES_PER_SESSION: usize = 2 * 1024 * 1024;
const MAX_PREAUTH_BUFFERED_BYTES_PER_IP: usize = 8 * 1024 * 1024;
const MAX_PREAUTH_BUFFERED_BYTES_GLOBAL: usize = 64 * 1024 * 1024;
/// Delivered-to-handler bytes after which VLESS auth has
/// either succeeded or the handler is closing. audit30
/// M30-3-3: 1024 was deterministicly filled by a VLESS
/// Encryption client hello alone (IV + MLKEM relay =
/// 1104B, public material, no user auth), exiting gap
/// accounting while the handler still waited for PFS
/// material. audit31 M31-X1: the 96KiB bound that
/// replaced it was still fillable, because the PFS
/// segment's sealed length was a peer-controlled u16
/// checked only from below in vless_encryption.rs: a
/// valid NFS seal of an over-long PFS plaintext (up to
/// 65535B) plus maximum client padding (65535B) plus
/// hello/length fields delivered ~132210B before the
/// VLESS header was even read. (The encryption-side root
/// fix now pins that sealed length to exactly 1232B; this
/// bound is kept as defence in depth and does not rely on
/// it.) The bound must therefore
/// exceed everything the handler can consume before
/// the auth decision, plus what the pump can have
/// delivered into the session pipe unconsumed:
/// IV + up to 8 relays/hashes (~8944B) + sealed length
/// (18B) + PFS segment (<=65535B) + sealed padding
/// length (18B) + client padding (<=65535B) + one
/// maximum encryption record carrying the VLESS header
/// (16640B) ~= 157KiB consumed, + SESSION_PIPE_CAPACITY
/// (64KiB) delivered-but-unconsumed ~= 221KiB. 256KiB
/// clears that with margin, so crossing it means the
/// handler kept consuming past the auth decision. This
/// remains an approximation of a real auth signal
/// (recorded residual); it is no longer fillable by
/// handshake material alone.
const PREAUTH_DELIVERED_BYTES: u64 = 256 * 1024;
/// Session age after which the handler handshake timeout
/// has closed an unauthenticated session anyway: base 15s
/// plus encryption padding gaps (up to 2x60s) + VLESS header
/// read, rounded up (audit30 M30-3-3).
const PREAUTH_ACCOUNTING_WINDOW: Duration = Duration::from_secs(180);
/// audit29 M06: per-session backpressure waiter caps. A
/// legitimate client posts with bounded concurrency; excess
/// waiters are rejected (retryable) instead of queueing
/// unaccounted bodies.
const MAX_WAITING_POSTS_PER_SESSION: usize = 64;
const MAX_WAITING_BYTES_PER_SESSION: usize = 16 * 1024 * 1024;
/// audit31 L31-3-3: how long a backpressure waiter (or a
/// duplicate of one) is held before the post is answered
/// with a retryable 429. The old hold was BODY_IDLE_TIMEOUT
/// (120s) followed by session close: the Aerion client's
/// 30s response-head bound fired first, so backpressure
/// killed the upload instead of signalling retry, and a
/// waiter expiry destroyed the session for every other
/// post. 15s stays inside the client's head bound with
/// room for the body write, and expiry is a 429, never a
/// session close.
const WAITER_HOLD_TIMEOUT: Duration = Duration::from_secs(15);
/// audit31 L31-3-4: body-read budget charges are batched
/// at this granularity (declared chunk sizes accumulate
/// until a batch is due), so a 1-byte-chunk/frame post
/// cannot turn into a million global-budget lock
/// acquisitions and reservation records. The charge lag
/// is below one batch per leg; declared chunks at or
/// above the batch size are charged in full before their
/// payload is read (audit31 M31-X3).
const BODY_CHARGE_BATCH: usize = 16 * 1024;
/// audit31 M31-X5: before a body-stage rejection (429
/// budget full, oversize) is written on HTTP/1.1, the
/// already-declared body is read and discarded up to
/// these bounds. Closing a socket with unread body bytes
/// in the receive buffer makes TCP answer RST, which can
/// discard the rejection head before the client reads it
/// (the Aerion client writes the whole post before
/// reading the response), silently breaking 429 retry.
const REJECT_DRAIN_MAX_BYTES: usize = 8 * 1024 * 1024;
const REJECT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// audit32 M-1 (auditor6): exempt (in-order/duplicate)
/// body reads in a pre-auth session are capped per
/// session. The exemption itself is load-bearing (seq 0
/// must not be budget-blocked by gap waiters), but it
/// used to be unlimited per seq: a thousand concurrent
/// legs all POSTing seq 0 (or an already-delivered seq)
/// each read a full post into memory unaccounted, and
/// the accept-stage waiter caps only applied after the
/// read. Now only the first concurrent reader of a seq
/// is exempt, total exempt legs/bytes per pre-auth
/// session are capped, and excess readers charge the
/// pre-auth budget like gap posts (429 + drain when the
/// pool cannot cover half). The first in-order reader
/// bypasses the leg/byte caps so seq 0 (or whichever seq
/// the pump waits for) is never the one blocked.
/// 32 legs matches the Aerion client's packet-up
/// concurrency clamp; 16MiB matches the waiter byte cap.
const MAX_EXEMPT_READERS_PER_SESSION: usize = 32;
const MAX_EXEMPT_READER_BYTES_PER_SESSION: usize = 16 * 1024 * 1024;
/// audit33 M-1 (auditor6): the per-session exempt cap
/// alone left the multi-session aggregate unbounded --
/// one in-order reader per session (seq 0, or seq 1
/// after an established download leg released the
/// incomplete slot) times hundreds of sessions from one
/// IP pinned hundreds of MiB of unaccounted read body.
/// Exempt readers therefore also reserve against a
/// process-wide exempt budget, per source-IP bucket and
/// globally, accounted SEPARATELY from the pre-auth
/// gap-post pool above: gap waiters filling that pool
/// still cannot starve seq 0, and exempt readers cannot
/// starve gap accounting either. Inside the exempt
/// budget the top slice is reserved for in-order seq-0
/// readers (the post that drains a session): duplicate
/// and in-order seq>0 readers are admitted only below
/// the non-priority caps, seq-0 readers up to the full
/// caps, so a flood of duplicate/seq>0 exempt readers
/// cannot lock out a fresh session's seq 0. Readers
/// past the caps charge the pre-auth pool like gap
/// posts (429 + drain when it cannot half-cover), never
/// a session kill. Admission is others-based (admit
/// while other readers are below the cap), so a single
/// post larger than the cap (large `max_post_bytes`
/// config) still reads exempt instead of 429-looping
/// forever; the aggregate overshoot is one reader plus
/// sub-batch growth lag, as with the per-session cap.
const MAX_EXEMPT_READER_BYTES_PER_IP: usize = 24 * 1024 * 1024;
const MAX_EXEMPT_READER_BYTES_PER_IP_NON_SEQ0: usize = 16 * 1024 * 1024;
const MAX_EXEMPT_READER_BYTES_GLOBAL: usize = 96 * 1024 * 1024;
const MAX_EXEMPT_READER_BYTES_GLOBAL_NON_SEQ0: usize = 64 * 1024 * 1024;
const MAX_EXEMPT_READERS_PER_IP: usize = 128;
const MAX_EXEMPT_READERS_PER_IP_NON_SEQ0: usize = 96;
const MAX_EXEMPT_READERS_GLOBAL: usize = 1024;
const MAX_EXEMPT_READERS_GLOBAL_NON_SEQ0: usize = 768;
/// audit32 L32-3-3: a closed session id is tombstoned
/// for this long. Reset/429 post retries that arrive
/// after the session closed used to resurrect a fresh
/// session under the same id and get acked into a
/// black hole (gap posts buffered, seq 0 fed to a new
/// handler's auth). The TTL covers the client's whole
/// post retry budget (120s) with margin; legitimate
/// clients mint a fresh random id per session, so reuse
/// inside the window is a retry of a dead session and
/// gets a loud 400 instead of a fake ack. The map is
/// capped so create/close churn cannot grow it without
/// bound. audit33 L33-3-1/L-2: the cap used to evict
/// the oldest entry, so ~8192 distributed create+close
/// cycles inside the TTL flushed a victim's tombstone
/// and resurrected the black hole. Unexpired entries
/// are now never evicted: tombstones are bucketed by
/// owner IP (one source's churn fills only its own
/// bucket) and a full bucket / full map rejects NEW
/// session creation with 503 until entries expire,
/// transferring the churn cost back to the churner.
/// The per-IP cap sits above what the creation-rate
/// limit can produce inside one TTL (600/min x 3min),
/// so a legitimate single source never reaches it by
/// creating sessions; only a mass close of long-lived
/// sessions can, and then new sessions wait out the
/// TTL loudly instead of silently losing tombstones.
const CLOSED_SESSION_TOMBSTONE_TTL: Duration = Duration::from_secs(180);
const MAX_CLOSED_SESSION_TOMBSTONES: usize = 8192;
const MAX_CLOSED_SESSION_TOMBSTONES_PER_IP: usize = 2048;
const DEFAULT_MAX_POST_BYTES: usize = 1_000_000;
const DEFAULT_MAX_BUFFERED_POSTS: usize = 30;
const SESSION_PIPE_CAPACITY: usize = 64 * 1024;
const DOWNLINK_QUEUE: usize = 32;
/// How long downlink data waits for a download leg to (re)attach
/// before the session is closed. Bounds sessions whose download
/// leg vanished; an attached leg idling is unaffected.
const DOWNLOAD_REATTACH_TIMEOUT: Duration = Duration::from_secs(120);

// ---------------------------------------------------------------------------
// Options (`extra`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Placement {
    Path,
    Query,
    Header,
    Cookie,
    QueryInHeader,
    Body,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PaddingMethod {
    RepeatX,
    Tokenish,
}

pub struct XhttpOptions {
    pub headers: Vec<(String, String)>,
    no_grpc_header: bool,
    no_sse_header: bool,
    padding_bytes: (u32, u32),
    padding_obfs: bool,
    padding_key: String,
    padding_header: String,
    padding_placement: Placement,
    padding_method: PaddingMethod,
    uplink_method: String,
    session_placement: Placement,
    session_key: String,
    session_table: Option<String>,
    session_length: (u32, u32),
    seq_placement: Placement,
    seq_key: String,
    uplink_data_placement: Placement,
    uplink_data_key: String,
    uplink_chunk_size: usize,
    max_post_bytes: usize,
    max_buffered_posts: usize,
    stream_up_server_secs: (u32, u32),
    download_settings_present: bool,
    sessions: Arc<SessionTable>,
}

impl std::fmt::Debug for XhttpOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpOptions")
            .field("headers", &"<redacted>")
            .field("no_grpc_header", &self.no_grpc_header)
            .field("no_sse_header", &self.no_sse_header)
            .field("padding_bytes", &self.padding_bytes)
            .field("padding_obfs", &self.padding_obfs)
            .field("uplink_method", &self.uplink_method)
            .field("max_post_bytes", &self.max_post_bytes)
            .field("max_buffered_posts", &self.max_buffered_posts)
            .finish_non_exhaustive()
    }
}

impl PartialEq for XhttpOptions {
    fn eq(&self, other: &Self) -> bool {
        // The session table is runtime state, not configuration.
        self.headers == other.headers
            && self.no_grpc_header == other.no_grpc_header
            && self.no_sse_header == other.no_sse_header
            && self.padding_bytes == other.padding_bytes
            && self.padding_obfs == other.padding_obfs
            && self.padding_key == other.padding_key
            && self.padding_header == other.padding_header
            && self.padding_placement == other.padding_placement
            && self.padding_method == other.padding_method
            && self.uplink_method == other.uplink_method
            && self.session_placement == other.session_placement
            && self.session_key == other.session_key
            && self.session_table == other.session_table
            && self.session_length == other.session_length
            && self.seq_placement == other.seq_placement
            && self.seq_key == other.seq_key
            && self.uplink_data_placement == other.uplink_data_placement
            && self.uplink_data_key == other.uplink_data_key
            && self.uplink_chunk_size == other.uplink_chunk_size
            && self.max_post_bytes == other.max_post_bytes
            && self.max_buffered_posts == other.max_buffered_posts
            && self.stream_up_server_secs == other.stream_up_server_secs
    }
}
impl Eq for XhttpOptions {}

impl Default for XhttpOptions {
    fn default() -> Self {
        Self {
            headers: Vec::new(),
            no_grpc_header: false,
            no_sse_header: false,
            padding_bytes: (100, 1000),
            padding_obfs: false,
            padding_key: "x_padding".to_string(),
            padding_header: "X-Padding".to_string(),
            padding_placement: Placement::QueryInHeader,
            padding_method: PaddingMethod::RepeatX,
            uplink_method: "POST".to_string(),
            session_placement: Placement::Path,
            session_key: "x_session".to_string(),
            session_table: None,
            session_length: (0, 0),
            seq_placement: Placement::Path,
            seq_key: "x_seq".to_string(),
            uplink_data_placement: Placement::Body,
            uplink_data_key: "x_data".to_string(),
            uplink_chunk_size: 0,
            max_post_bytes: DEFAULT_MAX_POST_BYTES,
            max_buffered_posts: DEFAULT_MAX_BUFFERED_POSTS,
            stream_up_server_secs: (20, 80),
            download_settings_present: false,
            sessions: Arc::new(SessionTable::default()),
        }
    }
}

fn parse_range(value: &serde_json::Value, field: &str) -> Result<(i64, i64)> {
    match value {
        serde_json::Value::Number(n) => {
            let v = n
                .as_i64()
                .with_context(|| format!("XHTTP extra.{field} must be an integer or range"))?;
            Ok((v, v))
        }
        serde_json::Value::String(s) => {
            let s = s.trim();
            if let Some((a, b)) = s.split_once('-') {
                // Negative single values ("-5") split into ("", "5");
                // treat a leading '-' as a plain negative integer.
                if a.is_empty() {
                    let v: i64 = s
                        .parse()
                        .with_context(|| format!("XHTTP extra.{field} has invalid range {s:?}"))?;
                    return Ok((v, v));
                }
                let lo: i64 = a
                    .trim()
                    .parse()
                    .with_context(|| format!("XHTTP extra.{field} has invalid range {s:?}"))?;
                let hi: i64 = b
                    .trim()
                    .parse()
                    .with_context(|| format!("XHTTP extra.{field} has invalid range {s:?}"))?;
                Ok((lo, hi))
            } else {
                let v: i64 = s
                    .parse()
                    .with_context(|| format!("XHTTP extra.{field} has invalid range {s:?}"))?;
                Ok((v, v))
            }
        }
        _ => bail!("XHTTP extra.{field} must be an integer or \"lo-hi\" range string"),
    }
}

fn range_u32(value: &serde_json::Value, field: &str, max: i64) -> Result<(u32, u32)> {
    let (lo, hi) = parse_range(value, field)?;
    ensure!(
        lo >= 0 && hi >= 0 && lo <= max && hi <= max,
        "XHTTP extra.{field} range {lo}-{hi} is outside 0-{max}"
    );
    ensure!(lo <= hi, "XHTTP extra.{field} range {lo}-{hi} has lo > hi");
    Ok((lo as u32, hi as u32))
}

fn extra_str<'a>(
    map: &'a serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Option<&'a str>> {
    match map.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => bail!("XHTTP extra.{field} must be a string"),
    }
}

fn extra_bool(
    map: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Option<bool>> {
    match map.get(field) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => bail!("XHTTP extra.{field} must be a boolean"),
    }
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

impl XhttpOptions {
    pub fn parse(mode: &str, extra: Option<&serde_json::Value>) -> Result<Self> {
        let mut options = Self::default();
        let Some(extra) = extra else {
            return Ok(options);
        };
        if extra.is_null() {
            return Ok(options);
        }
        let map = extra
            .as_object()
            .context("XHTTP extra must be a JSON object")?;
        for (key, value) in map {
            if value.is_null() {
                continue;
            }
            match key.as_str() {
                "noGRPCHeader" => options.no_grpc_header = extra_bool(map, key)?.unwrap_or(false),
                "noSSEHeader" => options.no_sse_header = extra_bool(map, key)?.unwrap_or(false),
                "xPaddingBytes" => {
                    let range = range_u32(value, key, 65536)?;
                    // Xray treats 0-0 as "use the default range",
                    // not as padding disabled (verified: a 0-0
                    // client still sends 100-1000 padding).
                    if range != (0, 0) {
                        options.padding_bytes = range;
                    }
                }
                "xPaddingObfsMode" => options.padding_obfs = extra_bool(map, key)?.unwrap_or(false),
                "xPaddingKey" => {
                    if let Some(v) = extra_str(map, key)?.filter(|v| !v.is_empty()) {
                        ensure!(
                            valid_token(v),
                            "XHTTP extra.xPaddingKey {v:?} is not a valid token"
                        );
                        options.padding_key = v.to_string();
                    }
                }
                "xPaddingHeader" => {
                    if let Some(v) = extra_str(map, key)?.filter(|v| !v.is_empty()) {
                        ensure!(
                            valid_token(v),
                            "XHTTP extra.xPaddingHeader {v:?} is not a valid header name"
                        );
                        options.padding_header = v.to_string();
                    }
                }
                "xPaddingPlacement" => {
                    options.padding_placement = match extra_str(map, key)? {
                        Some("query") => Placement::Query,
                        Some("header") => Placement::Header,
                        Some("cookie") => Placement::Cookie,
                        Some("queryInHeader") => Placement::QueryInHeader,
                        other => bail!("unsupported XHTTP padding placement {other:?}"),
                    };
                }
                "xPaddingMethod" => {
                    options.padding_method = match extra_str(map, key)? {
                        Some("repeat-x") => PaddingMethod::RepeatX,
                        Some("tokenish") => PaddingMethod::Tokenish,
                        other => bail!("unsupported XHTTP padding method {other:?}"),
                    };
                }
                "uplinkHTTPMethod" => {
                    if let Some(v) = extra_str(map, key)?.filter(|v| !v.trim().is_empty()) {
                        let method = v.trim().to_ascii_uppercase();
                        ensure!(
                            valid_token(&method),
                            "XHTTP extra.uplinkHTTPMethod {v:?} is not a valid HTTP method"
                        );
                        options.uplink_method = method;
                    }
                }
                "sessionIDPlacement" => {
                    options.session_placement = match extra_str(map, key)? {
                        Some("path") => Placement::Path,
                        Some("query") => Placement::Query,
                        Some("header") => Placement::Header,
                        Some("cookie") => Placement::Cookie,
                        other => bail!("unsupported XHTTP session placement {other:?}"),
                    };
                }
                "sessionIDKey" => {
                    if let Some(v) = extra_str(map, key)?.filter(|v| !v.is_empty()) {
                        ensure!(
                            valid_token(v),
                            "XHTTP extra.sessionIDKey {v:?} is not a valid token"
                        );
                        options.session_key = v.to_string();
                    }
                }
                "sessionIDTable" => {
                    if let Some(v) = extra_str(map, key)?.filter(|v| !v.is_empty()) {
                        ensure!(
                            v.len() <= 256 && v.bytes().all(|b| b.is_ascii_graphic() && b != b'/'),
                            "XHTTP extra.sessionIDTable must be printable ASCII without '/'"
                        );
                        options.session_table = Some(v.to_string());
                    }
                }
                "sessionIDLength" => {
                    options.session_length = range_u32(value, key, 256)?;
                }
                "seqPlacement" => {
                    options.seq_placement = match extra_str(map, key)? {
                        Some("path") => Placement::Path,
                        Some("query") => Placement::Query,
                        Some("header") => Placement::Header,
                        Some("cookie") => Placement::Cookie,
                        other => bail!("unsupported XHTTP seq placement {other:?}"),
                    };
                }
                "seqKey" => {
                    if let Some(v) = extra_str(map, key)?.filter(|v| !v.is_empty()) {
                        ensure!(
                            valid_token(v),
                            "XHTTP extra.seqKey {v:?} is not a valid token"
                        );
                        options.seq_key = v.to_string();
                    }
                }
                "uplinkDataPlacement" => {
                    options.uplink_data_placement = match extra_str(map, key)? {
                        Some("body") => Placement::Body,
                        Some("header") => Placement::Header,
                        Some("cookie") => Placement::Cookie,
                        other => bail!("unsupported XHTTP uplink data placement {other:?}"),
                    };
                }
                "uplinkDataKey" => {
                    if let Some(v) = extra_str(map, key)?.filter(|v| !v.is_empty()) {
                        ensure!(
                            valid_token(v),
                            "XHTTP extra.uplinkDataKey {v:?} is not a valid token"
                        );
                        options.uplink_data_key = v.to_string();
                    }
                }
                "uplinkChunkSize" => {
                    let (lo, _) = parse_range(value, key)?;
                    ensure!(
                        (0..=65536).contains(&lo),
                        "XHTTP extra.uplinkChunkSize {lo} is outside 0-65536"
                    );
                    options.uplink_chunk_size = lo as usize;
                }
                "scMaxEachPostBytes" => {
                    let (_, hi) = range_u32(value, key, 64 * 1024 * 1024)?;
                    if hi > 0 {
                        options.max_post_bytes = hi as usize;
                    }
                }
                "scMinPostsIntervalMs" => {
                    // Client-side packet pacing; validated so a typo
                    // fails loudly, no server behavior.
                    range_u32(value, key, 60_000)?;
                }
                "scMaxBufferedPosts" => {
                    let (lo, _) = parse_range(value, key)?;
                    ensure!(
                        (0..=100_000).contains(&lo),
                        "XHTTP extra.scMaxBufferedPosts {lo} is outside 0-100000"
                    );
                    if lo > 0 {
                        options.max_buffered_posts = lo as usize;
                    }
                }
                "scStreamUpServerSecs" => {
                    options.stream_up_server_secs = range_u32(value, key, 86400)?;
                }
                "headers" => {
                    let headers = value
                        .as_object()
                        .context("XHTTP extra.headers must be a JSON object")?;
                    for (name, v) in headers {
                        ensure!(
                            !name.eq_ignore_ascii_case("host"),
                            "XHTTP extra.headers can't contain \"host\"; use the top-level host"
                        );
                        ensure!(
                            valid_token(name),
                            "XHTTP extra.headers name {name:?} is not a valid header name"
                        );
                        let v = v.as_str().with_context(|| {
                            format!("XHTTP extra.headers.{name} must be a string")
                        })?;
                        ensure!(
                            v.bytes()
                                .all(|byte| byte == b'\t' || byte >= 0x20 && byte != 0x7f),
                            "XHTTP extra.headers.{name} contains control characters"
                        );
                        options.headers.push((name.clone(), v.to_string()));
                    }
                }
                "xmux" => {
                    // Client connection-reuse tuning. The server
                    // accepts any reuse pattern, so this is a
                    // documented no-op here (Xray's server likewise
                    // ignores it); validate the shape so typos in
                    // range fields still fail at apply time.
                    let xmux = value
                        .as_object()
                        .context("XHTTP extra.xmux must be a JSON object")?;
                    for (k, v) in xmux {
                        match k.as_str() {
                            "maxConcurrency" | "maxConnections" | "cMaxReuseTimes"
                            | "hMaxRequestTimes" | "hMaxReusableSecs" => {
                                parse_range(v, &format!("xmux.{k}"))?;
                            }
                            "hKeepAlivePeriod" => {
                                parse_range(v, "xmux.hKeepAlivePeriod")?;
                            }
                            other => {
                                tracing::warn!(
                                    "ignoring unsupported XHTTP extra.xmux field {other:?}"
                                )
                            }
                        }
                    }
                }
                "downloadSettings" => {
                    // Client-only: tells the client where to open the
                    // download leg. On the server this inbound simply
                    // receives whichever legs arrive at it (Xray's
                    // server also ignores it). Validate it is an
                    // object so a malformed panel value fails loudly.
                    ensure!(
                        value.is_object(),
                        "XHTTP extra.downloadSettings must be a JSON object"
                    );
                    options.download_settings_present = true;
                }
                other => {
                    // Xray's JSON decoder ignores unknown extra
                    // fields; killing the node for a panel field
                    // we don't know yet is worse than ignoring it.
                    tracing::warn!("ignoring unsupported XHTTP extra field {other:?}");
                }
            }
        }
        // Cross-field rules mirror Xray's SplitHTTPConfig.Build.
        if options.uplink_data_placement != Placement::Body && mode != "packet-up" {
            bail!(
                "XHTTP uplinkDataPlacement can be header/cookie only in packet-up mode (mode is {mode})"
            );
        }
        if options.uplink_method == "GET" && mode != "packet-up" {
            bail!("XHTTP uplinkHTTPMethod can be GET only in packet-up mode (mode is {mode})");
        }
        if let Some(table) = &options.session_table {
            // Xray rejects tables too small to carry enough entropy
            // for the configured length.
            let distinct = {
                let mut seen = [false; 128];
                for b in table.bytes() {
                    seen[b as usize] = true;
                }
                seen.iter().filter(|s| **s).count()
            };
            let length = if options.session_length.1 > 0 {
                options.session_length.1
            } else {
                16
            };
            ensure!(
                distinct >= 2 && (distinct as f64).log2() * f64::from(length) >= 32.0,
                "XHTTP sessionIDTable or sessionIDLength is too small"
            );
            if options.session_length == (0, 0) {
                options.session_length = (16, 16);
            }
        }
        Ok(options)
    }

    fn padding_value(&self) -> String {
        let bytes = random_range(self.padding_bytes.0, self.padding_bytes.1);
        // Tokenish encodes the byte count at 5 chars per 4 bytes
        // (10 bytes -> 13 chars, 100 -> 125; verified vs Xray).
        let len = match self.padding_method {
            PaddingMethod::RepeatX => bytes as usize,
            PaddingMethod::Tokenish => (bytes as usize * 5).div_ceil(4),
        };
        match self.padding_method {
            PaddingMethod::RepeatX => "X".repeat(len),
            PaddingMethod::Tokenish => {
                const TABLE: &[u8] =
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
                (0..len)
                    .map(|_| TABLE[(random_u64() % TABLE.len() as u64) as usize] as char)
                    .collect()
            }
        }
    }

    /// Response padding header(s), mirroring Xray: legacy mode and
    /// header/queryInHeader placements use a header, cookie uses
    /// Set-Cookie, query placement has nowhere to put it.
    fn response_padding_headers(&self) -> Vec<(String, String)> {
        if self.padding_bytes.1 == 0 {
            return Vec::new();
        }
        let value = self.padding_value();
        if !self.padding_obfs {
            return vec![("X-Padding".to_string(), value)];
        }
        match self.padding_placement {
            Placement::Header => vec![(self.padding_header.clone(), value)],
            Placement::QueryInHeader => {
                vec![(
                    self.padding_header.clone(),
                    format!("?{}={value}", self.padding_key),
                )]
            }
            Placement::Cookie => {
                vec![(
                    "Set-Cookie".to_string(),
                    format!("{}={value}; Path=/", self.padding_key),
                )]
            }
            _ => Vec::new(),
        }
    }

    fn validate_padding(&self, request: &ParsedRequest) -> Result<()> {
        let (min, max) = self.padding_bytes;
        if max == 0 {
            return Ok(());
        }
        let value: Option<String> = if !self.padding_obfs {
            // Legacy shape: Referer: http://host/path/?x_padding=XXX
            request.header("referer").and_then(|referer| {
                let query = referer.split_once('?')?.1;
                query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("x_padding=").map(str::to_string))
            })
        } else {
            match self.padding_placement {
                Placement::Query => request.query_value(&self.padding_key),
                Placement::Header => request.header(&self.padding_header).map(str::to_string),
                Placement::Cookie => request.cookie_value(&self.padding_key),
                Placement::QueryInHeader => request.header(&self.padding_header).and_then(|v| {
                    let query = v.trim().strip_prefix('?')?;
                    query.split('&').find_map(|pair| {
                        pair.split_once('=')
                            .and_then(|(k, val)| (k == self.padding_key).then(|| val.to_string()))
                    })
                }),
                _ => None,
            }
        };
        let Some(value) = value else {
            ensure!(min == 0, "XHTTP request is missing padding");
            return Ok(());
        };
        let len = value.len() as u32;
        let (min_len, max_len) = match self.padding_method {
            PaddingMethod::RepeatX => (min, max),
            PaddingMethod::Tokenish => ((min * 5).div_ceil(4), (max * 5).div_ceil(4)),
        };
        ensure!(
            len >= min_len && len <= max_len,
            "XHTTP padding length {len} outside {min_len}-{max_len}"
        );
        match self.padding_method {
            PaddingMethod::RepeatX => {
                ensure!(
                    value.bytes().all(|b| b == b'X'),
                    "XHTTP padding is not repeat-x"
                );
            }
            _ => {
                ensure!(
                    value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                    "XHTTP padding is not tokenish"
                );
            }
        }
        Ok(())
    }

    fn validate_session_id(&self, session: &str) -> Result<()> {
        ensure!(
            !session.is_empty() && session.len() <= 256,
            "XHTTP session id length is invalid"
        );
        if let Some(table) = &self.session_table {
            let (min, max) = self.session_length;
            ensure!(
                session.len() as u32 >= min && session.len() as u32 <= max,
                "XHTTP session id length {} outside {min}-{max}",
                session.len()
            );
            ensure!(
                session.bytes().all(|b| table.as_bytes().contains(&b)),
                "XHTTP session id contains characters outside sessionIDTable"
            );
        } else {
            // No table: require enough length that ids cannot be
            // guessed or pre-occupied by an attacker binding a
            // short id to their own IP first (Xray's default ids
            // are 22 chars; UUIDs are 36).
            ensure!(
                session.len() >= 16,
                "XHTTP session id is too short ({} < 16)",
                session.len()
            );
            ensure!(
                session
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "XHTTP session id contains invalid characters"
            );
        }
        Ok(())
    }
}

fn random_u64() -> u64 {
    static SEED: AtomicU64 = AtomicU64::new(0);
    let mut state = SEED.load(Ordering::Relaxed);
    if state == 0 {
        // OS seed: time/pid seeds are guessable and correlate
        // across processes started together (padding shape and
        // session ids both draw from this).
        let mut seed = [0u8; 8];
        state = match getrandom::fill(&mut seed) {
            Ok(()) => u64::from_le_bytes(seed) | 1,
            Err(_) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0x9e3779b97f4a7c15);
                now ^ (std::process::id() as u64).rotate_left(32) | 1
            }
        };
    }
    // xorshift64*; padding shape only, not security-sensitive.
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    SEED.store(state, Ordering::Relaxed);
    state.wrapping_mul(0x2545F4914F6CDD1D)
}

fn random_range(min: u32, max: u32) -> u32 {
    if max <= min {
        return min;
    }
    // Rejection sampling: plain modulo is biased.
    let bound = u64::from(max - min + 1);
    let rem = ((u64::MAX % bound) + 1) % bound;
    loop {
        let value = random_u64();
        if value <= u64::MAX - rem {
            return min + (value % bound) as u32;
        }
    }
}

fn random_index(len: usize) -> usize {
    random_range(0, (len - 1) as u32) as usize
}

// ---------------------------------------------------------------------------
// Request parsing / classification
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ParsedRequest {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
}
impl std::fmt::Debug for ParsedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("ParsedRequest").finish_non_exhaustive()
    }
}

impl ParsedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            // audit33 M33-3-1: trim SP/HTAB only. Unicode
            // whitespace (NBSP, VT/FF via Pattern_White_Space)
            // glued to a framing value must stay visible so
            // strict validation rejects it instead of
            // recognising a header a byte-level peer would
            // not.
            .map(|(_, v)| v.trim_matches([' ', '\t']))
    }

    fn query_value(&self, key: &str) -> Option<String> {
        self.query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    }

    fn cookie_value(&self, key: &str) -> Option<String> {
        for (name, value) in &self.headers {
            if !name.eq_ignore_ascii_case("cookie") {
                continue;
            }
            for pair in value.split(';') {
                if let Some((k, v)) = pair.trim().split_once('=')
                    && k.trim() == key
                {
                    return Some(v.trim().to_string());
                }
            }
        }
        None
    }

    fn placement_value(&self, placement: Placement, key: &str) -> Option<String> {
        match placement {
            Placement::Query => self.query_value(key),
            Placement::Header => self.header(key).map(str::to_string),
            Placement::Cookie => self.cookie_value(key),
            _ => None,
        }
    }
}

/// Percent-decode a query component: `+` is a space (form
/// encoding) and `%2F` is a literal slash in the value.
fn percent_decode(value: &str) -> String {
    percent_decode_inner(value, true, false)
}

/// Percent-decode a path (or path segment): `+` is a literal
/// plus (paths are not form-encoded), and `%2F` stays encoded so
/// it can never turn into a segment separator the client did not
/// send as one — session/seq splitting must see the same segment
/// boundaries as the wire.
fn percent_decode_path(value: &str) -> String {
    percent_decode_inner(value, false, true)
}

fn percent_decode_inner(value: &str, plus_as_space: bool, keep_encoded_slash: bool) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            if keep_encoded_slash && byte == b'/' {
                out.extend_from_slice(b"%2F");
            } else {
                out.push(byte);
            }
            i += 3;
        } else if bytes[i] == b'+' && plus_as_space {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        })
        .collect()
}

#[derive(Debug)]
enum RequestKind {
    StreamOne,
    Download { session: String },
    StreamUp { session: String },
    Packet { session: String, seq: u64 },
}

struct Classified {
    kind: RequestKind,
}

/// Error carrying the HTTP status to answer with, so probing
/// requests get Xray-shaped 400/404 responses instead of a bare
/// connection reset.
#[derive(Debug)]
struct HttpReject {
    status: u16,
    message: String,
    /// Server-sent Retry-After (seconds) on a 429, parsed by
    /// the packet-up client so its backoff honours it
    /// (audit31 L31-3-3). Server-side rejects leave it None;
    /// the wire value is written by reject_head/h2_response.
    retry_after: Option<Duration>,
}

impl std::fmt::Display for HttpReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "XHTTP request rejected ({}): {}",
            self.status, self.message
        )
    }
}
impl std::error::Error for HttpReject {}

fn reject<T>(status: u16, message: impl Into<String>) -> Result<T> {
    Err(HttpReject {
        status,
        message: message.into(),
        retry_after: None,
    }
    .into())
}

fn classify(
    request: &ParsedRequest,
    transport: &VlessTransportConfig,
    options: &XhttpOptions,
) -> Result<Classified> {
    let base = transport.path.trim_end_matches('/');
    let rest = if base.is_empty() {
        // Configured path "/" (or empty): every path is under it,
        // segments carry session/seq.
        request.path.as_str()
    } else {
        let Some(rest) = request.path.strip_prefix(base) else {
            return reject(404, format!("unexpected XHTTP path {}", request.path));
        };
        if !(rest.is_empty() || rest.starts_with('/')) {
            return reject(404, format!("unexpected XHTTP path {}", request.path));
        }
        rest
    };
    // Host check mirrors Xray (404 on mismatch) when a host is
    // configured. RsNode only forwards an explicitly configured
    // host, so the connect address never false-rejects.
    if let Some(expected) = transport
        .host
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        let host = request.header("host").unwrap_or_default();
        if normalize_host(host) != normalize_host(expected) {
            return reject(404, format!("unexpected XHTTP host {host}"));
        }
    }
    if let Err(error) = options.validate_padding(request) {
        return reject(400, format!("{error:#}"));
    }
    // audit32 M32-3-1: framing is validated strictly and
    // loudly for every request kind, before any session is
    // touched. Duplicate/illegal Content-Length, a
    // Transfer-Encoding that is not exactly `chunked`
    // (gzip, chunked+gzip, repeated TE headers, ...), and
    // chunked+CL together are request-smuggling shapes
    // behind CDNs: the placed-data path used to swallow
    // the CL parse error as "no body", ack the post, and
    // parse the unread body as the next request head on
    // the reused connection. No legitimate XHTTP client
    // sends any of these; the reject closes the
    // connection (serve_http1 returns after a classify
    // reject), so no body byte can be reinterpreted.
    if let Err(error) = validate_framing(request) {
        return reject(400, format!("{error:#}"));
    }

    let segments: Vec<&str> = rest
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let mut index = 0;
    let mut session = None;
    let mut seq = None;
    if options.session_placement == Placement::Path && index < segments.len() {
        // A lone trailing segment that is all digits while seq is
        // also path-placed is still the session: session comes
        // first in Xray's layout (/path/<session>/<seq>).
        session = Some(percent_decode_path(segments[index]));
        index += 1;
    }
    if options.seq_placement == Placement::Path && index < segments.len() {
        seq = Some(parse_seq(segments[index])?);
        index += 1;
    }
    if index != segments.len() {
        return reject(404, format!("unexpected XHTTP path {}", request.path));
    }
    if session.is_none() && options.session_placement != Placement::Path {
        session = request.placement_value(options.session_placement, &options.session_key);
    }
    if seq.is_none()
        && options.seq_placement != Placement::Path
        && let Some(raw) = request.placement_value(options.seq_placement, &options.seq_key)
    {
        seq = Some(parse_seq(&raw)?);
    }
    if let Some(session_id) = &session
        && let Err(error) = options.validate_session_id(session_id)
    {
        return reject(400, format!("{error:#}"));
    }

    let mode = transport.mode.as_str();
    let kind = match (session, seq) {
        (Some(session), Some(seq)) => {
            if !matches!(mode, "packet-up" | "auto") {
                return reject(
                    400,
                    format!("packet-up request against XHTTP mode {mode} server"),
                );
            }
            if !request.method.eq_ignore_ascii_case(&options.uplink_method) {
                return reject(
                    400,
                    format!(
                        "packet-up method {} does not match uplinkHTTPMethod {}",
                        request.method, options.uplink_method
                    ),
                );
            }
            RequestKind::Packet { session, seq }
        }
        (Some(session), None) => {
            // A session request without seq is the download leg.
            // GET uplinks only exist in packet-up, where packets
            // always carry a seq, so GET here is never an upload.
            if request.method.eq_ignore_ascii_case("GET") {
                if !matches!(mode, "stream-up" | "packet-up" | "auto") {
                    return reject(
                        400,
                        format!("download request against XHTTP mode {mode} server"),
                    );
                }
                RequestKind::Download { session }
            } else if request.method.eq_ignore_ascii_case(&options.uplink_method) {
                if !matches!(mode, "stream-up" | "auto") {
                    return reject(
                        400,
                        format!("stream-up request against XHTTP mode {mode} server"),
                    );
                }
                RequestKind::StreamUp { session }
            } else {
                return reject(400, format!("unsupported XHTTP method {}", request.method));
            }
        }
        (None, None) => {
            if !request.method.eq_ignore_ascii_case(&options.uplink_method) {
                return reject(400, format!("unsupported XHTTP method {}", request.method));
            }
            if !matches!(mode, "stream-one" | "stream-up" | "auto") {
                return reject(
                    400,
                    format!("stream-one request against XHTTP mode {mode} server"),
                );
            }
            RequestKind::StreamOne
        }
        (None, Some(_)) => {
            return reject(400, "XHTTP packet request without session id");
        }
    };
    Ok(Classified { kind })
}

fn parse_seq(raw: &str) -> Result<u64> {
    let raw = raw.trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return reject(400, format!("invalid XHTTP seq {raw:?}"));
    }
    match raw.parse::<u64>() {
        Ok(seq) if seq <= i64::MAX as u64 => Ok(seq),
        _ => reject(400, format!("invalid XHTTP seq {raw:?}")),
    }
}

fn normalize_host(host: &str) -> String {
    let host = host.trim();
    // Bracketed IPv6 literal, optionally with :port after ']'.
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((addr, tail)) = rest.split_once(']') {
            // Anything after ']' must be a port; garbage makes the
            // whole value not-a-host, which must not false-match a
            // configured host by prefix truncation.
            if tail.is_empty()
                || (tail.starts_with(':')
                    && tail[1..].bytes().all(|b| b.is_ascii_digit())
                    && !tail[1..].is_empty())
            {
                return addr.to_ascii_lowercase();
            }
            return host.to_ascii_lowercase();
        }
        return host.to_ascii_lowercase();
    }
    // Unbracketed value with several colons is a bare IPv6
    // literal: splitting on the first ':' would reduce every
    // such host to "" and false-match any other. Keep it whole.
    if host.matches(':').count() > 1 {
        return host.to_ascii_lowercase();
    }
    host.split(':')
        .next()
        .unwrap_or(host)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Decode packet data carried in headers/cookies:
/// `<key>-0`, `<key>-1`, ... (header) or `<key>_0`, ... (cookie),
/// each a slice of one base64url-no-pad string.
fn decode_placed_data(request: &ParsedRequest, options: &XhttpOptions) -> Result<Vec<u8>> {
    let separator = match options.uplink_data_placement {
        Placement::Header => '-',
        Placement::Cookie => '_',
        _ => bail!("uplink data is not header/cookie placed"),
    };
    // Single scan into an index map: a large post at a small
    // uplinkChunkSize carries thousands of chunks, and a linear
    // header search per chunk would be quadratic.
    let prefix = format!("{}{separator}", options.uplink_data_key);
    let prefix = if options.uplink_data_placement == Placement::Header {
        prefix.to_ascii_lowercase()
    } else {
        prefix
    };
    let mut parts: HashMap<usize, String> = HashMap::new();
    let mut duplicate = false;
    let mut collect = |key: &str, value: &str| {
        if let Some(index) = key
            .strip_prefix(&prefix)
            .and_then(|rest| rest.parse::<usize>().ok())
            && parts.insert(index, value.trim().to_string()).is_some()
        {
            duplicate = true;
        }
    };
    match options.uplink_data_placement {
        Placement::Header => {
            for (key, value) in &request.headers {
                // Header names are case-insensitive; normalize the
                // configured key side by comparing lowercased.
                let lowered = key.to_ascii_lowercase();
                collect(&lowered, value);
            }
        }
        Placement::Cookie => {
            for (name, value) in &request.headers {
                if !name.eq_ignore_ascii_case("cookie") {
                    continue;
                }
                for pair in value.split(';') {
                    if let Some((k, v)) = pair.trim().split_once('=') {
                        collect(k.trim(), v);
                    }
                }
            }
        }
        _ => unreachable!(),
    }
    ensure!(!duplicate, "XHTTP placed uplink data has a duplicate piece");
    let mut encoded = String::new();
    for index in 0.. {
        let Some(part) = parts.get(&index) else {
            // A gap with later pieces present is a truncated post,
            // not a shorter one: accepting the prefix could queue
            // a plausible-looking partial packet.
            ensure!(
                parts.keys().all(|present| *present < index),
                "XHTTP placed uplink data is missing piece {index}"
            );
            break;
        };
        encoded.push_str(part);
        ensure!(
            encoded.len() <= options.max_post_bytes.saturating_mul(2) + 1024,
            "XHTTP placed uplink data exceeds max post bytes"
        );
    }
    ensure!(
        !encoded.is_empty(),
        "XHTTP packet request carries no placed uplink data"
    );
    let data = URL_SAFE_NO_PAD
        .decode(encoded.trim_end_matches('='))
        .context("decode XHTTP placed uplink data")?;
    ensure!(
        data.len() <= options.max_post_bytes,
        "XHTTP packet of {} bytes exceeds scMaxEachPostBytes {}",
        data.len(),
        options.max_post_bytes
    );
    Ok(data)
}

// ---------------------------------------------------------------------------
// Session table (stream-up / packet-up)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct SessionLimits {
    max_sessions: usize,
    max_incomplete: usize,
    max_incomplete_per_ip: usize,
    max_new_per_ip_per_min: usize,
    max_tombstones: usize,
    max_tombstones_per_ip: usize,
    bind_ip: bool,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            max_sessions: MAX_SESSIONS,
            max_incomplete: MAX_INCOMPLETE_SESSIONS,
            max_incomplete_per_ip: MAX_INCOMPLETE_PER_IP,
            max_new_per_ip_per_min: MAX_NEW_SESSIONS_PER_IP_PER_MIN,
            max_tombstones: MAX_CLOSED_SESSION_TOMBSTONES,
            max_tombstones_per_ip: MAX_CLOSED_SESSION_TOMBSTONES_PER_IP,
            bind_ip: session_ip_binding_enabled(),
        }
    }
}

/// Source-IP binding is on unless the operator disables it for a
/// CDN-fronted deployment whose egress IP varies per connection
/// (`AERION_XHTTP_BIND_SESSION_IP=0`).
fn session_ip_binding_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| crate::io_util::env_bool("AERION_XHTTP_BIND_SESSION_IP", true))
}

#[derive(Default)]
struct SessionTableInner {
    sessions: HashMap<String, Weak<Session>>,
    /// Sessions still waiting for their second leg (pre-auth pool).
    incomplete: usize,
    incomplete_by_ip: HashMap<IpAddr, usize>,
    /// New-session creation timestamps per source IP (rate window).
    creations: HashMap<IpAddr, VecDeque<Instant>>,
    /// audit32 L32-3-3: recently closed session ids and
    /// when they closed; see
    /// CLOSED_SESSION_TOMBSTONE_TTL. audit33
    /// L33-3-1/L-2: each entry carries its owner bucket;
    /// `tombstone_buckets` counts live entries per
    /// bucket (None = peerless legacy sessions) and
    /// `tombstone_order` is insertion order for
    /// amortised expiry pruning (stale queue entries
    /// from refresh/removal are skipped by timestamp
    /// mismatch). Unexpired entries are never evicted.
    tombstones: HashMap<String, Tombstone>,
    tombstone_buckets: HashMap<Option<IpAddr>, usize>,
    tombstone_order: VecDeque<(String, Instant)>,
}

#[derive(Clone, Copy)]
struct Tombstone {
    closed: Instant,
    owner: Option<IpAddr>,
}

struct SessionTable {
    inner: Mutex<SessionTableInner>,
    limits: SessionLimits,
}

impl Default for SessionTable {
    fn default() -> Self {
        Self::with_limits(SessionLimits::default())
    }
}

impl SessionTable {
    fn with_limits(limits: SessionLimits) -> Self {
        Self {
            inner: Mutex::new(SessionTableInner::default()),
            limits,
        }
    }
}

enum DownlinkMsg {
    Data(Vec<u8>),
    Close,
}

#[derive(Default)]
struct SessionState {
    download_attached: bool,
    download_gen: u64,
    uplink_started: bool,
    stream_uplink_active: bool,
    stream_uplink_gen: u64,
    packet_uplink: bool,
    next_seq: u64,
    buffered: BTreeMap<u64, Vec<u8>>,
    buffered_bytes: usize,
    preauth_reserved_bytes: usize,
    /// Per-reservation IP buckets for buffered pre-auth
    /// bytes (audit29 L12: release must credit the same
    /// bucket each reservation was charged to, even if the
    /// owner was adopted later). Coalesced by bucket, so
    /// this holds at most a global-only entry and one IP
    /// entry however many posts contributed.
    preauth_reservations: Vec<(usize, Option<IpAddr>)>,
    /// Actual buffered bytes of pre-auth gap posts still in
    /// the reorder buffer, tracked separately from the
    /// charged reservation total: partial charging
    /// (audit31 L31-3-2) may charge less than the body
    /// length, and the per-session cap must bound memory,
    /// not just the charged share. Seqs identify which
    /// buffered posts are counted so pump delivery and
    /// window expiry can uncount exactly those.
    preauth_buffered_bytes: usize,
    preauth_buffered_seqs: std::collections::HashSet<u64>,
    /// Bytes the packet pump has delivered to the handler.
    delivered_bytes: u64,
    /// Seqs currently in backpressure wait (audit29 M06:
    /// waiter count/bytes capped). audit31 L31-3-1: a
    /// duplicate of a waiting seq no longer acks against
    /// the first copy; it waits for that copy's outcome
    /// (counted below) and takes over with its own body
    /// if the first copy is cancelled or times out.
    waiting: std::collections::HashMap<u64, usize>,
    waiting_bytes: usize,
    duplicate_waiting: usize,
    duplicate_waiting_bytes: usize,
    /// audit32 M-1: concurrent exempt body readers
    /// (in-order/duplicate posts in a pre-auth session).
    /// `exempt_readers` maps seq -> reader id for the
    /// first (only exempt) reader of that seq; the
    /// counters bound total exempt legs and their
    /// declared/read bytes. Guards unregister on drop;
    /// session close zeroes the counters first, so the
    /// guards' saturating subtraction cannot underflow
    /// (same pattern as duplicate_waiting).
    exempt_readers: std::collections::HashMap<u64, u64>,
    exempt_reader_legs: usize,
    exempt_reader_bytes: usize,
    next_exempt_reader_id: u64,
    last_activity: Option<Instant>,
}

struct Session {
    id: String,
    options: Arc<XhttpOptions>,
    state: Mutex<SessionState>,
    notify: Notify,
    closed: AtomicBool,
    /// Source IP of the first leg that carried one; later legs
    /// from a different IP are rejected when binding is enabled.
    owner: Mutex<Option<IpAddr>>,
    created: Instant,
    /// True while this session occupies a slot in the table's
    /// incomplete (pre-auth) pool. Released exactly once, when the
    /// session becomes established or closes, whichever is first.
    counted_incomplete: AtomicBool,
    uplink_write: Arc<tokio::sync::Mutex<Option<WriteHalf<DuplexStream>>>>,
    downlink_tx: Mutex<Option<mpsc::Sender<DownlinkMsg>>>,
    /// Global stream-budget permit for the logical session,
    /// held for the session's whole lifetime. H2 leg tasks
    /// additionally hold their own permit (below), so the
    /// budget bounds both sessions and leg tasks.
    _stream_permit: crate::admission::StreamPermit,
}

impl Session {
    fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let reservations = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            // audit29 L14: drop buffered/waiting bookkeeping
            // now; waiter tasks release their own budget
            // reservations when they wake and bail.
            state.buffered.clear();
            state.buffered_bytes = 0;
            state.waiting.clear();
            state.waiting_bytes = 0;
            state.duplicate_waiting = 0;
            state.duplicate_waiting_bytes = 0;
            state.exempt_readers.clear();
            state.exempt_reader_legs = 0;
            state.exempt_reader_bytes = 0;
            state.preauth_reserved_bytes = 0;
            state.preauth_buffered_bytes = 0;
            state.preauth_buffered_seqs.clear();
            std::mem::take(&mut state.preauth_reservations)
        };
        for (bytes, account_ip) in reservations {
            self.options.sessions.release_preauth(bytes, account_ip);
        }
        self.options.sessions.remove(self);
        if let Some(tx) = self
            .downlink_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            // Queue may be full of undelivered data; deliver Close
            // after it drains instead of dropping it.
            tokio::spawn(async move {
                let _ = tx.send(DownlinkMsg::Close).await;
            });
        }
        self.notify.notify_waiters();
        // Dropping the uplink write half gives the handler EOF.
        if let Ok(mut guard) = self.uplink_write.try_lock() {
            *guard = None;
        } else {
            // A writer is mid-write; spawn the drop so close()
            // stays non-blocking from any context.
            let uplink_write = self.uplink_write.clone();
            tokio::spawn(async move {
                *uplink_write.lock().await = None;
            });
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn touch(&self) {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_activity = Some(Instant::now());
    }

    fn download_attached(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .download_attached
    }

    fn is_established(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.download_attached && state.uplink_started
    }

    /// An incomplete session must complete within
    /// `INCOMPLETE_SESSION_TIMEOUT` of creation. Activity does not
    /// extend this: a packet post every few seconds must not pin a
    /// pre-auth slot (and its buffered posts) forever.
    fn incomplete_expired(&self, now: Instant) -> bool {
        !self.is_established()
            && now.saturating_duration_since(self.created) > INCOMPLETE_SESSION_TIMEOUT
    }

    /// Release the incomplete-pool slot once both legs are present.
    fn note_established(&self) {
        if self.is_established() {
            self.options.sessions.release_incomplete(self);
        }
    }

    /// Mark the download leg attached; `Some(generation)` for the new
    /// leg (pass to the leg guard), `None` if one already is.
    fn mark_download_attached(&self) -> Option<u64> {
        let generation = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.download_attached {
                None
            } else {
                state.download_attached = true;
                state.download_gen += 1;
                state.last_activity = Some(Instant::now());
                Some(state.download_gen)
            }
        };
        if generation.is_some() {
            self.note_established();
        }
        generation
    }

    /// Release the download leg if `generation` is still the current
    /// one, so a replacement leg may attach. Called from the leg
    /// guard's Drop: an aborted leg task must not pin the flag
    /// (and the session) forever.
    fn clear_download_attached(&self, generation: u64) {
        let cleared = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.download_attached && state.download_gen == generation {
                state.download_attached = false;
                true
            } else {
                false
            }
        };
        if cleared {
            *self.downlink_tx.lock().unwrap_or_else(|e| e.into_inner()) = None;
            self.notify.notify_waiters();
        }
    }

    /// Mark a stream-up upload leg active; `Some(generation)` for the
    /// new leg, `None` on conflict (packet-up session, or an
    /// upload leg already running).
    fn mark_stream_uplink(&self) -> Option<u64> {
        let generation = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.packet_uplink || state.stream_uplink_active {
                None
            } else {
                state.stream_uplink_active = true;
                state.stream_uplink_gen += 1;
                state.uplink_started = true;
                state.last_activity = Some(Instant::now());
                Some(state.stream_uplink_gen)
            }
        };
        if generation.is_some() {
            self.note_established();
        }
        generation
    }

    /// Release the stream-up leg if `generation` is still current. The
    /// generation check stops a dying leg's cleanup from clearing
    /// a replacement leg's flag (rotation race).
    fn clear_stream_uplink(&self, generation: u64) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.stream_uplink_active && state.stream_uplink_gen == generation {
            state.stream_uplink_active = false;
        }
    }
}

/// Drop guard for a download leg task: releases the attached
/// flag even when the task is aborted (h2 connection teardown),
/// so the client can reattach a download leg instead of the
/// session being pinned with a dead leg.
struct DownloadLegGuard {
    session: Arc<Session>,
    generation: u64,
}

impl Drop for DownloadLegGuard {
    fn drop(&mut self) {
        self.session.clear_download_attached(self.generation);
        // Grace window for reattach; after it, a session with no
        // download leg is closed instead of pinned forever. The
        // check at fire time makes reattach-then-die-again safe:
        // whichever guard's timer fires while no leg is attached
        // and the grace has elapsed closes it.
        if !self.session.is_closed()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let session = self.session.clone();
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handle.spawn(async move {
                    tokio::time::sleep(DOWNLOAD_REATTACH_TIMEOUT).await;
                    if !session.is_closed() && !session.download_attached() {
                        tracing::debug!(
                            "XHTTP session {} closed: download leg not reattached",
                            session.id
                        );
                        session.close();
                    }
                });
            }));
        }
    }
}

/// Drop guard for a stream-up upload leg task; same rationale.
struct StreamUpLegGuard {
    session: Arc<Session>,
    generation: u64,
}

impl Drop for StreamUpLegGuard {
    fn drop(&mut self) {
        self.session.clear_stream_uplink(self.generation);
    }
}

/// Process-wide (global bytes, per-IP-bucket bytes) budget
/// shared by every session table in the process.
fn global_preauth_budget() -> &'static Mutex<(usize, HashMap<IpAddr, usize>)> {
    static BUDGET: std::sync::OnceLock<Mutex<(usize, HashMap<IpAddr, usize>)>> =
        std::sync::OnceLock::new();
    BUDGET.get_or_init(|| Mutex::new((0, HashMap::new())))
}

fn release_global_preauth(bytes: usize, account_ip: Option<IpAddr>) {
    if bytes == 0 {
        return;
    }
    let mut budget = global_preauth_budget()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    budget.0 = budget.0.saturating_sub(bytes);
    if let Some(ip) = account_ip
        && let Some(count) = budget.1.get_mut(&ip)
    {
        *count = count.saturating_sub(bytes);
        if *count == 0 {
            budget.1.remove(&ip);
        }
    }
}

/// audit29 M06: a budget reservation for a packet body
/// (body-read, waiter, or duplicate-waiter), released
/// exactly once on drop (accept transfer empties it;
/// timeout, close, and leg-task abort drop it whole).
/// audit31 L31-3-5: parts are kept per IP bucket instead
/// of merging into the first part's bucket -- a session
/// created without a peer and adopted mid-read charges
/// its early bytes global-only and later bytes to the
/// adopted IP, and releasing the merged total against
/// the first bucket over-credited that bucket (releasing
/// other sessions' accounting). Parts coalesce by
/// bucket, so this stays at most two entries however
/// many charge batches contributed (audit31 L31-3-4).
#[derive(Debug)]
struct WaiterReservation {
    parts: Vec<(usize, Option<IpAddr>)>,
}

impl WaiterReservation {
    fn bytes(&self) -> usize {
        self.parts.iter().map(|(bytes, _)| *bytes).sum()
    }

    fn add_part(&mut self, bytes: usize, account_ip: Option<IpAddr>) {
        if bytes == 0 {
            return;
        }
        if let Some(part) = self.parts.iter_mut().find(|(_, ip)| *ip == account_ip) {
            part.0 += bytes;
        } else {
            self.parts.push((bytes, account_ip));
        }
    }

    fn merge(&mut self, mut other: WaiterReservation) {
        for (bytes, account_ip) in std::mem::take(&mut other.parts) {
            self.add_part(bytes, account_ip);
        }
        // `other` drops with no parts left: no double release.
    }
}

impl Drop for WaiterReservation {
    fn drop(&mut self) {
        for (bytes, account_ip) in std::mem::take(&mut self.parts) {
            release_global_preauth(bytes, account_ip);
        }
    }
}

/// audit30 M30-3-1: RAII cleanup for the waiting registry.
/// The cleanup used to run after `.await` in accept_packet,
/// so a cancelled leg task (h2 teardown aborting JoinSet
/// legs, http1 drain) leaked the seq forever: retries acked
/// against a body that no longer existed and the waiter cap
/// stayed occupied for the session's life.
struct WaitingGuard {
    session: Arc<Session>,
    seq: u64,
}

impl Drop for WaitingGuard {
    fn drop(&mut self) {
        let removed = {
            let mut state = self.session.state.lock().unwrap_or_else(|e| e.into_inner());
            match state.waiting.remove(&self.seq) {
                Some(bytes) => {
                    state.waiting_bytes = state.waiting_bytes.saturating_sub(bytes);
                    true
                }
                None => false,
            }
        };
        if removed {
            self.session.notify.notify_waiters();
        }
    }
}

/// audit31 L31-3-1: RAII count for a duplicate post
/// waiting on the original waiter's outcome. The body is
/// held for takeover, so it counts against the same
/// per-session waiter caps as a waiter body; the guard
/// uncounts on every exit (ack, takeover, 429, close,
/// leg-task cancellation). Session close zeroes the
/// counters first, so the saturating subtraction here
/// cannot underflow against a cleared count.
struct DuplicateWaitGuard {
    session: Arc<Session>,
    bytes: usize,
}

impl Drop for DuplicateWaitGuard {
    fn drop(&mut self) {
        {
            let mut state = self.session.state.lock().unwrap_or_else(|e| e.into_inner());
            state.duplicate_waiting = state.duplicate_waiting.saturating_sub(1);
            state.duplicate_waiting_bytes =
                state.duplicate_waiting_bytes.saturating_sub(self.bytes);
        }
        self.session.notify.notify_waiters();
    }
}

/// audit31 M31-X2 + audit32 M-1/L32-3-2: how a packet
/// post's body is accounted while it is read. Only a
/// pre-auth gap post is unauthenticated reorder memory:
/// the in-order post the pump is waiting for, a duplicate
/// of an accepted/waiting post, and any post after the
/// delivered/age window (auth has resolved) are exempt,
/// matching the accept-stage classification. Charging
/// them anyway let gap waiters fill the per-IP pool and
/// then 429 the very seq-0 post that would drain them
/// (self-deadlock), and made established sessions compete
/// with unauthenticated traffic for the global pool.
///
/// audit32 L32-3-2: the classification is NOT monotonic.
/// A duplicate of a waiting post is exempt only while
/// the original waiter exists; if that waiter is
/// cancelled/expires mid-read, the seq is a pre-auth gap
/// again and the rest of the read (plus a catch-up charge
/// for bytes already read) must charge. The reverse flip
/// (charged gap post becoming in-order/post-auth, incl.
/// a Content-Length post whose reservation used to stay
/// pinned for the whole slow read) releases the
/// reservation at the next recheck instead of at accept.
/// BodyCharge therefore re-evaluates on every charge
/// batch and on explicit rechecks (CL read loop), with
/// no exempt latch.
#[derive(Clone, Copy, Eq, PartialEq)]
enum BodyClass {
    /// Pre-auth gap post: charge the budget.
    Chargeable,
    /// In-order/duplicate post inside the pre-auth
    /// window: exempt only within the per-session
    /// concurrent-reader caps (audit32 M-1); excess
    /// readers charge like gap posts. `in_order` is the
    /// seq the pump waits for: its first reader bypasses
    /// the leg/byte caps so it is never budget-blocked.
    Exempt { in_order: bool },
    /// Delivered/age window passed: auth has resolved,
    /// exempt without caps (monotonic: delivered bytes
    /// and age only grow).
    PostAuth,
}

fn body_class(session: &Session, seq: u64) -> BodyClass {
    let state = session.state.lock().unwrap_or_else(|e| e.into_inner());
    if state.delivered_bytes >= PREAUTH_DELIVERED_BYTES
        || session.created.elapsed() >= PREAUTH_ACCOUNTING_WINDOW
    {
        return BodyClass::PostAuth;
    }
    if seq > state.next_seq
        && !state.buffered.contains_key(&seq)
        && !state.waiting.contains_key(&seq)
    {
        BodyClass::Chargeable
    } else {
        BodyClass::Exempt {
            in_order: seq == state.next_seq,
        }
    }
}

#[cfg(test)]
fn body_chargeable(session: &Session, seq: u64) -> bool {
    body_class(session, seq) == BodyClass::Chargeable
}

/// audit33 M-1 (auditor6): process-wide exempt-reader
/// budget (global bytes/legs + per-IP-bucket
/// bytes/legs), accounted separately from the pre-auth
/// gap-post pool; see the MAX_EXEMPT_READER_* constants.
/// Lock order: session state -> exempt budget. Nothing
/// takes the exempt budget and then a session lock, and
/// the owner snapshot is read before either, so no
/// cycle with the owner/pre-auth-budget order exists.
#[derive(Default)]
struct ExemptBudgetState {
    global_bytes: usize,
    global_legs: usize,
    by_ip: HashMap<IpAddr, (usize, usize)>,
}

fn exempt_budget() -> &'static Mutex<ExemptBudgetState> {
    static BUDGET: std::sync::OnceLock<Mutex<ExemptBudgetState>> = std::sync::OnceLock::new();
    BUDGET.get_or_init(|| Mutex::new(ExemptBudgetState::default()))
}

/// (per-IP byte cap, global byte cap, per-IP leg cap,
/// global leg cap) for a reader class: in-order seq-0
/// readers may use the full budget, every other exempt
/// reader stops at the non-priority caps so the top
/// slice stays reserved for seq 0.
fn exempt_caps(seq0_priority: bool) -> (usize, usize, usize, usize) {
    if seq0_priority {
        (
            MAX_EXEMPT_READER_BYTES_PER_IP,
            MAX_EXEMPT_READER_BYTES_GLOBAL,
            MAX_EXEMPT_READERS_PER_IP,
            MAX_EXEMPT_READERS_GLOBAL,
        )
    } else {
        (
            MAX_EXEMPT_READER_BYTES_PER_IP_NON_SEQ0,
            MAX_EXEMPT_READER_BYTES_GLOBAL_NON_SEQ0,
            MAX_EXEMPT_READERS_PER_IP_NON_SEQ0,
            MAX_EXEMPT_READERS_GLOBAL_NON_SEQ0,
        )
    }
}

/// One exempt reader's reservation against the exempt
/// budget, released exactly once on drop. `bytes` is
/// what the budget currently records for this reader
/// (declared/read so far, synced at charge batches).
struct ExemptBudgetReservation {
    owner: Option<IpAddr>,
    seq0_priority: bool,
    bytes: usize,
}

impl ExemptBudgetReservation {
    /// Admit a new reader while OTHER readers are below
    /// its caps (others-based, so one oversize post is
    /// not locked out by its own size; the next reader
    /// then sees the budget full and charges instead).
    fn try_acquire(owner: Option<IpAddr>, seq0_priority: bool, seen: usize) -> Option<Self> {
        let (ip_byte_cap, global_byte_cap, ip_leg_cap, global_leg_cap) = exempt_caps(seq0_priority);
        let mut budget = exempt_budget().lock().unwrap_or_else(|e| e.into_inner());
        if budget.global_bytes >= global_byte_cap || budget.global_legs >= global_leg_cap {
            return None;
        }
        if let Some(ip) = owner {
            let (ip_bytes, ip_legs) = budget.by_ip.get(&ip).copied().unwrap_or((0, 0));
            if ip_bytes >= ip_byte_cap || ip_legs >= ip_leg_cap {
                return None;
            }
        }
        budget.global_bytes = budget.global_bytes.saturating_add(seen);
        budget.global_legs += 1;
        if let Some(ip) = owner {
            let entry = budget.by_ip.entry(ip).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(seen);
            entry.1 += 1;
        }
        Some(Self {
            owner,
            seq0_priority,
            bytes: seen,
        })
    }

    /// Sync the recorded bytes up to `seen` as a chunked
    /// / h2 body grows. False when other readers alone
    /// already fill this reader's caps: the caller flips
    /// to charging (dropping this reservation releases
    /// the old bytes), so aggregate exempt memory stays
    /// bounded even when many readers grow together.
    fn try_grow(&mut self, seen: usize) -> bool {
        if seen <= self.bytes {
            return true;
        }
        let (ip_byte_cap, global_byte_cap, _, _) = exempt_caps(self.seq0_priority);
        let mut budget = exempt_budget().lock().unwrap_or_else(|e| e.into_inner());
        if budget.global_bytes.saturating_sub(self.bytes) >= global_byte_cap {
            return false;
        }
        if let Some(ip) = self.owner {
            let ip_bytes = budget.by_ip.get(&ip).map(|entry| entry.0).unwrap_or(0);
            if ip_bytes.saturating_sub(self.bytes) >= ip_byte_cap {
                return false;
            }
        }
        let delta = seen - self.bytes;
        budget.global_bytes = budget.global_bytes.saturating_add(delta);
        if let Some(ip) = self.owner
            && let Some(entry) = budget.by_ip.get_mut(&ip)
        {
            entry.0 = entry.0.saturating_add(delta);
        }
        self.bytes = seen;
        true
    }
}

impl Drop for ExemptBudgetReservation {
    fn drop(&mut self) {
        let mut budget = exempt_budget().lock().unwrap_or_else(|e| e.into_inner());
        budget.global_bytes = budget.global_bytes.saturating_sub(self.bytes);
        budget.global_legs = budget.global_legs.saturating_sub(1);
        if let Some(ip) = self.owner
            && let Some(entry) = budget.by_ip.get_mut(&ip)
        {
            entry.0 = entry.0.saturating_sub(self.bytes);
            entry.1 = entry.1.saturating_sub(1);
            if entry.1 == 0 {
                budget.by_ip.remove(&ip);
            }
        }
    }
}

#[cfg(test)]
fn exempt_budget_bytes_for(ip: &str) -> (usize, usize) {
    let bucket = ip_bucket(ip.parse().unwrap());
    let budget = exempt_budget().lock().unwrap_or_else(|e| e.into_inner());
    (
        budget.global_bytes,
        budget.by_ip.get(&bucket).map(|entry| entry.0).unwrap_or(0),
    )
}

/// audit32 M-1: RAII registration of one exempt body
/// reader. Unregisters on drop (body done, rejection,
/// leg-task cancellation, session close), so the
/// per-session exempt leg/byte counters cannot leak.
/// audit33 M-1: also holds the reader's per-IP/global
/// exempt-budget reservation, released by the same
/// drop on every path (flip to charging, post-auth,
/// close, cancellation).
struct ExemptReaderGuard {
    session: Arc<Session>,
    seq: u64,
    reader_id: u64,
    /// Bytes recorded in the session counter for this
    /// reader (lags `seen` by less than one charge batch
    /// between rechecks; drop subtracts exactly this).
    bytes: usize,
    budget: ExemptBudgetReservation,
}

impl Drop for ExemptReaderGuard {
    fn drop(&mut self) {
        let mut state = self.session.state.lock().unwrap_or_else(|e| e.into_inner());
        // Only remove our own registration: session close
        // clears the map, and a later reader of the same
        // seq must not be unregistered by our drop.
        if state.exempt_readers.get(&self.seq) == Some(&self.reader_id) {
            state.exempt_readers.remove(&self.seq);
        }
        state.exempt_reader_legs = state.exempt_reader_legs.saturating_sub(1);
        state.exempt_reader_bytes = state.exempt_reader_bytes.saturating_sub(self.bytes);
        // `budget` drops after this, releasing the
        // per-IP/global reservation (state lock released
        // first: no state -> budget nesting on drop).
    }
}

/// Try to register an exempt reader for `seq` with
/// `seen` declared/read bytes so far. Admission: first
/// concurrent reader of the seq; (unless in-order) the
/// per-session leg/byte caps; and the per-IP/global
/// exempt budget (audit33 M-1), where only in-order
/// seq-0 readers may use the reserved top slice.
/// Returns None when the reader must charge the
/// pre-auth budget instead.
fn try_acquire_exempt_reader(
    session: &Arc<Session>,
    seq: u64,
    in_order: bool,
    seen: usize,
) -> Option<ExemptReaderGuard> {
    if session.is_closed() {
        return None;
    }
    // Owner snapshot before the state/budget locks. A
    // peerless session adopted mid-read keeps its
    // global-only accounting for this reader (legacy
    // embedder path; network legs always carry a peer).
    let owner = *session.owner.lock().unwrap_or_else(|e| e.into_inner());
    let seq0_priority = in_order && seq == 0;
    let (reader_id, budget) = {
        let mut state = session.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.exempt_readers.contains_key(&seq) {
            return None;
        }
        if !in_order
            && (state.exempt_reader_legs >= MAX_EXEMPT_READERS_PER_SESSION
                || state.exempt_reader_bytes.saturating_add(seen)
                    > MAX_EXEMPT_READER_BYTES_PER_SESSION)
        {
            return None;
        }
        // Reserve the aggregate budget inside the state
        // lock so registration and reservation are atomic
        // against a concurrent flip/drop of this session.
        let budget = ExemptBudgetReservation::try_acquire(owner, seq0_priority, seen)?;
        state.next_exempt_reader_id += 1;
        let reader_id = state.next_exempt_reader_id;
        state.exempt_readers.insert(seq, reader_id);
        state.exempt_reader_legs += 1;
        state.exempt_reader_bytes = state.exempt_reader_bytes.saturating_add(seen);
        (reader_id, budget)
    };
    Some(ExemptReaderGuard {
        session: session.clone(),
        seq,
        reader_id,
        bytes: seen,
        budget,
    })
}

/// audit30 M30-3-2, audit31 M31-X2/X3, L31-3-2/L31-3-4,
/// audit32 M-1, L32-3-1/L32-3-2: incremental budget
/// charge for one packet body while it is read.
/// Declared bytes (Content-Length, chunk size, h2 frame)
/// are added before the payload is read, so an
/// incomplete chunk is accounted, not just completed
/// ones. Charges batch at BODY_CHARGE_BATCH and
/// aggregate into one reservation. The charge target is
/// the actual body length (audit32 L32-3-1: capping it
/// at the per-IP pool size let a 64MiB gap waiter charge
/// 4MiB and hold ~60MiB unaccounted; the half floor in
/// try_reserve_preauth_partial now applies to the real
/// length, so a pre-auth gap post too large for the
/// pools to half-cover is 429-rejected until it becomes
/// in-order/post-auth, where it is exempt). A post that
/// becomes exempt mid-read releases its reservation; a
/// post that becomes chargeable mid-read charges a
/// catch-up for bytes already read.
struct BodyCharge {
    session: Arc<Session>,
    seq: u64,
    /// Declared/read body bytes seen so far.
    seen: usize,
    /// Charge target already processed (reserved,
    /// possibly partially). Reset to 0 whenever the post
    /// is exempt, so a flip back to chargeable charges
    /// the full length seen, not just the tail.
    accounted: usize,
    /// `seen` at the last classification run. The first
    /// add always classifies (exempt-reader admission
    /// before the first payload byte, even for sub-batch
    /// posts); after that, classification re-runs every
    /// BODY_CHARGE_BATCH of new bytes, so an exempt
    /// reader (accounted reset to 0) does not re-lock
    /// state on every micro chunk.
    classified_seen: Option<usize>,
    exempt_guard: Option<ExemptReaderGuard>,
    reservation: Option<WaiterReservation>,
}

impl BodyCharge {
    fn new(session: &Arc<Session>, seq: u64) -> Self {
        Self {
            session: session.clone(),
            seq,
            seen: 0,
            accounted: 0,
            classified_seen: None,
            exempt_guard: None,
            reservation: None,
        }
    }

    /// Account `add` newly declared/read bytes. With
    /// `force`, classification and any pending batch run
    /// now (declared length up front, large chunk, CL
    /// read-loop recheck, end of body); otherwise they
    /// wait until a batch is due, so micro chunks cannot
    /// turn into per-chunk lock traffic (audit31
    /// L31-3-4). Err is the retryable 429 budget
    /// rejection; callers drain the declared body before
    /// answering it.
    fn add(&mut self, add: usize, force: bool) -> Result<()> {
        self.seen = self.seen.saturating_add(add);
        let due = force
            || self
                .classified_seen
                .is_none_or(|at| self.seen.saturating_sub(at) >= BODY_CHARGE_BATCH);
        if !due {
            return Ok(());
        }
        self.classified_seen = Some(self.seen);
        match body_class(&self.session, self.seq) {
            BodyClass::PostAuth => {
                self.exempt_guard = None;
                self.reservation = None;
                self.accounted = 0;
                Ok(())
            }
            BodyClass::Exempt { in_order } => {
                if let Some(guard) = &mut self.exempt_guard {
                    // Already the registered exempt reader:
                    // sync its recorded bytes. If other
                    // exempt readers alone fill the
                    // per-session byte cap, this reader
                    // flips to charging (catch-up included)
                    // so aggregate exempt memory stays
                    // bounded even when many chunked
                    // readers grow together; the in-order
                    // reader never flips on the per-session
                    // cap. audit33 M-1: the same flip
                    // applies when other sessions' readers
                    // fill the per-IP/global exempt budget
                    // (seq-0 readers flip only at the full
                    // caps, past their reserved slice);
                    // charging then draws on the separate
                    // pre-auth pool, so the flip is a 429
                    // retry at worst, never a session kill.
                    let others = {
                        let mut state =
                            self.session.state.lock().unwrap_or_else(|e| e.into_inner());
                        let delta = self.seen.saturating_sub(guard.bytes);
                        state.exempt_reader_bytes = state.exempt_reader_bytes.saturating_add(delta);
                        guard.bytes = self.seen;
                        state.exempt_reader_bytes.saturating_sub(guard.bytes)
                    };
                    if !in_order && others >= MAX_EXEMPT_READER_BYTES_PER_SESSION {
                        self.exempt_guard = None;
                        return self.charge_pending(force);
                    }
                    if !guard.budget.try_grow(self.seen) {
                        self.exempt_guard = None;
                        return self.charge_pending(force);
                    }
                    return Ok(());
                }
                match try_acquire_exempt_reader(&self.session, self.seq, in_order, self.seen) {
                    Some(guard) => {
                        self.exempt_guard = Some(guard);
                        // Became exempt mid-read: release
                        // the charge instead of pinning the
                        // pool until accept (L32-3-2).
                        self.reservation = None;
                        self.accounted = 0;
                        Ok(())
                    }
                    // Cap full / same-seq reader already
                    // exempt: charge like a gap post
                    // (M-1). The reservation is dropped at
                    // accept for duplicate/in-order posts.
                    None => self.charge_pending(force),
                }
            }
            BodyClass::Chargeable => {
                // Flip from exempt (duplicate-of-waiting
                // whose original vanished): unregister,
                // then charge the full length seen so far
                // as catch-up (accounted was reset while
                // exempt).
                self.exempt_guard = None;
                self.charge_pending(force)
            }
        }
    }

    fn charge_pending(&mut self, force: bool) -> Result<()> {
        let target = self.seen;
        let pending = target.saturating_sub(self.accounted);
        // Sub-batch pending waits for the next batch (or
        // finish): the first add classifies immediately
        // for exempt admission, but must not turn a
        // 1-byte first chunk into a budget reservation
        // (audit31 L31-3-4 micro-chunk batching).
        if pending == 0 || (!force && pending < BODY_CHARGE_BATCH) {
            return Ok(());
        }
        match self
            .session
            .options
            .sessions
            .try_reserve_preauth_partial(&self.session, pending)
        {
            Some(reservation) => {
                // Partial charge accepted: the shortfall
                // is at most the charge itself (half floor
                // on the actual pending length, see
                // try_reserve_preauth_partial), so the
                // accounted target advances in full.
                self.accounted = target;
                match &mut self.reservation {
                    Some(existing) => existing.merge(reservation),
                    None => self.reservation = Some(reservation),
                }
                Ok(())
            }
            None => reject(429, "XHTTP packet body budget is full; retry the post"),
        }
    }

    /// Re-evaluate classification without new bytes (CL
    /// read loop: a declared-length post charges once up
    /// front, so without this its reservation stayed
    /// pinned for the whole slow read even after the
    /// session authenticated, and an exempt duplicate
    /// that flipped chargeable was never caught).
    fn recheck(&mut self) -> Result<()> {
        self.add(0, true)
    }

    /// Flush any pending batch at end of body and hand
    /// the reservation to accept for transfer. The final
    /// charge is best-effort here because the body is
    /// already fully read and synced: rejecting now would
    /// waste the upload, and accept tops the reservation
    /// up to the half floor (or 429s) before the body is
    /// held as buffered/waiter memory (audit32
    /// L32-3-1 finish exemption). Duplicate/in-order/
    /// post-auth accepts need no top-up and drop it.
    fn finish(mut self) -> Option<WaiterReservation> {
        let _ = self.add(0, true);
        self.reservation.take()
    }
}

/// audit29 L10: per-IP accounting/binding bucket -- IPv6 by
/// /64 (the allocation unit, matching admission), so source
/// rotation inside a /64 neither bypasses per-IP caps nor
/// breaks session binding for privacy-address rotation.
fn ip_bucket(ip: IpAddr) -> IpAddr {
    match crate::protocol::canonical_ip(ip) {
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(std::net::Ipv6Addr::from(octets))
        }
        v4 => v4,
    }
}

impl SessionTable {
    fn remove(&self, session: &Session) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Only remove our own entry: a closed session's id may
        // already have been recreated by a new session
        // (after its tombstone expired).
        let ours = inner
            .sessions
            .get(&session.id)
            .and_then(Weak::upgrade)
            .is_some_and(|current| std::ptr::eq(&*current, session));
        if ours {
            inner.sessions.remove(&session.id);
        }
        // audit32 L32-3-3: tombstone the closed id so a
        // retry crossing the close is rejected loudly
        // instead of resurrecting a black-hole session.
        // Skipped when the entry is a different live
        // session (stale close of a replaced id).
        if ours || !inner.sessions.contains_key(&session.id) {
            let owner = *session.owner.lock().unwrap_or_else(|e| e.into_inner());
            self.insert_tombstone_locked(&mut inner, &session.id, owner);
        }
        Self::release_incomplete_locked(&mut inner, session);
    }

    /// Record a closed id. audit33 L33-3-1/L-2: an
    /// unexpired tombstone is NEVER evicted to make
    /// room (distributed churn used to flush a victim's
    /// entry and resurrect its id). When the global map
    /// or the owner's bucket is full of unexpired
    /// entries the insert is skipped instead, and
    /// `get_or_create` rejects new sessions while the
    /// relevant capacity stays full -- so the skipped
    /// id still cannot resurrect, and the churn cost
    /// lands on the churner's own bucket first.
    /// Returns whether the entry is recorded.
    fn insert_tombstone_locked(
        &self,
        inner: &mut SessionTableInner,
        id: &str,
        owner: Option<IpAddr>,
    ) -> bool {
        self.insert_tombstone_at_locked(inner, id, owner, Instant::now())
    }

    fn insert_tombstone_at_locked(
        &self,
        inner: &mut SessionTableInner,
        id: &str,
        owner: Option<IpAddr>,
        closed: Instant,
    ) -> bool {
        // Amortised expiry pruning on every insert keeps
        // the order queue bounded by one TTL of closes
        // even when the map never fills.
        Self::prune_expired_tombstones_locked(inner, Instant::now());
        if let Some(existing_owner) = inner.tombstones.get(id).map(|entry| entry.owner) {
            // Refresh in place (same id closed again after
            // expiry/reuse races): move buckets if the
            // owner changed, never double-count.
            if existing_owner != owner {
                Self::tombstone_bucket_sub(inner, existing_owner);
                *inner.tombstone_buckets.entry(owner).or_insert(0) += 1;
            }
            if let Some(existing) = inner.tombstones.get_mut(id) {
                existing.owner = owner;
                existing.closed = closed;
            }
            inner.tombstone_order.push_back((id.to_string(), closed));
            return true;
        }
        if inner.tombstones.len() >= self.limits.max_tombstones
            || inner.tombstone_buckets.get(&owner).copied().unwrap_or(0)
                >= self.limits.max_tombstones_per_ip
        {
            Self::prune_expired_tombstones_locked(inner, Instant::now());
        }
        if inner.tombstones.len() >= self.limits.max_tombstones
            || inner.tombstone_buckets.get(&owner).copied().unwrap_or(0)
                >= self.limits.max_tombstones_per_ip
        {
            return false;
        }
        inner
            .tombstones
            .insert(id.to_string(), Tombstone { closed, owner });
        *inner.tombstone_buckets.entry(owner).or_insert(0) += 1;
        inner.tombstone_order.push_back((id.to_string(), closed));
        true
    }

    fn tombstone_bucket_sub(inner: &mut SessionTableInner, owner: Option<IpAddr>) {
        if let Some(count) = inner.tombstone_buckets.get_mut(&owner) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                inner.tombstone_buckets.remove(&owner);
            }
        }
    }

    fn remove_tombstone_locked(inner: &mut SessionTableInner, id: &str) {
        if let Some(entry) = inner.tombstones.remove(id) {
            Self::tombstone_bucket_sub(inner, entry.owner);
        }
    }

    /// Drop expired entries from the front of the
    /// insertion queue. Stale queue records (refreshed
    /// or already-removed ids) are skipped by timestamp
    /// mismatch; a live front entry stops the scan, so
    /// pruning is amortised O(expired), never a full-map
    /// scan under churn.
    fn prune_expired_tombstones_locked(inner: &mut SessionTableInner, now: Instant) {
        while let Some((id, closed)) = inner.tombstone_order.front().cloned() {
            if now.saturating_duration_since(closed) < CLOSED_SESSION_TOMBSTONE_TTL {
                break;
            }
            inner.tombstone_order.pop_front();
            if inner
                .tombstones
                .get(&id)
                .is_some_and(|entry| entry.closed == closed)
            {
                Self::remove_tombstone_locked(inner, &id);
            }
        }
    }

    fn tombstoned_locked(inner: &mut SessionTableInner, id: &str) -> bool {
        match inner.tombstones.get(id) {
            Some(entry)
                if Instant::now().saturating_duration_since(entry.closed)
                    < CLOSED_SESSION_TOMBSTONE_TTL =>
            {
                true
            }
            Some(_) => {
                Self::remove_tombstone_locked(inner, id);
                false
            }
            None => false,
        }
    }

    /// audit33 L33-3-1/L-2 creation gate: while the
    /// tombstone map (or this source's bucket) is full
    /// of unexpired entries, refuse to create a new
    /// session instead of evicting a live tombstone.
    /// Joining an existing session is unaffected, and
    /// capacity returns as entries pass the TTL.
    fn tombstone_capacity_full_locked(
        &self,
        inner: &mut SessionTableInner,
        peer_ip: Option<IpAddr>,
    ) -> bool {
        if inner.tombstones.len() < self.limits.max_tombstones
            && inner.tombstone_buckets.get(&peer_ip).copied().unwrap_or(0)
                < self.limits.max_tombstones_per_ip
        {
            return false;
        }
        Self::prune_expired_tombstones_locked(inner, Instant::now());
        inner.tombstones.len() >= self.limits.max_tombstones
            || inner.tombstone_buckets.get(&peer_ip).copied().unwrap_or(0)
                >= self.limits.max_tombstones_per_ip
    }

    fn release_incomplete(&self, session: &Session) {
        if !session.counted_incomplete.load(Ordering::SeqCst) {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::release_incomplete_locked(&mut inner, session);
    }

    fn release_incomplete_locked(inner: &mut SessionTableInner, session: &Session) {
        if !session.counted_incomplete.swap(false, Ordering::SeqCst) {
            return;
        }
        inner.incomplete = inner.incomplete.saturating_sub(1);
        if let Some(owner) = *session.owner.lock().unwrap_or_else(|e| e.into_inner())
            && let Some(count) = inner.incomplete_by_ip.get_mut(&owner)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                inner.incomplete_by_ip.remove(&owner);
            }
        }
    }

    fn release_preauth(&self, bytes: usize, account_ip: Option<IpAddr>) {
        release_global_preauth(bytes, account_ip);
    }

    /// Reserve against the process-wide pre-auth/waiter
    /// budget for `bytes` of actual body length.
    ///
    /// audit31 L31-3-2: the charge is partial, not
    /// all-or-nothing -- an 8MiB post used to need the
    /// per-IP pool completely empty, so any concurrent
    /// reservation made it deterministically 429 until the
    /// pool fully drained. Charge what the pools can
    /// currently give, but require at least half the
    /// wanted charge: below that the post is 429-rejected
    /// instead of proceeding nearly unaccounted. The
    /// half floor bounds aggregate unaccounted memory by
    /// the pool size itself (each accepted shortfall is
    /// no larger than the charge that accompanied it),
    /// while a busy-but-not-full pool no longer rejects
    /// large posts outright.
    ///
    /// audit32 L32-3-1: the half floor applies to the
    /// actual length, not a per-IP-capped want. Capping
    /// the want at 8MiB let a 64MiB gap waiter (sole
    /// waiter, waiter byte cap bypassed) charge 4MiB and
    /// hold ~60MiB unaccounted; sixteen such waiters
    /// were ~1GiB against the 64MiB global pool. Now a
    /// pre-auth gap post the pools cannot half-cover is
    /// 429-rejected; it succeeds once it becomes in-order
    /// or post-auth (exempt), which is the retry path
    /// the client already implements. With the default
    /// 1MiB max post nothing changes.
    fn try_reserve_preauth_partial(
        &self,
        session: &Session,
        bytes: usize,
    ) -> Option<WaiterReservation> {
        let want = bytes;
        if want == 0 {
            return Some(WaiterReservation { parts: Vec::new() });
        }
        let owner = *session.owner.lock().unwrap_or_else(|e| e.into_inner());
        let mut budget = global_preauth_budget()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let global_remaining = MAX_PREAUTH_BUFFERED_BYTES_GLOBAL.saturating_sub(budget.0);
        let ip_remaining = match owner {
            Some(ip) => MAX_PREAUTH_BUFFERED_BYTES_PER_IP
                .saturating_sub(budget.1.get(&ip).copied().unwrap_or(0)),
            None => usize::MAX,
        };
        let charge = want.min(global_remaining).min(ip_remaining);
        if charge < want.div_ceil(2) {
            return None;
        }
        budget.0 += charge;
        if let Some(ip) = owner {
            *budget.1.entry(ip).or_insert(0) += charge;
        }
        Some(WaiterReservation {
            parts: vec![(charge, owner)],
        })
    }

    fn get_or_create(
        self: &Arc<Self>,
        id: &str,
        options: &Arc<XhttpOptions>,
        peer: Option<SocketAddr>,
    ) -> Result<(Arc<Session>, Option<DuplexStream>)> {
        let peer_ip = peer.map(|addr| ip_bucket(addr.ip()));
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = inner.sessions.get(id).and_then(Weak::upgrade) {
            if !session.is_closed() {
                // Binding: a leg from a different source IP than
                // the session's first leg is rejected without
                // touching the session, so a known/guessed id
                // cannot be used to inject uplink data, preempt
                // the download leg, or kill the session from
                // another address. A session created without a
                // peer (legacy embedder path) adopts the first
                // peer it sees.
                let mut owner = session.owner.lock().unwrap_or_else(|e| e.into_inner());
                match (*owner, peer_ip) {
                    (Some(owner_ip), Some(ip)) if self.limits.bind_ip && owner_ip != ip => {
                        return reject(400, "XHTTP session is bound to a different source address");
                    }
                    (None, Some(ip)) => {
                        *owner = Some(ip);
                        if session.counted_incomplete.load(Ordering::SeqCst) {
                            *inner.incomplete_by_ip.entry(ip).or_insert(0) += 1;
                        }
                    }
                    _ => {}
                }
                drop(owner);
                return Ok((session, None));
            }
            // Closed but not yet removed (close() is
            // between setting the flag and taking the
            // table lock): tombstone and reject instead
            // of resurrecting the id (audit32 L32-3-3).
            inner.sessions.remove(id);
            let owner = *session.owner.lock().unwrap_or_else(|e| e.into_inner());
            self.insert_tombstone_locked(&mut inner, id, owner.or(peer_ip));
            Self::release_incomplete_locked(&mut inner, &session);
            return reject(400, "XHTTP session is closed; start a new session");
        }
        // audit32 L32-3-3: a recently closed id stays
        // dead. A post/download/stream-up leg arriving
        // here is a retry crossing the close (or a late
        // leg of a reaped session); creating a fresh
        // session would ack its posts into a black hole.
        if Self::tombstoned_locked(&mut inner, id) {
            return reject(400, "XHTTP session is closed; start a new session");
        }
        // audit33 L33-3-1/L-2: a full tombstone map/bucket
        // refuses new sessions rather than evicting an
        // unexpired tombstone (which would resurrect a
        // dead id). Existing sessions join above,
        // unaffected; capacity returns at TTL expiry.
        if self.tombstone_capacity_full_locked(&mut inner, peer_ip) {
            return reject(
                503,
                "XHTTP closed-session tombstone capacity reached; retry later",
            );
        }
        // New session: sweep dead weak entries here only, not on
        // every packet post joining an existing session (that was
        // an O(table) scan under the lock per post).
        inner.sessions.retain(|_, weak| weak.strong_count() > 0);
        // Pre-auth pool bounds (see the constants).
        if inner.sessions.len() >= self.limits.max_sessions {
            return reject(
                503,
                format!("XHTTP session table is full ({})", self.limits.max_sessions),
            );
        }
        if inner.incomplete >= self.limits.max_incomplete {
            return reject(503, "XHTTP incomplete-session limit reached");
        }
        if let Some(ip) = peer_ip {
            if inner.incomplete_by_ip.get(&ip).copied().unwrap_or(0)
                >= self.limits.max_incomplete_per_ip
            {
                return reject(
                    503,
                    "XHTTP incomplete-session limit reached for this source address",
                );
            }
            // Creation rate window for this source.
            let now = Instant::now();
            if inner.creations.len() > 8192 {
                inner.creations.retain(|_, window| {
                    window.back().is_some_and(|last| {
                        now.saturating_duration_since(*last) < Duration::from_secs(60)
                    })
                });
            }
            let window = inner.creations.entry(ip).or_default();
            while window.front().is_some_and(|first| {
                now.saturating_duration_since(*first) >= Duration::from_secs(60)
            }) {
                window.pop_front();
            }
            if window.len() >= self.limits.max_new_per_ip_per_min {
                return reject(
                    429,
                    "XHTTP new-session rate limit reached for this source address",
                );
            }
            window.push_back(now);
        }
        let Some(stream_permit) = crate::admission::try_acquire_stream() else {
            return reject(503, "global stream budget exhausted");
        };
        let (handler_stream, session_stream) = duplex(SESSION_PIPE_CAPACITY);
        let (session_read, session_write) = split(session_stream);
        let session = Arc::new(Session {
            id: id.to_string(),
            options: options.clone(),
            state: Mutex::new(SessionState {
                last_activity: Some(Instant::now()),
                ..Default::default()
            }),
            notify: Notify::new(),
            closed: AtomicBool::new(false),
            owner: Mutex::new(peer_ip),
            created: Instant::now(),
            counted_incomplete: AtomicBool::new(true),
            uplink_write: Arc::new(tokio::sync::Mutex::new(Some(session_write))),
            downlink_tx: Mutex::new(None),
            _stream_permit: stream_permit,
        });
        inner
            .sessions
            .insert(id.to_string(), Arc::downgrade(&session));
        inner.incomplete += 1;
        if let Some(ip) = peer_ip {
            *inner.incomplete_by_ip.entry(ip).or_insert(0) += 1;
        }
        drop(inner);
        // Downlink pump: handler writes -> current download leg.
        {
            let session = session.clone();
            // Tree-registered (audit14 L-13) so drain/abort
            // reaches session pumps, not just leg tasks.
            drop(crate::client_tasks::spawn_client_task(async move {
                downlink_pump(session, session_read).await;
            }));
        }
        // Packet pump: in-order buffered packets -> handler reads.
        {
            let session = session.clone();
            drop(crate::client_tasks::spawn_client_task(async move {
                packet_pump(session).await;
            }));
        }
        // Reaper for sessions that never complete (deadline from
        // creation; activity does not extend it).
        {
            let session = session.clone();
            drop(crate::client_tasks::spawn_client_task(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    if session.is_closed() {
                        return;
                    }
                    // audit31 M31-X4: stock pre-auth
                    // reservations release on this timer,
                    // not only on delivery/accept events --
                    // an idle small-request session that
                    // never posts again used to pin its
                    // reservation past the accounting
                    // window until close, and a few dozen
                    // such sessions filled the global pool.
                    release_expired_preauth(&session);
                    if session.incomplete_expired(Instant::now()) {
                        tracing::debug!("XHTTP session {} reaped (incomplete)", session.id);
                        session.close();
                        return;
                    }
                }
            }));
        }
        Ok((session, Some(handler_stream)))
    }
}
async fn downlink_pump(session: Arc<Session>, mut reader: ReadHalf<DuplexStream>) {
    let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut data = buffer[..n].to_vec();
                // Wait for a download leg to attach (bounded by
                // the duplex pipe capacity upstream). A leg that
                // dies mid-send does not kill the session: the
                // chunk is held for a reattached leg, up to
                // DOWNLOAD_REATTACH_TIMEOUT, after which the
                // session is closed rather than pinned forever.
                let deadline = Instant::now() + DOWNLOAD_REATTACH_TIMEOUT;
                loop {
                    if session.is_closed() {
                        return;
                    }
                    if Instant::now() > deadline {
                        tracing::debug!(
                            "XHTTP session {} closed: no download leg reattached",
                            session.id
                        );
                        session.close();
                        return;
                    }
                    let tx = session
                        .downlink_tx
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    match tx {
                        Some(tx) => {
                            // Reserve queue space bounded by the
                            // reattach deadline: a full queue whose
                            // leg stopped draining must not block
                            // the pump past the deadline (the chunk
                            // stays ours on timeout, via reserve).
                            let remaining = deadline.saturating_duration_since(Instant::now());
                            match tokio::time::timeout(remaining, tx.reserve()).await {
                                Ok(Ok(permit)) => {
                                    permit.send(DownlinkMsg::Data(std::mem::take(&mut data)));
                                    break;
                                }
                                Ok(Err(_)) => {
                                    // Dead channel: clear only if it
                                    // is still the registered one,
                                    // then wait for a reattach.
                                    let mut slot = session
                                        .downlink_tx
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    if slot
                                        .as_ref()
                                        .is_some_and(|current| current.same_channel(&tx))
                                    {
                                        *slot = None;
                                    }
                                }
                                Err(_) => {
                                    // Deadline hit with a full queue:
                                    // loop top closes the session.
                                    continue;
                                }
                            }
                        }
                        None => {
                            let remaining = deadline.saturating_duration_since(Instant::now());
                            tokio::select! {
                                _ = session.notify.notified() => {}
                                _ = tokio::time::sleep(remaining.min(Duration::from_secs(5))) => {}
                            }
                        }
                    }
                }
            }
        }
    }
    session.close();
}

async fn packet_pump(session: Arc<Session>) {
    loop {
        // Register for wakeup before checking the buffer so an
        // accept_packet racing the check cannot be lost.
        let notified = session.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let packet = {
            let mut state = session.state.lock().unwrap_or_else(|e| e.into_inner());
            let next_seq = state.next_seq;
            match state.buffered.remove(&next_seq) {
                Some(data) => {
                    state.buffered_bytes -= data.len();
                    if state.preauth_buffered_seqs.remove(&next_seq) {
                        state.preauth_buffered_bytes =
                            state.preauth_buffered_bytes.saturating_sub(data.len());
                    }
                    state.next_seq += 1;
                    drop(state);
                    session.notify.notify_waiters();
                    Some(data)
                }
                None => None,
            }
        };
        match packet {
            Some(data) => {
                let data_len = data.len() as u64;
                let mut guard = session.uplink_write.lock().await;
                match guard.as_mut() {
                    Some(writer) => {
                        if writer.write_all(&data).await.is_err() || writer.flush().await.is_err() {
                            drop(guard);
                            session.close();
                            return;
                        }
                    }
                    None => return,
                }
                drop(guard);
                // audit29 M07: count delivery only after the
                // write completes (a huge seq 0 held in this
                // local while the pipe drains is still
                // unauthenticated memory), and release the
                // pre-auth reservation only once enough bytes
                // were delivered for auth to have resolved,
                // or the handshake window has passed -- not
                // merely because seq 0 was delivered.
                {
                    let mut state = session.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.delivered_bytes += data_len;
                }
                release_expired_preauth(&session);
                session.notify.notify_waiters();
            }
            None => {
                if session.is_closed() {
                    return;
                }
                // audit31 M31-X4: the periodic wake also
                // releases expired stock pre-auth
                // reservations (the session reaper does the
                // same every 5s, including while this pump
                // is blocked delivering into a full pipe).
                release_expired_preauth(&session);
                tokio::select! {
                    _ = &mut notified => {}
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                }
            }
        }
    }
}

/// Accept a packet into the session reorder buffer. Duplicates
/// are acked idempotently; fail-closed on sequence gaps beyond
/// the buffered-post limit:
/// the session is terminated so a desynced or abusive peer cannot
/// pin memory. A full-but-in-window buffer instead applies
/// backpressure by delaying the packet response until the pump
/// drains, so a fast client against a slow target is throttled
/// rather than disconnected.
#[cfg(test)]
async fn accept_packet(session: &Arc<Session>, seq: u64, data: Vec<u8>) -> Result<()> {
    accept_packet_reserved(session, seq, data, None).await
}

/// audit30 M30-3-2: `pre_reserved` carries the budget
/// reservation taken while the body was being read, so the
/// body is accounted for its whole lifetime; it transfers
/// into the buffered/waiter accounting instead of being
/// released and re-taken. audit31 M31-X2: it is None for
/// in-order/duplicate/post-auth posts, which are exempt.
async fn accept_packet_reserved(
    session: &Arc<Session>,
    seq: u64,
    data: Vec<u8>,
    pre_reserved: Option<WaiterReservation>,
) -> Result<()> {
    // audit31 L31-3-3: bounded waiter hold, then a
    // retryable 429 -- not the old 120s hold ending in
    // session close.
    let deadline = tokio::time::Instant::now() + WAITER_HOLD_TIMEOUT;
    // audit29 M06: this post's waiter budget reservation,
    // held only while it actually waits. audit30 M30-3-1:
    // the waiting-registry entry is RAII-guarded so leg-task
    // cancellation cannot leak it. audit31 L31-3-1: a
    // duplicate of a waiting post is likewise guarded
    // while it waits for the original's outcome.
    let mut waiter_reservation: Option<WaiterReservation> = None;
    let mut waiting_guard: Option<WaitingGuard> = None;
    let mut duplicate_guard: Option<DuplicateWaitGuard> = None;
    let mut pre_reserved = pre_reserved;
    accept_packet_inner(
        session,
        seq,
        data,
        deadline,
        &mut waiter_reservation,
        &mut waiting_guard,
        &mut duplicate_guard,
        &mut pre_reserved,
    )
    .await
}

/// audit30 L30-3-1 + audit31 M31-X4: release stock pre-auth
/// reservations once the accounting window/threshold has
/// passed. Called on delivery and accept (events) and on
/// timers (session reaper every 5s, packet pump wake), so
/// an idle session that never posts again cannot pin the
/// global budget past the window until close.
fn release_expired_preauth(session: &Session) {
    release_expired_preauth_at(session, Instant::now());
}

fn release_expired_preauth_at(session: &Session, now: Instant) {
    let release = {
        let mut state = session.state.lock().unwrap_or_else(|e| e.into_inner());
        if (state.preauth_reserved_bytes > 0 || state.preauth_buffered_bytes > 0)
            && (state.delivered_bytes >= PREAUTH_DELIVERED_BYTES
                || now.saturating_duration_since(session.created) >= PREAUTH_ACCOUNTING_WINDOW)
        {
            state.preauth_reserved_bytes = 0;
            state.preauth_buffered_bytes = 0;
            state.preauth_buffered_seqs.clear();
            std::mem::take(&mut state.preauth_reservations)
        } else {
            Vec::new()
        }
    };
    for (bytes, account_ip) in release {
        session.options.sessions.release_preauth(bytes, account_ip);
    }
}

/// Coalesce a transferred reservation into the stock
/// pre-auth accounting, per bucket (audit31 L31-3-4/L31-3-5).
fn stock_reservation(state: &mut SessionState, mut reservation: WaiterReservation) {
    state.preauth_reserved_bytes += reservation.bytes();
    for (bytes, account_ip) in std::mem::take(&mut reservation.parts) {
        if let Some(part) = state
            .preauth_reservations
            .iter_mut()
            .find(|(_, ip)| *ip == account_ip)
        {
            part.0 += bytes;
        } else {
            state.preauth_reservations.push((bytes, account_ip));
        }
    }
    // Drops with no parts left: no double release.
}

/// audit32 L32-3-1: top a body-read/waiter reservation
/// up to the half floor for the actual body length
/// before the body is held as pre-auth buffered/waiter
/// memory. BodyCharge::finish is best-effort (the body
/// is already read and synced), so a sub-batch remainder
/// whose final charge failed -- or a classification flip
/// that left only a partial charge -- used to be held
/// with charge far below half the length (31KiB body,
/// 8KiB charged). Reserving the shortfall
/// (len - have) with its own half floor brings the
/// total to at least ceil(len/2); failure means the
/// pools cannot half-cover the body and the caller
/// 429s / waits instead of holding it under-accounted.
fn top_up_reservation(
    session: &Session,
    data_len: usize,
    reservation: &mut Option<WaiterReservation>,
) -> bool {
    let have = reservation.as_ref().map_or(0, |r| r.bytes());
    if have >= data_len.div_ceil(2) {
        return true;
    }
    match session
        .options
        .sessions
        .try_reserve_preauth_partial(session, data_len - have)
    {
        Some(top_up) => {
            match reservation {
                Some(existing) => existing.merge(top_up),
                None => *reservation = Some(top_up),
            }
            true
        }
        None => false,
    }
}

/// Fold the body-read reservation into the waiter
/// reservation (one body, one reservation) before a
/// top-up/transfer decision.
fn merge_pre_reserved(
    waiter_reservation: &mut Option<WaiterReservation>,
    pre_reserved: &mut Option<WaiterReservation>,
) {
    if let Some(reservation) = pre_reserved.take() {
        match waiter_reservation {
            Some(existing) => existing.merge(reservation),
            None => *waiter_reservation = Some(reservation),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn accept_packet_inner(
    session: &Arc<Session>,
    seq: u64,
    data: Vec<u8>,
    deadline: tokio::time::Instant,
    waiter_reservation: &mut Option<WaiterReservation>,
    waiting_guard: &mut Option<WaitingGuard>,
    duplicate_guard: &mut Option<DuplicateWaitGuard>,
    pre_reserved: &mut Option<WaiterReservation>,
) -> Result<()> {
    loop {
        let notified = session.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        release_expired_preauth(session);
        // Set inside the locked scope, acted on after it:
        // dropping a guard/reservation re-locks state or the
        // budget, which must not happen under the state lock.
        let mut takeover = false;
        let mut drop_charge = false;
        {
            let mut state = session.state.lock().unwrap_or_else(|e| e.into_inner());
            ensure!(!session.is_closed(), "XHTTP session is closed");
            ensure!(
                !state.stream_uplink_active,
                "XHTTP packet-up request on a stream-up session"
            );
            state.packet_uplink = true;
            state.last_activity = Some(Instant::now());
            if seq < state.next_seq || state.buffered.contains_key(&seq) {
                // Duplicate post (e.g. the ack was lost and the
                // client retried): the data is already accepted,
                // first copy wins. Ack idempotently instead of
                // killing the whole session.
                state.uplink_started = true;
                return Ok(());
            }
            if waiting_guard.is_none() && state.waiting.contains_key(&seq) {
                // audit31 L31-3-1: a duplicate of a post still
                // in backpressure wait used to ack immediately
                // against the first copy; if that copy was then
                // cancelled (leg teardown) before accept, both
                // bodies were lost and the pump waited on the
                // seq forever. The duplicate now waits for the
                // original's outcome: ack once the seq is
                // buffered/delivered (handled above), take over
                // with its own body if the original vanishes,
                // or 429 at the waiter-hold deadline.
                // Became exempt while waiting: release the
                // charge outside the lock.
                let chargeable_now = seq > state.next_seq
                    && state.delivered_bytes < PREAUTH_DELIVERED_BYTES
                    && session.created.elapsed() < PREAUTH_ACCOUNTING_WINDOW;
                if !chargeable_now && (waiter_reservation.is_some() || pre_reserved.is_some()) {
                    drop_charge = true;
                }
                if duplicate_guard.is_none() {
                    if state.duplicate_waiting >= MAX_WAITING_POSTS_PER_SESSION
                        || (state.duplicate_waiting > 0
                            && state.duplicate_waiting_bytes + data.len()
                                > MAX_WAITING_BYTES_PER_SESSION)
                    {
                        return reject(
                            429,
                            "XHTTP session duplicate-waiter limit reached; retry the post",
                        );
                    }
                    // Charge like a waiter while the held body
                    // is pre-auth gap memory (the body read was
                    // exempt as a duplicate); in-order and
                    // post-auth duplicates stay exempt
                    // (audit31 M31-X2).
                    let chargeable = seq > state.next_seq
                        && state.delivered_bytes < PREAUTH_DELIVERED_BYTES
                        && session.created.elapsed() < PREAUTH_ACCOUNTING_WINDOW;
                    if chargeable {
                        merge_pre_reserved(waiter_reservation, pre_reserved);
                        if !top_up_reservation(session, data.len(), waiter_reservation) {
                            return reject(
                                429,
                                "XHTTP pre-auth/waiter byte budget is full; retry the post",
                            );
                        }
                    }
                    state.duplicate_waiting += 1;
                    state.duplicate_waiting_bytes += data.len();
                    *duplicate_guard = Some(DuplicateWaitGuard {
                        session: session.clone(),
                        bytes: data.len(),
                    });
                }
                // Wait below for the original's outcome.
            } else {
                if duplicate_guard.is_some() {
                    // The original waiter vanished without the
                    // seq being accepted: take over. Uncount
                    // the duplicate wait outside the lock,
                    // then re-evaluate as a normal post.
                    takeover = true;
                } else {
                    let gap = seq - state.next_seq;
                    // A gap beyond the buffered-post limit is
                    // normal for a concurrent client: posts are
                    // acked on accept, so it keeps sending while
                    // an early post is still in flight and later
                    // seqs arrive first. Wait for next_seq to
                    // advance (backpressure, bounded by the
                    // deadline below) instead of killing the
                    // session; only an absurd gap is desync/abuse.
                    if gap as usize > session.options.max_buffered_posts + 256 {
                        let next_seq = state.next_seq;
                        drop(state);
                        session.close();
                        bail!(
                            "XHTTP packet seq {seq} exceeds buffered-post limit (next {next_seq}, max {})",
                            session.options.max_buffered_posts
                        );
                    }
                    // audit29 M05: the in-order packet the pump
                    // is waiting for is exempt from every full
                    // check -- otherwise a buffer full of later
                    // seqs deadlocks the session. audit31
                    // M31-X2 extends the exemption to its body
                    // read, so waiters filling the budget pool
                    // cannot 429 it before it gets here.
                    let in_order = gap == 0;
                    // audit29 M07: pre-auth accounting lasts
                    // until enough bytes were delivered for
                    // auth to have resolved (or the handshake
                    // window passed), not just until seq 0 is
                    // delivered.
                    let preauth = !in_order
                        && state.delivered_bytes < PREAUTH_DELIVERED_BYTES
                        && session.created.elapsed() < PREAUTH_ACCOUNTING_WINDOW;
                    let mut full = !in_order
                        && (gap as usize > session.options.max_buffered_posts
                            || state.buffered.len() >= session.options.max_buffered_posts.max(1)
                            || (!state.buffered.is_empty()
                                && state.buffered_bytes + data.len() > MAX_BUFFERED_PACKET_BYTES)
                            || (preauth
                                && state.preauth_buffered_bytes + data.len()
                                    > MAX_PREAUTH_BUFFERED_BYTES_PER_SESSION));
                    if !full && preauth {
                        // Reserve while holding the state lock
                        // so the per-session count and table
                        // count move together. An existing
                        // reservation for this same body
                        // (body-read or waiter) is topped up
                        // to the half floor and transferred,
                        // not double-charged (audit32
                        // L32-3-1).
                        merge_pre_reserved(waiter_reservation, pre_reserved);
                        if top_up_reservation(session, data.len(), waiter_reservation) {
                            if let Some(reservation) = waiter_reservation.take() {
                                stock_reservation(&mut state, reservation);
                            }
                        } else {
                            full = true;
                        }
                    }
                    if !full {
                        if preauth {
                            state.preauth_buffered_bytes += data.len();
                            state.preauth_buffered_seqs.insert(seq);
                        }
                        state.buffered_bytes += data.len();
                        state.buffered.insert(seq, data);
                        // audit29 L14: uplink counts as started
                        // only once a packet is actually
                        // accepted, so a merely-waiting post
                        // cannot pin the incomplete-session
                        // slot past reaping.
                        state.uplink_started = true;
                        drop(state);
                        session.note_established();
                        session.notify.notify_waiters();
                        return Ok(());
                    }
                    // Full: register as a waiter exactly once,
                    // with caps (audit29 M06). audit31 M31-X2:
                    // only a pre-auth gap waiter charges the
                    // budget; a post-auth waiter is bounded by
                    // the per-session waiter caps and must not
                    // compete with unauthenticated traffic (or
                    // be rejected by its pool).
                    if !preauth && waiter_reservation.is_some() {
                        // Became exempt while waiting: release
                        // the charge outside the lock.
                        drop_charge = true;
                    }
                    if waiting_guard.is_none() {
                        // audit30 M30-3-4: a sole waiter larger
                        // than the session waiter cap may still
                        // wait instead of being deterministically
                        // rejected by the cap; audit32 L32-3-1:
                        // its budget charge must still half-cover
                        // the actual length (top-up below), so an
                        // oversize pre-auth waiter the pools
                        // cannot half-cover 429s until in-order/
                        // post-auth. The rejection itself is a
                        // retryable 429.
                        if state.waiting.len() >= MAX_WAITING_POSTS_PER_SESSION
                            || (!state.waiting.is_empty()
                                && state.waiting_bytes + data.len() > MAX_WAITING_BYTES_PER_SESSION)
                        {
                            return reject(
                                429,
                                "XHTTP session backpressure waiter limit reached; retry the post",
                            );
                        }
                        if preauth {
                            merge_pre_reserved(waiter_reservation, pre_reserved);
                            if !top_up_reservation(session, data.len(), waiter_reservation) {
                                return reject(
                                    429,
                                    "XHTTP pre-auth/waiter byte budget is full; retry the post",
                                );
                            }
                        }
                        state.waiting.insert(seq, data.len());
                        state.waiting_bytes += data.len();
                        *waiting_guard = Some(WaitingGuard {
                            session: session.clone(),
                            seq,
                        });
                    }
                }
            }
        }
        if takeover {
            // Drop outside the state lock (the guard re-locks
            // it), then re-evaluate as a normal post.
            *duplicate_guard = None;
            continue;
        }
        if drop_charge {
            *waiter_reservation = None;
            *pre_reserved = None;
        }
        // Wake periodically as well as on notify: the pre-auth
        // accounting window expiring must unblock waiters even
        // if nothing is delivered (audit29 M07).
        let wake = deadline.min(tokio::time::Instant::now() + Duration::from_secs(1));
        if tokio::time::timeout_at(wake, &mut notified).await.is_err()
            && tokio::time::Instant::now() >= deadline
        {
            // audit31 L31-3-3: waiter/duplicate hold expiry is
            // a retryable 429 for this post only; the session
            // and its other posts survive (the old code closed
            // the session after a 120s hold).
            return reject(
                429,
                format!(
                    "XHTTP packet seq {seq} timed out waiting for buffer space; retry the post"
                ),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Stream-one stream (also the Aerion client stream)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum XhttpRole {
    Client,
    Server,
}

pub struct XhttpStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    reader: mpsc::Receiver<Result<Vec<u8>, String>>,
    current: Vec<u8>,
    current_pos: usize,
    writer: WriteHalf<S>,
    role: XhttpRole,
    response_head_sent: bool,
    options: Arc<XhttpOptions>,
    pending_write: Vec<u8>,
    pending_pos: usize,
    pending_payload_len: Option<usize>,
    close_sent: bool,
    read_task: tokio::task::JoinHandle<()>,
}

impl<S> Drop for XhttpStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn drop(&mut self) {
        self.read_task.abort();
    }
}

fn transport_options(transport: &VlessTransportConfig) -> Arc<XhttpOptions> {
    transport
        .xhttp
        .clone()
        .unwrap_or_else(|| Arc::new(XhttpOptions::default()))
}

pub async fn client<S>(
    mut stream: S,
    transport: &VlessTransportConfig,
    default_host: &str,
) -> Result<XhttpStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // Single-stream entry: stream-one only. "auto" is a
    // legitimate client choice of stream-one (an auto/stream-up/
    // stream-one server accepts it); explicit split modes need
    // extra legs and go through `client_split` with a dialer —
    // never silently downgrade to stream-one, which a packet-up
    // server would refuse anyway.
    ensure!(
        matches!(transport.mode.as_str(), "auto" | "stream-one" | ""),
        "XHTTP mode {} needs the split client with a dialer",
        transport.mode
    );
    let options = transport_options(transport);
    write_request_head(&mut stream, transport, &options, default_host).await?;
    Ok(XhttpStream::new(stream, XhttpRole::Client, true, options))
}

// ---------------------------------------------------------------------------
// Split-mode client (stream-up / packet-up)
// ---------------------------------------------------------------------------

/// Dials a fresh raw (TCP/TLS/REALITY, pre-transport) stream to the
/// same server for additional XHTTP legs.
pub type XhttpDialer = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<BoxedTransportStream>> + Send>> + Send + Sync,
>;

fn generate_session_id(options: &XhttpOptions) -> String {
    if let Some(table) = &options.session_table {
        let (min, max) = options.session_length;
        let len = if max > min {
            random_range(min, max)
        } else if max > 0 {
            max
        } else {
            16
        } as usize;
        let table = table.as_bytes();
        return (0..len)
            .map(|_| table[random_index(table.len())] as char)
            .collect();
    }
    // 22 alphanumeric chars (Xray's default session-ID table
    // rejects base64url '-'/'_' in some placements).
    const TABLE: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    (0..22)
        .map(|_| TABLE[random_index(TABLE.len())] as char)
        .collect()
}

enum LegBody {
    None,
    Chunked,
    Length(usize),
}

/// Build one XHTTP request head (download GET, stream-up upload,
/// packet-up post, or stream-one) with session/seq/data/padding
/// placed per `extra`. `placed_data` is the packet payload when
/// uplink data placement is header/cookie.
#[allow(clippy::too_many_arguments)]
fn build_request_head(
    transport: &VlessTransportConfig,
    options: &XhttpOptions,
    default_host: &str,
    method: &str,
    session: Option<&str>,
    seq: Option<u64>,
    placed_data: Option<&[u8]>,
    body: LegBody,
) -> Result<String> {
    let host = transport.request_host(default_host);
    ensure!(
        !host.contains(['\r', '\n', ' ']),
        "VLESS XHTTP host contains invalid characters"
    );
    let base = transport.path.trim_end_matches('/');
    let mut path = format!("{base}/");
    let mut query: Vec<(String, String)> = Vec::new();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut cookies: Vec<String> = Vec::new();
    let place = |placement: Placement,
                 key: &str,
                 value: String,
                 path: &mut String,
                 query: &mut Vec<(String, String)>,
                 headers: &mut Vec<(String, String)>,
                 cookies: &mut Vec<String>| {
        match placement {
            Placement::Path => {
                path.push_str(&value);
                path.push('/');
            }
            Placement::Query => query.push((key.to_string(), value)),
            Placement::Header => headers.push((key.to_string(), value)),
            Placement::Cookie => cookies.push(format!("{key}={value}")),
            _ => {}
        }
    };
    if let Some(session) = session {
        place(
            options.session_placement,
            &options.session_key,
            session.to_string(),
            &mut path,
            &mut query,
            &mut headers,
            &mut cookies,
        );
    }
    if let Some(seq) = seq {
        place(
            options.seq_placement,
            &options.seq_key,
            seq.to_string(),
            &mut path,
            &mut query,
            &mut headers,
            &mut cookies,
        );
    }
    if let Some(data) = placed_data {
        let encoded = URL_SAFE_NO_PAD.encode(data);
        let chunk_size = if options.uplink_chunk_size == 0 {
            4096
        } else {
            options.uplink_chunk_size
        };
        for (index, chunk) in encoded.as_bytes().chunks(chunk_size).enumerate() {
            let chunk = String::from_utf8_lossy(chunk).into_owned();
            match options.uplink_data_placement {
                Placement::Header => {
                    headers.push((format!("{}-{index}", options.uplink_data_key), chunk));
                }
                Placement::Cookie => {
                    cookies.push(format!("{}_{index}={chunk}", options.uplink_data_key));
                }
                _ => bail!("XHTTP placed uplink data requires header/cookie placement"),
            }
        }
    }
    let padding = options.padding_value();
    if !options.padding_obfs {
        headers.push((
            "Referer".to_string(),
            format!("http://{host}{base}/?x_padding={padding}"),
        ));
    } else {
        match options.padding_placement {
            Placement::Query => query.push((options.padding_key.clone(), padding)),
            Placement::Header => headers.push((options.padding_header.clone(), padding)),
            Placement::Cookie => cookies.push(format!("{}={padding}", options.padding_key)),
            _ => headers.push((
                options.padding_header.clone(),
                format!("?{}={padding}", options.padding_key),
            )),
        }
    }
    if !query.is_empty() {
        let separator = if path.contains('?') { '&' } else { '?' };
        path.push(separator);
        path.push_str(
            &query
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect::<Vec<_>>()
                .join("&"),
        );
    }
    ensure!(
        !path.contains(['\r', '\n', ' ']),
        "VLESS XHTTP path contains invalid characters"
    );
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nCache-Control: no-store\r\n"
    );
    match body {
        LegBody::Chunked => request.push_str("Transfer-Encoding: chunked\r\n"),
        LegBody::Length(len) => request.push_str(&format!("Content-Length: {len}\r\n")),
        LegBody::None => {}
    }
    if !options.no_grpc_header {
        request.push_str("Content-Type: application/grpc\r\n");
    }
    // transport.headers already carries extra.headers (merged at
    // config construction); do not emit them twice.
    for (key, value) in transport.headers.iter().chain(headers.iter()) {
        ensure!(
            !key.eq_ignore_ascii_case("content-length")
                && !key.eq_ignore_ascii_case("transfer-encoding"),
            "VLESS XHTTP request header {key} conflicts with the request body framing"
        );
        ensure!(
            valid_token(key),
            "VLESS XHTTP request header name is not a valid token"
        );
        ensure!(
            value
                .bytes()
                .all(|byte| byte == b'\t' || byte >= 0x20 && byte != 0x7f),
            "VLESS XHTTP request header {key} contains control characters"
        );
        if !key.eq_ignore_ascii_case("host") {
            request.push_str(key);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
    }
    if !cookies.is_empty() {
        request.push_str(&format!("Cookie: {}\r\n", cookies.join("; ")));
    }
    request.push_str("\r\n");
    Ok(request)
}

enum SplitWrite {
    Data(Vec<u8>),
    /// Ack fires once buffered data is actually delivered
    /// (packet-up posts joined / stream-up chunks written), so
    /// poll_flush/poll_shutdown honour the AsyncWrite contract
    /// instead of merely enqueueing.
    Flush(tokio::sync::oneshot::Sender<()>),
    Fin(tokio::sync::oneshot::Sender<()>),
}

struct SplitShared {
    closed: AtomicBool,
    write_waker: Mutex<Option<std::task::Waker>>,
}

impl SplitShared {
    fn wake_writer(&self) {
        if let Some(waker) = self
            .write_waker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            waker.wake();
        }
    }
}

/// One logical stream over a download leg plus stream-up or
/// packet-up upload legs, joined by session id.
pub struct SplitXhttpStream {
    reader: mpsc::Receiver<Result<Vec<u8>, String>>,
    current: Vec<u8>,
    current_pos: usize,
    write_tx: mpsc::Sender<SplitWrite>,
    shared: Arc<SplitShared>,
    write_closed: bool,
    flush_ack: Option<tokio::sync::oneshot::Receiver<()>>,
    fin_ack: Option<tokio::sync::oneshot::Receiver<()>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    // Kept open for the stream's lifetime: the server treats
    // download-leg EOF as client disconnect and closes the session.
    _download_writer: WriteHalf<BoxedTransportStream>,
}

impl Drop for SplitXhttpStream {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl AsyncRead for SplitXhttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.current_pos < self.current.len() {
                let len = buf.remaining().min(self.current.len() - self.current_pos);
                let end = self.current_pos + len;
                buf.put_slice(&self.current[self.current_pos..end]);
                self.current_pos = end;
                if self.current_pos == self.current.len() {
                    self.current.clear();
                    self.current_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut self.reader).poll_recv(cx)) {
                Some(Ok(payload)) if payload.is_empty() => continue,
                Some(Ok(payload)) => {
                    self.current = payload;
                    self.current_pos = 0;
                }
                Some(Err(error)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        error,
                    )));
                }
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for SplitXhttpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_closed || self.shared.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        match self.write_tx.try_send(SplitWrite::Data(buf.to_vec())) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(mpsc::error::TrySendError::Full(_)) => {
                *self
                    .shared
                    .write_waker
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(cx.waker().clone());
                // Re-check after registering (audit14 M-C): the
                // upload loop wakes before recv, so a drain that
                // raced registration must not park us forever.
                if self.write_tx.capacity() > 0 || self.write_tx.is_closed() {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        // Packet-up posts buffered data on flush; without this a
        // small interactive write would sit until max_post/FIN.
        // Wait for the upload task's delivery ack, not just enqueue.
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        if self.flush_ack.is_none() {
            let (tx, rx) = tokio::sync::oneshot::channel();
            match self.write_tx.try_send(SplitWrite::Flush(tx)) {
                Ok(()) => self.flush_ack = Some(rx),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    *self
                        .shared
                        .write_waker
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        Some(cx.waker().clone());
                    // Re-check after registering (audit14 M-C).
                    if self.write_tx.capacity() > 0 || self.write_tx.is_closed() {
                        cx.waker().wake_by_ref();
                    }
                    return Poll::Pending;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return Poll::Ready(Ok(())),
            }
        }
        match Pin::new(self.flush_ack.as_mut().expect("flush ack set")).poll(cx) {
            Poll::Ready(_) => {
                self.flush_ack = None;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.write_closed {
            let (tx, rx) = tokio::sync::oneshot::channel();
            match self.write_tx.try_send(SplitWrite::Fin(tx)) {
                Ok(()) => {
                    self.write_closed = true;
                    self.fin_ack = Some(rx);
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    *self
                        .shared
                        .write_waker
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        Some(cx.waker().clone());
                    // Re-check after registering (audit14 M-C).
                    if self.write_tx.capacity() > 0 || self.write_tx.is_closed() {
                        cx.waker().wake_by_ref();
                    }
                    return Poll::Pending;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.write_closed = true;
                }
            }
        }
        if let Some(rx) = self.fin_ack.as_mut() {
            match Pin::new(rx).poll(cx) {
                Poll::Ready(_) => self.fin_ack = None,
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// Split-mode client entry: `download` is the first raw stream
/// (becomes the download leg); `dialer` opens upload legs.
pub async fn client_split(
    mut download: BoxedTransportStream,
    transport: &VlessTransportConfig,
    default_host: &str,
    dialer: XhttpDialer,
) -> Result<SplitXhttpStream> {
    let mode = transport.mode.as_str();
    ensure!(
        matches!(mode, "stream-up" | "packet-up"),
        "XHTTP split client called for mode {mode}"
    );
    let options = transport_options(transport);
    if options.download_settings_present {
        tracing::warn!(
            "XHTTP extra.downloadSettings is not supported by the Aerion client;              the download leg will use the same server as the upload legs"
        );
    }
    let session_id = generate_session_id(&options);
    options.validate_session_id(&session_id)?;
    let head = build_request_head(
        transport,
        &options,
        default_host,
        "GET",
        Some(&session_id),
        None,
        None,
        LegBody::None,
    )?;
    tokio::time::timeout(HEAD_TIMEOUT, async {
        download
            .write_all(head.as_bytes())
            .await
            .context("write XHTTP download request head")?;
        download
            .flush()
            .await
            .context("flush XHTTP download request")
    })
    .await
    .context("write XHTTP download request head timed out")??;
    let (mut download_reader, download_writer) = split(download);
    let (response, leftover) =
        tokio::time::timeout(HEAD_TIMEOUT, read_http_head(&mut download_reader))
            .await
            .context("XHTTP download response head timeout")??;
    ensure_response(&response)?;

    // 8 x MAX_XHTTP_CHUNK bounds queued download bytes.
    let (read_tx, read_rx) = mpsc::channel(8);
    let download_task = tokio::spawn(async move {
        let mut download_reader = ChunkReader::with_buffer(download_reader, leftover);
        loop {
            match read_chunk(&mut download_reader).await {
                Ok(Some(payload)) => {
                    if read_tx.send(Ok(payload)).await.is_err() {
                        return;
                    }
                }
                Ok(None) => return,
                Err(error) => {
                    let _ = read_tx.send(Err(format!("{error:?}"))).await;
                    return;
                }
            }
        }
    });

    let (write_tx, write_rx) = mpsc::channel::<SplitWrite>(64);
    let shared = Arc::new(SplitShared {
        closed: AtomicBool::new(false),
        write_waker: Mutex::new(None),
    });
    let upload_shared = shared.clone();
    let upload_transport = transport.clone();
    let upload_mode = mode.to_string();
    let upload_host = default_host.to_string();
    let upload_task = tokio::spawn(async move {
        let result = if upload_mode == "stream-up" {
            stream_up_upload(
                dialer,
                &upload_transport,
                &options,
                &upload_host,
                &session_id,
                write_rx,
                &upload_shared,
            )
            .await
        } else {
            packet_up_upload(
                dialer,
                &upload_transport,
                &options,
                &upload_host,
                &session_id,
                write_rx,
                &upload_shared,
            )
            .await
        };
        if let Err(error) = result {
            tracing::debug!(%error, "XHTTP split upload leg ended");
        }
        upload_shared.closed.store(true, Ordering::Relaxed);
        upload_shared.wake_writer();
    });
    Ok(SplitXhttpStream {
        reader: read_rx,
        current: Vec::new(),
        current_pos: 0,
        write_tx,
        shared,
        write_closed: false,
        flush_ack: None,
        fin_ack: None,
        tasks: vec![download_task, upload_task],
        _download_writer: download_writer,
    })
}

async fn open_stream_up_leg(
    dialer: &XhttpDialer,
    transport: &VlessTransportConfig,
    options: &XhttpOptions,
    host: &str,
    session_id: &str,
) -> Result<(
    ReadHalf<BoxedTransportStream>,
    WriteHalf<BoxedTransportStream>,
)> {
    let head = build_request_head(
        transport,
        options,
        host,
        &options.uplink_method,
        Some(session_id),
        None,
        None,
        LegBody::Chunked,
    )?;
    // Read the response head before writing data: on rotation
    // the server's old upload pump may not have released the leg
    // slot yet and answers 400; writing the chunk into that dead
    // leg would lose it. Retry briefly on rejection. A server
    // that delays its head (neither Xray nor Aerion does) falls
    // through after the timeout and the drain task discards the
    // head when it arrives.
    // One deadline across all attempts: dial, head write and
    // flush were previously unbounded, so a blackhole leg (or
    // five of them) pinned the upload task indefinitely.
    let deadline = tokio::time::Instant::now() + HEAD_TIMEOUT;
    let mut last_error = None;
    for attempt in 0..5 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        let mut stream = tokio::time::timeout_at(deadline, dialer())
            .await
            .context("dial XHTTP stream-up upload leg timed out")?
            .context("dial XHTTP stream-up upload leg")?;
        tokio::time::timeout_at(deadline, async {
            stream
                .write_all(head.as_bytes())
                .await
                .context("write XHTTP stream-up request head")?;
            stream.flush().await.context("flush XHTTP stream-up head")
        })
        .await
        .context("write XHTTP stream-up request head timed out")??;
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let head_wait = remaining.min(Duration::from_secs(3));
        match tokio::time::timeout(head_wait, read_http_head(&mut stream)).await {
            Ok(Ok((response, _leftover))) => {
                if response.starts_with("HTTP/1.1 200") || response.starts_with("HTTP/1.0 200") {
                    return Ok(split(stream));
                }
                last_error = Some(anyhow!(
                    "XHTTP stream-up leg rejected: {}",
                    response.lines().next().unwrap_or_default()
                ));
            }
            Ok(Err(error)) => last_error = Some(error),
            Err(_elapsed) => {
                if remaining <= Duration::from_secs(3) {
                    // The total deadline, not the 3s head wait,
                    // expired: do not hand back a leg whose
                    // state is unknown.
                    last_error = Some(anyhow!("XHTTP stream-up leg open timed out"));
                    break;
                }
                return Ok(split(stream));
            }
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("XHTTP stream-up leg could not be opened")))
}

async fn stream_up_upload(
    dialer: XhttpDialer,
    transport: &VlessTransportConfig,
    options: &Arc<XhttpOptions>,
    host: &str,
    session_id: &str,
    mut write_rx: mpsc::Receiver<SplitWrite>,
    shared: &Arc<SplitShared>,
) -> Result<()> {
    let (mut leg_reader, mut leg_writer) =
        open_stream_up_leg(&dialer, transport, options, host, session_id).await?;
    // Drain the upload response (head + padding chunks) in the
    // background; its close is the server's rotation signal.
    let leg_closed = Arc::new(AtomicBool::new(false));
    let mut drain_task = spawn_upload_response_drain(leg_reader, leg_closed.clone());
    loop {
        shared.wake_writer();
        let event = write_rx.recv().await;
        match event {
            Some(SplitWrite::Data(data)) => {
                // One chunk per write event, framed vectored
                // (header/data/CRLF) instead of copying the payload
                // through pending+framed buffers.
                let mut header = [0u8; 24];
                let header_len = chunk_header(data.len(), &mut header);
                // Bounded chunk write: a leg that stops reading
                // (without closing) otherwise pins the upload
                // task and every queued write behind it. A
                // timeout takes the same rotation path as a
                // write error.
                let write_chunk = tokio::time::timeout(HEAD_TIMEOUT, async {
                    crate::io_util::write_parts(
                        &mut leg_writer,
                        &[&header[..header_len], &data, b"\r\n"],
                    )
                    .await?;
                    leg_writer.flush().await
                })
                .await;
                if leg_closed.load(Ordering::Relaxed) || !matches!(write_chunk, Ok(Ok(()))) {
                    // Rotation (or a dead leg): reopen and resend
                    // this chunk once. A chunk that was partially
                    // written before a reset can duplicate; Xray's
                    // rotation is a graceful response close checked
                    // before writing, so this is the rare path.
                    drain_task.abort();
                    let (reader, writer) =
                        open_stream_up_leg(&dialer, transport, options, host, session_id).await?;
                    leg_reader = reader;
                    leg_writer = writer;
                    leg_closed.store(false, Ordering::Relaxed);
                    drain_task = spawn_upload_response_drain(leg_reader, leg_closed.clone());
                    tokio::time::timeout(HEAD_TIMEOUT, async {
                        crate::io_util::write_parts(
                            &mut leg_writer,
                            &[&header[..header_len], &data, b"\r\n"],
                        )
                        .await
                        .context("write XHTTP stream-up chunk after rotation")?;
                        leg_writer
                            .flush()
                            .await
                            .context("flush XHTTP stream-up chunk")
                    })
                    .await
                    .context("write XHTTP stream-up chunk timed out")??;
                }
            }
            Some(SplitWrite::Flush(ack)) => {
                let _ = ack.send(());
            }
            Some(SplitWrite::Fin(ack)) => {
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    let _ = leg_writer.write_all(b"0\r\n\r\n").await;
                    let _ = leg_writer.flush().await;
                })
                .await;
                drain_task.abort();
                let _ = ack.send(());
                return Ok(());
            }
            None => {
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    let _ = leg_writer.write_all(b"0\r\n\r\n").await;
                    let _ = leg_writer.flush().await;
                })
                .await;
                drain_task.abort();
                return Ok(());
            }
        }
    }
}

fn spawn_upload_response_drain(
    mut reader: ReadHalf<BoxedTransportStream>,
    closed: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            match reader.read(&mut buffer).await {
                Ok(0) | Err(_) => {
                    closed.store(true, Ordering::Relaxed);
                    return;
                }
                Ok(_) => {}
            }
        }
    })
}

async fn packet_up_upload(
    dialer: XhttpDialer,
    transport: &VlessTransportConfig,
    options: &Arc<XhttpOptions>,
    host: &str,
    session_id: &str,
    mut write_rx: mpsc::Receiver<SplitWrite>,
    shared: &Arc<SplitShared>,
) -> Result<()> {
    let max_post = options.max_post_bytes.max(1);
    // Bound in-flight posts to the server's reorder window so a
    // fast client cannot outrun scMaxBufferedPosts and get the
    // session killed for a sequence gap.
    let concurrency = options.max_buffered_posts.clamp(1, 32);
    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut seq: u64 = 0;
    let mut buffer: Vec<u8> = Vec::new();
    let mut posts = tokio::task::JoinSet::new();
    let mut fin = false;
    let mut flush = false;
    let mut pending_acks: Vec<tokio::sync::oneshot::Sender<()>> = Vec::new();
    while !fin {
        shared.wake_writer();
        // Coalesce briefly, then post partial packets so
        // interactive traffic is not held until max_post.
        let event = if buffer.is_empty() {
            write_rx.recv().await
        } else {
            match tokio::time::timeout(Duration::from_millis(10), write_rx.recv()).await {
                Ok(event) => event,
                Err(_) => {
                    flush = true;
                    None
                }
            }
        };
        match event {
            Some(SplitWrite::Data(data)) => {
                if buffer.is_empty() {
                    // Move instead of copying the first chunk.
                    buffer = data;
                } else {
                    buffer.extend_from_slice(&data);
                }
            }
            Some(SplitWrite::Flush(ack)) => {
                flush = true;
                pending_acks.push(ack);
            }
            Some(SplitWrite::Fin(ack)) => {
                fin = true;
                pending_acks.push(ack);
            }
            None if !flush => fin = true,
            None => {}
        }
        while buffer.len() >= max_post || ((fin || flush) && !buffer.is_empty()) {
            let take = buffer.len().min(max_post);
            let packet: Vec<u8> = if take == buffer.len() {
                std::mem::take(&mut buffer)
            } else if take * 2 >= buffer.len() {
                // Packet is the larger half: split_off copies only
                // the smaller remainder.
                let remainder = buffer.split_off(take);
                std::mem::replace(&mut buffer, remainder)
            } else {
                buffer.drain(..take).collect()
            };
            let permit = semaphore
                .clone()
                .acquire_owned()
                .await
                .context("XHTTP packet-up semaphore closed")?;
            let dialer = dialer.clone();
            let transport = transport.clone();
            let options = options.clone();
            let host = host.to_string();
            let session_id = session_id.to_string();
            let packet_seq = seq;
            seq += 1;
            posts.spawn(async move {
                let _permit = permit;
                post_packet(
                    &dialer,
                    &transport,
                    &options,
                    &host,
                    &session_id,
                    packet_seq,
                    &packet,
                )
                .await
            });
        }
        let ack_now = flush || fin;
        flush = false;
        if ack_now && !pending_acks.is_empty() {
            // Flush/FIN ack only after every in-flight post lands.
            while let Some(result) = posts.join_next().await {
                result.context("XHTTP packet-up post task")??;
            }
            for ack in pending_acks.drain(..) {
                let _ = ack.send(());
            }
        }
        // Surface post failures promptly instead of only at FIN.
        while let Some(result) = posts.try_join_next() {
            result.context("XHTTP packet-up post task")??;
        }
    }
    while let Some(result) = posts.join_next().await {
        result.context("XHTTP packet-up post task")??;
    }
    Ok(())
}

async fn post_packet(
    dialer: &XhttpDialer,
    transport: &VlessTransportConfig,
    options: &XhttpOptions,
    host: &str,
    session_id: &str,
    seq: u64,
    packet: &[u8],
) -> Result<()> {
    // Total bound for dial + head/body write + response: only
    // the response read was bounded before, so a blackhole leg
    // pinned its post task (and a concurrency slot) forever.
    // audit31 L31-3-3: 120s, so a post can survive several
    // server waiter holds (15s each, answered 429) plus
    // backoff instead of dying inside the second hold; the
    // 30s response-head bound inside still applies per try.
    // audit30 M30-3-4: a 429 (server waiter/budget full) is
    // retryable: resend the same seq with backoff inside the
    // same total bound instead of killing the upload.
    // audit31 M31-X5: a connection reset/EOF after the post
    // was written is likewise retryable (bounded count):
    // the server may have accepted the post and lost the ack
    // to an RST, or rejected it 429 with the head swallowed
    // by that RST; resending the same seq is idempotent
    // (duplicate ack / duplicate-waiter takeover server-side).
    tokio::time::timeout(HEAD_TIMEOUT * 4, async {
        let mut backoff = Duration::from_millis(200);
        let mut reset_retries = 0u32;
        loop {
            match post_packet_inner(dialer, transport, options, host, session_id, seq, packet).await
            {
                Ok(()) => return Ok(()),
                Err(error) => {
                    let retry_after = error
                        .downcast_ref::<HttpReject>()
                        .filter(|reject| reject.status == 429)
                        .map(|reject| reject.retry_after);
                    let delay = match retry_after {
                        Some(retry_after) => {
                            // Honour Retry-After as a floor
                            // (audit31 L31-3-3: the first backoff
                            // used to fire at 200ms against a
                            // Retry-After: 1), jittered so posts
                            // rejected together do not redial in
                            // lockstep.
                            let floor = retry_after.unwrap_or_default().min(Duration::from_secs(5));
                            floor.max(jittered_backoff(backoff))
                                + Duration::from_millis(u64::from(random_range(0, 250)))
                        }
                        None if reset_retries < 5 && post_reset_retryable(&error) => {
                            reset_retries += 1;
                            jittered_backoff(backoff)
                        }
                        None => return Err(error),
                    };
                    tokio::time::sleep(delay).await;
                    backoff = (backoff * 2).min(Duration::from_secs(2));
                }
            }
        }
    })
    .await
    .context("XHTTP packet-up post timed out")?
}

/// Backoff with full jitter in [base/2, base] (audit31
/// L31-3-3), so a NAT-full of posts rejected together does
/// not redial and re-upload in lockstep.
fn jittered_backoff(base: Duration) -> Duration {
    let millis = base.as_millis() as u64;
    Duration::from_millis(millis / 2 + u64::from(random_range(0, (millis / 2) as u32)))
}

/// Whether a failed post attempt may have reached the
/// server with its ack lost (audit31 M31-X5): reset /
/// broken pipe / aborted / EOF anywhere in the error
/// chain. Other failures (dial refused, TLS, protocol)
/// stay fatal.
fn post_reset_retryable(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
            )
        }) || cause.to_string().contains("unexpected EOF")
    })
}

#[allow(clippy::too_many_arguments)]
async fn post_packet_inner(
    dialer: &XhttpDialer,
    transport: &VlessTransportConfig,
    options: &XhttpOptions,
    host: &str,
    session_id: &str,
    seq: u64,
    packet: &[u8],
) -> Result<()> {
    let mut stream = dialer().await.context("dial XHTTP packet-up leg")?;
    let placed = options.uplink_data_placement != Placement::Body;
    let head = build_request_head(
        transport,
        options,
        host,
        &options.uplink_method,
        Some(session_id),
        Some(seq),
        placed.then_some(packet),
        if placed {
            LegBody::None
        } else {
            LegBody::Length(packet.len())
        },
    )?;
    stream
        .write_all(head.as_bytes())
        .await
        .context("write XHTTP packet-up request head")?;
    if !placed {
        stream
            .write_all(packet)
            .await
            .context("write XHTTP packet-up body")?;
    }
    stream
        .flush()
        .await
        .context("flush XHTTP packet-up request")?;
    let (response, _leftover) = tokio::time::timeout(HEAD_TIMEOUT, read_http_head(&mut stream))
        .await
        .context("XHTTP packet-up response timeout")??;
    if response.starts_with("HTTP/1.1 429") || response.starts_with("HTTP/1.0 429") {
        // audit31 L31-3-3: carry Retry-After to the retry
        // loop instead of dropping it with the head.
        let retry_after = header_value(&response, "Retry-After")
            .and_then(|value| value.parse::<u64>().ok())
            .map(Duration::from_secs);
        return Err(HttpReject {
            status: 429,
            message: format!(
                "XHTTP packet-up post {seq} rejected (retryable): {}",
                response.lines().next().unwrap_or_default()
            ),
            retry_after,
        }
        .into());
    }
    ensure!(
        response.starts_with("HTTP/1.1 200") || response.starts_with("HTTP/1.0 200"),
        "XHTTP packet-up post {seq} rejected: {}",
        response.lines().next().unwrap_or_default()
    );
    Ok(())
}

impl<S> XhttpStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn new(
        stream: S,
        role: XhttpRole,
        response_head_sent: bool,
        options: Arc<XhttpOptions>,
    ) -> Self {
        let (reader, writer) = split(stream);
        // 8 x MAX_XHTTP_CHUNK bounds pre-auth queued bytes.
        let (tx, rx) = mpsc::channel(8);
        let read_task = tokio::spawn(async move {
            if let Err(error) = read_chunks(reader, tx.clone(), role).await {
                let _ = tx.send(Err(format!("{error:?}"))).await;
            }
        });
        Self {
            reader: rx,
            current: Vec::new(),
            current_pos: 0,
            writer,
            role,
            response_head_sent,
            options,
            pending_write: Vec::new(),
            pending_pos: 0,
            pending_payload_len: None,
            close_sent: false,
            read_task,
        }
    }

    fn queue_payload(&mut self, payload: &[u8]) {
        if matches!(self.role, XhttpRole::Server) && !self.response_head_sent {
            self.response_head_sent = true;
            self.pending_write
                .extend_from_slice(response_head(&self.options, true).as_bytes());
        }
        append_chunk(&mut self.pending_write, payload);
    }

    fn queue_close(&mut self) {
        if matches!(self.role, XhttpRole::Server) && !self.response_head_sent {
            self.response_head_sent = true;
            self.pending_write
                .extend_from_slice(response_head(&self.options, true).as_bytes());
        }
        self.pending_write.extend_from_slice(b"0\r\n\r\n");
    }

    fn poll_pending(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        let Self {
            writer,
            pending_write,
            pending_pos,
            ..
        } = &mut *self;
        while *pending_pos < pending_write.len() {
            let start = *pending_pos;
            let written = ready!(Pin::new(&mut *writer).poll_write(cx, &pending_write[start..]))?;
            if written == 0 {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "write xhttp chunk",
                )));
            }
            *pending_pos += written;
        }
        pending_write.clear();
        *pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncRead for XhttpStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.current_pos < self.current.len() {
                let len = buf.remaining().min(self.current.len() - self.current_pos);
                let end = self.current_pos + len;
                buf.put_slice(&self.current[self.current_pos..end]);
                self.current_pos = end;
                if self.current_pos == self.current.len() {
                    self.current.clear();
                    self.current_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut self.reader).poll_recv(cx)) {
                Some(Ok(payload)) if payload.is_empty() => continue,
                Some(Ok(payload)) => {
                    self.current = payload;
                    self.current_pos = 0;
                }
                Some(Err(error)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        error,
                    )));
                }
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<S> AsyncWrite for XhttpStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.pending_payload_len.is_none() {
            ready!(self.as_mut().poll_pending(cx))?;
            self.queue_payload(buf);
            self.pending_payload_len = Some(buf.len());
        }
        ready!(self.as_mut().poll_pending(cx))?;
        Poll::Ready(Ok(self.pending_payload_len.take().unwrap()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.as_mut().poll_pending(cx))?;
        self.pending_payload_len = None;
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        ready!(self.as_mut().poll_pending(cx))?;
        self.pending_payload_len = None;
        if !self.close_sent {
            self.close_sent = true;
            self.queue_close();
        }
        ready!(self.as_mut().poll_pending(cx))?;
        // Actually half-close the underlying stream so the peer
        // sees FIN after the terminal chunk instead of waiting
        // for this object to drop. The read half is independent,
        // so download continues.
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

async fn write_request_head<S>(
    stream: &mut S,
    transport: &VlessTransportConfig,
    options: &XhttpOptions,
    default_host: &str,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let request = build_request_head(
        transport,
        options,
        default_host,
        &options.uplink_method,
        None,
        None,
        None,
        LegBody::Chunked,
    )?;
    tokio::time::timeout(HEAD_TIMEOUT, async {
        stream
            .write_all(request.as_bytes())
            .await
            .context("write VLESS XHTTP request head")?;
        stream.flush().await.context("flush VLESS XHTTP request")
    })
    .await
    .context("write VLESS XHTTP request head timed out")?
}

async fn read_chunks<S>(
    reader: ReadHalf<S>,
    sender: mpsc::Sender<Result<Vec<u8>, String>>,
    role: XhttpRole,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut reader = if matches!(role, XhttpRole::Client) {
        let mut inner = reader;
        let (response, leftover) = tokio::time::timeout(HEAD_TIMEOUT, read_http_head(&mut inner))
            .await
            .context("XHTTP response head timeout")??;
        ensure_response(&response)?;
        ChunkReader::with_buffer(inner, leftover)
    } else {
        ChunkReader::new(reader)
    };
    loop {
        let Some(payload) = read_chunk(&mut reader).await? else {
            return Ok(());
        };
        if sender.send(Ok(payload)).await.is_err() {
            return Ok(());
        }
    }
}

/// Buffered chunked-body reader. Chunk-size lines used to be
/// read one byte per `read_exact` (6-12 syscalls per chunk);
/// one 8 KiB refill now serves the line and the start of the
/// payload, and payload reads drain the buffer before touching
/// the socket. Bounded: the buffer never grows past one refill
/// plus one line cap.
struct ChunkReader<R> {
    inner: R,
    buffer: Vec<u8>,
    pos: usize,
}

impl<R> ChunkReader<R>
where
    R: AsyncRead + Unpin,
{
    fn new(inner: R) -> Self {
        Self {
            inner,
            buffer: Vec::new(),
            pos: 0,
        }
    }

    fn with_buffer(inner: R, buffer: Vec<u8>) -> Self {
        Self {
            inner,
            buffer,
            pos: 0,
        }
    }

    async fn fill(&mut self) -> Result<usize> {
        if self.pos > 0 {
            self.buffer.drain(..self.pos);
            self.pos = 0;
        }
        let mut chunk = [0u8; 8 * 1024];
        let read = self
            .inner
            .read(&mut chunk)
            .await
            .context("read VLESS XHTTP chunk stream")?;
        self.buffer.extend_from_slice(&chunk[..read]);
        Ok(read)
    }

    /// One CRLF line without the terminator; `None` on clean
    /// EOF before any byte (same contract as the old reader).
    async fn read_line(&mut self) -> Result<Option<String>> {
        loop {
            if let Some(end) = self.buffer[self.pos..]
                .windows(2)
                .position(|pair| pair == b"\r\n")
            {
                let line = self.buffer[self.pos..self.pos + end].to_vec();
                ensure!(
                    line.len() + 2 <= MAX_XHTTP_LINE,
                    "XHTTP chunk line exceeds {MAX_XHTTP_LINE} bytes"
                );
                self.pos += end + 2;
                return String::from_utf8(line)
                    .map(Some)
                    .context("decode VLESS XHTTP chunk line");
            }
            ensure!(
                self.buffer.len() - self.pos <= MAX_XHTTP_LINE,
                "XHTTP chunk line exceeds {MAX_XHTTP_LINE} bytes"
            );
            if self.fill().await? == 0 {
                if self.pos == self.buffer.len() {
                    return Ok(None);
                }
                bail!("read VLESS XHTTP chunk line: unexpected EOF");
            }
        }
    }

    /// Read up to `out.len()` payload bytes (at least 1 unless
    /// EOF): buffered bytes first, otherwise one socket read.
    /// Callers forward partial pieces instead of waiting to
    /// fill a whole buffer.
    async fn read_up_to(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.pos < self.buffer.len() {
            let take = (self.buffer.len() - self.pos).min(out.len());
            out[..take].copy_from_slice(&self.buffer[self.pos..self.pos + take]);
            self.pos += take;
            if self.pos == self.buffer.len() {
                self.buffer.clear();
                self.pos = 0;
            }
            return Ok(take);
        }
        self.buffer.clear();
        self.pos = 0;
        self.inner
            .read(out)
            .await
            .context("read VLESS XHTTP chunk payload")
    }

    async fn read_exact_into(&mut self, out: &mut [u8]) -> Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            let read = self.read_up_to(&mut out[filled..]).await?;
            ensure!(read > 0, "read VLESS XHTTP chunk payload: unexpected EOF");
            filled += read;
        }
        Ok(())
    }
}

async fn read_chunk<R>(reader: &mut ChunkReader<R>) -> Result<Option<Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    let Some(size) = read_chunk_header(reader).await? else {
        return Ok(None);
    };
    Ok(Some(read_chunk_payload(reader, size).await?))
}

/// Strict chunk-size: hex digits only (audit33
/// M33-3-1 class: `+5`, VT/FF/NBSP-glued sizes that
/// `from_str_radix`/Unicode trim used to launder are
/// framing shapes a strict peer reads differently).
/// SP/HTAB around the size stays tolerated as before;
/// chunk extensions after `;` are ignored as before.
fn parse_chunk_size(line: &str) -> Result<usize> {
    let size_text = line.split_once(';').map(|(size, _)| size).unwrap_or(line);
    let size_text = size_text.trim_matches([' ', '\t']);
    ensure!(
        !size_text.is_empty() && size_text.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid XHTTP chunk size {line}"
    );
    usize::from_str_radix(size_text, 16).with_context(|| format!("invalid XHTTP chunk size {line}"))
}

/// Chunk-size line only (audit31 M31-X3): the packet-body
/// reader charges the declared size against the budget
/// before the payload is read, so an incomplete chunk is
/// accounted while it drips in instead of only after it
/// completes. `None` is the terminal chunk (trailers
/// consumed) or clean EOF.
async fn read_chunk_header<R>(reader: &mut ChunkReader<R>) -> Result<Option<usize>>
where
    R: AsyncRead + Unpin,
{
    let Some(line) = reader.read_line().await? else {
        return Ok(None);
    };
    let size = parse_chunk_size(&line)?;
    ensure!(
        size <= MAX_XHTTP_CHUNK,
        "XHTTP chunk size {size} exceeds {MAX_XHTTP_CHUNK}"
    );
    if size == 0 {
        loop {
            let Some(trailer) = reader.read_line().await? else {
                return Ok(None);
            };
            if trailer.is_empty() {
                return Ok(None);
            }
        }
    }
    Ok(Some(size))
}

async fn read_chunk_payload<R>(reader: &mut ChunkReader<R>, size: usize) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    // Incremental: declared chunk size is peer-controlled and
    // pre-auth, so never pre-allocate it (see io_util). Buffered
    // bytes are drained first via read_up_to.
    let mut payload = Vec::with_capacity(size.min(64 * 1024));
    while payload.len() < size {
        if payload.capacity() == payload.len() {
            payload.reserve((size - payload.len()).min(64 * 1024));
        }
        let spare_len = payload.capacity() - payload.len();
        let want = (size - payload.len()).min(spare_len);
        let start = payload.len();
        payload.resize(start + want, 0);
        let read = reader.read_up_to(&mut payload[start..]).await?;
        ensure!(read > 0, "read VLESS XHTTP chunk payload: unexpected EOF");
        payload.truncate(start + read);
    }
    let mut crlf = [0u8; 2];
    reader.read_exact_into(&mut crlf).await?;
    ensure!(crlf == *b"\r\n", "invalid VLESS XHTTP chunk terminator");
    Ok(payload)
}

/// Discard up to `limit` bytes of a declared chunk payload
/// (streaming, no allocation) for the reject drain
/// (audit31 M31-X5). Returns bytes discarded; a short
/// count means the limit cut the chunk off and the rest
/// of the body is left unread.
async fn discard_chunk_payload<R>(
    reader: &mut ChunkReader<R>,
    size: usize,
    limit: usize,
) -> Result<usize>
where
    R: AsyncRead + Unpin,
{
    let mut buffer = [0u8; 32 * 1024];
    let mut remaining = size;
    let mut discarded = 0usize;
    while remaining > 0 && discarded < limit {
        let take = remaining.min(limit - discarded).min(buffer.len());
        let read = reader.read_up_to(&mut buffer[..take]).await?;
        ensure!(read > 0, "read VLESS XHTTP chunk payload: unexpected EOF");
        remaining -= read;
        discarded += read;
    }
    if remaining == 0 {
        let mut crlf = [0u8; 2];
        reader.read_exact_into(&mut crlf).await?;
        ensure!(crlf == *b"\r\n", "invalid VLESS XHTTP chunk terminator");
    }
    Ok(discarded)
}

fn ensure_response(head: &str) -> Result<()> {
    ensure!(
        head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200"),
        "VLESS XHTTP server returned non-200 response: {}",
        head.lines().next().unwrap_or_default()
    );
    let transfer_encoding = header_value(head, "Transfer-Encoding").unwrap_or_default();
    ensure!(
        transfer_encoding
            .split(',')
            .any(|value| value.trim().eq_ignore_ascii_case("chunked")),
        "VLESS XHTTP response must use chunked transfer encoding"
    );
    Ok(())
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case(name) {
            Some(value.trim())
        } else {
            None
        }
    })
}

fn response_head(options: &XhttpOptions, chunked: bool) -> String {
    let mut head = String::from("HTTP/1.1 200 OK\r\n");
    if options.padding_obfs && options.padding_placement == Placement::Cookie {
        // Xray sends this with cookie-placed padding; without it
        // the Xray client never opens the upload leg (verified
        // against Xray 26.11.9 stream-up + cookie padding).
        head.push_str("Access-Control-Allow-Credentials: true\r\n");
    }
    head.push_str("Access-Control-Allow-Origin: *\r\nCache-Control: no-store\r\n");
    if !options.no_sse_header {
        head.push_str("Content-Type: text/event-stream\r\n");
    }
    head.push_str("X-Accel-Buffering: no\r\n");
    for (key, value) in options.response_padding_headers() {
        head.push_str(&format!("{key}: {value}\r\n"));
    }
    if chunked {
        head.push_str("Connection: close\r\nTransfer-Encoding: chunked\r\n");
    } else {
        head.push_str("Content-Length: 0\r\n");
    }
    head.push_str("\r\n");
    head
}

/// Stream-up upload response: Xray answers with a text/plain head
/// plus an immediate padding body chunk, then holds the response
/// open until rotation. Mirror that shape.
fn upload_response_head(options: &XhttpOptions) -> String {
    let mut head = String::from("HTTP/1.1 200 OK\r\n");
    if options.padding_obfs && options.padding_placement == Placement::Cookie {
        head.push_str("Access-Control-Allow-Credentials: true\r\n");
    }
    head.push_str(
        "Access-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\n",
    );
    for (key, value) in options.response_padding_headers() {
        head.push_str(&format!("{key}: {value}\r\n"));
    }
    head.push_str(
        "Content-Type: text/plain; charset=utf-8\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n",
    );
    if options.padding_bytes.1 > 0 {
        let mut framed = Vec::new();
        append_chunk(&mut framed, options.padding_value().as_bytes());
        head.push_str(&String::from_utf8_lossy(&framed));
    }
    head
}

fn reject_head(options: &XhttpOptions, status: u16) -> String {
    let reason = match status {
        400 => "Bad Request",
        404 => "Not Found",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Bad Request",
    };
    let mut head = format!("HTTP/1.1 {status} {reason}\r\nAccess-Control-Allow-Origin: *\r\n");
    if status == 429 {
        // audit30 M30-3-4: retryable rejection carries
        // Retry-After so clients can tell it from a fatal 400.
        head.push_str("Retry-After: 1\r\n");
    }
    for (key, value) in options.response_padding_headers() {
        head.push_str(&format!("{key}: {value}\r\n"));
    }
    head.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
    head
}

/// Chunk-size header (`<hex>\r\n`) into a stack buffer; returns
/// the written length. Avoids a `format!` allocation per chunk.
fn chunk_header(len: usize, out: &mut [u8; 24]) -> usize {
    let mut digits = [0u8; 16];
    let mut value = len;
    let mut count = 0;
    loop {
        let digit = (value & 0xf) as u8;
        digits[count] = if digit < 10 {
            b'0' + digit
        } else {
            b'A' + digit - 10
        };
        count += 1;
        value >>= 4;
        if value == 0 {
            break;
        }
    }
    for index in 0..count {
        out[index] = digits[count - 1 - index];
    }
    out[count] = b'\r';
    out[count + 1] = b'\n';
    count + 2
}

fn append_chunk(output: &mut Vec<u8>, payload: &[u8]) {
    let mut header = [0u8; 24];
    let header_len = chunk_header(payload.len(), &mut header);
    output.extend_from_slice(&header[..header_len]);
    output.extend_from_slice(payload);
    output.extend_from_slice(b"\r\n");
}

#[cfg(test)]
fn request_path_with_padding(path: &str, key: &str, padding: &str) -> String {
    let separator = if path.contains('?') { '&' } else { '?' };
    format!("{path}{separator}{key}={padding}")
}

// ---------------------------------------------------------------------------
// Server dispatcher (HTTP/1.1 + h2 sniffing)
// ---------------------------------------------------------------------------

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

struct PrefixedStream<S> {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if (self.prefix.position() as usize) < self.prefix.get_ref().len() {
            return Pin::new(&mut self.prefix).poll_read(cx, buf);
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn spawn_session_handler<F, Fut>(handler: &mut F, stream: DuplexStream, session: Arc<Session>)
where
    F: FnMut(BoxedTransportStream) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let future = handler(Box::new(stream));
    drop(crate::client_tasks::spawn_client_task(async move {
        if let Err(error) = future.await {
            tracing::debug!("XHTTP session {} handler failed: {error:?}", session.id);
        }
        session.close();
    }));
}

fn attach_session<F, Fut>(
    handler: &mut F,
    options: &Arc<XhttpOptions>,
    session_id: &str,
    peer: Option<SocketAddr>,
) -> Result<Arc<Session>>
where
    F: FnMut(BoxedTransportStream) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let (session, handler_stream) = options.sessions.get_or_create(session_id, options, peer)?;
    if let Some(stream) = handler_stream {
        spawn_session_handler(handler, stream, session.clone());
    }
    Ok(session)
}

pub async fn serve<S, F, Fut>(
    mut stream: S,
    transport: &VlessTransportConfig,
    peer: Option<SocketAddr>,
    mut handler: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnMut(BoxedTransportStream) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    let options = transport_options(transport);
    // Sniff the h2 client preface. ALPN is not visible at this
    // layer; a client that negotiated h2 (or speaks h2c) starts
    // with the preface, HTTP/1.1 requests diverge within a byte
    // or two.
    let mut prefix = Vec::new();
    let mut byte = [0u8; 1];
    // One overall deadline: per-byte timeouts would let a slow
    // loris pin the connection for 24 x HEAD_TIMEOUT.
    let sniff_deadline = tokio::time::Instant::now() + HEAD_TIMEOUT;
    while prefix.len() < H2_PREFACE.len() && H2_PREFACE.starts_with(&prefix) {
        match tokio::time::timeout_at(sniff_deadline, stream.read_exact(&mut byte)).await {
            Ok(Ok(_)) => prefix.push(byte[0]),
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Ok(Err(error)) => return Err(error).context("read XHTTP request"),
            Err(_) => bail!("XHTTP request head timed out"),
        }
        if !H2_PREFACE.starts_with(&prefix) {
            break;
        }
    }
    let stream = PrefixedStream {
        prefix: std::io::Cursor::new(prefix.clone()),
        inner: stream,
    };
    if prefix == H2_PREFACE {
        serve_h2(stream, transport, &options, peer, &mut handler).await
    } else {
        serve_http1(stream, transport, &options, peer, &mut handler).await
    }
}

/// Read one HTTP head (through the blank line), returning any
/// bytes read past it so callers can feed them to the body
/// reader instead of losing them. Buffered: the old byte-at-a-
/// time reader cost up to MAX_HTTP_HEAD reads pre-auth.
async fn read_http_head<R>(reader: &mut R) -> Result<(String, Vec<u8>)>
where
    R: AsyncRead + Unpin,
{
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8 * 1024];
    // audit29 M08: scan only the newly arrived tail (backing
    // up 3 bytes for a terminator split across reads); the
    // old from-scratch rescan was O(n^2) on a 1 MiB head.
    let mut scan_from = 0usize;
    loop {
        if let Some(end) = buffer[scan_from..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|pos| scan_from + pos + 4)
        {
            ensure!(
                end <= MAX_HTTP_HEAD,
                "XHTTP HTTP head exceeds {MAX_HTTP_HEAD} bytes"
            );
            let leftover = buffer.split_off(end);
            let head = String::from_utf8(buffer).context("decode XHTTP HTTP head")?;
            return Ok((head, leftover));
        }
        ensure!(
            buffer.len() <= MAX_HTTP_HEAD,
            "XHTTP HTTP head exceeds {MAX_HTTP_HEAD} bytes"
        );
        let read = reader
            .read(&mut chunk)
            .await
            .context("read XHTTP HTTP head")?;
        ensure!(read > 0, "read XHTTP HTTP head: unexpected EOF");
        scan_from = buffer.len().saturating_sub(3);
        buffer.extend_from_slice(&chunk[..read]);
    }
}

fn parse_http1_head(head: &str) -> Result<ParsedRequest> {
    // audit33 M33-3-1: strict wire shape first, shared
    // with the vless_http upgrade head -- CRLF only (no
    // bare LF / stray CR), no control bytes (VT/FF/NUL/
    // DEL glued to a name or value), no obs-fold, no
    // space before the colon, header names are tokens.
    // validate_framing only sees the parsed header set;
    // without this layer a lenient trim recognised a
    // `Content-Length : 5` / folded / VT-glued framing
    // header that a strict CDN front-end ignored, which
    // is exactly the keep-alive desync shape audit32
    // closed at the parsed-set layer.
    crate::vless_http::validate_strict_head_shape(head)
        .context("invalid XHTTP request head shape")?;
    let line = head.lines().next().context("XHTTP request is empty")?;
    // Request line is exactly `token SP target SP
    // HTTP/1.0|HTTP/1.1`: tab separators, doubled
    // spaces, a missing/foreign version token, or extra
    // tokens are shapes a front-end may split or reject
    // differently, so they never reach framing/body
    // handling here.
    let mut parts = line.split(' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    ensure!(
        crate::vless_http::is_http_token(method)
            && !target.is_empty()
            && !target.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
            && matches!(version, "HTTP/1.0" | "HTTP/1.1")
            && parts.next().is_none(),
        "invalid XHTTP request line"
    );
    let method = method.to_string();
    let target = target.to_string();
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), parse_query(query)),
        None => (target, Vec::new()),
    };
    let mut headers = Vec::new();
    for line in head.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        let (key, value) = line
            .split_once(':')
            .with_context(|| format!("invalid XHTTP header line {line:?}"))?;
        // Name is already a validated token (no trim:
        // trimming is what used to launder space-before-
        // colon / folded names into framing headers).
        // Value trims SP/HTAB only, never Unicode
        // whitespace, so NBSP/VT/FF-glued framing values
        // stay visible to validate_framing and reject.
        headers.push((key.to_string(), value.trim_matches([' ', '\t']).to_string()));
    }
    Ok(ParsedRequest {
        method,
        path: percent_decode_path(&path),
        query,
        headers,
    })
}

fn reject_status(error: &anyhow::Error) -> u16 {
    error
        .downcast_ref::<HttpReject>()
        .map(|reject| reject.status)
        .unwrap_or(400)
}

async fn serve_http1<S, F, Fut>(
    mut stream: PrefixedStream<S>,
    transport: &VlessTransportConfig,
    options: &Arc<XhttpOptions>,
    peer: Option<SocketAddr>,
    handler: &mut F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnMut(BoxedTransportStream) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    // Packet-up posts are short request/response pairs; HTTP/1.1
    // clients (xmux) reuse the connection for the next post, so keep
    // serving heads until a long-lived leg takes the connection over
    // or the peer goes away.
    loop {
        let head = match tokio::time::timeout(HEAD_TIMEOUT, read_http_head(&mut stream)).await {
            Ok(Ok((head, leftover))) => {
                // Body bytes that arrived with the head stay
                // readable through the prefix.
                stream.prefix = std::io::Cursor::new(leftover);
                head
            }
            Ok(Err(error)) => {
                tracing::debug!("XHTTP request head failed: {error:?}");
                return Ok(());
            }
            Err(_) => {
                tracing::debug!("XHTTP request head timed out");
                return Ok(());
            }
        };
        let (request, classified) = match parse_http1_head(&head)
            .and_then(|request| classify(&request, transport, options).map(|c| (request, c)))
        {
            Ok(pair) => pair,
            Err(error) => {
                let status = reject_status(&error);
                tracing::debug!("XHTTP request rejected: {error:?}");
                let _ = stream
                    .write_all(reject_head(options, status).as_bytes())
                    .await;
                let _ = stream.flush().await;
                return Ok(());
            }
        };
        // audit33 L33-3-2: leg body shape is checked
        // before any session is created/touched, so a
        // misshaped download/stream-up leg is a plain 400
        // leg rejection -- it neither creates a session
        // nor kills an existing one.
        let leg_shape = match &classified.kind {
            RequestKind::Download { .. } => validate_download_body_shape(&request),
            RequestKind::StreamUp { .. } => validate_stream_up_body_shape(&request),
            _ => Ok(()),
        };
        if let Err(error) = leg_shape {
            tracing::debug!("XHTTP leg rejected: {error:?}");
            let _ = stream.write_all(reject_head(options, 400).as_bytes()).await;
            let _ = stream.flush().await;
            return Ok(());
        }
        if request
            .header("expect")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("100-continue"))
        {
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
            let _ = stream.flush().await;
        }
        match classified.kind {
            RequestKind::StreamOne => {
                let transfer_encoding = request.header("transfer-encoding").unwrap_or_default();
                if !transfer_encoding
                    .split(',')
                    .any(|v| v.trim().eq_ignore_ascii_case("chunked"))
                {
                    let _ = stream.write_all(reject_head(options, 400).as_bytes()).await;
                    return Ok(());
                }
                let Some(_stream_permit) = crate::admission::try_acquire_stream() else {
                    let _ = stream.write_all(reject_head(options, 503).as_bytes()).await;
                    let _ = stream.flush().await;
                    return Ok(());
                };
                stream
                    .write_all(response_head(options, true).as_bytes())
                    .await
                    .context("write XHTTP stream-one response head")?;
                stream.flush().await.ok();
                return handler(Box::new(XhttpStream::new(
                    stream,
                    XhttpRole::Server,
                    true,
                    options.clone(),
                )))
                .await;
            }
            RequestKind::Download { session } => {
                let session = match attach_session(handler, options, &session, peer) {
                    Ok(session) => session,
                    Err(error) => {
                        let status = reject_status(&error);
                        tracing::debug!("XHTTP session rejected: {error:?}");
                        let _ = stream
                            .write_all(reject_head(options, status).as_bytes())
                            .await;
                        let _ = stream.flush().await;
                        return Ok(());
                    }
                };
                return http1_download(stream, &request, options, session).await;
            }
            RequestKind::StreamUp { session } => {
                let session = match attach_session(handler, options, &session, peer) {
                    Ok(session) => session,
                    Err(error) => {
                        let status = reject_status(&error);
                        tracing::debug!("XHTTP session rejected: {error:?}");
                        let _ = stream
                            .write_all(reject_head(options, status).as_bytes())
                            .await;
                        let _ = stream.flush().await;
                        return Ok(());
                    }
                };
                return http1_stream_up(stream, &request, options, session).await;
            }
            RequestKind::Packet { session, seq } => {
                let session = match attach_session(handler, options, &session, peer) {
                    Ok(session) => session,
                    Err(error) => {
                        let status = reject_status(&error);
                        tracing::debug!("XHTTP session rejected: {error:?}");
                        let _ = stream
                            .write_all(reject_head(options, status).as_bytes())
                            .await;
                        let _ = stream.flush().await;
                        return Ok(());
                    }
                };
                let keep_alive = http1_packet(&mut stream, &request, options, session, seq).await?;
                if !keep_alive
                    || request.header("connection").is_some_and(|v| {
                        v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close"))
                    })
                {
                    return Ok(());
                }
            }
        }
    }
}

async fn http1_download<S>(
    stream: S,
    request: &ParsedRequest,
    options: &Arc<XhttpOptions>,
    session: Arc<Session>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // audit33 L33-3-2 defence in depth (serve_http1
    // checks before attaching): a declared body on the
    // download leg rejects the leg before it takes the
    // slot; the session is untouched.
    if validate_download_body_shape(request).is_err() {
        let mut stream = stream;
        let _ = stream.write_all(reject_head(options, 400).as_bytes()).await;
        let _ = stream.flush().await;
        return Ok(());
    }
    let Some(generation) = session.mark_download_attached() else {
        let mut stream = stream;
        let _ = stream.write_all(reject_head(options, 400).as_bytes()).await;
        return Ok(());
    };
    let _guard = DownloadLegGuard {
        session: session.clone(),
        generation,
    };
    let (mut reader, mut writer) = split(stream);
    if writer
        .write_all(response_head(options, true).as_bytes())
        .await
        .is_err()
    {
        // Leg died before starting; the guard frees the slot for
        // a reattach instead of killing the session.
        return Ok(());
    }
    let _ = writer.flush().await;
    // Register the downlink channel only once the head is out,
    // so queued data cannot be lost into a dead leg's channel.
    let (tx, mut rx) = mpsc::channel(DOWNLINK_QUEUE);
    *session
        .downlink_tx
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(tx);
    session.notify.notify_waiters();
    let mut monitor = [0u8; 1024];
    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Some(DownlinkMsg::Data(data)) => {
                        let mut framed = Vec::with_capacity(data.len() + 16);
                        append_chunk(&mut framed, &data);
                        if writer.write_all(&framed).await.is_err() || writer.flush().await.is_err() {
                            // Leg death: guard frees the slot, the
                            // pump holds data for a reattach.
                            return Ok(());
                        }
                        session.touch();
                    }
                    Some(DownlinkMsg::Close) | None => {
                        let _ = writer.write_all(b"0\r\n\r\n").await;
                        let _ = writer.flush().await;
                        return Ok(());
                    }
                }
            }
            read = reader.read(&mut monitor) => {
                // Download leg is write-only. EOF/error is
                // leg death (reattach allowed). audit33
                // L33-3-2: actual data on it (an undeclared
                // body, a pipelined request) ends THIS leg
                // only -- the guard frees the slot for a
                // reattach and the connection closes with
                // the leg, so no byte can contaminate
                // another request; killing the whole
                // session for a misshaped leg upgraded
                // known-id leg preemption into a session
                // kill and punished middlebox body-adding.
                let _ = read;
                return Ok(());
            }
        }
    }
}

async fn write_uplink(session: &Session, data: &[u8]) -> Result<()> {
    let mut guard = session.uplink_write.lock().await;
    let writer = guard
        .as_mut()
        .ok_or_else(|| anyhow!("XHTTP session uplink is closed"))?;
    writer.write_all(data).await.context("write XHTTP uplink")?;
    writer.flush().await.context("flush XHTTP uplink")?;
    session.touch();
    Ok(())
}

/// Pump a chunked HTTP/1.1 body into the session uplink, streaming
/// in bounded pieces instead of allocating whole chunks.
async fn pump_chunked_body<R>(reader: R, session: &Session) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut reader = ChunkReader::new(reader);
    loop {
        let line = tokio::time::timeout(BODY_IDLE_TIMEOUT, reader.read_line())
            .await
            .context("XHTTP upload body idle timeout")??;
        let Some(line) = line else {
            return Ok(());
        };
        let mut remaining = parse_chunk_size(&line)?;
        ensure!(
            remaining <= MAX_XHTTP_CHUNK,
            "XHTTP chunk size {remaining} exceeds {MAX_XHTTP_CHUNK}"
        );
        if remaining == 0 {
            loop {
                let trailer = tokio::time::timeout(BODY_IDLE_TIMEOUT, reader.read_line())
                    .await
                    .context("XHTTP upload body idle timeout")??;
                match trailer {
                    Some(trailer) if !trailer.is_empty() => continue,
                    _ => return Ok(()),
                }
            }
        }
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(128 * 1024);
        while remaining > 0 {
            let take = remaining.min(buffer.len());
            // Forward partial pieces as they arrive instead of
            // waiting to fill the whole buffer (read_exact).
            let read =
                tokio::time::timeout(BODY_IDLE_TIMEOUT, reader.read_up_to(&mut buffer[..take]))
                    .await
                    .context("XHTTP upload body idle timeout")??;
            ensure!(read > 0, "read XHTTP chunk payload: unexpected EOF");
            write_uplink(session, &buffer[..read]).await?;
            remaining -= read;
        }
        let mut crlf = [0u8; 2];
        reader.read_exact_into(&mut crlf).await?;
        ensure!(crlf == *b"\r\n", "invalid XHTTP chunk terminator");
    }
}

async fn pump_length_body<R>(reader: &mut R, session: &Session, mut remaining: usize) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
    while remaining > 0 {
        let take = remaining.min(buffer.len());
        tokio::time::timeout(BODY_IDLE_TIMEOUT, reader.read_exact(&mut buffer[..take]))
            .await
            .context("XHTTP upload body idle timeout")?
            .context("read XHTTP upload body")?;
        write_uplink(session, &buffer[..take]).await?;
        remaining -= take;
    }
    Ok(())
}

fn content_length(request: &ParsedRequest) -> Result<Option<usize>> {
    // Duplicate Content-Length is a smuggling primitive: reject
    // even when the values agree.
    let count = request
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .count();
    ensure!(count <= 1, "duplicate XHTTP Content-Length header");
    match request.header("content-length") {
        None => Ok(None),
        Some(raw) => {
            // audit33 M33-3-1: digits only. `+5` (accepted
            // by parse::<usize>), `-0`, embedded spaces and
            // Unicode-whitespace-glued values are shapes a
            // strict front-end rejects or reads as no CL;
            // recognising them here is a desync primitive.
            // Leading zeros stay legal (RFC 9110 1*DIGIT).
            ensure!(
                !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()),
                "invalid XHTTP Content-Length {raw:?}"
            );
            Ok(Some(raw.parse::<usize>().with_context(|| {
                format!("invalid XHTTP Content-Length {raw:?}")
            })?))
        }
    }
}

/// All Transfer-Encoding codings across every TE header,
/// in order. `header()` returns only the first header, so
/// `TE: gzip` + `TE: chunked` (or the reverse) used to be
/// read as whichever came first -- a smuggling shape when
/// a CDN reads the other one (audit32 M32-3-1).
fn transfer_codings(request: &ParsedRequest) -> Vec<String> {
    request
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
        .flat_map(|(_, value)| {
            value
                .split(',')
                // audit33 M33-3-1: SP/HTAB trim only, so a
                // VT/FF/NBSP-glued `chunked` stays a
                // non-chunked coding and rejects loudly
                // instead of being laundered into chunked.
                .map(|coding| coding.trim_matches([' ', '\t']).to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Chunked only when TE is exactly `chunked`: we decode
/// no other transfer coding, so `gzip, chunked` was
/// never actually supported -- it was silently treated
/// as raw chunked. validate_framing rejects it loudly.
fn is_chunked(request: &ParsedRequest) -> bool {
    transfer_codings(request) == ["chunked"]
}

/// audit32 M32-3-1: strict HTTP/1.1 framing validation,
/// run by classify for every request kind (and again on
/// the placed-data path as defence in depth). Rejects:
/// duplicate/illegal Content-Length, any
/// Transfer-Encoding that is not exactly `chunked`
/// (non-chunked codings, chunked combined with others,
/// repeated TE headers, empty TE), and chunked+CL
/// together. All are smuggling shapes behind a
/// connection-reusing CDN; no legitimate XHTTP client
/// sends them.
fn validate_framing(request: &ParsedRequest) -> Result<()> {
    let codings = transfer_codings(request);
    ensure!(
        codings.is_empty() || codings == ["chunked"],
        "unsupported XHTTP Transfer-Encoding {:?}",
        codings.join(", ")
    );
    let length = content_length(request)?;
    ensure!(
        !(codings == ["chunked"] && length.is_some()),
        "XHTTP request carries both Transfer-Encoding and Content-Length"
    );
    Ok(())
}

/// audit33 L33-3-2: per-leg body-shape validation.
/// validate_framing admits two legal shapes (single CL,
/// no framing) that the long legs cannot both take: a
/// download leg is write-only, so a declared body on it
/// (CL > 0 or chunked) is a misshaped leg; an HTTP/1.1
/// stream-up leg needs a declared body (chunked or CL,
/// CL 0 included -- an empty upload that rotates), so
/// no framing at all is misshaped there. Callers reject
/// the LEG with 400 before attaching/marking it and
/// never close the session: a middlebox adding a body
/// to a GET, a no-body stream-up probe, or a known-id
/// peer must not upgrade leg preemption into a session
/// kill. (h2 stream-up carries its body in DATA frames
/// with no CL/TE header, so only the download shape is
/// checked on h2; an empty h2 upload already ends the
/// leg normally.)
fn validate_download_body_shape(request: &ParsedRequest) -> Result<()> {
    validate_framing(request)?;
    ensure!(
        !is_chunked(request) && content_length(request)?.is_none_or(|length| length == 0),
        "XHTTP download request must not declare a body"
    );
    Ok(())
}

fn validate_stream_up_body_shape(request: &ParsedRequest) -> Result<()> {
    validate_framing(request)?;
    ensure!(
        is_chunked(request) || content_length(request)?.is_some(),
        "XHTTP stream-up request has no chunked or Content-Length body"
    );
    Ok(())
}

async fn http1_stream_up<S>(
    stream: S,
    request: &ParsedRequest,
    options: &Arc<XhttpOptions>,
    session: Arc<Session>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // audit32 M32-3-1: classify already validated the
    // framing; re-check before taking the leg so a bad
    // CL/TE can never be swallowed as "no body" here
    // (the old `.ok().flatten()`), which closed the
    // session instead of loudly rejecting the request.
    // audit33 L33-3-2: the leg shape check also covers
    // the legal-framing-but-no-body shape, which used to
    // take the leg slot, answer 200, then bail the pump
    // and close the session. Now it is a 400 leg
    // rejection before the slot is taken (CL 0 stays a
    // legal empty upload leg).
    if validate_stream_up_body_shape(request).is_err() {
        let mut stream = stream;
        let _ = stream.write_all(reject_head(options, 400).as_bytes()).await;
        let _ = stream.flush().await;
        return Ok(());
    }
    let Some(generation) = session.mark_stream_uplink() else {
        let mut stream = stream;
        let _ = stream.write_all(reject_head(options, 400).as_bytes()).await;
        return Ok(());
    };
    let _guard = StreamUpLegGuard {
        session: session.clone(),
        generation,
    };
    let (mut reader, mut writer) = split(stream);
    if writer
        .write_all(upload_response_head(options).as_bytes())
        .await
        .is_err()
    {
        // Leg died before starting; guard frees the slot so the
        // client can reopen upload instead of losing the session.
        return Ok(());
    }
    let _ = writer.flush().await;
    let chunked = is_chunked(request);
    // Framing validated above: this cannot fail, and a
    // failure would be a bug, not a body shape to swallow.
    let length = content_length(request).unwrap_or(None);
    let pump_session = session.clone();
    let mut pump = tokio::spawn(async move {
        if chunked {
            pump_chunked_body(&mut reader, &pump_session).await
        } else if let Some(length) = length {
            pump_length_body(&mut reader, &pump_session, length).await
        } else {
            // Unreachable after the shape check above;
            // end the leg instead of ever closing the
            // session for a body-shape problem (L33-3-2).
            Ok(())
        }
    });
    // scStreamUpServerSecs: rotate the upload response after the
    // configured interval (half-close our write side) while the
    // upload body keeps flowing; the client may then open a fresh
    // upload leg for the same session.
    let rotate_secs = random_range(
        options.stream_up_server_secs.0,
        options.stream_up_server_secs.1,
    );
    let mut response_open = true;
    let result = if rotate_secs > 0 {
        tokio::select! {
            result = &mut pump => result,
            _ = tokio::time::sleep(Duration::from_secs(u64::from(rotate_secs))) => {
                let _ = writer.write_all(b"0\r\n\r\n").await;
                let _ = writer.flush().await;
                let _ = writer.shutdown().await;
                response_open = false;
                pump.await
            }
        }
    } else {
        pump.await
    };
    match result {
        Ok(Ok(())) => {
            // Upload leg ended (rotation or client done). The
            // session lives on via the download leg; do not EOF
            // the handler here.
            if response_open {
                let _ = writer.write_all(b"0\r\n\r\n").await;
                let _ = writer.flush().await;
            }
            Ok(())
        }
        Ok(Err(error)) => {
            // After we rotated the response (half-close, which is
            // a TLS close_notify on TLS legs) the client may stop
            // sending on this leg and reopen upload; that is leg
            // rotation, not session desync.
            tracing::debug!("XHTTP stream-up upload failed: {error:?}");
            if response_open {
                session.close();
            }
            Ok(())
        }
        Err(error) => {
            tracing::debug!("XHTTP stream-up task failed: {error:?}");
            session.close();
            Ok(())
        }
    }
}

/// audit30 M30-3-2 + audit31 M31-X2/X3/X5: packet bodies
/// are budget-accounted while being read, not only after --
/// but only pre-auth gap posts charge (BodyCharge); the
/// in-order/duplicate/post-auth posts that used to be
/// charged indiscriminately are exempt. Declared lengths
/// (Content-Length, chunk size) are charged before the
/// payload is read, so an incomplete chunk is accounted.
/// A total read deadline scaled with the bytes actually
/// declared/read (not the configured cap: a 64MiB cap used
/// to give a tiny post a 600s deadline) plus the per-piece
/// idle bound stop a slow drip pinning a near-full body;
/// session close aborts reads, including mid-chunk. A
/// body-stage rejection first drains the declared body
/// (bounded) so the rejection head is not swallowed by a
/// TCP RST on close.
struct BodyDeadline {
    start: tokio::time::Instant,
    seen: usize,
}

impl BodyDeadline {
    fn new() -> Self {
        Self {
            start: tokio::time::Instant::now(),
            seen: 0,
        }
    }

    fn note(&mut self, seen: usize) {
        self.seen = self.seen.max(seen);
    }

    /// Total deadline: base idle window plus 60s per MiB
    /// actually declared/read (extra capped at 8MiB worth),
    /// so a legitimate 1MiB post on a ~6KB/s uplink still
    /// completes while a drip cannot pin the body for the
    /// cap-scaled duration (audit31 L31-3-5).
    fn deadline(&self) -> tokio::time::Instant {
        let extra = (self.seen / (1024 * 1024)).min(8) as u64 * 60;
        self.start + BODY_IDLE_TIMEOUT + Duration::from_secs(extra)
    }

    fn piece_deadline(&self) -> tokio::time::Instant {
        self.deadline()
            .min(tokio::time::Instant::now() + BODY_IDLE_TIMEOUT)
    }
}

/// Run a body read that session close interrupts
/// (audit31 M31-X3: the close check used to run only
/// between chunks, so an incomplete chunk read was not
/// interrupted by close).
async fn read_unless_closed<T>(
    session: &Session,
    future: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::pin!(future);
    loop {
        let notified = session.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        ensure!(!session.is_closed(), "XHTTP session is closed");
        tokio::select! {
            result = &mut future => return result,
            _ = &mut notified => {
                ensure!(!session.is_closed(), "XHTTP session is closed");
            }
        }
    }
}

/// Bounded discard of a declared Content-Length body
/// before a rejection is written (audit31 M31-X5).
/// Best-effort: timeout/EOF just ends the drain and the
/// rejection is written anyway.
async fn drain_declared_body<R>(reader: &mut R, length: usize)
where
    R: AsyncRead + Unpin,
{
    let mut remaining = length.min(REJECT_DRAIN_MAX_BYTES);
    let mut buffer = [0u8; 32 * 1024];
    let drain = async {
        while remaining > 0 {
            let take = remaining.min(buffer.len());
            match reader.read(&mut buffer[..take]).await {
                Ok(0) | Err(_) => break,
                Ok(read) => remaining -= read,
            }
        }
    };
    let _ = tokio::time::timeout(REJECT_DRAIN_TIMEOUT, drain).await;
}

/// Bounded discard of the rest of a chunked body (current
/// chunk payload first, when its header was already read)
/// before a rejection is written (audit31 M31-X5).
async fn drain_chunked_body<R>(reader: &mut ChunkReader<R>, current_chunk: Option<usize>)
where
    R: AsyncRead + Unpin,
{
    let drain = async {
        let mut budget = REJECT_DRAIN_MAX_BYTES;
        let mut current = current_chunk;
        loop {
            let size = match current.take() {
                Some(size) => size,
                None => match read_chunk_header(reader).await {
                    Ok(Some(size)) => size,
                    _ => break,
                },
            };
            match discard_chunk_payload(reader, size, budget).await {
                Ok(discarded) => {
                    budget = budget.saturating_sub(discarded);
                    if discarded < size || budget == 0 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    };
    let _ = tokio::time::timeout(REJECT_DRAIN_TIMEOUT, drain).await;
}

async fn read_body_bytes<R>(
    reader: &mut R,
    request: &ParsedRequest,
    cap: usize,
    session: &Arc<Session>,
    seq: u64,
) -> Result<(Vec<u8>, Option<WaiterReservation>)>
where
    R: AsyncRead + Unpin,
{
    let mut charge = BodyCharge::new(session, seq);
    let mut deadline = BodyDeadline::new();
    if is_chunked(request) {
        let mut body = Vec::new();
        let mut chunk_reader = ChunkReader::new(reader);
        loop {
            ensure!(!session.is_closed(), "XHTTP session is closed");
            let header = tokio::time::timeout_at(
                deadline.piece_deadline(),
                read_unless_closed(session, read_chunk_header(&mut chunk_reader)),
            )
            .await
            .context("XHTTP packet body read timed out")??;
            let Some(size) = header else {
                let reservation = charge.finish();
                return Ok((body, reservation));
            };
            deadline.note(body.len() + size);
            if body.len() + size > cap {
                drain_chunked_body(&mut chunk_reader, Some(size)).await;
                bail!("XHTTP packet body exceeds {cap} bytes");
            }
            // Charge the declared chunk before reading its
            // payload (audit31 M31-X3); on budget rejection,
            // drain the declared body so the 429 survives
            // the close (audit31 M31-X5).
            if let Err(error) = charge.add(size, size >= BODY_CHARGE_BATCH) {
                drain_chunked_body(&mut chunk_reader, Some(size)).await;
                return Err(error);
            }
            let chunk = tokio::time::timeout_at(
                deadline.piece_deadline(),
                read_unless_closed(session, read_chunk_payload(&mut chunk_reader, size)),
            )
            .await
            .context("XHTTP packet body read timed out")??;
            body.extend_from_slice(&chunk);
        }
    }
    let length = content_length(request)?.context("XHTTP packet request has no Content-Length")?;
    deadline.note(length);
    if length > cap {
        drain_declared_body(reader, length).await;
        bail!("XHTTP packet of {length} bytes exceeds scMaxEachPostBytes {cap}");
    }
    if let Err(error) = charge.add(length, true) {
        drain_declared_body(reader, length).await;
        return Err(error);
    }
    // Never pre-allocate the declared Content-Length: it is
    // pre-auth and config may allow up to 64 MiB posts. Grow as
    // bytes actually arrive (idle- and total-bounded).
    let mut body = Vec::with_capacity(length.min(64 * 1024));
    let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
    while body.len() < length {
        ensure!(!session.is_closed(), "XHTTP session is closed");
        let take = (length - body.len()).min(buffer.len());
        // read(), not read_exact(): recheck classification
        // as bytes arrive instead of only per filled
        // 32KiB piece, so a slow-drip post releases (or
        // starts) its charge promptly after a flip.
        let read = tokio::time::timeout_at(
            deadline.piece_deadline(),
            read_unless_closed(session, async {
                reader
                    .read(&mut buffer[..take])
                    .await
                    .context("read XHTTP packet body")
            }),
        )
        .await
        .context("XHTTP packet body read timed out")??;
        ensure!(read > 0, "read XHTTP packet body: unexpected EOF");
        body.extend_from_slice(&buffer[..read]);
        // audit32 L32-3-2: re-evaluate classification
        // during the read. The declared length charged
        // once up front used to pin the reservation for
        // the whole slow read even after auth resolved
        // (starving same-NAT pre-auth posts), and an
        // exempt duplicate flipping chargeable was never
        // caught. On a flip-to-chargeable budget
        // rejection, drain the rest of the declared body
        // so the 429 survives the close (M31-X5).
        if body.len() < length
            && let Err(error) = charge.recheck()
        {
            drain_declared_body(reader, length - body.len()).await;
            return Err(error);
        }
    }
    let reservation = charge.finish();
    Ok((body, reservation))
}

/// Returns whether the connection may be reused for the next
/// post. Only errors after the request body was fully consumed
/// (accept_packet, placed-data decode) keep the connection in
/// sync; a body that was not fully read would be parsed as the
/// next request head, so those close the connection.
async fn http1_packet<S>(
    stream: &mut S,
    request: &ParsedRequest,
    options: &Arc<XhttpOptions>,
    session: Arc<Session>,
    seq: u64,
) -> Result<bool>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (data, body_consumed) = if options.uplink_data_placement == Placement::Body {
        match read_body_bytes(stream, request, options.max_post_bytes, &session, seq).await {
            Ok(data) => (Ok(data), true),
            Err(error) => (Err(error), false),
        }
    } else {
        // Placed data: body must be empty; drain a small declared
        // body so the connection state stays sane, reject large.
        // GET uplinks declare no body at all.
        // audit32 M32-3-1: framing errors are loud and
        // close the connection. The old
        // `content_length(request).ok().flatten()` swallowed
        // duplicate/illegal CL as "no body", acked the
        // placed post with body_consumed=true, and left the
        // unread body to be parsed as the next request
        // head -- keep-alive desync / CDN smuggling. A
        // non-chunked TE took the same path. classify
        // already rejects these; this is defence in depth
        // so the placed path can never ack past an
        // unparsed body.
        let drained = match validate_framing(request) {
            Err(error) => Err(error),
            Ok(()) => {
                let declared_body = is_chunked(request)
                    || content_length(request)
                        .ok()
                        .flatten()
                        .is_some_and(|length| length > 0);
                if declared_body {
                    // Any declared body is read with cap 0:
                    // empty chunked/CL bodies stay in sync,
                    // actual bytes drain (bounded) and
                    // reject with body_consumed=false.
                    read_body_bytes(stream, request, 0, &session, seq).await
                } else {
                    Ok((Vec::new(), None))
                }
            }
        };
        match drained {
            Ok(_) => (
                decode_placed_data(request, options).map(|data| (data, None)),
                true,
            ),
            Err(error) => (Err(error), false),
        }
    };
    let result = match data {
        Ok((data, reservation)) => accept_packet_reserved(&session, seq, data, reservation).await,
        Err(error) => Err(error),
    };
    match result {
        Ok(()) => {
            let _ = stream
                .write_all(response_head(options, false).as_bytes())
                .await;
        }
        Err(error) => {
            // audit30 M30-3-4: budget/backpressure rejection
            // is a retryable 429, not a fatal-looking 400.
            let status = reject_status(&error);
            tracing::debug!("XHTTP packet rejected: {error:?}");
            let _ = stream
                .write_all(reject_head(options, status).as_bytes())
                .await;
        }
    }
    let _ = stream.flush().await;
    Ok(body_consumed)
}

// ---------------------------------------------------------------------------
// h2 server legs
// ---------------------------------------------------------------------------

fn h2_response(options: &XhttpOptions, status: u16) -> http::Response<()> {
    let mut builder = http::Response::builder().status(status);
    if options.padding_obfs && options.padding_placement == Placement::Cookie {
        builder = builder.header("access-control-allow-credentials", "true");
    }
    let mut builder = builder
        .header("access-control-allow-origin", "*")
        .header("cache-control", "no-store");
    if status == 429 {
        builder = builder.header("retry-after", "1");
    }
    if !options.no_sse_header {
        builder = builder.header("content-type", "text/event-stream");
    }
    let mut builder = builder.header("x-accel-buffering", "no");
    for (key, value) in options.response_padding_headers() {
        builder = builder.header(key, value);
    }
    builder.body(()).expect("static h2 response headers")
}

async fn h2_send_data(sender: &mut h2::SendStream<Bytes>, data: &[u8], end: bool) -> Result<()> {
    if data.is_empty() {
        sender
            .send_data(Bytes::new(), end)
            .context("send XHTTP h2 empty data")?;
        return Ok(());
    }
    let mut offset = 0;
    while offset < data.len() {
        sender.reserve_capacity(data.len() - offset);
        let capacity = std::future::poll_fn(|cx| sender.poll_capacity(cx))
            .await
            .ok_or_else(|| anyhow!("XHTTP h2 stream closed"))?
            .context("reserve XHTTP h2 capacity")?;
        if capacity == 0 {
            tokio::task::yield_now().await;
            continue;
        }
        let take = capacity.min(data.len() - offset);
        let last = end && offset + take == data.len();
        sender
            .send_data(Bytes::copy_from_slice(&data[offset..offset + take]), last)
            .context("send XHTTP h2 data")?;
        offset += take;
    }
    Ok(())
}

/// Next h2 body chunk with an idle bound. `None` idle means no
/// bound (established stream-one after its first byte: long idle
/// is a legitimate session state there, unlike a packet post or
/// a rotatable stream-up leg, which align with the HTTP/1.1
/// 120s body-idle rule).
async fn h2_body_data(body: &mut h2::RecvStream, idle: Option<Duration>) -> Result<Option<Bytes>> {
    let next = async {
        match body.data().await {
            Some(Ok(chunk)) => Ok(Some(chunk)),
            Some(Err(error)) => Err(error).context("read XHTTP h2 body"),
            None => Ok(None),
        }
    };
    match idle {
        Some(idle) => tokio::time::timeout(idle, next)
            .await
            .context("XHTTP h2 body idle timeout")?,
        None => next.await,
    }
}

/// Bounded discard of the rest of an h2 body before a
/// rejection response (audit31 M31-X5, h2 form: letting
/// the client finish its DATA frames keeps the 429
/// response from racing a stream reset).
async fn drain_h2_body(body: &mut h2::RecvStream) {
    let drain = async {
        let mut budget = REJECT_DRAIN_MAX_BYTES;
        while budget > 0 {
            match h2_body_data(body, Some(REJECT_DRAIN_TIMEOUT)).await {
                Ok(Some(chunk)) => {
                    budget = budget.saturating_sub(chunk.len());
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
                _ => break,
            }
        }
    };
    let _ = tokio::time::timeout(REJECT_DRAIN_TIMEOUT, drain).await;
}

async fn h2_read_body(
    body: &mut h2::RecvStream,
    cap: usize,
    session: &Arc<Session>,
    seq: u64,
) -> Result<(Vec<u8>, Option<WaiterReservation>)> {
    let mut out = Vec::new();
    let mut charge = BodyCharge::new(session, seq);
    let mut deadline = BodyDeadline::new();
    loop {
        ensure!(!session.is_closed(), "XHTTP session is closed");
        // Idle bound per frame plus the total deadline
        // scaled by bytes actually read (audit31 M31-X3),
        // interrupted by session close.
        let idle = deadline
            .deadline()
            .saturating_duration_since(tokio::time::Instant::now())
            .min(BODY_IDLE_TIMEOUT);
        ensure!(!idle.is_zero(), "XHTTP packet body read timed out");
        let chunk = read_unless_closed(session, h2_body_data(body, Some(idle))).await?;
        let Some(chunk) = chunk else {
            break;
        };
        deadline.note(out.len() + chunk.len());
        if out.len() + chunk.len() > cap {
            drain_h2_body(body).await;
            bail!("XHTTP packet body exceeds {cap} bytes");
        }
        // audit31 a6 L-2: charge before releasing flow-
        // control capacity, so the peer's window only
        // refills for bytes already accounted (batched;
        // the initial 1MiB window can still arrive ahead
        // of accounting, bounded by flow control and the
        // stream permits). On rejection, drain the rest
        // of the body before responding (M31-X5).
        if let Err(error) = charge.add(chunk.len(), chunk.len() >= BODY_CHARGE_BATCH) {
            drain_h2_body(body).await;
            return Err(error);
        }
        let _ = body.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
    }
    Ok((out, charge.finish()))
}

async fn serve_h2<S, F, Fut>(
    stream: S,
    transport: &VlessTransportConfig,
    options: &Arc<XhttpOptions>,
    peer: Option<SocketAddr>,
    handler: &mut F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnMut(BoxedTransportStream) -> Fut,
    Fut: Future<Output = Result<()>> + Send + 'static,
{
    // Bounded handshake like the other h2 servers: a peer that
    // stalls inside the HTTP/2 preface/SETTINGS exchange must
    // not pin the connection (and its admission permit).
    let mut connection = tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        h2::server::Builder::new()
            .max_concurrent_streams(256)
            .max_header_list_size(1024 * 1024)
            .initial_window_size(1024 * 1024)
            .handshake(stream),
    )
    .await
    .context("accept XHTTP h2 connection timed out")?
    .context("accept XHTTP h2 connection")?;
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            request = connection.accept() => {
                let Some(request) = request else { break };
                let (request, mut respond) = match request {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::debug!("XHTTP h2 accept failed: {error:?}");
                        break;
                    }
                };
                let (parts, body) = request.into_parts();
                let mut headers: Vec<(String, String)> = parts
                    .headers
                    .iter()
                    .filter_map(|(k, v)| {
                        v.to_str().ok().map(|v| (k.as_str().to_string(), v.to_string()))
                    })
                    .collect();
                if let Some(authority) = parts.uri.authority() {
                    headers.push(("host".to_string(), authority.as_str().to_string()));
                }
                let parsed = ParsedRequest {
                    method: parts.method.as_str().to_string(),
                    path: percent_decode_path(parts.uri.path()),
                    query: parse_query(parts.uri.query().unwrap_or_default()),
                    headers,
                };
                let classified = match classify(&parsed, transport, options) {
                    Ok(classified) => classified,
                    Err(error) => {
                        let status = reject_status(&error);
                        tracing::debug!("XHTTP h2 request rejected: {error:?}");
                        let _ = respond.send_response(h2_response(options, status), true);
                        continue;
                    }
                };
                // One permit per H2 request/leg task, on top of
                // the session permit: 256 streams/connection
                // times connection admission otherwise multiplies
                // into unbounded leg tasks.
                let Some(stream_permit) = crate::admission::try_acquire_stream() else {
                    tracing::warn!("global stream budget exhausted; refusing XHTTP h2 leg");
                    let _ = respond.send_response(h2_response(options, 503), true);
                    continue;
                };
                let stream_permit = Arc::new(stream_permit);
                match classified.kind {
                    RequestKind::StreamOne => {
                        let sender = match respond.send_response(h2_response(options, 200), false) {
                            Ok(sender) => sender,
                            Err(_) => continue,
                        };
                        let (handler_stream, session_stream) = duplex(SESSION_PIPE_CAPACITY);
                        let (mut session_read, mut session_write) = split(session_stream);
                        let mut body = body;
                        let leg_permit = stream_permit.clone();
                        tasks.spawn(async move {
                            let _stream_permit = leg_permit;
                            let upload = async {
                                // Idle-bound only until the first
                                // byte: a pre-auth stream that never
                                // sends must not pin the task, but an
                                // established stream-one session may
                                // idle indefinitely (trusted-low
                                //口径, same as HTTP/1.1 stream-one).
                                let mut first = true;
                                loop {
                                    let idle = first.then_some(BODY_IDLE_TIMEOUT);
                                    let Some(chunk) = h2_body_data(&mut body, idle).await?
                                    else {
                                        break;
                                    };
                                    first = false;
                                    let _ = body.flow_control().release_capacity(chunk.len());
                                    session_write.write_all(&chunk).await?;
                                    session_write.flush().await?;
                                }
                                session_write.shutdown().await.ok();
                                Ok::<(), anyhow::Error>(())
                            };
                            let mut sender = sender;
                            let download = async {
                                let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
                                loop {
                                    // Monitor client RST while idle:
                                    // poll_reset fires on RST_STREAM /
                                    // connection death even when no
                                    // download data is flowing.
                                    let read = tokio::select! {
                                        read = session_read.read(&mut buffer) => read,
                                        _ = std::future::poll_fn(|cx| sender.poll_reset(cx)) => break,
                                    };
                                    match read {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if h2_send_data(&mut sender, &buffer[..n], false).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                let _ = h2_send_data(&mut sender, &[], true).await;
                                Ok::<(), anyhow::Error>(())
                            };
                            // Download finishing means the handler
                            // is done: cancel a still-stalled upload
                            // instead of joining it forever. Upload
                            // finishing first (client half-close)
                            // still drains the download.
                            tokio::pin!(upload);
                            tokio::pin!(download);
                            let mut upload_done = false;
                            loop {
                                tokio::select! {
                                    _ = &mut upload, if !upload_done => {
                                        upload_done = true;
                                    }
                                    _ = &mut download => break,
                                }
                            }
                            Ok::<(), anyhow::Error>(())
                        });
                        let future = handler(Box::new(handler_stream));
                        tasks.spawn(async move {
                            let _stream_permit = stream_permit;
                            if let Err(error) = future.await {
                                tracing::debug!("XHTTP h2 stream-one handler failed: {error:?}");
                            }
                            Ok::<(), anyhow::Error>(())
                        });
                    }
                    RequestKind::Download { session } => {
                        // audit33 L33-3-2: declared-body
                        // download leg rejects before the
                        // session is touched (h2 stream-up
                        // shape is DATA-framed, not checked).
                        if validate_download_body_shape(&parsed).is_err() {
                            let _ = respond.send_response(h2_response(options, 400), true);
                            continue;
                        }
                        let session = match attach_session(handler, options, &session, peer) {
                            Ok(session) => session,
                            Err(error) => {
                                tracing::debug!("XHTTP h2 session failed: {error:?}");
                                let status = reject_status(&error);
                                let _ = respond.send_response(h2_response(options, status), true);
                                continue;
                            }
                        };
                        let Some(generation) = session.mark_download_attached() else {
                            let _ = respond.send_response(h2_response(options, 400), true);
                            continue;
                        };
                        let guard = DownloadLegGuard {
                            session: session.clone(),
                            generation,
                        };
                        let sender = match respond.send_response(h2_response(options, 200), false) {
                            Ok(sender) => sender,
                            Err(_) => {
                                // Guard drop frees the slot for a
                                // reattach; session survives.
                                drop(guard);
                                continue;
                            }
                        };
                        let (tx, mut rx) = mpsc::channel(DOWNLINK_QUEUE);
                        *session.downlink_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
                        session.notify.notify_waiters();
                        tasks.spawn(async move {
                            let _stream_permit = stream_permit;
                            let _guard = guard;
                            let mut sender = sender;
                            loop {
                                // Monitor client RST/EOF while idle:
                                // without this a dead download leg
                                // kept download_attached=true and
                                // blocked reattach until the next
                                // send happened to fail. The guard
                                // clears the flag on exit.
                                let msg = tokio::select! {
                                    msg = rx.recv() => msg,
                                    _ = std::future::poll_fn(|cx| sender.poll_reset(cx)) => break,
                                };
                                match msg {
                                    Some(DownlinkMsg::Data(data)) => {
                                        if h2_send_data(&mut sender, &data, false).await.is_err() {
                                            // Leg death; guard frees
                                            // the slot for reattach.
                                            break;
                                        }
                                        session.touch();
                                    }
                                    Some(DownlinkMsg::Close) | None => {
                                        let _ = h2_send_data(&mut sender, &[], true).await;
                                        break;
                                    }
                                }
                            }
                            Ok::<(), anyhow::Error>(())
                        });
                    }
                    RequestKind::StreamUp { session } => {
                        let session = match attach_session(handler, options, &session, peer) {
                            Ok(session) => session,
                            Err(error) => {
                                tracing::debug!("XHTTP h2 session failed: {error:?}");
                                let status = reject_status(&error);
                                let _ = respond.send_response(h2_response(options, status), true);
                                continue;
                            }
                        };
                        let Some(generation) = session.mark_stream_uplink() else {
                            let _ = respond.send_response(h2_response(options, 400), true);
                            continue;
                        };
                        let guard = StreamUpLegGuard {
                            session: session.clone(),
                            generation,
                        };
                        let sender = match respond.send_response(h2_response(options, 200), false) {
                            Ok(sender) => sender,
                            Err(_) => {
                                drop(guard);
                                continue;
                            }
                        };
                        let options = options.clone();
                        tasks.spawn(async move {
                            let _stream_permit = stream_permit;
                            let _guard = guard;
                            let mut body = body;
                            let mut sender = sender;
                            if options.padding_bytes.1 > 0 {
                                let padding = options.padding_value();
                                let _ = h2_send_data(&mut sender, padding.as_bytes(), false).await;
                            }
                            let rotate_secs = random_range(
                                options.stream_up_server_secs.0,
                                options.stream_up_server_secs.1,
                            );
                            let deadline = if rotate_secs > 0 {
                                Some(tokio::time::Instant::now() + Duration::from_secs(u64::from(rotate_secs)))
                            } else {
                                None
                            };
                            let mut response_open = true;
                            let result = async {
                                loop {
                                    // Body idle bound aligned with
                                    // HTTP/1.1 stream-up (120s): this
                                    // leg rotates by design
                                    // (scStreamUpServerSecs), so an
                                    // idle upload leg is a stalled
                                    // pre-auth task, not a session to
                                    // preserve. The download leg
                                    // carries session idle.
                                    let chunk = match deadline {
                                        Some(deadline) if response_open => {
                                            tokio::select! {
                                                chunk = h2_body_data(&mut body, Some(BODY_IDLE_TIMEOUT)) => chunk?,
                                                _ = tokio::time::sleep_until(deadline) => {
                                                    let _ = h2_send_data(&mut sender, &[], true).await;
                                                    response_open = false;
                                                    continue;
                                                }
                                            }
                                        }
                                        _ => h2_body_data(&mut body, Some(BODY_IDLE_TIMEOUT)).await?,
                                    };
                                    let Some(chunk) = chunk else { break };
                                    let _ = body.flow_control().release_capacity(chunk.len());
                                    write_uplink(&session, &chunk).await?;
                                }
                                Ok::<(), anyhow::Error>(())
                            }
                            .await;
                            match result {
                                Ok(()) => {
                                    if response_open {
                                        let _ = h2_send_data(&mut sender, &[], true).await;
                                    }
                                }
                                Err(error) => {
                                    tracing::debug!("XHTTP h2 stream-up failed: {error:?}");
                                    // After rotation the client may
                                    // stop sending on this leg and
                                    // reopen upload (mirrors http1):
                                    // leg end, not session desync.
                                    if response_open {
                                        session.close();
                                    }
                                }
                            }
                            Ok::<(), anyhow::Error>(())
                        });
                    }
                    RequestKind::Packet { session, seq } => {
                        let session = match attach_session(handler, options, &session, peer) {
                            Ok(session) => session,
                            Err(error) => {
                                tracing::debug!("XHTTP h2 session failed: {error:?}");
                                let status = reject_status(&error);
                                let _ = respond.send_response(h2_response(options, status), true);
                                continue;
                            }
                        };
                        let options = options.clone();
                        tasks.spawn(async move {
                            let _stream_permit = stream_permit;
                            let mut body = body;
                            let data = if options.uplink_data_placement == Placement::Body {
                                h2_read_body(&mut body, options.max_post_bytes, &session, seq).await
                            } else {
                                match h2_read_body(&mut body, 0, &session, seq).await {
                                    Ok(_) => decode_placed_data(&parsed, &options)
                                        .map(|data| (data, None)),
                                    Err(error) => Err(error),
                                }
                            };
                            let accepted = match data {
                                Ok((data, reservations)) => {
                                    accept_packet_reserved(&session, seq, data, reservations)
                                        .await
                                }
                                Err(error) => Err(error),
                            };
                            let status = match accepted {
                                Ok(()) => 200,
                                Err(error) => {
                                    tracing::debug!("XHTTP h2 packet rejected: {error:?}");
                                    reject_status(&error)
                                }
                            };
                            let _ = respond.send_response(h2_response(&options, status), true);
                            Ok::<(), anyhow::Error>(())
                        });
                    }
                }
            }
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = result {
                    tracing::debug!("XHTTP h2 leg task failed: {error:?}");
                }
            }
            // Idle reaper, mirroring Naive h2/h3: only runs
            // while no leg task is active (an established
            // session's download/stream-up leg keeps a task
            // alive, so live sessions are never cut), but a
            // connection that never opens a stream — or whose
            // legs all finished — does not pin its admission
            // permit forever. Clients reopen idle connections.
            _ = tokio::time::sleep(Duration::from_secs(120)), if tasks.is_empty() => {
                tracing::debug!("closing idle XHTTP h2 connection");
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
