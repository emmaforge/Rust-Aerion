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
//! held open forever as Xray does, and unknown `extra` fields are
//! rejected at config time instead of being silently ignored by
//! Go's JSON decoder.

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

const MAX_XHTTP_CHUNK: usize = 16 * 1024 * 1024;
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
const DEFAULT_MAX_POST_BYTES: usize = 1_000_000;
const DEFAULT_MAX_BUFFERED_POSTS: usize = 30;
const SESSION_PIPE_CAPACITY: usize = 64 * 1024;
const DOWNLINK_QUEUE: usize = 32;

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
    sessions: Arc<SessionTable>,
}

impl std::fmt::Debug for XhttpOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XhttpOptions")
            .field("headers", &self.headers)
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
    Ok((lo.min(hi) as u32, lo.max(hi) as u32))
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
                            !v.contains(['\r', '\n']),
                            "XHTTP extra.headers.{name} contains CR/LF"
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
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e3779b97f4a7c15);
        state = now ^ (std::process::id() as u64).rotate_left(32) | 1;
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
    min + (random_u64() % u64::from(max - min + 1)) as u32
}

// ---------------------------------------------------------------------------
// Request parsing / classification
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ParsedRequest {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
}

impl ParsedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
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

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            out.push(byte);
            i += 3;
        } else if bytes[i] == b'+' {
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
    // configured. NodeRS only forwards an explicitly configured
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
        session = Some(percent_decode(segments[index]));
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
    if seq.is_none() && options.seq_placement != Placement::Path {
        if let Some(raw) = request.placement_value(options.seq_placement, &options.seq_key) {
            seq = Some(parse_seq(&raw)?);
        }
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
    let host = host.trim().trim_end_matches('.');
    let host = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        host.split(':').next().unwrap_or(host)
    };
    host.to_ascii_lowercase()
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
    let mut collect = |key: &str, value: &str| {
        if let Some(index) = key
            .strip_prefix(&prefix)
            .and_then(|rest| rest.parse::<usize>().ok())
        {
            parts
                .entry(index)
                .or_insert_with(|| value.trim().to_string());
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
    let mut encoded = String::new();
    for index in 0.. {
        let Some(part) = parts.get(&index) else {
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
    bind_ip: bool,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            max_sessions: MAX_SESSIONS,
            max_incomplete: MAX_INCOMPLETE_SESSIONS,
            max_incomplete_per_ip: MAX_INCOMPLETE_PER_IP,
            max_new_per_ip_per_min: MAX_NEW_SESSIONS_PER_IP_PER_MIN,
            bind_ip: session_ip_binding_enabled(),
        }
    }
}

/// Source-IP binding is on unless the operator disables it for a
/// CDN-fronted deployment whose egress IP varies per connection
/// (`AERION_XHTTP_BIND_SESSION_IP=0`).
fn session_ip_binding_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        !matches!(
            std::env::var("AERION_XHTTP_BIND_SESSION_IP")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "0" | "false" | "no" | "off"
        )
    })
}

#[derive(Default)]
struct SessionTableInner {
    sessions: HashMap<String, Weak<Session>>,
    /// Sessions still waiting for their second leg (pre-auth pool).
    incomplete: usize,
    incomplete_by_ip: HashMap<IpAddr, usize>,
    /// New-session creation timestamps per source IP (rate window).
    creations: HashMap<IpAddr, VecDeque<Instant>>,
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
    uplink_started: bool,
    stream_uplink_active: bool,
    packet_uplink: bool,
    next_seq: u64,
    buffered: BTreeMap<u64, Vec<u8>>,
    buffered_bytes: usize,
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
}

impl Session {
    fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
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

    fn is_established(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.download_attached && state.uplink_started
    }

    /// An incomplete session must complete within
    /// `INCOMPLETE_SESSION_TIMEOUT` of creation. Activity does not
    /// extend this: a packet post every few seconds must not pin a
    /// pre-auth slot (and its buffered posts) forever.
    fn incomplete_expired(&self, now: Instant) -> bool {
        !self.is_established() && now.duration_since(self.created) > INCOMPLETE_SESSION_TIMEOUT
    }

    /// Release the incomplete-pool slot once both legs are present.
    fn note_established(&self) {
        if self.is_established() {
            self.options.sessions.release_incomplete(self);
        }
    }

    /// Mark the download leg attached; true if one already was.
    fn mark_download_attached(&self) -> bool {
        let duplicate = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.download_attached {
                true
            } else {
                state.download_attached = true;
                state.last_activity = Some(Instant::now());
                false
            }
        };
        if !duplicate {
            self.note_established();
        }
        duplicate
    }

    /// Mark a stream-up upload leg active; true on conflict
    /// (packet-up session, or an upload leg already running).
    fn mark_stream_uplink(&self) -> bool {
        let conflict = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.packet_uplink || state.stream_uplink_active {
                true
            } else {
                state.stream_uplink_active = true;
                state.uplink_started = true;
                state.last_activity = Some(Instant::now());
                false
            }
        };
        if !conflict {
            self.note_established();
        }
        conflict
    }
}

impl SessionTable {
    fn remove(&self, session: &Session) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Only remove our own entry: a closed session's id may
        // already have been recreated by a new session.
        if inner
            .sessions
            .get(&session.id)
            .and_then(Weak::upgrade)
            .is_some_and(|current| std::ptr::eq(&*current, session))
        {
            inner.sessions.remove(&session.id);
        }
        Self::release_incomplete_locked(&mut inner, session);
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

    fn get_or_create(
        self: &Arc<Self>,
        id: &str,
        options: &Arc<XhttpOptions>,
        peer: Option<SocketAddr>,
    ) -> Result<(Arc<Session>, Option<DuplexStream>)> {
        let peer_ip = peer.map(|addr| crate::protocol::canonical_ip(addr.ip()));
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.sessions.retain(|_, weak| weak.strong_count() > 0);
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
            inner.sessions.remove(id);
            Self::release_incomplete_locked(&mut inner, &session);
        }
        // New session: pre-auth pool bounds (see the constants).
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
                    window
                        .back()
                        .is_some_and(|last| now.duration_since(*last) < Duration::from_secs(60))
                });
            }
            let window = inner.creations.entry(ip).or_default();
            while window
                .front()
                .is_some_and(|first| now.duration_since(*first) >= Duration::from_secs(60))
            {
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
            tokio::spawn(async move {
                downlink_pump(session, session_read).await;
            });
        }
        // Packet pump: in-order buffered packets -> handler reads.
        {
            let session = session.clone();
            tokio::spawn(async move {
                packet_pump(session).await;
            });
        }
        // Reaper for sessions that never complete (deadline from
        // creation; activity does not extend it).
        {
            let session = session.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    if session.is_closed() {
                        return;
                    }
                    if session.incomplete_expired(Instant::now()) {
                        tracing::debug!("XHTTP session {} reaped (incomplete)", session.id);
                        session.close();
                        return;
                    }
                }
            });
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
                let mut data = Some(buffer[..n].to_vec());
                // Wait for the download leg to attach (bounded by
                // the duplex pipe capacity upstream).
                loop {
                    if session.is_closed() {
                        return;
                    }
                    let tx = session
                        .downlink_tx
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    match tx {
                        Some(tx) => {
                            // Send failure closes the session, so move
                            // instead of cloning every chunk.
                            let chunk = data.take().expect("downlink chunk present");
                            if tx.send(DownlinkMsg::Data(chunk)).await.is_ok() {
                                break;
                            }
                            // Download leg went away mid-send.
                            session.close();
                            return;
                        }
                        None => {
                            tokio::select! {
                                _ = session.notify.notified() => {}
                                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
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
                    state.next_seq += 1;
                    session.notify.notify_waiters();
                    Some(data)
                }
                None => None,
            }
        };
        match packet {
            Some(data) => {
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
            }
            None => {
                if session.is_closed() {
                    return;
                }
                tokio::select! {
                    _ = &mut notified => {}
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                }
            }
        }
    }
}

/// Accept a packet into the session reorder buffer. Fail-closed on
/// duplicates and sequence gaps beyond the buffered-post limit:
/// the session is terminated so a desynced or abusive peer cannot
/// pin memory. A full-but-in-window buffer instead applies
/// backpressure by delaying the packet response until the pump
/// drains, so a fast client against a slow target is throttled
/// rather than disconnected.
async fn accept_packet(session: &Session, seq: u64, data: Vec<u8>) -> Result<()> {
    let deadline = tokio::time::Instant::now() + BODY_IDLE_TIMEOUT;
    loop {
        let notified = session.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        {
            let mut state = session.state.lock().unwrap_or_else(|e| e.into_inner());
            ensure!(!session.is_closed(), "XHTTP session is closed");
            ensure!(
                !state.stream_uplink_active,
                "XHTTP packet-up request on a stream-up session"
            );
            state.packet_uplink = true;
            state.uplink_started = true;
            state.last_activity = Some(Instant::now());
            if seq < state.next_seq || state.buffered.contains_key(&seq) {
                drop(state);
                session.close();
                bail!("XHTTP duplicate packet seq {seq}");
            }
            let gap = seq - state.next_seq;
            // A gap beyond the buffered-post limit is normal for a
            // concurrent client: posts are acked on accept, so it
            // keeps sending while an early post is still in flight
            // and later seqs arrive first. Wait for next_seq to
            // advance (backpressure, bounded by the deadline below)
            // instead of killing the session; only an absurd gap
            // is desync/abuse.
            if gap as usize > session.options.max_buffered_posts + 256 {
                let next_seq = state.next_seq;
                drop(state);
                session.close();
                bail!(
                    "XHTTP packet seq {seq} exceeds buffered-post limit (next {next_seq}, max {})",
                    session.options.max_buffered_posts
                );
            }
            let full = gap as usize > session.options.max_buffered_posts
                || state.buffered.len() >= session.options.max_buffered_posts.max(1)
                || (!state.buffered.is_empty()
                    && state.buffered_bytes + data.len() > MAX_BUFFERED_PACKET_BYTES);
            if !full {
                state.buffered_bytes += data.len();
                state.buffered.insert(seq, data);
                drop(state);
                session.note_established();
                session.notify.notify_waiters();
                return Ok(());
            }
        }
        if tokio::time::timeout_at(deadline, &mut notified)
            .await
            .is_err()
        {
            session.close();
            bail!("XHTTP packet seq {seq} timed out waiting for buffer space");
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
    let mut random = [0u8; 64];
    getrandom::fill(&mut random).expect("getrandom");
    if let Some(table) = &options.session_table {
        let (min, max) = options.session_length;
        let len = if max > min {
            min + (u32::from(random[0]) % (max - min + 1))
        } else if max > 0 {
            max
        } else {
            16
        } as usize;
        let table = table.as_bytes();
        return (0..len)
            .map(|index| table[random[1 + index % 63] as usize % table.len()] as char)
            .collect();
    }
    // 22 alphanumeric chars (Xray's default session-ID table
    // rejects base64url '-'/'_' in some placements).
    const TABLE: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    (0..22)
        .map(|index| TABLE[random[index] as usize % TABLE.len()] as char)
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
            !value.contains(['\r', '\n']),
            "VLESS XHTTP request header {key} contains CR/LF"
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
    Flush,
    Fin,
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
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        // Packet-up posts buffered data on flush; without this a
        // small interactive write would sit until max_post/FIN.
        if self.write_closed {
            return Poll::Ready(Ok(()));
        }
        match self.write_tx.try_send(SplitWrite::Flush) {
            Ok(()) => Poll::Ready(Ok(())),
            Err(mpsc::error::TrySendError::Full(_)) => {
                *self
                    .shared
                    .write_waker
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(cx.waker().clone());
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.write_closed {
            match self.write_tx.try_send(SplitWrite::Fin) {
                Ok(()) => self.write_closed = true,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    *self
                        .shared
                        .write_waker
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.write_closed = true;
                }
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
    download
        .write_all(head.as_bytes())
        .await
        .context("write XHTTP download request head")?;
    download
        .flush()
        .await
        .context("flush XHTTP download request")?;
    let (mut download_reader, download_writer) = split(download);
    let response = tokio::time::timeout(HEAD_TIMEOUT, read_http_head(&mut download_reader))
        .await
        .context("XHTTP download response head timeout")??;
    ensure_response(&response)?;

    let (read_tx, read_rx) = mpsc::channel(32);
    let download_task = tokio::spawn(async move {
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
    let mut stream = dialer().await.context("dial XHTTP stream-up upload leg")?;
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
    stream
        .write_all(head.as_bytes())
        .await
        .context("write XHTTP stream-up request head")?;
    stream.flush().await.context("flush XHTTP stream-up head")?;
    Ok(split(stream))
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
                if leg_closed.load(Ordering::Relaxed)
                    || crate::io_util::write_parts(
                        &mut leg_writer,
                        &[&header[..header_len], &data, b"\r\n"],
                    )
                    .await
                    .is_err()
                    || leg_writer.flush().await.is_err()
                {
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
                    crate::io_util::write_parts(
                        &mut leg_writer,
                        &[&header[..header_len], &data, b"\r\n"],
                    )
                    .await
                    .context("write XHTTP stream-up chunk after rotation")?;
                    leg_writer
                        .flush()
                        .await
                        .context("flush XHTTP stream-up chunk")?;
                }
            }
            Some(SplitWrite::Flush) => {}
            Some(SplitWrite::Fin) | None => {
                let _ = leg_writer.write_all(b"0\r\n\r\n").await;
                let _ = leg_writer.flush().await;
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
            Some(SplitWrite::Flush) => flush = true,
            Some(SplitWrite::Fin) => fin = true,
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
        flush = false;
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
    let response = tokio::time::timeout(HEAD_TIMEOUT, read_http_head(&mut stream))
        .await
        .context("XHTTP packet-up response timeout")??;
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
        let (tx, rx) = mpsc::channel(32);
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
        Pin::new(&mut self.writer).poll_flush(cx)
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
    stream
        .write_all(request.as_bytes())
        .await
        .context("write VLESS XHTTP request head")?;
    stream.flush().await.context("flush VLESS XHTTP request")
}

async fn read_chunks<S>(
    mut reader: ReadHalf<S>,
    sender: mpsc::Sender<Result<Vec<u8>, String>>,
    role: XhttpRole,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if matches!(role, XhttpRole::Client) {
        let response = read_http_head(&mut reader).await?;
        ensure_response(&response)?;
    }
    loop {
        let Some(payload) = read_chunk(&mut reader).await? else {
            return Ok(());
        };
        if sender.send(Ok(payload)).await.is_err() {
            return Ok(());
        }
    }
}

async fn read_chunk<R>(reader: &mut R) -> Result<Option<Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    let Some(line) = read_crlf_line(reader).await? else {
        return Ok(None);
    };
    let size_text = line.split_once(';').map(|(size, _)| size).unwrap_or(&line);
    let size = usize::from_str_radix(size_text.trim(), 16)
        .with_context(|| format!("invalid XHTTP chunk size {line}"))?;
    ensure!(
        size <= MAX_XHTTP_CHUNK,
        "XHTTP chunk size {size} exceeds {MAX_XHTTP_CHUNK}"
    );
    if size == 0 {
        loop {
            let Some(trailer) = read_crlf_line(reader).await? else {
                return Ok(None);
            };
            if trailer.is_empty() {
                return Ok(None);
            }
        }
    }
    // Incremental: declared chunk size is peer-controlled and
    // pre-auth, so never pre-allocate it (see io_util).
    let payload = crate::io_util::read_exact_incremental(reader, size)
        .await
        .context("read VLESS XHTTP chunk payload")?;
    let mut crlf = [0u8; 2];
    reader
        .read_exact(&mut crlf)
        .await
        .context("read VLESS XHTTP chunk terminator")?;
    ensure!(crlf == *b"\r\n", "invalid VLESS XHTTP chunk terminator");
    Ok(Some(payload))
}

async fn read_crlf_line<R>(reader: &mut R) -> Result<Option<String>>
where
    R: AsyncRead + Unpin,
{
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read_exact(&mut byte).await {
            Ok(_) => {
                line.push(byte[0]);
                ensure!(
                    line.len() <= MAX_XHTTP_LINE,
                    "XHTTP chunk line exceeds {MAX_XHTTP_LINE} bytes"
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof && line.is_empty() => {
                return Ok(None);
            }
            Err(error) => return Err(error).context("read VLESS XHTTP chunk line"),
        }
        if line.ends_with(b"\r\n") {
            line.truncate(line.len() - 2);
            return String::from_utf8(line)
                .map(Some)
                .context("decode VLESS XHTTP chunk line");
        }
    }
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
        503 => "Service Unavailable",
        _ => "Bad Request",
    };
    let mut head = format!("HTTP/1.1 {status} {reason}\r\nAccess-Control-Allow-Origin: *\r\n");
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
    tokio::spawn(async move {
        if let Err(error) = future.await {
            tracing::debug!("XHTTP session {} handler failed: {error:?}", session.id);
        }
        session.close();
    });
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
    while prefix.len() < H2_PREFACE.len() && H2_PREFACE.starts_with(&prefix) {
        match tokio::time::timeout(HEAD_TIMEOUT, stream.read_exact(&mut byte)).await {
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

async fn read_http_head<R>(reader: &mut R) -> Result<String>
where
    R: AsyncRead + Unpin,
{
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        reader
            .read_exact(&mut byte)
            .await
            .context("read XHTTP HTTP head")?;
        head.push(byte[0]);
        ensure!(
            head.len() <= MAX_HTTP_HEAD,
            "XHTTP HTTP head exceeds {MAX_HTTP_HEAD} bytes"
        );
        if head.ends_with(b"\r\n\r\n") {
            return String::from_utf8(head).context("decode XHTTP HTTP head");
        }
    }
}

fn parse_http1_head(head: &str) -> Result<ParsedRequest> {
    let line = head.lines().next().context("XHTTP request is empty")?;
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    ensure!(
        !method.is_empty() && !target.is_empty(),
        "invalid XHTTP request line"
    );
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), parse_query(query)),
        None => (target, Vec::new()),
    };
    let mut headers = Vec::new();
    for line in head.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once(':')
            .with_context(|| format!("invalid XHTTP header line {line:?}"))?;
        headers.push((key.trim().to_string(), value.trim().to_string()));
    }
    Ok(ParsedRequest {
        method,
        path: percent_decode(&path),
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
    mut stream: S,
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
            Ok(Ok(head)) => head,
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
                return http1_download(stream, options, session).await;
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
                http1_packet(&mut stream, &request, options, session, seq).await?;
                if request
                    .header("connection")
                    .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")))
                {
                    return Ok(());
                }
            }
        }
    }
}

async fn http1_download<S>(
    stream: S,
    options: &Arc<XhttpOptions>,
    session: Arc<Session>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let duplicate = session.mark_download_attached();
    if duplicate {
        let mut stream = stream;
        let _ = stream.write_all(reject_head(options, 400).as_bytes()).await;
        return Ok(());
    }
    let (tx, mut rx) = mpsc::channel(DOWNLINK_QUEUE);
    *session
        .downlink_tx
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(tx);
    session.notify.notify_waiters();
    let (mut reader, mut writer) = split(stream);
    if writer
        .write_all(response_head(options, true).as_bytes())
        .await
        .is_err()
    {
        session.close();
        return Ok(());
    }
    let _ = writer.flush().await;
    let mut monitor = [0u8; 1024];
    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Some(DownlinkMsg::Data(data)) => {
                        let mut framed = Vec::with_capacity(data.len() + 16);
                        append_chunk(&mut framed, &data);
                        if writer.write_all(&framed).await.is_err() || writer.flush().await.is_err() {
                            session.close();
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
                // Download leg is write-only; any EOF/error (or
                // unexpected data) means the client went away.
                match read {
                    Ok(_) => {
                        session.close();
                        return Ok(());
                    }
                    Err(_) => {
                        session.close();
                        return Ok(());
                    }
                }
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
async fn pump_chunked_body<R>(reader: &mut R, session: &Session) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    loop {
        let line = tokio::time::timeout(BODY_IDLE_TIMEOUT, read_crlf_line(reader))
            .await
            .context("XHTTP upload body idle timeout")??;
        let Some(line) = line else {
            return Ok(());
        };
        let size_text = line.split_once(';').map(|(size, _)| size).unwrap_or(&line);
        let mut remaining = usize::from_str_radix(size_text.trim(), 16)
            .with_context(|| format!("invalid XHTTP chunk size {line}"))?;
        ensure!(
            remaining <= MAX_XHTTP_CHUNK,
            "XHTTP chunk size {remaining} exceeds {MAX_XHTTP_CHUNK}"
        );
        if remaining == 0 {
            loop {
                let trailer = tokio::time::timeout(BODY_IDLE_TIMEOUT, read_crlf_line(reader))
                    .await
                    .context("XHTTP upload body idle timeout")??;
                match trailer {
                    Some(trailer) if !trailer.is_empty() => continue,
                    _ => return Ok(()),
                }
            }
        }
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
        while remaining > 0 {
            let take = remaining.min(buffer.len());
            tokio::time::timeout(BODY_IDLE_TIMEOUT, reader.read_exact(&mut buffer[..take]))
                .await
                .context("XHTTP upload body idle timeout")?
                .context("read XHTTP chunk payload")?;
            write_uplink(session, &buffer[..take]).await?;
            remaining -= take;
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .context("read XHTTP chunk terminator")?;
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
    match request.header("content-length") {
        None => Ok(None),
        Some(raw) => {
            Ok(Some(raw.parse::<usize>().with_context(|| {
                format!("invalid XHTTP Content-Length {raw:?}")
            })?))
        }
    }
}

fn is_chunked(request: &ParsedRequest) -> bool {
    request
        .header("transfer-encoding")
        .unwrap_or_default()
        .split(',')
        .any(|v| v.trim().eq_ignore_ascii_case("chunked"))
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
    let conflict = session.mark_stream_uplink();
    if conflict {
        let mut stream = stream;
        let _ = stream.write_all(reject_head(options, 400).as_bytes()).await;
        return Ok(());
    }
    let (mut reader, mut writer) = split(stream);
    if writer
        .write_all(upload_response_head(options).as_bytes())
        .await
        .is_err()
    {
        session
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stream_uplink_active = false;
        session.close();
        return Ok(());
    }
    let _ = writer.flush().await;
    let chunked = is_chunked(request);
    let length = content_length(request).ok().flatten();
    let pump_session = session.clone();
    let mut pump = tokio::spawn(async move {
        if chunked {
            pump_chunked_body(&mut reader, &pump_session).await
        } else if let Some(length) = length {
            pump_length_body(&mut reader, &pump_session, length).await
        } else {
            bail!("XHTTP stream-up request has no chunked or Content-Length body")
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
    session
        .state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .stream_uplink_active = false;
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

async fn read_body_bytes<R>(reader: &mut R, request: &ParsedRequest, cap: usize) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    if is_chunked(request) {
        let mut body = Vec::new();
        loop {
            let Some(chunk) = tokio::time::timeout(BODY_IDLE_TIMEOUT, read_chunk(reader)).await??
            else {
                return Ok(body);
            };
            ensure!(
                body.len() + chunk.len() <= cap,
                "XHTTP packet body exceeds {cap} bytes"
            );
            body.extend_from_slice(&chunk);
        }
    }
    let length = content_length(request)?.context("XHTTP packet request has no Content-Length")?;
    ensure!(
        length <= cap,
        "XHTTP packet of {length} bytes exceeds scMaxEachPostBytes {cap}"
    );
    let mut body = vec![0u8; length];
    tokio::time::timeout(BODY_IDLE_TIMEOUT, reader.read_exact(&mut body))
        .await
        .context("XHTTP packet body idle timeout")?
        .context("read XHTTP packet body")?;
    Ok(body)
}

async fn http1_packet<S>(
    stream: &mut S,
    request: &ParsedRequest,
    options: &Arc<XhttpOptions>,
    session: Arc<Session>,
    seq: u64,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let data = if options.uplink_data_placement == Placement::Body {
        read_body_bytes(stream, request, options.max_post_bytes).await
    } else {
        // Placed data: body must be empty; drain a small declared
        // body so the connection state stays sane, reject large.
        // GET uplinks declare no body at all.
        let drained = if content_length(request).ok().flatten().is_none() && !is_chunked(request) {
            Ok(Vec::new())
        } else {
            read_body_bytes(stream, request, 0).await
        };
        match drained {
            Ok(_) => decode_placed_data(request, options),
            Err(error) => Err(error),
        }
    };
    let result = match data {
        Ok(data) => accept_packet(&session, seq, data).await,
        Err(error) => Err(error),
    };
    match result {
        Ok(()) => {
            let _ = stream
                .write_all(response_head(options, false).as_bytes())
                .await;
        }
        Err(error) => {
            tracing::debug!("XHTTP packet rejected: {error:?}");
            let _ = stream.write_all(reject_head(options, 400).as_bytes()).await;
        }
    }
    let _ = stream.flush().await;
    Ok(())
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

async fn h2_read_body(body: &mut h2::RecvStream, cap: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.context("read XHTTP h2 body")?;
        let _ = body.flow_control().release_capacity(chunk.len());
        ensure!(
            out.len() + chunk.len() <= cap,
            "XHTTP packet body exceeds {cap} bytes"
        );
        out.extend_from_slice(&chunk);
    }
    Ok(out)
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
                    path: percent_decode(parts.uri.path()),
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
                match classified.kind {
                    RequestKind::StreamOne => {
                        let sender = match respond.send_response(h2_response(options, 200), false) {
                            Ok(sender) => sender,
                            Err(_) => continue,
                        };
                        let (handler_stream, session_stream) = duplex(SESSION_PIPE_CAPACITY);
                        let (mut session_read, mut session_write) = split(session_stream);
                        let mut body = body;
                        tasks.spawn(async move {
                            let upload = async {
                                while let Some(chunk) = body.data().await {
                                    let chunk = chunk.context("read XHTTP h2 body")?;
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
                                    match session_read.read(&mut buffer).await {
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
                            let _ = tokio::join!(upload, download);
                            Ok::<(), anyhow::Error>(())
                        });
                        let future = handler(Box::new(handler_stream));
                        tasks.spawn(async move {
                            if let Err(error) = future.await {
                                tracing::debug!("XHTTP h2 stream-one handler failed: {error:?}");
                            }
                            Ok::<(), anyhow::Error>(())
                        });
                    }
                    RequestKind::Download { session } => {
                        let session = match attach_session(handler, options, &session, peer) {
                            Ok(session) => session,
                            Err(error) => {
                                tracing::debug!("XHTTP h2 session failed: {error:?}");
                                let status = reject_status(&error);
                                let _ = respond.send_response(h2_response(options, status), true);
                                continue;
                            }
                        };
                        if session.mark_download_attached() {
                            let _ = respond.send_response(h2_response(options, 400), true);
                            continue;
                        }
                        let (tx, mut rx) = mpsc::channel(DOWNLINK_QUEUE);
                        *session.downlink_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
                        session.notify.notify_waiters();
                        let sender = match respond.send_response(h2_response(options, 200), false) {
                            Ok(sender) => sender,
                            Err(_) => {
                                session.close();
                                continue;
                            }
                        };
                        tasks.spawn(async move {
                            let mut sender = sender;
                            loop {
                                match rx.recv().await {
                                    Some(DownlinkMsg::Data(data)) => {
                                        if h2_send_data(&mut sender, &data, false).await.is_err() {
                                            session.close();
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
                        if session.mark_stream_uplink() {
                            let _ = respond.send_response(h2_response(options, 400), true);
                            continue;
                        }
                        let sender = match respond.send_response(h2_response(options, 200), false) {
                            Ok(sender) => sender,
                            Err(_) => {
                                session.state.lock().unwrap_or_else(|e| e.into_inner()).stream_uplink_active = false;
                                session.close();
                                continue;
                            }
                        };
                        let options = options.clone();
                        tasks.spawn(async move {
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
                                    let chunk = match deadline {
                                        Some(deadline) if response_open => {
                                            tokio::select! {
                                                chunk = body.data() => chunk,
                                                _ = tokio::time::sleep_until(deadline) => {
                                                    let _ = h2_send_data(&mut sender, &[], true).await;
                                                    response_open = false;
                                                    continue;
                                                }
                                            }
                                        }
                                        _ => body.data().await,
                                    };
                                    let Some(chunk) = chunk else { break };
                                    let chunk = chunk.context("read XHTTP h2 upload body")?;
                                    let _ = body.flow_control().release_capacity(chunk.len());
                                    write_uplink(&session, &chunk).await?;
                                }
                                Ok::<(), anyhow::Error>(())
                            }
                            .await;
                            session.state.lock().unwrap_or_else(|e| e.into_inner()).stream_uplink_active = false;
                            match result {
                                Ok(()) => {
                                    if response_open {
                                        let _ = h2_send_data(&mut sender, &[], true).await;
                                    }
                                }
                                Err(error) => {
                                    tracing::debug!("XHTTP h2 stream-up failed: {error:?}");
                                    session.close();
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
                            let mut body = body;
                            let data = if options.uplink_data_placement == Placement::Body {
                                h2_read_body(&mut body, options.max_post_bytes).await
                            } else {
                                match h2_read_body(&mut body, 0).await {
                                    Ok(_) => decode_placed_data(&parsed, &options),
                                    Err(error) => Err(error),
                                }
                            };
                            let accepted = match data {
                                Ok(data) => accept_packet(&session, seq, data).await,
                                Err(error) => Err(error),
                            };
                            let status = match accepted {
                                Ok(()) => 200,
                                Err(error) => {
                                    tracing::debug!("XHTTP h2 packet rejected: {error:?}");
                                    400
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
