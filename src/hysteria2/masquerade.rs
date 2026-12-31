//! Hysteria2 HTTP/3 masquerade: what unauthenticated (and
//! post-auth non-auth) HTTP/3 requests see, mirroring the sing-box /
//! panel configuration shape:
//!
//! - `"https://example.com"` or `{"type":"proxy","url":...,
//!   "rewrite_host":bool}` — reverse-proxy to a real site
//! - `"file:///var/www"` or `{"type":"file","directory":...}` —
//!   serve a static directory
//! - `{"type":"string","status_code":200,"headers":{...},
//!   "content":"..."}` — fixed response
//!
//! With no masquerade configured the historical fixed `200 OK`
//! page is served. xbnode does not forward the panel masquerade
//! field to sing-box at all; implementing it here is strictly
//! better than xbnode, with the panel/sing-box shape unchanged.

use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf as _, Bytes};
use rustls::pki_types::ServerName;
use serde_json::Value;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsConnector;

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_UPSTREAM_HEAD_LEN: usize = 64 * 1024;
const MAX_REQUEST_BODY_LEN: usize = 16 * 1024 * 1024;
/// String-mode content cap and proxy response total cap: the
/// task cap alone would let 32 tasks each clone/stream an
/// unbounded configured/upstream body.
const MAX_STRING_CONTENT_LEN: usize = 1024 * 1024;
const MAX_PROXY_RESPONSE_LEN: u64 = 64 * 1024 * 1024;
/// Aggregate bounds for unauthenticated masquerade work.
///
/// Per-request caps alone do not bound memory: a prober needs
/// no credentials, each connection may open up to 1024 H3
/// streams, and every proxy-mode request could buffer a
/// 16 MiB body — unbounded tasks x 16 MiB across connections.
/// So masquerade serving is capped process-wide: at most
/// [`MAX_CONCURRENT_MASQUERADE_TASKS`] requests are served at
/// once (excess streams are dropped, not queued), and the
/// request bodies buffered for proxying share one
/// [`MAX_AGGREGATE_MASQUERADE_BODY_LEN`] byte budget. Response
/// bodies already stream in 32 KiB chunks and upstream heads
/// cap at 64 KiB, so the task cap bounds those too
/// (32 x ~96 KiB). A single legitimate decoy request keeps the
/// full 16 MiB per-request allowance; only concurrency is
/// rationed.
pub(crate) const MAX_CONCURRENT_MASQUERADE_TASKS: usize = 32;
pub(crate) const MAX_AGGREGATE_MASQUERADE_BODY_LEN: usize = 32 * 1024 * 1024;

/// Process-wide masquerade budget: one permit per serving
/// task, and one shared byte counter for buffered request
/// bodies.
///
/// The body budget is a single counter, not a semaphore permit
/// per chunk: the old per-chunk `Vec<OwnedSemaphorePermit>`
/// let a prober sending 1-byte DATA chunks turn a 16 MiB body
/// into ~16M permit objects (hundreds of MiB of Vec) while
/// staying inside every byte cap. A reservation is now one
/// `usize` of accounting no matter how the body was chunked.
#[derive(Clone)]
pub(crate) struct MasqueradeLimiter {
    tasks: Arc<Semaphore>,
    body_budget: Arc<BodyBudget>,
}

struct BodyBudget {
    total: usize,
    used: Mutex<usize>,
}

/// One request's claim on the aggregate body budget. Grows by
/// exact bytes as chunks arrive; dropping it returns every
/// reserved byte at once.
pub(crate) struct BodyReservation {
    budget: Arc<BodyBudget>,
    reserved: usize,
}

impl BodyReservation {
    /// Reserve `len` more bytes, before copying the chunk that
    /// needs them, so a refused chunk is never buffered.
    pub(crate) fn reserve(&mut self, len: usize) -> Result<()> {
        let mut used = self
            .budget
            .used
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        ensure!(
            used.checked_add(len)
                .is_some_and(|next| next <= self.budget.total),
            "masquerade aggregate request-body budget of {} bytes is exhausted",
            self.budget.total
        );
        *used += len;
        self.reserved += len;
        Ok(())
    }

    #[cfg(test)]
    fn reserved_bytes(&self) -> usize {
        self.reserved
    }
}

impl Drop for BodyReservation {
    fn drop(&mut self) {
        if self.reserved > 0 {
            let mut used = self
                .budget
                .used
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            *used = used.saturating_sub(self.reserved);
        }
    }
}

impl MasqueradeLimiter {
    pub(crate) fn global() -> &'static Self {
        static GLOBAL: OnceLock<MasqueradeLimiter> = OnceLock::new();
        GLOBAL.get_or_init(|| {
            Self::with_limits(
                MAX_CONCURRENT_MASQUERADE_TASKS,
                MAX_AGGREGATE_MASQUERADE_BODY_LEN,
            )
        })
    }

    fn with_limits(tasks: usize, body_bytes: usize) -> Self {
        Self {
            tasks: Arc::new(Semaphore::new(tasks)),
            body_budget: Arc::new(BodyBudget {
                total: body_bytes,
                used: Mutex::new(0),
            }),
        }
    }

    /// Take a serving slot without queueing: `None` when the
    /// aggregate cap is reached and the caller must drop the
    /// request stream instead of spawning unbounded work.
    pub(crate) fn try_acquire_task(&self) -> Option<OwnedSemaphorePermit> {
        self.tasks.clone().try_acquire_owned().ok()
    }

    /// Start one request's body reservation against the shared
    /// aggregate budget. Held until the buffered body is
    /// written upstream, so concurrent probers share the cap
    /// instead of each getting a private 16 MiB.
    fn body_reservation(&self) -> BodyReservation {
        BodyReservation {
            budget: self.body_budget.clone(),
            reserved: 0,
        }
    }

    #[cfg(test)]
    fn body_budget_used(&self) -> usize {
        *self
            .body_budget
            .used
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum MasqueradeConfig {
    File {
        directory: PathBuf,
    },
    Proxy {
        url: String,
        rewrite_host: bool,
    },
    String {
        status_code: u16,
        headers: Vec<(String, String)>,
        content: String,
    },
}
impl std::fmt::Debug for MasqueradeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MasqueradeConfig").finish_non_exhaustive()
    }
}

/// Parse the sing-box/panel masquerade value. `null` and `{}` mean
/// "not configured" (sing-box treats an empty type the same way);
/// anything malformed is an explicit error, never silently dropped.
pub fn parse_masquerade_value(value: &Value) -> Result<Option<MasqueradeConfig>> {
    match value {
        Value::Null => Ok(None),
        Value::String(url) => parse_masquerade_url(url).map(Some),
        Value::Object(object) => {
            if object.is_empty() {
                return Ok(None);
            }
            let kind = object
                .get("type")
                .and_then(Value::as_str)
                .context("masquerade object requires a string \"type\"")?;
            match kind {
                "file" => {
                    ensure_only_keys(object, &["type", "directory", "dir"], "file")?;
                    let directory = object
                        .get("directory")
                        .or_else(|| object.get("dir"))
                        .and_then(Value::as_str)
                        .filter(|value| !value.trim().is_empty())
                        .context("masquerade file mode requires \"directory\"")?;
                    Ok(Some(MasqueradeConfig::File {
                        directory: PathBuf::from(directory),
                    }))
                }
                "proxy" => {
                    ensure_only_keys(
                        object,
                        &["type", "url", "rewrite_host", "rewriteHost"],
                        "proxy",
                    )?;
                    let url = object
                        .get("url")
                        .and_then(Value::as_str)
                        .filter(|value| !value.trim().is_empty())
                        .context("masquerade proxy mode requires \"url\"")?;
                    parse_proxy_url(url).context("invalid masquerade proxy url")?;
                    let rewrite_host = match object
                        .get("rewrite_host")
                        .or_else(|| object.get("rewriteHost"))
                    {
                        None | Some(Value::Null) => false,
                        Some(Value::Bool(value)) => *value,
                        Some(_) => bail!("masquerade rewrite_host must be a boolean"),
                    };
                    Ok(Some(MasqueradeConfig::Proxy {
                        url: url.to_string(),
                        rewrite_host,
                    }))
                }
                "string" => {
                    ensure_only_keys(
                        object,
                        &["type", "status_code", "statusCode", "headers", "content"],
                        "string",
                    )?;
                    let status_code = match object
                        .get("status_code")
                        .or_else(|| object.get("statusCode"))
                    {
                        None | Some(Value::Null) => 200,
                        Some(value) => {
                            let code = value
                                .as_u64()
                                .context("masquerade status_code must be a number")?;
                            ensure!(
                                (100..=599).contains(&code),
                                "masquerade status_code {code} is out of range"
                            );
                            code as u16
                        }
                    };
                    let mut headers = Vec::new();
                    if let Some(raw) = object.get("headers") {
                        let raw = raw
                            .as_object()
                            .context("masquerade headers must be an object")?;
                        for (name, value) in raw {
                            validate_header(name, "")?;
                            ensure!(
                                !is_hop_by_hop(name)
                                    && !name.eq_ignore_ascii_case("content-length"),
                                "masquerade string header {name} is framing/hop-by-hop and must not be set"
                            );
                            match value {
                                Value::String(value) => {
                                    validate_header(name, value)?;
                                    headers.push((name.clone(), value.clone()));
                                }
                                Value::Array(values) => {
                                    for value in values {
                                        let value = value
                                            .as_str()
                                            .context("masquerade header values must be strings")?;
                                        validate_header(name, value)?;
                                        headers.push((name.clone(), value.to_string()));
                                    }
                                }
                                _ => bail!(
                                    "masquerade header {name} must be a string or string array"
                                ),
                            }
                        }
                    }
                    let content = object
                        .get("content")
                        .and_then(Value::as_str)
                        .context("masquerade string mode requires \"content\"")?;
                    ensure!(
                        content.len() <= MAX_STRING_CONTENT_LEN,
                        "masquerade string content exceeds {MAX_STRING_CONTENT_LEN} bytes"
                    );
                    let content = content.to_string();
                    Ok(Some(MasqueradeConfig::String {
                        status_code,
                        headers,
                        content,
                    }))
                }
                other => bail!("unknown masquerade type: {other}"),
            }
        }
        _ => bail!("masquerade must be a URL string or an object"),
    }
}

fn ensure_only_keys(
    object: &serde_json::Map<String, Value>,
    allowed: &[&str],
    mode: &str,
) -> Result<()> {
    for key in object.keys() {
        ensure!(
            allowed.contains(&key.as_str()),
            "masquerade {mode} mode does not support field {key}"
        );
    }
    Ok(())
}

fn validate_header(name: &str, value: &str) -> Result<()> {
    // RFC 9110 token characters only; pseudo-headers and
    // separators are rejected at parse time, not per request.
    ensure!(
        !name.is_empty()
            && name.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            }),
        "invalid masquerade header name {name:?}"
    );
    ensure!(
        !value.contains(['\r', '\n']),
        "masquerade header {name} value contains a newline"
    );
    Ok(())
}

fn parse_masquerade_url(url: &str) -> Result<MasqueradeConfig> {
    if let Some(path) = url.strip_prefix("file://") {
        ensure!(!path.is_empty(), "masquerade file URL requires a path");
        return Ok(MasqueradeConfig::File {
            directory: PathBuf::from(path),
        });
    }
    if url.starts_with("http://") || url.starts_with("https://") {
        parse_proxy_url(url).context("invalid masquerade proxy url")?;
        return Ok(MasqueradeConfig::Proxy {
            url: url.to_string(),
            rewrite_host: false,
        });
    }
    bail!("unknown masquerade URL scheme in {url:?} (expected file://, http:// or https://)")
}

struct ProxyUrl {
    https: bool,
    host: String,
    port: u16,
    /// Path prefix ("" or "/prefix" without trailing slash).
    path_prefix: String,
    query: Option<String>,
}

fn parse_proxy_url(url: &str) -> Result<ProxyUrl> {
    ensure!(
        !url.bytes().any(|b| b <= b' ' || b == 0x7f),
        "masquerade proxy url contains control characters or spaces"
    );
    // Fragments are never sent upstream.
    let url = url.split('#').next().unwrap_or(url);
    let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        bail!("masquerade proxy url must start with http:// or https://: {url}");
    };
    let (authority, tail) = match rest.find(['/', '?']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    ensure!(!authority.is_empty(), "masquerade proxy url has no host");
    ensure!(
        !authority.contains('@'),
        "masquerade proxy url userinfo is not supported"
    );
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed
            .split_once(']')
            .context("invalid bracketed masquerade proxy host")?;
        let port = match tail.strip_prefix(':') {
            Some(port) => port.parse::<u16>().context("parse masquerade proxy port")?,
            None => {
                ensure!(tail.is_empty(), "invalid masquerade proxy authority");
                if https { 443 } else { 80 }
            }
        };
        (host.to_string(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        ensure!(
            !host.contains(':'),
            "IPv6 masquerade proxy host must be bracketed"
        );
        (
            host.to_string(),
            port.parse::<u16>().context("parse masquerade proxy port")?,
        )
    } else {
        (authority.to_string(), if https { 443 } else { 80 })
    };
    ensure!(
        !host.is_empty() && port != 0,
        "invalid masquerade proxy host/port"
    );
    let (path, query) = match tail.split_once('?') {
        Some((path, query)) => (path, Some(query.to_string())),
        None => (tail, None),
    };
    Ok(ProxyUrl {
        https,
        host,
        port,
        path_prefix: path.trim_end_matches('/').to_string(),
        query,
    })
}

impl ProxyUrl {
    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.https { 443 } else { 80 };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// Join the configured prefix with the request path/query the
    /// way Go's httputil.ReverseProxy SetURL does.
    fn request_target(&self, request_path_and_query: &str) -> String {
        let (path, query) = match request_path_and_query.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (request_path_and_query, None),
        };
        let joined = if self.path_prefix.is_empty() {
            if path.is_empty() {
                "/".to_string()
            } else {
                path.to_string()
            }
        } else if path.is_empty() || path == "/" {
            format!("{}/", self.path_prefix)
        } else {
            format!("{}{}", self.path_prefix, path)
        };
        let query = match (&self.query, query) {
            (Some(base), Some(extra)) if !base.is_empty() && !extra.is_empty() => {
                Some(format!("{base}&{extra}"))
            }
            (Some(base), _) if !base.is_empty() => Some(base.clone()),
            (_, Some(extra)) if !extra.is_empty() => Some(extra.to_string()),
            _ => None,
        };
        match query {
            Some(query) => format!("{joined}?{query}"),
            None => joined,
        }
    }
}

/// Serve one masquerade request. Errors are turned into a 502 where
/// possible (sing-box's ReverseProxy ErrorHandler behaviour); the
/// caller only logs.
pub(crate) async fn serve_masquerade<S>(
    config: Option<&MasqueradeConfig>,
    limiter: &MasqueradeLimiter,
    request: http::Request<()>,
    stream: &mut h3::server::RequestStream<S, Bytes>,
) -> Result<()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    match config {
        None => {
            send_fixed(
                stream,
                200,
                "text/html; charset=utf-8",
                b"<!doctype html><html><body>OK</body></html>",
            )
            .await
        }
        Some(MasqueradeConfig::String {
            status_code,
            headers,
            content,
        }) => {
            let mut builder = http::Response::builder().status(*status_code);
            for (name, value) in headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            // Same padding header shape as the auth response so the
            // masquerade does not stand out by its absence.
            builder = builder.header("Hysteria-Padding", super::random_hysteria_padding()?);
            let response = builder
                .body(())
                .context("build masquerade string response")?;
            stream
                .send_response(response)
                .await
                .context("send masquerade response")?;
            if request.method() != http::Method::HEAD && !content.is_empty() {
                for chunk in content.as_bytes().chunks(32 * 1024) {
                    stream
                        .send_data(Bytes::copy_from_slice(chunk))
                        .await
                        .context("send masquerade body")?;
                }
            }
            stream.finish().await.context("finish masquerade stream")
        }
        Some(MasqueradeConfig::File { directory }) => serve_file(directory, &request, stream).await,
        Some(MasqueradeConfig::Proxy { url, rewrite_host }) => {
            match serve_proxy(url, *rewrite_host, limiter, &request, stream).await {
                Ok(()) => Ok(()),
                Err(error) => {
                    tracing::debug!(?error, "masquerade proxy upstream failed");
                    send_fixed(stream, 502, "text/plain; charset=utf-8", b"Bad Gateway").await
                }
            }
        }
    }
}

async fn send_fixed<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let response = http::Response::builder()
        .status(status)
        .header("content-type", content_type)
        .header("Hysteria-Padding", super::random_hysteria_padding()?)
        .body(())
        .context("build masquerade response")?;
    stream
        .send_response(response)
        .await
        .context("send masquerade response")?;
    stream
        .send_data(Bytes::copy_from_slice(body))
        .await
        .context("send masquerade body")?;
    stream.finish().await.context("finish masquerade stream")
}

async fn serve_file<S>(
    directory: &Path,
    request: &http::Request<()>,
    stream: &mut h3::server::RequestStream<S, Bytes>,
) -> Result<()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let raw_path = request.uri().path();
    let decoded = percent_decode(raw_path);
    // Resolve inside the directory; any escape (.., absolute,
    // symlink out) is a plain 404, indistinguishable from missing.
    let resolved = resolve_file_path(directory, &decoded);
    let Some(path) = resolved else {
        return send_fixed(stream, 404, "text/plain; charset=utf-8", b"404 Not Found").await;
    };
    // O_NONBLOCK + post-open metadata check closes the
    // canonicalize/open race where the path is swapped for a
    // FIFO (open would block) or a non-regular file.
    let mut options = tokio::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        options.custom_flags(nonblock);
    }
    let mut file = match options.open(&path).await {
        Ok(file) => file,
        Err(_) => {
            return send_fixed(stream, 404, "text/plain; charset=utf-8", b"404 Not Found").await;
        }
    };
    match file.metadata().await {
        Ok(metadata) if metadata.is_file() => {}
        _ => {
            return send_fixed(stream, 404, "text/plain; charset=utf-8", b"404 Not Found").await;
        }
    }
    let response = http::Response::builder()
        .status(200)
        .header("content-type", content_type_for(&path))
        .header("Hysteria-Padding", super::random_hysteria_padding()?)
        .body(())
        .context("build masquerade file response")?;
    stream
        .send_response(response)
        .await
        .context("send masquerade file response")?;
    if request.method() != http::Method::HEAD {
        let mut buffer = vec![0u8; 32 * 1024];
        loop {
            let read = file
                .read(&mut buffer)
                .await
                .context("read masquerade file")?;
            if read == 0 {
                break;
            }
            stream
                .send_data(Bytes::copy_from_slice(&buffer[..read]))
                .await
                .context("send masquerade file body")?;
        }
    }
    stream
        .finish()
        .await
        .context("finish masquerade file stream")
}

fn resolve_file_path(directory: &Path, decoded_path: &str) -> Option<PathBuf> {
    let root = directory.canonicalize().ok()?;
    let mut candidate = root.clone();
    for component in Path::new(decoded_path.trim_start_matches('/')).components() {
        match component {
            Component::Normal(part) => candidate.push(part),
            Component::CurDir => {}
            // ParentDir / RootDir / Prefix: escape attempt.
            _ => return None,
        }
    }
    let mut canonical = candidate.canonicalize().ok()?;
    if canonical.is_dir() {
        // Go FileServer serves index.html; unlike Go we do not
        // produce a directory listing (information leak).
        canonical = canonical.join("index.html").canonicalize().ok()?;
    }
    if !canonical.starts_with(&root) || !canonical.is_file() {
        return None;
    }
    Some(canonical)
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[index + 1..index + 3])
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            output.push(byte);
            index += 3;
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn content_type_for(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase())
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("txt") => "text/plain; charset=utf-8",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        _ => "application/octet-stream",
    }
}

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "proxy-authorization",
    "proxy-authenticate",
];

/// Headers that must never be forwarded to the masquerade
/// upstream. `hysteria-*` carries the node credential
/// (Hysteria-Auth is the bare password): a client that sent a
/// wrong/old password, or a correct one in a non-auth shape,
/// must not leak it into a third-party site's logs.
fn should_forward_request_header(name: &str) -> bool {
    !is_hop_by_hop(name)
        && !name.eq_ignore_ascii_case("host")
        && !name.eq_ignore_ascii_case("content-length")
        && !name
            .get(..9)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("hysteria-"))
}

fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP_HEADERS
        .iter()
        .any(|header| header.eq_ignore_ascii_case(name))
}

async fn serve_proxy<S>(
    url: &str,
    rewrite_host: bool,
    limiter: &MasqueradeLimiter,
    request: &http::Request<()>,
    stream: &mut h3::server::RequestStream<S, Bytes>,
) -> Result<()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let target = parse_proxy_url(url)?;
    // Buffer the request body (bounded): masquerade traffic is
    // decoy web traffic, and a hard cap keeps a probing client
    // from making the node buffer unbounded data.
    let mut body = Vec::new();
    // Aggregate budget reservation (single counter, chunk-count
    // independent), held until the body has been written
    // upstream below. Reserved per chunk *before* copying, so
    // a refused chunk is never buffered.
    let mut body_reservation = limiter.body_reservation();
    while let Some(chunk) = stream
        .recv_data()
        .await
        .context("read masquerade request body")?
    {
        ensure!(
            body.len() + chunk.remaining() <= MAX_REQUEST_BODY_LEN,
            "masquerade request body exceeds {MAX_REQUEST_BODY_LEN} bytes"
        );
        body_reservation.reserve(chunk.remaining())?;
        body.extend_from_slice(chunk.chunk());
    }
    let path_and_query = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    let mut head = format!(
        "{} {} HTTP/1.1\r\n",
        request.method().as_str(),
        target.request_target(path_and_query)
    );
    let original_host = request
        .uri()
        .authority()
        .map(|authority| authority.as_str().to_string())
        .or_else(|| {
            request
                .headers()
                .get(http::header::HOST)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string)
        });
    let host = if rewrite_host {
        target.authority()
    } else {
        original_host.unwrap_or_else(|| target.authority())
    };
    head.push_str(&format!("Host: {host}\r\n"));
    for (name, value) in request.headers() {
        if !should_forward_request_header(name.as_str()) {
            continue;
        }
        if let Ok(value) = value.to_str() {
            head.push_str(&format!("{}: {value}\r\n", name.as_str()));
        }
    }
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    head.push_str("Connection: close\r\n\r\n");

    let mut upstream = connect_upstream(&target).await?;
    tokio::time::timeout(UPSTREAM_TIMEOUT, async {
        upstream
            .write_all(head.as_bytes())
            .await
            .context("write masquerade upstream head")?;
        if !body.is_empty() {
            upstream
                .write_all(&body)
                .await
                .context("write masquerade upstream body")?;
        }
        upstream.flush().await.context("flush masquerade upstream")
    })
    .await
    .context("masquerade upstream write timed out")??;
    // Body is upstream now; return its bytes to the aggregate
    // budget before streaming the (already chunk-bounded)
    // response, so a slow response does not pin body budget.
    drop(body);
    drop(body_reservation);

    let (status, headers, mut reader) =
        tokio::time::timeout(UPSTREAM_TIMEOUT, read_upstream_head(&mut upstream))
            .await
            .context("masquerade upstream response timed out")??;
    let mut builder = http::Response::builder().status(status);
    for (name, value) in &headers {
        if is_hop_by_hop(name) || name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder = builder.header("Hysteria-Padding", super::random_hysteria_padding()?);
    let response = builder
        .body(())
        .context("build masquerade proxy response")?;
    stream
        .send_response(response)
        .await
        .context("send masquerade proxy response")?;
    if request.method() != http::Method::HEAD
        && status != 204
        && status != 304
        && !(100..200).contains(&status)
    {
        // The response head is already sent; a body failure can
        // only truncate the stream, never become a 502.
        if let Err(error) = stream_upstream_body(&mut upstream, &mut reader, &headers, stream).await
        {
            tracing::debug!(?error, "masquerade proxy body truncated");
        }
    }
    stream
        .finish()
        .await
        .context("finish masquerade proxy stream")
}

type UpstreamStream = Box<dyn AsyncReadWrite>;

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> AsyncReadWrite for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

async fn connect_upstream(target: &ProxyUrl) -> Result<UpstreamStream> {
    // audit16 L14: UPSTREAM_TIMEOUT covers DNS + dial + TLS.
    let deadline = tokio::time::Instant::now() + UPSTREAM_TIMEOUT;
    let addrs: Vec<SocketAddr> = tokio::time::timeout_at(
        deadline,
        crate::io_util::lookup_host_timeout(target.host.as_str(), target.port),
    )
    .await
    .context("resolve masquerade upstream timed out")?
    .with_context(|| {
        format!(
            "resolve masquerade upstream {}:{}",
            target.host, target.port
        )
    })?;
    ensure!(
        !addrs.is_empty(),
        "masquerade upstream resolved to no addresses"
    );
    // DNS-rebinding guard (audit14 L-05): the URL is operator
    // configured, so an IP-literal private upstream is an
    // explicit choice and stays allowed; a *domain* resolving
    // into private/reserved space is not — unauthenticated
    // masquerade requests must not reach local HTTP services
    // because the upstream name was rebound.
    let addrs: Vec<SocketAddr> = if target.host.parse::<std::net::IpAddr>().is_ok() {
        addrs
    } else {
        addrs
            .into_iter()
            .filter(|addr| {
                !crate::routing::is_private_blocked_ip(crate::srs::canonical_ip(addr.ip()))
            })
            .collect()
    };
    ensure!(
        !addrs.is_empty(),
        "masquerade upstream resolves to a private address"
    );
    // audit15 L-11: cap candidates and bound the whole dial
    // by UPSTREAM_TIMEOUT total (was unbounded count x 15s
    // serial, pinning one of 32 masquerade slots).
    let addrs: Vec<SocketAddr> = addrs.into_iter().take(8).collect();
    let mut last_error = None;
    let mut tcp = None;
    for addr in addrs {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                tcp = Some(stream);
                break;
            }
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => {
                last_error = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "connect timed out",
                ))
            }
        }
    }
    let tcp = tcp.with_context(|| {
        format!(
            "connect masquerade upstream {}:{}: {}",
            target.host,
            target.port,
            last_error.map(|e| e.to_string()).unwrap_or_default()
        )
    })?;
    if !target.https {
        return Ok(Box::new(tcp));
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(tls_config));
    let server_name = ServerName::try_from(target.host.clone())
        .with_context(|| format!("invalid masquerade upstream host {}", target.host))?;
    let stream = tokio::time::timeout_at(deadline, connector.connect(server_name, tcp))
        .await
        .context("masquerade upstream TLS handshake timed out")?
        .context("masquerade upstream TLS handshake")?;
    Ok(Box::new(stream))
}

struct UpstreamReader {
    pending: Vec<u8>,
}

async fn read_upstream_head(
    upstream: &mut UpstreamStream,
) -> Result<(u16, Vec<(String, String)>, UpstreamReader)> {
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
        ensure!(
            buffer.len() <= MAX_UPSTREAM_HEAD_LEN,
            "masquerade upstream head is too large"
        );
        let read = upstream
            .read(&mut chunk)
            .await
            .context("read masquerade upstream head")?;
        ensure!(read > 0, "masquerade upstream closed before response head");
        buffer.extend_from_slice(&chunk[..read]);
    };
    let pending = buffer.split_off(head_end + 4);
    let text =
        std::str::from_utf8(&buffer[..head_end]).context("decode masquerade upstream head")?;
    let mut lines = text.lines();
    let status_line = lines
        .next()
        .context("masquerade upstream status line missing")?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .with_context(|| format!("parse masquerade upstream status: {status_line}"))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    Ok((status, headers, UpstreamReader { pending }))
}

async fn stream_upstream_body<S>(
    upstream: &mut UpstreamStream,
    reader: &mut UpstreamReader,
    headers: &[(String, String)],
    stream: &mut h3::server::RequestStream<S, Bytes>,
) -> Result<()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok());
    let mut total_sent: u64 = 0;
    if chunked {
        return stream_chunked_body(upstream, reader, stream, &mut total_sent).await;
    }
    let mut remaining = content_length;
    if !reader.pending.is_empty() {
        let take = match remaining {
            Some(limit) => limit.min(reader.pending.len()),
            None => reader.pending.len(),
        };
        total_sent += take as u64;
        ensure!(
            total_sent <= MAX_PROXY_RESPONSE_LEN,
            "masquerade proxy response exceeds {MAX_PROXY_RESPONSE_LEN} bytes"
        );
        stream
            .send_data(Bytes::copy_from_slice(&reader.pending[..take]))
            .await
            .context("send masquerade proxy body")?;
        if let Some(limit) = remaining.as_mut() {
            *limit -= take;
        }
        reader.pending.clear();
    }
    let mut buffer = vec![0u8; 32 * 1024];
    loop {
        if remaining == Some(0) {
            return Ok(());
        }
        let read = tokio::time::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut buffer))
            .await
            .context("masquerade upstream body timed out")?
            .context("read masquerade upstream body")?;
        if read == 0 {
            return Ok(());
        }
        let take = match remaining {
            Some(limit) => limit.min(read),
            None => read,
        };
        total_sent += take as u64;
        ensure!(
            total_sent <= MAX_PROXY_RESPONSE_LEN,
            "masquerade proxy response exceeds {MAX_PROXY_RESPONSE_LEN} bytes"
        );
        stream
            .send_data(Bytes::copy_from_slice(&buffer[..take]))
            .await
            .context("send masquerade proxy body")?;
        if let Some(limit) = remaining.as_mut() {
            *limit -= take;
        }
    }
}

async fn stream_chunked_body<S>(
    upstream: &mut UpstreamStream,
    reader: &mut UpstreamReader,
    stream: &mut h3::server::RequestStream<S, Bytes>,
    total_sent: &mut u64,
) -> Result<()>
where
    S: h3::quic::BidiStream<Bytes>,
{
    let mut buffer = std::mem::take(&mut reader.pending);
    loop {
        // Read one chunk-size line.
        let line_end = loop {
            if let Some(end) = buffer.windows(2).position(|window| window == b"\r\n") {
                break end;
            }
            ensure!(
                buffer.len() <= MAX_UPSTREAM_HEAD_LEN,
                "masquerade chunk size line too large"
            );
            let mut chunk = [0u8; 4096];
            let read = tokio::time::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut chunk))
                .await
                .context("masquerade upstream body timed out")?
                .context("read masquerade upstream chunk")?;
            ensure!(read > 0, "masquerade upstream closed inside chunked body");
            buffer.extend_from_slice(&chunk[..read]);
        };
        let size_text = std::str::from_utf8(&buffer[..line_end]).context("decode chunk size")?;
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .context("parse masquerade chunk size")?;
        buffer.drain(..line_end + 2);
        if size == 0 {
            return Ok(());
        }
        let mut remaining = size;
        while remaining > 0 {
            if buffer.is_empty() {
                let mut chunk = vec![0u8; 32 * 1024];
                let read = tokio::time::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut chunk))
                    .await
                    .context("masquerade upstream body timed out")?
                    .context("read masquerade upstream chunk data")?;
                ensure!(read > 0, "masquerade upstream closed inside chunk data");
                buffer.extend_from_slice(&chunk[..read]);
            }
            let take = remaining.min(buffer.len());
            *total_sent += take as u64;
            ensure!(
                *total_sent <= MAX_PROXY_RESPONSE_LEN,
                "masquerade proxy response exceeds {MAX_PROXY_RESPONSE_LEN} bytes"
            );
            stream
                .send_data(Bytes::copy_from_slice(&buffer[..take]))
                .await
                .context("send masquerade proxy body")?;
            buffer.drain(..take);
            remaining -= take;
        }
        // Trailing CRLF after chunk data.
        while buffer.len() < 2 {
            let mut chunk = [0u8; 4096];
            let read = tokio::time::timeout(UPSTREAM_TIMEOUT, upstream.read(&mut chunk))
                .await
                .context("masquerade upstream body timed out")?
                .context("read masquerade chunk trailer")?;
            ensure!(read > 0, "masquerade upstream closed after chunk data");
            buffer.extend_from_slice(&chunk[..read]);
        }
        ensure!(
            &buffer[..2] == b"\r\n",
            "invalid masquerade chunk terminator"
        );
        buffer.drain(..2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_panel_and_singbox_shapes() -> Result<()> {
        assert_eq!(parse_masquerade_value(&Value::Null)?, None);
        assert_eq!(parse_masquerade_value(&json!({}))?, None);
        assert_eq!(
            parse_masquerade_value(&json!({"type": "proxy", "url": "https://example.com"}))?,
            Some(MasqueradeConfig::Proxy {
                url: "https://example.com".into(),
                rewrite_host: false
            })
        );
        assert_eq!(
            parse_masquerade_value(&json!("https://example.com/site"))?,
            Some(MasqueradeConfig::Proxy {
                url: "https://example.com/site".into(),
                rewrite_host: false
            })
        );
        assert_eq!(
            parse_masquerade_value(&json!("file:///var/www"))?,
            Some(MasqueradeConfig::File {
                directory: PathBuf::from("/var/www")
            })
        );
        assert_eq!(
            parse_masquerade_value(&json!({
                "type": "string",
                "status_code": 404,
                "headers": {"x-a": "1", "x-b": ["2", "3"]},
                "content": "nope"
            }))?,
            Some(MasqueradeConfig::String {
                status_code: 404,
                headers: vec![
                    ("x-a".into(), "1".into()),
                    ("x-b".into(), "2".into()),
                    ("x-b".into(), "3".into()),
                ],
                content: "nope".into()
            })
        );
        Ok(())
    }

    #[test]
    fn parse_rejects_malformed_explicitly() {
        assert!(parse_masquerade_value(&json!({"type": "bogus"})).is_err());
        assert!(parse_masquerade_value(&json!({"url": "https://example.com"})).is_err());
        assert!(parse_masquerade_value(&json!({"type": "proxy"})).is_err());
        assert!(parse_masquerade_value(&json!({"type": "proxy", "url": "ftp://x"})).is_err());
        assert!(
            parse_masquerade_value(&json!({"type": "proxy", "url": "https://x", "extra": 1}))
                .is_err()
        );
        assert!(
            parse_masquerade_value(&json!({"type": "string", "content": "x", "status_code": 99}))
                .is_err()
        );
        assert!(
            parse_masquerade_value(
                &json!({"type": "string", "content": "x", "headers": {"bad\r\nname": "v"}})
            )
            .is_err()
        );
        assert!(parse_masquerade_value(&json!("gopher://x")).is_err());
        assert!(
            parse_masquerade_value(
                &json!({"type": "string", "content": "x", "headers": {"content-length": "5"}})
            )
            .is_err()
        );
        assert!(parse_masquerade_value(&json!(42)).is_err());
    }

    #[test]
    fn proxy_url_joining_matches_reverse_proxy() -> Result<()> {
        let url = parse_proxy_url("https://example.com/base?token=1")?;
        assert_eq!(url.request_target("/a/b?x=2"), "/base/a/b?token=1&x=2");
        assert_eq!(url.request_target("/"), "/base/?token=1");
        let root = parse_proxy_url("http://127.0.0.1:8080")?;
        assert_eq!(root.request_target("/x"), "/x");
        assert_eq!(root.authority(), "127.0.0.1:8080");
        Ok(())
    }

    #[test]
    fn file_resolution_blocks_escape() -> Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("index.html"), "home")?;
        std::fs::create_dir(dir.path().join("sub"))?;
        std::fs::write(dir.path().join("sub/page.txt"), "page")?;
        assert!(resolve_file_path(dir.path(), "/").is_some());
        assert!(resolve_file_path(dir.path(), "/sub/page.txt").is_some());
        assert!(resolve_file_path(dir.path(), "/../secret").is_none());
        assert!(resolve_file_path(dir.path(), "/sub/../../secret").is_none());
        assert!(resolve_file_path(dir.path(), "/missing.txt").is_none());
        assert!(
            resolve_file_path(dir.path(), "/sub").is_none(),
            "no listing, no index"
        );
        Ok(())
    }
    #[test]
    fn limiter_caps_concurrent_tasks_without_queueing() {
        let limiter = MasqueradeLimiter::with_limits(2, 100);
        let first = limiter.try_acquire_task().expect("first slot");
        let _second = limiter.try_acquire_task().expect("second slot");
        assert!(
            limiter.try_acquire_task().is_none(),
            "third concurrent masquerade task must be refused, not queued"
        );
        drop(first);
        assert!(limiter.try_acquire_task().is_some(), "slot freed on drop");
    }

    #[test]
    fn limiter_shares_one_aggregate_body_budget() {
        // Two probers buffering bodies draw from the same pool:
        // 60 + 40 fills a 100-byte budget, one more byte fails
        // even though each request is under its own cap.
        let limiter = MasqueradeLimiter::with_limits(32, 100);
        let mut first = limiter.body_reservation();
        first.reserve(60).expect("first body");
        let mut second = limiter.body_reservation();
        second.reserve(40).expect("second body");
        assert!(second.reserve(1).is_err());
        drop(first);
        let mut third = limiter.body_reservation();
        third.reserve(60).expect("budget freed on drop");
        // A single chunk larger than the whole budget is refused
        // and reserves nothing.
        let mut fourth = limiter.body_reservation();
        assert!(fourth.reserve(101).is_err());
        assert_eq!(fourth.reserved_bytes(), 0);
    }

    #[test]
    fn limiter_one_byte_chunks_do_not_amplify_reservation() {
        // Regression: per-chunk semaphore permits in a Vec let
        // 1-byte DATA chunks amplify a bounded body into an
        // unbounded permit list. The reservation is one counter:
        // a million 1-byte chunks reserve exactly a million
        // bytes of accounting, nothing per chunk.
        let limiter = MasqueradeLimiter::with_limits(32, MAX_AGGREGATE_MASQUERADE_BODY_LEN);
        let mut reservation = limiter.body_reservation();
        let mut body_len = 0usize;
        for _ in 0..1_000_000 {
            reservation.reserve(1).expect("within aggregate budget");
            body_len += 1;
        }
        assert_eq!(reservation.reserved_bytes(), 1_000_000);
        assert_eq!(limiter.body_budget_used(), 1_000_000);
        assert_eq!(body_len, 1_000_000);
        drop(reservation);
        assert_eq!(limiter.body_budget_used(), 0, "all bytes freed on drop");
    }

    #[test]
    fn hysteria_headers_are_never_forwarded() {
        // Hysteria-Auth carries the bare node password; it must
        // not reach the masquerade upstream's logs.
        assert!(!should_forward_request_header("Hysteria-Auth"));
        assert!(!should_forward_request_header("hysteria-padding"));
        assert!(!should_forward_request_header("HYSTERIA-CC-RX"));
        assert!(!should_forward_request_header("host"));
        assert!(!should_forward_request_header("connection"));
        assert!(should_forward_request_header("user-agent"));
        assert!(should_forward_request_header("accept"));
    }

    #[test]
    fn proxy_url_fragment_stripped_and_controls_rejected() -> Result<()> {
        let parsed = parse_proxy_url("https://example.com/site#frag")?;
        assert_eq!(parsed.path_prefix, "/site");
        assert!(parse_proxy_url("https://example.com/a b").is_err());
        assert!(parse_proxy_url("https://example.com/\r\nx").is_err());
        Ok(())
    }

    #[test]
    fn header_names_must_be_tokens() {
        assert!(validate_header("x-custom", "1").is_ok());
        assert!(validate_header(":status", "200").is_err());
        assert!(validate_header("bad name", "1").is_err());
        assert!(validate_header("x-a", "a\r\nb").is_err());
    }

    #[test]
    fn string_content_is_capped() {
        let content = "x".repeat(MAX_STRING_CONTENT_LEN + 1);
        assert!(parse_masquerade_value(&json!({"type": "string", "content": content})).is_err());
    }
}
