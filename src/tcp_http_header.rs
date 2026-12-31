//! TCP + HTTP header camouflage (Xray `tcpSettings.header` with
//! `type: "http"`, the panel's `network: "tcp"` +
//! `network_settings.header` shape).
//!
//! Wire shape: the client opens with a fake HTTP request head
//! (`GET / HTTP/1.1\r\nHost: ...\r\n\r\n`), the server answers with
//! a fake HTTP response head (`HTTP/1.1 200 OK\r\n...\r\n`), and
//! the protocol stream (VLESS/VMess/Trojan) then runs raw over the
//! same connection. This is the classic V2Ray/Xray header
//! authenticator, not HTTPUpgrade and not the sing-box `http`
//! (HTTP/2) transport.
//!
//! Server validation is path-only, matching Xray: the request
//! target's path must be one of the configured paths; method and
//! Host are not validated (an empty configured header map keeps
//! free-flow Host usage working, as xbnode relies on). The
//! camouflage heads are transport framing and are never counted
//! as billed payload.

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// Bound on exchanging the camouflage heads so a stalled peer
/// cannot pin the connection task (the head read itself is also
/// size-bounded by `read_http_head`).
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const MAX_PATHS: usize = 64;
const MAX_HEADERS: usize = 64;
const MAX_HEADER_VALUES: usize = 16;
const MAX_FIELD_LEN: usize = 4096;

#[derive(Clone, Eq, PartialEq)]
pub struct TcpHttpHeaderOptions {
    pub request_version: String,
    pub request_method: String,
    pub request_paths: Vec<String>,
    pub request_headers: Vec<(String, Vec<String>)>,
    pub response_version: String,
    pub response_status: u16,
    pub response_reason: String,
    pub response_headers: Vec<(String, Vec<String>)>,
}
impl std::fmt::Debug for TcpHttpHeaderOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("TcpHttpHeaderOptions")
            .finish_non_exhaustive()
    }
}

impl Default for TcpHttpHeaderOptions {
    fn default() -> Self {
        Self {
            request_version: "1.1".to_string(),
            request_method: "GET".to_string(),
            request_paths: vec!["/".to_string()],
            request_headers: Vec::new(),
            response_version: "1.1".to_string(),
            response_status: 200,
            response_reason: "OK".to_string(),
            response_headers: Vec::new(),
        }
    }
}

impl TcpHttpHeaderOptions {
    /// Parse the Xray/panel header object
    /// `{type, request: {version, method, path, headers},
    ///   response: {version, status, reason, headers}}`.
    /// `type: "none"` (or an empty object) means no camouflage and
    /// returns `Ok(None)`; any other type is an explicit error
    /// rather than a silent bare-TCP downgrade. Unknown fields are
    /// rejected so a panel field is never silently dropped.
    pub fn parse_xray_header(value: &Value) -> Result<Option<Self>> {
        let Some(object) = value.as_object() else {
            ensure!(
                value.is_null(),
                "tcpSettings.header must be an object, got {value}"
            );
            return Ok(None);
        };
        if object.is_empty() {
            return Ok(None);
        }
        for field in object.keys() {
            ensure!(
                matches!(field.as_str(), "type" | "request" | "response"),
                "tcpSettings.header has unsupported field {field:?}"
            );
        }
        // audit16 L04: header:{type:123} must not read as none.
        if let Some(kind_value) = object.get("type")
            && !kind_value.is_null()
            && !kind_value.is_string()
        {
            bail!("tcpSettings.header.type must be a string, got {kind_value}");
        }
        let kind = object
            .get("type")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if kind.is_empty() || kind.eq_ignore_ascii_case("none") {
            let has_section = |key: &str| {
                object.get(key).is_some_and(|value| {
                    !value.is_null() && !value.as_object().is_some_and(|o| o.is_empty())
                })
            };
            ensure!(
                !has_section("request") && !has_section("response"),
                "tcpSettings.header type {kind:?} must not carry request/response sections"
            );
            return Ok(None);
        }
        ensure!(
            kind.eq_ignore_ascii_case("http"),
            "tcpSettings.header type {kind:?} is not supported; Aerion implements \"http\" header camouflage only"
        );
        let mut options = Self::default();
        if let Some(request) = object.get("request").filter(|v| !v.is_null()) {
            let request = request
                .as_object()
                .context("tcpSettings.header.request must be an object")?;
            for field in request.keys() {
                ensure!(
                    matches!(field.as_str(), "version" | "method" | "path" | "headers"),
                    "tcpSettings.header.request has unsupported field {field:?}"
                );
            }
            if let Some(version) = optional_text(request.get("version"), "request.version")? {
                options.request_version = version;
            }
            if let Some(method) = optional_text(request.get("method"), "request.method")? {
                options.request_method = method;
            }
            if let Some(path) = request.get("path") {
                options.request_paths = text_list(path, "request.path")?;
            }
            if let Some(headers) = request.get("headers") {
                options.request_headers = header_list(headers, "request.headers")?;
            }
        }
        if let Some(response) = object.get("response").filter(|v| !v.is_null()) {
            let response = response
                .as_object()
                .context("tcpSettings.header.response must be an object")?;
            for field in response.keys() {
                ensure!(
                    matches!(field.as_str(), "version" | "status" | "reason" | "headers"),
                    "tcpSettings.header.response has unsupported field {field:?}"
                );
            }
            if let Some(version) = optional_text(response.get("version"), "response.version")? {
                options.response_version = version;
            }
            if let Some(status) = response.get("status") {
                options.response_status = parse_status(status)?;
            }
            if let Some(reason) = optional_text(response.get("reason"), "response.reason")? {
                options.response_reason = reason;
            }
            if let Some(headers) = response.get("headers") {
                options.response_headers = header_list(headers, "response.headers")?;
            }
        }
        options.validate()?;
        Ok(Some(options))
    }

    pub fn validate(&self) -> Result<()> {
        validate_version(&self.request_version, "request.version")?;
        validate_version(&self.response_version, "response.version")?;
        ensure!(
            !self.request_method.is_empty()
                && self.request_method.len() <= 32
                && self.request_method.bytes().all(is_token_byte),
            "tcpSettings.header.request.method {:?} is not a valid HTTP method token",
            self.request_method
        );
        ensure!(
            !self.request_paths.is_empty() && self.request_paths.len() <= MAX_PATHS,
            "tcpSettings.header.request.path must list 1..={MAX_PATHS} paths"
        );
        for path in &self.request_paths {
            ensure!(
                path.starts_with('/')
                    && path.len() <= MAX_FIELD_LEN
                    && !path.bytes().any(|byte| byte <= b' ' || byte == 0x7f),
                "tcpSettings.header.request.path {path:?} must start with '/' and contain no whitespace or controls"
            );
        }
        ensure!(
            (100..=599).contains(&self.response_status),
            "tcpSettings.header.response.status {} is not a valid HTTP status",
            self.response_status
        );
        validate_head_text(&self.response_reason, "response.reason")?;
        validate_headers(&self.request_headers, "request.headers")?;
        validate_headers(&self.response_headers, "response.headers")?;
        Ok(())
    }

    fn request_head(&self, default_host: &str) -> String {
        let mut head = format!(
            "{} {} HTTP/{}\r\n",
            self.request_method,
            self.request_paths
                .first()
                .map(String::as_str)
                .unwrap_or("/"),
            self.request_version
        );
        let has_host = self
            .request_headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("host"));
        if !has_host && !default_host.trim().is_empty() {
            head.push_str(&format!("Host: {}\r\n", default_host.trim()));
        }
        append_headers(&mut head, &self.request_headers);
        head.push_str("\r\n");
        head
    }

    fn response_head(&self) -> String {
        let mut head = format!(
            "HTTP/{} {} {}\r\n",
            self.response_version, self.response_status, self.response_reason
        );
        append_headers(&mut head, &self.response_headers);
        head.push_str("\r\n");
        head
    }
}

fn append_headers(head: &mut String, headers: &[(String, Vec<String>)]) {
    // Configured value lists are alternatives (Xray picks one);
    // send the first deterministically.
    for (name, values) in headers {
        if let Some(value) = values.first() {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
    }
}

/// Client side: send the fake request head, consume the fake
/// response head. The response status is not pinned to the
/// configured value — the server's response section may legitimately
/// differ from the client's copy; only the HTTP shape is checked.
pub async fn client_handshake<S>(
    stream: &mut S,
    options: &TcpHttpHeaderOptions,
    default_host: &str,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    options.validate()?;
    ensure!(
        default_host.len() <= MAX_FIELD_LEN
            && !default_host
                .bytes()
                .any(|byte| byte <= b' ' || byte == 0x7f),
        "TCP HTTP header camouflage default Host {default_host:?} contains whitespace or controls"
    );
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        stream
            .write_all(options.request_head(default_host).as_bytes())
            .await
            .context("write TCP HTTP header camouflage request")?;
        stream
            .flush()
            .await
            .context("flush TCP HTTP header camouflage request")
    })
    .await
    .map_err(|_| anyhow::anyhow!("TCP HTTP header camouflage request timed out"))??;
    let response =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, crate::vless_http::read_http_head(stream))
            .await
            .map_err(|_| anyhow::anyhow!("TCP HTTP header camouflage response timed out"))?
            .context("read TCP HTTP header camouflage response")?;
    let status_line = response.lines().next().unwrap_or_default();
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or_default();
    let code = status_parts.next().unwrap_or_default();
    ensure!(
        matches!(version, "HTTP/1.0" | "HTTP/1.1")
            && code.len() == 3
            && code.bytes().all(|b| b.is_ascii_digit()),
        "TCP HTTP header camouflage server returned a non-HTTP response: {status_line}"
    );
    Ok(())
}

/// Server side: consume the fake request head (path-only check,
/// like Xray) and answer with the fake response head.
pub async fn server_handshake<S>(stream: &mut S, options: &TcpHttpHeaderOptions) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    options.validate()?;
    let request =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, crate::vless_http::read_http_head(stream))
            .await
            .map_err(|_| anyhow::anyhow!("TCP HTTP header camouflage request timed out"))?
            .context("read TCP HTTP header camouflage request")?;
    let request_line = request.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let _method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    ensure!(
        parts.next().is_none(),
        "TCP HTTP header camouflage request line is malformed: {request_line}"
    );
    ensure!(
        version == "HTTP/1.0" || version == "HTTP/1.1",
        "TCP HTTP header camouflage request has invalid HTTP version in line: {request_line}"
    );
    let path = target.split(['?', '#']).next().unwrap_or_default();
    ensure!(
        options
            .request_paths
            .iter()
            .any(|configured| configured == target || configured == path),
        "TCP HTTP header camouflage request path {target} does not match configured paths {:?}",
        options.request_paths
    );
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        stream
            .write_all(options.response_head().as_bytes())
            .await
            .context("write TCP HTTP header camouflage response")?;
        stream
            .flush()
            .await
            .context("flush TCP HTTP header camouflage response")
    })
    .await
    .map_err(|_| anyhow::anyhow!("TCP HTTP header camouflage response timed out"))?
}

fn optional_text(value: Option<&Value>, field: &str) -> Result<Option<String>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            let text = text.trim();
            Ok((!text.is_empty()).then(|| text.to_string()))
        }
        Some(other) => bail!("tcpSettings.header.{field} must be a string, got {other}"),
    }
}

fn text_list(value: &Value, field: &str) -> Result<Vec<String>> {
    match value {
        Value::String(text) => Ok(vec![text.trim().to_string()]),
        Value::Array(items) => {
            let mut list = Vec::new();
            for item in items {
                let text = item
                    .as_str()
                    .with_context(|| format!("tcpSettings.header.{field} entries must be strings"))?
                    .trim();
                if !text.is_empty() {
                    list.push(text.to_string());
                }
            }
            Ok(list)
        }
        other => bail!("tcpSettings.header.{field} must be a string or string array, got {other}"),
    }
}

fn header_list(value: &Value, field: &str) -> Result<Vec<(String, Vec<String>)>> {
    // PHP panels send [] for an empty object.
    if let Value::Array(items) = value {
        ensure!(
            items.is_empty(),
            "tcpSettings.header.{field} must be an object, got a non-empty array"
        );
        return Ok(Vec::new());
    }
    let object = value
        .as_object()
        .with_context(|| format!("tcpSettings.header.{field} must be an object"))?;
    let mut headers = Vec::new();
    for (name, values) in object {
        headers.push((name.clone(), text_list(values, field)?));
    }
    Ok(headers)
}

fn parse_status(value: &Value) -> Result<u16> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .and_then(|status| u16::try_from(status).ok())
            .context("tcpSettings.header.response.status is out of range"),
        Value::String(text) => text
            .trim()
            .parse::<u16>()
            .context("tcpSettings.header.response.status must be a number"),
        other => bail!("tcpSettings.header.response.status must be a number, got {other}"),
    }
}

fn validate_version(version: &str, field: &str) -> Result<()> {
    ensure!(
        version == "1.0" || version == "1.1",
        "tcpSettings.header.{field} {version:?} is not supported; use \"1.0\" or \"1.1\""
    );
    Ok(())
}

fn validate_head_text(text: &str, field: &str) -> Result<()> {
    ensure!(
        text.len() <= MAX_FIELD_LEN && !text.bytes().any(|byte| byte < b' ' || byte == 0x7f),
        "tcpSettings.header.{field} contains control characters or is too long"
    );
    Ok(())
}

fn validate_headers(headers: &[(String, Vec<String>)], field: &str) -> Result<()> {
    ensure!(
        headers.len() <= MAX_HEADERS,
        "tcpSettings.header.{field} lists more than {MAX_HEADERS} headers"
    );
    for (name, values) in headers {
        ensure!(
            !name.is_empty() && name.len() <= 128 && name.bytes().all(is_token_byte),
            "tcpSettings.header.{field} header name {name:?} is not a valid HTTP token"
        );
        ensure!(
            !values.is_empty() && values.len() <= MAX_HEADER_VALUES,
            "tcpSettings.header.{field} header {name:?} must list 1..={MAX_HEADER_VALUES} values"
        );
        for value in values {
            validate_head_text(value, field)?;
        }
    }
    Ok(())
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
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
}

#[cfg(test)]
mod tests;
