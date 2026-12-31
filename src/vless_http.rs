use crate::vless_transport::VlessTransportConfig;
use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_HTTP_HEAD: usize = 16 * 1024;

pub async fn client_upgrade<S>(
    stream: &mut S,
    transport: &VlessTransportConfig,
    default_host: &str,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_upgrade_request(stream, transport, default_host, &[]).await?;
    let response = read_http_head(stream).await?;
    ensure_status_101(&response, "VLESS HTTPUpgrade")?;
    ensure_upgrade_headers(&response, "websocket")?;
    Ok(())
}

pub async fn server_upgrade<S>(stream: &mut S, transport: &VlessTransportConfig) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = read_http_head(stream).await?;
    ensure_request_path(&request, &transport.path)?;
    ensure_upgrade_headers(&request, "websocket")?;
    stream
        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        .await
        .context("write VLESS HTTPUpgrade response")?;
    stream.flush().await.context("flush VLESS HTTPUpgrade")
}

/// Exact 101 status check (a prefix match would accept 1010).
pub fn ensure_status_101(head: &str, label: &str) -> Result<()> {
    let line = head.lines().next().unwrap_or_default();
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default();
    ensure!(
        (version == "HTTP/1.1" || version == "HTTP/1.0") && status == "101",
        "{label} server returned non-101 response: {line}"
    );
    Ok(())
}

/// Reject CR/LF/control/space in values spliced into a request
/// head (path, host, header names/values from panel config).
pub fn validate_head_value(label: &str, value: &str) -> Result<()> {
    ensure!(
        !value.is_empty() && value.bytes().all(|byte| byte > 0x20 && byte != 0x7f),
        "invalid {label} for HTTP upgrade head"
    );
    Ok(())
}

/// RFC 9110 `token`: the only legal header-name / method
/// shape. Anything else (space before the colon, VT/FF or
/// other controls glued to a name, Unicode whitespace) is
/// a parser-differential / smuggling shape, not a name a
/// strict peer would recognise as the same header.
pub(crate) fn is_http_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

pub fn validate_header(label: &str, key: &str, value: &str) -> Result<()> {
    ensure!(is_http_token(key), "invalid {label} header name");
    ensure!(
        value.bytes().all(|byte| byte >= 0x20 && byte != 0x7f),
        "invalid {label} header value"
    );
    Ok(())
}

pub async fn write_upgrade_request<S>(
    stream: &mut S,
    transport: &VlessTransportConfig,
    default_host: &str,
    extra_headers: &[(&str, String)],
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let host = transport.request_host(default_host);
    validate_head_value("path", &transport.path)?;
    validate_head_value("host", &host)?;
    for (key, value) in &transport.headers {
        validate_header("transport", key, value)?;
    }
    for (key, value) in extra_headers {
        validate_header("extra", key, value)?;
    }
    // Built-in singleton headers must not be duplicated via
    // transport/extra headers (smuggling ambiguity). Host in
    // transport.headers is the documented override and is
    // skipped below; Host in extra_headers is a duplicate.
    // extra_headers are the caller's built-in headers
    // themselves (e.g. Sec-WebSocket-Key/Version from the WS
    // client); only transport headers must not duplicate them
    // or the Connection/Upgrade singletons emitted above.
    for (key, _) in &transport.headers {
        let lower = key.to_ascii_lowercase();
        ensure!(
            !matches!(lower.as_str(), "connection" | "upgrade")
                && !lower.starts_with("sec-websocket-"),
            "HTTP upgrade header {key} duplicates a built-in header"
        );
    }
    for (key, _) in extra_headers {
        ensure!(
            !transport
                .headers
                .iter()
                .any(|(existing, _)| existing.eq_ignore_ascii_case(key)),
            "HTTP upgrade header {key} duplicates a transport header"
        );
    }
    for (key, _) in extra_headers {
        ensure!(
            !key.eq_ignore_ascii_case("host"),
            "HTTP upgrade extra header Host duplicates the built-in header"
        );
    }
    let mut request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
        transport.path, host
    );
    for (key, value) in &transport.headers {
        if !key.eq_ignore_ascii_case("host") {
            request.push_str(key);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
    }
    for (key, value) in extra_headers {
        request.push_str(key);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .context("write VLESS HTTP upgrade request")?;
    stream.flush().await.context("flush VLESS HTTP upgrade")
}

/// Strict HTTP/1.1 head shape, shared by the upgrade head
/// reader and the XHTTP head parser (audit33 M33-3-1):
/// CRLF line endings only (no bare LF / stray CR), no
/// control bytes (VT/FF/NUL/DEL included; HTAB and
/// obs-text >= 0x80 stay legal in values), exactly one
/// terminating blank line, and header lines of the form
/// `token: value` -- no obs-fold (leading SP/HTAB), no
/// space before the colon, no non-token header names.
/// Framing validation on the parsed header set cannot see
/// these wire shapes: a lenient trim here would recognise
/// a Content-Length / Transfer-Encoding that a strict
/// front-end ignored (or vice versa), which is the CDN
/// keep-alive desync primitive. Legitimate clients and
/// CDNs never emit any of these shapes.
pub(crate) fn validate_strict_head_shape(head: &str) -> Result<()> {
    ensure!(
        head.ends_with("\r\n\r\n"),
        "HTTP head does not end with a CRLF blank line"
    );
    ensure!(
        !head[..head.len() - 4].contains("\r\n\r\n"),
        "HTTP head contains an early blank line"
    );
    for (index, byte) in head.bytes().enumerate() {
        ensure!(
            byte == b'\r'
                || byte == b'\n'
                || byte == b'\t'
                || (0x20..0x7f).contains(&byte)
                || byte >= 0x80,
            "HTTP head contains control bytes"
        );
        if byte == b'\n' {
            ensure!(
                index > 0 && head.as_bytes()[index - 1] == b'\r',
                "HTTP head uses bare LF"
            );
        }
        if byte == b'\r' {
            ensure!(
                head.as_bytes().get(index + 1) == Some(&b'\n'),
                "HTTP head uses stray CR"
            );
        }
    }
    for line in head.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        ensure!(
            !line.starts_with([' ', '\t']),
            "HTTP head uses obsolete line folding"
        );
        let (name, _) = line
            .split_once(':')
            .context("HTTP head has malformed header line")?;
        ensure!(
            !name.ends_with([' ', '\t']),
            "HTTP head has space before header colon"
        );
        validate_header("head", name, "")?;
    }
    Ok(())
}

pub async fn read_http_head<S>(stream: &mut S) -> Result<String>
where
    S: AsyncRead + Unpin,
{
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream
            .read_exact(&mut byte)
            .await
            .context("read HTTP upgrade header")?;
        head.push(byte[0]);
        ensure!(
            head.len() <= MAX_HTTP_HEAD,
            "HTTP upgrade header exceeds {MAX_HTTP_HEAD} bytes"
        );
        if head.ends_with(b"\r\n\r\n") {
            let head = String::from_utf8(head).context("decode HTTP upgrade header")?;
            validate_strict_head_shape(&head)?;
            return Ok(head);
        }
    }
}

/// Like header_value but None when the header appears more
/// than once: for security-relevant singleton headers
/// (Upgrade, Sec-WebSocket-*) a duplicate is ambiguous —
/// different parsers pick different copies.
pub fn header_value_unique<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    let mut found = None;
    for line in head.lines().skip(1) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case(name) {
            if found.is_some() {
                return None;
            }
            found = Some(value.trim());
        }
    }
    found
}

pub fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case(name) {
            Some(value.trim())
        } else {
            None
        }
    })
}

pub fn ensure_request_path(head: &str, expected_path: &str) -> Result<()> {
    let line = head
        .lines()
        .next()
        .context("HTTP upgrade request is empty")?;
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    ensure!(
        matches!(version, "HTTP/1.0" | "HTTP/1.1") && parts.next().is_none(),
        "unsupported HTTP upgrade request line version {version}"
    );
    if method != "GET" {
        bail!("unsupported HTTP upgrade method {method}");
    }
    // A query string (e.g. WS early-data `?ed=`) is not part of
    // the configured path unless the config itself carries one.
    // Compare after normalization (dot segments, unreserved
    // percent-decoding, duplicate slashes) so `/a/../ws`,
    // `//ws` and `/%77s` cannot bypass or spuriously fail.
    let path_matches = if expected_path.contains('?') {
        let (expected_base, expected_query) = expected_path.split_once('?').unwrap();
        let (base, query) = path.split_once('?').unwrap_or((path, ""));
        normalize_path(base) == normalize_path(expected_base) && query == expected_query
    } else {
        normalize_path(path.split('?').next().unwrap_or_default()) == normalize_path(expected_path)
    };
    ensure!(
        path_matches,
        "unexpected HTTP upgrade path {path}, expected {expected_path}"
    );
    Ok(())
}

pub fn ensure_upgrade_headers(head: &str, expected_upgrade: &str) -> Result<()> {
    let upgrade = header_value_unique(head, "Upgrade")
        .context("HTTP upgrade missing/duplicate Upgrade header")?;
    ensure!(
        upgrade.eq_ignore_ascii_case(expected_upgrade),
        "unexpected HTTP Upgrade {upgrade}, expected {expected_upgrade}"
    );
    let connection = header_value_unique(head, "Connection")
        .context("HTTP upgrade missing/duplicate Connection header")?;
    ensure!(
        connection
            .split(',')
            .any(|value| value.trim().eq_ignore_ascii_case("upgrade")),
        "HTTP Connection header does not include Upgrade"
    );
    Ok(())
}

fn normalize_path(path: &str) -> String {
    let mut segments: Vec<String> = Vec::new();
    for segment in path.split('/') {
        // Decode percent-encoded unreserved bytes only.
        let mut decoded = String::new();
        let bytes = segment.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                && let Ok(byte) = u8::from_str_radix(hex, 16)
                && (byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
            {
                decoded.push(byte as char);
                i += 3;
            } else {
                decoded.push(bytes[i] as char);
                i += 1;
            }
        }
        match decoded.as_str() {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(decoded),
        }
    }
    format!("/{}", segments.join("/"))
}
