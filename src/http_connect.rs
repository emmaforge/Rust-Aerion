use crate::listener::ListenerStopToken;
use crate::protocol::{ProxyTarget, target_name};
use crate::{socket_protect, socks, tls};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use rustls::pki_types::ServerName;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

use crate::utls::UtlsFingerprint;

#[derive(Clone)]
pub struct HttpProxyClientConfig {
    pub listen: SocketAddr,
    pub server_host: String,
    pub server_port: u16,
    pub username: String,
    pub password: String,
    pub tls: bool,
    pub sni: String,
    pub insecure: bool,
    pub ca_cert_paths: Vec<PathBuf>,
    pub ca_certificates: Vec<String>,
    pub disable_system_roots: bool,
    pub pinned_cert_sha256: Vec<String>,
    pub client_fingerprint: Option<UtlsFingerprint>,
    pub extra_headers: Vec<(String, String)>,
}
impl std::fmt::Debug for HttpProxyClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("HttpProxyClientConfig")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HttpConnectInboundConfig {
    pub upstream_socks: SocketAddr,
}

trait HttpProxyIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> HttpProxyIo for T where T: AsyncRead + AsyncWrite + Unpin + Send {}
type HttpProxyStream = Box<dyn HttpProxyIo>;

struct HttpProxyTunnel {
    stream: HttpProxyStream,
    pending: Vec<u8>,
}

pub async fn run_http_proxy_client(config: HttpProxyClientConfig) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind HTTP proxy SOCKS listener on {}", config.listen))?;
    run_http_proxy_client_listener(listener, config).await
}

pub async fn run_http_proxy_client_listener(
    listener: TcpListener,
    config: HttpProxyClientConfig,
) -> Result<()> {
    tracing::info!("HTTP proxy client listening on socks5://{}", config.listen);
    if let Ok(addr) = listener.local_addr() {
        crate::listener::warn_if_non_loopback_client_listener("HTTP proxy", addr);
    }
    let admission = crate::listener::LocalClientAdmission::new();
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept SOCKS client")?;
        let Some(permit) = admission.try_admit() else {
            continue;
        };
        let config = config.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _permit = permit;
            if let Err(error) = handle_http_proxy_socks(stream, config).await {
                crate::gated_warn!("HTTP proxy SOCKS client {peer} failed: {error:?}");
            }
        });
    }
}

pub async fn run_http_connect_listener(
    listener: TcpListener,
    config: HttpConnectInboundConfig,
) -> Result<()> {
    run_http_connect_listener_until(listener, config, ListenerStopToken::new()).await
}

pub async fn run_http_connect_listener_until(
    listener: TcpListener,
    config: HttpConnectInboundConfig,
    stop: ListenerStopToken,
) -> Result<()> {
    // This inbound has no authentication and its config cannot
    // carry credentials, so it must never be reachable off-host:
    // refuse a non-loopback bind instead of becoming an open
    // proxy. (Admission limiting alone is not authentication.)
    let local_addr = listener.local_addr()?;
    ensure!(
        local_addr.ip().is_loopback(),
        "HTTP CONNECT inbound has no authentication and must bind loopback, not {local_addr}"
    );
    tracing::info!("HTTP CONNECT inbound listening on http://{local_addr}");
    loop {
        let (stream, peer) = tokio::select! {
            accepted = crate::listener::accept_tcp(&listener) => accepted.context("accept HTTP CONNECT client")?,
            _ = stop.stopped() => return Ok(()),
        };
        let Some(admission) = crate::admission::try_admit(peer) else {
            continue;
        };
        crate::client_tasks::spawn_client_task(async move {
            let _admission = admission;
            if let Err(error) = handle_http_connect(stream, config.upstream_socks).await {
                crate::gated_warn!("HTTP CONNECT client {peer} failed: {error:?}");
            }
        });
    }
}

async fn handle_http_proxy_socks(
    mut local: TcpStream,
    config: HttpProxyClientConfig,
) -> Result<()> {
    match socks::read_request(&mut local).await? {
        socks::SocksRequest::Connect(target) => {
            let mut tunnel = match open_http_proxy_tunnel(&config, &target).await {
                Ok(tunnel) => tunnel,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut local, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            socks::write_reply(&mut local, socks::REPLY_SUCCEEDED).await?;
            if !tunnel.pending.is_empty() {
                local
                    .write_all(&tunnel.pending)
                    .await
                    .context("write pending HTTP proxy tunnel bytes to SOCKS client")?;
            }
            tracing::debug!("HTTP proxying {}", target_name(&target));
            if let Err(error) = copy_bidirectional(&mut local, &mut tunnel.stream)
                .await
                .context("relay HTTP proxy tunnel")
            {
                if socket_protect::is_connection_reset_error(&error) {
                    socket_protect::reset_tcp_stream(&local);
                }
                return Err(error);
            }
            Ok(())
        }
        socks::SocksRequest::UdpAssociate => {
            let _ = socks::write_reply(&mut local, socks::REPLY_COMMAND_NOT_SUPPORTED).await;
            bail!("HTTP proxy outbound does not support SOCKS UDP ASSOCIATE")
        }
    }
}

async fn open_http_proxy_tunnel(
    config: &HttpProxyClientConfig,
    target: &ProxyTarget,
) -> Result<HttpProxyTunnel> {
    // Handshake bound: a peer that accepts then never speaks
    // must not pin the task/admission permit forever.
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        open_http_proxy_tunnel_inner(config, target),
    )
    .await
    .map_err(|_| anyhow::anyhow!("open_http_proxy_tunnel timed out"))?
}

async fn open_http_proxy_tunnel_inner(
    config: &HttpProxyClientConfig,
    target: &ProxyTarget,
) -> Result<HttpProxyTunnel> {
    let tcp = socket_protect::connect_tcp_host_port(&config.server_host, config.server_port)
        .await
        .with_context(|| {
            format!(
                "connect HTTP proxy server {}:{}",
                config.server_host, config.server_port
            )
        })?;
    if config.tls {
        let mut client_config = Arc::unwrap_or_clone(
            tls::client_config_with_fingerprint_and_custom_root_material_options(
                config.insecure,
                config.client_fingerprint,
                &config.ca_cert_paths,
                &config.ca_certificates,
                config.disable_system_roots,
                &config.pinned_cert_sha256,
            )?,
        );
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_config));
        let server_name = ServerName::try_from(config.sni.clone())
            .with_context(|| format!("invalid HTTP proxy SNI: {}", config.sni))?;
        let stream = connector
            .connect(server_name, tcp)
            .await
            .context("TLS connect to HTTP proxy server")?;
        return http_proxy_connect(Box::new(stream), config, target).await;
    }
    http_proxy_connect(Box::new(tcp), config, target).await
}

async fn http_proxy_connect(
    mut stream: HttpProxyStream,
    config: &HttpProxyClientConfig,
    target: &ProxyTarget,
) -> Result<HttpProxyTunnel> {
    let authority = target_name(target);
    // A custom User-Agent in extra_headers replaces the default
    // (it used to be accepted; rejecting it was a breaking
    // tightening). Other built-ins stay non-duplicable.
    let has_custom_ua = config
        .extra_headers
        .iter()
        .any(|(key, _)| key.eq_ignore_ascii_case("user-agent"));
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{}Proxy-Connection: keep-alive\r\nConnection: keep-alive\r\n",
        if has_custom_ua {
            ""
        } else {
            "User-Agent: Aerion\r\n"
        }
    );
    if !config.username.is_empty() || !config.password.is_empty() {
        let credential = format!("{}:{}", config.username, config.password);
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&BASE64_STANDARD.encode(credential.as_bytes()));
        request.push_str("\r\n");
    }
    let mut seen_extra: Vec<String> = Vec::new();
    for (key, value) in &config.extra_headers {
        // RFC 9110 token charset for field names.
        ensure!(
            !key.is_empty()
                && key.bytes().all(|b| {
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
            "invalid HTTP proxy extra header name"
        );
        ensure!(
            value
                .bytes()
                .all(|b| b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80),
            "invalid HTTP proxy extra header value"
        );
        let lower = key.to_ascii_lowercase();
        ensure!(
            !seen_extra.contains(&lower),
            "HTTP proxy extra header {key} is duplicated"
        );
        seen_extra.push(lower);
        // Headers this request already emits (or framing headers)
        // must not be duplicated via extra_headers: a second
        // Host/Proxy-Authorization is a smuggling shape and
        // which copy a proxy honours is undefined.
        ensure!(
            !matches!(
                key.to_ascii_lowercase().as_str(),
                "host"
                    | "proxy-authorization"
                    | "proxy-connection"
                    | "connection"
                    | "content-length"
                    | "transfer-encoding"
            ),
            "HTTP proxy extra header {key} duplicates a built-in header"
        );
        request.push_str(key);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .context("write HTTP proxy CONNECT request")?;

    let mut response = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        let read = stream
            .read(&mut buffer)
            .await
            .context("read HTTP proxy CONNECT response")?;
        ensure!(read > 0, "HTTP proxy closed before CONNECT response");
        response.extend_from_slice(&buffer[..read]);
        ensure!(
            response.len() <= 16 * 1024,
            "HTTP proxy CONNECT response header is too large"
        );
        let head_end = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|end| (end, end + 4))
            .or_else(|| {
                response
                    .windows(2)
                    .position(|window| window == b"\n\n")
                    .map(|end| (end, end + 2))
            });
        if let Some((end, pending_start)) = head_end {
            ensure!(
                response[..end].iter().all(|b| *b == b'\r'
                    || *b == b'\n'
                    || *b == b'\t'
                    || (0x20..0x7f).contains(b)
                    || *b >= 0x80),
                "HTTP proxy CONNECT response contains control bytes"
            );
            let header = String::from_utf8_lossy(&response[..end]);
            // Header lines must be field-shaped; duplicate
            // Content-Length is a smuggling shape even on CONNECT.
            let mut seen_content_length = false;
            for line in header.lines().skip(1) {
                if line.is_empty() {
                    continue;
                }
                let (name, _) = line
                    .split_once(':')
                    .context("HTTP proxy CONNECT response has malformed header line")?;
                ensure!(
                    !name.is_empty()
                        && !name.ends_with([' ', '\t'])
                        && name.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(
                                    b,
                                    b'-' | b'_'
                                        | b'.'
                                        | b'!'
                                        | b'#'
                                        | b'$'
                                        | b'%'
                                        | b'&'
                                        | b'\''
                                        | b'*'
                                        | b'+'
                                        | b'^'
                                        | b'`'
                                        | b'|'
                                        | b'~'
                                )
                        }),
                    "HTTP proxy CONNECT response has invalid header name"
                );
                if name.eq_ignore_ascii_case("content-length") {
                    ensure!(
                        !seen_content_length,
                        "HTTP proxy CONNECT response duplicates Content-Length"
                    );
                    seen_content_length = true;
                }
            }
            let mut status_parts = header.lines().next().unwrap_or_default().split_whitespace();
            let response_version = status_parts.next().unwrap_or_default();
            ensure!(
                matches!(response_version, "HTTP/1.0" | "HTTP/1.1"),
                "HTTP proxy CONNECT response has invalid version"
            );
            let status = status_parts.next().unwrap_or_default();
            ensure!(
                status.len() == 3 && status.bytes().all(|byte| byte.is_ascii_digit()),
                "HTTP proxy CONNECT response has invalid status"
            );
            // RFC 9110: any 2xx establishes the CONNECT tunnel.
            if !status.starts_with('2') {
                let code_num = status.parse::<u16>().unwrap_or(502);
                let proxy_status = extract_proxy_status_header(&header);
                let socks_code =
                    socks::reply_code_for_http_connect_failure(code_num, proxy_status.as_deref());
                let upstream = SocketAddr::new(IpAddr::from([0, 0, 0, 0]), config.server_port);
                let status_line = header.lines().next().unwrap_or("");
                let err = socks::SocksConnectError {
                    code: socks_code,
                    upstream,
                };
                return Err(anyhow::Error::new(err)
                    .context(format!("HTTP proxy CONNECT failed: {status_line}")));
            }
            return Ok(HttpProxyTunnel {
                stream,
                pending: response[pending_start..].to_vec(),
            });
        }
    }
}

pub async fn handle_http_connect(mut local: TcpStream, upstream_socks: SocketAddr) -> Result<()> {
    let target = match tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        read_connect_target(&mut local),
    )
    .await
    .map_err(|_| anyhow::anyhow!("read HTTP CONNECT request timed out"))
    .and_then(|result| result)
    {
        Ok(target) => target,
        Err(error) => {
            let _ = write_http_response(&mut local, 400, "Bad Request", None).await;
            return Err(error);
        }
    };
    let mut upstream = match socks::connect_tcp(upstream_socks, &target).await {
        Ok(upstream) => upstream,
        Err(error) => {
            let reply_code = socks::reply_code_for_error(&error);
            let (http_code, reason, proxy_err) = socks::http_status_for_reply_code(reply_code);
            let _ = write_http_response(&mut local, http_code, reason, Some(proxy_err)).await;
            return Err(error);
        }
    };
    write_http_response(&mut local, 200, "Connection Established", None).await?;
    tracing::debug!(
        "HTTP CONNECT {} via SOCKS {}",
        target_name(&target),
        upstream_socks
    );
    if let Err(error) = copy_bidirectional(&mut local, &mut upstream)
        .await
        .context("relay HTTP CONNECT tunnel")
    {
        if socket_protect::is_connection_reset_error(&error) {
            socket_protect::reset_tcp_stream(&local);
            socket_protect::reset_tcp_stream(&upstream);
        }
        return Err(error);
    }
    Ok(())
}

async fn read_connect_target(stream: &mut TcpStream) -> Result<ProxyTarget> {
    let mut request = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream
            .read_exact(&mut byte)
            .await
            .context("read HTTP CONNECT request")?;
        request.push(byte[0]);
        ensure!(
            request.len() <= 16 * 1024,
            "HTTP CONNECT request header is too large"
        );
        if request.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    // Strict CRLF framing: bare LF / stray CR / control bytes
    // are request-smuggling shapes, not valid CONNECT heads.
    for (index, byte) in request.iter().enumerate() {
        ensure!(
            *byte == b'\r' || *byte == b'\n' || *byte == b'\t' || (0x20..0x7f).contains(byte),
            "HTTP CONNECT request contains control bytes"
        );
        if *byte == b'\n' {
            ensure!(
                index > 0 && request[index - 1] == b'\r',
                "HTTP CONNECT request uses bare LF line endings"
            );
        }
        if *byte == b'\r' {
            ensure!(
                request.get(index + 1) == Some(&b'\n'),
                "HTTP CONNECT request uses stray CR"
            );
        }
    }
    let request = std::str::from_utf8(&request).context("decode HTTP CONNECT request")?;
    for line in request.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        ensure!(
            !line.starts_with([' ', '\t']) && line.contains(':'),
            "malformed HTTP CONNECT header line"
        );
    }
    let first_line = request
        .lines()
        .next()
        .context("HTTP CONNECT request is empty")?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next().context("HTTP CONNECT method is missing")?;
    let authority = parts.next().context("HTTP CONNECT authority is missing")?;
    let version = parts.next().context("HTTP CONNECT version is missing")?;
    ensure!(
        parts.next().is_none(),
        "HTTP CONNECT request line has trailing fields"
    );
    // HTTP methods are case-sensitive; "connect" is a
    // different (unknown) method, not CONNECT.
    ensure!(method == "CONNECT", "HTTP request method is not CONNECT");
    ensure!(
        matches!(version, "HTTP/1.0" | "HTTP/1.1"),
        "unsupported HTTP CONNECT version {version}"
    );
    parse_connect_authority(authority)
}

fn parse_connect_authority(authority: &str) -> Result<ProxyTarget> {
    let authority = authority.trim();
    ensure!(!authority.is_empty(), "HTTP CONNECT authority is empty");
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .with_context(|| format!("invalid bracketed CONNECT authority {authority}"))?;
        let port = tail
            .strip_prefix(':')
            .with_context(|| format!("CONNECT authority is missing port: {authority}"))?;
        (host, port)
    } else {
        let (host, port) = authority
            .rsplit_once(':')
            .with_context(|| format!("CONNECT authority must be host:port: {authority}"))?;
        if host.contains(':') {
            bail!("IPv6 CONNECT authority must use [addr]:port form: {authority}");
        }
        (host, port)
    };
    ensure!(!host.trim().is_empty(), "CONNECT authority host is empty");
    ensure!(
        !authority.contains('@'),
        "CONNECT authority must not contain userinfo"
    );
    ensure!(
        !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
        "CONNECT authority port must be decimal digits: {authority}"
    );
    let port = port
        .parse::<u16>()
        .with_context(|| format!("parse CONNECT authority port: {authority}"))?;
    ensure!(port != 0, "CONNECT authority port must not be 0");
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ProxyTarget::Ip(SocketAddr::new(ip, port)));
    }
    ensure!(
        !authority.starts_with('['),
        "bracketed CONNECT authority must be an IP literal: {authority}"
    );
    let target = ProxyTarget::Domain(host.to_string(), port);
    target.validate()?;
    Ok(target)
}

fn extract_proxy_status_header(header_block: &str) -> Option<String> {
    for line in header_block.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("proxy-status")
        {
            return Some(value.trim().to_string());
        }
    }
    None
}

async fn write_http_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    proxy_error: Option<&str>,
) -> Result<()> {
    let payload = match proxy_error {
        Some(err) => {
            format!("HTTP/1.1 {code} {reason}\r\nProxy-Status: aerion; error={err}\r\n\r\n")
        }
        None => format!("HTTP/1.1 {code} {reason}\r\n\r\n"),
    };
    stream
        .write_all(payload.as_bytes())
        .await
        .context("write HTTP CONNECT response")
}

#[cfg(test)]
mod tests;
