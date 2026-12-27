use crate::core::{CoreSession, CoreUser, ProxyCore};
use crate::protocol::{ProxyTarget, target_name};
use crate::quic::{self, QuicCongestion};
use crate::{socket_protect, socks, tls, uot};
use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, Bytes};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

const NAIVE_PADDING_COUNT: usize = 8;
const NAIVE_MAX_CHUNK: usize = u16::MAX as usize;
const NAIVE_H2_ALPN: &[u8] = b"h2";
const NAIVE_H3_ALPN: &[u8] = b"h3";
const NAIVE_HTTP11_ALPN: &[u8] = b"http/1.1";
const NAIVE_QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Explicit QUIC flow-control windows, matching Hy2/TUIC: the
/// stream window sizes the per-CONNECT bandwidth-delay product,
/// the connection window bounds what one peer can pin across
/// all 1024 streams. Leaving quinn's implicit defaults here
/// made the exposure depend on the quinn version.
const NAIVE_STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
const NAIVE_CONN_RECEIVE_WINDOW: u32 = 20 * 1024 * 1024;
/// Bounded ordered uplink queue for one UOT stream's UDP
/// association. Overflow drops the newest packet (UDP
/// semantics; dropped packets are never billed because
/// recording happens in the sender task). The byte budget
/// bounds queued memory: 256 packets alone could pin
/// 256 x 64 KiB.
const NAIVE_UOT_UPLINK_QUEUE: usize = 256;
const NAIVE_UOT_UPLINK_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// Destinations remembered for reply-source filtering in
/// associate mode; oldest evicted first.
const MAX_NAIVE_UOT_DESTINATIONS: usize = 256;
/// After the client half-closes a UOT stream, replies are
/// still drained for this long after the last one (bounded by
/// the cap), instead of being discarded with the request EOF.
const NAIVE_UOT_EOF_DRAIN_GRACE: Duration = Duration::from_secs(5);
const NAIVE_UOT_EOF_DRAIN_CAP: Duration = Duration::from_secs(60);

pub fn default_naive_quic_congestion_control() -> String {
    "bbr".to_string()
}

#[derive(Clone, Debug)]
pub struct NaiveClientConfig {
    pub listen: SocketAddr,
    pub server_host: String,
    pub server_port: u16,
    pub username: String,
    pub password: String,
    pub sni: String,
    pub insecure: bool,
    pub ca_cert_paths: Vec<PathBuf>,
    pub ca_certificates: Vec<String>,
    pub disable_system_roots: bool,
    pub pinned_cert_sha256: Vec<String>,
    pub extra_headers: Vec<(String, String)>,
    pub udp_over_tcp: bool,
    pub quic: bool,
    pub quic_congestion_control: String,
}

#[derive(Clone, Debug)]
pub struct NaiveServerConfig {
    pub listen: SocketAddr,
    pub username: String,
    pub password: String,
    pub users: Vec<String>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub certificates: Vec<String>,
    pub key: Option<String>,
    pub udp_over_tcp: bool,
    pub tcp: bool,
    pub quic: bool,
    pub quic_congestion_control: String,
}

#[derive(Clone)]
struct NaiveServerRuntime {
    credentials: Arc<Vec<String>>,
    core: ProxyCore,
    tls_config: Arc<rustls::ServerConfig>,
    udp_over_tcp: bool,
}

#[derive(Default)]
struct NaiveReadState {
    read_padding: usize,
    read_remaining: usize,
    padding_remaining: usize,
}

#[derive(Default)]
struct NaiveWriteState {
    write_padding: usize,
}

enum NaiveTunnel {
    Http1 {
        stream: tokio_rustls::client::TlsStream<TcpStream>,
        pending: Vec<u8>,
        padding_enabled: bool,
    },
    Http2 {
        send: h2::SendStream<Bytes>,
        recv: h2::RecvStream,
        driver: JoinSet<()>,
    },
    Http3 {
        send: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
        recv: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
        endpoint: quinn::Endpoint,
        connection: quinn::Connection,
        driver: JoinSet<()>,
        sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    },
}

pub async fn run_naive_client(config: NaiveClientConfig) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind Naive SOCKS listener on {}", config.listen))?;
    run_naive_client_listener(listener, config).await
}

pub async fn run_naive_client_listener(
    listener: TcpListener,
    config: NaiveClientConfig,
) -> Result<()> {
    run_naive_client_listener_with_core(listener, config, None).await
}

pub async fn run_naive_client_listener_with_core(
    listener: TcpListener,
    config: NaiveClientConfig,
    core: Option<ProxyCore>,
) -> Result<()> {
    tracing::info!("Naive client listening on socks5://{}", config.listen);
    loop {
        let (stream, peer) = listener
            .accept()
            .await
            .context("accept Naive SOCKS client")?;
        let config = config.clone();
        let core = core.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_naive_socks_client(stream, config, core, peer).await {
                tracing::warn!("Naive SOCKS client {peer} failed: {error:?}");
            }
        });
    }
}

pub async fn run_naive_server(config: NaiveServerConfig) -> Result<()> {
    let credentials = naive_credentials(&config.username, &config.password, &config.users);
    let core = ProxyCore::new(
        credentials
            .iter()
            .map(|credential| CoreUser::password(credential, credential))
            .collect(),
    )?;
    run_naive_server_with_core(config, core).await
}

pub async fn run_naive_server_with_core(config: NaiveServerConfig, core: ProxyCore) -> Result<()> {
    ensure!(
        config.tcp || config.quic,
        "Naive server config disables both TCP and QUIC listeners"
    );
    let runtime = NaiveServerRuntime::from_config(&config, core)?;
    if !config.tcp {
        return run_naive_h3_server(config, runtime).await;
    }
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind Naive HTTPS listener on {}", config.listen))?;
    tracing::info!("Naive HTTPS server listening on {}", listener.local_addr()?);
    let mut quic_task = tokio::task::JoinSet::new();
    if config.quic {
        let runtime = runtime.clone();
        let config = config.clone();
        quic_task.spawn(run_naive_h3_server(config, runtime));
    }
    let acceptor = tokio_rustls::TlsAcceptor::from(runtime.tls_config.clone());
    loop {
        let (stream, peer) = tokio::select! {
            accepted = crate::listener::accept_tcp(&listener) => accepted.context("accept Naive TCP client")?,
            result = quic_task.join_next(), if !quic_task.is_empty() => {
                return result.context("Naive QUIC task missing")?.context("Naive QUIC task panicked")?;
            }
        };
        let Some(admission) = crate::admission::try_admit(peer) else {
            continue;
        };
        let runtime = runtime.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let _admission = admission;
            if let Err(error) = handle_naive_server_tcp(stream, peer, acceptor, runtime).await {
                tracing::warn!("Naive TCP client {peer} failed: {error:?}");
            }
        });
    }
}

impl NaiveServerRuntime {
    fn from_config(config: &NaiveServerConfig, core: ProxyCore) -> Result<Self> {
        let credentials = naive_credentials(&config.username, &config.password, &config.users);
        // Fail closed: with no configured credentials every CONNECT was
        // served unauthenticated, i.e. an open proxy. A Naive server must
        // always have at least one credential to check against.
        ensure!(
            !credentials.is_empty(),
            "Naive server has no configured credentials; refusing to run as an open proxy"
        );
        let mut tls_config = Arc::unwrap_or_clone(tls::server_config_from_material(
            tls::present_path(&config.cert_path),
            tls::present_path(&config.key_path),
            &config.certificates,
            config.key.as_deref(),
            "Naive server TLS",
        )?);
        tls_config.alpn_protocols = vec![NAIVE_H2_ALPN.to_vec(), NAIVE_HTTP11_ALPN.to_vec()];
        Ok(Self {
            credentials: Arc::new(credentials),
            core,
            tls_config: Arc::new(tls_config),
            udp_over_tcp: config.udp_over_tcp,
        })
    }
}

async fn handle_naive_server_tcp(
    stream: TcpStream,
    peer: SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    runtime: NaiveServerRuntime,
) -> Result<()> {
    // Bounded handshakes throughout: a slow-loris peer must not
    // pin the connection (and its admission permit) indefinitely.
    let tls = tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| anyhow::anyhow!("accept Naive TLS timed out"))?
        .context("accept Naive TLS")?;
    if tls.get_ref().1.alpn_protocol() == Some(NAIVE_H2_ALPN) {
        return handle_naive_h2_connection(tls, peer, runtime).await;
    }
    handle_naive_http1_connection(tls, peer, runtime).await
}

async fn handle_naive_http1_connection(
    mut tls: tokio_rustls::server::TlsStream<TcpStream>,
    peer: SocketAddr,
    runtime: NaiveServerRuntime,
) -> Result<()> {
    let (target, authorization, pending, client_padding) = tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        read_naive_http1_connect(&mut tls),
    )
    .await
    .map_err(|_| anyhow::anyhow!("read Naive HTTP/1.1 CONNECT timed out"))??;
    let Some(credential) = naive_auth_credential(authorization.as_deref(), &runtime.credentials)
    else {
        tls.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"naive\"\r\n\r\n")
            .await
            .context("write Naive HTTP/1.1 auth failure")?;
        return Ok(());
    };
    let session = Some(naive_core_session(&runtime, &credential, peer).await?);
    let padding_enabled = client_padding;
    let mut response = String::from("HTTP/1.1 200 Connection Established\r\n");
    if padding_enabled {
        response.push_str("Padding: ");
        response.push_str(&naive_response_padding_header()?);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    if uot::is_magic_target(&target) {
        if !runtime.udp_over_tcp {
            let msg =
                b"HTTP/1.1 403 Forbidden\r\nProxy-Status: aerion; error=connection_refused\r\n\r\n";
            let _ = tls.write_all(msg).await;
            bail!("Naive HTTP/1.1 UDP-over-TCP is disabled by server config");
        }
        tls.write_all(response.as_bytes())
            .await
            .context("write Naive HTTP/1.1 UOT response")?;
        let cancellation = session.clone().unwrap_or_else(CoreSession::disabled);
        return tokio::select! {
            _ = cancellation.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
            result = relay_naive_http1_uot(tls, pending, target, session, padding_enabled) => result,
        };
    }
    let remote = match crate::server_routing::dial_tcp_routed_core(
        &runtime.core,
        Some(peer),
        &target,
        &pending,
    )
    .await
    {
        Ok(remote) => remote,
        Err(error) => {
            let code = socks::reply_code_for_error(&error);
            let (http_code, reason, proxy_err) = socks::http_status_for_reply_code(code);
            let reply = format!(
                "HTTP/1.1 {http_code} {reason}\r\nProxy-Status: aerion; error={proxy_err}\r\n\r\n"
            );
            let _ = tls.write_all(reply.as_bytes()).await;
            return Err(error);
        }
    };
    tls.write_all(response.as_bytes())
        .await
        .context("write Naive HTTP/1.1 CONNECT response")?;
    tracing::debug!("Naive serving HTTP/1.1 {}", target_name(&target));
    relay_naive_http1_server_tcp(tls, pending, remote, session, padding_enabled).await
}

async fn handle_naive_h2_connection(
    tls: tokio_rustls::server::TlsStream<TcpStream>,
    peer: SocketAddr,
    runtime: NaiveServerRuntime,
) -> Result<()> {
    // Explicit stream/header bounds instead of h2 defaults
    // (unbounded concurrent streams): 1024 matches the QUIC
    // paths' stream cap, and the 1 MiB header list bound
    // matches the HTTP/3 field-section budget. Each accepted
    // stream spawns a task, so the stream cap is also the
    // per-connection task cap.
    let mut h2_builder = h2::server::Builder::new();
    h2_builder.max_concurrent_streams(1024);
    h2_builder.max_header_list_size(crate::quic::H3_HEADERS_BUDGET_BYTES as u32);
    let mut h2 = tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, h2_builder.handshake(tls))
        .await
        .map_err(|_| anyhow::anyhow!("initialize Naive HTTP/2 server timed out"))?
        .context("initialize Naive HTTP/2 server")?;
    // Idle reaper: a connection with no active streams (never
    // authenticated, or finished) must not pin its admission
    // permit forever. The sleep restarts on every loop iteration
    // and only runs while no stream is active, so long-lived
    // streams are never cut; clients reopen idle connections.
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            request = h2.accept() => {
                let Some(request) = request else { break };
                let (request, respond) = request.context("accept Naive HTTP/2 request")?;
                let runtime = runtime.clone();
                tasks.spawn(async move {
                    if let Err(error) =
                        handle_naive_h2_request(request, respond, peer, runtime).await
                    {
                        tracing::warn!("Naive HTTP/2 stream failed: {error:?}");
                    }
                });
            }
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = result {
                    tracing::warn!("Naive HTTP/2 stream task failed: {error:?}");
                }
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(120)), if tasks.is_empty() => {
                tracing::debug!("closing idle Naive HTTP/2 connection");
                break;
            }
        }
    }
    Ok(())
}

async fn handle_naive_h2_request(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    peer: SocketAddr,
    runtime: NaiveServerRuntime,
) -> Result<()> {
    let (parts, recv) = request.into_parts();
    let target = naive_request_target(&parts.method, &parts.uri)?;
    let Some(credential) = naive_auth_credential(
        parts
            .headers
            .get(http::header::PROXY_AUTHORIZATION)
            .and_then(|value| value.to_str().ok()),
        &runtime.credentials,
    ) else {
        send_h2_status(&mut respond, 407, None)?;
        return Ok(());
    };
    let session = Some(naive_core_session(&runtime, &credential, peer).await?);
    let remote = match connect_naive_target(&runtime, peer, &target).await {
        Ok(remote) => remote,
        Err(error) => {
            let (status, proxy_err) = if uot::is_magic_target(&target) {
                (403, Some("connection_refused"))
            } else {
                let code = socks::reply_code_for_error(&error);
                let (st, _, pe) = socks::http_status_for_reply_code(code);
                (st, Some(pe))
            };
            send_h2_status(&mut respond, status, proxy_err)?;
            return Err(error);
        }
    };
    let response = http::Response::builder()
        .status(http::StatusCode::OK)
        .body(())
        .context("build Naive HTTP/2 CONNECT response")?;
    let send = respond
        .send_response(response, false)
        .context("send Naive HTTP/2 CONNECT response")?;
    match remote {
        Some(remote) => {
            tracing::debug!("Naive serving HTTP/2 {}", target_name(&target));
            relay_naive_http2_server_tcp(send, recv, remote, session).await
        }
        None => {
            let cancellation = session.clone().unwrap_or_else(CoreSession::disabled);
            tokio::select! {
                _ = cancellation.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
                result = relay_naive_http2_uot(send, recv, target, session) => result,
            }
        }
    }
}

async fn run_naive_h3_server(config: NaiveServerConfig, runtime: NaiveServerRuntime) -> Result<()> {
    let endpoint = build_naive_server_endpoint(&config)?;
    tracing::info!(
        "Naive HTTP/3 server listening on {}",
        endpoint.local_addr()?
    );
    while let Some(connecting) = endpoint.accept().await {
        let Some(admission) = crate::admission::try_admit(connecting.remote_address()) else {
            connecting.refuse();
            continue;
        };
        let runtime = runtime.clone();
        tokio::spawn(async move {
            let _admission = admission;
            match connecting.await {
                Ok(connection) => {
                    if let Err(error) = handle_naive_h3_connection(connection, runtime).await {
                        tracing::warn!("Naive HTTP/3 connection failed: {error:?}");
                    }
                }
                Err(error) => tracing::warn!("Naive HTTP/3 handshake failed: {error:?}"),
            }
        });
    }
    Ok(())
}

async fn handle_naive_h3_connection(
    connection: quinn::Connection,
    runtime: NaiveServerRuntime,
) -> Result<()> {
    let peer = connection.remote_address();
    // 1 MiB field-section bound (the h3 default is VarInt::MAX)
    // plus the pre-decode HEADERS byte budget on bidi receive
    // halves: max_field_section_size is only checked after h3
    // has buffered the whole HEADERS frame, so the wrapper in
    // crate::quic bounds accumulation before decode.
    let mut h3_builder = h3::server::builder();
    h3_builder.max_field_section_size(crate::quic::H3_HEADERS_BUDGET_BYTES as u64);
    let mut h3 = h3_builder
        .build(crate::quic::BudgetedH3Connection::new(connection))
        .await
        .context("initialize Naive HTTP/3 server")?;
    // Spawn per accepted stream *before* resolving its headers:
    // resolve_request waits for the peer to send them, so doing it
    // in the accept loop lets one header-withholding stream block
    // every later stream on the connection (head-of-line). Each
    // spawned resolve is bounded by HANDSHAKE_TIMEOUT. The idle
    // reaper mirrors the HTTP/2 path: it only runs while no stream
    // task is active, so long-lived streams are never cut, but a
    // connection that never (or no longer) opens a stream does not
    // pin its admission permit forever.
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            accepted = h3.accept() => {
                let Some(resolver) = accepted.context("accept Naive HTTP/3 request")? else {
                    return Ok(());
                };
                let runtime = runtime.clone();
                tasks.spawn(async move {
                    let resolved = tokio::time::timeout(
                        crate::io_util::HANDSHAKE_TIMEOUT,
                        resolver.resolve_request(),
                    )
                    .await;
                    let (request, stream) = match resolved {
                        Ok(Ok(pair)) => pair,
                        Ok(Err(error)) => {
                            tracing::warn!("Naive HTTP/3 resolve failed: {error:?}");
                            return;
                        }
                        Err(_) => {
                            tracing::warn!("Naive HTTP/3 request headers timed out");
                            return;
                        }
                    };
                    if let Err(error) =
                        handle_naive_h3_request(request, stream, peer, runtime).await
                    {
                        tracing::warn!("Naive HTTP/3 stream failed: {error:?}");
                    }
                });
            }
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = result {
                    tracing::warn!("Naive HTTP/3 stream task failed: {error:?}");
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(120)), if tasks.is_empty() => {
                tracing::debug!("closing idle Naive HTTP/3 connection");
                return Ok(());
            }
        }
    }
}

async fn handle_naive_h3_request<S>(
    request: http::Request<()>,
    mut stream: h3::server::RequestStream<S, Bytes>,
    peer: SocketAddr,
    runtime: NaiveServerRuntime,
) -> Result<()>
where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
    S::SendStream: Send + 'static,
    S::RecvStream: Send + 'static,
{
    let target = naive_request_target(request.method(), request.uri())?;
    let Some(credential) = naive_auth_credential(
        request
            .headers()
            .get(http::header::PROXY_AUTHORIZATION)
            .and_then(|value| value.to_str().ok()),
        &runtime.credentials,
    ) else {
        send_h3_status(&mut stream, 407, None).await?;
        return Ok(());
    };
    let session = Some(naive_core_session(&runtime, &credential, peer).await?);
    let remote = match connect_naive_target(&runtime, peer, &target).await {
        Ok(remote) => remote,
        Err(error) => {
            let (status, proxy_err) = if uot::is_magic_target(&target) {
                (403, Some("connection_refused"))
            } else {
                let code = socks::reply_code_for_error(&error);
                let (st, _, pe) = socks::http_status_for_reply_code(code);
                (st, Some(pe))
            };
            send_h3_status(&mut stream, status, proxy_err).await?;
            return Err(error);
        }
    };
    let response = http::Response::builder()
        .status(http::StatusCode::OK)
        .body(())
        .context("build Naive HTTP/3 CONNECT response")?;
    stream
        .send_response(response)
        .await
        .context("send Naive HTTP/3 CONNECT response")?;
    let (send, recv) = stream.split();
    match remote {
        Some(remote) => {
            tracing::debug!("Naive serving HTTP/3 {}", target_name(&target));
            relay_naive_http3_server_tcp(send, recv, remote, session).await
        }
        None => {
            let cancellation = session.clone().unwrap_or_else(CoreSession::disabled);
            tokio::select! {
                _ = cancellation.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
                result = relay_naive_http3_uot(send, recv, target, session) => result,
            }
        }
    }
}

async fn connect_naive_target(
    runtime: &NaiveServerRuntime,
    peer: SocketAddr,
    target: &ProxyTarget,
) -> Result<Option<crate::server_routing::BoxedStream>> {
    if uot::is_magic_target(target) {
        ensure!(
            runtime.udp_over_tcp,
            "Naive UDP-over-TCP is disabled by server config"
        );
        Ok(None)
    } else {
        crate::server_routing::dial_tcp_routed_core(&runtime.core, Some(peer), target, &[])
            .await
            .map(Some)
    }
}

async fn read_naive_http1_connect(
    stream: &mut tokio_rustls::server::TlsStream<TcpStream>,
) -> Result<(ProxyTarget, Option<String>, Vec<u8>, bool)> {
    let mut request = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        let read = stream
            .read(&mut buffer)
            .await
            .context("read Naive HTTP/1.1 CONNECT request")?;
        ensure!(read > 0, "Naive HTTP/1.1 client closed before request");
        request.extend_from_slice(&buffer[..read]);
        ensure!(
            request.len() <= 16 * 1024,
            "Naive HTTP/1.1 request header is too large"
        );
        if let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            let header = String::from_utf8_lossy(&request[..end]);
            let mut lines = header.lines();
            let request_line = lines.next().context("Naive HTTP/1.1 request is empty")?;
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or_default();
            let authority = parts.next().unwrap_or_default();
            ensure!(
                method.eq_ignore_ascii_case("CONNECT"),
                "Naive HTTP/1.1 request is not CONNECT"
            );
            let mut authorization = None;
            let mut padding = false;
            for line in lines {
                if let Some((name, value)) = line.split_once(':') {
                    if name.trim().eq_ignore_ascii_case("proxy-authorization") {
                        authorization = Some(value.trim().to_string());
                    }
                    if name.trim().eq_ignore_ascii_case("padding") {
                        padding = true;
                    }
                }
            }
            return Ok((
                parse_authority(authority)?,
                authorization,
                request[end + 4..].to_vec(),
                padding,
            ));
        }
    }
}

fn naive_request_target(method: &http::Method, uri: &http::Uri) -> Result<ProxyTarget> {
    ensure!(
        *method == http::Method::CONNECT,
        "Naive request is not CONNECT"
    );
    let authority = uri
        .authority()
        .map(http::uri::Authority::as_str)
        .or_else(|| {
            let path = uri.path();
            (!path.is_empty()).then_some(path)
        })
        .context("Naive CONNECT request has no authority")?;
    parse_authority(authority)
}

fn parse_authority(authority: &str) -> Result<ProxyTarget> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .with_context(|| format!("invalid Naive IPv6 authority {authority}"))?;
        let port = port
            .parse::<u16>()
            .with_context(|| format!("invalid Naive authority port {authority}"))?;
        let ip = host
            .parse::<IpAddr>()
            .with_context(|| format!("invalid Naive IPv6 authority {authority}"))?;
        return Ok(ProxyTarget::Ip(SocketAddr::new(ip, port)));
    }
    let (host, port) = authority
        .rsplit_once(':')
        .with_context(|| format!("Naive authority is missing port: {authority}"))?;
    let port = port
        .parse::<u16>()
        .with_context(|| format!("invalid Naive authority port {authority}"))?;
    Ok(host
        .parse::<IpAddr>()
        .map(|ip| ProxyTarget::Ip(SocketAddr::new(ip, port)))
        .unwrap_or_else(|_| ProxyTarget::Domain(host.to_string(), port)))
}

fn naive_credentials(username: &str, password: &str, users: &[String]) -> Vec<String> {
    std::iter::once(format!("{username}:{password}"))
        .chain(users.iter().cloned())
        .map(|credential| credential.trim().to_string())
        .filter(|credential| !credential.is_empty() && credential != ":")
        .collect()
}

fn naive_auth_credential(header: Option<&str>, credentials: &[String]) -> Option<String> {
    if credentials.is_empty() {
        return None;
    }
    let header = header.map(str::trim)?;
    credentials.iter().find_map(|credential| {
        (header == format!("Basic {}", base64_standard(credential.as_bytes())))
            .then(|| credential.clone())
    })
}

async fn naive_core_session(
    runtime: &NaiveServerRuntime,
    credential: &str,
    peer: SocketAddr,
) -> Result<CoreSession> {
    runtime.core.authenticate_from(credential, peer).await
}

async fn record_naive_upload(session: &Option<CoreSession>, bytes: usize) -> Result<()> {
    if let Some(session) = session {
        session.record_upload(bytes).await?;
    }
    Ok(())
}

async fn record_naive_download(session: &Option<CoreSession>, bytes: usize) -> Result<()> {
    if let Some(session) = session {
        session.record_download(bytes).await?;
    }
    Ok(())
}

fn send_h2_status(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: u16,
    proxy_error: Option<&str>,
) -> Result<()> {
    let mut builder = http::Response::builder().status(status);
    if let Some(err) = proxy_error {
        builder = builder.header("proxy-status", format!("aerion; error={err}"));
    }
    let response = builder
        .body(())
        .with_context(|| format!("build Naive HTTP/2 {status} response"))?;
    let mut send = respond
        .send_response(response, false)
        .with_context(|| format!("send Naive HTTP/2 {status} response"))?;
    send.send_data(Bytes::new(), true)
        .with_context(|| format!("finish Naive HTTP/2 {status} response"))?;
    Ok(())
}

async fn send_h3_status<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
    status: u16,
    proxy_error: Option<&str>,
) -> Result<()>
where
    S: h3::quic::SendStream<Bytes>,
{
    let mut builder = http::Response::builder().status(status);
    if let Some(err) = proxy_error {
        builder = builder.header("proxy-status", format!("aerion; error={err}"));
    }
    let response = builder
        .body(())
        .with_context(|| format!("build Naive HTTP/3 {status} response"))?;
    stream
        .send_response(response)
        .await
        .with_context(|| format!("send Naive HTTP/3 {status} response"))?;
    stream
        .finish()
        .await
        .with_context(|| format!("finish Naive HTTP/3 {status} response"))?;
    Ok(())
}

async fn handle_naive_socks_client(
    mut local: TcpStream,
    config: NaiveClientConfig,
    core: Option<ProxyCore>,
    peer: SocketAddr,
) -> Result<()> {
    let credential = format!("{}:{}", config.username, config.password);
    let session = if let Some(core) = core.as_ref() {
        core.authenticate_from(&credential, peer).await?
    } else {
        CoreSession::disabled()
    };
    match socks::read_request(&mut local).await? {
        socks::SocksRequest::Connect(target) => {
            let tunnel = match open_naive_tunnel(&config, &target).await {
                Ok(tunnel) => tunnel,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut local, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            socks::write_reply(&mut local, socks::REPLY_SUCCEEDED).await?;
            tracing::debug!("Naive proxying {}", target_name(&target));
            relay_naive_tcp(local, tunnel, session).await
        }
        socks::SocksRequest::UdpAssociate => {
            if !config.udp_over_tcp {
                let _ = socks::write_reply(&mut local, socks::REPLY_COMMAND_NOT_SUPPORTED).await;
                bail!("Naive UDP requires udp_over_tcp/uot to be enabled");
            }
            tokio::select! {
                _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
                result = handle_naive_udp_associate(local, config, session.clone()) => result,
            }
        }
    }
}

async fn open_naive_tunnel(
    config: &NaiveClientConfig,
    target: &ProxyTarget,
) -> Result<NaiveTunnel> {
    if config.quic {
        return open_naive_http3_tunnel(config, target).await;
    }
    let tcp =
        socket_protect::connect_tcp_host_port(&config.server_host, config.server_port).await?;
    let server_name = rustls::pki_types::ServerName::try_from(config.sni.clone())
        .with_context(|| format!("invalid Naive TLS server name: {}", config.sni))?;
    let tls = tokio_rustls::TlsConnector::from(naive_tls_config(
        config,
        vec![NAIVE_H2_ALPN.to_vec(), NAIVE_HTTP11_ALPN.to_vec()],
    )?)
    .connect(server_name, tcp)
    .await
    .context("connect Naive HTTPS proxy")?;
    if tls.get_ref().1.alpn_protocol() == Some(NAIVE_H2_ALPN) {
        return open_naive_http2_tunnel(config, target, tls).await;
    }
    open_naive_http1_tunnel(config, target, tls).await
}

fn naive_tls_config(
    config: &NaiveClientConfig,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<rustls::ClientConfig>> {
    let mut tls_config =
        Arc::unwrap_or_clone(tls::client_config_with_custom_root_material_options(
            config.insecure,
            &config.ca_cert_paths,
            &config.ca_certificates,
            config.disable_system_roots,
            &config.pinned_cert_sha256,
        )?);
    tls_config.alpn_protocols = alpn;
    Ok(Arc::new(tls_config))
}

async fn open_naive_http1_tunnel(
    config: &NaiveClientConfig,
    target: &ProxyTarget,
    mut tls: tokio_rustls::client::TlsStream<TcpStream>,
) -> Result<NaiveTunnel> {
    let authority = target_name(target);
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: XBClient\r\nPadding: {}\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\n",
        naive_padding_header()?
    );
    if !config.username.is_empty() || !config.password.is_empty() {
        request.push_str("Proxy-Authorization: Basic ");
        request.push_str(&base64_standard(
            format!("{}:{}", config.username, config.password).as_bytes(),
        ));
        request.push_str("\r\n");
    }
    for (key, value) in &config.extra_headers {
        request.push_str(key);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    tls.write_all(request.as_bytes())
        .await
        .context("write Naive HTTP/1.1 CONNECT request")?;

    let mut response = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        let read = tls
            .read(&mut buffer)
            .await
            .context("read Naive HTTP/1.1 CONNECT response")?;
        ensure!(read > 0, "Naive proxy closed before CONNECT response");
        response.extend_from_slice(&buffer[..read]);
        ensure!(
            response.len() <= 16 * 1024,
            "Naive CONNECT response header is too large"
        );
        if let Some(end) = response.windows(4).position(|window| window == b"\r\n\r\n") {
            let header = String::from_utf8_lossy(&response[..end]);
            let status = header
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or_default();
            if status != "200" {
                let code_num = status.parse::<u16>().unwrap_or(502);
                let proxy_status = header.lines().skip(1).find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("proxy-status")
                        .then(|| v.trim().to_string())
                });
                let socks_code =
                    socks::reply_code_for_http_connect_failure(code_num, proxy_status.as_deref());
                let upstream =
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), config.server_port);
                let status_line = header.lines().next().unwrap_or("");
                let err = socks::SocksConnectError {
                    code: socks_code,
                    upstream,
                };
                return Err(
                    anyhow::Error::new(err).context(format!("Naive CONNECT failed: {status_line}"))
                );
            }
            let pending = response[end + 4..].to_vec();
            return Ok(NaiveTunnel::Http1 {
                stream: tls,
                pending,
                padding_enabled: header_has_padding(&header),
            });
        }
    }
}

async fn open_naive_http2_tunnel(
    config: &NaiveClientConfig,
    target: &ProxyTarget,
    tls: tokio_rustls::client::TlsStream<TcpStream>,
) -> Result<NaiveTunnel> {
    let (mut client, connection) = h2::client::handshake(tls)
        .await
        .context("initialize Naive HTTP/2 client")?;
    let mut driver = JoinSet::new();
    driver.spawn(async move {
        if let Err(error) = connection.await {
            tracing::debug!("Naive HTTP/2 connection exited: {error:?}");
        }
    });
    let request = naive_request_builder(config, target)?
        .body(())
        .context("build Naive HTTP/2 CONNECT request")?;
    let (response, send) = client
        .send_request(request, false)
        .context("send Naive HTTP/2 CONNECT request")?;
    let response = response
        .await
        .context("read Naive HTTP/2 CONNECT response")?;
    if response.status().as_u16() != 200 {
        let proxy_status = response
            .headers()
            .get("proxy-status")
            .and_then(|value| value.to_str().ok());
        let socks_code =
            socks::reply_code_for_http_connect_failure(response.status().as_u16(), proxy_status);
        let upstream = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), config.server_port);
        let status = response.status();
        let err = socks::SocksConnectError {
            code: socks_code,
            upstream,
        };
        return Err(anyhow::Error::new(err)
            .context(format!("Naive HTTP/2 CONNECT failed with HTTP {status}")));
    }
    Ok(NaiveTunnel::Http2 {
        send,
        recv: response.into_body(),
        driver,
    })
}

async fn open_naive_http3_tunnel(
    config: &NaiveClientConfig,
    target: &ProxyTarget,
) -> Result<NaiveTunnel> {
    let remote_addr = resolve_host_addr(&config.server_host, config.server_port).await?;
    let endpoint = build_naive_quic_endpoint(config, remote_addr.is_ipv6())?;
    let connection = endpoint
        .connect(remote_addr, &config.sni)
        .with_context(|| format!("connect Naive HTTP/3 server {remote_addr}"))?
        .await
        .context("complete Naive HTTP/3 QUIC handshake")?;
    let (mut h3_driver, mut sender) =
        h3::client::new(h3_quinn::Connection::new(connection.clone()))
            .await
            .context("initialize Naive HTTP/3 client")?;
    let mut driver = JoinSet::new();
    driver.spawn(async move {
        let error = h3_driver.wait_idle().await;
        tracing::debug!("Naive HTTP/3 client driver exited: {error:?}");
    });
    let request = naive_request_builder(config, target)?
        .body(())
        .context("build Naive HTTP/3 CONNECT request")?;
    let mut stream = sender
        .send_request(request)
        .await
        .context("send Naive HTTP/3 CONNECT request")?;
    let response = stream
        .recv_response()
        .await
        .context("read Naive HTTP/3 CONNECT response")?;
    if response.status().as_u16() != 200 {
        let proxy_status = response
            .headers()
            .get("proxy-status")
            .and_then(|value| value.to_str().ok());
        let socks_code =
            socks::reply_code_for_http_connect_failure(response.status().as_u16(), proxy_status);
        let upstream = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), config.server_port);
        let status = response.status();
        let err = socks::SocksConnectError {
            code: socks_code,
            upstream,
        };
        return Err(anyhow::Error::new(err)
            .context(format!("Naive HTTP/3 CONNECT failed with HTTP {status}")));
    }
    let (send, recv) = stream.split();
    Ok(NaiveTunnel::Http3 {
        send,
        recv,
        endpoint,
        connection,
        driver,
        sender,
    })
}

fn naive_request_builder(
    config: &NaiveClientConfig,
    target: &ProxyTarget,
) -> Result<http::request::Builder> {
    let mut builder = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(target_name(target))
        .header("user-agent", "XBClient")
        .header("padding", naive_padding_header()?);
    if !config.username.is_empty() || !config.password.is_empty() {
        builder = builder.header(
            "proxy-authorization",
            format!(
                "Basic {}",
                base64_standard(format!("{}:{}", config.username, config.password).as_bytes())
            ),
        );
    }
    for (key, value) in &config.extra_headers {
        builder = builder.header(
            http::HeaderName::from_bytes(key.as_bytes())
                .with_context(|| format!("invalid Naive extra header name: {key}"))?,
            http::HeaderValue::from_str(value)
                .with_context(|| format!("invalid Naive extra header value for {key}"))?,
        );
    }
    Ok(builder)
}

async fn resolve_host_addr(host: &str, port: u16) -> Result<SocketAddr> {
    tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("resolve Naive QUIC peer {host}:{port}"))?
        .next()
        .with_context(|| format!("Naive QUIC peer resolved to no addresses: {host}:{port}"))
}

fn build_naive_quic_endpoint(
    config: &NaiveClientConfig,
    bind_ipv6: bool,
) -> Result<quinn::Endpoint> {
    let mut tls = Arc::unwrap_or_clone(tls::client_config_with_custom_root_material_options(
        config.insecure,
        &config.ca_cert_paths,
        &config.ca_certificates,
        config.disable_system_roots,
        &config.pinned_cert_sha256,
    )?);
    tls.alpn_protocols = vec![NAIVE_H3_ALPN.to_vec()];
    let quic_tls =
        QuicClientConfig::try_from(Arc::new(tls)).context("build Naive QUIC TLS client config")?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_tls));
    client_config.transport_config(Arc::new(naive_quic_transport_config(
        &config.quic_congestion_control,
    )?));
    let bind_addr = if bind_ipv6 { "[::]:0" } else { "0.0.0.0:0" }
        .parse()
        .context("build Naive QUIC bind address")?;
    let socket = socket_protect::bind_tunnel_udp_std(bind_addr)?;
    let mut endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .context("bind Naive QUIC endpoint")?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}

fn build_naive_server_endpoint(config: &NaiveServerConfig) -> Result<quinn::Endpoint> {
    let (certs, key) = tls::server_identity(
        tls::present_path(&config.cert_path),
        tls::present_path(&config.key_path),
        &config.certificates,
        config.key.as_deref(),
        "Naive HTTP/3 server TLS",
    )?;
    let mut tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .with_context(|| {
            format!(
                "build Naive HTTP/3 TLS server config with cert {} and key {}",
                config.cert_path.display(),
                config.key_path.display()
            )
        })?;
    tls_config.alpn_protocols = vec![NAIVE_H3_ALPN.to_vec()];
    let crypto =
        QuicServerConfig::try_from(tls_config).context("build Naive QUIC TLS server config")?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server_config.transport_config(Arc::new(naive_quic_transport_config(
        &config.quic_congestion_control,
    )?));
    let socket = socket_protect::bind_tunnel_udp_std(config.listen)?;
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .context("bind Naive HTTP/3 server endpoint")
}

fn naive_quic_transport_config(congestion_control: &str) -> Result<quinn::TransportConfig> {
    let mut transport = quic::transport_config_with_idle_timeout(
        NAIVE_QUIC_IDLE_TIMEOUT,
        "build Naive H3 idle timeout",
    )?;
    quic::apply_congestion_controller(
        &mut transport,
        congestion_control,
        QuicCongestion::Bbr,
        quic::BBR_CUBIC_RENO_CONGESTION_CONTROLS,
        "Naive",
        "quic_congestion_control",
    )?;
    // Explicit stream budget (was quinn's implicit default):
    // CONNECT streams are bidi; uni streams only carry H3
    // control/QPACK, so 64 is generous.
    transport
        .stream_receive_window(quinn::VarInt::from_u32(NAIVE_STREAM_RECEIVE_WINDOW))
        .receive_window(quinn::VarInt::from_u32(NAIVE_CONN_RECEIVE_WINDOW))
        .send_window(u64::from(NAIVE_CONN_RECEIVE_WINDOW))
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(1024))
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(64))
        // Naive carries CONNECT streams only — no QUIC
        // datagrams (no MASQUE/H3-datagram use), so do not
        // advertise a datagram buffer a peer could fill.
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0);
    Ok(transport)
}

async fn relay_naive_http1_server_tcp(
    stream: tokio_rustls::server::TlsStream<TcpStream>,
    mut pending: Vec<u8>,
    remote: crate::server_routing::BoxedStream,
    session: Option<CoreSession>,
    padding_enabled: bool,
) -> Result<()> {
    let (mut inbound_reader, mut inbound_writer) = tokio::io::split(stream);
    let (mut remote_reader, mut remote_writer) = tokio::io::split(remote);
    let cancellation = session.clone().unwrap_or_else(CoreSession::disabled);
    let upload = async {
        let (mut state, _) = naive_states(padding_enabled);
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read =
                read_naive_h1_data(&mut inbound_reader, &mut pending, &mut state, &mut buffer)
                    .await?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
            record_naive_upload(&session, read).await?;
            match &session {
                Some(session) => {
                    crate::relay::write_counted(&mut remote_writer, &buffer[..read], session, true)
                        .await
                        .context("write Naive HTTP/1.1 upstream payload")?;
                }
                None => {
                    remote_writer
                        .write_all(&buffer[..read])
                        .await
                        .context("write Naive HTTP/1.1 upstream payload")?;
                }
            }
        }
    };
    let download = async {
        let (_, mut state) = naive_states(padding_enabled);
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = remote_reader
                .read(&mut buffer)
                .await
                .context("read Naive HTTP/1.1 upstream response")?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
            record_naive_download(&session, read).await?;
            let written =
                write_naive_h1_data(&mut inbound_writer, &mut state, &buffer[..read]).await;
            if written.is_err()
                && let Some(session) = &session
            {
                session.unrecord_download(read);
            }
            written?;
        }
    };
    let result = tokio::select! {
        _ = cancellation.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = upload => result,
        result = download => result,
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = tokio::join!(remote_writer.shutdown(), inbound_writer.shutdown());
    })
    .await;
    result
}

async fn relay_naive_http2_server_tcp(
    mut send: h2::SendStream<Bytes>,
    mut recv: h2::RecvStream,
    remote: crate::server_routing::BoxedStream,
    session: Option<CoreSession>,
) -> Result<()> {
    let (mut remote_reader, mut remote_writer) = tokio::io::split(remote);
    let cancellation = session.clone().unwrap_or_else(CoreSession::disabled);
    let upload = async {
        let mut state = NaiveReadState::default();
        let mut pending = Vec::new();
        let mut flow = recv.flow_control().clone();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read =
                read_naive_h2_data(&mut recv, &mut flow, &mut pending, &mut state, &mut buffer)
                    .await?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
            record_naive_upload(&session, read).await?;
            match &session {
                Some(session) => {
                    crate::relay::write_counted(&mut remote_writer, &buffer[..read], session, true)
                        .await
                        .context("write Naive HTTP/2 upstream payload")?;
                }
                None => {
                    remote_writer
                        .write_all(&buffer[..read])
                        .await
                        .context("write Naive HTTP/2 upstream payload")?;
                }
            }
        }
    };
    let download = async {
        let mut state = NaiveWriteState::default();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = remote_reader
                .read(&mut buffer)
                .await
                .context("read Naive HTTP/2 upstream response")?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
            record_naive_download(&session, read).await?;
            let written = send_naive_h2_data(&mut send, &mut state, &buffer[..read]).await;
            if written.is_err()
                && let Some(session) = &session
            {
                session.unrecord_download(read);
            }
            written?;
        }
    };
    let result = tokio::select! {
        _ = cancellation.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = upload => result,
        result = download => result,
    };
    let _ = send.send_data(Bytes::new(), true);
    let _ = tokio::time::timeout(Duration::from_secs(5), remote_writer.shutdown()).await;
    result
}

async fn relay_naive_http3_server_tcp<S1, S2>(
    mut send: h3::server::RequestStream<S1, Bytes>,
    mut recv: h3::server::RequestStream<S2, Bytes>,
    remote: crate::server_routing::BoxedStream,
    session: Option<CoreSession>,
) -> Result<()>
where
    S1: h3::quic::SendStream<Bytes>,
    S2: h3::quic::RecvStream,
{
    let (mut remote_reader, mut remote_writer) = tokio::io::split(remote);
    let cancellation = session.clone().unwrap_or_else(CoreSession::disabled);
    let upload = async {
        let mut state = NaiveReadState::default();
        let mut pending = Vec::new();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read =
                read_naive_h3_server_data(&mut recv, &mut pending, &mut state, &mut buffer).await?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
            record_naive_upload(&session, read).await?;
            match &session {
                Some(session) => {
                    crate::relay::write_counted(&mut remote_writer, &buffer[..read], session, true)
                        .await
                        .context("write Naive HTTP/3 upstream payload")?;
                }
                None => {
                    remote_writer
                        .write_all(&buffer[..read])
                        .await
                        .context("write Naive HTTP/3 upstream payload")?;
                }
            }
        }
    };
    let download = async {
        let mut state = NaiveWriteState::default();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = remote_reader
                .read(&mut buffer)
                .await
                .context("read Naive HTTP/3 upstream response")?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
            record_naive_download(&session, read).await?;
            let written = send_naive_h3_server_data(&mut send, &mut state, &buffer[..read]).await;
            if written.is_err()
                && let Some(session) = &session
            {
                session.unrecord_download(read);
            }
            written?;
        }
    };
    let result = tokio::select! {
        _ = cancellation.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = upload => result,
        result = download => result,
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = tokio::join!(send.finish(), remote_writer.shutdown());
    })
    .await;
    result
}

async fn relay_naive_http1_uot(
    stream: tokio_rustls::server::TlsStream<TcpStream>,
    pending: Vec<u8>,
    target: ProxyTarget,
    session: Option<CoreSession>,
    padding_enabled: bool,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (mut read_state, _) = naive_states(padding_enabled);
    let mut naive_pending = pending;
    let (request, mut raw_pending) =
        read_uot_request_h1(&mut reader, &mut naive_pending, &mut read_state, &target).await?;
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
    let mut writer_tasks = JoinSet::new();
    writer_tasks.spawn(async move {
        let (_, mut write_state) = naive_states(padding_enabled);
        while let Some(packet) = rx.recv().await {
            write_naive_h1_data(&mut writer, &mut write_state, &packet).await?;
        }
        writer
            .shutdown()
            .await
            .context("shutdown Naive HTTP/1.1 UOT writer")?;
        Ok::<(), anyhow::Error>(())
    });
    let mut association = NaiveUotAssociation::start(&request, tx.clone(), session.clone()).await?;
    let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
    loop {
        while let Some((destination, payload, _connected)) =
            take_uot_stream_packet(&request, &mut raw_pending)?
        {
            association.enqueue(destination, payload);
        }
        let read = tokio::select! {
            result = writer_tasks.join_next() => {
                result.context("Naive UOT writer task disappeared")?.context("join Naive UOT writer")??;
                bail!("Naive UOT writer ended before request EOF");
            }
            result = association.wait_failed() => {
                result?;
                bail!("Naive UOT association ended before request EOF");
            }
            result = read_naive_h1_data(
            &mut reader,
            &mut naive_pending,
            &mut read_state,
            &mut buffer,
        ) => result?,
        };
        if read == 0 {
            association.finish().await;
            drop(tx);
            writer_tasks
                .join_next()
                .await
                .context("Naive UOT writer task disappeared")?
                .context("join Naive HTTP/1.1 UOT writer")??;
            return Ok(());
        }
        raw_pending.extend_from_slice(&buffer[..read]);
    }
}

async fn relay_naive_http2_uot(
    mut send: h2::SendStream<Bytes>,
    mut recv: h2::RecvStream,
    target: ProxyTarget,
    session: Option<CoreSession>,
) -> Result<()> {
    let mut read_state = NaiveReadState::default();
    let mut naive_pending = Vec::new();
    let mut flow = recv.flow_control().clone();
    let (request, mut raw_pending) = read_uot_request_h2(
        &mut recv,
        &mut flow,
        &mut naive_pending,
        &mut read_state,
        &target,
    )
    .await?;
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
    let mut writer_tasks = JoinSet::new();
    writer_tasks.spawn(async move {
        let mut write_state = NaiveWriteState::default();
        while let Some(packet) = rx.recv().await {
            send_naive_h2_data(&mut send, &mut write_state, &packet).await?;
        }
        send.send_data(Bytes::new(), true)
            .context("finish Naive HTTP/2 UOT response")?;
        Ok::<(), anyhow::Error>(())
    });
    let mut association = NaiveUotAssociation::start(&request, tx.clone(), session.clone()).await?;
    let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
    loop {
        while let Some((destination, payload, _connected)) =
            take_uot_stream_packet(&request, &mut raw_pending)?
        {
            association.enqueue(destination, payload);
        }
        let read = tokio::select! {
            result = writer_tasks.join_next() => {
                result.context("Naive UOT writer task disappeared")?.context("join Naive UOT writer")??;
                bail!("Naive UOT writer ended before request EOF");
            }
            result = association.wait_failed() => {
                result?;
                bail!("Naive UOT association ended before request EOF");
            }
            result = read_naive_h2_data(
            &mut recv,
            &mut flow,
            &mut naive_pending,
            &mut read_state,
            &mut buffer,
        ) => result?,
        };
        if read == 0 {
            association.finish().await;
            drop(tx);
            writer_tasks
                .join_next()
                .await
                .context("Naive UOT writer task disappeared")?
                .context("join Naive HTTP/2 UOT writer")??;
            return Ok(());
        }
        raw_pending.extend_from_slice(&buffer[..read]);
    }
}

async fn relay_naive_http3_uot<S1, S2>(
    mut send: h3::server::RequestStream<S1, Bytes>,
    mut recv: h3::server::RequestStream<S2, Bytes>,
    target: ProxyTarget,
    session: Option<CoreSession>,
) -> Result<()>
where
    S1: h3::quic::SendStream<Bytes> + Send + 'static,
    S2: h3::quic::RecvStream,
{
    let mut read_state = NaiveReadState::default();
    let mut naive_pending = Vec::new();
    let (request, mut raw_pending) =
        read_uot_request_h3(&mut recv, &mut naive_pending, &mut read_state, &target).await?;
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
    let mut writer_tasks = JoinSet::new();
    writer_tasks.spawn(async move {
        let mut write_state = NaiveWriteState::default();
        while let Some(packet) = rx.recv().await {
            send_naive_h3_server_data(&mut send, &mut write_state, &packet).await?;
        }
        send.finish()
            .await
            .context("finish Naive HTTP/3 UOT response")?;
        Ok::<(), anyhow::Error>(())
    });
    let mut association = NaiveUotAssociation::start(&request, tx.clone(), session.clone()).await?;
    let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
    loop {
        while let Some((destination, payload, _connected)) =
            take_uot_stream_packet(&request, &mut raw_pending)?
        {
            association.enqueue(destination, payload);
        }
        let read = tokio::select! {
            result = writer_tasks.join_next() => {
                result.context("Naive UOT writer task disappeared")?.context("join Naive UOT writer")??;
                bail!("Naive UOT writer ended before request EOF");
            }
            result = association.wait_failed() => {
                result?;
                bail!("Naive UOT association ended before request EOF");
            }
            result = read_naive_h3_server_data(&mut recv, &mut naive_pending, &mut read_state, &mut buffer) => result?,
        };
        if read == 0 {
            association.finish().await;
            drop(tx);
            writer_tasks
                .join_next()
                .await
                .context("Naive UOT writer task disappeared")?
                .context("join Naive HTTP/3 UOT writer")??;
            return Ok(());
        }
        raw_pending.extend_from_slice(&buffer[..read]);
    }
}

async fn read_uot_request_h1<R>(
    reader: &mut R,
    naive_pending: &mut Vec<u8>,
    read_state: &mut NaiveReadState,
    target: &ProxyTarget,
) -> Result<(uot::UotRequest, Vec<u8>)>
where
    R: AsyncRead + Unpin,
{
    if uot::is_legacy_magic_target(target) {
        return Ok((legacy_uot_request(), Vec::new()));
    }
    let mut raw_pending = Vec::new();
    let mut buffer = vec![0u8; 1024];
    loop {
        if let Some(request) = take_uot_request(&mut raw_pending)? {
            return Ok((request, raw_pending));
        }
        let read = read_naive_h1_data(reader, naive_pending, read_state, &mut buffer).await?;
        ensure!(read > 0, "Naive HTTP/1.1 UOT stream closed before request");
        raw_pending.extend_from_slice(&buffer[..read]);
    }
}

async fn read_uot_request_h2(
    recv: &mut h2::RecvStream,
    flow: &mut h2::FlowControl,
    naive_pending: &mut Vec<u8>,
    read_state: &mut NaiveReadState,
    target: &ProxyTarget,
) -> Result<(uot::UotRequest, Vec<u8>)> {
    if uot::is_legacy_magic_target(target) {
        return Ok((legacy_uot_request(), Vec::new()));
    }
    let mut raw_pending = Vec::new();
    let mut buffer = vec![0u8; 1024];
    loop {
        if let Some(request) = take_uot_request(&mut raw_pending)? {
            return Ok((request, raw_pending));
        }
        let read = read_naive_h2_data(recv, flow, naive_pending, read_state, &mut buffer).await?;
        ensure!(read > 0, "Naive HTTP/2 UOT stream closed before request");
        raw_pending.extend_from_slice(&buffer[..read]);
    }
}

async fn read_uot_request_h3<S>(
    recv: &mut h3::server::RequestStream<S, Bytes>,
    naive_pending: &mut Vec<u8>,
    read_state: &mut NaiveReadState,
    target: &ProxyTarget,
) -> Result<(uot::UotRequest, Vec<u8>)>
where
    S: h3::quic::RecvStream,
{
    if uot::is_legacy_magic_target(target) {
        return Ok((legacy_uot_request(), Vec::new()));
    }
    let mut raw_pending = Vec::new();
    let mut buffer = vec![0u8; 1024];
    loop {
        if let Some(request) = take_uot_request(&mut raw_pending)? {
            return Ok((request, raw_pending));
        }
        let read = read_naive_h3_server_data(recv, naive_pending, read_state, &mut buffer).await?;
        ensure!(read > 0, "Naive HTTP/3 UOT stream closed before request");
        raw_pending.extend_from_slice(&buffer[..read]);
    }
}

fn take_uot_request(pending: &mut Vec<u8>) -> Result<Option<uot::UotRequest>> {
    let Some(length) = uot_request_len(pending)? else {
        return Ok(None);
    };
    if pending.len() < length {
        return Ok(None);
    }
    let request = uot::decode_v2_request(&pending[..length])?;
    pending.drain(..length);
    Ok(Some(request))
}

fn uot_request_len(packet: &[u8]) -> Result<Option<usize>> {
    if packet.len() < 2 {
        return Ok(None);
    }
    let address_offset = 1;
    match packet[address_offset] {
        0x01 => Ok(Some(address_offset + 7)),
        0x04 => Ok(Some(address_offset + 19)),
        0x03 => {
            if packet.len() < address_offset + 2 {
                return Ok(None);
            }
            Ok(Some(
                address_offset + 2 + packet[address_offset + 1] as usize + 2,
            ))
        }
        other => bail!("unsupported Naive UOT request address type: {other}"),
    }
}

fn take_uot_stream_packet(
    request: &uot::UotRequest,
    pending: &mut Vec<u8>,
) -> Result<Option<(ProxyTarget, Vec<u8>, bool)>> {
    if request.is_connect {
        let Some(length) = uot_connect_packet_len(pending)? else {
            return Ok(None);
        };
        if pending.len() < length {
            return Ok(None);
        }
        let payload = uot::decode_connect_packet(&pending[..length])?.to_vec();
        pending.drain(..length);
        return Ok(Some((request.destination.clone(), payload, true)));
    }
    let Some(packet) = take_next_uot_packet(pending)? else {
        return Ok(None);
    };
    let (destination, payload) = uot::decode_associate_packet(&packet)?;
    Ok(Some((destination, payload.to_vec(), false)))
}

fn uot_connect_packet_len(packet: &[u8]) -> Result<Option<usize>> {
    if packet.len() < 2 {
        return Ok(None);
    }
    let payload_len = u16::from_be_bytes([packet[0], packet[1]]) as usize;
    Ok(Some(2 + payload_len))
}

fn legacy_uot_request() -> uot::UotRequest {
    uot::UotRequest {
        is_connect: false,
        destination: ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
    }
}

/// One UDP association for a Naive UOT stream: a single routed
/// socket shared by every packet on the stream, an ordered
/// bounded uplink queue drained by one sender task, and one
/// downlink task forwarding replies to the stream writer.
///
/// This replaces the previous per-packet shape (a fresh socket
/// and task per packet, capped at 64 outstanding): that churned
/// ephemeral source ports, reordered packets through parallel
/// routing/limiter work, dropped every packet past the 64th
/// while replies were still outstanding (each task waited up
/// to 60s for replies), reported the destination as the reply
/// source even when the reply came from elsewhere, and
/// discarded in-flight replies when the client half-closed.
/// The shared-socket shape matches the Shadowsocks/AnyTLS UOT
/// handlers; reply sources are still filtered against the
/// destinations the client actually contacted.
struct NaiveUotAssociation {
    uplink: Option<mpsc::Sender<(ProxyTarget, Vec<u8>)>>,
    queued_bytes: Arc<AtomicUsize>,
    drops: crate::io_util::DropCounter,
    eof: watch::Sender<bool>,
    drain_grace: Duration,
    drain_cap: Duration,
    uplink_handle: Option<JoinHandle<Result<()>>>,
    downlink_handle: Option<JoinHandle<Result<()>>>,
}

impl NaiveUotAssociation {
    async fn start(
        request: &uot::UotRequest,
        tx: mpsc::Sender<Vec<u8>>,
        session: Option<CoreSession>,
    ) -> Result<Self> {
        Self::start_with_drain(
            request,
            tx,
            session,
            NAIVE_UOT_EOF_DRAIN_GRACE,
            NAIVE_UOT_EOF_DRAIN_CAP,
        )
        .await
    }

    async fn start_with_drain(
        request: &uot::UotRequest,
        tx: mpsc::Sender<Vec<u8>>,
        session: Option<CoreSession>,
        drain_grace: Duration,
        drain_cap: Duration,
    ) -> Result<Self> {
        let socket = Arc::new(
            crate::server_routing::RoutedUdpSocket::bind_dual_stack()
                .await
                .context("bind Naive UOT UDP socket")?,
        );
        let destinations: Arc<StdMutex<VecDeque<ProxyTarget>>> =
            Arc::new(StdMutex::new(VecDeque::new()));
        let (uplink, mut uplink_rx) =
            mpsc::channel::<(ProxyTarget, Vec<u8>)>(NAIVE_UOT_UPLINK_QUEUE);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let (eof, eof_rx) = watch::channel(false);

        let uplink_handle = {
            let socket = socket.clone();
            let destinations = destinations.clone();
            let queued_bytes = queued_bytes.clone();
            let session = session.clone();
            let associate = !request.is_connect;
            tokio::spawn(async move {
                let disabled = CoreSession::disabled();
                let effective = session.as_ref().unwrap_or(&disabled);
                while let Some((destination, payload)) = uplink_rx.recv().await {
                    crate::io_util::release_queued_bytes(&queued_bytes, payload.len());
                    if effective.is_cancelled() {
                        bail!("core session cancelled");
                    }
                    if associate {
                        // Record before sending so a fast reply
                        // is not filtered out; the destination
                        // was client-requested either way, and a
                        // routing-blocked packet never reveals
                        // our ephemeral port to it.
                        remember_uot_destination(&destinations, destination.clone());
                    }
                    // One destination's resolve/send failure must
                    // not kill the association for the rest.
                    if let Err(error) = socket
                        .send_routed_counted(effective, &destination, &payload)
                        .await
                    {
                        tracing::debug!(
                            ?error,
                            destination = %target_name(&destination),
                            "send Naive UOT payload failed"
                        );
                    }
                }
                Ok(())
            })
        };

        let downlink_handle = {
            let connect_destination = request.is_connect.then(|| request.destination.clone());
            tokio::spawn(run_naive_uot_downlink(
                socket,
                connect_destination,
                destinations,
                tx,
                session,
                eof_rx,
                drain_grace,
                drain_cap,
            ))
        };

        Ok(Self {
            uplink: Some(uplink),
            queued_bytes,
            drops: crate::io_util::DropCounter::new(),
            eof,
            drain_grace,
            drain_cap,
            uplink_handle: Some(uplink_handle),
            downlink_handle: Some(downlink_handle),
        })
    }

    /// Queue one packet for ordered sending. Overflow (packet
    /// count or byte budget) drops the packet unbilled.
    fn enqueue(&self, destination: ProxyTarget, payload: Vec<u8>) {
        let Some(uplink) = &self.uplink else {
            return;
        };
        if !crate::io_util::try_reserve_queued_bytes(
            &self.queued_bytes,
            payload.len(),
            NAIVE_UOT_UPLINK_QUEUE_BYTES,
        ) {
            self.log_drop();
            return;
        }
        let payload_len = payload.len();
        if uplink.try_send((destination, payload)).is_err() {
            crate::io_util::release_queued_bytes(&self.queued_bytes, payload_len);
            self.log_drop();
        }
    }

    fn log_drop(&self) {
        if let Some(total) = self.drops.record() {
            tracing::debug!(total, "Naive UOT uplink queue full; dropping packets");
        }
    }

    /// Resolves when either association task ends (only errors
    /// and session cancellation end them before stream EOF).
    async fn wait_failed(&mut self) -> Result<()> {
        let Self {
            uplink_handle,
            downlink_handle,
            ..
        } = self;
        tokio::select! {
            result = async {
                match uplink_handle {
                    Some(handle) => handle.await,
                    None => std::future::pending().await,
                }
            } => result.context("join Naive UOT uplink task")?,
            result = async {
                match downlink_handle {
                    Some(handle) => handle.await,
                    None => std::future::pending().await,
                }
            } => result.context("join Naive UOT downlink task")?,
        }
    }

    /// Client half-closed: drain queued uplink packets, then
    /// keep forwarding replies for a bounded grace period
    /// instead of discarding them with the request EOF.
    async fn finish(&mut self) {
        self.uplink = None;
        // Bounded waits: a sender stuck in DNS resolution or a
        // limiter sleep, or a downlink stuck behind a writer
        // whose client stopped reading, must not pin the stream
        // (and its admission permit) past the drain budget.
        if let Some(mut handle) = self.uplink_handle.take()
            && tokio::time::timeout(self.drain_grace, &mut handle)
                .await
                .is_err()
        {
            tracing::debug!("Naive UOT uplink drain timed out at EOF; aborting");
            handle.abort();
        }
        let _ = self.eof.send(true);
        if let Some(mut handle) = self.downlink_handle.take() {
            let budget = self.drain_cap + self.drain_grace;
            match tokio::time::timeout(budget, &mut handle).await {
                Ok(Ok(Ok(()))) => {}
                Ok(Ok(Err(error))) => {
                    tracing::debug!(?error, "Naive UOT downlink ended with error at EOF");
                }
                Ok(Err(error)) => {
                    tracing::debug!(?error, "Naive UOT downlink task failed at EOF");
                }
                Err(_) => {
                    tracing::debug!("Naive UOT downlink drain timed out at EOF; aborting");
                    handle.abort();
                }
            }
        }
    }
}

impl Drop for NaiveUotAssociation {
    fn drop(&mut self) {
        if let Some(handle) = &self.uplink_handle {
            handle.abort();
        }
        if let Some(handle) = &self.downlink_handle {
            handle.abort();
        }
    }
}

/// Remember a contacted destination for reply filtering,
/// refreshing its recency and evicting the oldest beyond the
/// cap.
fn remember_uot_destination(
    destinations: &StdMutex<VecDeque<ProxyTarget>>,
    destination: ProxyTarget,
) {
    let mut destinations = destinations
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(position) = destinations.iter().position(|known| *known == destination) {
        destinations.remove(position);
    }
    destinations.push_back(destination);
    while destinations.len() > MAX_NAIVE_UOT_DESTINATIONS {
        destinations.pop_front();
    }
}

async fn run_naive_uot_downlink(
    socket: Arc<crate::server_routing::RoutedUdpSocket>,
    connect_destination: Option<ProxyTarget>,
    destinations: Arc<StdMutex<VecDeque<ProxyTarget>>>,
    tx: mpsc::Sender<Vec<u8>>,
    session: Option<CoreSession>,
    mut eof: watch::Receiver<bool>,
    drain_grace: Duration,
    drain_cap: Duration,
) -> Result<()> {
    let disabled = CoreSession::disabled();
    let effective = session.as_ref().unwrap_or(&disabled);
    let mut drain_deadline: Option<tokio::time::Instant> = None;
    let mut drain_cap_at = tokio::time::Instant::now();
    loop {
        let received = tokio::select! {
            _ = effective.cancelled() => bail!("core session cancelled"),
            changed = eof.changed(), if drain_deadline.is_none() => {
                // Sender dropped (association torn down) also
                // counts as EOF for draining purposes.
                let _ = changed;
                let now = tokio::time::Instant::now();
                drain_cap_at = now + drain_cap;
                drain_deadline = Some(now + drain_grace);
                continue;
            }
            _ = async {
                match drain_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => return Ok(()),
            received = socket.recv() => received.context("receive Naive UOT response")?,
        };
        let (source, payload) = received;
        let accepted = match &connect_destination {
            Some(destination) => socket.source_matches_expected(destination, &source),
            None => {
                let destinations = destinations
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                destinations
                    .iter()
                    .any(|destination| socket.source_matches_expected(destination, &source))
            }
        };
        if !accepted {
            tracing::debug!(
                source = %target_name(&source),
                "dropping Naive UOT reply from uncontacted source"
            );
            continue;
        }
        // Encode before charging; refund if the writer queue is
        // gone and the packet is never delivered.
        let packet = if connect_destination.is_some() {
            uot::encode_connect_packet(&payload)?
        } else {
            uot::encode_associate_packet(&source, &payload)?
        };
        record_naive_download(&session, payload.len()).await?;
        // The writer queue wait must still observe cancellation
        // and the EOF drain deadline: a client that stopped
        // reading would otherwise pin this task (and `finish`)
        // forever behind a full queue.
        let sent = tokio::select! {
            _ = effective.cancelled() => {
                if let Some(session) = &session {
                    session.unrecord_download(payload.len());
                }
                bail!("core session cancelled");
            }
            _ = async {
                match drain_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(session) = &session {
                    session.unrecord_download(payload.len());
                }
                return Ok(());
            }
            result = tx.send(packet) => result,
        };
        if sent.is_err() {
            if let Some(session) = &session {
                session.unrecord_download(payload.len());
            }
            return Ok(());
        }
        if drain_deadline.is_some() {
            drain_deadline = Some((tokio::time::Instant::now() + drain_grace).min(drain_cap_at));
        }
    }
}

async fn relay_naive_tcp(
    local: TcpStream,
    tunnel: NaiveTunnel,
    session: CoreSession,
) -> Result<()> {
    match tunnel {
        NaiveTunnel::Http1 {
            stream,
            pending,
            padding_enabled,
        } => relay_naive_http1_tcp(local, stream, pending, padding_enabled, session).await,
        NaiveTunnel::Http2 { send, recv, driver } => {
            let result = relay_naive_http2_tcp(local, send, recv, session).await;
            drop(driver);
            result
        }
        NaiveTunnel::Http3 {
            send,
            recv,
            endpoint,
            connection,
            driver,
            sender: _sender,
        } => {
            let _endpoint = endpoint;
            let result = relay_naive_http3_tcp(local, send, recv, session).await;
            connection.close(quinn::VarInt::from_u32(0), b"client closed");
            drop(driver);
            result
        }
    }
}

async fn relay_naive_http1_tcp(
    local: TcpStream,
    stream: tokio_rustls::client::TlsStream<TcpStream>,
    pending: Vec<u8>,
    padding_enabled: bool,
    session: CoreSession,
) -> Result<()> {
    let (mut local_reader, mut local_writer) = local.into_split();
    let (mut remote_reader, mut remote_writer) = tokio::io::split(stream);
    let upload = async {
        let (_, mut state) = naive_states(padding_enabled);
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = local_reader
                .read(&mut buffer)
                .await
                .context("read local Naive TCP payload")?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
            session.record_upload(read).await?;
            write_naive_h1_data(&mut remote_writer, &mut state, &buffer[..read]).await?;
        }
    };
    let download = async {
        let (mut state, _) = naive_states(padding_enabled);
        let mut pending = pending;
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read =
                read_naive_h1_data(&mut remote_reader, &mut pending, &mut state, &mut buffer)
                    .await?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
            session.record_download(read).await?;
            local_writer
                .write_all(&buffer[..read])
                .await
                .context("write local Naive TCP payload")?;
        }
    };
    let result = tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = upload => result,
        result = download => result,
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = tokio::join!(remote_writer.shutdown(), local_writer.shutdown());
    })
    .await;
    result
}

async fn relay_naive_http2_tcp(
    local: TcpStream,
    mut send: h2::SendStream<Bytes>,
    mut recv: h2::RecvStream,
    session: CoreSession,
) -> Result<()> {
    let (mut local_reader, mut local_writer) = local.into_split();
    let upload = async {
        let mut state = NaiveWriteState::default();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = local_reader
                .read(&mut buffer)
                .await
                .context("read local Naive HTTP/2 payload")?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
            session.record_upload(read).await?;
            send_naive_h2_data(&mut send, &mut state, &buffer[..read]).await?;
        }
    };
    let download = async {
        let mut state = NaiveReadState::default();
        let mut pending = Vec::new();
        let mut flow = recv.flow_control().clone();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read =
                read_naive_h2_data(&mut recv, &mut flow, &mut pending, &mut state, &mut buffer)
                    .await?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
            session.record_download(read).await?;
            local_writer
                .write_all(&buffer[..read])
                .await
                .context("write local Naive HTTP/2 payload")?;
        }
    };
    let result = tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = upload => result,
        result = download => result,
    };
    let _ = send.send_data(Bytes::new(), true);
    let _ = tokio::time::timeout(Duration::from_secs(5), local_writer.shutdown()).await;
    result
}

async fn relay_naive_http3_tcp(
    local: TcpStream,
    mut send: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    mut recv: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    session: CoreSession,
) -> Result<()> {
    let (mut local_reader, mut local_writer) = local.into_split();
    let upload = async {
        let mut state = NaiveWriteState::default();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = local_reader
                .read(&mut buffer)
                .await
                .context("read local Naive HTTP/3 payload")?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
            session.record_upload(read).await?;
            send_naive_h3_data(&mut send, &mut state, &buffer[..read]).await?;
        }
    };
    let download = async {
        let mut state = NaiveReadState::default();
        let mut pending = Vec::new();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = read_naive_h3_data(&mut recv, &mut pending, &mut state, &mut buffer).await?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
            session.record_download(read).await?;
            local_writer
                .write_all(&buffer[..read])
                .await
                .context("write local Naive HTTP/3 payload")?;
        }
    };
    let result = tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = upload => result,
        result = download => result,
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = tokio::join!(send.finish(), local_writer.shutdown());
    })
    .await;
    result
}

async fn handle_naive_udp_associate(
    mut control: TcpStream,
    config: NaiveClientConfig,
    session: CoreSession,
) -> Result<()> {
    let bind_ip = match control.local_addr()?.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        ip => ip,
    };
    let udp = Arc::new(
        UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .with_context(|| format!("bind Naive SOCKS UDP associate socket on {bind_ip}:0"))?,
    );
    socks::write_reply_with_bind(&mut control, 0x00, udp.local_addr()?).await?;
    let tunnel = open_naive_tunnel(&config, &uot::magic_target()).await?;
    match tunnel {
        NaiveTunnel::Http1 {
            stream,
            pending,
            padding_enabled,
        } => handle_naive_udp_h1(control, udp, stream, pending, padding_enabled, session).await,
        NaiveTunnel::Http2 { send, recv, driver } => {
            let result = handle_naive_udp_h2(control, udp, send, recv, session).await;
            drop(driver);
            result
        }
        NaiveTunnel::Http3 {
            send,
            recv,
            endpoint,
            connection,
            driver,
            sender: _sender,
        } => {
            let _endpoint = endpoint;
            let result = handle_naive_udp_h3(control, udp, send, recv, session).await;
            connection.close(quinn::VarInt::from_u32(0), b"client closed");
            drop(driver);
            result
        }
    }
}

async fn handle_naive_udp_h1(
    mut control: TcpStream,
    udp: Arc<UdpSocket>,
    stream: tokio_rustls::client::TlsStream<TcpStream>,
    pending: Vec<u8>,
    padding_enabled: bool,
    session: CoreSession,
) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (_, mut write_state) = naive_states(padding_enabled);
    write_naive_h1_data(
        &mut writer,
        &mut write_state,
        &uot::encode_v2_associate_request()?,
    )
    .await?;
    let peer = Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));
    let udp_to_stream = {
        let udp = udp.clone();
        let peer = peer.clone();
        let session = session.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let (read, next_peer) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive Naive SOCKS UDP packet")?;
                *peer.lock().await = Some(next_peer);
                let (target, payload) = uot::parse_socks_udp_packet(&buffer[..read])?;
                session.record_upload(payload.len()).await?;
                let packet = uot::encode_associate_packet(&target, payload)?;
                write_naive_h1_data(&mut writer, &mut write_state, &packet).await?;
            }
        }
    };
    let stream_to_udp = {
        let udp = udp.clone();
        let peer = peer.clone();
        async move {
            let mut naive_pending = pending;
            let mut raw_pending = Vec::new();
            let (mut read_state, _) = naive_states(padding_enabled);
            loop {
                let packet = read_next_uot_packet_h1(
                    &mut reader,
                    &mut naive_pending,
                    &mut read_state,
                    &mut raw_pending,
                )
                .await;
                let Some(packet) = packet? else {
                    return Ok::<(), anyhow::Error>(());
                };
                let (source, payload) = uot::decode_associate_packet(&packet)?;
                session.record_download(payload.len()).await?;
                let response = uot::encode_socks_udp_packet(&source, payload)?;
                let peer = (*peer.lock().await).context("Naive SOCKS UDP peer is not known yet")?;
                udp.send_to(&response, peer)
                    .await
                    .with_context(|| format!("send Naive SOCKS UDP response to {peer}"))?;
            }
        }
    };
    let control_closed = control_closed(&mut control);
    tokio::select! {
        result = udp_to_stream => result,
        result = stream_to_udp => result,
        result = control_closed => result,
    }
}

async fn handle_naive_udp_h2(
    mut control: TcpStream,
    udp: Arc<UdpSocket>,
    mut send: h2::SendStream<Bytes>,
    mut recv: h2::RecvStream,
    session: CoreSession,
) -> Result<()> {
    let mut write_state = NaiveWriteState::default();
    send_naive_h2_data(
        &mut send,
        &mut write_state,
        &uot::encode_v2_associate_request()?,
    )
    .await?;
    let peer = Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));
    let udp_to_stream = {
        let udp = udp.clone();
        let peer = peer.clone();
        let session = session.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let (read, next_peer) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive Naive HTTP/2 SOCKS UDP packet")?;
                *peer.lock().await = Some(next_peer);
                let (target, payload) = uot::parse_socks_udp_packet(&buffer[..read])?;
                session.record_upload(payload.len()).await?;
                let packet = uot::encode_associate_packet(&target, payload)?;
                send_naive_h2_data(&mut send, &mut write_state, &packet).await?;
            }
        }
    };
    let stream_to_udp = {
        let udp = udp.clone();
        let peer = peer.clone();
        async move {
            let mut naive_pending = Vec::new();
            let mut raw_pending = Vec::new();
            let mut read_state = NaiveReadState::default();
            let mut flow = recv.flow_control().clone();
            loop {
                let packet = read_next_uot_packet_h2(
                    &mut recv,
                    &mut flow,
                    &mut naive_pending,
                    &mut read_state,
                    &mut raw_pending,
                )
                .await;
                let Some(packet) = packet? else {
                    return Ok::<(), anyhow::Error>(());
                };
                let (source, payload) = uot::decode_associate_packet(&packet)?;
                session.record_download(payload.len()).await?;
                let response = uot::encode_socks_udp_packet(&source, payload)?;
                let peer =
                    (*peer.lock().await).context("Naive HTTP/2 SOCKS UDP peer is not known yet")?;
                udp.send_to(&response, peer)
                    .await
                    .with_context(|| format!("send Naive HTTP/2 SOCKS UDP response to {peer}"))?;
            }
        }
    };
    let control_closed = control_closed(&mut control);
    tokio::select! {
        result = udp_to_stream => result,
        result = stream_to_udp => result,
        result = control_closed => result,
    }
}

async fn handle_naive_udp_h3(
    mut control: TcpStream,
    udp: Arc<UdpSocket>,
    mut send: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    mut recv: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    session: CoreSession,
) -> Result<()> {
    let mut write_state = NaiveWriteState::default();
    send_naive_h3_data(
        &mut send,
        &mut write_state,
        &uot::encode_v2_associate_request()?,
    )
    .await?;
    let peer = Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));
    let udp_to_stream = {
        let udp = udp.clone();
        let peer = peer.clone();
        let session = session.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let (read, next_peer) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive Naive HTTP/3 SOCKS UDP packet")?;
                *peer.lock().await = Some(next_peer);
                let (target, payload) = uot::parse_socks_udp_packet(&buffer[..read])?;
                session.record_upload(payload.len()).await?;
                let packet = uot::encode_associate_packet(&target, payload)?;
                send_naive_h3_data(&mut send, &mut write_state, &packet).await?;
            }
        }
    };
    let stream_to_udp = {
        let udp = udp.clone();
        let peer = peer.clone();
        async move {
            let mut naive_pending = Vec::new();
            let mut raw_pending = Vec::new();
            let mut read_state = NaiveReadState::default();
            loop {
                let packet = read_next_uot_packet_h3(
                    &mut recv,
                    &mut naive_pending,
                    &mut read_state,
                    &mut raw_pending,
                )
                .await;
                let Some(packet) = packet? else {
                    return Ok::<(), anyhow::Error>(());
                };
                let (source, payload) = uot::decode_associate_packet(&packet)?;
                session.record_download(payload.len()).await?;
                let response = uot::encode_socks_udp_packet(&source, payload)?;
                let peer =
                    (*peer.lock().await).context("Naive HTTP/3 SOCKS UDP peer is not known yet")?;
                udp.send_to(&response, peer)
                    .await
                    .with_context(|| format!("send Naive HTTP/3 SOCKS UDP response to {peer}"))?;
            }
        }
    };
    let control_closed = control_closed(&mut control);
    tokio::select! {
        result = udp_to_stream => result,
        result = stream_to_udp => result,
        result = control_closed => result,
    }
}

async fn control_closed(control: &mut TcpStream) -> Result<()> {
    let mut buffer = [0u8; 1];
    loop {
        if control
            .read(&mut buffer)
            .await
            .context("read Naive SOCKS UDP control connection")?
            == 0
        {
            return Ok(());
        }
    }
}

async fn write_naive_h1_data<W>(
    writer: &mut W,
    state: &mut NaiveWriteState,
    data: &[u8],
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    for chunk in encode_naive_chunks(state, data)? {
        writer
            .write_all(&chunk)
            .await
            .context("write Naive padded data")?;
    }
    writer.flush().await.context("flush Naive padded data")
}

async fn send_naive_h2_data(
    send: &mut h2::SendStream<Bytes>,
    state: &mut NaiveWriteState,
    data: &[u8],
) -> Result<()> {
    for chunk in encode_naive_chunks(state, data)? {
        send.send_data(Bytes::from(chunk), false)
            .context("send Naive HTTP/2 padded data")?;
    }
    Ok(())
}

async fn send_naive_h3_data(
    send: &mut h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    state: &mut NaiveWriteState,
    data: &[u8],
) -> Result<()> {
    for chunk in encode_naive_chunks(state, data)? {
        send.send_data(Bytes::from(chunk))
            .await
            .context("send Naive HTTP/3 padded data")?;
    }
    Ok(())
}

async fn send_naive_h3_server_data<S>(
    send: &mut h3::server::RequestStream<S, Bytes>,
    state: &mut NaiveWriteState,
    data: &[u8],
) -> Result<()>
where
    S: h3::quic::SendStream<Bytes>,
{
    for chunk in encode_naive_chunks(state, data)? {
        send.send_data(Bytes::from(chunk))
            .await
            .context("send Naive HTTP/3 server padded data")?;
    }
    Ok(())
}

fn encode_naive_chunks(state: &mut NaiveWriteState, data: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut chunks = Vec::new();
    for chunk in data.chunks(NAIVE_MAX_CHUNK) {
        if state.write_padding < NAIVE_PADDING_COUNT {
            let padding_size = random_byte()? as usize;
            let mut encoded = Vec::with_capacity(3 + chunk.len() + padding_size);
            encoded.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            encoded.push(padding_size as u8);
            encoded.extend_from_slice(chunk);
            encoded.resize(encoded.len() + padding_size, 0);
            state.write_padding += 1;
            chunks.push(encoded);
        } else {
            chunks.push(chunk.to_vec());
        }
    }
    Ok(chunks)
}

async fn read_naive_h1_data<R>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    state: &mut NaiveReadState,
    buffer: &mut [u8],
) -> Result<usize>
where
    R: AsyncRead + Unpin,
{
    if state.read_remaining > 0 {
        let take = state.read_remaining.min(buffer.len());
        let read = read_raw_h1_some(reader, pending, &mut buffer[..take]).await?;
        state.read_remaining -= read;
        return Ok(read);
    }
    if state.padding_remaining > 0 {
        read_raw_h1_exact(reader, pending, state.padding_remaining).await?;
        state.padding_remaining = 0;
    }
    if state.read_padding < NAIVE_PADDING_COUNT {
        let header = read_raw_h1_exact(reader, pending, 3).await?;
        let data_size = u16::from_be_bytes([header[0], header[1]]) as usize;
        let padding_size = header[2] as usize;
        let take = data_size.min(buffer.len());
        let read = read_raw_h1_some(reader, pending, &mut buffer[..take]).await?;
        state.read_padding += 1;
        state.read_remaining = data_size - read;
        state.padding_remaining = padding_size;
        return Ok(read);
    }
    read_raw_h1_some(reader, pending, buffer).await
}

async fn read_raw_h1_some<R>(
    reader: &mut R,
    pending: &mut Vec<u8>,
    buffer: &mut [u8],
) -> Result<usize>
where
    R: AsyncRead + Unpin,
{
    if !pending.is_empty() {
        let take = pending.len().min(buffer.len());
        buffer[..take].copy_from_slice(&pending[..take]);
        pending.drain(..take);
        return Ok(take);
    }
    reader
        .read(buffer)
        .await
        .context("read Naive HTTP/1.1 data")
}

async fn read_raw_h1_exact<R>(reader: &mut R, pending: &mut Vec<u8>, size: usize) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut output = Vec::with_capacity(size);
    if !pending.is_empty() {
        let take = pending.len().min(size);
        output.extend_from_slice(&pending[..take]);
        pending.drain(..take);
    }
    if output.len() < size {
        let old_len = output.len();
        output.resize(size, 0);
        reader
            .read_exact(&mut output[old_len..])
            .await
            .context("read exact Naive HTTP/1.1 data")?;
    }
    Ok(output)
}

async fn read_naive_h2_data(
    recv: &mut h2::RecvStream,
    flow: &mut h2::FlowControl,
    pending: &mut Vec<u8>,
    state: &mut NaiveReadState,
    buffer: &mut [u8],
) -> Result<usize> {
    if state.read_remaining > 0 {
        let take = state.read_remaining.min(buffer.len());
        let read = read_raw_h2_some(recv, flow, pending, &mut buffer[..take]).await?;
        state.read_remaining -= read;
        return Ok(read);
    }
    if state.padding_remaining > 0 {
        read_raw_h2_exact(recv, flow, pending, state.padding_remaining).await?;
        state.padding_remaining = 0;
    }
    if state.read_padding < NAIVE_PADDING_COUNT {
        let header = read_raw_h2_exact(recv, flow, pending, 3).await?;
        let data_size = u16::from_be_bytes([header[0], header[1]]) as usize;
        let padding_size = header[2] as usize;
        let take = data_size.min(buffer.len());
        let read = read_raw_h2_some(recv, flow, pending, &mut buffer[..take]).await?;
        state.read_padding += 1;
        state.read_remaining = data_size - read;
        state.padding_remaining = padding_size;
        return Ok(read);
    }
    read_raw_h2_some(recv, flow, pending, buffer).await
}

async fn read_raw_h2_some(
    recv: &mut h2::RecvStream,
    flow: &mut h2::FlowControl,
    pending: &mut Vec<u8>,
    buffer: &mut [u8],
) -> Result<usize> {
    if pending.is_empty() && !pull_h2_data(recv, flow, pending).await? {
        return Ok(0);
    }
    let take = pending.len().min(buffer.len());
    buffer[..take].copy_from_slice(&pending[..take]);
    pending.drain(..take);
    Ok(take)
}

async fn read_raw_h2_exact(
    recv: &mut h2::RecvStream,
    flow: &mut h2::FlowControl,
    pending: &mut Vec<u8>,
    size: usize,
) -> Result<Vec<u8>> {
    while pending.len() < size {
        ensure!(
            pull_h2_data(recv, flow, pending).await?,
            "Naive HTTP/2 stream closed early"
        );
    }
    let output = pending[..size].to_vec();
    pending.drain(..size);
    Ok(output)
}

async fn pull_h2_data(
    recv: &mut h2::RecvStream,
    flow: &mut h2::FlowControl,
    pending: &mut Vec<u8>,
) -> Result<bool> {
    let Some(chunk) = recv.data().await else {
        return Ok(false);
    };
    let chunk = chunk.context("read Naive HTTP/2 data")?;
    flow.release_capacity(chunk.len())
        .context("release Naive HTTP/2 receive capacity")?;
    pending.extend_from_slice(&chunk);
    Ok(true)
}

async fn read_naive_h3_data(
    recv: &mut h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    pending: &mut Vec<u8>,
    state: &mut NaiveReadState,
    buffer: &mut [u8],
) -> Result<usize> {
    if state.read_remaining > 0 {
        let take = state.read_remaining.min(buffer.len());
        let read = read_raw_h3_some(recv, pending, &mut buffer[..take]).await?;
        state.read_remaining -= read;
        return Ok(read);
    }
    if state.padding_remaining > 0 {
        read_raw_h3_exact(recv, pending, state.padding_remaining).await?;
        state.padding_remaining = 0;
    }
    if state.read_padding < NAIVE_PADDING_COUNT {
        let header = read_raw_h3_exact(recv, pending, 3).await?;
        let data_size = u16::from_be_bytes([header[0], header[1]]) as usize;
        let padding_size = header[2] as usize;
        let take = data_size.min(buffer.len());
        let read = read_raw_h3_some(recv, pending, &mut buffer[..take]).await?;
        state.read_padding += 1;
        state.read_remaining = data_size - read;
        state.padding_remaining = padding_size;
        return Ok(read);
    }
    read_raw_h3_some(recv, pending, buffer).await
}

async fn read_raw_h3_some(
    recv: &mut h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    pending: &mut Vec<u8>,
    buffer: &mut [u8],
) -> Result<usize> {
    if pending.is_empty() && !pull_h3_data(recv, pending).await? {
        return Ok(0);
    }
    let take = pending.len().min(buffer.len());
    buffer[..take].copy_from_slice(&pending[..take]);
    pending.drain(..take);
    Ok(take)
}

async fn read_raw_h3_exact(
    recv: &mut h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    pending: &mut Vec<u8>,
    size: usize,
) -> Result<Vec<u8>> {
    while pending.len() < size {
        ensure!(
            pull_h3_data(recv, pending).await?,
            "Naive HTTP/3 stream closed early"
        );
    }
    let output = pending[..size].to_vec();
    pending.drain(..size);
    Ok(output)
}

async fn pull_h3_data(
    recv: &mut h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    pending: &mut Vec<u8>,
) -> Result<bool> {
    let Some(mut chunk) = recv.recv_data().await.context("read Naive HTTP/3 data")? else {
        return Ok(false);
    };
    let len = chunk.remaining();
    pending.extend_from_slice(&chunk.copy_to_bytes(len));
    Ok(true)
}

async fn read_naive_h3_server_data<S>(
    recv: &mut h3::server::RequestStream<S, Bytes>,
    pending: &mut Vec<u8>,
    state: &mut NaiveReadState,
    buffer: &mut [u8],
) -> Result<usize>
where
    S: h3::quic::RecvStream,
{
    if state.read_remaining > 0 {
        let take = state.read_remaining.min(buffer.len());
        let read = read_raw_h3_server_some(recv, pending, &mut buffer[..take]).await?;
        state.read_remaining -= read;
        return Ok(read);
    }
    if state.padding_remaining > 0 {
        read_raw_h3_server_exact(recv, pending, state.padding_remaining).await?;
        state.padding_remaining = 0;
    }
    if state.read_padding < NAIVE_PADDING_COUNT {
        let header = read_raw_h3_server_exact(recv, pending, 3).await?;
        let data_size = u16::from_be_bytes([header[0], header[1]]) as usize;
        let padding_size = header[2] as usize;
        let take = data_size.min(buffer.len());
        let read = read_raw_h3_server_some(recv, pending, &mut buffer[..take]).await?;
        state.read_padding += 1;
        state.read_remaining = data_size - read;
        state.padding_remaining = padding_size;
        return Ok(read);
    }
    read_raw_h3_server_some(recv, pending, buffer).await
}

async fn read_raw_h3_server_some<S>(
    recv: &mut h3::server::RequestStream<S, Bytes>,
    pending: &mut Vec<u8>,
    buffer: &mut [u8],
) -> Result<usize>
where
    S: h3::quic::RecvStream,
{
    if pending.is_empty() && !pull_h3_server_data(recv, pending).await? {
        return Ok(0);
    }
    let take = pending.len().min(buffer.len());
    buffer[..take].copy_from_slice(&pending[..take]);
    pending.drain(..take);
    Ok(take)
}

async fn read_raw_h3_server_exact<S>(
    recv: &mut h3::server::RequestStream<S, Bytes>,
    pending: &mut Vec<u8>,
    size: usize,
) -> Result<Vec<u8>>
where
    S: h3::quic::RecvStream,
{
    while pending.len() < size {
        ensure!(
            pull_h3_server_data(recv, pending).await?,
            "Naive HTTP/3 server stream closed early"
        );
    }
    let output = pending[..size].to_vec();
    pending.drain(..size);
    Ok(output)
}

async fn pull_h3_server_data<S>(
    recv: &mut h3::server::RequestStream<S, Bytes>,
    pending: &mut Vec<u8>,
) -> Result<bool>
where
    S: h3::quic::RecvStream,
{
    let Some(mut chunk) = recv
        .recv_data()
        .await
        .context("read Naive HTTP/3 server data")?
    else {
        return Ok(false);
    };
    let len = chunk.remaining();
    pending.extend_from_slice(&chunk.copy_to_bytes(len));
    Ok(true)
}

async fn read_next_uot_packet_h1<R>(
    reader: &mut R,
    naive_pending: &mut Vec<u8>,
    read_state: &mut NaiveReadState,
    raw_pending: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
    loop {
        if let Some(packet) = take_next_uot_packet(raw_pending)? {
            return Ok(Some(packet));
        }
        let read = read_naive_h1_data(reader, naive_pending, read_state, &mut buffer).await?;
        if read == 0 {
            ensure!(
                raw_pending.is_empty(),
                "Naive UOT stream closed with partial packet"
            );
            return Ok(None);
        }
        raw_pending.extend_from_slice(&buffer[..read]);
    }
}

async fn read_next_uot_packet_h2(
    recv: &mut h2::RecvStream,
    flow: &mut h2::FlowControl,
    naive_pending: &mut Vec<u8>,
    read_state: &mut NaiveReadState,
    raw_pending: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>> {
    let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
    loop {
        if let Some(packet) = take_next_uot_packet(raw_pending)? {
            return Ok(Some(packet));
        }
        let read = read_naive_h2_data(recv, flow, naive_pending, read_state, &mut buffer).await?;
        if read == 0 {
            ensure!(
                raw_pending.is_empty(),
                "Naive HTTP/2 UOT stream closed with partial packet"
            );
            return Ok(None);
        }
        raw_pending.extend_from_slice(&buffer[..read]);
    }
}

async fn read_next_uot_packet_h3(
    recv: &mut h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    naive_pending: &mut Vec<u8>,
    read_state: &mut NaiveReadState,
    raw_pending: &mut Vec<u8>,
) -> Result<Option<Vec<u8>>> {
    let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
    loop {
        if let Some(packet) = take_next_uot_packet(raw_pending)? {
            return Ok(Some(packet));
        }
        let read = read_naive_h3_data(recv, naive_pending, read_state, &mut buffer).await?;
        if read == 0 {
            ensure!(
                raw_pending.is_empty(),
                "Naive HTTP/3 UOT stream closed with partial packet"
            );
            return Ok(None);
        }
        raw_pending.extend_from_slice(&buffer[..read]);
    }
}

fn take_next_uot_packet(pending: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
    let Some(length) = uot_packet_len(pending)? else {
        return Ok(None);
    };
    if pending.len() < length {
        return Ok(None);
    }
    let packet = pending[..length].to_vec();
    pending.drain(..length);
    Ok(Some(packet))
}

fn uot_packet_len(packet: &[u8]) -> Result<Option<usize>> {
    if packet.is_empty() {
        return Ok(None);
    }
    let payload_len_offset = match packet[0] {
        0x00 => {
            if packet.len() < 7 {
                return Ok(None);
            }
            7
        }
        0x01 => {
            if packet.len() < 19 {
                return Ok(None);
            }
            19
        }
        0x02 => {
            if packet.len() < 2 {
                return Ok(None);
            }
            let address_len = packet[1] as usize;
            if packet.len() < 2 + address_len + 2 {
                return Ok(None);
            }
            2 + address_len + 2
        }
        other => bail!("unsupported Naive UOT address family: {other}"),
    };
    if packet.len() < payload_len_offset + 2 {
        return Ok(None);
    }
    let payload_len =
        u16::from_be_bytes([packet[payload_len_offset], packet[payload_len_offset + 1]]) as usize;
    Ok(Some(payload_len_offset + 2 + payload_len))
}

fn naive_padding_header() -> Result<String> {
    naive_padding_header_in(16, 16)
}

fn naive_response_padding_header() -> Result<String> {
    naive_padding_header_in(30, 32)
}

fn naive_padding_header_in(min: usize, span: usize) -> Result<String> {
    let symbols = b"!#$()+<>?@[]^`{}";
    let padding_len = min + usize::from(random_byte()? % span as u8);
    let mut output = String::with_capacity(padding_len);
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).context("generate Naive padding header")?;
    for index in 0..16.min(padding_len) {
        output.push(symbols[usize::from(random[index] & 0x0f)] as char);
    }
    for _ in output.len()..padding_len {
        output.push('~');
    }
    Ok(output)
}

fn header_has_padding(header: &str) -> bool {
    header.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("padding"))
    })
}

fn naive_states(enabled: bool) -> (NaiveReadState, NaiveWriteState) {
    if enabled {
        (NaiveReadState::default(), NaiveWriteState::default())
    } else {
        (
            NaiveReadState {
                read_padding: NAIVE_PADDING_COUNT,
                ..Default::default()
            },
            NaiveWriteState {
                write_padding: NAIVE_PADDING_COUNT,
            },
        )
    }
}

fn random_byte() -> Result<u8> {
    let mut value = [0u8; 1];
    getrandom::fill(&mut value).context("generate Naive random byte")?;
    Ok(value[0])
}

fn base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let value = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | chunk[2] as u32;
        output.push(TABLE[((value >> 18) & 0x3f) as usize] as char);
        output.push(TABLE[((value >> 12) & 0x3f) as usize] as char);
        output.push(TABLE[((value >> 6) & 0x3f) as usize] as char);
        output.push(TABLE[(value & 0x3f) as usize] as char);
    }
    let rest = chunks.remainder();
    if rest.len() == 1 {
        let value = (rest[0] as u32) << 16;
        output.push(TABLE[((value >> 18) & 0x3f) as usize] as char);
        output.push(TABLE[((value >> 12) & 0x3f) as usize] as char);
        output.push('=');
        output.push('=');
    } else if rest.len() == 2 {
        let value = ((rest[0] as u32) << 16) | ((rest[1] as u32) << 8);
        output.push(TABLE[((value >> 18) & 0x3f) as usize] as char);
        output.push(TABLE[((value >> 12) & 0x3f) as usize] as char);
        output.push(TABLE[((value >> 6) & 0x3f) as usize] as char);
        output.push('=');
    }
    output
}

#[cfg(test)]
mod tests;
