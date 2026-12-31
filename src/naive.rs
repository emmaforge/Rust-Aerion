use crate::core::{CoreSession, CoreUser, ProxyCore};
use crate::protocol::{ProxyTarget, target_name};
use crate::quic::{self, QuicCongestion};
use crate::{socket_protect, socks, tls, uot};
use anyhow::{Context, Result, bail, ensure};
use bytes::{Buf, Bytes, BytesMut};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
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
/// Exact client spellings kept per canonical destination
/// (audit33 L-1). Routing folds ASCII only, so spellings of
/// one canonical name can hold different decisions; the reply
/// check must see each contacted spelling, not just the
/// canonical form. Bounded so a client spraying case/dot
/// variants of one name cannot grow the table without limit:
/// beyond the cap the oldest spelling is dropped (its replies
/// then fail closed in the socket's canonical check).
const MAX_NAIVE_UOT_SPELLINGS_PER_DESTINATION: usize = 8;
/// After the client half-closes a UOT stream, replies are
/// still drained for this long after the last one (bounded by
/// the cap), instead of being discarded with the request EOF.
const NAIVE_UOT_EOF_DRAIN_GRACE: Duration = Duration::from_secs(5);
/// Bound on reading the UOT v2 request header after CONNECT:
/// an authenticated client that stalls here must not pin the
/// stream (h2 allows 1024 streams per connection) forever.
const NAIVE_UOT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// A UOT request header is at most ~262 bytes; anything beyond
/// this without completing is desync/abuse, not a slow client.
const NAIVE_UOT_REQUEST_MAX_PENDING: usize = 4096;
const NAIVE_UOT_EOF_DRAIN_CAP: Duration = Duration::from_secs(60);

pub fn default_naive_quic_congestion_control() -> String {
    "bbr".to_string()
}

#[derive(Clone)]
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
    /// SOCKS UDP associate gate (mihomo `udp`); UDP-over-TCP
    /// framing additionally requires `udp_over_tcp`.
    pub udp: bool,
    pub udp_over_tcp: bool,
    pub quic: bool,
    pub quic_congestion_control: String,
}

#[derive(Clone)]
pub struct NaiveServerConfig {
    pub listen: SocketAddr,
    /// Standalone servers block private/reserved destinations
    /// (SSRF guard) unless this is set. Ignored when an embedder
    /// installs its own router on the core (NodeRS path).
    pub allow_private_destinations: bool,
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

impl std::fmt::Debug for NaiveClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NaiveClientConfig")
            .field("listen", &self.listen)
            .field("server_host", &self.server_host)
            .field("server_port", &self.server_port)
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("sni", &self.sni)
            .field("insecure", &self.insecure)
            .field("extra_headers", &self.extra_headers.len())
            .field("udp_over_tcp", &self.udp_over_tcp)
            .field("quic", &self.quic)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for NaiveServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NaiveServerConfig")
            .field("listen", &self.listen)
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("users", &self.users.len())
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("udp_over_tcp", &self.udp_over_tcp)
            .field("tcp", &self.tcp)
            .field("quic", &self.quic)
            .finish_non_exhaustive()
    }
}

/// Precomputed Basic-auth index: maps the exact base64 token
/// (padded and unpadded spellings) to its credential, so
/// authentication is one hash lookup instead of a linear scan
/// that re-encoded every credential per request and compared
/// with early-exit string equality (position/timing leak and
/// O(users) work per unauthenticated CONNECT).
struct NaiveCredentialIndex {
    by_token: HashMap<String, String>,
}

impl NaiveCredentialIndex {
    fn new(credentials: Vec<String>) -> Self {
        let mut by_token = HashMap::with_capacity(credentials.len() * 2);
        for credential in credentials {
            let token = base64_standard(credential.as_bytes());
            by_token
                .entry(token.trim_end_matches('=').to_string())
                .or_insert_with(|| credential.clone());
            by_token.entry(token).or_insert(credential);
        }
        Self { by_token }
    }

    fn is_empty(&self) -> bool {
        self.by_token.is_empty()
    }
}

#[derive(Clone)]
struct NaiveServerRuntime {
    credentials: Arc<NaiveCredentialIndex>,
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

// Variants hold live tunnel state; boxing the Http1 stream would
// add an allocation + indirection on the hot read/write path.
#[allow(clippy::large_enum_variant)]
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
    if let Ok(addr) = listener.local_addr() {
        crate::listener::warn_if_non_loopback_client_listener("Naive", addr);
    }
    let admission = crate::listener::LocalClientAdmission::new();
    loop {
        // accept_tcp, not a bare accept: transient accept errors
        // (aborted handshake, momentary FD exhaustion) retry with
        // backoff instead of killing the client listener.
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept Naive SOCKS client")?;
        let Some(permit) = admission.try_admit() else {
            continue;
        };
        let config = config.clone();
        let core = core.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _permit = permit;
            if let Err(error) = handle_naive_socks_client(stream, config, core, peer).await {
                crate::gated_warn!("Naive SOCKS client {peer} failed: {error:?}");
            }
        });
    }
}

pub async fn run_naive_server(config: NaiveServerConfig) -> Result<()> {
    let credentials = naive_credentials(&config.username, &config.password, &config.users);
    let core = ProxyCore::new(
        credentials
            .iter()
            .map(|credential| {
                CoreUser::password(crate::core::credential_user_id(credential), credential)
            })
            .collect(),
    )?;
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_naive_server_with_core(config, core).await
}

pub async fn run_naive_server_with_core(config: NaiveServerConfig, core: ProxyCore) -> Result<()> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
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
        crate::client_tasks::spawn_client_task(async move {
            let _admission = admission;
            if let Err(error) = handle_naive_server_tcp(stream, peer, acceptor, runtime).await {
                crate::gated_warn!("Naive TCP client {peer} failed: {error:?}");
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
            credentials: Arc::new(NaiveCredentialIndex::new(credentials)),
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
        write_naive_h1_response(
            &mut tls,
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"naive\"\r\n\r\n",
        )
        .await
        .context("write Naive HTTP/1.1 auth failure")?;
        return Ok(());
    };
    // One H1 connection carries one stream; count it against
    // the global stream budget like every multiplexed entry.
    let Some(_stream_permit) = crate::admission::try_acquire_stream() else {
        write_naive_h1_response(
            &mut tls,
            b"HTTP/1.1 503 Service Unavailable\r\nProxy-Status: aerion; error=connection_refused\r\n\r\n",
        )
        .await
        .context("write Naive HTTP/1.1 stream-budget refusal")?;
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
            let _ = write_naive_h1_response(&mut tls, msg).await;
            bail!("Naive HTTP/1.1 UDP-over-TCP is disabled by server config");
        }
        write_naive_h1_response(&mut tls, response.as_bytes())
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
            let _ = write_naive_h1_response(&mut tls, reply.as_bytes()).await;
            return Err(error);
        }
    };
    write_naive_h1_response(&mut tls, response.as_bytes())
        .await
        .context("write Naive HTTP/1.1 CONNECT response")?;
    tracing::debug!("Naive serving HTTP/1.1 {}", target_name(&target));
    relay_naive_http1_server_tcp(tls, pending, remote, session, padding_enabled).await
}

/// Response writes get the handshake timeout too: a client
/// that stops reading must not pin the connection (and its
/// admission permit) on a small write forever.
async fn write_naive_h1_response(
    tls: &mut tokio_rustls::server::TlsStream<TcpStream>,
    response: &[u8],
) -> Result<()> {
    tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, tls.write_all(response))
        .await
        .map_err(|_| anyhow::anyhow!("write Naive HTTP/1.1 response timed out"))?
        .context("write Naive HTTP/1.1 response")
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
                // A connection-level error (GOAWAY/reset/io) ends
                // accepting but must not abort in-flight streams
                // outright; the drain below gives them a bounded
                // grace to finish.
                let (request, mut respond) = match request {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::debug!("Naive HTTP/2 accept ended: {error:?}");
                        break;
                    }
                };
                let Some(stream_permit) = crate::admission::try_acquire_stream() else {
                    tracing::warn!(
                        %peer,
                        "global stream budget exhausted; refusing Naive HTTP/2 stream"
                    );
                    let _ = send_h2_status(&mut respond, 503, Some("connection_refused"));
                    continue;
                };
                let runtime = runtime.clone();
                tasks.spawn(async move {
                    let _stream_permit = stream_permit;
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
    drain_naive_stream_tasks(&mut tasks).await;
    Ok(())
}

/// Bounded grace for in-flight stream tasks after the accept
/// loop ends, instead of aborting them all by dropping the
/// JoinSet.
async fn drain_naive_stream_tasks(tasks: &mut JoinSet<()>) {
    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(10), drain)
        .await
        .is_err()
    {
        tasks.abort_all();
    }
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
        crate::client_tasks::spawn_client_task(async move {
            let _admission = admission;
            // The QUIC handshake itself needs a deadline: a peer
            // that never completes it otherwise pins this task
            // and its admission permit until the idle timeout.
            match tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, connecting).await {
                Ok(Ok(connection)) => {
                    if let Err(error) = handle_naive_h3_connection(connection, runtime).await {
                        crate::gated_warn!("Naive HTTP/3 connection failed: {error:?}");
                    }
                }
                Ok(Err(error)) => {
                    tracing::warn!("Naive HTTP/3 handshake failed: {error:?}")
                }
                Err(_) => tracing::warn!("Naive HTTP/3 handshake timed out"),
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
    let mut h3 = tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        h3_builder.build(crate::quic::BudgetedH3Connection::new(connection)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("initialize Naive HTTP/3 server timed out"))?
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
                // As on the H2 path: a connection error ends
                // accepting, in-flight streams get a bounded
                // drain instead of an abort-all.
                let resolver = match accepted {
                    Ok(Some(resolver)) => resolver,
                    Ok(None) => break,
                    Err(error) => {
                        tracing::debug!("Naive HTTP/3 accept ended: {error:?}");
                        break;
                    }
                };
                let Some(stream_permit) = crate::admission::try_acquire_stream() else {
                    tracing::warn!(
                        %peer,
                        "global stream budget exhausted; dropping Naive HTTP/3 stream"
                    );
                    continue;
                };
                let runtime = runtime.clone();
                tasks.spawn(async move {
                    let _stream_permit = stream_permit;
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
                break;
            }
        }
    }
    drain_naive_stream_tasks(&mut tasks).await;
    Ok(())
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
            // Some clients put the authority in the path; only
            // accept that shape when it really looks like an
            // authority (no leading slash, no path segments),
            // otherwise "/example.com:443" would be parsed as a
            // domain literally named "/example.com".
            let path = uri.path();
            (!path.is_empty() && !path.starts_with('/') && !path.contains('/')).then_some(path)
        })
        .context("Naive CONNECT request has no authority")?;
    parse_authority(authority)
}

fn parse_authority(authority: &str) -> Result<ProxyTarget> {
    ensure!(
        !authority.is_empty()
            && !authority.contains('@')
            && !authority.contains('/')
            && !authority
                .chars()
                .any(|c| c.is_whitespace() || c.is_control()),
        "invalid Naive authority {authority:?}"
    );
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .with_context(|| format!("invalid Naive IPv6 authority {authority}"))?;
        let port = port
            .parse::<u16>()
            .with_context(|| format!("invalid Naive authority port {authority}"))?;
        ensure!(port != 0, "invalid Naive authority port {authority}");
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
    // The UDP-over-TCP magic authority is `sp.v2.udp-over-tcp.arpa:0`
    // (and the legacy spelling): port 0 is its defined form, not
    // a dial target. Every other authority needs a real port.
    let is_uot_magic = host.eq_ignore_ascii_case(crate::uot::MAGIC_ADDRESS)
        || host.eq_ignore_ascii_case(crate::uot::LEGACY_MAGIC_ADDRESS);
    ensure!(
        (port != 0 || is_uot_magic) && !host.is_empty(),
        "invalid Naive authority {authority}"
    );
    Ok(host
        .parse::<IpAddr>()
        .map(|ip| ProxyTarget::Ip(SocketAddr::new(ip, port)))
        .unwrap_or_else(|_| ProxyTarget::Domain(host.to_string(), port)))
}

fn naive_credentials(username: &str, password: &str, users: &[String]) -> Vec<String> {
    // Username/password and users-list entries are taken
    // verbatim: trimming silently changed passwords with
    // leading/trailing spaces, which the client (sending the
    // configured password as-is) could then never match.
    // Whitespace-only username+password is "not configured",
    // not a credential made of spaces.
    // audit20 L07: same rule as the sing-box inbound face on
    // every surface -- empty/whitespace username or a username
    // containing ':' is not a credential (it could never match
    // a Basic-auth user field unambiguously).
    let primary = if username.trim().is_empty() || username.contains(':') {
        if !password.trim().is_empty() || username.contains(':') {
            static GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
            if GATE.allow(std::time::Duration::from_secs(60)) {
                tracing::warn!(
                    "Naive username is empty/whitespace or contains ':'; ignoring that credential"
                );
            }
        }
        String::new()
    } else {
        format!("{username}:{password}")
    };
    std::iter::once(primary)
        .chain(users.iter().cloned())
        .filter(|credential| {
            // Reject entries whose user and password are both
            // blank (including " : "); a real username with a
            // spaces-only password remains a valid credential.
            credential
                .split_once(':')
                .map_or(!credential.trim().is_empty(), |(user, _password)| {
                    !user.trim().is_empty()
                })
        })
        .collect()
}

fn naive_auth_credential(
    header: Option<&str>,
    credentials: &NaiveCredentialIndex,
) -> Option<String> {
    if credentials.is_empty() {
        return None;
    }
    // Scheme is case-insensitive per RFC 9110; the token may be
    // sent with or without base64 padding (both spellings are
    // in the index).
    let (scheme, token) = header?.trim().split_once(|c: char| c.is_whitespace())?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    credentials.by_token.get(token.trim()).cloned()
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

/// Refunds the undelivered remainder if the counted write
/// future is dropped (relay cancellation) before the caller can
/// unrecord. Progress is shared with the counted sender so a
/// partial delivery is not refunded twice.
struct NaiveCountedGuard {
    session: Option<CoreSession>,
    bytes: usize,
    upload: bool,
    progress: Arc<AtomicUsize>,
    armed: bool,
}
impl NaiveCountedGuard {
    fn new(session: Option<CoreSession>, bytes: usize, upload: bool) -> Self {
        Self {
            session,
            bytes,
            upload,
            progress: Arc::new(AtomicUsize::new(0)),
            armed: true,
        }
    }
    fn progress(&self) -> &AtomicUsize {
        &self.progress
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}
impl Drop for NaiveCountedGuard {
    fn drop(&mut self) {
        if self.armed
            && let Some(session) = &self.session
        {
            let delivered = self
                .progress
                .load(std::sync::atomic::Ordering::Relaxed)
                .min(self.bytes);
            if self.upload {
                session.unrecord_upload(self.bytes - delivered);
            } else {
                session.unrecord_download(self.bytes - delivered);
            }
        }
    }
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
            if !config.udp {
                let _ = socks::write_reply(&mut local, socks::REPLY_COMMAND_NOT_SUPPORTED).await;
                bail!("Naive UDP is disabled by client config");
            }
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
    // Bounded end to end (DNS/TCP/TLS/CONNECT or QUIC/H3): a
    // blackholed server must fail the SOCKS request instead of
    // hanging it forever. Connections are still per-request
    // (no pooling); that is a performance item, not safety.
    tokio::time::timeout(
        Duration::from_secs(30),
        open_naive_tunnel_inner(config, target),
    )
    .await
    .map_err(|_| anyhow::anyhow!("open Naive tunnel timed out"))?
}

async fn open_naive_tunnel_inner(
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
        // Same validation as the H2/H3 builder path: raw
        // concatenation without it allowed CRLF header injection
        // from operator/panel-supplied extra headers.
        http::HeaderName::from_bytes(key.as_bytes())
            .with_context(|| format!("invalid Naive extra header name: {key}"))?;
        http::HeaderValue::from_str(value)
            .with_context(|| format!("invalid Naive extra header value for {key}"))?;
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
    crate::io_util::lookup_host_timeout(host, port)
        .await
        .with_context(|| format!("resolve Naive QUIC peer {host}:{port}"))?
        .into_iter()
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

/// Drive a Naive TCP relay's two directions with half-close
/// draining (M8): one direction EOFing shuts down its writer and
/// arms the drain-idle bound in the sibling (via the DrainGate
/// pair each direction holds), instead of truncating whatever
/// the sibling still had in flight. First error tears down.
/// `AERION_RELAY_HALF_CLOSE=0` restores first-finisher.
async fn drive_naive_relay<U, D>(upload: U, download: D, cancellation: &CoreSession) -> Result<()>
where
    U: std::future::Future<Output = Result<()>>,
    D: std::future::Future<Output = Result<()>>,
{
    if !crate::relay::half_close_enabled() {
        return tokio::select! {
            _ = cancellation.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
            result = upload => result,
            result = download => result,
        };
    }
    tokio::pin!(upload);
    tokio::pin!(download);
    let mut upload_done = false;
    let mut download_done = false;
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => {
                return Err(anyhow::anyhow!("core session cancelled"));
            }
            result = &mut upload, if !upload_done => {
                result?;
                upload_done = true;
            }
            result = &mut download, if !download_done => {
                result?;
                download_done = true;
            }
        }
        if upload_done && download_done {
            return Ok(());
        }
    }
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
    let (upload_gate, download_gate) = crate::relay::DrainGate::pair();
    let upload = async {
        let (mut state, _) = naive_states(padding_enabled);
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = upload_gate
                .gated(read_naive_h1_data(
                    &mut inbound_reader,
                    &mut pending,
                    &mut state,
                    &mut buffer,
                ))
                .await?;
            if read == 0 {
                break;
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
        // Client half-close: FIN to the target, download drains.
        let _ = tokio::time::timeout(Duration::from_secs(5), remote_writer.shutdown()).await;
        download_gate.mark_done();
        Ok::<(), anyhow::Error>(())
    };
    let download = async {
        let (_, mut state) = naive_states(padding_enabled);
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = download_gate
                .gated(async {
                    remote_reader
                        .read(&mut buffer)
                        .await
                        .context("read Naive HTTP/1.1 upstream response")
                })
                .await?;
            if read == 0 {
                break;
            }
            record_naive_download(&session, read).await?;
            let mut guard = NaiveCountedGuard::new(session.clone(), read, false);
            let (delivered, written) = write_naive_h1_data_counted(
                &mut inbound_writer,
                &mut state,
                &buffer[..read],
                guard.progress(),
            )
            .await;
            if written.is_err()
                && let Some(session) = &session
            {
                session.unrecord_download(read - delivered.min(read));
            }
            guard.disarm();
            written?;
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), inbound_writer.shutdown()).await;
        upload_gate.mark_done();
        Ok::<(), anyhow::Error>(())
    };
    drive_naive_relay(upload, download, &cancellation).await
}

async fn relay_naive_http2_server_tcp(
    mut send: h2::SendStream<Bytes>,
    mut recv: h2::RecvStream,
    remote: crate::server_routing::BoxedStream,
    session: Option<CoreSession>,
) -> Result<()> {
    let (mut remote_reader, mut remote_writer) = tokio::io::split(remote);
    let cancellation = session.clone().unwrap_or_else(CoreSession::disabled);
    let (upload_gate, download_gate) = crate::relay::DrainGate::pair();
    let upload = async {
        let mut state = NaiveReadState::default();
        let mut pending = Vec::new();
        let mut flow = recv.flow_control().clone();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = upload_gate
                .gated(read_naive_h2_data(
                    &mut recv,
                    &mut flow,
                    &mut pending,
                    &mut state,
                    &mut buffer,
                ))
                .await?;
            if read == 0 {
                break;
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
        let _ = tokio::time::timeout(Duration::from_secs(5), remote_writer.shutdown()).await;
        download_gate.mark_done();
        Ok::<(), anyhow::Error>(())
    };
    let download = async {
        let mut state = NaiveWriteState::default();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        let result = async {
            loop {
                let read = download_gate
                    .gated(async {
                        remote_reader
                            .read(&mut buffer)
                            .await
                            .context("read Naive HTTP/2 upstream response")
                    })
                    .await?;
                if read == 0 {
                    break;
                }
                record_naive_download(&session, read).await?;
                let mut guard = NaiveCountedGuard::new(session.clone(), read, false);
                let (delivered, written) = send_naive_h2_data_counted(
                    &mut send,
                    &mut state,
                    &buffer[..read],
                    guard.progress(),
                )
                .await;
                if written.is_err()
                    && let Some(session) = &session
                {
                    session.unrecord_download(read - delivered.min(read));
                }
                guard.disarm();
                written?;
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        // END_STREAM on download EOF (or error teardown).
        let _ = send.send_data(Bytes::new(), true);
        upload_gate.mark_done();
        result
    };
    drive_naive_relay(upload, download, &cancellation).await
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
    let (upload_gate, download_gate) = crate::relay::DrainGate::pair();
    let upload = async {
        let mut state = NaiveReadState::default();
        let mut pending = Vec::new();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = upload_gate
                .gated(read_naive_h3_server_data(
                    &mut recv,
                    &mut pending,
                    &mut state,
                    &mut buffer,
                ))
                .await?;
            if read == 0 {
                break;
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
        let _ = tokio::time::timeout(Duration::from_secs(5), remote_writer.shutdown()).await;
        download_gate.mark_done();
        Ok::<(), anyhow::Error>(())
    };
    let download = async {
        let mut state = NaiveWriteState::default();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        let result = async {
            loop {
                let read = download_gate
                    .gated(async {
                        remote_reader
                            .read(&mut buffer)
                            .await
                            .context("read Naive HTTP/3 upstream response")
                    })
                    .await?;
                if read == 0 {
                    break;
                }
                record_naive_download(&session, read).await?;
                let mut guard = NaiveCountedGuard::new(session.clone(), read, false);
                let (delivered, written) = send_naive_h3_server_data_counted(
                    &mut send,
                    &mut state,
                    &buffer[..read],
                    guard.progress(),
                )
                .await;
                if written.is_err()
                    && let Some(session) = &session
                {
                    session.unrecord_download(read - delivered.min(read));
                }
                guard.disarm();
                written?;
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        let _ = tokio::time::timeout(Duration::from_secs(5), send.finish()).await;
        upload_gate.mark_done();
        result
    };
    drive_naive_relay(upload, download, &cancellation).await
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
    let (request, mut raw_pending) = tokio::time::timeout(
        NAIVE_UOT_REQUEST_TIMEOUT,
        read_uot_request_h1(&mut reader, &mut naive_pending, &mut read_state, &target),
    )
    .await
    .context("Naive UOT request timed out")??;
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
            // Bounded: a writer blocked behind a client that
            // stopped reading (H1 write, H2 flow-control wait,
            // H3 send) must not pin the stream past the drain.
            match tokio::time::timeout(Duration::from_secs(10), writer_tasks.join_next()).await {
                Ok(joined) => {
                    joined
                        .context("Naive UOT writer task disappeared")?
                        .context("join Naive HTTP/1.1 UOT writer")??;
                }
                Err(_) => {
                    tracing::debug!("Naive HTTP/1.1 UOT writer drain timed out; aborting");
                    writer_tasks.abort_all();
                }
            }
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
    let (request, mut raw_pending) = tokio::time::timeout(
        NAIVE_UOT_REQUEST_TIMEOUT,
        read_uot_request_h2(
            &mut recv,
            &mut flow,
            &mut naive_pending,
            &mut read_state,
            &target,
        ),
    )
    .await
    .context("Naive UOT request timed out")??;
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
            // Bounded: a writer blocked behind a client that
            // stopped reading (H1 write, H2 flow-control wait,
            // H3 send) must not pin the stream past the drain.
            match tokio::time::timeout(Duration::from_secs(10), writer_tasks.join_next()).await {
                Ok(joined) => {
                    joined
                        .context("Naive UOT writer task disappeared")?
                        .context("join Naive HTTP/2 UOT writer")??;
                }
                Err(_) => {
                    tracing::debug!("Naive HTTP/2 UOT writer drain timed out; aborting");
                    writer_tasks.abort_all();
                }
            }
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
    let (request, mut raw_pending) = tokio::time::timeout(
        NAIVE_UOT_REQUEST_TIMEOUT,
        read_uot_request_h3(&mut recv, &mut naive_pending, &mut read_state, &target),
    )
    .await
    .context("Naive UOT request timed out")??;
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
            // Bounded: a writer blocked behind a client that
            // stopped reading (H1 write, H2 flow-control wait,
            // H3 send) must not pin the stream past the drain.
            match tokio::time::timeout(Duration::from_secs(10), writer_tasks.join_next()).await {
                Ok(joined) => {
                    joined
                        .context("Naive UOT writer task disappeared")?
                        .context("join Naive HTTP/3 UOT writer")??;
                }
                Err(_) => {
                    tracing::debug!("Naive HTTP/3 UOT writer drain timed out; aborting");
                    writer_tasks.abort_all();
                }
            }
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
) -> Result<(uot::UotRequest, BytesMut)>
where
    R: AsyncRead + Unpin,
{
    if uot::is_legacy_magic_target(target) {
        return Ok((legacy_uot_request(), BytesMut::new()));
    }
    let mut raw_pending = BytesMut::new();
    let mut buffer = vec![0u8; 1024];
    loop {
        if let Some(request) = take_uot_request(&mut raw_pending)? {
            return Ok((request, raw_pending));
        }
        let read = read_naive_h1_data(reader, naive_pending, read_state, &mut buffer).await?;
        ensure!(read > 0, "Naive HTTP/1.1 UOT stream closed before request");
        raw_pending.extend_from_slice(&buffer[..read]);
        ensure!(
            raw_pending.len() <= NAIVE_UOT_REQUEST_MAX_PENDING,
            "Naive UOT request exceeds pending limit"
        );
    }
}

async fn read_uot_request_h2(
    recv: &mut h2::RecvStream,
    flow: &mut h2::FlowControl,
    naive_pending: &mut Vec<u8>,
    read_state: &mut NaiveReadState,
    target: &ProxyTarget,
) -> Result<(uot::UotRequest, BytesMut)> {
    if uot::is_legacy_magic_target(target) {
        return Ok((legacy_uot_request(), BytesMut::new()));
    }
    let mut raw_pending = BytesMut::new();
    let mut buffer = vec![0u8; 1024];
    loop {
        if let Some(request) = take_uot_request(&mut raw_pending)? {
            return Ok((request, raw_pending));
        }
        let read = read_naive_h2_data(recv, flow, naive_pending, read_state, &mut buffer).await?;
        ensure!(read > 0, "Naive HTTP/2 UOT stream closed before request");
        raw_pending.extend_from_slice(&buffer[..read]);
        ensure!(
            raw_pending.len() <= NAIVE_UOT_REQUEST_MAX_PENDING,
            "Naive UOT request exceeds pending limit"
        );
    }
}

async fn read_uot_request_h3<S>(
    recv: &mut h3::server::RequestStream<S, Bytes>,
    naive_pending: &mut Vec<u8>,
    read_state: &mut NaiveReadState,
    target: &ProxyTarget,
) -> Result<(uot::UotRequest, BytesMut)>
where
    S: h3::quic::RecvStream,
{
    if uot::is_legacy_magic_target(target) {
        return Ok((legacy_uot_request(), BytesMut::new()));
    }
    let mut raw_pending = BytesMut::new();
    let mut buffer = vec![0u8; 1024];
    loop {
        if let Some(request) = take_uot_request(&mut raw_pending)? {
            return Ok((request, raw_pending));
        }
        let read = read_naive_h3_server_data(recv, naive_pending, read_state, &mut buffer).await?;
        ensure!(read > 0, "Naive HTTP/3 UOT stream closed before request");
        raw_pending.extend_from_slice(&buffer[..read]);
        ensure!(
            raw_pending.len() <= NAIVE_UOT_REQUEST_MAX_PENDING,
            "Naive UOT request exceeds pending limit"
        );
    }
}

fn take_uot_request(pending: &mut BytesMut) -> Result<Option<uot::UotRequest>> {
    let Some(length) = uot_request_len(pending)? else {
        return Ok(None);
    };
    if pending.len() < length {
        return Ok(None);
    }
    let request = uot::decode_v2_request(&pending[..length])?;
    let _ = pending.split_to(length);
    uot::reclaim_pending_capacity(pending);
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
    pending: &mut BytesMut,
) -> Result<Option<(ProxyTarget, Vec<u8>, bool)>> {
    // audit27: one implementation (cap + capacity reclaim
    // included) instead of a Naive-local copy.
    uot::take_stream_packet(request, pending)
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
        let destinations: Arc<StdMutex<UotDestinations>> =
            Arc::new(StdMutex::new(UotDestinations::default()));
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
            crate::client_tasks::spawn_client_task(async move {
                let disabled = CoreSession::disabled();
                let effective = session.as_ref().unwrap_or(&disabled);
                while let Some((destination, payload)) = uplink_rx.recv().await {
                    crate::io_util::release_queued_bytes(&queued_bytes, payload.len());
                    if effective.is_cancelled() {
                        bail!("core session cancelled");
                    }
                    // audit31 L-5: record the destination via
                    // the contact hook, which fires after the
                    // routing/billing gates pass and immediately
                    // before the send. Recording here, before
                    // the routing decision, authorized reply
                    // sources for destinations that turned out
                    // to be blocked (never contacted, ephemeral
                    // port never revealed); recording after the
                    // send returned would race a fast reply.
                    // Connect mode filters against the fixed
                    // destination and keeps no table.
                    let contact_destinations = associate.then(|| destinations.clone());
                    let contact_destination = destination.clone();
                    // One destination's resolve/send failure must
                    // not kill the association for the rest.
                    if let Err(error) = socket
                        .send_routed_counted_with_contact_hook(
                            effective,
                            &destination,
                            &payload,
                            move || {
                                if let Some(destinations) = &contact_destinations {
                                    remember_uot_destination(destinations, contact_destination);
                                }
                            },
                        )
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
            crate::client_tasks::spawn_client_task(run_naive_uot_downlink(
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
/// audit27: O(1) LRU for contacted destinations. The old
/// VecDeque position+remove was a linear scan (with domain
/// compares) on every uplink packet.
#[derive(Default)]
struct UotDestinations {
    /// Canonical destination -> entry. The key canonicalizes
    /// spelling variants into one entry (exact reply check);
    /// the entry keeps the exact client spellings contacted
    /// under that key (audit33 L-1) for the snapshot handed
    /// to the socket's per-spelling decision check.
    map: HashMap<ProxyTarget, UotDestinationEntry>,
    order: VecDeque<(ProxyTarget, u64)>,
    seq: u64,
}

struct UotDestinationEntry {
    seq: u64,
    /// Exact destinations as contacted, oldest first, deduped,
    /// capped at `MAX_NAIVE_UOT_SPELLINGS_PER_DESTINATION`.
    /// IP destinations store their canonical form (spelling
    /// carries no routing distinction there).
    spellings: Vec<ProxyTarget>,
}

impl UotDestinations {
    fn remember(&mut self, destination: ProxyTarget) {
        // audit31 M-3: key by the canonical form. A destination
        // spelled as mapped IPv6 (`::ffff:8.8.8.8:53`) must hit
        // the same entry as the IPv4 reply source the socket
        // reports, or the exact check below drops the reply.
        // audit32 L-1: domains canonicalize the same way
        // (trailing dot stripped, Unicode case folded), so
        // `example.com.:53` / `Ä…:53` share the entry the
        // proxy exit's `example.com:53` / `ä…:53` domain-form
        // reply source looks up.
        // audit33 L-1: sharing the entry must not erase the
        // exact spelling. `Ä…` and `ä…` can hold different
        // routing decisions (routing folds ASCII only), and a
        // snapshot carrying only the canonical form made the
        // socket's exact-decision-alone rule unreachable: the
        // canonical lookup merged both spellings' decisions.
        // Keep every contacted spelling (bounded) so the
        // snapshot checks each one exactly.
        let canonical = uot::canonical_target(&destination);
        let spelling = if matches!(&destination, ProxyTarget::Domain(..)) {
            destination
        } else {
            canonical.clone()
        };
        self.seq += 1;
        let seq = self.seq;
        let entry = self
            .map
            .entry(canonical.clone())
            .or_insert_with(|| UotDestinationEntry {
                seq,
                spellings: Vec::new(),
            });
        entry.seq = seq;
        if !entry.spellings.contains(&spelling) {
            entry.spellings.push(spelling);
            if entry.spellings.len() > MAX_NAIVE_UOT_SPELLINGS_PER_DESTINATION {
                entry.spellings.remove(0);
            }
        }
        let destination = canonical;
        self.order.push_back((destination, seq));
        while self.map.len() > MAX_NAIVE_UOT_DESTINATIONS {
            let Some((old, old_seq)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&old).is_some_and(|entry| entry.seq == old_seq) {
                self.map.remove(&old);
            }
        }
        if self.order.len() > MAX_NAIVE_UOT_DESTINATIONS * 16 {
            let map = &self.map;
            self.order
                .retain(|(target, seq)| map.get(target).is_some_and(|entry| entry.seq == *seq));
        }
    }
}

fn remember_uot_destination(destinations: &StdMutex<UotDestinations>, destination: ProxyTarget) {
    destinations
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remember(destination);
}

/// Whether an associate-mode reply source is one the client
/// contacted. Exact IP/domain hits accept outright; otherwise
/// only same-port domain destinations can match a non-exact IP
/// source (the exit or the resolver picked the address), so
/// only those are handed to `domain_matches` — the socket's
/// `source_matches_expected` in production.
///
/// audit28 + audit29 L18: the exact hit (the common case)
/// needs no snapshot at all (was: up to 256 destination clones
/// per packet). audit30 M30-6-3: an exact hit must accept
/// even when a same-port domain destination also exists; the
/// snapshot optimisation short-circuited exact replies into
/// the domain check and dropped them. audit31 M-3: both sides
/// are canonicalized — `remember` keys the canonical form and
/// the source is canonicalized here — so a mapped-IPv6
/// destination and its IPv4 reply source (or the reverse,
/// from a proxy exit) meet in the exact check. audit32 L-1:
/// the same holds for domain spellings (trailing dot, ASCII
/// and non-ASCII case) in the exact check. audit33 L-1: the
/// snapshot handed to `domain_matches` carries the exact
/// client spellings contacted under each canonical key, not
/// the canonical form — each spelling's own decision then
/// decides alone in the socket, instead of a canonical
/// lookup merging spellings that routing treats differently.
fn uot_reply_accepted<F>(
    destinations: &StdMutex<UotDestinations>,
    source: &ProxyTarget,
    domain_matches: F,
) -> bool
where
    F: Fn(&ProxyTarget) -> bool,
{
    let canonical_source = uot::canonical_target(source);
    let (exact, snapshot): (bool, Vec<ProxyTarget>) = {
        let destinations = destinations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let exact = destinations.map.contains_key(&canonical_source);
        let snapshot = if exact {
            Vec::new()
        } else {
            destinations
                .map
                .iter()
                .filter(|(destination, _)| {
                    destination.port() == source.port()
                        && matches!(destination, ProxyTarget::Domain(..))
                })
                .flat_map(|(_, entry)| entry.spellings.iter().cloned())
                .collect()
        };
        (exact, snapshot)
    };
    exact || snapshot.iter().any(domain_matches)
}

#[allow(clippy::too_many_arguments)]
async fn run_naive_uot_downlink(
    socket: Arc<crate::server_routing::RoutedUdpSocket>,
    connect_destination: Option<ProxyTarget>,
    destinations: Arc<StdMutex<UotDestinations>>,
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
        // audit33 L-1: the reply check validates cached
        // decisions/resolutions against the router incarnation
        // current at reply time, so a hot swap (in particular
        // private-block turning on) cannot be served the
        // previous router's allowed set.
        let router = effective.server_router();
        let accepted = match &connect_destination {
            Some(destination) => {
                socket.source_matches_expected(destination, &source, router.as_ref())
            }
            None => uot_reply_accepted(&destinations, &source, |destination| {
                socket.source_matches_expected(destination, &source, router.as_ref())
            }),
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
        // audit28: one unencodable reply drops, not the association.
        let packet = match if connect_destination.is_some() {
            uot::encode_connect_packet(&payload)
        } else {
            uot::encode_associate_packet(&source, &payload)
        } {
            Ok(packet) => packet,
            Err(error) => {
                tracing::debug!(%error, "dropping unencodable Naive UOT reply");
                continue;
            }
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
    let (upload_gate, download_gate) = crate::relay::DrainGate::pair();
    let upload = async {
        let (_, mut state) = naive_states(padding_enabled);
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = upload_gate
                .gated(async {
                    local_reader
                        .read(&mut buffer)
                        .await
                        .context("read local Naive TCP payload")
                })
                .await?;
            if read == 0 {
                break;
            }
            session.record_upload(read).await?;
            let mut guard = NaiveCountedGuard::new(Some(session.clone()), read, true);
            let (delivered, written) = write_naive_h1_data_counted(
                &mut remote_writer,
                &mut state,
                &buffer[..read],
                guard.progress(),
            )
            .await;
            guard.disarm();
            if let Err(error) = written {
                session.unrecord_upload(read - delivered.min(read));
                return Err(error);
            }
        }
        // Local half-close: signal EOF upstream, keep draining.
        let _ = tokio::time::timeout(Duration::from_secs(5), remote_writer.shutdown()).await;
        download_gate.mark_done();
        Ok::<(), anyhow::Error>(())
    };
    let download = async {
        let (mut state, _) = naive_states(padding_enabled);
        let mut pending = pending;
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = download_gate
                .gated(read_naive_h1_data(
                    &mut remote_reader,
                    &mut pending,
                    &mut state,
                    &mut buffer,
                ))
                .await?;
            if read == 0 {
                break;
            }
            session.record_download(read).await?;
            crate::relay::write_counted(&mut local_writer, &buffer[..read], &session, false)
                .await
                .context("write local Naive TCP payload")?;
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), local_writer.shutdown()).await;
        upload_gate.mark_done();
        Ok::<(), anyhow::Error>(())
    };
    drive_naive_relay(upload, download, &session).await
}

async fn relay_naive_http2_tcp(
    local: TcpStream,
    mut send: h2::SendStream<Bytes>,
    mut recv: h2::RecvStream,
    session: CoreSession,
) -> Result<()> {
    let (mut local_reader, mut local_writer) = local.into_split();
    let (upload_gate, download_gate) = crate::relay::DrainGate::pair();
    let upload = async {
        let mut state = NaiveWriteState::default();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        let result = async {
            loop {
                let read = upload_gate
                    .gated(async {
                        local_reader
                            .read(&mut buffer)
                            .await
                            .context("read local Naive HTTP/2 payload")
                    })
                    .await?;
                if read == 0 {
                    break;
                }
                session.record_upload(read).await?;
                let mut guard = NaiveCountedGuard::new(Some(session.clone()), read, true);
                let (delivered, written) = send_naive_h2_data_counted(
                    &mut send,
                    &mut state,
                    &buffer[..read],
                    guard.progress(),
                )
                .await;
                guard.disarm();
                if let Err(error) = written {
                    session.unrecord_upload(read - delivered.min(read));
                    return Err(error);
                }
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        // END_STREAM half-closes the request; response drains.
        let _ = send.send_data(Bytes::new(), true);
        download_gate.mark_done();
        result
    };
    let download = async {
        let mut state = NaiveReadState::default();
        let mut pending = Vec::new();
        let mut flow = recv.flow_control().clone();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = download_gate
                .gated(read_naive_h2_data(
                    &mut recv,
                    &mut flow,
                    &mut pending,
                    &mut state,
                    &mut buffer,
                ))
                .await?;
            if read == 0 {
                break;
            }
            session.record_download(read).await?;
            crate::relay::write_counted(&mut local_writer, &buffer[..read], &session, false)
                .await
                .context("write local Naive HTTP/2 payload")?;
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), local_writer.shutdown()).await;
        upload_gate.mark_done();
        Ok::<(), anyhow::Error>(())
    };
    drive_naive_relay(upload, download, &session).await
}

async fn relay_naive_http3_tcp(
    local: TcpStream,
    mut send: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    mut recv: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    session: CoreSession,
) -> Result<()> {
    let (mut local_reader, mut local_writer) = local.into_split();
    let (upload_gate, download_gate) = crate::relay::DrainGate::pair();
    let upload = async {
        let mut state = NaiveWriteState::default();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        let result = async {
            loop {
                let read = upload_gate
                    .gated(async {
                        local_reader
                            .read(&mut buffer)
                            .await
                            .context("read local Naive HTTP/3 payload")
                    })
                    .await?;
                if read == 0 {
                    break;
                }
                session.record_upload(read).await?;
                let mut guard = NaiveCountedGuard::new(Some(session.clone()), read, true);
                let (delivered, written) = send_naive_h3_data_counted(
                    &mut send,
                    &mut state,
                    &buffer[..read],
                    guard.progress(),
                )
                .await;
                guard.disarm();
                if let Err(error) = written {
                    session.unrecord_upload(read - delivered.min(read));
                    return Err(error);
                }
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        let _ = tokio::time::timeout(Duration::from_secs(5), send.finish()).await;
        download_gate.mark_done();
        result
    };
    let download = async {
        let mut state = NaiveReadState::default();
        let mut pending = Vec::new();
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(16 * 1024);
        loop {
            let read = download_gate
                .gated(read_naive_h3_data(
                    &mut recv,
                    &mut pending,
                    &mut state,
                    &mut buffer,
                ))
                .await?;
            if read == 0 {
                break;
            }
            session.record_download(read).await?;
            crate::relay::write_counted(&mut local_writer, &buffer[..read], &session, false)
                .await
                .context("write local Naive HTTP/3 payload")?;
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), local_writer.shutdown()).await;
        upload_gate.mark_done();
        Ok::<(), anyhow::Error>(())
    };
    drive_naive_relay(upload, download, &session).await
}

async fn handle_naive_udp_associate(
    mut control: TcpStream,
    config: NaiveClientConfig,
    session: CoreSession,
) -> Result<()> {
    let bind_ip = crate::protocol::associate_bind_ip(control.local_addr()?.ip());
    let udp = Arc::new(
        UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .with_context(|| format!("bind Naive SOCKS UDP associate socket on {bind_ip}:0"))?,
    );
    // Open the tunnel before reporting success: previously the
    // SOCKS client was told the association was ready even when
    // the tunnel then failed to open, and its packets vanished.
    let expected_ip = control.peer_addr().map(|peer| peer.ip()).ok();
    let tunnel = match open_naive_tunnel(&config, &uot::magic_target()).await {
        Ok(tunnel) => tunnel,
        Err(error) => {
            let _ =
                socks::write_reply(&mut control, socks::reply_code_for_proxy_error(&error)).await;
            return Err(error);
        }
    };
    socks::write_reply_with_bind(&mut control, 0x00, udp.local_addr()?).await?;
    match tunnel {
        NaiveTunnel::Http1 {
            stream,
            pending,
            padding_enabled,
        } => {
            handle_naive_udp_h1(
                control,
                udp,
                stream,
                pending,
                padding_enabled,
                session,
                expected_ip,
            )
            .await
        }
        NaiveTunnel::Http2 { send, recv, driver } => {
            let result = handle_naive_udp_h2(control, udp, send, recv, session, expected_ip).await;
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
            let result = handle_naive_udp_h3(control, udp, send, recv, session, expected_ip).await;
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
    expected_ip: Option<IpAddr>,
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
                // Only the control connection's IP may use the
                // association, and a malformed packet is dropped
                // rather than killing it (or hijacking the reply
                // peer) — same rules as TUIC/Hy2.
                if !crate::protocol::udp_peer_allowed(expected_ip, next_peer.ip()) {
                    continue;
                }
                let Ok((target, payload)) = uot::parse_socks_udp_packet(&buffer[..read]) else {
                    continue;
                };
                *peer.lock().await = Some(next_peer);
                let Ok(packet) = uot::encode_associate_packet(&target, payload) else {
                    continue;
                };
                session.record_upload(payload.len()).await?;
                let mut guard = NaiveCountedGuard::new(Some(session.clone()), payload.len(), true);
                let (delivered, written) = write_naive_h1_data_counted(
                    &mut writer,
                    &mut write_state,
                    &packet,
                    guard.progress(),
                )
                .await;
                guard.disarm();
                if let Err(error) = written {
                    let delivered_payload = delivered
                        .saturating_sub(packet.len() - payload.len())
                        .min(payload.len());
                    session.unrecord_upload(payload.len() - delivered_payload);
                    return Err(error);
                }
            }
        }
    };
    let stream_to_udp = {
        let udp = udp.clone();
        let peer = peer.clone();
        async move {
            let mut naive_pending = pending;
            let mut raw_pending = BytesMut::new();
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
                let Ok((source, payload)) = uot::decode_associate_packet(&packet) else {
                    continue;
                };
                let Ok(response) = uot::encode_socks_udp_packet(&source, payload) else {
                    continue;
                };
                let Some(peer) = *peer.lock().await else {
                    continue;
                };
                session.record_download(payload.len()).await?;
                if udp.send_to(&response, peer).await.is_err() {
                    session.unrecord_download(payload.len());
                }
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
    expected_ip: Option<IpAddr>,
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
                // Only the control connection's IP may use the
                // association, and a malformed packet is dropped
                // rather than killing it (or hijacking the reply
                // peer) — same rules as TUIC/Hy2.
                if !crate::protocol::udp_peer_allowed(expected_ip, next_peer.ip()) {
                    continue;
                }
                let Ok((target, payload)) = uot::parse_socks_udp_packet(&buffer[..read]) else {
                    continue;
                };
                *peer.lock().await = Some(next_peer);
                let Ok(packet) = uot::encode_associate_packet(&target, payload) else {
                    continue;
                };
                session.record_upload(payload.len()).await?;
                let mut guard = NaiveCountedGuard::new(Some(session.clone()), payload.len(), true);
                let (delivered, written) = send_naive_h2_data_counted(
                    &mut send,
                    &mut write_state,
                    &packet,
                    guard.progress(),
                )
                .await;
                guard.disarm();
                if let Err(error) = written {
                    let delivered_payload = delivered
                        .saturating_sub(packet.len() - payload.len())
                        .min(payload.len());
                    session.unrecord_upload(payload.len() - delivered_payload);
                    return Err(error);
                }
            }
        }
    };
    let stream_to_udp = {
        let udp = udp.clone();
        let peer = peer.clone();
        async move {
            let mut naive_pending = Vec::new();
            let mut raw_pending = BytesMut::new();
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
                let Ok((source, payload)) = uot::decode_associate_packet(&packet) else {
                    continue;
                };
                let Ok(response) = uot::encode_socks_udp_packet(&source, payload) else {
                    continue;
                };
                let Some(peer) = *peer.lock().await else {
                    continue;
                };
                session.record_download(payload.len()).await?;
                if udp.send_to(&response, peer).await.is_err() {
                    session.unrecord_download(payload.len());
                }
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
    expected_ip: Option<IpAddr>,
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
                // Only the control connection's IP may use the
                // association, and a malformed packet is dropped
                // rather than killing it (or hijacking the reply
                // peer) — same rules as TUIC/Hy2.
                if !crate::protocol::udp_peer_allowed(expected_ip, next_peer.ip()) {
                    continue;
                }
                let Ok((target, payload)) = uot::parse_socks_udp_packet(&buffer[..read]) else {
                    continue;
                };
                *peer.lock().await = Some(next_peer);
                let Ok(packet) = uot::encode_associate_packet(&target, payload) else {
                    continue;
                };
                session.record_upload(payload.len()).await?;
                let mut guard = NaiveCountedGuard::new(Some(session.clone()), payload.len(), true);
                let (delivered, written) = send_naive_h3_data_counted(
                    &mut send,
                    &mut write_state,
                    &packet,
                    guard.progress(),
                )
                .await;
                guard.disarm();
                if let Err(error) = written {
                    let delivered_payload = delivered
                        .saturating_sub(packet.len() - payload.len())
                        .min(payload.len());
                    session.unrecord_upload(payload.len() - delivered_payload);
                    return Err(error);
                }
            }
        }
    };
    let stream_to_udp = {
        let udp = udp.clone();
        let peer = peer.clone();
        async move {
            let mut naive_pending = Vec::new();
            let mut raw_pending = BytesMut::new();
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
                let Ok((source, payload)) = uot::decode_associate_packet(&packet) else {
                    continue;
                };
                let Ok(response) = uot::encode_socks_udp_packet(&source, payload) else {
                    continue;
                };
                let Some(peer) = *peer.lock().await else {
                    continue;
                };
                session.record_download(payload.len()).await?;
                if udp.send_to(&response, peer).await.is_err() {
                    session.unrecord_download(payload.len());
                }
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
    write_naive_h1_data_counted(writer, state, data, &AtomicUsize::new(0))
        .await
        .1
}

/// Counted variants report how many bytes of `data` reached the
/// writer before any failure, so billing refunds exactly the
/// undelivered remainder instead of the whole chunk (a partial
/// write previously refunded payload already delivered). For
/// padded chunks only the payload span counts; the 3-byte
/// header and trailing padding are not data. A flush failure
/// after every chunk was written reports full delivery (relay
/// flush semantics: that split is unmeasurable).
async fn write_naive_h1_data_counted<W>(
    writer: &mut W,
    state: &mut NaiveWriteState,
    data: &[u8],
    progress: &AtomicUsize,
) -> (usize, Result<()>)
where
    W: AsyncWrite + Unpin,
{
    let chunks = match encode_naive_chunks_meta(state, data) {
        Ok(chunks) => chunks,
        Err(error) => return (0, Err(error)),
    };
    let mut delivered = 0usize;
    for (chunk, header, payload_len) in chunks {
        let mut written = 0usize;
        while written < chunk.len() {
            match writer.write(&chunk[written..]).await {
                Ok(0) => {
                    return (
                        delivered,
                        Err(anyhow::anyhow!("write Naive padded data returned zero")),
                    );
                }
                Ok(n) => {
                    written += n.min(chunk.len() - written);
                }
                Err(error) => {
                    delivered += written.saturating_sub(header).min(payload_len);
                    return (delivered, Err(error).context("write Naive padded data"));
                }
            }
        }
        delivered += payload_len;
        progress.store(delivered, std::sync::atomic::Ordering::Relaxed);
    }
    match writer.flush().await {
        Ok(()) => (delivered, Ok(())),
        Err(error) => (delivered, Err(error).context("flush Naive padded data")),
    }
}

async fn send_naive_h2_data(
    send: &mut h2::SendStream<Bytes>,
    state: &mut NaiveWriteState,
    data: &[u8],
) -> Result<()> {
    send_naive_h2_data_counted(send, state, data, &AtomicUsize::new(0))
        .await
        .1
}

async fn send_naive_h2_data_counted(
    send: &mut h2::SendStream<Bytes>,
    state: &mut NaiveWriteState,
    data: &[u8],
    progress: &AtomicUsize,
) -> (usize, Result<()>) {
    // Reserve capacity and wait for the peer's flow-control
    // window before queueing each piece: send_data alone queues
    // unboundedly inside h2, so a peer that never grants window
    // (or never reads) turned the relay into an unbounded
    // buffer. Chunking to granted capacity is invisible on the
    // wire (DATA frame boundaries carry no Naive semantics).
    let chunks = match encode_naive_chunks_meta(state, data) {
        Ok(chunks) => chunks,
        Err(error) => return (0, Err(error)),
    };
    let mut delivered = 0usize;
    for (chunk, header, payload_len) in chunks {
        let mut offset = 0usize;
        while offset < chunk.len() {
            send.reserve_capacity(chunk.len() - offset);
            let capacity = match poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(capacity)) => capacity,
                Some(Err(error)) => {
                    delivered += offset.saturating_sub(header).min(payload_len);
                    return (
                        delivered,
                        Err(error).context("reserve Naive HTTP/2 send capacity"),
                    );
                }
                None => {
                    delivered += offset.saturating_sub(header).min(payload_len);
                    return (
                        delivered,
                        Err(anyhow::anyhow!("Naive HTTP/2 stream closed while sending")),
                    );
                }
            };
            if capacity == 0 {
                tokio::task::yield_now().await;
                continue;
            }
            let take = capacity.min(chunk.len() - offset);
            if let Err(error) =
                send.send_data(Bytes::copy_from_slice(&chunk[offset..offset + take]), false)
            {
                delivered += offset.saturating_sub(header).min(payload_len);
                return (
                    delivered,
                    Err(error).context("send Naive HTTP/2 padded data"),
                );
            }
            offset += take;
        }
        delivered += payload_len;
        progress.store(delivered, std::sync::atomic::Ordering::Relaxed);
    }
    (delivered, Ok(()))
}

async fn send_naive_h3_data(
    send: &mut h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    state: &mut NaiveWriteState,
    data: &[u8],
) -> Result<()> {
    send_naive_h3_data_counted(send, state, data, &AtomicUsize::new(0))
        .await
        .1
}

async fn send_naive_h3_data_counted(
    send: &mut h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    state: &mut NaiveWriteState,
    data: &[u8],
    progress: &AtomicUsize,
) -> (usize, Result<()>) {
    let chunks = match encode_naive_chunks_meta(state, data) {
        Ok(chunks) => chunks,
        Err(error) => return (0, Err(error)),
    };
    let mut delivered = 0usize;
    for (chunk, _header, payload_len) in chunks {
        if let Err(error) = send.send_data(Bytes::from(chunk)).await {
            return (
                delivered,
                Err(error).context("send Naive HTTP/3 padded data"),
            );
        }
        delivered += payload_len;
        progress.store(delivered, std::sync::atomic::Ordering::Relaxed);
    }
    (delivered, Ok(()))
}

async fn send_naive_h3_server_data<S>(
    send: &mut h3::server::RequestStream<S, Bytes>,
    state: &mut NaiveWriteState,
    data: &[u8],
) -> Result<()>
where
    S: h3::quic::SendStream<Bytes>,
{
    send_naive_h3_server_data_counted(send, state, data, &AtomicUsize::new(0))
        .await
        .1
}

async fn send_naive_h3_server_data_counted<S>(
    send: &mut h3::server::RequestStream<S, Bytes>,
    state: &mut NaiveWriteState,
    data: &[u8],
    progress: &AtomicUsize,
) -> (usize, Result<()>)
where
    S: h3::quic::SendStream<Bytes>,
{
    let chunks = match encode_naive_chunks_meta(state, data) {
        Ok(chunks) => chunks,
        Err(error) => return (0, Err(error)),
    };
    let mut delivered = 0usize;
    for (chunk, _header, payload_len) in chunks {
        if let Err(error) = send.send_data(Bytes::from(chunk)).await {
            return (
                delivered,
                Err(error).context("send Naive HTTP/3 server padded data"),
            );
        }
        delivered += payload_len;
        progress.store(delivered, std::sync::atomic::Ordering::Relaxed);
    }
    (delivered, Ok(()))
}

/// Encoded chunks with (header_len, payload_len) so counted
/// senders can map wire bytes back to delivered data bytes.
fn encode_naive_chunks_meta(
    state: &mut NaiveWriteState,
    data: &[u8],
) -> Result<Vec<(Vec<u8>, usize, usize)>> {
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
            chunks.push((encoded, 3, chunk.len()));
        } else {
            chunks.push((chunk.to_vec(), 0, chunk.len()));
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
    // A zero-length padded chunk is legal padding, not EOF:
    // skip it (and its padding) and read the next chunk
    // instead of reporting end-of-stream.
    loop {
        if state.read_remaining > 0 {
            let take = state.read_remaining.min(buffer.len());
            let read = read_raw_h1_some(reader, pending, &mut buffer[..take]).await?;
            ensure!(
                read > 0,
                "Naive stream closed mid-chunk (truncated padded data)"
            );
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
            state.read_padding += 1;
            state.padding_remaining = padding_size;
            if data_size == 0 {
                continue;
            }
            let take = data_size.min(buffer.len());
            let read = read_raw_h1_some(reader, pending, &mut buffer[..take]).await?;
            ensure!(
                read > 0,
                "Naive stream closed mid-chunk (truncated padded data)"
            );
            state.read_remaining = data_size - read;
            return Ok(read);
        }
        return read_raw_h1_some(reader, pending, buffer).await;
    }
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
    // A zero-length padded chunk is legal padding, not EOF:
    // skip it (and its padding) and read the next chunk
    // instead of reporting end-of-stream.
    loop {
        if state.read_remaining > 0 {
            let take = state.read_remaining.min(buffer.len());
            let read = read_raw_h2_some(recv, flow, pending, &mut buffer[..take]).await?;
            ensure!(
                read > 0,
                "Naive stream closed mid-chunk (truncated padded data)"
            );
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
            state.read_padding += 1;
            state.padding_remaining = padding_size;
            if data_size == 0 {
                continue;
            }
            let take = data_size.min(buffer.len());
            let read = read_raw_h2_some(recv, flow, pending, &mut buffer[..take]).await?;
            ensure!(
                read > 0,
                "Naive stream closed mid-chunk (truncated padded data)"
            );
            state.read_remaining = data_size - read;
            return Ok(read);
        }
        return read_raw_h2_some(recv, flow, pending, buffer).await;
    }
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
    // A zero-length padded chunk is legal padding, not EOF:
    // skip it (and its padding) and read the next chunk
    // instead of reporting end-of-stream.
    loop {
        if state.read_remaining > 0 {
            let take = state.read_remaining.min(buffer.len());
            let read = read_raw_h3_some(recv, pending, &mut buffer[..take]).await?;
            ensure!(
                read > 0,
                "Naive stream closed mid-chunk (truncated padded data)"
            );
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
            state.read_padding += 1;
            state.padding_remaining = padding_size;
            if data_size == 0 {
                continue;
            }
            let take = data_size.min(buffer.len());
            let read = read_raw_h3_some(recv, pending, &mut buffer[..take]).await?;
            ensure!(
                read > 0,
                "Naive stream closed mid-chunk (truncated padded data)"
            );
            state.read_remaining = data_size - read;
            return Ok(read);
        }
        return read_raw_h3_some(recv, pending, buffer).await;
    }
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
    // A zero-length padded chunk is legal padding, not EOF:
    // skip it (and its padding) and read the next chunk
    // instead of reporting end-of-stream.
    loop {
        if state.read_remaining > 0 {
            let take = state.read_remaining.min(buffer.len());
            let read = read_raw_h3_server_some(recv, pending, &mut buffer[..take]).await?;
            ensure!(
                read > 0,
                "Naive stream closed mid-chunk (truncated padded data)"
            );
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
            state.read_padding += 1;
            state.padding_remaining = padding_size;
            if data_size == 0 {
                continue;
            }
            let take = data_size.min(buffer.len());
            let read = read_raw_h3_server_some(recv, pending, &mut buffer[..take]).await?;
            ensure!(
                read > 0,
                "Naive stream closed mid-chunk (truncated padded data)"
            );
            state.read_remaining = data_size - read;
            return Ok(read);
        }
        return read_raw_h3_server_some(recv, pending, buffer).await;
    }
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
    raw_pending: &mut BytesMut,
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
    raw_pending: &mut BytesMut,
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
    raw_pending: &mut BytesMut,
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

fn take_next_uot_packet(pending: &mut BytesMut) -> Result<Option<Vec<u8>>> {
    let Some(length) = uot_packet_len(pending)? else {
        ensure!(
            pending.len() <= uot::MAX_STREAM_PENDING,
            "Naive UOT pending buffer exceeds limit"
        );
        return Ok(None);
    };
    if pending.len() < length {
        ensure!(
            pending.len() <= uot::MAX_STREAM_PENDING,
            "Naive UOT pending buffer exceeds limit"
        );
        return Ok(None);
    }
    let packet = pending[..length].to_vec();
    let _ = pending.split_to(length);
    uot::reclaim_pending_capacity(pending);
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
    let (chunks, rest) = input.as_chunks::<3>();
    for chunk in chunks {
        let value = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | chunk[2] as u32;
        output.push(TABLE[((value >> 18) & 0x3f) as usize] as char);
        output.push(TABLE[((value >> 12) & 0x3f) as usize] as char);
        output.push(TABLE[((value >> 6) & 0x3f) as usize] as char);
        output.push(TABLE[(value & 0x3f) as usize] as char);
    }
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
