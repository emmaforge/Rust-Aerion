mod multi;

use crate::core::{CoreSession, CoreUser, ProxyCore, relay_bidirectional_counted};
use crate::protocol::{ProxyTarget, target_name};
use crate::{socket_protect, socks, uot};
use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use shadowsocks::config::{
    ServerAddr as ShadowsocksServerAddr, ServerConfig as ShadowsocksInnerConfig, ServerType,
    ServerUser, ServerUserManager,
};
use shadowsocks::context::{
    Context as ShadowsocksContext, SharedContext as ShadowsocksSharedContext,
};
use shadowsocks::crypto::CipherKind;
use shadowsocks::net::UdpSocket as ShadowsocksUdpSocket;
use shadowsocks::relay::socks5::Address as ShadowsocksAddress;
use shadowsocks::relay::tcprelay::ProxyClientStream;
use shadowsocks::relay::tcprelay::ProxyListener;
use shadowsocks::relay::tcprelay::ProxyServerStream;
use shadowsocks::relay::udprelay::options::UdpSocketControlData;
use shadowsocks::relay::udprelay::proxy_socket::{ProxySocketError, UdpSocketType};
use shadowsocks::relay::udprelay::{MAXIMUM_UDP_PAYLOAD_SIZE, ProxySocket};
use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc};
use tokio::time::timeout;

const SHADOWSOCKS_UDP_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
/// Bound on reading the UOT v2 request header: an authenticated
/// client that stalls here must not pin the stream forever.
const SHADOWSOCKS_UOT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const SHADOWSOCKS_UOT_REQUEST_MAX_PENDING: usize = 4096;

type SsUdpNatTable = Arc<Mutex<HashMap<(SocketAddr, u64), Arc<SsUdpNat>>>>;

#[derive(Clone)]
pub struct ShadowsocksClientConfig {
    pub listen: SocketAddr,
    pub server_host: String,
    pub server_port: u16,
    pub method: String,
    pub password: String,
    pub udp: bool,
    pub udp_over_tcp: bool,
    pub multiplex: crate::sing_mux::MultiplexClientOptions,
    pub mux_pool: Option<Arc<crate::sing_mux::MuxClientPool>>,
}

#[derive(Clone)]
pub struct ShadowsocksServerConfig {
    pub listen: SocketAddr,
    /// Standalone servers block private/reserved destinations
    /// (SSRF guard) unless this is set. Ignored when an embedder
    /// installs its own router on the core (NodeRS path).
    pub allow_private_destinations: bool,
    pub method: String,
    pub password: String,
    pub users: Vec<String>,
    pub tcp: bool,
    pub udp: bool,
    pub udp_over_tcp: bool,
}

impl std::fmt::Debug for ShadowsocksClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowsocksClientConfig")
            .field("listen", &self.listen)
            .field("server_host", &self.server_host)
            .field("server_port", &self.server_port)
            .field("method", &self.method)
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ShadowsocksServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowsocksServerConfig")
            .field("listen", &self.listen)
            .field("method", &self.method)
            .field("password", &"<redacted>")
            .field("users", &self.users.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct ShadowsocksRuntime {
    server_host: String,
    server_port: u16,
    server: ShadowsocksInnerConfig,
    context: ShadowsocksSharedContext,
    udp: bool,
    udp_over_tcp: bool,
    password: String,
    mux_pool: Option<Arc<crate::sing_mux::MuxClientPool>>,
}

#[derive(Clone)]
struct ShadowsocksServerRuntime {
    server: ShadowsocksInnerConfig,
    context: ShadowsocksSharedContext,
    core: ProxyCore,
    password: String,
    listen: SocketAddr,
    method: CipherKind,
    /// Trial-decryption multi-user runtime for ciphers without an
    /// identity header (legacy AEAD, 2022 chacha); `None` for
    /// single-user and 2022-AES EIH configurations.
    multi: Option<multi::MultiRuntime>,
    tcp: bool,
    udp: bool,
    udp_over_tcp: bool,
    udp_nat: SsUdpNatTable,
    /// Runtime-wide queued uplink bytes across every UDP NAT
    /// session (single- and multi-user paths share it: they are
    /// the same runtime). The per-session 4 MiB cap alone would
    /// allow 1024 sessions x 4 MiB = 4 GiB of queued payload;
    /// this shared budget caps the total. Cloned runtimes share
    /// the same counter.
    udp_queued_bytes: Arc<AtomicUsize>,
}

struct SsUdpNat {
    /// Session opened once at NAT creation and reused per
    /// packet: opening a CoreSession per packet cost ~6 locks
    /// plus atomics + registry insert/remove and inflated the
    /// online count. Revocation/credential rotation cancels
    /// the cached session, and the receive loop re-authenticates
    /// when it observes cancellation; quota/limiter gates run
    /// in record_* on every packet as before. The packet has
    /// already been decrypted (key proof / EIH identity) before
    /// the lookup, so reuse does not weaken authentication.
    session: CoreSession,
    socket: Arc<crate::server_routing::RoutedUdpSocket>,
    server_session_id: u64,
    packet_id: AtomicU64,
    /// Ordered uplink queue for this NAT session. Packets used to
    /// be spawned as independent tasks, so parallel routing /
    /// limiter / send work reordered most of a flow (bench:
    /// ~5-6k of 7.8k packets at 25 Mbps, vs 0 for the Go cores).
    /// UDP itself permits reordering, but order-sensitive
    /// receivers (game/VoIP jitter buffers, QUIC-in-UDP) pay for
    /// it, and the downlink was already sequential per session.
    /// One worker per session sends in receive order; different
    /// sessions still run fully in parallel, so throughput is
    /// unchanged for multi-flow load and a single flow is bounded
    /// by send syscall rate, not task scheduling. The queue is
    /// bounded and drops on overflow (UDP semantics; dropped
    /// packets are never billed because recording happens in the
    /// worker's send path) — the previous spawn-per-packet form
    /// queued unboundedly inside the task pool instead. A byte
    /// budget bounds queued memory on top of the packet count
    /// (256 x 64 KiB would pin 16 MiB per session), and drops
    /// are counted with rate-limited logging instead of a
    /// per-packet debug line under flood. The queue restarts
    /// its worker on the next packet if it panicked, instead of
    /// blackholing the session until the idle reaper; the NAT
    /// socket, downlink task and server_session_id survive.
    uplink: crate::io_util::RestartableQueue<SsUdpUplink>,
    queued_bytes: Arc<AtomicUsize>,
    drops: crate::io_util::DropCounter,
    /// Monotonic millis of last uplink or downlink activity. The idle
    /// reaper must consider both directions (mirroring multi):
    /// an uplink-only flow must not lose its NAT mapping every
    /// 60s just because the peer never replies.
    last_seen_ms: AtomicU64,
}

fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

impl SsUdpNat {
    fn touch(&self) {
        self.last_seen_ms.store(monotonic_ms(), Ordering::Relaxed);
    }

    fn idle_expired(&self) -> bool {
        monotonic_ms().saturating_sub(self.last_seen_ms.load(Ordering::Relaxed))
            >= SHADOWSOCKS_UDP_SESSION_TIMEOUT.as_millis() as u64
    }
}

struct SsUdpUplink {
    target: ShadowsocksAddress,
    payload: Vec<u8>,
    /// Dual (per-session + runtime-global) byte reservation;
    /// released on worker dequeue, or on drop if the packet
    /// never gets sent (try_send failure, dead worker's queue).
    reservation: crate::io_util::QueuedBytesReservation,
}

const MAX_SS_UDP_NAT: usize = 1024;
/// Per-user NAT quota, mirroring the multi-user path: one
/// authenticated user must not fill the shared NAT table and
/// lock every other user out of UDP.
const MAX_SS_UDP_NAT_PER_USER: usize = 256;
const SS_UDP_UPLINK_QUEUE: usize = 256;
const SS_UDP_UPLINK_QUEUE_BYTES: usize = 4 * 1024 * 1024;
/// Runtime-wide queued uplink byte budget shared by all NAT
/// sessions (see `ShadowsocksServerRuntime::udp_queued_bytes`).
const SS_UDP_GLOBAL_QUEUE_BYTES: usize = 64 * 1024 * 1024;

pub async fn run_shadowsocks_client(config: ShadowsocksClientConfig) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind Shadowsocks SOCKS listener on {}", config.listen))?;
    run_shadowsocks_client_listener(listener, config).await
}

pub async fn run_shadowsocks_client_listener(
    listener: TcpListener,
    config: ShadowsocksClientConfig,
) -> Result<()> {
    run_shadowsocks_client_listener_with_core(listener, config, None).await
}

pub async fn run_shadowsocks_client_listener_with_core(
    listener: TcpListener,
    config: ShadowsocksClientConfig,
    core: Option<ProxyCore>,
) -> Result<()> {
    let runtime = ShadowsocksRuntime::from_config(config)?;
    tracing::info!(
        "Shadowsocks client listening on socks5://{}",
        listener.local_addr()?
    );
    if let Ok(addr) = listener.local_addr() {
        crate::listener::warn_if_non_loopback_client_listener("Shadowsocks", addr);
    }
    let admission = crate::listener::LocalClientAdmission::new();
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept SOCKS client")?;
        let Some(permit) = admission.try_admit() else {
            continue;
        };
        let runtime = runtime.clone();
        let core = core.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _permit = permit;
            if let Err(error) = handle_shadowsocks_socks(stream, runtime, core, peer).await {
                crate::gated_warn!("Shadowsocks SOCKS client {peer} failed: {error:?}");
            }
        });
    }
}

impl ShadowsocksRuntime {
    fn from_config(config: ShadowsocksClientConfig) -> Result<Self> {
        let method = config
            .method
            .parse::<CipherKind>()
            .map_err(|_| anyhow::anyhow!("unsupported Shadowsocks cipher {}", config.method))?;
        let server_addr = config
            .server_host
            .parse::<IpAddr>()
            .map(|ip| ShadowsocksServerAddr::SocketAddr(SocketAddr::new(ip, config.server_port)))
            .unwrap_or_else(|_| {
                ShadowsocksServerAddr::DomainName(config.server_host.clone(), config.server_port)
            });
        let mut runtime = Self {
            server_host: config.server_host,
            server_port: config.server_port,
            server: ShadowsocksInnerConfig::new(server_addr, config.password.clone(), method)
                .context("build Shadowsocks server config")?,
            context: ShadowsocksContext::new_shared(ServerType::Local),
            udp: config.udp,
            udp_over_tcp: config.udp_over_tcp,
            mux_pool: None,
            password: config.password,
        };
        if config.multiplex.enabled {
            ensure!(
                !config.udp_over_tcp,
                "Shadowsocks udp_over_tcp and multiplex cannot both be enabled"
            );
            let server_host = runtime.server_host.clone();
            let server_port = runtime.server_port;
            let context = runtime.context.clone();
            let server = runtime.server.clone();
            let dialer: crate::sing_mux::MuxDialer = Arc::new(move || {
                let server_host = server_host.clone();
                let context = context.clone();
                let server = server.clone();
                Box::pin(async move {
                    let tcp =
                        socket_protect::connect_tcp_host_port(server_host.as_str(), server_port)
                            .await
                            .with_context(|| {
                                format!("connect Shadowsocks server {server_host}:{server_port}")
                            })?;
                    let target = ProxyTarget::Domain(
                        crate::sing_mux::MUX_DESTINATION.to_string(),
                        crate::sing_mux::MUX_PORT,
                    );
                    let mut remote = ProxyClientStream::from_stream(
                        context,
                        tcp,
                        &server,
                        shadowsocks_address(&target),
                    );
                    poll_fn(|cx| Pin::new(&mut remote).poll_write(cx, &[]))
                        .await
                        .context("write Shadowsocks multiplex request header")?;
                    Ok(Box::new(remote) as crate::vless_transport::BoxedTransportStream)
                })
            });
            runtime.mux_pool = Some(crate::sing_mux::MuxClientPool::new(
                config.multiplex,
                dialer,
            )?);
        }
        Ok(runtime)
    }
}

impl ShadowsocksServerRuntime {
    fn from_config(config: ShadowsocksServerConfig, core: ProxyCore) -> Result<Self> {
        let method = config
            .method
            .parse::<CipherKind>()
            .map_err(|_| anyhow::anyhow!("unsupported Shadowsocks cipher {}", config.method))?;
        let password = config.password.clone();
        let listen = config.listen;
        let mut server = ShadowsocksInnerConfig::new(
            ShadowsocksServerAddr::SocketAddr(config.listen),
            config.password,
            method,
        )
        .context("build Shadowsocks server config")?;
        let mut multi_runtime = None;
        if !config.users.is_empty() {
            match multi::multi_kind(method)? {
                None => {
                    // 2022 AES: extensible identity headers via crate.
                    let mut users = ServerUserManager::new();
                    for user in config.users {
                        let (name, key) = user
                            .split_once(':')
                            .unwrap_or((user.as_str(), user.as_str()));
                        let user = ServerUser::with_encoded_key(name, key)
                            .with_context(|| format!("decode Shadowsocks server user {name}"))?;
                        ensure!(
                            user.key().len() == method.key_len(),
                            "Shadowsocks server user {name} key must be {} bytes",
                            method.key_len()
                        );
                        users.add_user(user);
                    }
                    server.set_user_manager(users);
                }
                Some(kind) => {
                    let mut users = Vec::with_capacity(config.users.len());
                    for user in &config.users {
                        let (name, key) = user
                            .split_once(':')
                            .unwrap_or((user.as_str(), user.as_str()));
                        ensure!(
                            !name.is_empty() && !key.is_empty(),
                            "Shadowsocks server user must not be empty"
                        );
                        let multi_user = match kind {
                            multi::MultiKind::Legacy => {
                                // Legacy user password is the plain
                                // password string (panel: the UUID);
                                // master key via the crate's EVP
                                // derivation so trial decryption and
                                // the crate stream agree byte-exactly.
                                let inner = ShadowsocksInnerConfig::new(
                                    ShadowsocksServerAddr::SocketAddr(listen),
                                    key.to_string(),
                                    method,
                                )
                                .context("build Shadowsocks legacy user config")?;
                                multi::MultiUser {
                                    name: name.to_string(),
                                    credential: key.to_string(),
                                    key: inner.key().to_vec(),
                                }
                            }
                            multi::MultiKind::Chacha2022 => {
                                let user =
                                    ServerUser::with_encoded_key(name, key).with_context(|| {
                                        format!("decode Shadowsocks server user {name}")
                                    })?;
                                ensure!(
                                    user.key().len() == method.key_len(),
                                    "Shadowsocks server user {name} key must be {} bytes",
                                    method.key_len()
                                );
                                multi::MultiUser {
                                    name: name.to_string(),
                                    credential: user.encoded_key(),
                                    key: user.key().to_vec(),
                                }
                            }
                        };
                        users.push(multi_user);
                    }
                    // Two users with the same key are indistinguishable
                    // on the wire; trial decryption would bill the
                    // first. Reject instead of misattributing.
                    for (index, user) in users.iter().enumerate() {
                        ensure!(
                            !users[..index].iter().any(|other| other.key == user.key),
                            "Shadowsocks multi-user users {} share the same key; billing attribution would be ambiguous",
                            user.name
                        );
                    }
                    multi_runtime = Some(multi::MultiRuntime { kind, users });
                }
            }
        }
        Ok(Self {
            server,
            context: ShadowsocksContext::new_shared(ServerType::Server),
            core,
            password,
            listen,
            method,
            multi: multi_runtime,
            tcp: config.tcp,
            udp: config.udp,
            udp_over_tcp: config.udp_over_tcp,
            udp_nat: Arc::new(Mutex::new(HashMap::new())),
            udp_queued_bytes: Arc::new(AtomicUsize::new(0)),
        })
    }
}

pub async fn run_shadowsocks_server(config: ShadowsocksServerConfig) -> Result<()> {
    let core = if config.users.is_empty() {
        ProxyCore::from_credentials(&config.password, &[])
    } else {
        let method = config
            .method
            .parse::<CipherKind>()
            .map_err(|_| anyhow::anyhow!("unsupported Shadowsocks cipher {}", config.method))?;
        let legacy = matches!(multi::multi_kind(method)?, Some(multi::MultiKind::Legacy));
        let users = config
            .users
            .iter()
            .map(|user| {
                let (name, key) = user.split_once(':').unwrap_or((user, user));
                if legacy {
                    // Legacy credential is the plain password.
                    Ok(CoreUser::password(name, key))
                } else {
                    let user = ServerUser::with_encoded_key(name, key)
                        .with_context(|| format!("decode Shadowsocks server user {name}"))?;
                    Ok(CoreUser::password(name, user.encoded_key()))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        ProxyCore::new(users)?
    };
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_shadowsocks_server_with_core(config, core).await
}

pub async fn run_shadowsocks_server_with_core(
    config: ShadowsocksServerConfig,
    core: ProxyCore,
) -> Result<()> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    let runtime = ShadowsocksServerRuntime::from_config(config, core)?;
    ensure!(
        runtime.tcp || runtime.udp,
        "Shadowsocks server must enable TCP or UDP"
    );
    if runtime.multi.is_some() {
        return run_shadowsocks_multi_server(runtime).await;
    }
    if runtime.udp && !runtime.tcp {
        return run_shadowsocks_udp_server(runtime).await;
    }
    let listener = ProxyListener::bind(runtime.context.clone(), &runtime.server)
        .await
        .context("bind Shadowsocks server TCP listener")?;
    tracing::info!("Shadowsocks server listening on {}", listener.local_addr()?);
    let mut udp_task = tokio::task::JoinSet::new();
    if runtime.udp {
        let udp_runtime = runtime.clone();
        udp_task.spawn(run_shadowsocks_udp_server(udp_runtime));
    }
    loop {
        let (stream, peer) = tokio::select! {
            // ProxyListener::accept cannot go through accept_tcp
            // (it yields the crate's decrypted stream), so apply
            // the same transient-error backoff inline: a single
            // aborted handshake (ECONNABORTED) or a momentary FD
            // exhaustion (EMFILE) must not kill the listener
            // until respawn. Non-transient errors still return.
            accepted = async {
                let mut backoff = std::time::Duration::from_millis(5);
                loop {
                    match listener.accept().await {
                        Ok(accepted) => break Ok(accepted),
                        Err(error) if crate::listener::is_transient_accept_error(&error) => {
                            tracing::debug!(
                                "transient Shadowsocks accept error, retrying: {error}"
                            );
                            tokio::time::sleep(backoff).await;
                            backoff = (backoff * 2).min(std::time::Duration::from_secs(1));
                        }
                        Err(error) => break Err(error),
                    }
                }
            } => accepted.context("accept Shadowsocks client")?,
            result = udp_task.join_next(), if !udp_task.is_empty() => {
                return result.context("Shadowsocks UDP task missing")?.context("Shadowsocks UDP task panicked")?;
            }
        };
        let Some(admission) = crate::admission::try_admit(peer) else {
            continue;
        };
        let runtime = runtime.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _admission = admission;
            if let Err(error) = handle_shadowsocks_tcp_client(stream, runtime, peer).await {
                crate::gated_warn!("Shadowsocks TCP client {peer} failed: {error:?}");
            }
        });
    }
}

/// Trial-decryption multi-user server (legacy AEAD / 2022 chacha):
/// identify the user from the first header chunk, then let the
/// crate validate and relay the stream with that user's key.
async fn run_shadowsocks_multi_server(runtime: ShadowsocksServerRuntime) -> Result<()> {
    if runtime.udp && !runtime.tcp {
        return multi::run_multi_udp_server(runtime).await;
    }
    let listener = TcpListener::bind(runtime.listen).await.with_context(|| {
        format!(
            "bind Shadowsocks multi-user TCP listener on {}",
            runtime.listen
        )
    })?;
    tracing::info!(
        "Shadowsocks multi-user server listening on {}",
        listener.local_addr()?
    );
    let mut udp_task = tokio::task::JoinSet::new();
    if runtime.udp {
        let udp_runtime = runtime.clone();
        udp_task.spawn(multi::run_multi_udp_server(udp_runtime));
    }
    loop {
        let (stream, peer) = tokio::select! {
            accepted = crate::listener::accept_tcp(&listener) => {
                accepted.context("accept Shadowsocks multi-user client")?
            }
            result = udp_task.join_next(), if !udp_task.is_empty() => {
                return result.context("Shadowsocks UDP task missing")?.context("Shadowsocks UDP task panicked")?;
            }
        };
        let Some(admission) = crate::admission::try_admit(peer) else {
            continue;
        };
        let runtime = runtime.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _admission = admission;
            if let Err(error) = handle_multi_tcp_client(stream, runtime, peer).await {
                crate::gated_warn!("Shadowsocks multi-user TCP client {peer} failed: {error:?}");
            }
        });
    }
}

async fn handle_multi_tcp_client(
    mut stream: TcpStream,
    runtime: ShadowsocksServerRuntime,
    peer: SocketAddr,
) -> Result<()> {
    let multi = runtime
        .multi
        .clone()
        .context("multi-user TCP handler requires multi runtime")?;
    let prefix_len = multi::tcp_prefix_len(runtime.method, multi.kind);
    let mut prefix = vec![0u8; prefix_len];
    timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        stream.read_exact(&mut prefix),
    )
    .await
    .context("Shadowsocks multi-user header timed out")?
    .context("read Shadowsocks multi-user header")?;
    let user_index = multi::trial_tcp_user(runtime.method, multi.kind, &multi.users, &prefix)
        .context("Shadowsocks TCP header matches no user")?;
    let user = &multi.users[user_index];
    let chained = PrefixStream {
        prefix: std::io::Cursor::new(prefix),
        inner: stream,
    };
    let inbound =
        ProxyServerStream::from_stream(runtime.context.clone(), chained, runtime.method, &user.key);
    handle_shadowsocks_tcp_client_with_credential(
        inbound,
        runtime,
        peer,
        Some(user.credential.clone()),
    )
    .await
}

/// Read-prefix-then-stream adapter (tokio's `Chain` is read-only,
/// but `ProxyServerStream` also writes responses).
struct PrefixStream {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: TcpStream,
}

impl AsyncRead for PrefixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.prefix.position() < self.prefix.get_ref().len() as u64 {
            return Pin::new(&mut self.prefix).poll_read(cx, buf);
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn handle_shadowsocks_tcp_client<S>(
    inbound: ProxyServerStream<S>,
    runtime: ShadowsocksServerRuntime,
    peer: SocketAddr,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_shadowsocks_tcp_client_with_credential(inbound, runtime, peer, None).await
}

async fn handle_shadowsocks_tcp_client_with_credential<S>(
    mut inbound: ProxyServerStream<S>,
    runtime: ShadowsocksServerRuntime,
    peer: SocketAddr,
    credential_override: Option<String>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Bounded like every other server handshake: a client that
    // stalls mid-header must not pin the connection (and its
    // admission permit) indefinitely.
    let target = timeout(crate::io_util::HANDSHAKE_TIMEOUT, inbound.handshake())
        .await
        .context("Shadowsocks TCP handshake timed out")?
        .context("read Shadowsocks TCP target")?;
    let credential = if let Some(credential) = credential_override {
        credential
    } else if let Some(key) = inbound.user_key() {
        STANDARD.encode(key)
    } else {
        ensure!(
            runtime.server.user_manager().is_none(),
            "Shadowsocks multi-user TCP connection is missing an authenticated user"
        );
        runtime.password.clone()
    };
    let session = runtime.core.authenticate_from(&credential, peer).await?;
    let target = proxy_target(&target);
    if uot::is_magic_target(&target) {
        ensure!(
            runtime.udp_over_tcp,
            "Shadowsocks UDP-over-TCP is disabled by server config"
        );
        return relay_shadowsocks_uot_stream(inbound, target, session).await;
    }
    let mut outbound =
        crate::server_routing::dial_tcp_routed(&session, &target, &mut inbound).await?;
    tracing::debug!("Shadowsocks serving TCP {}", target_name(&target));
    relay_bidirectional_counted(&mut inbound, &mut outbound, session, "Shadowsocks").await
}

async fn run_shadowsocks_udp_server(runtime: ShadowsocksServerRuntime) -> Result<()> {
    let proxy = Arc::new(
        ProxySocket::bind(runtime.context.clone(), &runtime.server)
            .await
            .context("bind Shadowsocks server UDP socket")?,
    );
    tracing::info!(
        "Shadowsocks UDP server listening on {}",
        proxy.local_addr()?
    );
    let buffer_len = MAXIMUM_UDP_PAYLOAD_SIZE + ShadowsocksAddress::max_serialized_len();
    let mut buffer = crate::relay::UdpBuffer::acquire(buffer_len);
    loop {
        let (read, peer, target, _, control) = match proxy.recv_from_with_ctrl(&mut buffer).await {
            Ok(packet) => packet,
            Err(error @ ProxySocketError::IoError(_)) => {
                return Err(error).context("receive Shadowsocks UDP packet");
            }
            Err(error) => {
                tracing::debug!(?error, "discard invalid Shadowsocks UDP packet");
                continue;
            }
        };
        let proxy = proxy.clone();
        let payload = buffer[..read].to_vec();
        // NAT lookup/creation inline: it is a table hit or one
        // socket bind per session, never a network wait, and
        // enqueueing here is what assigns the packet its place in
        // the session's send order.
        let client_session_id = control
            .as_ref()
            .map(|control| control.client_session_id)
            .unwrap_or(0);
        // Fast path: live NAT entry with a non-cancelled cached
        // session for the same identity skips per-packet session
        // open. Identity: EIH user name when present, otherwise
        // the runtime's single credential (implicit).
        let identity = control
            .as_ref()
            .and_then(|control| control.user.as_ref())
            .map(|user| user.name().to_string());
        let cached = {
            let table = runtime.udp_nat.lock().await;
            table
                .get(&(peer, client_session_id))
                .filter(|entry| {
                    !entry.session.is_cancelled()
                        && identity
                            .as_deref()
                            .is_none_or(|name| name == entry.session.user_id())
                })
                .cloned()
        };
        let entry = match cached {
            Some(entry) => entry,
            None => {
                let session =
                    match shadowsocks_udp_core_session(&runtime, peer, control.as_ref()).await {
                        Ok(session) => session,
                        Err(error) => {
                            tracing::debug!(
                                ?error,
                                %peer,
                                "discard unauthorized Shadowsocks UDP packet"
                            );
                            continue;
                        }
                    };
                match get_or_create_ss_udp_nat(
                    runtime.udp_nat.clone(),
                    proxy.clone(),
                    peer,
                    client_session_id,
                    control,
                    session,
                )
                .await
                {
                    Ok(entry) => entry,
                    Err(error) => {
                        tracing::debug!("Shadowsocks UDP packet from {peer} failed: {error:?}");
                        continue;
                    }
                }
            }
        };
        entry.touch();
        let payload_len = payload.len();
        // Dual reserve (session + runtime-global) with rollback;
        // on try_send failure the packet in the error is dropped
        // and its reservation releases both budgets. A dropped
        // packet is never billed (recording is in the worker).
        // sender() also restarts a panicked uplink worker here,
        // on the lookup hit, preserving the NAT entry.
        let queued = crate::io_util::QueuedBytesReservation::try_new(
            &entry.queued_bytes,
            SS_UDP_UPLINK_QUEUE_BYTES,
            &runtime.udp_queued_bytes,
            SS_UDP_GLOBAL_QUEUE_BYTES,
            payload_len,
        )
        .is_some_and(|reservation| {
            entry
                .uplink
                .sender()
                .try_send(SsUdpUplink {
                    target,
                    payload,
                    reservation,
                })
                .is_ok()
        });
        if !queued && let Some(total) = entry.drops.record() {
            tracing::debug!(
                total,
                "Shadowsocks UDP uplink queue full for {peer}; dropping packets"
            );
        }
    }
}

/// Global + per-user NAT capacity, mirroring the multi-user
/// path's `ensure_nat_capacity`. The per-user count scans the
/// table, but only on session creation (table <=1024), never
/// per packet.
fn ensure_ss_nat_capacity<'a>(
    table_len: usize,
    user_ids: impl Iterator<Item = &'a str>,
    user_id: &str,
) -> Result<()> {
    ensure!(
        table_len < MAX_SS_UDP_NAT,
        "Shadowsocks UDP NAT table exceeds {MAX_SS_UDP_NAT} sessions"
    );
    let user_sessions = user_ids.filter(|id| *id == user_id).count();
    ensure!(
        user_sessions < MAX_SS_UDP_NAT_PER_USER,
        "Shadowsocks UDP NAT per-user limit exceeds {MAX_SS_UDP_NAT_PER_USER} sessions"
    );
    Ok(())
}

async fn get_or_create_ss_udp_nat(
    nat: SsUdpNatTable,
    proxy: Arc<ProxySocket<ShadowsocksUdpSocket>>,
    peer: SocketAddr,
    client_session_id: u64,
    control: Option<UdpSocketControlData>,
    session: CoreSession,
) -> Result<Arc<SsUdpNat>> {
    let key = (peer, client_session_id);
    {
        let mut table = nat.lock().await;
        // Cancelled entries must not occupy capacity until their
        // downlink task notices; prune before counting.
        table.retain(|_, entry| !entry.session.is_cancelled());
        if let Some(entry) = table.get(&key)
            && entry.session.user_id() == session.user_id()
        {
            return Ok(entry.clone());
        }
        ensure_ss_nat_capacity(
            table.len(),
            table.values().map(|e| e.session.user_id()),
            session.user_id(),
        )?;
    }
    let outbound = Arc::new(
        crate::server_routing::RoutedUdpSocket::bind_dual_stack()
            .await
            .context("bind Shadowsocks UDP NAT socket")?,
    );
    let mut server_session_id_buf = [0u8; 8];
    getrandom::fill(&mut server_session_id_buf)
        .context("generate Shadowsocks UDP server_session_id")?;
    // Uplink worker: sole sender for this session, in queue
    // (= receive) order. Holds the socket, not the entry, so the
    // channel closes when the table drops the entry and in-flight
    // clones are gone; queued packets then drain and it exits.
    // If it panics, the next packet restarts it in place (see
    // RestartableQueue), preserving socket/downlink/session id.
    let uplink_socket = outbound.clone();
    let uplink_session = session.clone();
    let uplink = crate::io_util::RestartableQueue::new(
        SS_UDP_UPLINK_QUEUE,
        move |mut uplink_rx: mpsc::Receiver<SsUdpUplink>| {
            let uplink_socket = uplink_socket.clone();
            let session = uplink_session.clone();
            crate::client_tasks::spawn_client_task(async move {
                while let Some(packet) = uplink_rx.recv().await {
                    let SsUdpUplink {
                        target,
                        payload,
                        reservation,
                    } = packet;
                    reservation.release();
                    if let Err(error) = uplink_socket
                        .send_routed_counted(&session, &proxy_target(&target), &payload)
                        .await
                    {
                        tracing::debug!("Shadowsocks UDP uplink send failed: {error:?}");
                    }
                }
            })
        },
    );
    let entry = Arc::new(SsUdpNat {
        session: session.clone(),
        socket: outbound,
        server_session_id: u64::from_be_bytes(server_session_id_buf),
        packet_id: AtomicU64::new(0),
        uplink,
        queued_bytes: Arc::new(AtomicUsize::new(0)),
        drops: crate::io_util::DropCounter::new(),
        last_seen_ms: AtomicU64::new(monotonic_ms()),
    });
    {
        let mut table = nat.lock().await;
        table.retain(|_, entry| !entry.session.is_cancelled());
        if let Some(existing) = table.get(&key)
            && existing.session.user_id() == session.user_id()
        {
            return Ok(existing.clone());
        }
        // Re-check under the insert lock: concurrent creators
        // all passed the pre-bind check while the table was
        // below the cap, so without this the cap is advisory.
        // Dropping `entry` closes its uplink channel and the
        // worker exits. A cancelled/mismatched predecessor is
        // replaced (its downlink task removes only if it is
        // still the table entry — see below).
        ensure_ss_nat_capacity(
            table.len(),
            table.values().map(|e| e.session.user_id()),
            session.user_id(),
        )?;
        table.insert(key, entry.clone());
    }
    let recv_entry = entry.clone();
    crate::client_tasks::spawn_client_task(async move {
        if let Err(error) =
            relay_shadowsocks_udp_responses(proxy, peer, control, session, recv_entry.clone()).await
        {
            tracing::debug!("Shadowsocks UDP NAT {peer} closed: {error:?}");
        }
        let mut table = nat.lock().await;
        if table
            .get(&key)
            .is_some_and(|current| Arc::ptr_eq(current, &recv_entry))
        {
            table.remove(&key);
        }
    });
    Ok(entry)
}

async fn relay_shadowsocks_udp_responses(
    proxy: Arc<ProxySocket<ShadowsocksUdpSocket>>,
    peer: SocketAddr,
    control: Option<UdpSocketControlData>,
    session: CoreSession,
    entry: Arc<SsUdpNat>,
) -> Result<()> {
    loop {
        let received = tokio::select! {
            _ = session.cancelled() => break,
            received = timeout(SHADOWSOCKS_UDP_SESSION_TIMEOUT, entry.socket.recv()) => received,
        };
        let received = match received {
            Ok(received) => received,
            Err(_) => {
                // Downlink timed out, but recent uplink activity
                // keeps the NAT mapping alive.
                if entry.idle_expired() {
                    break;
                }
                continue;
            }
        };
        entry.touch();
        let (source, payload) = received.context("receive Shadowsocks UDP response")?;
        let read = payload.len();
        let buffer = payload;
        let source = canonicalize_ss_address(shadowsocks_address(&source));
        session.record_download(read).await?;
        let sent = if let Some(inbound_control) = control.as_ref() {
            let mut response_control = inbound_control.clone();
            response_control.server_session_id = entry.server_session_id;
            response_control.packet_id = entry.packet_id.fetch_add(1, Ordering::Relaxed) + 1;
            proxy
                .send_to_with_ctrl(peer, &source, &response_control, &buffer[..read])
                .await
        } else {
            proxy.send_to(peer, &source, &buffer[..read]).await
        };
        if let Err(error) = sent {
            session.unrecord_download(read);
            tracing::debug!(?error, %peer, "send Shadowsocks UDP response failed; dropping packet");
        }
    }
    Ok(())
}

async fn shadowsocks_udp_core_session(
    runtime: &ShadowsocksServerRuntime,
    peer: SocketAddr,
    control: Option<&UdpSocketControlData>,
) -> Result<CoreSession> {
    if let Some(user) = control.and_then(|control| control.user.as_ref()) {
        return runtime.core.open_session_from(user.name(), peer).await;
    }
    runtime
        .core
        .authenticate_from(&runtime.password, peer)
        .await
}

async fn handle_shadowsocks_socks(
    mut local: TcpStream,
    runtime: ShadowsocksRuntime,
    core: Option<ProxyCore>,
    peer: SocketAddr,
) -> Result<()> {
    let session = if let Some(core) = core.as_ref() {
        core.authenticate_from(&runtime.password, peer).await?
    } else {
        CoreSession::disabled()
    };
    match socks::read_request(&mut local).await? {
        socks::SocksRequest::Connect(target) => {
            if let Some(pool) = &runtime.mux_pool {
                let mut remote = match pool.open_tcp(&target).await {
                    Ok(remote) => remote,
                    Err(error) => {
                        let _ = socks::write_reply(
                            &mut local,
                            socks::reply_code_for_proxy_error(&error),
                        )
                        .await;
                        return Err(error);
                    }
                };
                socks::write_reply(&mut local, socks::REPLY_SUCCEEDED).await?;
                return relay_bidirectional_counted(
                    &mut local,
                    &mut remote,
                    session,
                    "Shadowsocks mux",
                )
                .await;
            }
            let mut remote = match async {
                let tcp = socket_protect::connect_tcp_host_port(
                    runtime.server_host.as_str(),
                    runtime.server_port,
                )
                .await
                .with_context(|| {
                    format!(
                        "connect Shadowsocks server {}:{}",
                        runtime.server_host, runtime.server_port
                    )
                })?;
                let mut remote = ProxyClientStream::from_stream(
                    runtime.context.clone(),
                    tcp,
                    &runtime.server,
                    shadowsocks_address(&target),
                );
                poll_fn(|cx| Pin::new(&mut remote).poll_write(cx, &[]))
                    .await
                    .context("write Shadowsocks TCP request header")?;
                Ok::<_, anyhow::Error>(remote)
            }
            .await
            {
                Ok(remote) => remote,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut local, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            socks::write_reply(&mut local, socks::REPLY_SUCCEEDED).await?;
            tracing::debug!("Shadowsocks proxying {}", target_name(&target));
            relay_bidirectional_counted(&mut local, &mut remote, session, "Shadowsocks client")
                .await
        }
        socks::SocksRequest::UdpAssociate => {
            if !runtime.udp {
                let _ = socks::write_reply(&mut local, socks::REPLY_COMMAND_NOT_SUPPORTED).await;
                bail!("Shadowsocks UDP is disabled by client config");
            }
            if let Some(pool) = &runtime.mux_pool {
                return crate::sing_mux::serve_socks_udp_associate(local, pool, session).await;
            }
            if runtime.udp_over_tcp {
                return handle_shadowsocks_uot_associate(local, runtime, session, peer.ip()).await;
            }
            handle_shadowsocks_udp_associate(local, runtime, session, peer.ip()).await
        }
    }
}

async fn handle_shadowsocks_udp_associate(
    mut control: TcpStream,
    runtime: ShadowsocksRuntime,
    session: CoreSession,
    control_ip: IpAddr,
) -> Result<()> {
    let bind_ip = crate::protocol::associate_bind_ip(control.local_addr()?.ip());
    let udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .with_context(|| format!("bind Shadowsocks SOCKS UDP associate socket on {bind_ip}:0"))?;
    socks::write_reply_with_bind(&mut control, 0x00, udp.local_addr()?).await?;

    let proxy = connect_shadowsocks_udp_server(&runtime).await?;
    let mut peers = HashMap::<ShadowsocksAddress, SocketAddr>::new();
    // Insertion order for FIFO eviction (HashMap iteration
    // order evicted arbitrary, possibly hot, peers). Same
    // target from two local peers: last sender wins the reply
    // route — inherent to target-keyed NAT.
    let mut peer_order = VecDeque::<ShadowsocksAddress>::new();
    let mut last_activity = tokio::time::Instant::now();
    let udp_buffer_len = MAXIMUM_UDP_PAYLOAD_SIZE + ShadowsocksAddress::max_serialized_len() + 3;
    let mut local_buffer = vec![0u8; udp_buffer_len];
    let mut remote_buffer = vec![0u8; udp_buffer_len];
    let mut control_buffer = [0u8; 1];

    loop {
        tokio::select! {
            read = udp.recv_from(&mut local_buffer) => {
                let (read, peer) = read.context("receive SOCKS UDP packet")?;
                if !crate::protocol::udp_peer_allowed(Some(control_ip), peer.ip()) {
                    continue;
                }
                let Ok((target, payload)) = uot::parse_socks_udp_packet(&local_buffer[..read])
                else {
                    continue;
                };
                let target = shadowsocks_address(&target);
                session.record_upload(payload.len()).await?;
                if let Err(error) = proxy.send(&target, payload).await {
                    session.unrecord_upload(payload.len());
                    tracing::debug!(?error, "send Shadowsocks UDP packet failed; dropping");
                    continue;
                }
                last_activity = tokio::time::Instant::now();
                let key = canonicalize_ss_address(target);
                if peers.contains_key(&key) {
                    // Hot peer: refresh FIFO position so eviction
                    // takes genuinely idle targets first.
                    if let Some(position) = peer_order.iter().position(|existing| existing == &key)
                    {
                        peer_order.remove(position);
                    }
                    peer_order.push_back(key.clone());
                } else {
                    while peers.len() >= 1024 {
                        let Some(oldest) = peer_order.pop_front() else { break };
                        peers.remove(&oldest);
                    }
                    peer_order.push_back(key.clone());
                }
                peers.insert(key, peer);
            }
            read = proxy.recv(&mut remote_buffer) => {
                let (read, target, _) = read.context("receive Shadowsocks UDP packet")?;
                let target = canonicalize_ss_address(target);
                let Some(peer) = peers.get(&target).copied() else {
                    continue;
                };
                last_activity = tokio::time::Instant::now();
                session.record_download(read).await?;
                let packet = match uot::encode_socks_udp_packet(
                    &proxy_target(&target),
                    &remote_buffer[..read],
                ) {
                    Ok(packet) => packet,
                    Err(_) => {
                        session.unrecord_download(read);
                        continue;
                    }
                };
                if udp.send_to(&packet, peer).await.is_err() {
                    session.unrecord_download(read);
                }
            }
            read = control.read(&mut control_buffer) => {
                if read.context("read SOCKS UDP control connection")? == 0 {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep_until(last_activity + Duration::from_secs(300)) => {
                return Ok(());
            }
        }
    }
}

async fn handle_shadowsocks_uot_associate(
    mut control: TcpStream,
    runtime: ShadowsocksRuntime,
    session: CoreSession,
    control_ip: IpAddr,
) -> Result<()> {
    let bind_ip = crate::protocol::associate_bind_ip(control.local_addr()?.ip());
    let udp = Arc::new(
        UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .with_context(|| format!("bind Shadowsocks UOT SOCKS UDP socket on {bind_ip}:0"))?,
    );
    socks::write_reply_with_bind(&mut control, 0x00, udp.local_addr()?).await?;

    let tcp =
        socket_protect::connect_tcp_host_port(runtime.server_host.as_str(), runtime.server_port)
            .await
            .with_context(|| {
                format!(
                    "connect Shadowsocks UOT server {}:{}",
                    runtime.server_host, runtime.server_port
                )
            })?;
    let mut remote = ProxyClientStream::from_stream(
        runtime.context.clone(),
        tcp,
        &runtime.server,
        shadowsocks_address(&uot::magic_target()),
    );
    poll_fn(|cx| Pin::new(&mut remote).poll_write(cx, &[]))
        .await
        .context("write Shadowsocks UOT TCP request header")?;
    remote
        .write_all(&uot::encode_v2_associate_request()?)
        .await
        .context("write Shadowsocks UOT associate request")?;
    let (mut remote_reader, mut remote_writer) = tokio::io::split(remote);
    let peer = Arc::new(Mutex::new(None::<SocketAddr>));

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
                    .context("receive Shadowsocks UOT SOCKS UDP packet")?;
                if !crate::protocol::udp_peer_allowed(Some(control_ip), next_peer.ip()) {
                    continue;
                }
                let Ok((target, payload)) = uot::parse_socks_udp_packet(&buffer[..read]) else {
                    continue;
                };
                {
                    let mut locked = peer.lock().await;
                    match *locked {
                        None => *locked = Some(next_peer),
                        Some(existing) if existing != next_peer => continue,
                        _ => {}
                    }
                }
                session.record_upload(payload.len()).await?;
                let packet = match uot::encode_associate_packet(&target, payload) {
                    Ok(packet) => packet,
                    Err(error) => {
                        session.unrecord_upload(payload.len());
                        return Err(error);
                    }
                };
                crate::relay::write_frame_counted(
                    &mut remote_writer,
                    &packet,
                    payload.len(),
                    &session,
                    true,
                )
                .await
                .context("write Shadowsocks UOT packet")?;
            }
        }
    };
    let stream_to_udp = {
        let udp = udp.clone();
        let session = session.clone();
        async move {
            let request = uot::legacy_associate_request();
            let mut pending = bytes::BytesMut::new();
            let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
            loop {
                while let Some((source, payload, _)) =
                    uot::take_stream_packet(&request, &mut pending)?
                {
                    let Some(peer) = *peer.lock().await else {
                        continue;
                    };
                    session.record_download(payload.len()).await?;
                    let response = match uot::encode_socks_udp_packet(&source, &payload) {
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
                let read = remote_reader
                    .read(&mut buffer)
                    .await
                    .context("read Shadowsocks UOT stream")?;
                if read == 0 {
                    return Ok::<(), anyhow::Error>(());
                }
                pending.extend_from_slice(&buffer[..read]);
                ensure!(
                    pending.len() <= uot::MAX_STREAM_PENDING,
                    "Shadowsocks UOT pending buffer exceeds limit"
                );
            }
        }
    };
    let control_closed = async {
        let mut buffer = [0u8; 1];
        loop {
            if control
                .read(&mut buffer)
                .await
                .context("read Shadowsocks UOT control connection")?
                == 0
            {
                return Ok::<(), anyhow::Error>(());
            }
        }
    };

    tokio::select! {
        result = udp_to_stream => result,
        result = stream_to_udp => result,
        result = control_closed => result,
    }
}

async fn relay_shadowsocks_uot_stream<S>(
    mut inbound: ProxyServerStream<S>,
    target: ProxyTarget,
    session: CoreSession,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut pending = bytes::BytesMut::new();
    let request = if uot::is_legacy_magic_target(&target) {
        uot::legacy_associate_request()
    } else {
        let mut buffer = [0u8; 1024];
        tokio::time::timeout(SHADOWSOCKS_UOT_REQUEST_TIMEOUT, async {
            loop {
                let read = inbound
                    .read(&mut buffer)
                    .await
                    .context("read Shadowsocks UOT request")?;
                ensure!(read > 0, "Shadowsocks UOT stream closed before request");
                pending.extend_from_slice(&buffer[..read]);
                ensure!(
                    pending.len() <= SHADOWSOCKS_UOT_REQUEST_MAX_PENDING,
                    "Shadowsocks UOT request exceeds pending limit"
                );
                if let Some(request) = uot::take_v2_request(&mut pending)? {
                    break Ok::<_, anyhow::Error>(request);
                }
            }
        })
        .await
        .context("Shadowsocks UOT request timed out")??
    };
    let udp = Arc::new(
        crate::server_routing::RoutedUdpSocket::bind_dual_stack()
            .await
            .context("bind Shadowsocks UOT UDP socket")?,
    );
    tracing::debug!("Shadowsocks serving UDP-over-TCP");
    let (mut reader, mut writer) = tokio::io::split(inbound);
    let downlink_is_connect = request.is_connect;
    let downlink_destination = request.destination.clone();
    let cancellation = session.clone();

    let uplink = {
        let udp = udp.clone();
        let uplink_session = session.clone();
        async move {
            let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
            loop {
                while let Some((destination, payload, connected)) =
                    uot::take_stream_packet(&request, &mut pending)?
                {
                    let target = if connected {
                        &request.destination
                    } else {
                        &destination
                    };
                    if let Err(error) = udp
                        .send_routed_counted(&uplink_session, target, &payload)
                        .await
                    {
                        tracing::debug!(?error, "send Shadowsocks UOT payload failed; dropping");
                    }
                }
                let read = reader
                    .read(&mut buffer)
                    .await
                    .context("read Shadowsocks UOT packet stream")?;
                if read == 0 {
                    return Ok::<(), anyhow::Error>(());
                }
                pending.extend_from_slice(&buffer[..read]);
                ensure!(
                    pending.len() <= uot::MAX_STREAM_PENDING,
                    "Shadowsocks UOT pending buffer exceeds limit"
                );
            }
        }
    };
    let downlink = async move {
        loop {
            // Encode before charging so an encode failure does
            // not bill an undelivered packet.
            let (payload_len, packet) = if downlink_is_connect {
                let (_source, payload) = udp
                    .recv_from_expected(&downlink_destination, &session)
                    .await
                    .context("receive connected Shadowsocks UOT payload")?;
                (payload.len(), uot::encode_connect_packet(&payload)?)
            } else {
                let (source, payload) = udp
                    .recv()
                    .await
                    .context("receive Shadowsocks UOT payload")?;
                (
                    payload.len(),
                    uot::encode_associate_packet(&source, &payload)?,
                )
            };
            session.record_download(payload_len).await?;
            crate::relay::write_frame_counted(&mut writer, &packet, payload_len, &session, false)
                .await
                .context("write Shadowsocks UOT response packet")?;
        }
    };

    tokio::select! {
        _ = cancellation.cancelled() => bail!("core session cancelled"),
        result = uplink => result,
        result = downlink => result,
    }
}

async fn connect_shadowsocks_udp_server(
    runtime: &ShadowsocksRuntime,
) -> Result<ProxySocket<ShadowsocksUdpSocket>> {
    let server_addr =
        crate::io_util::lookup_host_timeout(runtime.server_host.as_str(), runtime.server_port)
            .await
            .with_context(|| {
                format!(
                    "resolve Shadowsocks UDP server {}:{}",
                    runtime.server_host, runtime.server_port
                )
            })?
            .into_iter()
            .next()
            .with_context(|| {
                format!(
                    "Shadowsocks UDP server resolved to no addresses: {}:{}",
                    runtime.server_host, runtime.server_port
                )
            })?;
    let bind_addr = if server_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let udp = socket_protect::bind_udp_std(bind_addr)
        .with_context(|| format!("bind protected Shadowsocks UDP socket on {bind_addr}"))?;
    let udp = UdpSocket::from_std(udp).context("create tokio Shadowsocks UDP socket")?;
    udp.connect(server_addr)
        .await
        .with_context(|| format!("connect Shadowsocks UDP server {server_addr}"))?;
    Ok(ProxySocket::from_socket(
        UdpSocketType::Client,
        runtime.context.clone(),
        &runtime.server,
        ShadowsocksUdpSocket::from(udp),
    ))
}

fn shadowsocks_address(target: &ProxyTarget) -> ShadowsocksAddress {
    match target {
        ProxyTarget::Ip(addr) => {
            ShadowsocksAddress::SocketAddress(crate::protocol::canonicalize_socket_addr(*addr))
        }
        ProxyTarget::Domain(host, port) => {
            ShadowsocksAddress::DomainNameAddress(host.clone(), *port)
        }
    }
}

fn canonicalize_ss_address(addr: ShadowsocksAddress) -> ShadowsocksAddress {
    match addr {
        ShadowsocksAddress::SocketAddress(socket) => {
            ShadowsocksAddress::SocketAddress(crate::protocol::canonicalize_socket_addr(socket))
        }
        other => other,
    }
}

fn proxy_target(target: &ShadowsocksAddress) -> ProxyTarget {
    match target {
        ShadowsocksAddress::SocketAddress(addr) => ProxyTarget::Ip(*addr),
        ShadowsocksAddress::DomainNameAddress(host, port) => {
            ProxyTarget::Domain(host.clone(), *port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ss_nat_capacity_enforces_global_and_per_user_caps() {
        let mut users: Vec<String> = (0..MAX_SS_UDP_NAT_PER_USER)
            .map(|_| "alice".to_string())
            .collect();
        // Alice is at her per-user cap; bob is unaffected.
        assert!(
            ensure_ss_nat_capacity(users.len(), users.iter().map(String::as_str), "alice").is_err()
        );
        assert!(
            ensure_ss_nat_capacity(users.len(), users.iter().map(String::as_str), "bob").is_ok()
        );
        // Fill the table to the global cap: everyone is refused.
        for id in 0..(MAX_SS_UDP_NAT - MAX_SS_UDP_NAT_PER_USER) {
            users.push(format!("user{id}"));
        }
        assert_eq!(users.len(), MAX_SS_UDP_NAT);
        assert!(
            ensure_ss_nat_capacity(users.len(), users.iter().map(String::as_str), "bob").is_err()
        );
    }
}
