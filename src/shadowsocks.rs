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
use std::collections::HashMap;
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio::time::timeout;

const SHADOWSOCKS_UDP_SESSION_TIMEOUT: Duration = Duration::from_secs(60);

type SsUdpNatTable = Arc<Mutex<HashMap<(String, SocketAddr, u64), Arc<SsUdpNat>>>>;

#[derive(Clone, Debug)]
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

#[derive(Clone, Debug)]
pub struct ShadowsocksServerConfig {
    pub listen: SocketAddr,
    pub method: String,
    pub password: String,
    pub users: Vec<String>,
    pub tcp: bool,
    pub udp: bool,
    pub udp_over_tcp: bool,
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
}

struct SsUdpNat {
    socket: Arc<crate::server_routing::RoutedUdpSocket>,
    server_session_id: u64,
    packet_id: AtomicU64,
}

const MAX_SS_UDP_NAT: usize = 1024;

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
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept SOCKS client")?;
        let runtime = runtime.clone();
        let core = core.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_shadowsocks_socks(stream, runtime, core, peer).await {
                tracing::warn!("Shadowsocks SOCKS client {peer} failed: {error:?}");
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
    run_shadowsocks_server_with_core(config, core).await
}

pub async fn run_shadowsocks_server_with_core(
    config: ShadowsocksServerConfig,
    core: ProxyCore,
) -> Result<()> {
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
            accepted = listener.accept() => accepted.context("accept Shadowsocks client")?,
            result = udp_task.join_next(), if !udp_task.is_empty() => {
                return result.context("Shadowsocks UDP task missing")?.context("Shadowsocks UDP task panicked")?;
            }
        };
        let runtime = runtime.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_shadowsocks_tcp_client(stream, runtime, peer).await {
                tracing::warn!("Shadowsocks TCP client {peer} failed: {error:?}");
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
        let runtime = runtime.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_multi_tcp_client(stream, runtime, peer).await {
                tracing::warn!("Shadowsocks multi-user TCP client {peer} failed: {error:?}");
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
    timeout(Duration::from_secs(10), stream.read_exact(&mut prefix))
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
    let target = inbound
        .handshake()
        .await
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
    tracing::info!("Shadowsocks serving TCP {}", target_name(&target));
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
    let mut buffer = vec![0u8; buffer_len];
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
        let session = match shadowsocks_udp_core_session(&runtime, peer, control.as_ref()).await {
            Ok(session) => session,
            Err(error) => {
                tracing::debug!(?error, %peer, "discard unauthorized Shadowsocks UDP packet");
                continue;
            }
        };
        let payload = buffer[..read].to_vec();
        let nat = runtime.udp_nat.clone();
        tokio::spawn(async move {
            if let Err(error) =
                relay_shadowsocks_udp_packet(proxy, peer, target, control, payload, session, nat)
                    .await
            {
                tracing::debug!("Shadowsocks UDP packet from {peer} failed: {error:?}");
            }
        });
    }
}

async fn relay_shadowsocks_udp_packet(
    proxy: Arc<ProxySocket<ShadowsocksUdpSocket>>,
    peer: SocketAddr,
    target: ShadowsocksAddress,
    control: Option<UdpSocketControlData>,
    payload: Vec<u8>,
    session: CoreSession,
    nat: SsUdpNatTable,
) -> Result<()> {
    let client_session_id = control
        .as_ref()
        .map(|control| control.client_session_id)
        .unwrap_or(0);
    let entry = get_or_create_ss_udp_nat(
        nat,
        proxy.clone(),
        peer,
        client_session_id,
        control.clone(),
        session.clone(),
    )
    .await?;
    entry
        .socket
        .send_routed_counted(&session, &proxy_target(&target), &payload)
        .await
        .context("send Shadowsocks UDP payload")?;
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
    let key = (session.user_id().to_string(), peer, client_session_id);
    {
        let table = nat.lock().await;
        if let Some(entry) = table.get(&key) {
            return Ok(entry.clone());
        }
        ensure!(
            table.len() < MAX_SS_UDP_NAT,
            "Shadowsocks UDP NAT table exceeds {MAX_SS_UDP_NAT} sessions"
        );
    }
    let outbound = crate::server_routing::RoutedUdpSocket::bind_dual_stack()
        .await
        .context("bind Shadowsocks UDP NAT socket")?;
    let mut server_session_id_buf = [0u8; 8];
    getrandom::fill(&mut server_session_id_buf)
        .context("generate Shadowsocks UDP server_session_id")?;
    let entry = Arc::new(SsUdpNat {
        socket: Arc::new(outbound),
        server_session_id: u64::from_be_bytes(server_session_id_buf),
        packet_id: AtomicU64::new(0),
    });
    {
        let mut table = nat.lock().await;
        if let Some(existing) = table.get(&key) {
            return Ok(existing.clone());
        }
        table.insert(key.clone(), entry.clone());
    }
    let recv_entry = entry.clone();
    tokio::spawn(async move {
        if let Err(error) =
            relay_shadowsocks_udp_responses(proxy, peer, control, session, recv_entry).await
        {
            tracing::debug!("Shadowsocks UDP NAT {peer} closed: {error:?}");
        }
        nat.lock().await.remove(&key);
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
        let Ok(received) = received else { break };
        let (source, payload) = received.context("receive Shadowsocks UDP response")?;
        let read = payload.len();
        let buffer = payload;
        let source = canonicalize_ss_address(shadowsocks_address(&source));
        session.record_download(read).await?;
        if let Some(inbound_control) = control.as_ref() {
            let mut response_control = inbound_control.clone();
            response_control.server_session_id = entry.server_session_id;
            response_control.packet_id = entry.packet_id.fetch_add(1, Ordering::Relaxed) + 1;
            proxy
                .send_to_with_ctrl(peer, &source, &response_control, &buffer[..read])
                .await
                .with_context(|| format!("send Shadowsocks UDP response to {peer}"))?;
        } else {
            proxy
                .send_to(peer, &source, &buffer[..read])
                .await
                .with_context(|| format!("send Shadowsocks UDP response to {peer}"))?;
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
            tracing::info!("Shadowsocks proxying {}", target_name(&target));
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
                return handle_shadowsocks_uot_associate(local, runtime).await;
            }
            handle_shadowsocks_udp_associate(local, runtime).await
        }
    }
}

async fn handle_shadowsocks_udp_associate(
    mut control: TcpStream,
    runtime: ShadowsocksRuntime,
) -> Result<()> {
    let bind_ip = match control.local_addr()?.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        ip => ip,
    };
    let udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .with_context(|| format!("bind Shadowsocks SOCKS UDP associate socket on {bind_ip}:0"))?;
    socks::write_reply_with_bind(&mut control, 0x00, udp.local_addr()?).await?;

    let proxy = connect_shadowsocks_udp_server(&runtime).await?;
    let mut peers = HashMap::<ShadowsocksAddress, SocketAddr>::new();
    let udp_buffer_len = MAXIMUM_UDP_PAYLOAD_SIZE + ShadowsocksAddress::max_serialized_len() + 3;
    let mut local_buffer = vec![0u8; udp_buffer_len];
    let mut remote_buffer = vec![0u8; udp_buffer_len];
    let mut control_buffer = [0u8; 1];

    loop {
        tokio::select! {
            read = udp.recv_from(&mut local_buffer) => {
                let (read, peer) = read.context("receive SOCKS UDP packet")?;
                let (target, payload) = uot::parse_socks_udp_packet(&local_buffer[..read])?;
                let target = shadowsocks_address(&target);
                proxy.send(&target, payload).await.context("send Shadowsocks UDP packet")?;
                peers.insert(canonicalize_ss_address(target), peer);
            }
            read = proxy.recv(&mut remote_buffer) => {
                let (read, target, _) = read.context("receive Shadowsocks UDP packet")?;
                let target = canonicalize_ss_address(target);
                let peer = peers
                    .get(&target)
                    .with_context(|| format!("SOCKS UDP peer for {target} is not known"))?;
                let packet = uot::encode_socks_udp_packet(
                    &proxy_target(&target),
                    &remote_buffer[..read],
                )?;
                udp.send_to(&packet, peer)
                    .await
                    .with_context(|| format!("send SOCKS UDP response to {peer}"))?;
            }
            read = control.read(&mut control_buffer) => {
                if read.context("read SOCKS UDP control connection")? == 0 {
                    return Ok(());
                }
            }
        }
    }
}

async fn handle_shadowsocks_uot_associate(
    mut control: TcpStream,
    runtime: ShadowsocksRuntime,
) -> Result<()> {
    let bind_ip = match control.local_addr()?.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        ip => ip,
    };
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
        async move {
            let mut buffer = vec![0u8; u16::MAX as usize + 32];
            loop {
                let (read, next_peer) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive Shadowsocks UOT SOCKS UDP packet")?;
                *peer.lock().await = Some(next_peer);
                let (target, payload) = uot::parse_socks_udp_packet(&buffer[..read])?;
                let packet = uot::encode_associate_packet(&target, payload)?;
                remote_writer
                    .write_all(&packet)
                    .await
                    .context("write Shadowsocks UOT packet")?;
            }
        }
    };
    let stream_to_udp = {
        let udp = udp.clone();
        async move {
            let request = uot::legacy_associate_request();
            let mut pending = Vec::new();
            let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
            loop {
                while let Some((source, payload, _)) =
                    uot::take_stream_packet(&request, &mut pending)?
                {
                    let peer = (*peer.lock().await).context("SOCKS UDP peer is not known yet")?;
                    let response = uot::encode_socks_udp_packet(&source, &payload)?;
                    udp.send_to(&response, peer)
                        .await
                        .with_context(|| format!("send Shadowsocks UOT response to {peer}"))?;
                }
                let read = remote_reader
                    .read(&mut buffer)
                    .await
                    .context("read Shadowsocks UOT stream")?;
                if read == 0 {
                    return Ok::<(), anyhow::Error>(());
                }
                pending.extend_from_slice(&buffer[..read]);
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
    let mut pending = Vec::new();
    let request = if uot::is_legacy_magic_target(&target) {
        uot::legacy_associate_request()
    } else {
        let mut buffer = [0u8; 1024];
        loop {
            let read = inbound
                .read(&mut buffer)
                .await
                .context("read Shadowsocks UOT request")?;
            ensure!(read > 0, "Shadowsocks UOT stream closed before request");
            pending.extend_from_slice(&buffer[..read]);
            if let Some(request) = uot::take_v2_request(&mut pending)? {
                break request;
            }
        }
    };
    let udp = Arc::new(
        crate::server_routing::RoutedUdpSocket::bind_dual_stack()
            .await
            .context("bind Shadowsocks UOT UDP socket")?,
    );
    tracing::info!("Shadowsocks serving UDP-over-TCP");
    let (mut reader, mut writer) = tokio::io::split(inbound);
    let downlink_is_connect = request.is_connect;
    let downlink_destination = request.destination.clone();
    let cancellation = session.clone();

    let uplink = {
        let udp = udp.clone();
        let request = request;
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
                    udp.send_routed_counted(&uplink_session, target, &payload)
                        .await
                        .context("send Shadowsocks UOT payload")?;
                }
                let read = reader
                    .read(&mut buffer)
                    .await
                    .context("read Shadowsocks UOT packet stream")?;
                if read == 0 {
                    return Ok::<(), anyhow::Error>(());
                }
                pending.extend_from_slice(&buffer[..read]);
            }
        }
    };
    let downlink = async move {
        loop {
            let packet = if downlink_is_connect {
                let (_source, payload) = udp
                    .recv_from_expected(&downlink_destination)
                    .await
                    .context("receive connected Shadowsocks UOT payload")?;
                session.record_download(payload.len()).await?;
                uot::encode_connect_packet(&payload)?
            } else {
                let (source, payload) = udp
                    .recv()
                    .await
                    .context("receive Shadowsocks UOT payload")?;
                session.record_download(payload.len()).await?;
                uot::encode_associate_packet(&source, &payload)?
            };
            writer
                .write_all(&packet)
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
    let server_addr = tokio::net::lookup_host((runtime.server_host.as_str(), runtime.server_port))
        .await
        .with_context(|| {
            format!(
                "resolve Shadowsocks UDP server {}:{}",
                runtime.server_host, runtime.server_port
            )
        })?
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

async fn resolve_shadowsocks_address(target: &ShadowsocksAddress) -> Result<SocketAddr> {
    match target {
        ShadowsocksAddress::SocketAddress(addr) => Ok(*addr),
        ShadowsocksAddress::DomainNameAddress(host, port) => {
            tokio::net::lookup_host((host.as_str(), *port))
                .await
                .with_context(|| format!("resolve Shadowsocks UDP target {host}:{port}"))?
                .next()
                .with_context(|| {
                    format!("Shadowsocks UDP target resolved to no addresses: {host}:{port}")
                })
        }
    }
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
