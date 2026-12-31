use crate::core::{CoreSession, ProxyCore, relay_tcp_counted};
use crate::listener::ListenerStopToken;
use crate::protocol::{ProxyTarget, target_name};
use crate::routing::{RouteDecision, RouteNetwork, RouteTable, SharedRouteTable};
use crate::socket_protect;
use crate::socks::{self, SocksRequest};
use crate::uot;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

const ROUTE_UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Cap on per-target UDP sessions per associate (each holds a
/// task + socket + buffers).
const MAX_ROUTE_UDP_SESSIONS: usize = 256;

#[derive(Clone, Debug)]
pub struct RouteProxyConfig {
    pub routes: RouteTable,
    pub upstreams: BTreeMap<String, SocketAddr>,
    /// Refuse direct dials to private/reserved addresses,
    /// including domains resolving into them (audit14 M-B).
    /// Server-side shadow direct/freedom listeners set this
    /// from the operator's block_private; local client route
    /// usage keeps false (the user's own machine, own rules).
    pub private_block: bool,
}

#[derive(Clone, Debug)]
pub struct RouteClientConfig {
    pub listen: SocketAddr,
    pub default: RouteDecision,
    /// See `RouteProxyConfig::private_block` (audit14 M-B).
    pub private_block: bool,
}

#[derive(Clone, Debug)]
pub struct RouteProxyState {
    routes: SharedRouteTable,
    upstreams: Arc<RwLock<BTreeMap<String, SocketAddr>>>,
    core: Option<ProxyCore>,
    private_block: bool,
}

struct UdpCommand {
    target: ProxyTarget,
    payload: Vec<u8>,
    peer: SocketAddr,
}

pub async fn run_route_proxy(listener: TcpListener, config: RouteProxyConfig) -> Result<()> {
    run_route_proxy_with_state(listener, RouteProxyState::from_config(config)).await
}

pub async fn run_route_client(config: RouteClientConfig) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind route client on {}", config.listen))?;
    run_route_client_listener(listener, config).await
}

pub async fn run_route_client_listener(
    listener: TcpListener,
    config: RouteClientConfig,
) -> Result<()> {
    run_route_proxy(
        listener,
        RouteProxyConfig {
            routes: RouteTable {
                default: config.default,
                ..RouteTable::default()
            },
            upstreams: BTreeMap::new(),
            private_block: config.private_block,
        },
    )
    .await
}

pub async fn run_route_proxy_until(
    listener: TcpListener,
    config: RouteProxyConfig,
    stop: ListenerStopToken,
) -> Result<()> {
    run_route_proxy_with_state_until(listener, RouteProxyState::from_config(config), stop).await
}

pub async fn run_route_proxy_with_state(
    listener: TcpListener,
    state: RouteProxyState,
) -> Result<()> {
    run_route_proxy_with_state_until(listener, state, ListenerStopToken::new()).await
}

pub async fn run_route_proxy_with_state_until(
    listener: TcpListener,
    state: RouteProxyState,
    stop: ListenerStopToken,
) -> Result<()> {
    tracing::info!(
        "route proxy listening on socks5://{}",
        listener.local_addr()?
    );
    if let Ok(addr) = listener.local_addr() {
        crate::listener::warn_if_non_loopback_client_listener("route proxy", addr);
    }
    let admission = crate::listener::LocalClientAdmission::new();
    loop {
        let (stream, peer) = tokio::select! {
            _ = stop.stopped() => return Ok(()),
            accepted = crate::listener::accept_tcp(&listener) => accepted.context("accept route client")?,
        };
        let Some(permit) = admission.try_admit() else {
            continue;
        };
        let state = state.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _permit = permit;
            if let Err(error) = handle_route_client(stream, state).await {
                crate::gated_warn!("route client {peer} failed: {error:?}");
            }
        });
    }
}

impl RouteProxyState {
    pub fn new(
        routes: RouteTable,
        upstreams: BTreeMap<String, SocketAddr>,
        core: Option<ProxyCore>,
    ) -> Self {
        Self {
            routes: SharedRouteTable::new(routes),
            upstreams: Arc::new(RwLock::new(upstreams)),
            core,
            private_block: false,
        }
    }

    pub fn from_config(config: RouteProxyConfig) -> Self {
        let mut state = Self::new(config.routes, config.upstreams, None);
        state.private_block = config.private_block;
        state
    }

    pub fn with_private_block(mut self, enabled: bool) -> Self {
        self.private_block = enabled;
        self
    }

    pub fn private_block(&self) -> bool {
        self.private_block
    }

    pub fn with_core(mut self, core: ProxyCore) -> Self {
        self.core = Some(core);
        self
    }

    pub fn route_table(&self) -> SharedRouteTable {
        self.routes.clone()
    }

    pub fn replace_routes(&self, routes: RouteTable) {
        self.routes.replace(routes);
    }

    pub fn replace_upstreams(&self, upstreams: BTreeMap<String, SocketAddr>) {
        *self.upstreams.write().unwrap_or_else(|e| e.into_inner()) = upstreams;
    }

    pub fn set_upstream(&self, tag: impl Into<String>, upstream: SocketAddr) {
        self.upstreams
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tag.into(), upstream);
    }

    pub fn remove_upstream(&self, tag: &str) -> Option<SocketAddr> {
        self.upstreams
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(tag)
    }

    pub fn upstream(&self, tag: &str) -> Option<SocketAddr> {
        self.upstreams
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(tag)
            .copied()
    }

    pub fn upstreams_snapshot(&self) -> BTreeMap<String, SocketAddr> {
        self.upstreams
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn decide(&self, target: &ProxyTarget, network: RouteNetwork) -> RouteDecision {
        self.routes.decide(target, network)
    }

    pub fn try_decide(&self, target: &ProxyTarget, network: RouteNetwork) -> Result<RouteDecision> {
        // Validate before deciding on both TCP and UDP paths, so
        // an invalid domain is never routed to an outbound.
        target.validate()?;
        self.routes.try_decide(target, network)
    }

    pub fn core(&self) -> Option<&ProxyCore> {
        self.core.as_ref()
    }
}

async fn handle_route_client(mut local: TcpStream, state: RouteProxyState) -> Result<()> {
    let peer = local.peer_addr()?;
    let session = if let Some(core) = state.core() {
        Some(core.open_session_from("default", peer).await?)
    } else {
        None
    };
    match socks::read_request(&mut local).await? {
        SocksRequest::Connect(target) => {
            let decision = state.try_decide(&target, RouteNetwork::Tcp)?;
            match decision {
                RouteDecision::Direct => {
                    let remote = match connect_direct(&target, state.private_block).await {
                        Ok(remote) => remote,
                        Err(error) => {
                            let _ =
                                socks::write_reply(&mut local, socks::reply_code_for_error(&error))
                                    .await;
                            return Err(error);
                        }
                    };
                    socks::write_reply(&mut local, socks::REPLY_SUCCEEDED).await?;
                    tracing::debug!("routing {} direct", target_name(&target));
                    // Both legs are bare TcpStreams: splice
                    // in-kernel (counted when a session exists,
                    // disabled-session otherwise). The streams
                    // are consumed, so the old post-relay RST
                    // nudge is gone; close on drop is the signal.
                    relay_tcp_counted(
                        local,
                        remote,
                        session.unwrap_or_else(CoreSession::disabled),
                        "route",
                    )
                    .await
                    .context("relay direct route")
                }
                RouteDecision::Block => {
                    socks::write_reply(&mut local, socks::REPLY_NOT_ALLOWED).await?;
                    bail!("route blocked {}", target_name(&target))
                }
                RouteDecision::Proxy(tag) => {
                    let Some(upstream) = state.upstream(&tag) else {
                        let _ = socks::write_reply(&mut local, socks::REPLY_GENERAL_FAILURE).await;
                        bail!("route outbound {tag} was not started");
                    };
                    let remote = match socks::connect_tcp(upstream, &target).await {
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
                    tracing::debug!("routing {} via {tag}", target_name(&target));
                    relay_tcp_counted(
                        local,
                        remote,
                        session.unwrap_or_else(CoreSession::disabled),
                        "route",
                    )
                    .await
                    .with_context(|| format!("relay route via {tag}"))
                }
            }
        }
        SocksRequest::UdpAssociate => handle_udp_associate(local, state, session).await,
    }
}

fn private_blocked(addr: SocketAddr) -> bool {
    crate::routing::is_private_blocked_ip(crate::srs::canonical_ip(addr.ip()))
}

async fn connect_direct(target: &ProxyTarget, private_block: bool) -> Result<TcpStream> {
    if !private_block {
        return socket_protect::connect_proxy_target(target).await;
    }
    // audit14 M-B: this listener IS the egress for shadow
    // direct/freedom outbounds, so it must apply the same
    // private-space policy dial_decision applies to Direct:
    // literal check + resolve-and-filter, dial the checked
    // address (no re-resolution TOCTOU).
    match target {
        ProxyTarget::Ip(addr) => {
            if private_blocked(*addr) {
                bail!(
                    "routing rule blocks {} (private address)",
                    target_name(target)
                );
            }
            socket_protect::connect_proxy_target(target).await
        }
        ProxyTarget::Domain(host, port) => {
            // audit16 L14: one 15s deadline covers DNS + dial.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            let addrs = tokio::time::timeout(
                Duration::from_secs(5)
                    .min(deadline.saturating_duration_since(tokio::time::Instant::now())),
                socket_protect::resolve_host_non_fakeip(host, *port),
            )
            .await
            .with_context(|| format!("resolve {host}:{port} timed out"))?
            .with_context(|| format!("resolve {host}:{port}"))?;
            let mut allowed: Vec<SocketAddr> = Vec::new();
            for addr in addrs {
                if !private_blocked(addr) && !allowed.contains(&addr) {
                    allowed.push(addr);
                }
                if allowed.len() >= 8 {
                    break;
                }
            }
            if allowed.is_empty() {
                bail!(
                    "routing rule blocks {} (resolves to a private address)",
                    target_name(target)
                );
            }
            // audit15 L-11: 15s TOTAL across candidates (was
            // 15s each); audit16 L14 starts it before DNS.
            let mut last_error = None;
            for addr in allowed {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, socket_protect::connect_tcp_addr(addr)).await
                {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(error)) => last_error = Some(error),
                    Err(_) => {
                        last_error = Some(anyhow::anyhow!("connect {addr} timed out"));
                    }
                }
            }
            Err(last_error.unwrap_or_else(|| anyhow::anyhow!("connect failed")))
                .with_context(|| format!("connect {}", target_name(target)))
        }
    }
}

async fn handle_udp_associate(
    mut control: TcpStream,
    state: RouteProxyState,
    session: Option<CoreSession>,
) -> Result<()> {
    // An unspecified control address must not expose the UDP
    // relay on every interface (v6 `::` included): bind loopback.
    // A specific local address (LAN-facing listener) is kept so
    // the control peer can reach it; peer binding below is what
    // keeps third parties from using it.
    let bind_ip = match control.local_addr()?.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let raw_udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .with_context(|| format!("bind route UDP associate socket on {bind_ip}:0"))?;
    let _ = socket_protect::disable_windows_udp_connreset(&raw_udp);
    let udp = Arc::new(raw_udp);
    socks::write_reply_with_bind(&mut control, 0x00, udp.local_addr()?).await?;
    tracing::info!("route UDP associate listening on {}", udp.local_addr()?);

    let mut sessions = BTreeMap::<String, mpsc::Sender<UdpCommand>>::new();
    let mut packet = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 512);
    let mut control_probe = [0u8; 1];
    let mut sweep_counter = 0u32;

    // The session opened for the control connection is the one
    // session for this associate (opening a second one doubled
    // online/device counts).
    let control_peer_ip = crate::protocol::canonical_ip(control.peer_addr()?.ip());

    loop {
        tokio::select! {
            received = udp.recv_from(&mut packet) => {
                let (read, peer) = received.context("receive route UDP packet")?;
                // Peer binding: only the control connection's peer
                // may use this associate. Anyone else who can reach
                // the UDP port is dropped, not relayed/billed.
                if !crate::protocol::udp_peer_allowed(Some(control_peer_ip), peer.ip()) {
                    tracing::debug!(%peer, "dropping route UDP packet from non-control peer");
                    continue;
                }
                sweep_counter = sweep_counter.wrapping_add(1);
                if sweep_counter & 0x3f == 0 {
                    sessions.retain(|_, tx| !tx.is_closed());
                }
                // One malformed/unroutable packet drops that packet,
                // never the whole associate.
                let (target, payload) = match uot::parse_socks_udp_packet(&packet[..read]) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        tracing::debug!(%error, "dropping malformed route UDP packet");
                        continue;
                    }
                };
                let decision = match state.try_decide(&target, RouteNetwork::Udp) {
                    Ok(decision) => decision,
                    Err(error) => {
                        tracing::debug!(%error, "dropping unroutable route UDP packet");
                        continue;
                    }
                };
                match decision {
                    RouteDecision::Direct => {
                        let key = format!("direct:{}", target_name(&target));
                        let cmd = UdpCommand {
                            target: target.clone(),
                            payload: payload.to_vec(),
                            peer,
                        };
                        let tx = match sessions.get(&key) {
                            Some(existing) if !existing.is_closed() => existing.clone(),
                            _ => {
                                sessions.retain(|_, tx| !tx.is_closed());
                                if sessions.len() >= MAX_ROUTE_UDP_SESSIONS {
                                    tracing::debug!("route UDP session cap reached; dropping packet");
                                    continue;
                                }
                                let fresh = spawn_direct_udp_session(
                                    target.clone(),
                                    udp.clone(),
                                    session.clone(),
                                    state.private_block,
                                );
                                sessions.insert(key.clone(), fresh.clone());
                                fresh
                            }
                        };
                        // try_send: a slow session queue drops this
                        // UDP packet instead of stalling the whole
                        // associate loop behind it.
                        // Full queue: drop this packet but keep
                        // the session (removing it orphaned the
                        // task and broke NAT source continuity).
                        // Only a closed channel removes it.
                        if let Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) =
                            tx.try_send(cmd)
                        {
                            sessions.remove(&key);
                        }
                    }
                    RouteDecision::Block => {
                        tracing::debug!("blocking UDP {}", target_name(&target));
                    }
                    RouteDecision::Proxy(tag) => {
                        let Some(upstream) = state.upstream(&tag) else {
                            tracing::debug!("route UDP outbound {tag} was not started; dropping packet");
                            continue;
                        };
                        let key = format!("proxy:{tag}@{upstream}");
                        let cmd = UdpCommand {
                            target,
                            payload: payload.to_vec(),
                            peer,
                        };
                        let tx = match sessions.get(&key) {
                            Some(existing) if !existing.is_closed() => existing.clone(),
                            _ => {
                                sessions.retain(|_, tx| !tx.is_closed());
                                if sessions.len() >= MAX_ROUTE_UDP_SESSIONS {
                                    tracing::debug!("route UDP session cap reached; dropping packet");
                                    continue;
                                }
                                let fresh = spawn_proxy_udp_session(
                                    tag.clone(),
                                    upstream,
                                    udp.clone(),
                                    session.clone(),
                                );
                                sessions.insert(key.clone(), fresh.clone());
                                fresh
                            }
                        };
                        // Full queue: drop this packet but keep
                        // the session (removing it orphaned the
                        // task and broke NAT source continuity).
                        // Only a closed channel removes it.
                        if let Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) =
                            tx.try_send(cmd)
                        {
                            sessions.remove(&key);
                        }
                    }
                }
            }
            read = control.read(&mut control_probe) => {
                if read.context("read route UDP control connection")? == 0 {
                    return Ok(());
                }
            }
        }
    }
}

fn spawn_direct_udp_session(
    target: ProxyTarget,
    client_udp: Arc<UdpSocket>,
    session: Option<crate::core::CoreSession>,
    private_block: bool,
) -> mpsc::Sender<UdpCommand> {
    let (tx, rx) = mpsc::channel(32);
    crate::client_tasks::spawn_client_task(async move {
        if let Err(error) =
            run_direct_udp_session(target, rx, client_udp, session, private_block).await
        {
            tracing::warn!("direct UDP route session failed: {error:?}");
        }
    });
    tx
}

fn spawn_proxy_udp_session(
    tag: String,
    upstream: SocketAddr,
    client_udp: Arc<UdpSocket>,
    session: Option<crate::core::CoreSession>,
) -> mpsc::Sender<UdpCommand> {
    let (tx, rx) = mpsc::channel(32);
    crate::client_tasks::spawn_client_task(async move {
        if let Err(error) = run_proxy_udp_session(&tag, upstream, rx, client_udp, session).await {
            tracing::warn!("proxy UDP route session {tag} failed: {error:?}");
        }
    });
    tx
}

async fn run_direct_udp_session(
    target: ProxyTarget,
    mut rx: mpsc::Receiver<UdpCommand>,
    client_udp: Arc<UdpSocket>,
    session: Option<crate::core::CoreSession>,
    private_block: bool,
) -> Result<()> {
    let remote = resolve_udp_target(&target, private_block).await?;
    if socket_protect::is_fake_ip(remote.ip()) {
        bail!("refusing direct UDP route to synthetic FakeIP {remote}");
    }
    let bind = if remote.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = socket_protect::bind_udp(bind).await?;
    let mut peer = None;
    let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize);
    let idle_sleep = tokio::time::sleep(ROUTE_UDP_SESSION_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);
    loop {
        tokio::select! {
            _ = &mut idle_sleep => {
                return Ok(());
            }
            command = rx.recv() => {
                let Some(command) = command else {
                    return Ok(());
                };
                idle_sleep.as_mut().reset(tokio::time::Instant::now() + ROUTE_UDP_SESSION_IDLE_TIMEOUT);
                peer = Some(command.peer);
                if let Some(session) = &session {
                    session.record_upload(command.payload.len()).await?;
                }
                if let Err(error) = socket.send_to(&command.payload, remote).await {
                    if let Some(session) = &session {
                        session.unrecord_upload(command.payload.len());
                    }
                    return Err(error).with_context(|| {
                        format!("send direct UDP {}", target_name(&command.target))
                    });
                }
            }
            received = socket.recv_from(&mut buffer) => {
                let (read, source) = received.context("receive direct UDP response")?;
                // Fixed-target session: only the target itself may
                // reply. Other sources are dropped unbilled.
                if crate::protocol::canonicalize_socket_addr(source)
                    != crate::protocol::canonicalize_socket_addr(remote)
                {
                    tracing::debug!(%source, "dropping direct UDP reply from unexpected source");
                    continue;
                }
                idle_sleep.as_mut().reset(tokio::time::Instant::now() + ROUTE_UDP_SESSION_IDLE_TIMEOUT);
                if let Some(session) = &session {
                    session.record_download(read).await?;
                }
                let response = match uot::encode_socks_udp_packet(
                    &ProxyTarget::Ip(source),
                    &buffer[..read],
                ) {
                    Ok(response) => response,
                    Err(error) => {
                        if let Some(session) = &session {
                            session.unrecord_download(read);
                        }
                        return Err(error);
                    }
                };
                let Some(peer) = peer else {
                    if let Some(session) = &session {
                        session.unrecord_download(read);
                    }
                    continue;
                };
                if let Err(error) = client_udp.send_to(&response, peer).await {
                    if let Some(session) = &session {
                        session.unrecord_download(read);
                    }
                    return Err(error)
                        .with_context(|| format!("send direct UDP response to {peer}"));
                }
            }
        }
    }
}

async fn run_proxy_udp_session(
    tag: &str,
    upstream: SocketAddr,
    mut rx: mpsc::Receiver<UdpCommand>,
    client_udp: Arc<UdpSocket>,
    session: Option<crate::core::CoreSession>,
) -> Result<()> {
    let association = socks::udp_associate(upstream).await?;
    let _control = association.control;
    let socket = association.udp;
    let bind = association.bind;
    let mut peer = None;
    let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 512);
    let idle_sleep = tokio::time::sleep(ROUTE_UDP_SESSION_IDLE_TIMEOUT);
    tokio::pin!(idle_sleep);
    loop {
        tokio::select! {
            _ = &mut idle_sleep => {
                return Ok(());
            }
            command = rx.recv() => {
                let Some(command) = command else {
                    return Ok(());
                };
                idle_sleep.as_mut().reset(tokio::time::Instant::now() + ROUTE_UDP_SESSION_IDLE_TIMEOUT);
                peer = Some(command.peer);
                if let Some(session) = &session {
                    session.record_upload(command.payload.len()).await?;
                }
                let packet = match uot::encode_socks_udp_packet(&command.target, &command.payload)
                {
                    Ok(packet) => packet,
                    Err(error) => {
                        if let Some(session) = &session {
                            session.unrecord_upload(command.payload.len());
                        }
                        return Err(error);
                    }
                };
                if let Err(error) = socket.send_to(&packet, bind).await {
                    if let Some(session) = &session {
                        session.unrecord_upload(command.payload.len());
                    }
                    return Err(error)
                        .with_context(|| format!("send UDP route via {tag}"));
                }
            }
            received = socket.recv_from(&mut buffer) => {
                let (read, source_addr) =
                    received.with_context(|| format!("receive UDP route via {tag}"))?;
                if crate::protocol::canonicalize_socket_addr(source_addr)
                    != crate::protocol::canonicalize_socket_addr(bind)
                {
                    tracing::debug!(%source_addr, "dropping UDP route reply from non-association source");
                    continue;
                }
                idle_sleep.as_mut().reset(tokio::time::Instant::now() + ROUTE_UDP_SESSION_IDLE_TIMEOUT);
                let (source, payload) = match uot::parse_socks_udp_packet(&buffer[..read]) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        tracing::debug!(%error, "dropping malformed UDP route reply");
                        continue;
                    }
                };
                // Bill payload only, symmetric with the upload side
                // (the SOCKS UDP header is not user traffic).
                if let Some(session) = &session {
                    session.record_download(payload.len()).await?;
                }
                let response = match uot::encode_socks_udp_packet(&source, payload) {
                    Ok(response) => response,
                    Err(_error) => {
                        if let Some(session) = &session {
                            session.unrecord_download(payload.len());
                        }
                        continue;
                    }
                };
                let Some(peer) = peer else {
                    if let Some(session) = &session {
                        session.unrecord_download(payload.len());
                    }
                    continue;
                };
                if let Err(error) = client_udp.send_to(&response, peer).await {
                    if let Some(session) = &session {
                        session.unrecord_download(payload.len());
                    }
                    return Err(error)
                        .with_context(|| format!("send UDP route response to {peer}"));
                }
            }
        }
    }
}

async fn resolve_udp_target(target: &ProxyTarget, private_block: bool) -> Result<SocketAddr> {
    match target {
        ProxyTarget::Ip(addr) => {
            if socket_protect::is_fake_ip(addr.ip()) {
                bail!("refusing UDP resolution to synthetic FakeIP {addr}");
            }
            if private_block && private_blocked(*addr) {
                bail!(
                    "routing rule blocks {} (private address)",
                    target_name(target)
                );
            }
            Ok(*addr)
        }
        ProxyTarget::Domain(host, port) => {
            let addrs = tokio::time::timeout(
                Duration::from_secs(5),
                socket_protect::resolve_host_non_fakeip(host, *port),
            )
            .await
            .with_context(|| format!("resolve UDP target {host}:{port} timed out"))?
            .with_context(|| format!("resolve UDP target {host}:{port}"))?;
            // audit14 M-B: filter private answers before picking.
            let allowed: Vec<SocketAddr> = addrs
                .into_iter()
                .filter(|addr| !private_block || !private_blocked(*addr))
                .collect();
            if allowed.is_empty() {
                bail!(
                    "routing rule blocks {} (resolves to a private address)",
                    target_name(target)
                );
            }
            allowed
                .iter()
                .copied()
                .find(SocketAddr::is_ipv4)
                .or_else(|| allowed.first().copied())
                .with_context(|| format!("UDP target resolved to no addresses: {host}:{port}"))
        }
    }
}

#[cfg(test)]
mod tests;
