use crate::core::{ProxyCore, relay_bidirectional_counted};
use crate::listener::ListenerStopToken;
use crate::protocol::{ProxyTarget, target_name};
use crate::routing::{RouteDecision, RouteNetwork, RouteTable, SharedRouteTable};
use crate::socket_protect;
use crate::socks::{self, SocksRequest};
use crate::uot;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

const ROUTE_UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Debug)]
pub struct RouteProxyConfig {
    pub routes: RouteTable,
    pub upstreams: BTreeMap<String, SocketAddr>,
}

#[derive(Clone, Debug)]
pub struct RouteClientConfig {
    pub listen: SocketAddr,
    pub default: RouteDecision,
}

#[derive(Clone, Debug)]
pub struct RouteProxyState {
    routes: SharedRouteTable,
    upstreams: Arc<RwLock<BTreeMap<String, SocketAddr>>>,
    core: Option<ProxyCore>,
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
    loop {
        let (stream, peer) = tokio::select! {
            _ = stop.stopped() => return Ok(()),
            accepted = crate::listener::accept_tcp(&listener) => accepted.context("accept route client")?,
        };
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_route_client(stream, state).await {
                tracing::warn!("route client {peer} failed: {error:?}");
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
        }
    }

    pub fn from_config(config: RouteProxyConfig) -> Self {
        Self::new(config.routes, config.upstreams, None)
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
        *self
            .upstreams
            .write()
            .expect("route upstreams lock poisoned") = upstreams;
    }

    pub fn set_upstream(&self, tag: impl Into<String>, upstream: SocketAddr) {
        self.upstreams
            .write()
            .expect("route upstreams lock poisoned")
            .insert(tag.into(), upstream);
    }

    pub fn remove_upstream(&self, tag: &str) -> Option<SocketAddr> {
        self.upstreams
            .write()
            .expect("route upstreams lock poisoned")
            .remove(tag)
    }

    pub fn upstream(&self, tag: &str) -> Option<SocketAddr> {
        self.upstreams
            .read()
            .expect("route upstreams lock poisoned")
            .get(tag)
            .copied()
    }

    pub fn upstreams_snapshot(&self) -> BTreeMap<String, SocketAddr> {
        self.upstreams
            .read()
            .expect("route upstreams lock poisoned")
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
                    let mut remote = match connect_direct(&target).await {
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
                    let relay_res = if let Some(session) = session {
                        relay_bidirectional_counted(&mut local, &mut remote, session, "route")
                            .await
                            .context("relay direct recorded route")
                    } else {
                        copy_bidirectional(&mut local, &mut remote)
                            .await
                            .map(|_| ())
                            .context("relay direct route")
                    };
                    if let Err(error) = &relay_res
                        && socket_protect::is_connection_reset_error(error)
                    {
                        socket_protect::reset_tcp_stream(&local);
                        socket_protect::reset_tcp_stream(&remote);
                    }
                    relay_res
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
                    let mut remote = match socks::connect_tcp(upstream, &target).await {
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
                    let relay_res = if let Some(session) = session {
                        relay_bidirectional_counted(&mut local, &mut remote, session, "route")
                            .await
                            .with_context(|| format!("relay recorded route via {tag}"))
                    } else {
                        copy_bidirectional(&mut local, &mut remote)
                            .await
                            .map(|_| ())
                            .with_context(|| format!("relay route via {tag}"))
                    };
                    if let Err(error) = &relay_res
                        && socket_protect::is_connection_reset_error(error)
                    {
                        socket_protect::reset_tcp_stream(&local);
                        socket_protect::reset_tcp_stream(&remote);
                    }
                    relay_res
                }
            }
        }
        SocksRequest::UdpAssociate => handle_udp_associate(local, state).await,
    }
}

async fn connect_direct(target: &ProxyTarget) -> Result<TcpStream> {
    socket_protect::connect_proxy_target(target).await
}

async fn handle_udp_associate(mut control: TcpStream, state: RouteProxyState) -> Result<()> {
    let bind_ip = match control.local_addr()?.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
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

    let peer = control.peer_addr()?;
    let session = if let Some(core) = state.core() {
        Some(core.open_session_from("default", peer).await?)
    } else {
        None
    };

    loop {
        tokio::select! {
            received = udp.recv_from(&mut packet) => {
                let (read, peer) = received.context("receive route UDP packet")?;
                sweep_counter = sweep_counter.wrapping_add(1);
                if sweep_counter & 0x3f == 0 {
                    sessions.retain(|_, tx| !tx.is_closed());
                }
                let (target, payload) = uot::parse_socks_udp_packet(&packet[..read])?;
                match state.try_decide(&target, RouteNetwork::Udp)? {
                    RouteDecision::Direct => {
                        let key = format!("direct:{}", target_name(&target));
                        let cmd = UdpCommand {
                            target: target.clone(),
                            payload: payload.to_vec(),
                            peer,
                        };
                        let mut tx = match sessions.get(&key) {
                            Some(existing) if !existing.is_closed() => existing.clone(),
                            _ => {
                                let fresh = spawn_direct_udp_session(
                                    target.clone(),
                                    udp.clone(),
                                    session.clone(),
                                );
                                sessions.insert(key.clone(), fresh.clone());
                                fresh
                            }
                        };
                        if let Err(err) = tx.send(cmd).await {
                            let fresh = spawn_direct_udp_session(target, udp.clone(), session.clone());
                            sessions.insert(key, fresh.clone());
                            tx = fresh;
                            let _ = tx.send(err.0).await;
                        }
                    }
                    RouteDecision::Block => {
                        tracing::debug!("blocking UDP {}", target_name(&target));
                    }
                    RouteDecision::Proxy(tag) => {
                        let upstream = state
                            .upstream(&tag)
                            .with_context(|| format!("route UDP outbound {tag} was not started"))?;
                        let key = format!("proxy:{tag}@{upstream}");
                        let cmd = UdpCommand {
                            target,
                            payload: payload.to_vec(),
                            peer,
                        };
                        let mut tx = match sessions.get(&key) {
                            Some(existing) if !existing.is_closed() => existing.clone(),
                            _ => {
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
                        if let Err(err) = tx.send(cmd).await {
                            let fresh =
                                spawn_proxy_udp_session(tag, upstream, udp.clone(), session.clone());
                            sessions.insert(key, fresh.clone());
                            tx = fresh;
                            let _ = tx.send(err.0).await;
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
) -> mpsc::Sender<UdpCommand> {
    let (tx, rx) = mpsc::channel(32);
    tokio::spawn(async move {
        if let Err(error) = run_direct_udp_session(target, rx, client_udp, session).await {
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
    tokio::spawn(async move {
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
) -> Result<()> {
    let remote = resolve_udp_target(&target).await?;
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
                socket.send_to(&command.payload, remote)
                    .await
                    .with_context(|| format!("send direct UDP {}", target_name(&command.target)))?;
            }
            received = socket.recv_from(&mut buffer) => {
                let (read, source) = received.context("receive direct UDP response")?;
                idle_sleep.as_mut().reset(tokio::time::Instant::now() + ROUTE_UDP_SESSION_IDLE_TIMEOUT);
                if let Some(session) = &session {
                    session.record_download(read).await?;
                }
                let response = uot::encode_socks_udp_packet(
                    &ProxyTarget::Ip(source),
                    &buffer[..read],
                )?;
                let peer = peer.context("route UDP client peer is not known yet")?;
                client_udp.send_to(&response, peer)
                    .await
                    .with_context(|| format!("send direct UDP response to {peer}"))?;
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
                let packet = uot::encode_socks_udp_packet(&command.target, &command.payload)?;
                socket.send_to(&packet, bind)
                    .await
                    .with_context(|| format!("send UDP route via {tag}"))?;
            }
            received = socket.recv_from(&mut buffer) => {
                let (read, _) = received.with_context(|| format!("receive UDP route via {tag}"))?;
                idle_sleep.as_mut().reset(tokio::time::Instant::now() + ROUTE_UDP_SESSION_IDLE_TIMEOUT);
                if let Some(session) = &session {
                    session.record_download(read).await?;
                }
                let (source, payload) = uot::parse_socks_udp_packet(&buffer[..read])?;
                let response = uot::encode_socks_udp_packet(&source, payload)?;
                let peer = peer.context("route UDP client peer is not known yet")?;
                client_udp.send_to(&response, peer)
                    .await
                    .with_context(|| format!("send UDP route response to {peer}"))?;
            }
        }
    }
}

async fn resolve_udp_target(target: &ProxyTarget) -> Result<SocketAddr> {
    match target {
        ProxyTarget::Ip(addr) => {
            if socket_protect::is_fake_ip(addr.ip()) {
                bail!("refusing UDP resolution to synthetic FakeIP {addr}");
            }
            Ok(*addr)
        }
        ProxyTarget::Domain(host, port) => {
            let addrs = socket_protect::resolve_host_non_fakeip(host, *port)
                .await
                .with_context(|| format!("resolve UDP target {host}:{port}"))?;
            addrs
                .iter()
                .copied()
                .find(SocketAddr::is_ipv4)
                .or_else(|| addrs.first().copied())
                .with_context(|| format!("UDP target resolved to no addresses: {host}:{port}"))
        }
    }
}

#[cfg(test)]
mod tests;
