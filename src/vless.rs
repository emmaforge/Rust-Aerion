use crate::core::{CoreSession, ProxyCore, relay_bidirectional_counted, relay_tcp_counted};
use crate::protocol::{ProxyTarget, parse_uuid, target_name};
use crate::tls::{ServerTlsAcceptor, ServerTlsMaterial, TlsEchServerKeys};
use crate::vless_encryption::VlessEncryptionServer;
use crate::{
    reality, reality_tls_client, socket_protect, socks, tls, uot, utls, vless_mux, vless_transport,
    vless_vision, vless_xudp,
};
use anyhow::{Context, Result, bail, ensure};
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Notify};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use vless_transport::{VlessTransportConfig, VlessTransportKind};
use vless_vision::{
    VisionControl,
    tls::{RecordIo, VisionTlsStream},
};

const VERSION: u8 = 0x00;
const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;
const CMD_MUX: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x02;
const ATYP_IPV6: u8 = 0x03;
const FLOW_XTLS_RPRX_VISION: &str = "xtls-rprx-vision";
/// Idle bound for a server UDP association, consistent with
/// the Shadowsocks/Hysteria2 UDP session timeouts. Without it
/// an idle association (or one whose target never replies)
/// pins its socket and admission permit indefinitely.
const VLESS_UDP_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

#[derive(Clone)]
pub struct VlessClientConfig {
    pub listen: SocketAddr,
    pub server_host: String,
    pub server_port: u16,
    pub user_id: String,
    pub tls: bool,
    pub sni: String,
    pub insecure: bool,
    pub ca_cert_paths: Vec<PathBuf>,
    pub ca_certificates: Vec<String>,
    pub disable_system_roots: bool,
    pub pinned_cert_sha256: Vec<String>,
    pub flow: String,
    pub packet_encoding: String,
    pub mux: bool,
    pub udp: bool,
    pub client_fingerprint: Option<utls::UtlsFingerprint>,
    pub reality: Option<reality::RealityClientConfig>,
    pub transport: VlessTransportConfig,
    /// VLESS Encryption (ML-KEM/X25519) client; `None` = none.
    pub encryption: Option<Arc<crate::vless_encryption::VlessEncryptionClient>>,
    /// Sing-mux client options (outbound multiplex).
    pub multiplex: crate::sing_mux::MultiplexClientOptions,
    /// Shared mux pool, created at listener start when multiplex
    /// is enabled.
    pub mux_pool: Option<Arc<crate::sing_mux::MuxClientPool>>,
}

impl std::fmt::Debug for VlessClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessClientConfig")
            .field("listen", &self.listen)
            .field("server_host", &self.server_host)
            .field("server_port", &self.server_port)
            .field("user_id", &"<redacted>")
            .field("tls", &self.tls)
            .field("sni", &self.sni)
            .field("flow", &self.flow)
            .field("transport", &self.transport.kind)
            .field("reality", &self.reality.is_some())
            .field("encryption", &self.encryption.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct VlessServerConfig {
    pub listen: SocketAddr,
    /// Standalone servers block private/reserved destinations
    /// (SSRF guard) unless this is set. Ignored when an embedder
    /// installs its own router on the core (NodeRS path).
    pub allow_private_destinations: bool,
    pub user_id: String,
    pub users: Vec<String>,
    pub tls: bool,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub certificates: Vec<String>,
    pub key: Option<String>,
    pub flow: String,
    pub reality: Option<reality::RealityServerConfig>,
    pub transport: VlessTransportConfig,
    pub ech: Option<TlsEchServerKeys>,
    /// VLESS Encryption `decryption` string; empty/`none` disables it.
    pub decryption: String,
    pub multiplex: crate::sing_mux::MultiplexServerOptions,
}

impl std::fmt::Debug for VlessServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessServerConfig")
            .field("listen", &self.listen)
            .field("user_id", &"<redacted>")
            .field("users", &self.users.len())
            .field("tls", &self.tls)
            .field("flow", &self.flow)
            .field("reality", &self.reality.is_some())
            .field("transport", &self.transport.kind)
            .field(
                "decryption",
                &if self.decryption.trim().is_empty()
                    || self.decryption.eq_ignore_ascii_case("none")
                {
                    "none"
                } else {
                    "<redacted>"
                },
            )
            .finish_non_exhaustive()
    }
}

struct VlessRequest {
    user: [u8; 16],
    command: u8,
    target: ProxyTarget,
    flow: String,
}

type BoxedVlessStream = vless_transport::BoxedTransportStream;

pub async fn run_vless_client(config: VlessClientConfig) -> Result<()> {
    run_vless_client_with_core(config, None).await
}

pub async fn run_vless_client_with_core(
    config: VlessClientConfig,
    core: Option<ProxyCore>,
) -> Result<()> {
    validate_vision_transport(
        &config.flow,
        &config.transport,
        config.tls || config.reality.is_some(),
    )?;
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind VLESS SOCKS listener on {}", config.listen))?;
    run_vless_client_listener(listener, config, core).await
}

pub async fn run_vless_client_listener(
    listener: TcpListener,
    mut config: VlessClientConfig,
    core: Option<ProxyCore>,
) -> Result<()> {
    if config.multiplex.enabled && config.mux_pool.is_none() {
        ensure!(
            !config.mux,
            "VLESS mux.cool (xray mux) and sing-mux multiplex cannot both be enabled"
        );
        ensure!(
            !is_vision_flow(&config.flow),
            "VLESS Vision flow cannot be combined with multiplex"
        );
        let dialer_config = config.clone();
        let dialer: crate::sing_mux::MuxDialer = Arc::new(move || {
            let config = dialer_config.clone();
            Box::pin(async move {
                let mut server = connect_vless_server(&config, None).await?;
                let user = parse_uuid(&config.user_id)?;
                let target = ProxyTarget::Domain(
                    crate::sing_mux::MUX_DESTINATION.to_string(),
                    crate::sing_mux::MUX_PORT,
                );
                write_vless_request(&mut server, &user, CMD_TCP, &target, "").await?;
                read_vless_response_header(&mut server).await?;
                Ok(server)
            })
        });
        config.mux_pool = Some(crate::sing_mux::MuxClientPool::new(
            config.multiplex,
            dialer,
        )?);
    }
    tracing::info!(
        "VLESS client listening on socks5://{}",
        listener.local_addr()?
    );
    if let Ok(addr) = listener.local_addr() {
        crate::listener::warn_if_non_loopback_client_listener("VLESS", addr);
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
        let core = core.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _permit = permit;
            if let Err(error) = handle_vless_socks_with_core(stream, config, core, peer).await {
                crate::gated_warn!("VLESS SOCKS client {peer} failed: {error:?}");
            }
        });
    }
}

pub async fn run_vless_server(config: VlessServerConfig) -> Result<()> {
    let core = ProxyCore::from_credentials(&config.user_id, &config.users);
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_vless_server_with_core(config, core).await
}

pub async fn run_vless_server_with_core(config: VlessServerConfig, core: ProxyCore) -> Result<()> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    ensure!(
        !(config.reality.is_some()
            && config
                .ech
                .as_ref()
                .is_some_and(TlsEchServerKeys::is_configured)),
        "VLESS REALITY and TLS ECH are mutually exclusive server modes"
    );
    let encryption =
        VlessEncryptionServer::parse(&config.decryption).context("parse VLESS decryption")?;
    validate_vision_transport(
        &config.flow,
        &config.transport,
        config.tls || config.reality.is_some() || encryption.is_some(),
    )?;
    ensure!(
        !is_vision_flow(&config.flow)
            || !config
                .ech
                .as_ref()
                .is_some_and(TlsEchServerKeys::is_configured),
        "VLESS Vision DIRECT with server ECH is not implemented"
    );
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind VLESS server on {}", config.listen))?;
    let acceptor = if config.reality.is_none() && config.tls {
        Some(tls::build_server_tls_acceptor(&ServerTlsMaterial {
            cert_path: tls::present_path(&config.cert_path).map(PathBuf::from),
            key_path: tls::present_path(&config.key_path).map(PathBuf::from),
            certificates: config.certificates.clone(),
            key: config.key.clone(),
            label: "VLESS server TLS".to_string(),
            alpn_protocols: config.transport.alpn_protocols(),
            early_data: false,
            ech: config.ech.clone(),
        })?)
    } else {
        None
    };
    let reality = config
        .reality
        .clone()
        .map(|mut reality_config| {
            reality_config.alpn_protocols = config
                .transport
                .resolve_alpn_protocols(reality_config.alpn_protocols)?;
            reality::RealityServerAcceptor::new(reality_config)
        })
        .transpose()?;
    config.multiplex.validate()?;
    ensure!(
        !(config.multiplex.enabled && is_vision_flow(&config.flow)),
        "VLESS Vision flow cannot be combined with multiplex"
    );
    let flow = config.flow.clone();
    let multiplex = config.multiplex;
    let transport = config.transport.clone();
    tracing::info!("VLESS server listening on {}", listener.local_addr()?);
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept VLESS client")?;
        let Some(admission) = crate::admission::try_admit(peer) else {
            continue;
        };
        let acceptor = acceptor.clone();
        let reality = reality.clone();
        let core = core.clone();
        let flow = flow.clone();
        let transport = transport.clone();
        let encryption = encryption.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _admission = admission;
            if let Err(error) = handle_vless_client(
                stream, acceptor, reality, core, flow, transport, encryption, multiplex, peer,
            )
            .await
            {
                crate::gated_warn!("VLESS client {peer} failed: {error:?}");
            }
        });
    }
}

async fn handle_vless_socks_with_core(
    stream: TcpStream,
    config: VlessClientConfig,
    core: Option<ProxyCore>,
    peer: SocketAddr,
) -> Result<()> {
    let (request, mut stream) = socks::handle_socks_greeting(stream).await?;
    let session = if let Some(core) = core.as_ref() {
        core.authenticate_from(&config.user_id, peer).await?
    } else {
        CoreSession::disabled()
    };
    match request {
        socks::SocksRequest::Connect(target) => {
            if let Some(pool) = &config.mux_pool {
                let mut server = match pool.open_tcp(&target).await {
                    Ok(server) => server,
                    Err(error) => {
                        let _ = socks::write_reply(
                            &mut stream,
                            socks::reply_code_for_proxy_error(&error),
                        )
                        .await;
                        return Err(error);
                    }
                };
                socks::write_reply(&mut stream, socks::REPLY_SUCCEEDED).await?;
                tracing::debug!("VLESS multiplex proxying {}", target_name(&target));
                return relay_bidirectional_counted(&mut stream, &mut server, session, "VLESS mux")
                    .await;
            }
            let (server, user, vision) = match async {
                validate_vision_transport(
                    &config.flow,
                    &config.transport,
                    config.tls || config.reality.is_some(),
                )?;
                let vision =
                    is_vision_flow(&config.flow).then(|| Arc::new(VisionControl::default()));
                let mut server = connect_vless_server(&config, vision.clone()).await?;
                let user = parse_uuid(&config.user_id)?;
                if config.mux {
                    write_vless_request(&mut server, &user, CMD_MUX, &vless_xudp::mux_target(), "")
                        .await?;
                } else {
                    write_vless_request(&mut server, &user, CMD_TCP, &target, &config.flow).await?;
                }
                read_vless_response_header(&mut server).await?;
                Ok::<_, anyhow::Error>((server, user, vision))
            }
            .await
            {
                Ok(opened) => opened,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut stream, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            if config.mux {
                socks::write_reply(&mut stream, socks::REPLY_SUCCEEDED).await?;
                return vless_mux::relay_single_tcp_client_counted(server, stream, target, session)
                    .await;
            }
            socks::write_reply(&mut stream, socks::REPLY_SUCCEEDED).await?;
            tracing::debug!("VLESS proxying {}", target_name(&target));
            if is_vision_flow(&config.flow) {
                relay_vision_client_counted(
                    stream,
                    server,
                    user,
                    session,
                    vision.context("missing Vision control")?,
                )
                .await
            } else {
                // Plain TCP on both legs splices in-kernel; any
                // wrapped transport keeps the generic relay.
                match vless_transport::into_tcp_stream(server) {
                    Ok(server) => relay_tcp_counted(stream, server, session, "VLESS").await,
                    Err(mut server) => {
                        relay_bidirectional_counted(&mut stream, &mut server, session, "VLESS")
                            .await
                    }
                }
            }
        }
        socks::SocksRequest::UdpAssociate => {
            if !config.udp {
                let _ = socks::write_reply(&mut stream, socks::REPLY_COMMAND_NOT_SUPPORTED).await;
                bail!("VLESS UDP is disabled by client config");
            }
            if let Some(pool) = &config.mux_pool {
                return crate::sing_mux::serve_socks_udp_associate(stream, pool, session).await;
            }
            handle_vless_udp_associate_counted(stream, config, session).await
        }
    }
}

fn monotonic_secs_udp() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

async fn handle_vless_udp_associate_counted(
    mut control: TcpStream,
    config: VlessClientConfig,
    session: CoreSession,
) -> Result<()> {
    let bind_ip = crate::protocol::associate_bind_ip(control.local_addr()?.ip());
    let control_peer_ip = crate::protocol::canonical_ip(control.peer_addr()?.ip());
    let udp = Arc::new(
        UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .with_context(|| format!("bind VLESS SOCKS UDP associate socket on {bind_ip}:0"))?,
    );
    socks::write_reply_with_bind(&mut control, 0x00, udp.local_addr()?).await?;
    let user = parse_uuid(&config.user_id)?;
    if config.packet_encoding.eq_ignore_ascii_case("xudp") {
        return handle_vless_xudp_associate_counted(
            control,
            config,
            udp,
            user,
            session,
            control_peer_ip,
        )
        .await;
    }

    // Pipelined per-target sessions: uplink writes frames as
    // packets arrive, a per-session reader task forwards
    // responses. The old pool did a serial roundtrip per packet
    // under one global lock, capping an association at
    // 1/RTT packets (same ping-pong the server side had).
    let peer = Arc::new(Mutex::new(None::<SocketAddr>));
    let activity = Arc::new(std::sync::atomic::AtomicU64::new(monotonic_secs_udp()));
    let pool = Arc::new(VlessUdpSessionPool::new(config.clone(), user));
    let udp_loop = {
        let udp = udp.clone();
        let session = session.clone();
        let pool = pool.clone();
        let peer = peer.clone();
        let activity = activity.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let (read, from) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive SOCKS UDP packet")?;
                if !crate::protocol::udp_peer_allowed(Some(control_peer_ip), from.ip()) {
                    tracing::debug!(%from, "dropping SOCKS UDP packet from non-control peer");
                    continue;
                }
                let (target, payload) = match uot::parse_socks_udp_packet(&buffer[..read]) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        tracing::debug!(%error, "dropping malformed SOCKS UDP packet");
                        continue;
                    }
                };
                // Move the reply peer only for a packet that
                // parsed: a malformed datagram from the same IP
                // must not hijack the downlink.
                *peer.lock().await = Some(from);
                activity.store(monotonic_secs_udp(), std::sync::atomic::Ordering::Relaxed);
                session.record_upload(payload.len()).await?;
                if let Err(error) = pool.send(&target, payload, &udp, &peer, &session).await {
                    session.unrecord_upload(payload.len());
                    tracing::debug!(%error, "VLESS UDP uplink failed; dropping packet");
                }
            }
        }
    };

    let control_closed = async {
        let mut buffer = [0u8; 1];
        loop {
            if control
                .read(&mut buffer)
                .await
                .context("read SOCKS UDP control connection")?
                == 0
            {
                return Ok::<(), anyhow::Error>(());
            }
        }
    };

    let idle = {
        let activity = activity.clone();
        async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                if monotonic_secs_udp()
                    .saturating_sub(activity.load(std::sync::atomic::Ordering::Relaxed))
                    >= 300
                {
                    return Ok::<(), anyhow::Error>(());
                }
            }
        }
    };
    tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = udp_loop => result,
        result = control_closed => result,
        result = idle => result,
    }
}

/// Per-target VLESS UDP sessions for one SOCKS association.
/// Writers are per-session locked (frame atomicity); readers run
/// as tasks forwarding responses to the SOCKS peer. Target
/// count is capped so a local client cannot pin unbounded
/// server connections through one association.
struct VlessUdpSessionPool {
    config: VlessClientConfig,
    user: [u8; 16],
    sessions: Arc<Mutex<HashMap<String, UdpPoolEntry>>>,
    generation: std::sync::atomic::AtomicU64,
    /// Association lifetime token: reader tasks select on it so
    /// they stop forwarding/billing the moment the association
    /// ends (control close / idle / cancel), instead of running
    /// detached until server close or the 120s read idle
    /// (audit9 auditor3 M-04).
    closed: Arc<PoolClosed>,
}

struct PoolClosed {
    closed: std::sync::atomic::AtomicBool,
    notify: Notify,
}

impl PoolClosed {
    async fn wait(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.closed.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for VlessUdpSessionPool {
    fn drop(&mut self) {
        self.closed
            .closed
            .store(true, std::sync::atomic::Ordering::Release);
        self.closed.notify.notify_waiters();
    }
}

/// Pool key with equivalent targets folded together: domain
/// case/trailing dot and IPv4-mapped IPv6 forms must not spawn
/// duplicate sessions to the same target (audit9 L-11).
fn udp_pool_key(target: &ProxyTarget) -> String {
    match target {
        ProxyTarget::Ip(addr) => {
            format!(
                "{}:{}",
                crate::protocol::canonical_ip(addr.ip()),
                addr.port()
            )
        }
        ProxyTarget::Domain(host, port) => {
            format!("{}:{port}", host.trim_end_matches('.').to_ascii_lowercase())
        }
    }
}

struct UdpPoolEntry {
    writer: Arc<Mutex<tokio::io::WriteHalf<BoxedVlessStream>>>,
    generation: u64,
    last_used: std::time::Instant,
}

const MAX_VLESS_UDP_TARGETS: usize = 256;
/// Idle per-target sessions are evicted (reader timeout) so a
/// long association does not pin the 256-target cap forever.
const VLESS_UDP_POOL_IDLE: std::time::Duration = std::time::Duration::from_secs(120);

impl VlessUdpSessionPool {
    fn new(config: VlessClientConfig, user: [u8; 16]) -> Self {
        Self {
            config,
            user,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            generation: std::sync::atomic::AtomicU64::new(0),
            closed: Arc::new(PoolClosed {
                closed: std::sync::atomic::AtomicBool::new(false),
                notify: Notify::new(),
            }),
        }
    }

    async fn send(
        &self,
        target: &ProxyTarget,
        payload: &[u8],
        udp: &Arc<UdpSocket>,
        peer: &Arc<Mutex<Option<SocketAddr>>>,
        session: &CoreSession,
    ) -> Result<()> {
        let key = udp_pool_key(target);
        // Fast path + cap check under the lock; dialling happens
        // outside it so one slow target cannot stall sends to
        // every other target.
        let existing = {
            let mut sessions = self.sessions.lock().await;
            sessions.retain(|_, entry| entry.last_used.elapsed() < VLESS_UDP_POOL_IDLE);
            match sessions.get_mut(&key) {
                Some(entry) => {
                    entry.last_used = std::time::Instant::now();
                    Some(entry.writer.clone())
                }
                None => {
                    ensure!(
                        sessions.len() < MAX_VLESS_UDP_TARGETS,
                        "VLESS UDP target limit exceeded"
                    );
                    None
                }
            }
        };
        let writer = match existing {
            Some(writer) => writer,
            None => {
                let mut server = connect_vless_server(&self.config, None).await?;
                write_vless_request(&mut server, &self.user, CMD_UDP, target, "").await?;
                read_vless_response_header(&mut server).await?;
                let (mut reader, writer) = tokio::io::split(server);
                let writer = Arc::new(Mutex::new(writer));
                let generation = self
                    .generation
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    + 1;
                let raced = {
                    let mut sessions = self.sessions.lock().await;
                    sessions.retain(|_, entry| entry.last_used.elapsed() < VLESS_UDP_POOL_IDLE);
                    match sessions.get(&key) {
                        Some(entry) => Some(entry.writer.clone()),
                        None => {
                            // Recheck the cap at insert: the
                            // pre-dial check ran under an earlier
                            // lock, so concurrent first packets
                            // to many distinct targets could all
                            // pass it and blow past the cap here.
                            // Dropping the freshly dialled
                            // connection and erroring lets the
                            // caller refund this packet.
                            ensure!(
                                sessions.len() < MAX_VLESS_UDP_TARGETS,
                                "VLESS UDP target limit exceeded"
                            );
                            sessions.insert(
                                key.clone(),
                                UdpPoolEntry {
                                    writer: writer.clone(),
                                    generation,
                                    last_used: std::time::Instant::now(),
                                },
                            );
                            None
                        }
                    }
                };
                if let Some(winner) = raced {
                    // Another send dialled first; drop ours.
                    winner
                } else {
                    // Response forwarder. On exit (server close,
                    // error, idle) it removes its own entry —
                    // generation-checked so a redialled entry is
                    // never evicted by a stale reader — and the
                    // next packet to this target redials instead
                    // of blackholing into a dead connection.
                    let udp = udp.clone();
                    let peer = peer.clone();
                    let session = session.clone();
                    let target = target.clone();
                    let sessions = self.sessions.clone();
                    let key = key.clone();
                    let closed = self.closed.clone();
                    crate::client_tasks::spawn_client_task(async move {
                        loop {
                            let frame = tokio::select! {
                                _ = closed.wait() => break,
                                frame = tokio::time::timeout(
                                    VLESS_UDP_POOL_IDLE,
                                    read_vless_udp_frame(&mut reader),
                                ) => match frame {
                                    Ok(Ok(Some(frame))) => frame,
                                    _ => break,
                                },
                            };
                            // Downlink activity counts for idle
                            // eviction too: a receive-only session
                            // must not be evicted and redialled
                            // (audit9 L-11).
                            {
                                let mut sessions = sessions.lock().await;
                                if let Some(entry) = sessions.get_mut(&key)
                                    && entry.generation == generation
                                {
                                    entry.last_used = std::time::Instant::now();
                                }
                            }
                            let recorded = tokio::select! {
                                _ = closed.wait() => break,
                                recorded = session.record_download(frame.len()) => recorded,
                            };
                            if recorded.is_err() {
                                break;
                            }
                            let sent = async {
                                let packet = uot::encode_socks_udp_packet(&target, &frame)?;
                                let peer = (*peer.lock().await)
                                    .context("SOCKS UDP peer is not known yet")?;
                                udp.send_to(&packet, peer).await?;
                                Ok::<(), anyhow::Error>(())
                            }
                            .await;
                            if sent.is_err() {
                                // One packet's encode/peer/send
                                // failure drops that packet only;
                                // killing the forwarder would
                                // blackhole this target's whole
                                // downlink until idle eviction.
                                session.unrecord_download(frame.len());
                                continue;
                            }
                        }
                        let mut sessions = sessions.lock().await;
                        if sessions
                            .get(&key)
                            .is_some_and(|entry| entry.generation == generation)
                        {
                            sessions.remove(&key);
                        }
                    });
                    writer
                }
            }
        };
        let result = async {
            let mut writer = writer.lock().await;
            write_vless_udp_frame(&mut *writer, payload).await?;
            writer.flush().await.context("flush VLESS UDP request")
        }
        .await;
        if result.is_err() {
            // Dead writer: evict so the next packet redials.
            let mut sessions = self.sessions.lock().await;
            if sessions
                .get(&key)
                .is_some_and(|entry| Arc::ptr_eq(&entry.writer, &writer))
            {
                sessions.remove(&key);
            }
        }
        result
    }
}

async fn handle_vless_xudp_associate_counted(
    mut control: TcpStream,
    config: VlessClientConfig,
    udp: Arc<UdpSocket>,
    user: [u8; 16],
    session: CoreSession,
    control_peer_ip: IpAddr,
) -> Result<()> {
    let mut server = connect_vless_server(&config, None).await?;
    write_vless_request(&mut server, &user, CMD_MUX, &vless_xudp::mux_target(), "").await?;
    read_vless_response_header(&mut server).await?;
    let (mut reader, mut writer) = tokio::io::split(server);
    let peer = Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));
    // Same 300s association idle bound as the pooled path;
    // XUDP previously had none (audit9 L-11).
    let activity = Arc::new(std::sync::atomic::AtomicU64::new(monotonic_secs_udp()));

    let mut is_new = true;
    let mut global_id = [0u8; 8];
    getrandom::fill(&mut global_id).context("generate XUDP GlobalID")?;
    let udp_to_xudp = {
        let udp = udp.clone();
        let peer = peer.clone();
        let session = session.clone();
        let activity = activity.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let (read, next_peer) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive SOCKS UDP packet")?;
                if !crate::protocol::udp_peer_allowed(Some(control_peer_ip), next_peer.ip()) {
                    tracing::debug!(%next_peer, "dropping SOCKS XUDP packet from non-control peer");
                    continue;
                }
                let (target, payload) = match uot::parse_socks_udp_packet(&buffer[..read]) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        tracing::debug!(%error, "dropping malformed SOCKS XUDP packet");
                        continue;
                    }
                };
                *peer.lock().await = Some(next_peer);
                activity.store(monotonic_secs_udp(), std::sync::atomic::Ordering::Relaxed);
                session.record_upload(payload.len()).await?;
                if let Err(error) = vless_xudp::write_client_packet(
                    &mut writer,
                    &target,
                    payload,
                    is_new,
                    &global_id,
                )
                .await
                {
                    session.unrecord_upload(payload.len());
                    return Err(error);
                }
                is_new = false;
            }
        }
    };

    let xudp_to_udp = {
        let udp = udp.clone();
        let peer = peer.clone();
        let session = session.clone();
        let activity = activity.clone();
        async move {
            let mut responses = vless_xudp::XudpResponseReader::default();
            loop {
                let packet = responses.read_response_packet(&mut reader).await;
                let Some((source, payload)) = packet? else {
                    return Ok::<(), anyhow::Error>(());
                };
                let Some(peer) = *peer.lock().await else {
                    continue;
                };
                activity.store(monotonic_secs_udp(), std::sync::atomic::Ordering::Relaxed);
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
        }
    };

    let control_closed = async {
        let mut buffer = [0u8; 1];
        loop {
            if control
                .read(&mut buffer)
                .await
                .context("read SOCKS UDP control connection")?
                == 0
            {
                return Ok::<(), anyhow::Error>(());
            }
        }
    };

    let idle = {
        let activity = activity.clone();
        async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                if monotonic_secs_udp()
                    .saturating_sub(activity.load(std::sync::atomic::Ordering::Relaxed))
                    >= 300
                {
                    return Ok::<(), anyhow::Error>(());
                }
            }
        }
    };

    tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = udp_to_xudp => result,
        result = xudp_to_udp => result,
        result = control_closed => result,
        result = idle => result,
    }
}

/// Vision (`xtls-rprx-vision`) is only valid on raw TCP with TLS
/// or REALITY (Xray rule; with VLESS Encryption Xray also allows
/// other transports, which Aerion does not implement and rejects
/// explicitly rather than silently dropping the flow). In
/// particular Vision+XHTTP is protocol-invalid. Config layers
/// call this at conversion time so the combination fails at load,
/// not at first connection.
pub(crate) fn validate_vision_transport(
    flow: &str,
    transport: &VlessTransportConfig,
    tls: bool,
) -> Result<()> {
    ensure!(
        flow.trim().is_empty() || is_vision_flow(flow),
        "unsupported VLESS flow {flow}"
    );
    ensure!(
        !is_vision_flow(flow) || (tls && transport.kind == VlessTransportKind::Tcp),
        "VLESS Vision (xtls-rprx-vision) requires raw TCP with TLS or REALITY in Aerion; {:?} transport cannot carry Vision (XHTTP/WebSocket/gRPC are protocol-invalid with Vision)",
        transport.kind
    );
    Ok(())
}

async fn connect_vless_server(
    config: &VlessClientConfig,
    vision: Option<Arc<VisionControl>>,
) -> Result<BoxedVlessStream> {
    // Whole connect (dial + TLS/REALITY + transport + encryption
    // handshake) is bounded: a slow/blackholing server must not
    // pin the local SOCKS client indefinitely.
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        connect_vless_server_inner(config, vision),
    )
    .await
    .context("connect VLESS server timed out")?
}

async fn connect_vless_server_inner(
    config: &VlessClientConfig,
    vision: Option<Arc<VisionControl>>,
) -> Result<BoxedVlessStream> {
    let stream = dial_vless_raw(config, vision.clone()).await?;
    let dialer_config = config.clone();
    let dialer: vless_transport::XhttpDialer = Arc::new(move || {
        let config = dialer_config.clone();
        Box::pin(async move { dial_vless_raw(&config, None).await })
    });
    let stream = vless_transport::apply_client_transport_with_dialer(
        stream,
        &config.transport,
        &config.server_host,
        Some(dialer),
    )
    .await?;
    match &config.encryption {
        Some(encryption) => Ok(Box::new(
            encryption
                .connect(stream, vision)
                .await
                .context("VLESS encryption handshake")?,
        )),
        None => Ok(stream),
    }
}

/// Dial TCP + TLS/REALITY only (pre-transport), for the first leg
/// and for XHTTP split-mode upload legs.
async fn dial_vless_raw(
    config: &VlessClientConfig,
    vision: Option<Arc<VisionControl>>,
) -> Result<BoxedVlessStream> {
    let tcp =
        socket_protect::connect_tcp_host_port(config.server_host.as_str(), config.server_port)
            .await
            .with_context(|| {
                format!(
                    "connect VLESS server {}:{}",
                    config.server_host, config.server_port
                )
            })?;
    if let Some(reality) = config.reality.as_ref() {
        let fingerprint = config
            .client_fingerprint
            .unwrap_or(utls::UtlsFingerprint::Chrome);
        let alpn = config.transport.alpn_protocols();
        let alpn = if alpn.is_empty() { None } else { Some(alpn) };
        let stream =
            reality_tls_client::connect(tcp, reality, &config.sni, fingerprint, alpn, vision)
                .await
                .context("REALITY connect to VLESS server")?;
        return Ok(Box::new(stream));
    }
    if !config.tls {
        return Ok(Box::new(tcp));
    }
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
    let alpn = config.transport.alpn_protocols();
    if !alpn.is_empty() {
        client_config.alpn_protocols = alpn;
    }
    let connector = TlsConnector::from(Arc::new(client_config));
    let server_name = ServerName::try_from(config.sni.clone())
        .with_context(|| format!("invalid VLESS SNI: {}", config.sni))?;
    if let Some(vision) = vision {
        let stream = connector
            .connect(server_name, RecordIo::new(tcp))
            .await
            .context("TLS connect to Vision server")?;
        return Ok(Box::new(VisionTlsStream::new(stream, vision)));
    }
    let stream = connector
        .connect(server_name, tcp)
        .await
        .context("TLS connect to VLESS server")?;
    Ok(Box::new(stream))
}

async fn accept_reality_tls(
    stream: TcpStream,
    reality: &reality::RealityServerAcceptor,
    vision: Option<Arc<VisionControl>>,
) -> Result<Option<BoxedVlessStream>> {
    let Some((stream, server_config)) = reality.authenticate_or_fallback(stream).await? else {
        return Ok(None);
    };
    let acceptor = TlsAcceptor::from(server_config);
    if let Some(vision) = vision {
        let stream = tokio::time::timeout(
            reality::REALITY_HANDSHAKE_TIMEOUT,
            acceptor.accept(RecordIo::new(stream)),
        )
        .await
        .map_err(|_| anyhow::anyhow!("accept Vision REALITY TLS timed out"))?
        .context("accept Vision REALITY TLS")?;
        return Ok(Some(Box::new(VisionTlsStream::new(stream, vision))));
    }
    let stream = tokio::time::timeout(reality::REALITY_HANDSHAKE_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| anyhow::anyhow!("accept VLESS REALITY TLS timed out"))?
        .context("accept VLESS REALITY TLS")?;
    Ok(Some(Box::new(stream)))
}

#[allow(clippy::too_many_arguments)]
async fn handle_vless_client(
    stream: TcpStream,
    acceptor: Option<ServerTlsAcceptor>,
    reality: Option<reality::RealityServerAcceptor>,
    core: ProxyCore,
    allowed_flow: String,
    transport: VlessTransportConfig,
    encryption: Option<Arc<VlessEncryptionServer>>,
    multiplex: crate::sing_mux::MultiplexServerOptions,
    peer: SocketAddr,
) -> Result<()> {
    let vision = is_vision_flow(&allowed_flow).then(|| Arc::new(VisionControl::default()));
    // With VLESS Encryption, Vision direct copy removes only the
    // encryption record layer (Xray's no-double-penetration rule), so the
    // outer TLS stream must not switch to raw TCP: use the plain TLS
    // stream and let the encryption stream own the direct bypass.
    let vision_tls = if encryption.is_some() {
        None
    } else {
        vision.clone()
    };
    let stream: BoxedVlessStream = if let Some(reality) = reality {
        let Some(stream) = accept_reality_tls(stream, &reality, vision_tls.clone()).await? else {
            return Ok(());
        };
        stream
    } else if let Some(acceptor) = acceptor {
        if let Some(vision) = vision_tls.clone() {
            match acceptor {
                ServerTlsAcceptor::Rustls(acceptor) => {
                    let stream = tokio::time::timeout(
                        crate::io_util::HANDSHAKE_TIMEOUT,
                        acceptor.accept(RecordIo::new(stream)),
                    )
                    .await
                    .context("accept Vision TLS timed out")?
                    .context("accept Vision TLS")?;
                    Box::new(VisionTlsStream::new(stream, vision))
                }
                #[cfg(feature = "server-ech")]
                ServerTlsAcceptor::Boring(_) => {
                    bail!("Vision DIRECT with server ECH is not implemented")
                }
            }
        } else {
            Box::new(
                tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                    .await
                    .context("accept VLESS TLS timed out")?
                    .context("accept VLESS TLS")?,
            )
        }
    } else {
        Box::new(stream)
    };
    vless_transport::serve_server_transport_from(stream, &transport, Some(peer), |stream| {
        handle_vless_stream(
            stream,
            core.clone(),
            allowed_flow.clone(),
            peer,
            vision.clone(),
            encryption.clone(),
            multiplex,
        )
    })
    .await
}

async fn handle_vless_stream(
    stream: BoxedVlessStream,
    core: ProxyCore,
    allowed_flow: String,
    peer: SocketAddr,
    vision: Option<Arc<VisionControl>>,
    encryption: Option<Arc<VlessEncryptionServer>>,
    multiplex: crate::sing_mux::MultiplexServerOptions,
) -> Result<()> {
    let mut stream: BoxedVlessStream = match encryption {
        Some(encryption) => Box::new(
            encryption
                .accept(stream, vision.clone())
                .await
                .context("VLESS encryption handshake")?,
        ),
        None => stream,
    };
    // Precomputed UUID table (Arc clone), rebuilt only when
    // the user set changes — not re-parsed per connection.
    let users = core.uuid_credentials()?;
    // Bounded like every other server handshake: a client that
    // stalls before/inside the request header must not pin the
    // connection (and its admission permit) indefinitely.
    let request = tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        read_vless_request(&mut stream),
    )
    .await
    .context("read VLESS request timed out")??;
    let credential = lookup_vless_user(&users, &request.user)
        .ok_or_else(|| anyhow::anyhow!("VLESS authentication failed"))?;
    validate_flow(&request, &allowed_flow)?;
    let session = core.authenticate_from(&credential, peer).await?;
    match request.command {
        CMD_TCP if crate::sing_mux::is_mux_destination(&request.target) => {
            ensure!(
                multiplex.enabled,
                "multiplex connection received but multiplex is not enabled on this inbound"
            );
            ensure!(
                !is_vision_flow(&request.flow),
                "VLESS Vision flow cannot carry multiplex"
            );
            write_vless_response_header(&mut stream).await?;
            crate::sing_mux::serve(stream, session, multiplex).await
        }
        CMD_TCP => {
            // Plain streams are sniffed from the raw stream.
            // Vision streams are framed, but the first decoded
            // payload chunk can still be sniffed when a rule
            // needs it, so BT/domain rules are not silently
            // inert on Vision inbounds. The chunk is handed to
            // the relay as pending uplink (recorded + written
            // there, exactly once).
            let mut stream = Some(stream);
            let mut vision_pending: Vec<u8> = Vec::new();
            let mut vision_reader = None;
            let remote = if is_vision_flow(&request.flow) {
                let needs_sniff = session
                    .server_router()
                    .is_some_and(|router| router.needs_sniff(&request.target));
                if needs_sniff {
                    let vision_control = vision.clone().context("missing Vision TLS transport")?;
                    let (client_reader, client_writer) =
                        tokio::io::split(stream.take().expect("vision stream present"));
                    let mut reader = vless_vision::VisionReader::with_control(
                        client_reader,
                        request.user,
                        vision_control,
                    );
                    let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
                    // Bounded wait for the first payload: a client
                    // that waits for the response header before
                    // sending must not stall the dial.
                    if let Ok(Ok(read)) = tokio::time::timeout(
                        std::time::Duration::from_millis(300),
                        reader.read(&mut buffer),
                    )
                    .await
                    {
                        vision_pending = buffer[..read].to_vec();
                    }
                    vision_reader = Some((reader, client_writer));
                    crate::server_routing::dial_tcp_routed_prefix(
                        &session,
                        &request.target,
                        &vision_pending,
                    )
                    .await?
                } else {
                    crate::server_routing::dial_tcp_routed_no_sniff(&session, &request.target)
                        .await?
                }
            } else {
                crate::server_routing::dial_tcp_routed(
                    &session,
                    &request.target,
                    stream.as_mut().expect("plain stream present"),
                )
                .await?
            };
            if let Some(stream) = &mut stream {
                write_vless_response_header(stream).await?;
            } else if let Some((_, client_writer)) = &mut vision_reader {
                write_vless_response_header(client_writer).await?;
            }
            tracing::debug!("VLESS opened {}", target_name(&request.target));
            if is_vision_flow(&request.flow) {
                relay_vision_server_counted(
                    stream,
                    remote,
                    session,
                    request.user,
                    vision.context("missing Vision TLS transport")?,
                    vision_reader,
                    vision_pending,
                )
                .await
            } else {
                // Plain TCP on both legs splices in-kernel; any
                // wrapped transport/outbound keeps the generic
                // relay.
                match (
                    vless_transport::into_tcp_stream(stream.take().expect("plain stream present")),
                    crate::server_routing::into_tcp_stream(remote),
                ) {
                    (Ok(stream), Ok(remote)) => {
                        relay_tcp_counted(stream, remote, session, "VLESS").await
                    }
                    (Err(mut stream), Err(mut remote)) => {
                        relay_bidirectional_counted(&mut stream, &mut remote, session, "VLESS")
                            .await
                    }
                    (Ok(stream), Err(mut remote)) => {
                        let mut stream = stream;
                        relay_bidirectional_counted(&mut stream, &mut remote, session, "VLESS")
                            .await
                    }
                    (Err(mut stream), Ok(remote)) => {
                        let mut remote = remote;
                        relay_bidirectional_counted(&mut stream, &mut remote, session, "VLESS")
                            .await
                    }
                }
            }
        }
        CMD_UDP => {
            write_vless_response_header(&mut stream).await?;
            relay_vless_udp(stream, request.target, session).await
        }
        CMD_MUX => {
            write_vless_response_header(&mut stream).await?;
            vless_mux::relay_server(stream, session).await
        }
        other => bail!("unsupported VLESS command {other:#x}"),
    }
}

async fn relay_vision_server_counted(
    stream: Option<BoxedVlessStream>,
    remote: crate::server_routing::BoxedStream,
    session: CoreSession,
    user: [u8; 16],
    vision: Arc<VisionControl>,
    pre_split: Option<(
        vless_vision::VisionReader<tokio::io::ReadHalf<BoxedVlessStream>>,
        tokio::io::WriteHalf<BoxedVlessStream>,
    )>,
    pending_uplink: Vec<u8>,
) -> Result<()> {
    let (mut client_reader, mut client_writer) = match pre_split {
        Some((reader, writer)) => (reader, writer),
        None => {
            let (client_reader, client_writer) =
                tokio::io::split(stream.expect("vision stream present"));
            (
                vless_vision::VisionReader::with_control(client_reader, user, vision.clone()),
                client_writer,
            )
        }
    };
    let (mut remote_reader, mut remote_writer) = tokio::io::split(remote);
    let uplink_session = session.clone();
    let (uplink_gate, downlink_gate) = crate::relay::DrainGate::pair();
    let uplink = async {
        if !pending_uplink.is_empty() {
            uplink_session.record_upload(pending_uplink.len()).await?;
            crate::relay::write_counted(&mut remote_writer, &pending_uplink, &uplink_session, true)
                .await
                .context("write VLESS Vision sniffed prefix")?;
        }
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
        loop {
            let read = uplink_gate
                .gated(async {
                    client_reader
                        .read(&mut buffer)
                        .await
                        .context("read VLESS Vision uplink")
                })
                .await?;
            if read == 0 {
                let _ = remote_writer.shutdown().await;
                downlink_gate.mark_done();
                return Ok::<(), anyhow::Error>(());
            }
            uplink_session.record_upload(read).await?;
            crate::relay::write_counted(&mut remote_writer, &buffer[..read], &uplink_session, true)
                .await
                .context("write VLESS Vision uplink")?;
        }
    };
    let downlink = async {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
        let mut encoder = vless_vision::VisionEncoder::with_control(user, vision.clone());
        loop {
            let read = downlink_gate
                .gated(async {
                    remote_reader
                        .read(&mut buffer)
                        .await
                        .context("read VLESS Vision downlink")
                })
                .await?;
            if read == 0 {
                let tail = encoder.finish()?;
                if !tail.is_empty() {
                    client_writer.write_all(&tail).await?;
                    client_writer.flush().await?;
                }
                // Target FIN: propagate EOF to the client now;
                // the uplink keeps draining under DrainGate.
                let _ = client_writer.shutdown().await;
                uplink_gate.mark_done();
                return Ok::<(), anyhow::Error>(());
            }
            // Encode before charging so an encode failure does
            // not bill an undelivered chunk.
            let encoded = if encoder.passthrough() {
                None
            } else {
                Some(encoder.encode(&buffer[..read])?)
            };
            session.record_download(read).await?;
            // Billing semantics: passthrough bytes are refunded
            // exactly for the unwritten remainder
            // (`write_counted`). An encoded Vision frame that
            // fails part-way is undeliverable as plaintext, so
            // its whole chunk is refunded (bounded by one
            // chunk; the connection ends on this error). A
            // flush failure after a complete write does NOT
            // refund: the bytes were handed to the transport
            // and may well have been delivered — refunding them
            // would make delivered traffic free.
            match &encoded {
                None => {
                    crate::relay::write_counted(
                        &mut client_writer,
                        &buffer[..read],
                        &session,
                        false,
                    )
                    .await
                    .context("write VLESS Vision downlink")?;
                }
                Some(encoded) => {
                    if let Err(error) = client_writer.write_all(encoded).await {
                        session.unrecord_download(read);
                        return Err(error).context("write VLESS Vision downlink");
                    }
                }
            }
            client_writer
                .flush()
                .await
                .context("flush VLESS Vision downlink")?;
            if encoder.direct() && !vision.write_direct() {
                vision.start_write_direct();
            }
        }
    };
    // Half-close drain (DrainGate口径): one direction EOF must
    // not truncate the other; survivor bounded by drain timeout.
    // No total-duration cap: active long connections are not
    // hard-killed; half-close drain is bounded per-direction
    // by the DrainGate-wrapped reads (120s no-progress).
    let result = tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = async { tokio::try_join!(uplink, downlink).map(|_| ()) } => result,
    };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let _ = tokio::join!(remote_writer.shutdown(), client_writer.shutdown());
    })
    .await;
    result
}

/// One Vision client uplink chunk, billed exactly like the
/// server downlink: encode *before* charging (an encode
/// failure must not bill an undelivered chunk), passthrough
/// bytes refunded for the unwritten remainder
/// (`write_counted`), an encoded frame that fails part-way
/// refunded whole (undeliverable as plaintext; connection ends
/// on this error). A flush failure after a complete write does
/// not refund — the caller flushes separately, as on the
/// server side.
async fn write_vision_client_uplink_counted<W>(
    writer: &mut W,
    encoder: &mut vless_vision::VisionEncoder,
    session: &CoreSession,
    payload: &[u8],
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let encoded = if encoder.passthrough() {
        None
    } else {
        Some(encoder.encode(payload)?)
    };
    session.record_upload(payload.len()).await?;
    match &encoded {
        None => crate::relay::write_counted(writer, payload, session, true)
            .await
            .context("write VLESS Vision payload"),
        Some(encoded) => {
            if let Err(error) = writer.write_all(encoded).await {
                session.unrecord_upload(payload.len());
                return Err(error).context("write VLESS Vision payload");
            }
            Ok(())
        }
    }
}

async fn relay_vision_client_counted(
    local: TcpStream,
    server: BoxedVlessStream,
    user: [u8; 16],
    session: CoreSession,
    vision: Arc<VisionControl>,
) -> Result<()> {
    let (mut local_reader, mut local_writer) = local.into_split();
    let (mut server_reader, mut server_writer) = tokio::io::split(server);
    let mut server_reader =
        vless_vision::VisionReader::with_control(&mut server_reader, user, vision.clone());
    let uplink_session = session.clone();
    let (uplink_gate, downlink_gate) = crate::relay::DrainGate::pair();
    let uplink = async {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
        let mut encoder = vless_vision::VisionEncoder::with_control(user, vision.clone());
        loop {
            let read = uplink_gate
                .gated(async {
                    local_reader
                        .read(&mut buffer)
                        .await
                        .context("read local Vision payload")
                })
                .await?;
            if read == 0 {
                let tail = encoder.finish()?;
                if !tail.is_empty() {
                    server_writer.write_all(&tail).await?;
                    server_writer.flush().await?;
                }
                let _ = server_writer.shutdown().await;
                downlink_gate.mark_done();
                return Ok::<(), anyhow::Error>(());
            }
            write_vision_client_uplink_counted(
                &mut server_writer,
                &mut encoder,
                &uplink_session,
                &buffer[..read],
            )
            .await?;
            server_writer.flush().await?;
            if encoder.direct() && !vision.write_direct() {
                vision.start_write_direct();
            }
        }
    };
    let downlink = async {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
        loop {
            let read = downlink_gate
                .gated(async {
                    server_reader
                        .read(&mut buffer)
                        .await
                        .context("read VLESS Vision response")
                })
                .await?;
            if read == 0 {
                let _ = local_writer.shutdown().await;
                uplink_gate.mark_done();
                return Ok::<(), anyhow::Error>(());
            }
            session.record_download(read).await?;
            crate::relay::write_counted(&mut local_writer, &buffer[..read], &session, false)
                .await
                .context("write local Vision response")?;
        }
    };
    // Half-close drain (DrainGate口径): one direction EOF must
    // not truncate the other; survivor bounded by drain timeout.
    // No total-duration cap: active long connections are not
    // hard-killed; half-close drain is bounded per-direction
    // by the DrainGate-wrapped reads (120s no-progress).
    let result = tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = async { tokio::try_join!(uplink, downlink).map(|_| ()) } => result,
    };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let _ = tokio::join!(server_writer.shutdown(), local_writer.shutdown());
    })
    .await;
    result
}

async fn relay_vless_udp<S>(stream: S, target: ProxyTarget, session: CoreSession) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    relay_vless_udp_with_idle_timeout(stream, target, session, VLESS_UDP_IDLE_TIMEOUT).await
}

async fn relay_vless_udp_with_idle_timeout<S>(
    stream: S,
    target: ProxyTarget,
    session: CoreSession,
    idle_timeout: std::time::Duration,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // No upfront resolve/connect: a proxy-routed target must be
    // resolved at the exit, and the per-packet routing decision
    // (with sniffing) happens in send_routed_counted.
    let udp = Arc::new(
        crate::server_routing::RoutedUdpSocket::bind_dual_stack()
            .await
            .context("bind VLESS UDP socket")?,
    );
    // Uplink and downlink run in parallel (like VMess/Trojan UDP):
    // the old strict ping-pong capped a pipelined association at
    // one packet per target RTT (~192kbps for 1200B at 50ms).
    // No queues between the halves: uplink backpressure is the
    // limiter wait inside send_routed_counted, downlink
    // backpressure is the client stream write, so a fast sender
    // cannot grow server memory. Idle reaping keys off the last
    // packet in either direction; session cancellation ends the
    // association immediately (user removed at the panel).
    let (mut reader, mut writer) = tokio::io::split(stream);
    let last_activity = Arc::new(std::sync::Mutex::new(tokio::time::Instant::now()));
    let touch = {
        let last_activity = last_activity.clone();
        move || {
            *last_activity
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = tokio::time::Instant::now();
        }
    };

    let uplink = {
        let udp = udp.clone();
        let session = session.clone();
        let target = target.clone();
        let touch = touch.clone();
        crate::client_tasks::spawn_client_task(async move {
            loop {
                let payload = match read_vless_udp_frame(&mut reader).await? {
                    Some(payload) => payload,
                    None => return Ok::<(), anyhow::Error>(()),
                };
                touch();
                // Blocked packets are dropped, not billed, and do
                // not end the association (unchanged semantics).
                udp.send_routed_counted(&session, &target, &payload).await?;
                touch();
            }
        })
    };
    let downlink = {
        let session = session.clone();
        crate::client_tasks::spawn_client_task(async move {
            loop {
                let (_source, response) = udp
                    .recv_from_expected(&target, &session)
                    .await
                    .context("receive VLESS UDP response")?;
                touch();
                ensure!(
                    response.len() <= u16::MAX as usize,
                    "VLESS UDP response too large"
                );
                session.record_download(response.len()).await?;
                // Exact partial-write refund: payload bytes past
                // the 2-byte length that reached the writer stay
                // billed, the rest is refunded by the helper.
                let mut frame = Vec::with_capacity(2 + response.len());
                frame.extend_from_slice(&(response.len() as u16).to_be_bytes());
                frame.extend_from_slice(&response);
                crate::relay::write_frame_counted(
                    &mut writer,
                    &frame,
                    response.len(),
                    &session,
                    false,
                )
                .await?;
                touch();
            }
        })
    };

    let idle_reaper = async {
        // Check at a quarter of the timeout so reaping latency
        // stays a small fraction of it without busy-waking.
        let tick = (idle_timeout / 4).max(std::time::Duration::from_millis(1));
        loop {
            tokio::time::sleep(tick).await;
            let idle_for = last_activity
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .elapsed();
            if idle_for >= idle_timeout {
                tracing::debug!("VLESS UDP association idle; closing");
                return;
            }
        }
    };

    let mut uplink = uplink;
    let mut downlink = downlink;
    let result = tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = &mut uplink => result.context("VLESS UDP uplink task")?,
        result = &mut downlink => result.context("VLESS UDP downlink task")?,
        _ = idle_reaper => Ok(()),
    };
    uplink.abort();
    downlink.abort();
    result
}

async fn write_vless_request<W>(
    writer: &mut W,
    user: &[u8; 16],
    command: u8,
    target: &ProxyTarget,
    flow: &str,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(&[VERSION]).await?;
    writer.write_all(user).await?;
    let addons = encode_addons(flow)?;
    writer.write_all(&[addons.len() as u8]).await?;
    writer.write_all(&addons).await?;
    writer.write_all(&[command]).await?;
    if command != CMD_TCP && command != CMD_UDP && command != CMD_MUX {
        bail!("unsupported VLESS command {command:#x}");
    }
    if command != CMD_MUX {
        write_vless_address(writer, target).await?;
    }
    writer.flush().await.context("flush VLESS request")
}

async fn read_vless_request<R>(reader: &mut R) -> Result<VlessRequest>
where
    R: AsyncRead + Unpin,
{
    let version = read_u8(reader).await?;
    ensure!(version == VERSION, "unsupported VLESS version {version:#x}");
    let mut user = [0u8; 16];
    reader
        .read_exact(&mut user)
        .await
        .context("read VLESS user id")?;
    let addons_len = read_u8(reader).await? as usize;
    let flow = if addons_len > 0 {
        let mut addons = vec![0u8; addons_len];
        reader
            .read_exact(&mut addons)
            .await
            .context("read VLESS addons")?;
        decode_flow_addon(&addons)?
    } else {
        String::new()
    };
    let command = read_u8(reader).await?;
    let target = if command == CMD_MUX {
        vless_xudp::mux_target()
    } else {
        read_vless_address(reader).await?
    };
    Ok(VlessRequest {
        user,
        command,
        target,
        flow,
    })
}

async fn write_vless_response_header<W>(writer: &mut W) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(&[VERSION, 0])
        .await
        .context("write VLESS response header")
}

async fn read_vless_response_header<R>(reader: &mut R) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    let version = read_u8(reader).await?;
    ensure!(
        version == VERSION,
        "unsupported VLESS response version {version:#x}"
    );
    let addons_len = read_u8(reader).await? as usize;
    if addons_len > 0 {
        let mut addons = vec![0u8; addons_len];
        reader
            .read_exact(&mut addons)
            .await
            .context("read VLESS response addons")?;
    }
    Ok(())
}

async fn write_vless_udp_frame<W>(writer: &mut W, payload: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    ensure!(
        payload.len() <= u16::MAX as usize,
        "VLESS UDP payload too large"
    );
    writer
        .write_all(&(payload.len() as u16).to_be_bytes())
        .await?;
    writer
        .write_all(payload)
        .await
        .context("write VLESS UDP frame")
}

async fn read_vless_udp_frame<R>(reader: &mut R) -> Result<Option<Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    // First byte separately: half a length then EOF is
    // truncation, not a clean end.
    let mut first = [0u8; 1];
    match reader.read_exact(&mut first).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error).context("read VLESS UDP frame length"),
    }
    let mut second = [0u8; 1];
    reader
        .read_exact(&mut second)
        .await
        .context("read VLESS UDP frame length")?;
    let length = [first[0], second[0]];
    let mut payload = vec![0u8; u16::from_be_bytes(length) as usize];
    reader
        .read_exact(&mut payload)
        .await
        .context("read VLESS UDP frame payload")?;
    Ok(Some(payload))
}

async fn write_vless_address<W>(writer: &mut W, target: &ProxyTarget) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    match target {
        ProxyTarget::Ip(addr) => {
            writer.write_all(&addr.port().to_be_bytes()).await?;
            match addr.ip() {
                IpAddr::V4(ip) => {
                    writer.write_all(&[ATYP_IPV4]).await?;
                    writer.write_all(&ip.octets()).await?;
                }
                IpAddr::V6(ip) => {
                    writer.write_all(&[ATYP_IPV6]).await?;
                    writer.write_all(&ip.octets()).await?;
                }
            }
        }
        ProxyTarget::Domain(host, port) => {
            ensure!(host.len() <= u8::MAX as usize, "VLESS domain too long");
            writer.write_all(&port.to_be_bytes()).await?;
            writer.write_all(&[ATYP_DOMAIN, host.len() as u8]).await?;
            writer.write_all(host.as_bytes()).await?;
        }
    }
    Ok(())
}

async fn read_vless_address<R>(reader: &mut R) -> Result<ProxyTarget>
where
    R: AsyncRead + Unpin,
{
    let port = read_port(reader).await?;
    match read_u8(reader).await? {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            reader
                .read_exact(&mut octets)
                .await
                .context("read VLESS IPv4 address")?;
            Ok(ProxyTarget::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(octets)),
                port,
            )))
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            reader
                .read_exact(&mut octets)
                .await
                .context("read VLESS IPv6 address")?;
            Ok(ProxyTarget::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port,
            )))
        }
        ATYP_DOMAIN => {
            let length = read_u8(reader).await? as usize;
            let mut host = vec![0u8; length];
            reader
                .read_exact(&mut host)
                .await
                .context("read VLESS domain")?;
            Ok(ProxyTarget::Domain(
                String::from_utf8(host).context("decode VLESS domain")?,
                port,
            ))
        }
        other => bail!("unsupported VLESS address type {other:#x}"),
    }
}

fn is_vision_flow(flow: &str) -> bool {
    flow.trim().eq_ignore_ascii_case(FLOW_XTLS_RPRX_VISION)
}

fn validate_flow(request: &VlessRequest, allowed_flow: &str) -> Result<()> {
    let server_vision = is_vision_flow(allowed_flow);
    let client_vision = is_vision_flow(&request.flow);
    if request.command == CMD_TCP && server_vision && request.flow.trim().is_empty() {
        bail!("VLESS server requires xtls-rprx-vision");
    }
    if request.flow.trim().is_empty() {
        return Ok(());
    }
    ensure!(client_vision, "unsupported VLESS flow {}", request.flow);
    ensure!(
        server_vision,
        "VLESS client requested flow {} but server flow is {}",
        request.flow,
        allowed_flow
    );
    ensure!(
        request.command == CMD_TCP,
        "VLESS xtls-rprx-vision flow only supports TCP"
    );
    Ok(())
}

fn encode_addons(flow: &str) -> Result<Vec<u8>> {
    if flow.trim().is_empty() {
        return Ok(Vec::new());
    }
    ensure!(is_vision_flow(flow), "unsupported VLESS flow {flow}");
    let flow = flow.trim().as_bytes();
    ensure!(flow.len() <= u8::MAX as usize, "VLESS flow addon too long");
    let mut addons = Vec::with_capacity(2 + flow.len());
    addons.push(0x0a);
    addons.push(flow.len() as u8);
    addons.extend_from_slice(flow);
    ensure!(addons.len() <= u8::MAX as usize, "VLESS addons too long");
    Ok(addons)
}

fn decode_flow_addon(addons: &[u8]) -> Result<String> {
    let mut cursor = 0usize;
    let mut flow = String::new();
    while cursor < addons.len() {
        let key = read_varint(addons, &mut cursor)?;
        let field_number = key >> 3;
        let wire_type = key & 0x07;
        match (field_number, wire_type) {
            (1, 2) => {
                let value = read_length_delimited(addons, &mut cursor)?;
                flow = String::from_utf8(value.to_vec()).context("decode VLESS flow addon")?;
            }
            (_, 0) => {
                let _ = read_varint(addons, &mut cursor)?;
            }
            (_, 2) => {
                let _ = read_length_delimited(addons, &mut cursor)?;
            }
            // Protobuf fixed32/fixed64 unknown fields are
            // skippable like varint/length-delimited ones.
            (_, 5) => {
                ensure!(
                    addons.len().saturating_sub(cursor) >= 4,
                    "truncated VLESS addons fixed32 field"
                );
                cursor += 4;
            }
            (_, 1) => {
                ensure!(
                    addons.len().saturating_sub(cursor) >= 8,
                    "truncated VLESS addons fixed64 field"
                );
                cursor += 8;
            }
            _ => bail!("unsupported VLESS addons wire type {wire_type}"),
        }
    }
    Ok(flow)
}

fn read_varint(bytes: &[u8], cursor: &mut usize) -> Result<u64> {
    let mut shift = 0u32;
    let mut value = 0u64;
    loop {
        ensure!(*cursor < bytes.len(), "truncated VLESS addons varint");
        let byte = bytes[*cursor];
        *cursor += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        ensure!(shift < 64, "VLESS addons varint is too large");
    }
}

fn read_length_delimited<'a>(bytes: &'a [u8], cursor: &mut usize) -> Result<&'a [u8]> {
    let len = read_varint(bytes, cursor)?;
    // `len` is attacker-controlled (pre-auth addons): compare
    // without adding, or cursor+len wraps past the check and the
    // slice panics.
    let len =
        usize::try_from(len).map_err(|_| anyhow::anyhow!("length-delimited field too large"))?;
    ensure!(
        len <= bytes.len().saturating_sub(*cursor),
        "length-delimited field overruns addons"
    );
    let slice = &bytes[*cursor..*cursor + len];
    *cursor += len;
    Ok(slice)
}

fn lookup_vless_user(
    users: &std::collections::HashMap<[u8; 16], Arc<str>>,
    user: &[u8; 16],
) -> Option<Arc<str>> {
    // O(1) map lookup instead of an O(users) constant-time scan
    // on every unauthenticated connection. The UUID is the
    // credential itself and auth success/failure is observable
    // in the response either way, so map-lookup timing reveals
    // nothing the protocol does not; the map's random hash seed
    // blocks precomputed collisions. See CredentialIndex.
    users.get(user).cloned()
}

async fn read_u8<R>(reader: &mut R) -> Result<u8>
where
    R: AsyncRead + Unpin,
{
    let mut byte = [0u8; 1];
    reader.read_exact(&mut byte).await.context("read byte")?;
    Ok(byte[0])
}

async fn read_port<R>(reader: &mut R) -> Result<u16>
where
    R: AsyncRead + Unpin,
{
    let mut port = [0u8; 2];
    reader.read_exact(&mut port).await.context("read port")?;
    Ok(u16::from_be_bytes(port))
}

#[cfg(test)]
mod tests;
