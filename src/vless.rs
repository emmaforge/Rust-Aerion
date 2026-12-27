use crate::core::{CoreSession, ProxyCore, relay_bidirectional_counted};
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
use tokio::sync::Mutex;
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

#[derive(Clone, Debug)]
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

#[derive(Clone)]
pub struct VlessServerConfig {
    pub listen: SocketAddr,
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
            .field("user_id", &self.user_id)
            .field("users", &self.users.len())
            .field("tls", &self.tls)
            .field("flow", &self.flow)
            .field("reality", &self.reality.is_some())
            .field("transport", &self.transport)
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
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept SOCKS client")?;
        let config = config.clone();
        let core = core.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_vless_socks_with_core(stream, config, core, peer).await {
                tracing::warn!("VLESS SOCKS client {peer} failed: {error:?}");
            }
        });
    }
}

pub async fn run_vless_server(config: VlessServerConfig) -> Result<()> {
    let core = ProxyCore::from_credentials(&config.user_id, &config.users);
    run_vless_server_with_core(config, core).await
}

pub async fn run_vless_server_with_core(config: VlessServerConfig, core: ProxyCore) -> Result<()> {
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
        tokio::spawn(async move {
            let _admission = admission;
            if let Err(error) = handle_vless_client(
                stream, acceptor, reality, core, flow, transport, encryption, multiplex, peer,
            )
            .await
            {
                tracing::warn!("VLESS client {peer} failed: {error:?}");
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
            let (mut server, user, vision) = match async {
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
                relay_bidirectional_counted(&mut stream, &mut server, session, "VLESS").await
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

async fn handle_vless_udp_associate_counted(
    mut control: TcpStream,
    config: VlessClientConfig,
    session: CoreSession,
) -> Result<()> {
    let bind_ip = match control.local_addr()?.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        ip => ip,
    };
    let udp = Arc::new(
        UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .with_context(|| format!("bind VLESS SOCKS UDP associate socket on {bind_ip}:0"))?,
    );
    socks::write_reply_with_bind(&mut control, 0x00, udp.local_addr()?).await?;
    let user = parse_uuid(&config.user_id)?;
    if config.packet_encoding.eq_ignore_ascii_case("xudp") {
        return handle_vless_xudp_associate_counted(control, config, udp, user, session).await;
    }

    let pool = Arc::new(VlessUdpSessionPool::new(config.clone(), user).await?);
    let udp_loop = {
        let udp = udp.clone();
        let session = session.clone();
        let pool = pool.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let (read, peer) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive SOCKS UDP packet")?;
                let (target, payload) = uot::parse_socks_udp_packet(&buffer[..read])?;
                session.record_upload(payload.len()).await?;
                let response = pool.roundtrip(&target, payload).await?;
                session.record_download(response.len()).await?;
                let packet = uot::encode_socks_udp_packet(&target, &response)?;
                udp.send_to(&packet, peer)
                    .await
                    .with_context(|| format!("send SOCKS UDP response to {peer}"))?;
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

    tokio::select! {
        result = udp_loop => result,
        result = control_closed => result,
    }
}

async fn vless_udp_roundtrip_on_stream<S>(server: &mut S, payload: &[u8]) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_vless_udp_frame(server, payload).await?;
    server.flush().await.context("flush VLESS UDP request")?;
    read_vless_udp_frame(server)
        .await?
        .context("VLESS UDP response missing")
}

struct VlessUdpSessionPool {
    config: VlessClientConfig,
    user: [u8; 16],
    sessions: Mutex<HashMap<String, BoxedVlessStream>>,
}

impl VlessUdpSessionPool {
    async fn new(config: VlessClientConfig, user: [u8; 16]) -> Result<Self> {
        Ok(Self {
            config,
            user,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    async fn roundtrip(&self, target: &ProxyTarget, payload: &[u8]) -> Result<Vec<u8>> {
        let key = target_name(target);
        let mut sessions = self.sessions.lock().await;
        if !sessions.contains_key(&key) {
            let mut server = connect_vless_server(&self.config, None).await?;
            write_vless_request(&mut server, &self.user, CMD_UDP, target, "").await?;
            read_vless_response_header(&mut server).await?;
            sessions.insert(key.clone(), server);
        }
        let server = sessions
            .get_mut(&key)
            .expect("VLESS UDP session pool entry exists");
        vless_udp_roundtrip_on_stream(server, payload).await
    }
}

async fn handle_vless_xudp_associate_counted(
    mut control: TcpStream,
    config: VlessClientConfig,
    udp: Arc<UdpSocket>,
    user: [u8; 16],
    session: CoreSession,
) -> Result<()> {
    let mut server = connect_vless_server(&config, None).await?;
    write_vless_request(&mut server, &user, CMD_MUX, &vless_xudp::mux_target(), "").await?;
    read_vless_response_header(&mut server).await?;
    let (mut reader, mut writer) = tokio::io::split(server);
    let peer = Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));

    let mut is_new = true;
    let mut global_id = [0u8; 8];
    getrandom::fill(&mut global_id).context("generate XUDP GlobalID")?;
    let udp_to_xudp = {
        let udp = udp.clone();
        let peer = peer.clone();
        let session = session.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let (read, next_peer) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive SOCKS UDP packet")?;
                *peer.lock().await = Some(next_peer);
                let (target, payload) = uot::parse_socks_udp_packet(&buffer[..read])?;
                session.record_upload(payload.len()).await?;
                vless_xudp::write_client_packet(&mut writer, &target, payload, is_new, &global_id)
                    .await?;
                is_new = false;
            }
        }
    };

    let xudp_to_udp = {
        let udp = udp.clone();
        let peer = peer.clone();
        let session = session.clone();
        async move {
            loop {
                let packet = vless_xudp::read_response_packet(&mut reader).await;
                let Some((source, payload)) = packet? else {
                    return Ok::<(), anyhow::Error>(());
                };
                session.record_download(payload.len()).await?;
                let response = uot::encode_socks_udp_packet(&source, &payload)?;
                let peer = (*peer.lock().await).context("SOCKS UDP peer is not known yet")?;
                udp.send_to(&response, peer)
                    .await
                    .with_context(|| format!("send SOCKS XUDP response to {peer}"))?;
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

    tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = udp_to_xudp => result,
        result = xudp_to_udp => result,
        result = control_closed => result,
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
            // Vision streams are framed, so they get a
            // destination-only decision; plain streams are sniffed.
            let mut remote = if is_vision_flow(&request.flow) {
                crate::server_routing::dial_tcp_routed_no_sniff(&session, &request.target).await?
            } else {
                crate::server_routing::dial_tcp_routed(&session, &request.target, &mut stream)
                    .await?
            };
            write_vless_response_header(&mut stream).await?;
            tracing::debug!("VLESS opened {}", target_name(&request.target));
            if is_vision_flow(&request.flow) {
                relay_vision_server_counted(
                    stream,
                    remote,
                    session,
                    request.user,
                    vision.context("missing Vision TLS transport")?,
                )
                .await
            } else {
                relay_bidirectional_counted(&mut stream, &mut remote, session, "VLESS").await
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

async fn relay_vision_server_counted<S>(
    stream: S,
    remote: crate::server_routing::BoxedStream,
    session: CoreSession,
    user: [u8; 16],
    vision: Arc<VisionControl>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (client_reader, mut client_writer) = tokio::io::split(stream);
    let mut client_reader =
        vless_vision::VisionReader::with_control(client_reader, user, vision.clone());
    let (mut remote_reader, mut remote_writer) = tokio::io::split(remote);
    let uplink_session = session.clone();
    let uplink = async {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
        loop {
            let read = client_reader
                .read(&mut buffer)
                .await
                .context("read VLESS Vision uplink")?;
            if read == 0 {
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
            let read = remote_reader
                .read(&mut buffer)
                .await
                .context("read VLESS Vision downlink")?;
            if read == 0 {
                let tail = encoder.finish()?;
                if !tail.is_empty() {
                    client_writer.write_all(&tail).await?;
                    client_writer.flush().await?;
                }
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
    let result = tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = uplink => result,
        result = downlink => result,
    };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let _ = tokio::join!(remote_writer.shutdown(), client_writer.shutdown());
    })
    .await;
    result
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
    let uplink = async {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
        let mut encoder = vless_vision::VisionEncoder::with_control(user, vision.clone());
        loop {
            let read = local_reader
                .read(&mut buffer)
                .await
                .context("read local Vision payload")?;
            if read == 0 {
                let tail = encoder.finish()?;
                if !tail.is_empty() {
                    server_writer.write_all(&tail).await?;
                    server_writer.flush().await?;
                }
                return Ok::<(), anyhow::Error>(());
            }
            uplink_session.record_upload(read).await?;
            if encoder.passthrough() {
                server_writer
                    .write_all(&buffer[..read])
                    .await
                    .context("write VLESS Vision payload")?;
            } else {
                let encoded = encoder.encode(&buffer[..read])?;
                server_writer
                    .write_all(&encoded)
                    .await
                    .context("write VLESS Vision payload")?;
            }
            server_writer.flush().await?;
            if encoder.direct() && !vision.write_direct() {
                vision.start_write_direct();
            }
        }
    };
    let downlink = async {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
        loop {
            let read = server_reader
                .read(&mut buffer)
                .await
                .context("read VLESS Vision response")?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
            session.record_download(read).await?;
            local_writer
                .write_all(&buffer[..read])
                .await
                .context("write local Vision response")?;
        }
    };
    let result = tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = uplink => result,
        result = downlink => result,
    };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let _ = tokio::join!(server_writer.shutdown(), local_writer.shutdown());
    })
    .await;
    result
}

async fn relay_vless_udp<S>(stream: S, target: ProxyTarget, session: CoreSession) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    relay_vless_udp_with_idle_timeout(stream, target, session, VLESS_UDP_IDLE_TIMEOUT).await
}

async fn relay_vless_udp_with_idle_timeout<S>(
    mut stream: S,
    target: ProxyTarget,
    session: CoreSession,
    idle_timeout: std::time::Duration,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // No upfront resolve/connect: a proxy-routed target must be
    // resolved at the exit, and the per-packet routing decision
    // (with sniffing) happens in send_routed_counted.
    let udp = crate::server_routing::RoutedUdpSocket::bind_dual_stack()
        .await
        .context("bind VLESS UDP socket")?;
    // Idle UDP associations must die with the session (user removed
    // at the panel), not linger until the next packet; they must
    // also die on their own when idle or when the target never
    // replies, instead of pinning the socket/permit forever.
    // Closing on response timeout (rather than reading the next
    // frame) also avoids attributing a late response to the
    // next query; the client reopens the association.
    let relay = async {
        loop {
            let payload =
                match tokio::time::timeout(idle_timeout, read_vless_udp_frame(&mut stream)).await {
                    Ok(Ok(Some(payload))) => payload,
                    Ok(Ok(None)) => return Ok::<(), anyhow::Error>(()),
                    Ok(Err(error)) => return Err(error),
                    Err(_) => {
                        tracing::debug!("VLESS UDP association idle; closing");
                        return Ok(());
                    }
                };
            if !udp.send_routed_counted(&session, &target, &payload).await? {
                continue;
            }
            let (_source, response) =
                match tokio::time::timeout(idle_timeout, udp.recv_from_expected(&target)).await {
                    Ok(result) => result.context("receive VLESS UDP response")?,
                    Err(_) => {
                        tracing::debug!("VLESS UDP response timed out; closing association");
                        return Ok(());
                    }
                };
            session.record_download(response.len()).await?;
            let written = write_vless_udp_frame(&mut stream, &response).await;
            if written.is_err() {
                session.unrecord_download(response.len());
            }
            written?;
        }
    };
    tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = relay => result,
    }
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
    let mut length = [0u8; 2];
    match reader.read_exact(&mut length).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error).context("read VLESS UDP frame length"),
    }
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
    let len = read_varint(bytes, cursor)? as usize;
    ensure!(
        *cursor + len <= bytes.len(),
        "truncated VLESS addons payload"
    );
    let start = *cursor;
    *cursor += len;
    Ok(&bytes[start..start + len])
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
