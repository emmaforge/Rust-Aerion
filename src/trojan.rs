use crate::core::{CoreSession, ProxyCore, relay_bidirectional_counted};
use crate::protocol::{ProxyTarget, target_name};
use crate::socket_protect;
use crate::tls::{ServerTlsAcceptor, ServerTlsMaterial, TlsEchServerKeys};
use crate::vless_transport::VlessTransportConfig;
use crate::{reality, reality_tls_client, socks, tls, uot, utls, vless_transport};
use anyhow::{Context, Result, bail, ensure};
use rustls::pki_types::ServerName;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll, ready};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc};
use tokio_rustls::TlsConnector;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const TROJAN_AUTH_LEN: usize = 56;

#[derive(Clone)]
pub struct TrojanClientConfig {
    pub listen: SocketAddr,
    pub server_host: String,
    pub server_port: u16,
    pub password: String,
    pub sni: String,
    pub insecure: bool,
    pub ca_cert_paths: Vec<PathBuf>,
    pub ca_certificates: Vec<String>,
    pub disable_system_roots: bool,
    pub pinned_cert_sha256: Vec<String>,
    pub udp: bool,
    pub client_fingerprint: Option<utls::UtlsFingerprint>,
    /// REALITY client settings; when set, the TLS layer is
    /// REALITY instead of certificate TLS (Trojan+Reality).
    pub reality: Option<reality::RealityClientConfig>,
    pub transport: VlessTransportConfig,
    pub multiplex: crate::sing_mux::MultiplexClientOptions,
    pub mux_pool: Option<Arc<crate::sing_mux::MuxClientPool>>,
}

#[derive(Clone)]
pub struct TrojanServerConfig {
    pub listen: SocketAddr,
    /// Standalone servers block private/reserved destinations
    /// (SSRF guard) unless this is set. Ignored when an embedder
    /// installs its own router on the core (NodeRS path).
    pub allow_private_destinations: bool,
    pub password: String,
    pub users: Vec<String>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub certificates: Vec<String>,
    pub key: Option<String>,
    pub transport: VlessTransportConfig,
    pub ech: Option<TlsEchServerKeys>,
    /// REALITY server settings; when set, no certificate is
    /// needed and unauthenticated ClientHellos are proxied to the
    /// REALITY dest. Mutually exclusive with `ech`.
    pub reality: Option<reality::RealityServerConfig>,
    /// Unauthenticated-Trojan fallback (after TLS/REALITY and
    /// transport handshake): captured bytes are relayed here.
    pub fallback: SocketAddr,
    pub multiplex: crate::sing_mux::MultiplexServerOptions,
}

impl std::fmt::Debug for TrojanClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrojanClientConfig")
            .field("listen", &self.listen)
            .field("server_host", &self.server_host)
            .field("server_port", &self.server_port)
            .field("password", &"<redacted>")
            .field("sni", &self.sni)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for TrojanServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrojanServerConfig")
            .field("listen", &self.listen)
            .field("password", &"<redacted>")
            .field("users", &self.users.len())
            .field("fallback", &self.fallback)
            .finish_non_exhaustive()
    }
}

impl TrojanServerConfig {
    pub fn default_fallback() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80)
    }
}

type TrojanTransport = vless_transport::BoxedTransportStream;

enum TrojanRequest {
    Connect(ProxyTarget),
    UdpAssociate,
}

struct TrojanUdpPacket {
    target: ProxyTarget,
    payload: Vec<u8>,
}

pub async fn run_trojan_client(config: TrojanClientConfig) -> Result<()> {
    run_trojan_client_with_core(config, None).await
}

pub async fn run_trojan_client_with_core(
    config: TrojanClientConfig,
    core: Option<ProxyCore>,
) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind Trojan SOCKS listener on {}", config.listen))?;
    run_trojan_client_listener(listener, config, core).await
}

pub async fn run_trojan_client_listener(
    listener: TcpListener,
    mut config: TrojanClientConfig,
    core: Option<ProxyCore>,
) -> Result<()> {
    if config.multiplex.enabled && config.mux_pool.is_none() {
        let dialer_config = config.clone();
        let dialer: crate::sing_mux::MuxDialer = Arc::new(move || {
            let config = dialer_config.clone();
            Box::pin(async move {
                let mut server = connect_trojan_server(&config).await?;
                let target = ProxyTarget::Domain(
                    crate::sing_mux::MUX_DESTINATION.to_string(),
                    crate::sing_mux::MUX_PORT,
                );
                write_trojan_request(&mut server, &config.password, CMD_CONNECT, &target).await?;
                Ok(server)
            })
        });
        config.mux_pool = Some(crate::sing_mux::MuxClientPool::new(
            config.multiplex,
            dialer,
        )?);
    }
    tracing::info!(
        "Trojan client listening on socks5://{}",
        listener.local_addr()?
    );
    if let Ok(addr) = listener.local_addr() {
        crate::listener::warn_if_non_loopback_client_listener("Trojan", addr);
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
            if let Err(error) = handle_trojan_socks_with_core(stream, config, core, peer).await {
                crate::gated_warn!("Trojan SOCKS client {peer} failed: {error:?}");
            }
        });
    }
}

pub async fn run_trojan_server(config: TrojanServerConfig) -> Result<()> {
    let core = ProxyCore::from_credentials(&config.password, &config.users);
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_trojan_server_with_core(config, core).await
}

pub async fn run_trojan_server_with_core(
    config: TrojanServerConfig,
    core: ProxyCore,
) -> Result<()> {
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
        "Trojan REALITY and TLS ECH are mutually exclusive server modes"
    );
    config.multiplex.validate()?;
    // Build the TLS/REALITY acceptor before binding so a bad
    // certificate or REALITY config fails at startup, not on the
    // first connection. REALITY needs no certificate material.
    let acceptor = match &config.reality {
        Some(reality_config) => {
            let mut reality_config = reality_config.clone();
            reality_config.alpn_protocols = config
                .transport
                .resolve_alpn_protocols(reality_config.alpn_protocols)?;
            TrojanAcceptor::Reality(reality::RealityServerAcceptor::new(reality_config)?)
        }
        None => TrojanAcceptor::Tls(tls::build_server_tls_acceptor(&ServerTlsMaterial {
            cert_path: tls::present_path(&config.cert_path).map(PathBuf::from),
            key_path: tls::present_path(&config.key_path).map(PathBuf::from),
            certificates: config.certificates.clone(),
            key: config.key.clone(),
            label: "Trojan server TLS".to_string(),
            alpn_protocols: config.transport.alpn_protocols(),
            early_data: false,
            ech: config.ech.clone(),
        })?),
    };
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind Trojan server on {}", config.listen))?;
    let transport = config.transport.clone();
    let fallback = config.fallback;
    let multiplex = config.multiplex;
    tracing::info!("Trojan server listening on {}", listener.local_addr()?);
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept Trojan client")?;
        let Some(admission) = crate::admission::try_admit(peer) else {
            continue;
        };
        let acceptor = acceptor.clone();
        let core = core.clone();
        let transport = transport.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _admission = admission;
            if let Err(error) =
                handle_trojan_client(stream, acceptor, core, peer, transport, fallback, multiplex)
                    .await
            {
                crate::gated_warn!("Trojan client {peer} failed: {error:?}");
            }
        });
    }
}

#[derive(Clone)]
enum TrojanAcceptor {
    Tls(ServerTlsAcceptor),
    Reality(reality::RealityServerAcceptor),
}

async fn handle_trojan_socks_with_core(
    stream: TcpStream,
    config: TrojanClientConfig,
    core: Option<ProxyCore>,
    peer: SocketAddr,
) -> Result<()> {
    let (target, mut stream) = socks::handle_socks_greeting(stream).await?;
    let session = if let Some(core) = core.as_ref() {
        core.authenticate_from(&config.password, peer).await?
    } else {
        CoreSession::disabled()
    };
    match target {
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
                return relay_bidirectional_counted(
                    &mut stream,
                    &mut server,
                    session,
                    "Trojan mux",
                )
                .await;
            }
            let mut server = match async {
                let mut server = connect_trojan_server(&config).await?;
                write_trojan_request(&mut server, &config.password, CMD_CONNECT, &target).await?;
                Ok::<_, anyhow::Error>(server)
            }
            .await
            {
                Ok(server) => server,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut stream, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            socks::write_reply(&mut stream, socks::REPLY_SUCCEEDED).await?;
            tracing::debug!("Trojan proxying {}", target_name(&target));
            relay_bidirectional_counted(&mut stream, &mut server, session, "Trojan").await
        }
        socks::SocksRequest::UdpAssociate => {
            let _bind_ip = match stream.local_addr()?.ip() {
                IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
                ip => ip,
            };
            if !config.udp {
                let _ = socks::write_reply(&mut stream, socks::REPLY_COMMAND_NOT_SUPPORTED).await;
                bail!("Trojan UDP is disabled by client config");
            }
            if let Some(pool) = &config.mux_pool {
                return crate::sing_mux::serve_socks_udp_associate(stream, pool, session).await;
            }
            handle_trojan_udp_associate_counted(stream, config, session).await
        }
    }
}

async fn handle_trojan_udp_associate_counted(
    mut control: TcpStream,
    config: TrojanClientConfig,
    session: CoreSession,
) -> Result<()> {
    let bind_ip = crate::protocol::associate_bind_ip(control.local_addr()?.ip());
    let udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .with_context(|| format!("bind Trojan SOCKS UDP associate socket on {bind_ip}:0"))?;
    let control_ip = control.peer_addr().map(|addr| addr.ip()).ok();
    socks::write_reply_with_bind(&mut control, 0x00, udp.local_addr()?).await?;

    let mut server = connect_trojan_server(&config).await?;
    write_trojan_request(
        &mut server,
        &config.password,
        CMD_UDP_ASSOCIATE,
        &ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
    )
    .await?;
    let (mut reader, writer) = tokio::io::split(server);
    let writer = Arc::new(Mutex::new(writer));
    let udp = Arc::new(udp);
    let (client_tx, mut client_rx) = mpsc::channel::<SocketAddr>(8);

    let udp_to_trojan = {
        let udp = udp.clone();
        let writer = writer.clone();
        let session = session.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            let mut locked_peer: Option<SocketAddr> = None;
            loop {
                let (read, peer) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive SOCKS UDP packet")?;
                if !crate::protocol::udp_peer_allowed(control_ip, peer.ip()) {
                    continue;
                }
                // Parse before locking: a malformed datagram
                // from another port on the same IP must not
                // claim the association (F3).
                let Ok((target, payload)) = uot::parse_socks_udp_packet(&buffer[..read]) else {
                    continue;
                };
                // First valid datagram locks the reply peer; a
                // later packet from another port on the same IP
                // must not hijack replies.
                match locked_peer {
                    None => {
                        locked_peer = Some(peer);
                        let _ = client_tx.try_send(peer);
                    }
                    Some(locked) if locked != peer => continue,
                    _ => {}
                }
                session.record_upload(payload.len()).await?;
                let packet = match encode_trojan_udp_packet(&target, payload) {
                    Ok(packet) => packet,
                    Err(error) => {
                        // One unencodable packet drops, it does
                        // not kill the association.
                        session.unrecord_upload(payload.len());
                        tracing::debug!(?error, "encode Trojan UDP packet failed; dropping");
                        continue;
                    }
                };
                crate::relay::write_frame_counted(
                    &mut *writer.lock().await,
                    &packet,
                    payload.len(),
                    &session,
                    true,
                )
                .await
                .context("write Trojan UDP packet")?;
            }
        }
    };

    let trojan_to_udp = {
        let udp = udp.clone();
        let session = session.clone();
        async move {
            let mut peer = None;
            loop {
                tokio::select! {
                    next_peer = client_rx.recv() => if let Some(next_peer) = next_peer { peer = Some(next_peer); },
                    packet = read_trojan_udp_packet(&mut reader) => {
                        let Some(packet) = packet? else { return Ok::<(), anyhow::Error>(()); };
                        let Some(peer) = peer else { continue };
                        session.record_download(packet.payload.len()).await?;
                        let response = match uot::encode_socks_udp_packet(&packet.target, &packet.payload) {
                            Ok(response) => response,
                            Err(_) => {
                                session.unrecord_download(packet.payload.len());
                                continue;
                            }
                        };
                        if udp.send_to(&response, peer).await.is_err() {
                            session.unrecord_download(packet.payload.len());
                        }
                    }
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

    tokio::select! {
        result = udp_to_trojan => result,
        result = trojan_to_udp => result,
        result = control_closed => result,
    }
}

async fn connect_trojan_server(config: &TrojanClientConfig) -> Result<TrojanTransport> {
    // Handshake bound: a peer that accepts then never speaks
    // must not pin the task/admission permit forever.
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        connect_trojan_server_inner(config),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect_trojan_server timed out"))?
}

async fn connect_trojan_server_inner(config: &TrojanClientConfig) -> Result<TrojanTransport> {
    let stream = dial_trojan_raw(config).await?;
    let dialer_config = config.clone();
    let dialer: vless_transport::XhttpDialer = Arc::new(move || {
        let config = dialer_config.clone();
        Box::pin(async move { dial_trojan_raw(&config).await })
    });
    vless_transport::apply_client_transport_with_dialer(
        stream,
        &config.transport,
        &config.server_host,
        Some(dialer),
    )
    .await
}

async fn dial_trojan_raw(config: &TrojanClientConfig) -> Result<TrojanTransport> {
    let tcp =
        socket_protect::connect_tcp_host_port(config.server_host.as_str(), config.server_port)
            .await
            .with_context(|| {
                format!(
                    "connect Trojan server {}:{}",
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
            reality_tls_client::connect(tcp, reality, &config.sni, fingerprint, alpn, None)
                .await
                .context("REALITY connect to Trojan server")?;
        return Ok(Box::new(stream));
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
        .with_context(|| format!("invalid Trojan SNI: {}", config.sni))?;
    let stream = connector
        .connect(server_name, tcp)
        .await
        .context("TLS connect to Trojan server")?;
    Ok(Box::new(stream))
}

async fn handle_trojan_client(
    stream: TcpStream,
    acceptor: TrojanAcceptor,
    core: ProxyCore,
    peer: SocketAddr,
    transport: VlessTransportConfig,
    fallback: SocketAddr,
    multiplex: crate::sing_mux::MultiplexServerOptions,
) -> Result<()> {
    // REALITY: an unauthenticated ClientHello has already been
    // proxied to the REALITY dest by the acceptor; there is no
    // Trojan stream to serve. An authenticated REALITY connection
    // that then fails Trojan auth still uses the Trojan fallback
    // below, exactly like certificate TLS.
    let stream: vless_transport::BoxedTransportStream = match acceptor {
        TrojanAcceptor::Tls(acceptor) => Box::new(
            tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(stream))
                .await
                .map_err(|_| anyhow::anyhow!("accept Trojan TLS timed out"))?
                .context("accept Trojan TLS")?,
        ),
        TrojanAcceptor::Reality(acceptor) => match acceptor.accept(stream).await? {
            Some(stream) => Box::new(stream),
            None => return Ok(()),
        },
    };
    vless_transport::serve_server_transport_from(stream, &transport, Some(peer), |stream| {
        handle_trojan_stream(stream, core.clone(), peer, fallback, multiplex)
    })
    .await
}

async fn handle_trojan_stream(
    stream: vless_transport::BoxedTransportStream,
    core: ProxyCore,
    peer: SocketAddr,
    fallback: SocketAddr,
    multiplex: crate::sing_mux::MultiplexServerOptions,
) -> Result<()> {
    let mut stream = CapturingStream::new(stream);
    match read_authenticated_trojan_request(&mut stream, &core).await {
        TrojanHandshake::Authenticated(credential, request) => {
            // Authenticated: the capture buffer is only needed for the
            // fallback path. Stop capturing so a long-lived connection
            // (especially a multiplex session) does not accumulate
            // every uplink byte in memory.
            stream.stop_capture();
            let session = core.authenticate_from(&credential, peer).await?;
            match request {
                TrojanRequest::Connect(target) if crate::sing_mux::is_mux_destination(&target) => {
                    ensure!(
                        multiplex.enabled,
                        "multiplex connection received but multiplex is not enabled on this inbound"
                    );
                    crate::sing_mux::serve(stream, session, multiplex).await
                }
                TrojanRequest::Connect(target) => {
                    let mut remote =
                        crate::server_routing::dial_tcp_routed(&session, &target, &mut stream)
                            .await?;
                    tracing::debug!("Trojan opened {}", target_name(&target));
                    relay_bidirectional_counted(&mut stream, &mut remote, session, "Trojan").await
                }
                TrojanRequest::UdpAssociate => relay_trojan_udp(stream, session).await,
            }
        }
        TrojanHandshake::Unauthenticated(error) => {
            tracing::debug!("Trojan falling back after handshake failure: {error:?}");
            relay_trojan_fallback(stream, fallback).await
        }
        TrojanHandshake::AuthenticatedInvalid(error) => {
            // The peer presented a *valid* auth hash but then sent
            // a malformed/stalled request. Never relay the capture
            // buffer to the fallback: it contains the reusable
            // credential hash, which would land in the fallback
            // server's logs. Close instead. (Only a full valid
            // hash suppresses fallback; prefix matching would
            // create a byte-by-byte hash-recovery oracle.)
            tracing::debug!("Trojan closing authenticated-but-invalid request: {error:?}");
            Err(error)
        }
    }
}

enum TrojanHandshake {
    Authenticated(Arc<str>, TrojanRequest),
    /// No valid credential was presented; safe to fall back.
    Unauthenticated(anyhow::Error),
    /// A valid credential was presented but the request that
    /// followed was malformed or stalled; must not fall back.
    AuthenticatedInvalid(anyhow::Error),
}

async fn read_authenticated_trojan_request<S>(stream: &mut S, core: &ProxyCore) -> TrojanHandshake
where
    S: AsyncRead + Unpin,
{
    // One deadline for the whole handshake, like every other
    // server protocol: a slow-loris peer must not pin the
    // connection (and its admission permit) indefinitely.
    let deadline = tokio::time::Instant::now() + crate::io_util::HANDSHAKE_TIMEOUT;
    let mut auth_hex = [0u8; TROJAN_AUTH_LEN];
    match tokio::time::timeout_at(deadline, stream.read_exact(&mut auth_hex)).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => {
            return TrojanHandshake::Unauthenticated(
                anyhow::Error::new(error).context("read Trojan auth"),
            );
        }
        Err(_) => {
            return TrojanHandshake::Unauthenticated(anyhow::anyhow!("read Trojan auth timed out"));
        }
    }
    let Some(credential) = lookup_trojan_credential(core, &auth_hex) else {
        return TrojanHandshake::Unauthenticated(anyhow::anyhow!("Trojan authentication failed"));
    };
    // Valid credential from here on: any failure is
    // AuthenticatedInvalid so the captured hash is never relayed
    // to the fallback server.
    let request = tokio::time::timeout_at(deadline, async {
        read_crlf(stream).await?;
        read_trojan_request(stream).await
    })
    .await;
    match request {
        Ok(Ok(request)) => TrojanHandshake::Authenticated(credential, request),
        Ok(Err(error)) => TrojanHandshake::AuthenticatedInvalid(error),
        Err(_) => {
            TrojanHandshake::AuthenticatedInvalid(anyhow::anyhow!("read Trojan request timed out"))
        }
    }
}

async fn relay_trojan_fallback<S>(
    mut stream: CapturingStream<S>,
    fallback: SocketAddr,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut remote = tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        TcpStream::connect(fallback),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect Trojan fallback timed out"))?
    .with_context(|| format!("connect Trojan fallback {fallback}"))?;
    tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        remote.write_all(&stream.take_captured()),
    )
    .await
    .map_err(|_| anyhow::anyhow!("write Trojan fallback prefix timed out"))?
    .context("write Trojan fallback prefix")?;
    stream.stop_capture();
    // Same bounds as the REALITY fallback: rate-limited, idle and
    // total timeouts, independent directions (no half-close
    // truncation). Unauthenticated traffic is never billed.
    reality::relay_fallback(stream, remote, &reality::RealityFallbackLimit::default())
        .await
        .context("relay Trojan fallback")?;
    Ok(())
}

struct CapturingStream<S> {
    inner: S,
    captured: Vec<u8>,
    capturing: bool,
}

impl<S> CapturingStream<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            captured: Vec::new(),
            capturing: true,
        }
    }

    fn take_captured(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.captured)
    }

    fn stop_capture(&mut self) {
        self.capturing = false;
        self.captured.clear();
        self.captured.shrink_to_fit();
    }
}

impl<S> AsyncRead for CapturingStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let filled = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        if self.capturing {
            self.captured.extend_from_slice(&buf.filled()[filled..]);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncWrite for CapturingStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Idle cap for a Trojan UDP association, aligned with the
/// VLESS UDP association (60s): Trojan UDP is a stream-carried
/// association like VLESS's, so the same reaping bound applies
/// (the 300s figure elsewhere is for SOCKS-style associations
/// whose control connection is separate). Without it an idle
/// association pinned its admission/session indefinitely.
const TROJAN_UDP_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

async fn relay_trojan_udp<S>(stream: S, session: CoreSession) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    relay_trojan_udp_with_idle_timeout(stream, session, TROJAN_UDP_IDLE_TIMEOUT).await
}

async fn relay_trojan_udp_with_idle_timeout<S>(
    stream: S,
    session: CoreSession,
    idle_timeout: std::time::Duration,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let udp = Arc::new(
        crate::server_routing::RoutedUdpSocket::bind_dual_stack()
            .await
            .context("bind Trojan UDP")?,
    );
    let (mut reader, writer) = tokio::io::split(stream);
    let writer = Arc::new(Mutex::new(writer));
    // Idle reaping keys off the last packet in either direction.
    let last_activity = Arc::new(std::sync::Mutex::new(tokio::time::Instant::now()));
    let touch = {
        let last_activity = last_activity.clone();
        move || {
            *last_activity
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = tokio::time::Instant::now();
        }
    };
    let udp_to_remote = {
        let udp = udp.clone();
        let session = session.clone();
        let touch = touch.clone();
        async move {
            while let Some(packet) = read_trojan_udp_packet(&mut reader).await? {
                touch();
                // One packet's DNS/send failure must not kill
                // the whole association (a routing Block is
                // already Ok(false) and likewise just drops the
                // packet). Session cancellation still ends it.
                if let Err(error) = udp
                    .send_routed_counted(&session, &packet.target, &packet.payload)
                    .await
                {
                    if session.is_cancelled() {
                        return Err(error);
                    }
                    tracing::debug!(
                        ?error,
                        target = %target_name(&packet.target),
                        "send Trojan UDP payload failed; dropping packet"
                    );
                }
                touch();
            }
            Ok::<(), anyhow::Error>(())
        }
    };
    let remote_to_udp = {
        let udp = udp.clone();
        let session = session.clone();
        async move {
            loop {
                let (source, payload) = udp.recv().await.context("receive Trojan UDP response")?;
                touch();
                // Encode before charging so an encode failure
                // does not bill an undelivered packet.
                let packet = encode_trojan_udp_packet(&source, &payload)?;
                session.record_download(payload.len()).await?;
                crate::relay::write_frame_counted(
                    &mut *writer.lock().await,
                    &packet,
                    payload.len(),
                    &session,
                    false,
                )
                .await
                .context("write Trojan UDP response")?;
                touch();
            }
        }
    };
    let idle_reaper = async {
        let tick = (idle_timeout / 4).max(std::time::Duration::from_millis(1));
        loop {
            tokio::time::sleep(tick).await;
            let idle_for = last_activity
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .elapsed();
            if idle_for >= idle_timeout {
                tracing::debug!("Trojan UDP association idle; closing");
                return;
            }
        }
    };
    tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = udp_to_remote => result,
        result = remote_to_udp => result,
        _ = idle_reaper => Ok(()),
    }
}

async fn write_trojan_request<W>(
    writer: &mut W,
    password: &str,
    command: u8,
    target: &ProxyTarget,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer
        .write_all(&crate::protocol::trojan_auth_hex(password))
        .await
        .context("write Trojan auth")?;
    writer.write_all(b"\r\n").await?;
    writer.write_all(&[command]).await?;
    write_trojan_address(writer, target).await?;
    writer.write_all(b"\r\n").await?;
    writer.flush().await.context("flush Trojan request")
}

async fn read_trojan_request<R>(reader: &mut R) -> Result<TrojanRequest>
where
    R: AsyncRead + Unpin,
{
    let command = read_u8(reader).await?;
    let target = read_trojan_address(reader).await?;
    read_crlf(reader).await?;
    match command {
        CMD_CONNECT => {
            target.validate()?;
            Ok(TrojanRequest::Connect(target))
        }
        CMD_UDP_ASSOCIATE => {
            // Associate carries a placeholder (standard clients
            // send 0.0.0.0:0); only the host shape is checked.
            target.validate_host()?;
            Ok(TrojanRequest::UdpAssociate)
        }
        other => bail!("unsupported Trojan command {other:#x}"),
    }
}

async fn read_trojan_udp_packet<R>(reader: &mut R) -> Result<Option<TrojanUdpPacket>>
where
    R: AsyncRead + Unpin,
{
    loop {
        let target = match read_trojan_address_or_eof(reader).await? {
            Some(target) => target,
            None => return Ok(None),
        };
        let mut length = [0u8; 2];
        reader
            .read_exact(&mut length)
            .await
            .context("read Trojan UDP packet length")?;
        read_crlf(reader).await?;
        let mut payload = vec![0u8; u16::from_be_bytes(length) as usize];
        reader
            .read_exact(&mut payload)
            .await
            .context("read Trojan UDP payload")?;
        // A single packet with an invalid target (bad domain,
        // port 0) is dropped after consuming its framing; it
        // must not kill the whole association (M-07).
        if let Err(error) = target.validate() {
            tracing::debug!(?error, "dropping Trojan UDP packet with invalid target");
            continue;
        }
        return Ok(Some(TrojanUdpPacket { target, payload }));
    }
}

fn encode_trojan_udp_packet(target: &ProxyTarget, payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        payload.len() <= u16::MAX as usize,
        "Trojan UDP payload too large"
    );
    let mut packet = Vec::new();
    write_trojan_address_sync(&mut packet, target)?;
    packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    packet.extend_from_slice(b"\r\n");
    packet.extend_from_slice(payload);
    Ok(packet)
}

async fn write_trojan_address<W>(writer: &mut W, target: &ProxyTarget) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut encoded = Vec::new();
    write_trojan_address_sync(&mut encoded, target)?;
    writer
        .write_all(&encoded)
        .await
        .context("write Trojan address")
}

fn write_trojan_address_sync(out: &mut Vec<u8>, target: &ProxyTarget) -> Result<()> {
    // Host shape always; port 0 stays legal for the associate
    // placeholder, real targets are validate()d by callers.
    target.validate_host()?;
    match target {
        ProxyTarget::Ip(addr) => match addr.ip() {
            IpAddr::V4(ip) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
            IpAddr::V6(ip) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
        },
        ProxyTarget::Domain(host, port) => {
            ensure!(host.len() <= u8::MAX as usize, "Trojan domain too long");
            out.push(ATYP_DOMAIN);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

async fn read_trojan_address<R>(reader: &mut R) -> Result<ProxyTarget>
where
    R: AsyncRead + Unpin,
{
    read_trojan_address_or_eof(reader)
        .await?
        .context("Trojan address reached EOF")
}

async fn read_trojan_address_or_eof<R>(reader: &mut R) -> Result<Option<ProxyTarget>>
where
    R: AsyncRead + Unpin,
{
    let mut atyp = [0u8; 1];
    match reader.read_exact(&mut atyp).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error).context("read Trojan address type"),
    }
    let target = match atyp[0] {
        ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            reader
                .read_exact(&mut octets)
                .await
                .context("read Trojan IPv4 address")?;
            ProxyTarget::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(octets)),
                read_port(reader).await?,
            ))
        }
        ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            reader
                .read_exact(&mut octets)
                .await
                .context("read Trojan IPv6 address")?;
            ProxyTarget::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                read_port(reader).await?,
            ))
        }
        ATYP_DOMAIN => {
            let length = read_u8(reader).await? as usize;
            let mut host = vec![0u8; length];
            reader
                .read_exact(&mut host)
                .await
                .context("read Trojan domain")?;
            ProxyTarget::Domain(
                String::from_utf8(host)
                    .map_err(|_| anyhow::anyhow!("Trojan domain address is not valid UTF-8"))?,
                read_port(reader).await?,
            )
        }
        other => bail!("unsupported Trojan address type {other:#x}"),
    };
    Ok(Some(target.canonicalized()))
}

async fn read_crlf<R>(reader: &mut R) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await.context("read CRLF")?;
    ensure!(crlf == *b"\r\n", "invalid CRLF");
    Ok(())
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

fn ascii_lower_copy(bytes: &[u8; TROJAN_AUTH_LEN]) -> [u8; TROJAN_AUTH_LEN] {
    let mut lowered = *bytes;
    for byte in &mut lowered {
        *byte = byte.to_ascii_lowercase();
    }
    lowered
}

fn lookup_trojan_credential(core: &ProxyCore, wire: &[u8; TROJAN_AUTH_LEN]) -> Option<Arc<str>> {
    // SHA224 hex for every credential is precomputed in the core
    // snapshot map; the accept path only lowercases the wire
    // bytes and does one O(1) lookup instead of an O(users)
    // scan. The wire value is a hash of the password, so lookup
    // timing cannot leak password bytes, and existence is
    // already revealed by auth success vs fallback. See
    // CredentialIndex in core.rs.
    let wire = ascii_lower_copy(wire);
    core.trojan_credentials().get(&wire).cloned()
}

#[cfg(test)]
mod tests;
