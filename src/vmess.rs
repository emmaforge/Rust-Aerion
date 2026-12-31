use crate::core::{CoreSession, ProxyCore};
use crate::protocol::{ProxyTarget, parse_uuid, target_name};
use crate::replay_cache::{ReplayCache, ReplayError};
use crate::tls::{ServerTlsAcceptor, ServerTlsMaterial, TlsEchServerKeys};
use crate::vless_transport::VlessTransportConfig;
use crate::vmess_body::{BodyConfig, BodyReader, BodyWriter, RequestOptions, SecurityType};
use crate::{socket_protect, socks, tls, uot, utls, vless_transport, vless_xudp};
use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, generic_array::GenericArray};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use anyhow::{Context, Result, bail, ensure};
use md5::Md5;
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::WriteHalf;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

/// AuthID timestamps are accepted within ± this many seconds of
/// server time, so one AuthID stays valid for a 2× window span.
const AUTH_TIMESTAMP_WINDOW_SECS: i64 = 120;
/// Replay entries must outlive the whole validity span of the
/// AuthID they record: an AuthID first presented at the earliest
/// accepted instant (timestamp − window) can be replayed until
/// timestamp + window, i.e. up to 2×window after first sight
/// (plus up to ~2s of whole-second truncation at both ends).
/// The old 120s/180s TTLs expired inside that span, reopening a
/// replay gap of up to ~120s (AuthID) / ~60s (session). 300s
/// covers the span with margin for clock granularity; the cost
/// is proportionally longer retention in the bounded cache.
const AUTH_ID_REPLAY_TTL: Duration = Duration::from_secs(300);
const SESSION_HISTORY_TTL: Duration = Duration::from_secs(300);
const VERSION: u8 = 0x01;

/// Per-user partitioned replay caches: one user flooding valid
/// handshakes can only fill its own partition, not deny VMess to
/// everyone else. The per-user cap shrinks as the user table
/// grows so the aggregate stays near the 65,536-entry budget
/// (floor of 16/user keeps small tables usable; at 10k users the
/// worst case is 160k small entries, still a few MiB).
struct VmessReplayFilter {
    partitions: std::sync::Mutex<HashMap<[u8; 16], VmessReplayPartition>>,
    per_user_capacity: usize,
}

struct VmessReplayPartition {
    auth_ids: ReplayCache<[u8; 16]>,
    sessions: ReplayCache<([u8; 16], [u8; 16])>,
}

impl VmessReplayFilter {
    fn with_user_count(users: usize) -> Self {
        let per_user_capacity = (65_536 / users.max(1)).clamp(16, 65_536);
        Self {
            partitions: std::sync::Mutex::new(HashMap::new()),
            per_user_capacity,
        }
    }

    fn partition(
        &self,
        _user: [u8; 16],
    ) -> std::sync::MutexGuard<'_, HashMap<[u8; 16], VmessReplayPartition>> {
        self.partitions.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    fn new() -> Self {
        Self::with_user_count(1)
    }

    #[cfg(test)]
    fn check_auth_id(&self, auth_id: [u8; 16]) -> Result<()> {
        // Test/legacy entry point without a user partition key.
        self.check_auth_id_for([0u8; 16], auth_id)
    }

    #[cfg(test)]
    fn check_auth_id_for(&self, user: [u8; 16], auth_id: [u8; 16]) -> Result<()> {
        let capacity = self.per_user_capacity;
        let mut partitions = self.partition(user);
        let partition = partitions
            .entry(user)
            .or_insert_with(|| VmessReplayPartition {
                auth_ids: ReplayCache::new(AUTH_ID_REPLAY_TTL, capacity),
                sessions: ReplayCache::new(SESSION_HISTORY_TTL, capacity),
            });
        match partition.auth_ids.check_and_store(auth_id) {
            Ok(()) => Ok(()),
            Err(ReplayError::Replayed) => bail!("VMess AuthID replay detected"),
            Err(ReplayError::Full) => bail!("VMess AuthID replay cache is full"),
        }
    }

    #[cfg(test)]
    fn check_session(&self, user: [u8; 16], body_key: [u8; 16], body_iv: [u8; 16]) -> Result<()> {
        let capacity = self.per_user_capacity;
        let mut partitions = self.partition(user);
        let partition = partitions
            .entry(user)
            .or_insert_with(|| VmessReplayPartition {
                auth_ids: ReplayCache::new(AUTH_ID_REPLAY_TTL, capacity),
                sessions: ReplayCache::new(SESSION_HISTORY_TTL, capacity),
            });
        match partition.sessions.check_and_store((body_key, body_iv)) {
            Ok(()) => Ok(()),
            Err(ReplayError::Replayed) => bail!("VMess session replay detected"),
            Err(ReplayError::Full) => bail!("VMess session replay cache is full"),
        }
    }
}
/// A parsed-but-unclaimed VMess handshake's replay entries.
/// Claiming is deliberately separate from parsing: the caller
/// first runs core authentication (quota / device-limit /
/// expiry checks in `authenticate_from`) and only then claims,
/// so a user refused for quota or device limit can retry the
/// same handshake after topping up / freeing a device instead
/// of being told their (never-served) AuthID is a replay.
/// Anti-replay is not weakened for served connections: the
/// claim still happens before any traffic is relayed, and two
/// concurrent copies of one handshake race on the claim —
/// exactly one wins, the other is rejected as a replay.
struct VmessReplayClaim {
    user: [u8; 16],
    auth_id: [u8; 16],
    body_key: [u8; 16],
    body_iv: [u8; 16],
}

impl VmessReplayClaim {
    fn claim(&self, replay: &VmessReplayFilter) -> Result<()> {
        // Two-phase under the partitions lock: check both entries
        // before storing either, so a replayed AuthID does not
        // burn a session entry (and vice versa).
        let capacity = replay.per_user_capacity;
        let mut partitions = replay.partition(self.user);
        // Reclaim idle partitions so the map does not grow forever
        // as users come and go.
        partitions.retain(|user, partition| {
            *user == self.user
                || !partition.auth_ids.is_empty_after_prune()
                || !partition.sessions.is_empty_after_prune()
        });
        let partition = partitions
            .entry(self.user)
            .or_insert_with(|| VmessReplayPartition {
                auth_ids: ReplayCache::new(AUTH_ID_REPLAY_TTL, capacity),
                sessions: ReplayCache::new(SESSION_HISTORY_TTL, capacity),
            });
        ensure!(
            !partition.auth_ids.contains_fresh(&self.auth_id),
            "VMess AuthID replay detected"
        );
        ensure!(
            !partition
                .sessions
                .contains_fresh(&(self.body_key, self.body_iv)),
            "VMess session replay detected"
        );
        match partition.auth_ids.check_and_store(self.auth_id) {
            Ok(()) => {}
            Err(ReplayError::Replayed) => bail!("VMess AuthID replay detected"),
            Err(ReplayError::Full) => bail!("VMess AuthID replay cache is full"),
        }
        match partition
            .sessions
            .check_and_store((self.body_key, self.body_iv))
        {
            Ok(()) => Ok(()),
            Err(ReplayError::Replayed) => bail!("VMess session replay detected"),
            Err(ReplayError::Full) => bail!("VMess session replay cache is full"),
        }
    }
}

const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;
const CMD_MUX: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x02;
const ATYP_IPV6: u8 = 0x03;
const AEAD_TAG_LEN: usize = 16;
const HMAC_BLOCK_SIZE: usize = 64;
const AUTH_ID_ENCRYPTION_KEY_SALT: &str = "AES Auth ID Encryption";
const VMESS_AEAD_KDF_SALT: &[u8] = b"VMess AEAD KDF";
const VMESS_HEADER_PAYLOAD_KEY_SALT: &str = "VMess Header AEAD Key";
const VMESS_HEADER_PAYLOAD_IV_SALT: &str = "VMess Header AEAD Nonce";
const VMESS_HEADER_LENGTH_KEY_SALT: &str = "VMess Header AEAD Key_Length";
const VMESS_HEADER_LENGTH_IV_SALT: &str = "VMess Header AEAD Nonce_Length";
const AEAD_RESPONSE_HEADER_LENGTH_KEY_SALT: &str = "AEAD Resp Header Len Key";
const AEAD_RESPONSE_HEADER_LENGTH_IV_SALT: &str = "AEAD Resp Header Len IV";
const AEAD_RESPONSE_HEADER_PAYLOAD_KEY_SALT: &str = "AEAD Resp Header Key";
const AEAD_RESPONSE_HEADER_PAYLOAD_IV_SALT: &str = "AEAD Resp Header IV";

#[derive(Clone)]
pub struct VmessClientConfig {
    pub listen: SocketAddr,
    pub server_host: String,
    pub server_port: u16,
    pub user_id: String,
    pub security: String,
    pub packet_encoding: String,
    pub udp: bool,
    pub tls: bool,
    pub sni: String,
    pub insecure: bool,
    pub ca_cert_paths: Vec<PathBuf>,
    pub ca_certificates: Vec<String>,
    pub disable_system_roots: bool,
    pub pinned_cert_sha256: Vec<String>,
    pub client_fingerprint: Option<utls::UtlsFingerprint>,
    pub transport: VlessTransportConfig,
    pub multiplex: crate::sing_mux::MultiplexClientOptions,
    pub mux_pool: Option<Arc<crate::sing_mux::MuxClientPool>>,
}

#[derive(Clone)]
pub struct VmessServerConfig {
    pub listen: SocketAddr,
    /// Standalone servers block private/reserved destinations
    /// (SSRF guard) unless this is set. Ignored when an embedder
    /// installs its own router on the core (NodeRS path).
    pub allow_private_destinations: bool,
    pub user_id: String,
    pub users: Vec<String>,
    pub tls: bool,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub certificates: Vec<String>,
    pub key: Option<String>,
    pub transport: VlessTransportConfig,
    pub ech: Option<TlsEchServerKeys>,
    pub multiplex: crate::sing_mux::MultiplexServerOptions,
}

impl std::fmt::Debug for VmessClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessClientConfig")
            .field("listen", &self.listen)
            .field("server_host", &self.server_host)
            .field("server_port", &self.server_port)
            .field("user_id", &"<redacted>")
            .field("security", &self.security)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for VmessServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessServerConfig")
            .field("listen", &self.listen)
            .field("user_id", &"<redacted>")
            .field("users", &self.users.len())
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

type VmessTransport = vless_transport::BoxedTransportStream;

struct VmessRequest {
    command: u8,
    target: ProxyTarget,
    response_header: u8,
    request_body_key: [u8; 16],
    request_body_iv: [u8; 16],
    options: RequestOptions,
    security: SecurityType,
}

struct VmessClientKeys {
    response_header: u8,
    request_body_key: [u8; 16],
    request_body_iv: [u8; 16],
    options: RequestOptions,
    security: SecurityType,
}
impl std::fmt::Debug for VmessClientKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: body key/IV must never reach logs.
        f.debug_struct("VmessClientKeys").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VmessPacketEncoding {
    PerTarget,
    PacketAddr,
    Xudp,
}

pub fn ensure_vmess_packet_encoding(value: &str) -> Result<()> {
    vmess_packet_encoding(value).map(|_| ())
}

fn vmess_packet_encoding(value: &str) -> Result<VmessPacketEncoding> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "none" => Ok(VmessPacketEncoding::PerTarget),
        "packetaddr" | "packet-addr" => Ok(VmessPacketEncoding::PacketAddr),
        "xudp" => Ok(VmessPacketEncoding::Xudp),
        other => bail!("unsupported VMess packet_encoding {other}"),
    }
}

impl VmessRequest {
    fn request_body_config(&self) -> Result<BodyConfig> {
        BodyConfig::new_request(
            self.security,
            self.options,
            self.request_body_key,
            self.request_body_iv,
        )
    }

    fn response_body_config(&self) -> Result<BodyConfig> {
        BodyConfig::new_response(
            self.security,
            self.options,
            self.request_body_key,
            self.request_body_iv,
        )
    }
}

pub async fn run_vmess_client(config: VmessClientConfig) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind VMess SOCKS listener on {}", config.listen))?;
    run_vmess_client_listener(listener, config).await
}

pub async fn run_vmess_client_listener(
    listener: TcpListener,
    config: VmessClientConfig,
) -> Result<()> {
    run_vmess_client_listener_with_core(listener, config, None).await
}

pub async fn run_vmess_client_listener_with_core(
    listener: TcpListener,
    mut config: VmessClientConfig,
    core: Option<ProxyCore>,
) -> Result<()> {
    if config.multiplex.enabled && config.mux_pool.is_none() {
        let dialer_config = config.clone();
        let dialer: crate::sing_mux::MuxDialer = Arc::new(move || {
            let config = dialer_config.clone();
            Box::pin(async move {
                let mut server = connect_vmess_transport(&config).await?;
                let security = SecurityType::from_name(&config.security)?;
                let options = vmess_request_options(CMD_TCP, security);
                let target = ProxyTarget::Domain(
                    crate::sing_mux::MUX_DESTINATION.to_string(),
                    crate::sing_mux::MUX_PORT,
                );
                let keys = vmess_client_handshake(
                    &mut server,
                    &parse_uuid(&config.user_id)?,
                    CMD_TCP,
                    &target,
                    security,
                    options,
                )
                .await?;
                vmess_body_stream(server, keys)
            })
        });
        config.mux_pool = Some(crate::sing_mux::MuxClientPool::new(
            config.multiplex,
            dialer,
        )?);
    }
    tracing::info!(
        "VMess client listening on socks5://{}",
        listener.local_addr()?
    );
    if let Ok(addr) = listener.local_addr() {
        crate::listener::warn_if_non_loopback_client_listener("VMess", addr);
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
            if let Err(error) = handle_vmess_socks(stream, config, core, peer).await {
                crate::gated_warn!("VMess SOCKS client {peer} failed: {error:?}");
            }
        });
    }
}

pub async fn run_vmess_server(config: VmessServerConfig) -> Result<()> {
    let core = ProxyCore::from_credentials(&config.user_id, &config.users);
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_vmess_server_with_core(config, core).await
}

pub async fn run_vmess_server_with_core(config: VmessServerConfig, core: ProxyCore) -> Result<()> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind VMess server on {}", config.listen))?;
    let users = vmess_users(&config.user_id, &config.users)?;
    let acceptor = if config.tls {
        Some(tls::build_server_tls_acceptor(&ServerTlsMaterial {
            cert_path: config.cert_path.clone(),
            key_path: config.key_path.clone(),
            certificates: config.certificates.clone(),
            key: config.key.clone(),
            label: "VMess server TLS".to_string(),
            alpn_protocols: config.transport.alpn_protocols(),
            early_data: false,
            ech: config.ech.clone(),
        })?)
    } else {
        None
    };
    config.multiplex.validate()?;
    let transport = config.transport.clone();
    let multiplex = config.multiplex;
    let replay = Arc::new(VmessReplayFilter::with_user_count(users.len()));
    tracing::info!("VMess server listening on {}", listener.local_addr()?);
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept VMess client")?;
        let Some(admission) = crate::admission::try_admit(peer) else {
            continue;
        };
        let acceptor = acceptor.clone();
        let users = users.clone();
        let core = core.clone();
        let transport = transport.clone();
        let replay = replay.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _admission = admission;
            let result = async {
                let stream = accept_vmess_transport(stream, acceptor).await?;
                vless_transport::serve_server_transport_from(
                    stream,
                    &transport,
                    Some(peer),
                    |stream| {
                        handle_vmess_client(
                            stream,
                            users.clone(),
                            core.clone(),
                            peer,
                            replay.clone(),
                            multiplex,
                        )
                    },
                )
                .await
            }
            .await;
            if let Err(error) = result {
                crate::gated_warn!("VMess client {peer} failed: {error:?}");
            }
        });
    }
}

async fn handle_vmess_socks(
    mut local: TcpStream,
    config: VmessClientConfig,
    core: Option<ProxyCore>,
    peer: SocketAddr,
) -> Result<()> {
    let session = if let Some(core) = core.as_ref() {
        core.authenticate_from(&config.user_id, peer).await?
    } else {
        CoreSession::disabled()
    };
    match socks::read_request(&mut local).await? {
        socks::SocksRequest::Connect(target) => {
            if let Some(pool) = &config.mux_pool {
                let mut server = match pool.open_tcp(&target).await {
                    Ok(server) => server,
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
                return crate::core::relay_bidirectional_counted(
                    &mut local,
                    &mut server,
                    session,
                    "VMess mux",
                )
                .await;
            }
            let (server, keys) = match async {
                let mut server = connect_vmess_transport(&config).await?;
                let security = SecurityType::from_name(&config.security)?;
                let options = vmess_request_options(CMD_TCP, security);
                let keys = vmess_client_handshake(
                    &mut server,
                    &parse_uuid(&config.user_id)?,
                    CMD_TCP,
                    &target,
                    security,
                    options,
                )
                .await?;
                Ok::<_, anyhow::Error>((server, keys))
            }
            .await
            {
                Ok(opened) => opened,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut local, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            socks::write_reply(&mut local, socks::REPLY_SUCCEEDED).await?;
            tracing::debug!("VMess proxying {}", target_name(&target));
            relay_vmess_client_tcp(local, server, keys, session).await
        }
        socks::SocksRequest::UdpAssociate => {
            if !config.udp {
                let _ = socks::write_reply(&mut local, socks::REPLY_COMMAND_NOT_SUPPORTED).await;
                bail!("VMess UDP is disabled by client config");
            }
            if let Some(pool) = &config.mux_pool {
                return crate::sing_mux::serve_socks_udp_associate(local, pool, session).await;
            }
            handle_vmess_udp_associate(local, config, session, peer.ip()).await
        }
    }
}

async fn connect_vmess_transport(config: &VmessClientConfig) -> Result<VmessTransport> {
    // Handshake bound: a peer that accepts then never speaks
    // must not pin the task/admission permit forever.
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        connect_vmess_transport_inner(config),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect_vmess_transport timed out"))?
}

async fn connect_vmess_transport_inner(config: &VmessClientConfig) -> Result<VmessTransport> {
    let stream = dial_vmess_raw(config).await?;
    let dialer_config = config.clone();
    let dialer: vless_transport::XhttpDialer = Arc::new(move || {
        let config = dialer_config.clone();
        Box::pin(async move { dial_vmess_raw(&config).await })
    });
    vless_transport::apply_client_transport_with_dialer(
        stream,
        &config.transport,
        &config.server_host,
        Some(dialer),
    )
    .await
}

async fn dial_vmess_raw(config: &VmessClientConfig) -> Result<VmessTransport> {
    let tcp =
        socket_protect::connect_tcp_host_port(config.server_host.as_str(), config.server_port)
            .await
            .with_context(|| {
                format!(
                    "connect VMess server {}:{}",
                    config.server_host, config.server_port
                )
            })?;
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
    let sni = if config.sni.trim().is_empty() {
        config.server_host.clone()
    } else {
        config.sni.clone()
    };
    let server_name =
        ServerName::try_from(sni.clone()).with_context(|| format!("invalid VMess SNI: {sni}"))?;
    let stream = connector
        .connect(server_name, tcp)
        .await
        .context("TLS connect to VMess server")?;
    Ok(Box::new(stream))
}

async fn accept_vmess_transport(
    stream: TcpStream,
    acceptor: Option<ServerTlsAcceptor>,
) -> Result<VmessTransport> {
    match acceptor {
        Some(acceptor) => Ok(Box::new(
            tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                .await
                .map_err(|_| anyhow::anyhow!("accept VMess TLS timed out"))?
                .context("accept VMess TLS")?,
        )),
        None => Ok(Box::new(stream)),
    }
}

async fn handle_vmess_client(
    mut stream: VmessTransport,
    users: Arc<[VmessUser]>,
    core: ProxyCore,
    peer: SocketAddr,
    replay: Arc<VmessReplayFilter>,
    multiplex: crate::sing_mux::MultiplexServerOptions,
) -> Result<()> {
    // Bounded like the VLESS request read: a client stalling
    // before/inside the VMess header must not pin the connection
    // (and its admission permit) indefinitely.
    let (request, credential, replay_claim) = tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        read_vmess_request(&mut stream, &users),
    )
    .await
    .map_err(|_| anyhow::anyhow!("read VMess request timed out"))??;
    // Quota/device/expiry first, replay claim second: a
    // handshake refused here has not consumed its AuthID and
    // may be retried once the refusal clears (see
    // VmessReplayClaim). If the claim then fails (replay), the
    // just-opened session is dropped unserved.
    let session = core.authenticate_from(&credential, peer).await?;
    replay_claim.claim(replay.as_ref())?;
    match request.command {
        CMD_TCP if crate::sing_mux::is_mux_destination(&request.target) => {
            ensure!(
                multiplex.enabled,
                "multiplex connection received but multiplex is not enabled on this inbound"
            );
            write_vmess_response_header(&mut stream, &request).await?;
            relay_vmess_mux(stream, request, session, multiplex).await
        }
        CMD_TCP => {
            let remote =
                crate::server_routing::dial_tcp_routed_no_sniff(&session, &request.target).await?;
            write_vmess_response_header(&mut stream, &request).await?;
            tracing::debug!("VMess opened {}", target_name(&request.target));
            relay_vmess_tcp(stream, remote, request, session).await
        }
        CMD_UDP => {
            write_vmess_response_header(&mut stream, &request).await?;
            relay_vmess_udp(stream, request, session).await
        }
        CMD_MUX if vless_xudp::is_mux_target(&request.target) => {
            write_vmess_response_header(&mut stream, &request).await?;
            relay_vmess_udp(stream, request, session).await
        }
        CMD_MUX => bail!(
            "unsupported VMess mux target {}",
            target_name(&request.target)
        ),
        other => bail!("unsupported VMess command {other:#x}"),
    }
}

/// Wrap a VMess connection (request/response headers done) as a
/// plain stream via body pumps, for the mux pool dialer.
fn vmess_body_stream(
    server: VmessTransport,
    keys: VmessClientKeys,
) -> Result<vless_transport::BoxedTransportStream> {
    let request_config = BodyConfig::new_request(
        keys.security,
        keys.options,
        keys.request_body_key,
        keys.request_body_iv,
    )?;
    let response_config = BodyConfig::new_response(
        keys.security,
        keys.options,
        keys.request_body_key,
        keys.request_body_iv,
    )?;
    let (client, session) = tokio::io::duplex(64 * 1024);
    let (mut session_reader, mut session_writer) = tokio::io::split(session);
    let (server_reader, server_writer) = tokio::io::split(server);
    let mut body_reader = BodyReader::new(server_reader, response_config);
    let mut body_writer = BodyWriter::new(server_writer, request_config);
    crate::client_tasks::spawn_client_task(async move {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(128 * 1024);
        loop {
            match session_reader.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if body_writer.write_all_plain(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = body_writer.finish().await;
    });
    crate::client_tasks::spawn_client_task(async move {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(128 * 1024);
        loop {
            match body_reader.read_plain(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if session_writer.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                    let _ = session_writer.flush().await;
                }
            }
        }
        let _ = session_writer.shutdown().await;
    });
    Ok(Box::new(client))
}

async fn relay_vmess_client_tcp(
    local: TcpStream,
    server: VmessTransport,
    keys: VmessClientKeys,
    session: CoreSession,
) -> Result<()> {
    let request_config = BodyConfig::new_request(
        keys.security,
        keys.options,
        keys.request_body_key,
        keys.request_body_iv,
    )?;
    let response_config = BodyConfig::new_response(
        keys.security,
        keys.options,
        keys.request_body_key,
        keys.request_body_iv,
    )?;
    let (mut local_reader, mut local_writer) = local.into_split();
    let (server_reader, server_writer) = tokio::io::split(server);
    let mut server_reader = BodyReader::new(server_reader, response_config);
    let mut server_writer = BodyWriter::new(server_writer, request_config);

    // Independent directions: a half-close in one direction must
    // not truncate the other (the old select ended both).
    let uplink_session = session.clone();
    let uplink = crate::client_tasks::spawn_client_task(async move {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(128 * 1024);
        loop {
            let read = local_reader
                .read(&mut buffer)
                .await
                .context("read VMess local uplink")?;
            if read == 0 {
                break;
            }
            uplink_session.record_upload(read).await?;
            // Refund exactly the plaintext not fully handed to
            // the writer, matching the server relay: a failed
            // write must not bill undelivered bytes.
            let (delivered, written) = server_writer.write_all_plain_counted(&buffer[..read]).await;
            if written.is_err() {
                uplink_session.unrecord_upload(read - delivered);
            }
            written.context("write VMess client uplink")?;
        }
        server_writer.finish().await
    });
    let downlink_session = session.clone();
    let downlink = crate::client_tasks::spawn_client_task(async move {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(128 * 1024);
        loop {
            let read = server_reader
                .read_plain(&mut buffer)
                .await
                .context("read VMess client downlink")?;
            if read == 0 {
                break;
            }
            downlink_session.record_download(read).await?;
            // write_counted refunds the unwritten remainder on
            // failure or task abort, like every other relay.
            crate::relay::write_counted(
                &mut local_writer,
                &buffer[..read],
                &downlink_session,
                false,
            )
            .await
            .context("write VMess local downlink")?;
        }
        local_writer
            .shutdown()
            .await
            .context("shutdown VMess local writer")
    });
    join_relay_tasks(uplink, downlink, &session).await
}

/// Join two relay direction tasks: first error aborts the other
/// direction; a clean EOF lets the other direction run to its own
/// EOF (half-close). Session cancellation aborts both.
async fn join_relay_tasks(
    mut uplink: tokio::task::JoinHandle<Result<()>>,
    mut downlink: tokio::task::JoinHandle<Result<()>>,
    session: &CoreSession,
) -> Result<()> {
    tokio::select! {
        _ = session.cancelled() => {
            uplink.abort();
            downlink.abort();
            Err(anyhow::anyhow!("core session cancelled"))
        }
        result = &mut uplink => {
            match result {
                Ok(Ok(())) => tokio::select! {
                    _ = session.cancelled() => {
                        downlink.abort();
                        Err(anyhow::anyhow!("core session cancelled"))
                    }
                    result = &mut downlink => result.context("VMess downlink task")?,
                },
                Ok(Err(error)) => {
                    downlink.abort();
                    Err(error)
                }
                Err(error) => {
                    downlink.abort();
                    Err(error).context("VMess uplink task")
                }
            }
        }
        result = &mut downlink => {
            match result {
                Ok(Ok(())) => tokio::select! {
                    _ = session.cancelled() => {
                        uplink.abort();
                        Err(anyhow::anyhow!("core session cancelled"))
                    }
                    result = &mut uplink => result.context("VMess uplink task")?,
                },
                Ok(Err(error)) => {
                    uplink.abort();
                    Err(error)
                }
                Err(error) => {
                    uplink.abort();
                    Err(error).context("VMess downlink task")
                }
            }
        }
    }
}

async fn relay_vmess_tcp(
    stream: VmessTransport,
    remote: crate::server_routing::BoxedStream,
    request: VmessRequest,
    session: CoreSession,
) -> Result<()> {
    let request_config = request.request_body_config()?;
    let response_config = request.response_body_config()?;
    let (client_reader, client_writer) = tokio::io::split(stream);
    let (mut remote_reader, mut remote_writer) = tokio::io::split(remote);
    let mut client_reader = BodyReader::new(client_reader, request_config);
    let mut client_writer = BodyWriter::new(client_writer, response_config);

    let uplink_session = session.clone();
    let uplink = crate::client_tasks::spawn_client_task(async move {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(128 * 1024);
        loop {
            let read = client_reader
                .read_plain(&mut buffer)
                .await
                .context("read VMess TCP uplink body")?;
            if read == 0 {
                break;
            }
            uplink_session.record_upload(read).await?;
            crate::relay::write_counted(&mut remote_writer, &buffer[..read], &uplink_session, true)
                .await
                .context("write VMess TCP uplink")?;
        }
        remote_writer
            .shutdown()
            .await
            .context("shutdown VMess remote writer")
    });
    let downlink_session = session.clone();
    let downlink = crate::client_tasks::spawn_client_task(async move {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(128 * 1024);
        loop {
            let read = remote_reader
                .read(&mut buffer)
                .await
                .context("read VMess TCP downlink")?;
            if read == 0 {
                break;
            }
            downlink_session.record_download(read).await?;
            // Refund exactly the plaintext not fully handed to
            // the writer (completed frames stay billed; a
            // part-written frame is undeliverable and refunded).
            let (delivered, written) = client_writer.write_all_plain_counted(&buffer[..read]).await;
            if written.is_err() {
                downlink_session.unrecord_download(read - delivered);
            }
            written.context("write VMess TCP downlink body")?;
        }
        client_writer.finish().await
    });
    join_relay_tasks(uplink, downlink, &session).await
}

/// VMess body framing sits below the multiplex layer: pump the
/// decrypted body through a duplex pipe so sing-mux sees a plain
/// stream. The pipe bounds buffering between the two layers.
async fn relay_vmess_mux(
    stream: VmessTransport,
    request: VmessRequest,
    session: CoreSession,
    multiplex: crate::sing_mux::MultiplexServerOptions,
) -> Result<()> {
    let request_config = request.request_body_config()?;
    let response_config = request.response_body_config()?;
    let (client_reader, client_writer) = tokio::io::split(stream);
    let mut body_reader = BodyReader::new(client_reader, request_config);
    let mut body_writer = BodyWriter::new(client_writer, response_config);
    let (mux_side, plain_side) = tokio::io::duplex(64 * 1024);
    let (mut plain_reader, mut plain_writer) = tokio::io::split(plain_side);
    let uplink = async move {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(128 * 1024);
        loop {
            let read = body_reader.read_plain(&mut buffer).await?;
            if read == 0 {
                break;
            }
            plain_writer.write_all(&buffer[..read]).await?;
        }
        plain_writer.shutdown().await?;
        Ok::<(), anyhow::Error>(())
    };
    let downlink = async move {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(128 * 1024);
        loop {
            let read = plain_reader.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            body_writer.write_all_plain(&buffer[..read]).await?;
        }
        body_writer.finish().await?;
        Ok::<(), anyhow::Error>(())
    };
    let mut uplink_task = crate::client_tasks::spawn_client_task(uplink);
    let mut downlink_task = crate::client_tasks::spawn_client_task(downlink);
    let serve = crate::sing_mux::serve(mux_side, session, multiplex);
    tokio::pin!(serve);
    // Surface body pump errors (decrypt failure, socket write failure)
    // instead of aborting them away; a pump that finishes cleanly
    // (EOF) lets the mux session wind down on its own.
    let result = tokio::select! {
        result = &mut serve => result,
        pump = &mut uplink_task => match pump {
            // Uplink EOF shuts the plain pipe, which ends serve.
            Ok(Ok(())) => serve.await,
            Ok(Err(error)) => Err(error.context("VMess multiplex uplink pump")),
            Err(error) => Err(anyhow::anyhow!("VMess multiplex uplink pump: {error}")),
        },
        pump = &mut downlink_task => match pump {
            Ok(Ok(())) => serve.await,
            Ok(Err(error)) => Err(error.context("VMess multiplex downlink pump")),
            Err(error) => Err(anyhow::anyhow!("VMess multiplex downlink pump: {error}")),
        },
    };
    uplink_task.abort();
    downlink_task.abort();
    result
}

async fn handle_vmess_udp_associate(
    mut control: TcpStream,
    config: VmessClientConfig,
    session: CoreSession,
    control_ip: std::net::IpAddr,
) -> Result<()> {
    let bind_ip = crate::protocol::associate_bind_ip(control.local_addr()?.ip());
    let udp = Arc::new(
        UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .with_context(|| format!("bind VMess SOCKS UDP associate socket on {bind_ip}:0"))?,
    );
    socks::write_reply_with_bind(&mut control, 0x00, udp.local_addr()?).await?;

    let peer = Arc::new(Mutex::new(None::<SocketAddr>));
    let tunnels = Arc::new(Mutex::new(HashMap::<
        String,
        Arc<Mutex<BodyWriter<WriteHalf<VmessTransport>>>>,
    >::new()));
    let user = parse_uuid(&config.user_id)?;
    match vmess_packet_encoding(&config.packet_encoding)? {
        VmessPacketEncoding::PacketAddr => {
            return handle_vmess_packetaddr_associate(
                control, config, udp, user, session, control_ip,
            )
            .await;
        }
        VmessPacketEncoding::Xudp => {
            return handle_vmess_xudp_associate(control, config, udp, user, session, control_ip)
                .await;
        }
        VmessPacketEncoding::PerTarget => {}
    }

    let udp_loop = {
        let udp = udp.clone();
        let peer = peer.clone();
        let tunnels = tunnels.clone();
        let session = session.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let (read, next_peer) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive SOCKS UDP packet")?;
                if !crate::protocol::udp_peer_allowed(Some(control_ip), next_peer.ip()) {
                    continue;
                }
                let Ok((target, payload)) = uot::parse_socks_udp_packet(&buffer[..read]) else {
                    continue;
                };
                // Move the reply peer only for a parsed packet.
                *peer.lock().await = Some(next_peer);
                let key = target_name(&target);
                let writer = if let Some(writer) = tunnels.lock().await.get(&key).cloned() {
                    writer
                } else {
                    if tunnels.lock().await.len() >= 256 {
                        continue;
                    }
                    let writer = open_vmess_udp_tunnel(
                        &config,
                        user,
                        target.clone(),
                        udp.clone(),
                        peer.clone(),
                        session.clone(),
                    )
                    .await?;
                    tunnels.lock().await.insert(key, writer.clone());
                    writer
                };
                session.record_upload(payload.len()).await?;
                let (delivered, written) = writer
                    .lock()
                    .await
                    .write_packet_plain_counted(payload)
                    .await;
                if let Err(error) = written {
                    session.unrecord_upload(payload.len() - delivered.min(payload.len()));
                    return Err(error).context("write VMess UDP packet");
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
        result = control_closed => result,
        result = udp_loop => result,
    }
}

async fn handle_vmess_packetaddr_associate(
    mut control: TcpStream,
    config: VmessClientConfig,
    udp: Arc<UdpSocket>,
    user: [u8; 16],
    session: CoreSession,
    control_ip: std::net::IpAddr,
) -> Result<()> {
    let mut server = connect_vmess_transport(&config).await?;
    let security = SecurityType::from_name(&config.security)?;
    let options = vmess_request_options(CMD_UDP, security);
    let keys = vmess_client_handshake(
        &mut server,
        &user,
        CMD_UDP,
        &vmess_packetaddr_target(),
        security,
        options,
    )
    .await?;
    let request_config = BodyConfig::new_request(
        keys.security,
        keys.options,
        keys.request_body_key,
        keys.request_body_iv,
    )?;
    let response_config = BodyConfig::new_response(
        keys.security,
        keys.options,
        keys.request_body_key,
        keys.request_body_iv,
    )?;
    let (reader, writer) = tokio::io::split(server);
    let mut reader = BodyReader::new(reader, response_config);
    let writer = Arc::new(Mutex::new(BodyWriter::new(writer, request_config)));
    let peer = Arc::new(Mutex::new(None::<SocketAddr>));

    let udp_to_vmess = {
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
                if !crate::protocol::udp_peer_allowed(Some(control_ip), next_peer.ip()) {
                    continue;
                }
                let Ok((target, payload)) = uot::parse_socks_udp_packet(&buffer[..read]) else {
                    continue;
                };
                // Move the reply peer only for a parsed packet.
                *peer.lock().await = Some(next_peer);
                session.record_upload(payload.len()).await?;
                let packet = match encode_vmess_packetaddr_packet(&target, payload) {
                    Ok(packet) => packet,
                    Err(error) => {
                        session.unrecord_upload(payload.len());
                        return Err(error);
                    }
                };
                let (delivered, written) = writer
                    .lock()
                    .await
                    .write_packet_plain_counted(&packet)
                    .await;
                if let Err(error) = written {
                    let delivered_payload = delivered
                        .saturating_sub(packet.len() - payload.len())
                        .min(payload.len());
                    session.unrecord_upload(payload.len() - delivered_payload);
                    return Err(error).context("write VMess packetaddr packet");
                }
            }
        }
    };
    let vmess_to_udp = {
        let udp = udp.clone();
        let session = session.clone();
        async move {
            loop {
                let Some(packet) = reader.read_packet().await? else {
                    return Ok::<(), anyhow::Error>(());
                };
                let Ok((source, payload)) = decode_vmess_packetaddr_packet(&packet) else {
                    continue;
                };
                let Some(peer) = *peer.lock().await else {
                    continue;
                };
                session.record_download(payload.len()).await?;
                let response = match uot::encode_socks_udp_packet(&source, payload) {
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
    tokio::select! {
        result = control_closed => result,
        result = udp_to_vmess => result,
        result = vmess_to_udp => result,
    }
}

async fn handle_vmess_xudp_associate(
    mut control: TcpStream,
    config: VmessClientConfig,
    udp: Arc<UdpSocket>,
    user: [u8; 16],
    session: CoreSession,
    control_ip: std::net::IpAddr,
) -> Result<()> {
    let mut server = connect_vmess_transport(&config).await?;
    let security = SecurityType::from_name(&config.security)?;
    let options = vmess_request_options(CMD_MUX, security);
    let keys = vmess_client_handshake(
        &mut server,
        &user,
        CMD_MUX,
        &vless_xudp::mux_target(),
        security,
        options,
    )
    .await?;
    let request_config = BodyConfig::new_request(
        keys.security,
        keys.options,
        keys.request_body_key,
        keys.request_body_iv,
    )?;
    let response_config = BodyConfig::new_response(
        keys.security,
        keys.options,
        keys.request_body_key,
        keys.request_body_iv,
    )?;
    let (reader, writer) = tokio::io::split(server);
    let mut reader = BodyReader::new(reader, response_config);
    let mut writer = BodyWriter::new(writer, request_config);
    let peer = Arc::new(Mutex::new(None::<SocketAddr>));

    let udp_to_vmess = {
        let udp = udp.clone();
        let peer = peer.clone();
        let session = session.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            let mut is_new = true;
            let mut global_id = [0u8; 8];
            getrandom::fill(&mut global_id).context("generate VMess XUDP GlobalID")?;
            loop {
                let (read, next_peer) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive SOCKS UDP packet")?;
                if !crate::protocol::udp_peer_allowed(Some(control_ip), next_peer.ip()) {
                    continue;
                }
                let Ok((target, payload)) = uot::parse_socks_udp_packet(&buffer[..read]) else {
                    continue;
                };
                // Move the reply peer only for a parsed packet.
                *peer.lock().await = Some(next_peer);
                session.record_upload(payload.len()).await?;
                let packet =
                    match vless_xudp::encode_client_packet(&target, payload, is_new, &global_id) {
                        Ok(packet) => packet,
                        Err(error) => {
                            session.unrecord_upload(payload.len());
                            return Err(error);
                        }
                    };
                is_new = false;
                let (delivered, written) = writer.write_packet_plain_counted(&packet).await;
                if let Err(error) = written {
                    let delivered_payload = delivered
                        .saturating_sub(packet.len() - payload.len())
                        .min(payload.len());
                    session.unrecord_upload(payload.len() - delivered_payload);
                    return Err(error).context("write VMess XUDP packet");
                }
            }
        }
    };
    let vmess_to_udp = {
        let udp = udp.clone();
        let session = session.clone();
        async move {
            let mut current_source = None;
            loop {
                let Some(packet) = reader.read_packet().await? else {
                    return Ok::<(), anyhow::Error>(());
                };
                let Some((source, payload)) =
                    vless_xudp::decode_packet_chunk(&packet, &mut current_source)?
                else {
                    return Ok::<(), anyhow::Error>(());
                };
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
        result = control_closed => result,
        result = udp_to_vmess => result,
        result = vmess_to_udp => result,
    }
}

async fn open_vmess_udp_tunnel(
    config: &VmessClientConfig,
    user: [u8; 16],
    target: ProxyTarget,
    udp: Arc<UdpSocket>,
    peer: Arc<Mutex<Option<SocketAddr>>>,
    session: CoreSession,
) -> Result<Arc<Mutex<BodyWriter<WriteHalf<VmessTransport>>>>> {
    let mut server = connect_vmess_transport(config).await?;
    let security = SecurityType::from_name(&config.security)?;
    let options = vmess_request_options(CMD_UDP, security);
    let keys =
        vmess_client_handshake(&mut server, &user, CMD_UDP, &target, security, options).await?;
    let request_config = BodyConfig::new_request(
        keys.security,
        keys.options,
        keys.request_body_key,
        keys.request_body_iv,
    )?;
    let response_config = BodyConfig::new_response(
        keys.security,
        keys.options,
        keys.request_body_key,
        keys.request_body_iv,
    )?;
    let (reader, writer) = tokio::io::split(server);
    let writer = Arc::new(Mutex::new(BodyWriter::new(writer, request_config)));
    let source = target.clone();
    crate::client_tasks::spawn_client_task(async move {
        let mut reader = BodyReader::new(reader, response_config);
        loop {
            let result = async {
                let Some(payload) = reader.read_packet().await? else {
                    return Ok::<(), anyhow::Error>(());
                };
                let Some(peer) = *peer.lock().await else {
                    return Ok::<(), anyhow::Error>(());
                };
                session.record_download(payload.len()).await?;
                let response = match uot::encode_socks_udp_packet(&source, &payload) {
                    Ok(response) => response,
                    Err(_) => {
                        session.unrecord_download(payload.len());
                        return Ok::<(), anyhow::Error>(());
                    }
                };
                if udp.send_to(&response, peer).await.is_err() {
                    session.unrecord_download(payload.len());
                }
                Ok(())
            }
            .await;
            if let Err(error) = result {
                tracing::warn!(
                    "VMess UDP tunnel {} failed: {error:?}",
                    target_name(&source)
                );
                return;
            }
        }
    });
    Ok(writer)
}

/// Idle cap for VMess UDP associations (fixed-target, XUDP and
/// packetaddr alike), aligned with the VLESS UDP association
/// (60s): these are stream-carried associations like VLESS's,
/// so the same reaping bound applies. Without it an idle
/// association pinned its admission/session indefinitely.
const VMESS_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Last-packet tracker for UDP idle reaping, shared by the
/// uplink/downlink halves of one association.
#[derive(Clone)]
struct UdpActivity(Arc<std::sync::Mutex<tokio::time::Instant>>);

impl UdpActivity {
    fn new() -> Self {
        Self(Arc::new(std::sync::Mutex::new(tokio::time::Instant::now())))
    }

    fn touch(&self) {
        *self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = tokio::time::Instant::now();
    }

    async fn idle_expired(&self, timeout: Duration) {
        let tick = (timeout / 4).max(Duration::from_millis(1));
        loop {
            tokio::time::sleep(tick).await;
            let idle_for = self
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .elapsed();
            if idle_for >= timeout {
                tracing::debug!("VMess UDP association idle; closing");
                return;
            }
        }
    }
}

/// Send one VMess UDP packet; a single packet's DNS/send
/// failure drops that packet (logged) instead of killing the
/// whole association. A routing Block is already Ok(false)
/// inside `send_routed_counted` and likewise just drops the
/// packet. Session cancellation still propagates.
async fn send_vmess_udp_packet(
    socket: &crate::server_routing::RoutedUdpSocket,
    session: &CoreSession,
    target: &ProxyTarget,
    payload: &[u8],
) -> Result<()> {
    if let Err(error) = socket.send_routed_counted(session, target, payload).await {
        if session.is_cancelled() {
            return Err(error);
        }
        tracing::debug!(
            ?error,
            target = %target_name(target),
            "send VMess UDP payload failed; dropping packet"
        );
    }
    Ok(())
}

async fn relay_vmess_udp(
    stream: VmessTransport,
    request: VmessRequest,
    session: CoreSession,
) -> Result<()> {
    ensure!(
        request.options.chunk_stream(),
        "VMess UDP command requires chunk stream option"
    );
    let request_config = request.request_body_config()?;
    let response_config = request.response_body_config()?;
    let (client_reader, client_writer) = tokio::io::split(stream);
    let mut client_reader = BodyReader::new(client_reader, request_config);
    let mut client_writer = BodyWriter::new(client_writer, response_config);
    if vless_xudp::is_mux_target(&request.target) {
        return relay_vmess_xudp_udp(client_reader, client_writer, session).await;
    }
    if is_vmess_packetaddr_target(&request.target) {
        return relay_vmess_packetaddr_udp(client_reader, client_writer, session).await;
    }

    // No upfront resolve/connect: proxy-routed targets resolve at
    // the exit; per-packet routing happens in send_routed_counted.
    let target = request.target.clone();
    let socket = Arc::new(
        crate::server_routing::RoutedUdpSocket::bind_dual_stack()
            .await
            .context("bind VMess UDP socket")?,
    );

    let activity = UdpActivity::new();
    let uplink_socket = socket.clone();
    let uplink_session = session.clone();
    let uplink_target = target.clone();
    let uplink_activity = activity.clone();
    let uplink = async move {
        while let Some(packet) = client_reader.read_packet().await? {
            uplink_activity.touch();
            send_vmess_udp_packet(&uplink_socket, &uplink_session, &uplink_target, &packet).await?;
            uplink_activity.touch();
        }
        Ok::<(), anyhow::Error>(())
    };
    let cancellation = session.clone();
    let downlink_activity = activity.clone();
    let downlink = async move {
        loop {
            let (_source, payload) = socket
                .recv_from_expected(&target, &session)
                .await
                .context("receive VMess UDP payload")?;
            downlink_activity.touch();
            session.record_download(payload.len()).await?;
            let (delivered, written) = client_writer.write_packet_plain_counted(&payload).await;
            if written.is_err() {
                session.unrecord_download(payload.len() - delivered.min(payload.len()));
            }
            written.context("write VMess UDP response packet")?;
            downlink_activity.touch();
        }
    };
    tokio::select! {
        _ = cancellation.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = uplink => result,
        result = downlink => result,
        _ = activity.idle_expired(VMESS_UDP_IDLE_TIMEOUT) => Ok(()),
    }
}

async fn relay_vmess_xudp_udp<R, W>(
    mut client_reader: BodyReader<R>,
    mut client_writer: BodyWriter<W>,
    session: CoreSession,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let socket = Arc::new(
        crate::server_routing::RoutedUdpSocket::bind_dual_stack()
            .await
            .context("bind VMess XUDP UDP socket")?,
    );
    let activity = UdpActivity::new();
    let uplink_socket = socket.clone();
    let uplink_session = session.clone();
    let uplink_activity = activity.clone();
    let uplink = async move {
        let mut current_destination = None;
        while let Some(packet) = client_reader.read_packet().await? {
            uplink_activity.touch();
            let Some((target, payload)) =
                vless_xudp::decode_packet_chunk(&packet, &mut current_destination)?
            else {
                return Ok::<(), anyhow::Error>(());
            };
            send_vmess_udp_packet(&uplink_socket, &uplink_session, &target, &payload).await?;
            uplink_activity.touch();
        }
        Ok::<(), anyhow::Error>(())
    };
    let cancellation = session.clone();
    let downlink_activity = activity.clone();
    let downlink = async move {
        loop {
            let (source, payload) = socket
                .recv()
                .await
                .context("receive VMess XUDP UDP response")?;
            downlink_activity.touch();
            // Encode before charging: an encode failure must
            // not bill an undelivered packet.
            let packet = vless_xudp::encode_response_packet(&source, &payload)?;
            session.record_download(payload.len()).await?;
            let (delivered, written) = client_writer.write_packet_plain_counted(&packet).await;
            if written.is_err() {
                let delivered_payload = delivered
                    .saturating_sub(packet.len() - payload.len())
                    .min(payload.len());
                session.unrecord_download(payload.len() - delivered_payload);
            }
            written.context("write VMess XUDP response packet")?;
            downlink_activity.touch();
        }
    };
    tokio::select! {
        _ = cancellation.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = uplink => result,
        result = downlink => result,
        _ = activity.idle_expired(VMESS_UDP_IDLE_TIMEOUT) => Ok(()),
    }
}

async fn relay_vmess_packetaddr_udp<R, W>(
    mut client_reader: BodyReader<R>,
    mut client_writer: BodyWriter<W>,
    session: CoreSession,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let socket = Arc::new(
        crate::server_routing::RoutedUdpSocket::bind_dual_stack()
            .await
            .context("bind VMess packetaddr UDP socket")?,
    );
    let activity = UdpActivity::new();
    let uplink_socket = socket.clone();
    let uplink_session = session.clone();
    let uplink_activity = activity.clone();
    let uplink = async move {
        while let Some(packet) = client_reader.read_packet().await? {
            uplink_activity.touch();
            let (target, payload) = decode_vmess_packetaddr_packet(&packet)?;
            send_vmess_udp_packet(&uplink_socket, &uplink_session, &target, payload).await?;
            uplink_activity.touch();
        }
        Ok::<(), anyhow::Error>(())
    };
    let cancellation = session.clone();
    let downlink_activity = activity.clone();
    let downlink = async move {
        loop {
            let (source, payload) = socket
                .recv()
                .await
                .context("receive VMess packetaddr UDP response")?;
            downlink_activity.touch();
            let packet = encode_vmess_packetaddr_packet(&source, &payload)?;
            session.record_download(payload.len()).await?;
            let (delivered, written) = client_writer.write_packet_plain_counted(&packet).await;
            if written.is_err() {
                let delivered_payload = delivered
                    .saturating_sub(packet.len() - payload.len())
                    .min(payload.len());
                session.unrecord_download(payload.len() - delivered_payload);
            }
            written.context("write VMess packetaddr response packet")?;
            downlink_activity.touch();
        }
    };
    tokio::select! {
        _ = cancellation.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = uplink => result,
        result = downlink => result,
        _ = activity.idle_expired(VMESS_UDP_IDLE_TIMEOUT) => Ok(()),
    }
}

/// Client handshake after the transport connects: write the
/// request header and read the response header under one
/// deadline. `connect_vmess_transport` bounds the dial, but a
/// server that accepts and then stalls either half otherwise
/// pins the local client task (and its admission slot) forever.
async fn vmess_client_handshake<S>(
    server: &mut S,
    user: &[u8; 16],
    command: u8,
    target: &ProxyTarget,
    security: SecurityType,
    options: RequestOptions,
) -> Result<VmessClientKeys>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    vmess_client_handshake_with_timeout(
        server,
        user,
        command,
        target,
        security,
        options,
        crate::io_util::HANDSHAKE_TIMEOUT,
    )
    .await
}

async fn vmess_client_handshake_with_timeout<S>(
    server: &mut S,
    user: &[u8; 16],
    command: u8,
    target: &ProxyTarget,
    security: SecurityType,
    options: RequestOptions,
    timeout: std::time::Duration,
) -> Result<VmessClientKeys>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(timeout, async {
        let keys = write_vmess_request(server, user, command, target, security, options).await?;
        read_vmess_response_header(server, &keys).await?;
        Ok::<_, anyhow::Error>(keys)
    })
    .await
    .context("VMess client handshake timed out")?
}

async fn write_vmess_request<W>(
    writer: &mut W,
    user: &[u8; 16],
    command: u8,
    target: &ProxyTarget,
    security: SecurityType,
    options: RequestOptions,
) -> Result<VmessClientKeys>
where
    W: AsyncWrite + Unpin,
{
    let cmd_key = vmess_cmd_key(user);
    let auth_id = create_auth_id(&cmd_key, unix_time())?;
    let mut connection_nonce = [0u8; 8];
    let mut request_body_iv = [0u8; 16];
    let mut request_body_key = [0u8; 16];
    let mut response_header = [0u8; 1];
    getrandom::fill(&mut connection_nonce).context("generate VMess nonce")?;
    getrandom::fill(&mut request_body_iv).context("generate VMess body iv")?;
    getrandom::fill(&mut request_body_key).context("generate VMess body key")?;
    getrandom::fill(&mut response_header).context("generate VMess response header")?;

    let mut header = Vec::new();
    header.push(VERSION);
    header.extend_from_slice(&request_body_iv);
    header.extend_from_slice(&request_body_key);
    header.push(response_header[0]);
    header.push(options.bits());
    header.push(security.raw_byte());
    header.push(0);
    header.push(command);
    if command != CMD_MUX {
        write_vmess_address_sync(&mut header, target)?;
    }
    let checksum = fnv1a32(&header).to_be_bytes();
    header.extend_from_slice(&checksum);

    let length_key = kdf16(
        &cmd_key,
        VMESS_HEADER_LENGTH_KEY_SALT,
        &[auth_id.as_slice(), connection_nonce.as_slice()],
    );
    let length_nonce = kdf(
        &cmd_key,
        VMESS_HEADER_LENGTH_IV_SALT,
        &[auth_id.as_slice(), connection_nonce.as_slice()],
    );
    let payload_key = kdf16(
        &cmd_key,
        VMESS_HEADER_PAYLOAD_KEY_SALT,
        &[auth_id.as_slice(), connection_nonce.as_slice()],
    );
    let payload_nonce = kdf(
        &cmd_key,
        VMESS_HEADER_PAYLOAD_IV_SALT,
        &[auth_id.as_slice(), connection_nonce.as_slice()],
    );

    writer.write_all(&auth_id).await?;
    writer
        .write_all(&encrypt_aes_gcm(
            &length_key,
            &length_nonce[..12],
            &(header.len() as u16).to_be_bytes(),
            &auth_id,
        )?)
        .await?;
    writer.write_all(&connection_nonce).await?;
    writer
        .write_all(&encrypt_aes_gcm(
            &payload_key,
            &payload_nonce[..12],
            &header,
            &auth_id,
        )?)
        .await?;
    writer.flush().await.context("flush VMess request")?;

    Ok(VmessClientKeys {
        response_header: response_header[0],
        request_body_key,
        request_body_iv,
        options,
        security: security.normalized(),
    })
}

/// Parse and authenticate a VMess request header. Returns the
/// replay claim unclaimed: the caller claims it only after
/// core authentication succeeds (see `VmessReplayClaim`).
async fn read_vmess_request<R>(
    reader: &mut R,
    users: &[VmessUser],
) -> Result<(VmessRequest, String, VmessReplayClaim)>
where
    R: AsyncRead + Unpin,
{
    let mut auth_id = [0u8; 16];
    reader
        .read_exact(&mut auth_id)
        .await
        .context("read VMess auth id")?;
    let now = unix_time();
    // Scan the whole table without early exit so response timing
    // does not reveal the matching user's position. cmd_key and
    // the auth-id KDF key are precomputed per user at server
    // start; this is one AES block decrypt per candidate user.
    let mut matched: Option<&VmessUser> = None;
    for user in users {
        if decode_auth_id_with_key(&user.auth_key, &auth_id)
            .map(|timestamp| {
                timestamp
                    .checked_sub(now)
                    .is_some_and(|diff| diff.unsigned_abs() <= AUTH_TIMESTAMP_WINDOW_SECS as u64)
            })
            .unwrap_or(false)
            && matched.is_none()
        {
            matched = Some(user);
        }
    }
    let Some(user) = matched else {
        bail!("VMess authentication failed");
    };
    // Build the replay claim only after the AEAD header fully
    // decrypts and parses: claiming on AuthID alone let anyone
    // who captured an AuthID burn it with a garbage header and
    // deny the legitimate connection as a replay. The claim
    // itself is taken by the caller after core authentication.
    let header = open_vmess_aead_header(reader, &user.cmd_key, &auth_id).await?;
    let request = parse_vmess_header(&header)?;
    let claim = VmessReplayClaim {
        user: user.uuid,
        auth_id,
        body_key: request.request_body_key,
        body_iv: request.request_body_iv,
    };
    Ok((request, user.credential.to_string(), claim))
}

async fn open_vmess_aead_header<R>(
    reader: &mut R,
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut encrypted_length = [0u8; 2 + AEAD_TAG_LEN];
    reader
        .read_exact(&mut encrypted_length)
        .await
        .context("read VMess AEAD header length")?;
    let mut connection_nonce = [0u8; 8];
    reader
        .read_exact(&mut connection_nonce)
        .await
        .context("read VMess AEAD header nonce")?;
    let length_key = kdf16(
        cmd_key,
        VMESS_HEADER_LENGTH_KEY_SALT,
        &[auth_id, connection_nonce.as_slice()],
    );
    let length_nonce = kdf(
        cmd_key,
        VMESS_HEADER_LENGTH_IV_SALT,
        &[auth_id, connection_nonce.as_slice()],
    );
    let length_plain =
        decrypt_aes_gcm(&length_key, &length_nonce[..12], &encrypted_length, auth_id)?;
    ensure!(
        length_plain.len() == 2,
        "invalid VMess header length payload"
    );
    let header_length = u16::from_be_bytes([length_plain[0], length_plain[1]]) as usize;
    // Real headers are <= ~316 bytes (38 + max address +
    // padding + fnv); cap well above that instead of allocating
    // a peer-declared 64KiB pre-auth.
    ensure!(
        header_length <= 1024,
        "VMess header length {header_length} exceeds 1024"
    );
    let encrypted_payload =
        crate::io_util::read_exact_incremental(reader, header_length + AEAD_TAG_LEN)
            .await
            .context("read VMess AEAD header payload")?;
    let payload_key = kdf16(
        cmd_key,
        VMESS_HEADER_PAYLOAD_KEY_SALT,
        &[auth_id, connection_nonce.as_slice()],
    );
    let payload_nonce = kdf(
        cmd_key,
        VMESS_HEADER_PAYLOAD_IV_SALT,
        &[auth_id, connection_nonce.as_slice()],
    );
    decrypt_aes_gcm(
        &payload_key,
        &payload_nonce[..12],
        &encrypted_payload,
        auth_id,
    )
}

fn parse_vmess_header(header: &[u8]) -> Result<VmessRequest> {
    ensure!(header.len() >= 42, "VMess request header too short");
    ensure!(
        header[0] == VERSION,
        "unsupported VMess version {}",
        header[0]
    );
    let actual_checksum = fnv1a32(&header[..header.len() - 4]);
    let expected_checksum = u32::from_be_bytes([
        header[header.len() - 4],
        header[header.len() - 3],
        header[header.len() - 2],
        header[header.len() - 1],
    ]);
    ensure!(
        actual_checksum == expected_checksum,
        "invalid VMess request checksum"
    );
    let mut request_body_iv = [0u8; 16];
    request_body_iv.copy_from_slice(&header[1..17]);
    let mut request_body_key = [0u8; 16];
    request_body_key.copy_from_slice(&header[17..33]);
    let response_header = header[33];
    let mut options = RequestOptions::new(header[34]);
    ensure!(
        !options.has_unknown_bits(),
        "unsupported VMess request option bits: 0x{:02x}",
        options.bits() & !RequestOptions::supported_mask()
    );
    let padding_len = (header[35] >> 4) as usize;
    let raw_security = SecurityType::from_raw(header[35] & 0x0f)?;
    if raw_security == SecurityType::Zero {
        options.clear_chunk_stream();
        options.clear_chunk_masking();
        options.clear_authenticated_length();
    }
    let security = raw_security.normalized();
    ensure!(
        header[36] == 0,
        "unsupported VMess reserved byte {}",
        header[36]
    );
    let command = header[37];
    ensure!(
        !(raw_security == SecurityType::Zero && (command == CMD_UDP || command == CMD_MUX)),
        "VMess security=zero does not support UDP"
    );
    let (target, target_len) = if command == CMD_MUX {
        (vless_xudp::mux_target(), 0)
    } else {
        read_vmess_address_sync(&header[38..])?
    };
    ensure!(
        header.len() == 38 + target_len + padding_len + 4,
        "invalid VMess padding length"
    );
    Ok(VmessRequest {
        command,
        target,
        response_header,
        request_body_key,
        request_body_iv,
        options,
        security,
    })
}

async fn write_vmess_response_header<W>(writer: &mut W, request: &VmessRequest) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let keys = VmessClientKeys {
        response_header: request.response_header,
        request_body_key: request.request_body_key,
        request_body_iv: request.request_body_iv,
        options: request.options,
        security: request.security,
    };
    tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        writer.write_all(&encode_vmess_response_header(&keys)?),
    )
    .await
    .context("write VMess response header timed out")?
    .context("write VMess response header")
}

async fn read_vmess_response_header<R>(reader: &mut R, keys: &VmessClientKeys) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    let response_key = response_body_key(&keys.request_body_key);
    let response_iv = response_body_iv(&keys.request_body_iv);
    let length_key = kdf16(&response_key, AEAD_RESPONSE_HEADER_LENGTH_KEY_SALT, &[]);
    let length_nonce = kdf(&response_iv, AEAD_RESPONSE_HEADER_LENGTH_IV_SALT, &[]);
    let payload_key = kdf16(&response_key, AEAD_RESPONSE_HEADER_PAYLOAD_KEY_SALT, &[]);
    let payload_nonce = kdf(&response_iv, AEAD_RESPONSE_HEADER_PAYLOAD_IV_SALT, &[]);
    let mut encrypted_length = [0u8; 2 + AEAD_TAG_LEN];
    reader
        .read_exact(&mut encrypted_length)
        .await
        .context("read VMess response header length")?;
    let length_plain = decrypt_aes_gcm(&length_key, &length_nonce[..12], &encrypted_length, &[])?;
    ensure!(
        length_plain.len() == 2,
        "invalid VMess response header length"
    );
    let length = u16::from_be_bytes([length_plain[0], length_plain[1]]) as usize;
    ensure!(
        length <= 1024,
        "VMess response header length {length} exceeds 1024"
    );
    let encrypted_payload = crate::io_util::read_exact_incremental(reader, length + AEAD_TAG_LEN)
        .await
        .context("read VMess response header payload")?;
    let payload = decrypt_aes_gcm(&payload_key, &payload_nonce[..12], &encrypted_payload, &[])?;
    ensure!(payload.len() >= 4, "VMess response header too short");
    ensure!(
        payload[0] == keys.response_header,
        "VMess response header verification failed"
    );
    Ok(())
}

fn encode_vmess_response_header(keys: &VmessClientKeys) -> Result<Vec<u8>> {
    let response_key = response_body_key(&keys.request_body_key);
    let response_iv = response_body_iv(&keys.request_body_iv);
    let header_plain = [keys.response_header, 0, 0, 0];
    let length_key = kdf16(&response_key, AEAD_RESPONSE_HEADER_LENGTH_KEY_SALT, &[]);
    let length_nonce = kdf(&response_iv, AEAD_RESPONSE_HEADER_LENGTH_IV_SALT, &[]);
    let payload_key = kdf16(&response_key, AEAD_RESPONSE_HEADER_PAYLOAD_KEY_SALT, &[]);
    let payload_nonce = kdf(&response_iv, AEAD_RESPONSE_HEADER_PAYLOAD_IV_SALT, &[]);
    let mut out = encrypt_aes_gcm(
        &length_key,
        &length_nonce[..12],
        &(header_plain.len() as u16).to_be_bytes(),
        &[],
    )?;
    out.extend_from_slice(&encrypt_aes_gcm(
        &payload_key,
        &payload_nonce[..12],
        &header_plain,
        &[],
    )?);
    Ok(out)
}

fn write_vmess_address_sync(out: &mut Vec<u8>, target: &ProxyTarget) -> Result<()> {
    if !is_vmess_packetaddr_target(target) {
        target.validate()?;
    }
    match target {
        ProxyTarget::Ip(addr) => {
            out.extend_from_slice(&addr.port().to_be_bytes());
            match addr.ip() {
                IpAddr::V4(ip) => {
                    out.push(ATYP_IPV4);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(ATYP_IPV6);
                    out.extend_from_slice(&ip.octets());
                }
            }
        }
        ProxyTarget::Domain(host, port) => {
            ensure!(host.len() <= u8::MAX as usize, "VMess domain too long");
            out.extend_from_slice(&port.to_be_bytes());
            out.push(ATYP_DOMAIN);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    Ok(())
}

fn read_vmess_address_sync(data: &[u8]) -> Result<(ProxyTarget, usize)> {
    ensure!(data.len() >= 3, "short VMess address");
    let port = u16::from_be_bytes([data[0], data[1]]);
    // Port 0 is only meaningful for the packetaddr magic domain.
    if port == 0 && data[2] != ATYP_DOMAIN {
        bail!("VMess address port must not be 0");
    }
    match data[2] {
        ATYP_IPV4 => {
            ensure!(data.len() >= 7, "short VMess IPv4 address");
            Ok((
                ProxyTarget::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(data[3], data[4], data[5], data[6])),
                    port,
                )),
                7,
            ))
        }
        ATYP_IPV6 => {
            ensure!(data.len() >= 19, "short VMess IPv6 address");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[3..19]);
            Ok((
                ProxyTarget::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)),
                19,
            ))
        }
        ATYP_DOMAIN => {
            ensure!(data.len() >= 4, "short VMess domain address");
            let length = data[3] as usize;
            ensure!(data.len() >= 4 + length, "short VMess domain address");
            let host =
                String::from_utf8(data[4..4 + length].to_vec()).context("decode VMess domain")?;
            let target = ProxyTarget::Domain(host, port);
            // packetaddr magic carries port 0 by design.
            if is_vmess_packetaddr_target(&target) {
                target.validate_host()?;
            } else {
                target.validate()?;
            }
            Ok((target.canonicalized(), 4 + length))
        }
        other => bail!("unsupported VMess address type {other:#x}"),
    }
}

fn vmess_packetaddr_target() -> ProxyTarget {
    ProxyTarget::Domain("sp.packet-addr.v2fly.arpa".to_string(), 0)
}

fn is_vmess_packetaddr_target(target: &ProxyTarget) -> bool {
    matches!(target, ProxyTarget::Domain(host, _) if host.eq_ignore_ascii_case("sp.packet-addr.v2fly.arpa"))
}

fn encode_vmess_packetaddr_packet(target: &ProxyTarget, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(19 + payload.len());
    match target {
        ProxyTarget::Ip(addr) => {
            out.extend_from_slice(&addr.port().to_be_bytes());
            match addr.ip() {
                IpAddr::V4(ip) => {
                    out.push(ATYP_IPV4);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(0x02);
                    out.extend_from_slice(&ip.octets());
                }
            }
        }
        ProxyTarget::Domain(host, _) => {
            bail!("VMess packetaddr does not support FQDN target {host}")
        }
    }
    out.extend_from_slice(payload);
    Ok(out)
}

fn decode_vmess_packetaddr_packet(data: &[u8]) -> Result<(ProxyTarget, &[u8])> {
    ensure!(data.len() >= 3, "short VMess packetaddr packet");
    let port = u16::from_be_bytes([data[0], data[1]]);
    match data[2] {
        ATYP_IPV4 => {
            ensure!(data.len() >= 7, "short VMess packetaddr IPv4 packet");
            Ok((
                ProxyTarget::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(data[3], data[4], data[5], data[6])),
                    port,
                )),
                &data[7..],
            ))
        }
        0x02 => {
            ensure!(data.len() >= 19, "short VMess packetaddr IPv6 packet");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[3..19]);
            Ok((
                ProxyTarget::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)),
                &data[19..],
            ))
        }
        other => bail!("unsupported VMess packetaddr address type {other:#x}"),
    }
}

/// One VMess server user with derived keys precomputed once at
/// startup. The table is shared by Arc; previously the whole
/// HashMap was cloned per accepted connection and every
/// candidate user paid an MD5 + nested-HMAC KDF per auth attempt.
struct VmessUser {
    uuid: [u8; 16],
    cmd_key: [u8; 16],
    auth_key: [u8; 16],
    credential: Arc<str>,
}

fn vmess_users(user_id: &str, users: &[String]) -> Result<Arc<[VmessUser]>> {
    let mut table: Vec<VmessUser> = Vec::new();
    for credential in std::iter::once(user_id).chain(users.iter().map(String::as_str)) {
        let credential = credential.trim();
        if credential.is_empty() {
            continue;
        }
        let uuid = parse_uuid(credential)?;
        if table.iter().any(|user| user.uuid == uuid) {
            tracing::warn!(
                "VMess user table lists the same UUID more than once; first credential wins for billing attribution"
            );
            continue;
        }
        let cmd_key = vmess_cmd_key(&uuid);
        table.push(VmessUser {
            uuid,
            cmd_key,
            auth_key: kdf16(&cmd_key, AUTH_ID_ENCRYPTION_KEY_SALT, &[]),
            credential: Arc::from(credential),
        });
    }
    Ok(table.into())
}

fn vmess_cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(uuid);
    hasher.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

fn create_auth_id(cmd_key: &[u8; 16], timestamp: i64) -> Result<[u8; 16]> {
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&timestamp.to_be_bytes());
    getrandom::fill(&mut plain[8..12]).context("generate VMess auth id random")?;
    let checksum = crc32_ieee(&plain[..12]);
    plain[12..16].copy_from_slice(&checksum.to_be_bytes());
    let key = kdf16(cmd_key, AUTH_ID_ENCRYPTION_KEY_SALT, &[]);
    Ok(aes_128_ecb_encrypt(&key, &plain))
}

fn decode_auth_id_with_key(key: &[u8; 16], auth_id: &[u8; 16]) -> Result<i64> {
    let plain = aes_128_ecb_decrypt(key, auth_id);
    let mut timestamp = [0u8; 8];
    timestamp.copy_from_slice(&plain[..8]);
    let mut checksum = [0u8; 4];
    checksum.copy_from_slice(&plain[12..16]);
    ensure!(
        u32::from_be_bytes(checksum) == crc32_ieee(&plain[..12]),
        "invalid VMess auth id checksum"
    );
    Ok(i64::from_be_bytes(timestamp))
}

fn response_body_key(request_body_key: &[u8; 16]) -> [u8; 16] {
    let digest = Sha256::digest(request_body_key);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn response_body_iv(request_body_iv: &[u8; 16]) -> [u8; 16] {
    let digest = Sha256::digest(request_body_iv);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn kdf(key: &[u8], salt: &str, path: &[&[u8]]) -> [u8; 32] {
    let mut levels = Vec::with_capacity(2 + path.len());
    levels.push(VMESS_AEAD_KDF_SALT);
    levels.push(salt.as_bytes());
    levels.extend_from_slice(path);
    nested_hmac_hash(&levels, key)
}

fn kdf16(key: &[u8], salt: &str, path: &[&[u8]]) -> [u8; 16] {
    let full = kdf(key, salt, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn nested_hmac_hash(levels: &[&[u8]], data: &[u8]) -> [u8; 32] {
    if let Some((last, rest)) = levels.split_last() {
        hmac_with_custom_hash(last, data, |input| {
            if rest.is_empty() {
                sha256_hash(input)
            } else {
                nested_hmac_hash(rest, input)
            }
        })
    } else {
        sha256_hash(data)
    }
}

fn hmac_with_custom_hash<F>(key: &[u8], data: &[u8], hash_fn: F) -> [u8; 32]
where
    F: Fn(&[u8]) -> [u8; 32],
{
    let mut key_block = [0u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        key_block[..32].copy_from_slice(&hash_fn(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; HMAC_BLOCK_SIZE];
    let mut opad = [0x5cu8; HMAC_BLOCK_SIZE];
    for index in 0..HMAC_BLOCK_SIZE {
        ipad[index] ^= key_block[index];
        opad[index] ^= key_block[index];
    }
    let mut inner = Vec::with_capacity(HMAC_BLOCK_SIZE + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = hash_fn(&inner);
    let mut outer = Vec::with_capacity(HMAC_BLOCK_SIZE + inner_hash.len());
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    hash_fn(&outer)
}

fn sha256_hash(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn encrypt_aes_gcm(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    Aes128Gcm::new_from_slice(key)
        .context("init AES-128-GCM")?
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("encrypt AES-128-GCM"))
}

fn decrypt_aes_gcm(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        ciphertext.len() >= AEAD_TAG_LEN,
        "AES-GCM ciphertext too short"
    );
    Aes128Gcm::new_from_slice(key)
        .context("init AES-128-GCM")?
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("decrypt AES-128-GCM"))
}

fn aes_128_ecb_encrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = GenericArray::clone_from_slice(block);
    cipher.encrypt_block(&mut block);
    block.into()
}

fn aes_128_ecb_decrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = GenericArray::clone_from_slice(block);
    cipher.decrypt_block(&mut block);
    block.into()
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for &byte in data {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn unix_time() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_secs() as i64,
        Err(error) => -(error.duration().as_secs() as i64),
    }
}

fn vmess_request_options(command: u8, security: SecurityType) -> RequestOptions {
    let mut options = RequestOptions::new(0);
    if command == CMD_UDP || command == CMD_MUX || security.normalized() != SecurityType::None {
        options.enable_chunk_stream();
    }
    options
}

#[cfg(test)]
mod tests;
