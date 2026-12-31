use crate::core::{CoreSession, CoreUser, ProxyCore, relay_split_counted};
use crate::listener;
use crate::protocol::{ProxyTarget, parse_uuid, target_name};
use crate::quic::{self, QuicCongestion};
use crate::udp_fragments::{FragmentPayload, MAX_PENDING_PACKETS, MAX_UDP_PAYLOAD};
use crate::{socket_protect, socks, tls};
use anyhow::{Context, Result, anyhow, bail, ensure};
use bytes::Bytes;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Endpoint, VarInt};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Notify, mpsc};
use tokio::task::JoinHandle;

const TUIC_VERSION: u8 = 0x05;
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;
const CMD_HEARTBEAT: u8 = 0x04;

const ADDR_DOMAIN: u8 = 0x00;
const ADDR_IPV4: u8 = 0x01;
const ADDR_IPV6: u8 = 0x02;
const ADDR_NONE: u8 = 0xff;

const TUIC_H3_ALPN: &[u8] = b"h3";
const DEFAULT_QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const TUIC_STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
const TUIC_CONN_RECEIVE_WINDOW: u32 = 20 * 1024 * 1024;
const TUIC_MAX_INCOMING_STREAMS: u32 = 1024;
/// See HY2_DATAGRAM_BUFFER_SIZE: lazy queue cap, 2 MiB queues
/// ~1400 MTU datagrams; stream/conn windows untouched (BDP).
const TUIC_DATAGRAM_BUFFER_SIZE: usize = 2 * 1024 * 1024;
const TUIC_MAX_UNI_COMMAND: usize = u16::MAX as usize + 512;
const UDP_FRAGMENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Idle TUIC UDP associations are reaped after this long with no
/// packet in either direction, matching Hysteria/Hysteria2.
/// Without a reaper, associations (socket + two tasks each) lived
/// until dissociate or connection close, so a long-lived
/// connection accumulated them up to the per-connection cap and
/// then dropped new associations.
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const PACKET_COMMAND_FIXED_LEN: usize = 10;

#[derive(Clone)]
pub struct TuicClientConfig {
    pub listen: SocketAddr,
    pub server_host: String,
    pub server_port: u16,
    pub uuid: String,
    pub password: String,
    pub sni: String,
    pub insecure: bool,
    pub ca_cert_paths: Vec<PathBuf>,
    pub ca_certificates: Vec<String>,
    pub disable_system_roots: bool,
    pub pinned_cert_sha256: Vec<String>,
    pub udp: bool,
    pub udp_relay_mode: String,
    pub congestion_control: String,
    pub alpn_protocols: Vec<String>,
    pub heartbeat_interval_secs: u64,
}

#[derive(Clone)]
pub struct TuicServerConfig {
    pub listen: SocketAddr,
    /// Standalone servers block private/reserved destinations
    /// (SSRF guard) unless this is set. Ignored when an embedder
    /// installs its own router on the core (NodeRS path).
    pub allow_private_destinations: bool,
    pub uuid: String,
    pub password: String,
    pub users: Vec<String>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub certificates: Vec<String>,
    pub key: Option<String>,
    pub udp: bool,
    pub congestion_control: String,
    pub alpn_protocols: Vec<String>,
    pub heartbeat_interval_secs: u64,
    /// ECH server keys; see Hysteria2ServerConfig::ech.
    pub ech: Option<crate::tls_ech::TlsEchServerKeys>,
}

#[derive(Clone, Eq, PartialEq)]
pub struct TuicUser {
    pub uuid: String,
    pub password: String,
}

impl std::fmt::Debug for TuicClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicClientConfig")
            .field("listen", &self.listen)
            .field("server_host", &self.server_host)
            .field("server_port", &self.server_port)
            .field("uuid", &"<redacted>")
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for TuicServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicServerConfig")
            .field("listen", &self.listen)
            .field("uuid", &"<redacted>")
            .field("password", &"<redacted>")
            .field("users", &self.users.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for TuicUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicUser")
            .field("uuid", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TuicUdpRelayMode {
    Native,
    Quic,
}

#[derive(Clone)]
struct TuicClient {
    inner: Arc<TuicClientInner>,
}

struct TuicClientInner {
    endpoint: Endpoint,
    connection: quinn::Connection,
    udp_mode: TuicUdpRelayMode,
    udp_sessions: Mutex<HashMap<u16, mpsc::Sender<TuicPacket>>>,
    udp_fragments: Mutex<HashMap<(u16, u16), TuicFragmentBuffer>>,
    next_assoc_id: AtomicU16,
    next_packet_id: AtomicU16,
    datagram_handle: JoinHandle<()>,
    uni_handle: JoinHandle<()>,
    heartbeat_handle: JoinHandle<()>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct TuicPacket {
    assoc_id: u16,
    target: ProxyTarget,
    /// Slice of the received datagram/command (zero-copy decode).
    payload: Bytes,
}

struct TuicFragmentBuffer {
    target: Option<ProxyTarget>,
    created_at: Instant,
    fragments: FragmentPayload,
}

#[derive(Clone, Debug)]
struct TuicPacketCommand {
    assoc_id: u16,
    packet_id: u16,
    frag_total: u8,
    frag_id: u8,
    target: Option<ProxyTarget>,
    payload: Bytes,
}

type ServerUdpSessions = Arc<Mutex<HashMap<u16, Arc<ServerUdpSession>>>>;
type SharedFragments = Arc<Mutex<HashMap<(u16, u16), TuicFragmentBuffer>>>;

/// Bounded per-association outbound queue; see the Hysteria2
/// `UDP_OUTBOUND_QUEUE` rationale. The datagram dispatch task only
/// decodes and enqueues, so one slow target cannot stall every
/// association on the connection. Queue-full drops are never
/// billed (billing is inside `send_routed_counted`).
const UDP_OUTBOUND_QUEUE: usize = 128;
/// Server UDP associations per connection; see Hysteria2
/// `MAX_SERVER_UDP_SESSIONS`. assoc_id is client-chosen u16, so
/// without a cap one authenticated client could pin 65536
/// sockets and task pairs until the idle reaper noticed.
const MAX_SERVER_UDP_SESSIONS: usize = 1024;

fn udp_session_creation_allowed(current: usize, cap: usize) -> bool {
    current < cap
}

struct ServerUdpSession {
    /// Response relay mode follows the client's latest packet
    /// (native datagram vs uni-stream), not just the first.
    mode: Arc<StdMutex<TuicUdpRelayMode>>,
    /// Last packet in either direction; drives the idle reaper.
    /// Shared with the response task so receive-only flows are
    /// not reaped while responses are still arriving.
    last_seen: Arc<StdMutex<Instant>>,
    drops: crate::io_util::DropCounter,
    outbound: mpsc::Sender<(ProxyTarget, Bytes)>,
    response_handle: StdMutex<JoinHandle<()>>,
    send_handle: StdMutex<JoinHandle<()>>,
}

impl ServerUdpSession {
    /// See Hysteria2's `ServerUdpSession::is_dead`: a session
    /// whose response/send task ended must be recreated on the
    /// next packet, not blackholed until the idle reaper —
    /// uplink touches would keep it alive indefinitely.
    fn is_dead(&self) -> bool {
        let response_dead = match self.response_handle.lock() {
            Ok(handle) => handle.is_finished(),
            Err(poisoned) => poisoned.into_inner().is_finished(),
        };
        let send_dead = match self.send_handle.lock() {
            Ok(handle) => handle.is_finished(),
            Err(poisoned) => poisoned.into_inner().is_finished(),
        };
        response_dead || send_dead
    }

    fn touch(&self) {
        *self.last_seen.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }
}

struct TuicAuthState {
    session: Mutex<Option<CoreSession>>,
    error: Mutex<Option<String>>,
    notify: Notify,
}

impl Drop for TuicClientInner {
    fn drop(&mut self) {
        let _ = &self.endpoint;
        self.connection.close(VarInt::from_u32(0), b"client closed");
        self.datagram_handle.abort();
        self.uni_handle.abort();
        self.heartbeat_handle.abort();
    }
}

impl Drop for ServerUdpSession {
    fn drop(&mut self) {
        match self.response_handle.lock() {
            Ok(handle) => handle.abort(),
            Err(poisoned) => poisoned.into_inner().abort(),
        }
        match self.send_handle.lock() {
            Ok(handle) => handle.abort(),
            Err(poisoned) => poisoned.into_inner().abort(),
        }
    }
}

impl TuicUdpRelayMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "native" => Ok(Self::Native),
            "quic" => Ok(Self::Quic),
            other => bail!("unsupported TUIC udp_relay_mode {other}"),
        }
    }
}

impl TuicAuthState {
    fn new() -> Self {
        Self {
            session: Mutex::new(None),
            error: Mutex::new(None),
            notify: Notify::new(),
        }
    }

    /// First authentication wins; a second authenticate command
    /// on the same connection must not switch the billed user.
    async fn set_session(&self, session: CoreSession) -> bool {
        let mut slot = self.session.lock().await;
        if slot.is_some() {
            return false;
        }
        *slot = Some(session);
        drop(slot);
        self.notify.notify_waiters();
        true
    }

    async fn clear(&self) {
        *self.session.lock().await = None;
        self.notify.notify_waiters();
    }

    async fn set_error(&self, error: String) {
        *self.error.lock().await = Some(error);
        self.notify.notify_waiters();
    }

    /// Non-blocking session lookup for the datagram dispatch path:
    /// a packet that arrives before authentication must be dropped,
    /// never awaited — awaiting it would stall dispatch for the
    /// whole connection behind a client that may never auth.
    async fn try_session(&self) -> Option<CoreSession> {
        self.session.lock().await.clone()
    }

    async fn wait_session(&self) -> Result<CoreSession> {
        loop {
            // Register the waiter before checking state, otherwise
            // a notify between the check and the await is lost and
            // this hangs until an outer timeout.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(session) = self.session.lock().await.clone() {
                return Ok(session);
            }
            if let Some(error) = self.error.lock().await.clone() {
                bail!("{error}");
            }
            notified.await;
        }
    }
}

pub fn parse_tuic_user(value: &str) -> Result<TuicUser> {
    // Password verbatim: trimming the whole entry ate trailing
    // spaces of the password. UUID is an identifier, trimmed.
    let (uuid, password) = match value.split_once(':').or_else(|| value.split_once('=')) {
        Some(pair) => pair,
        None => (value, value.trim()),
    };
    let uuid = uuid.trim();
    ensure!(!uuid.is_empty(), "TUIC user UUID is empty");
    // audit15 L-12: `uuid:`/`uuid=` gave an empty password,
    // leaving the UUID (an identifier, often in subscriptions)
    // as the only gate. Match the main credential path.
    ensure!(!password.trim().is_empty(), "TUIC user password is empty"); // audit16 L06: all-whitespace is empty (real passwords keep their spaces)
    parse_uuid(uuid).context("parse TUIC user UUID")?;
    Ok(TuicUser {
        uuid: uuid.to_string(),
        password: password.to_string(),
    })
}

pub async fn run_tuic_client(config: TuicClientConfig) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind TUIC local SOCKS listener on {}", config.listen))?;
    run_tuic_client_listener(listener, config).await
}

pub async fn run_tuic_client_listener(
    listener: TcpListener,
    config: TuicClientConfig,
) -> Result<()> {
    run_tuic_client_listener_with_core(listener, config, None).await
}

pub async fn run_tuic_client_listener_with_core(
    listener: TcpListener,
    config: TuicClientConfig,
    core: Option<ProxyCore>,
) -> Result<()> {
    let shared = Arc::new(SharedTuicClient::new(config));
    tracing::info!(
        "TUIC client listening on socks5://{}",
        listener.local_addr()?
    );
    if let Ok(addr) = listener.local_addr() {
        listener::warn_if_non_loopback_client_listener("TUIC", addr);
    }
    let admission = listener::LocalClientAdmission::new();
    loop {
        let (stream, peer) = match listener::accept_client(&listener).await {
            Ok(v) => v,
            Err(listener::AcceptError::Cancelled) => return Ok(()),
            Err(listener::AcceptError::Io(error)) => {
                return Err(error).context("accept TUIC SOCKS client");
            }
        };
        let Some(permit) = admission.try_admit() else {
            continue;
        };
        let shared = shared.clone();
        let udp_enabled = shared.config.udp;
        let core = core.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _permit = permit;
            if let Err(error) =
                handle_tuic_socks_client(stream, shared, udp_enabled, core, peer).await
            {
                crate::gated_warn!("TUIC SOCKS client {peer} failed: {error:?}");
            }
        });
    }
}

struct SharedTuicClient {
    config: TuicClientConfig,
    client: Mutex<Option<TuicClient>>,
}

impl SharedTuicClient {
    fn new(config: TuicClientConfig) -> Self {
        Self {
            config,
            client: Mutex::new(None),
        }
    }

    async fn get_or_connect(&self) -> Result<TuicClient> {
        let mut guard = self.client.lock().await;
        if let Some(client) = guard.as_ref()
            && client.is_alive()
        {
            return Ok(client.clone());
        }
        guard.take();
        // Bounded: this lock is held across connect, so a hung
        // handshake must not block every SOCKS request forever.
        let client =
            tokio::time::timeout(Duration::from_secs(30), TuicClient::connect(&self.config))
                .await
                .context("TUIC connect timed out")??;
        guard.replace(client.clone());
        Ok(client)
    }
}

pub async fn run_tuic_server(config: TuicServerConfig) -> Result<()> {
    let users = tuic_users(&config)?;
    let core = ProxyCore::new(
        users
            .iter()
            .map(|user| {
                CoreUser::password(
                    crate::core::credential_user_id(&user.uuid),
                    user.uuid.clone(),
                )
            })
            .collect(),
    )?;
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_tuic_server_with_core(config, core).await
}

pub async fn run_tuic_server_with_core(config: TuicServerConfig, core: ProxyCore) -> Result<()> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    // Build/validate the user table once at startup: rebuilding
    // it per connection was unauthenticated CPU amplification,
    // and a config error must fail startup, not the first client.
    let users = Arc::new(tuic_user_map(&config)?);
    let endpoint = build_server_endpoint(&config)?;
    tracing::info!("TUIC server listening on {}", endpoint.local_addr()?);
    while let Some(incoming) = endpoint.accept().await {
        let Some(admission) = crate::admission::try_admit(incoming.remote_address()) else {
            incoming.refuse();
            continue;
        };
        let users = users.clone();
        let core = core.clone();
        let udp_enabled = config.udp;
        crate::client_tasks::spawn_client_task(async move {
            let _admission = admission;
            let peer = incoming.remote_address();
            let started = std::time::Instant::now();
            // Handshake deadline, as on the other QUIC
            // listeners: never pin the task/admission permit on
            // a peer that stalls the QUIC handshake.
            match tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, incoming).await {
                Ok(Ok(connection)) => {
                    if let Err(error) =
                        handle_tuic_connection(connection, users, udp_enabled, core).await
                    {
                        crate::gated_warn!("TUIC connection failed: {error:?}");
                    }
                }
                Ok(Err(error)) => tracing::warn!(
                    "TUIC QUIC handshake failed from {peer} after {:?}: {error:?}",
                    started.elapsed()
                ),
                Err(_) => tracing::warn!(
                    "TUIC QUIC handshake timed out from {peer} after {:?}",
                    started.elapsed()
                ),
            }
        });
    }
    Ok(())
}

impl TuicClient {
    async fn connect(config: &TuicClientConfig) -> Result<Self> {
        // Total deadline for DNS + QUIC handshake + auth write,
        // matching the 30s the shared-client pool already used;
        // direct callers previously had no bound.
        tokio::time::timeout(Duration::from_secs(30), Self::connect_inner(config))
            .await
            .context("TUIC connect timed out")?
    }

    async fn connect_inner(config: &TuicClientConfig) -> Result<Self> {
        let remote_addr = resolve_host_addr(&config.server_host, config.server_port).await?;
        let endpoint = build_client_endpoint(config, remote_addr.is_ipv6())?;
        let connection = endpoint
            .connect(remote_addr, &config.sni)
            .with_context(|| format!("connect TUIC server {remote_addr}"))?
            .await
            .context("complete TUIC QUIC handshake")?;
        let uuid = parse_uuid(&config.uuid)?;
        let token = tuic_token(&connection, &uuid, &config.password)?;
        let mut auth = Vec::with_capacity(48);
        auth.extend_from_slice(&uuid);
        auth.extend_from_slice(&token);
        let mut stream = connection
            .open_uni()
            .await
            .context("open TUIC auth stream")?;
        write_command(&mut stream, CMD_AUTHENTICATE, &auth)
            .await
            .context("write TUIC auth command")?;
        stream.finish().context("finish TUIC auth stream")?;

        let udp_mode = TuicUdpRelayMode::parse(&config.udp_relay_mode)?;
        let udp_sessions = Mutex::new(HashMap::new());
        let udp_fragments = Mutex::new(HashMap::new());
        let datagram_connection = connection.clone();
        let uni_connection = connection.clone();
        let heartbeat_interval = heartbeat_interval(config.heartbeat_interval_secs);
        let heartbeat_connection = connection.clone();
        let heartbeat_handle = if let Some(heartbeat_interval) = heartbeat_interval {
            crate::client_tasks::spawn_client_task(async move {
                run_tuic_heartbeat(heartbeat_connection, heartbeat_interval).await
            })
        } else {
            crate::client_tasks::spawn_client_task(async {})
        };

        let inner = Arc::new_cyclic(move |weak: &std::sync::Weak<TuicClientInner>| {
            let datagram_weak = weak.clone();
            let uni_weak = weak.clone();
            TuicClientInner {
                endpoint,
                connection,
                udp_mode,
                udp_sessions,
                udp_fragments,
                next_assoc_id: AtomicU16::new(1),
                next_packet_id: AtomicU16::new(1),
                datagram_handle: crate::client_tasks::spawn_client_task(async move {
                    run_client_datagram_dispatch(datagram_connection, datagram_weak).await
                }),
                uni_handle: crate::client_tasks::spawn_client_task(async move {
                    run_client_uni_dispatch(uni_connection, uni_weak).await
                }),
                heartbeat_handle,
            }
        });

        Ok(Self { inner })
    }

    fn is_alive(&self) -> bool {
        self.inner.connection.close_reason().is_none()
    }

    async fn open_tcp(
        &self,
        target: &ProxyTarget,
    ) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        tokio::time::timeout(Duration::from_secs(30), async {
            let (mut send, recv) = self
                .inner
                .connection
                .open_bi()
                .await
                .context("open TUIC TCP relay stream")?;
            write_command(&mut send, CMD_CONNECT, &encode_tuic_address(Some(target))?)
                .await
                .context("write TUIC connect command")?;
            Ok((send, recv))
        })
        .await
        .context("TUIC open TCP stream timed out")?
    }

    /// Returns (delivered payload bytes, result) so callers can
    /// refund exactly the undelivered remainder on failure.
    async fn send_udp_packet(
        &self,
        assoc_id: u16,
        target: &ProxyTarget,
        payload: &[u8],
    ) -> (usize, Result<()>) {
        let packet_id = self.inner.next_packet_id.fetch_add(1, Ordering::SeqCst);
        send_packet_commands_counted(
            &self.inner.connection,
            self.inner.udp_mode,
            assoc_id,
            packet_id,
            target,
            payload,
        )
        .await
    }

    async fn dissociate_udp(&self, assoc_id: u16) -> Result<()> {
        self.inner.udp_sessions.lock().await.remove(&assoc_id);
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut stream = self
                .inner
                .connection
                .open_uni()
                .await
                .context("open TUIC dissociate stream")?;
            write_command(&mut stream, CMD_DISSOCIATE, &assoc_id.to_be_bytes()).await?;
            stream.finish().context("finish TUIC dissociate stream")?;
            Ok::<(), anyhow::Error>(())
        })
        .await
        .context("TUIC dissociate timed out")?
    }
}

async fn handle_tuic_socks_client(
    mut local: TcpStream,
    shared: Arc<SharedTuicClient>,
    udp_enabled: bool,
    core: Option<ProxyCore>,
    peer: SocketAddr,
) -> Result<()> {
    let session = if let Some(core) = core.as_ref() {
        core.authenticate_from(&shared.config.uuid, peer).await?
    } else {
        CoreSession::disabled()
    };
    match socks::read_request(&mut local).await? {
        socks::SocksRequest::Connect(target) => {
            let client = match shared.get_or_connect().await {
                Ok(client) => client,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut local, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            let stream = match client.open_tcp(&target).await {
                Ok(stream) => stream,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut local, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            socks::write_reply(&mut local, socks::REPLY_SUCCEEDED).await?;
            tracing::debug!("TUIC proxying {}", target_name(&target));
            relay_tuic_tcp(local, stream, session).await
        }
        socks::SocksRequest::UdpAssociate => {
            if !udp_enabled {
                let _ = socks::write_reply(&mut local, socks::REPLY_COMMAND_NOT_SUPPORTED).await;
                bail!("TUIC UDP is disabled by config");
            }
            let client = match shared.get_or_connect().await {
                Ok(client) => client,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut local, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            handle_tuic_udp_associate(local, client, session).await
        }
    }
}

async fn relay_tuic_tcp(
    local: TcpStream,
    stream: (quinn::SendStream, quinn::RecvStream),
    session: CoreSession,
) -> Result<()> {
    let (send, recv) = stream;
    let (local_reader, local_writer) = local.into_split();
    relay_split_counted(local_reader, local_writer, recv, send, session, "TUIC").await
}

fn monotonic_secs_udp() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

async fn handle_tuic_udp_associate(
    mut control: TcpStream,
    client: TuicClient,
    session: CoreSession,
) -> Result<()> {
    let bind_ip = crate::protocol::associate_bind_ip(control.local_addr()?.ip());
    let udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .with_context(|| format!("bind TUIC SOCKS UDP associate socket on {bind_ip}:0"))?;
    let udp_addr = udp.local_addr()?;
    let control_ip = control.peer_addr().map(|addr| addr.ip()).ok();
    socks::write_reply_with_bind(&mut control, 0x00, udp_addr).await?;

    // audit16 L17: allocate + insert under one lock hold so a
    // wrapped u16 cannot be handed to two associations.
    let (sender, mut receiver) = mpsc::channel::<TuicPacket>(32);
    // audit17 L07: bounded allocation — all 65536 ids taken
    // used to busy-spin on the lock forever.
    let mut assoc_id = None;
    for attempt in 0..=u16::MAX as u32 {
        let id = client.inner.next_assoc_id.fetch_add(1, Ordering::SeqCst);
        let mut sessions = client.inner.udp_sessions.lock().await;
        if let std::collections::hash_map::Entry::Vacant(entry) = sessions.entry(id) {
            entry.insert(sender.clone());
            assoc_id = Some(id);
            break;
        }
        drop(sessions);
        if attempt % 1024 == 1023 {
            tokio::task::yield_now().await;
        }
    }
    let assoc_id = assoc_id.context("TUIC UDP association ids exhausted")?;
    drop(sender);
    let udp = Arc::new(udp);
    let (client_tx, mut client_rx) = mpsc::channel::<SocketAddr>(8);
    let activity = Arc::new(AtomicU64::new(monotonic_secs_udp()));

    let udp_to_tuic = {
        let udp = udp.clone();
        let client = client.clone();
        let session = session.clone();
        let activity = activity.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let (read, peer) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive TUIC SOCKS UDP packet")?;
                // Only the control connection's IP may use the
                // association; otherwise anyone who can reach the
                // bind port hijacks the reply address.
                if !crate::protocol::udp_peer_allowed(control_ip, peer.ip()) {
                    continue;
                }
                // One malformed packet must not kill the association,
                // nor move the reply peer.
                let Ok((target, payload)) = crate::uot::parse_socks_udp_packet(&buffer[..read])
                else {
                    continue;
                };
                let _ = client_tx.try_send(peer);
                activity.store(monotonic_secs_udp(), Ordering::Relaxed);
                session.record_upload(payload.len()).await?;
                let (delivered, sent) = client.send_udp_packet(assoc_id, &target, payload).await;
                if sent.is_err() {
                    session.unrecord_upload(payload.len() - delivered.min(payload.len()));
                    if !client.is_alive() {
                        bail!("TUIC connection closed");
                    }
                }
            }
        }
    };

    let tuic_to_udp = {
        let udp = udp.clone();
        let session = session.clone();
        let activity = activity.clone();
        async move {
            let mut peer = None;
            loop {
                tokio::select! {
                    next_peer = client_rx.recv() => {
                        if let Some(next_peer) = next_peer {
                            peer = Some(next_peer);
                        }
                    }
                    packet = receiver.recv() => {
                        let Some(packet) = packet else {
                            return Ok::<(), anyhow::Error>(());
                        };
                        let Ok(response) =
                            crate::uot::encode_socks_udp_packet(&packet.target, &packet.payload)
                        else {
                            continue;
                        };
                        let Some(peer) = peer else { continue };
                        activity.store(monotonic_secs_udp(), Ordering::Relaxed);
                        session.record_download(packet.payload.len()).await?;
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
            let read = control
                .read(&mut buffer)
                .await
                .context("read TUIC SOCKS UDP control connection")?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
        }
    };

    let idle = {
        let activity = activity.clone();
        async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                if monotonic_secs_udp().saturating_sub(activity.load(Ordering::Relaxed)) >= 300 {
                    return Ok::<(), anyhow::Error>(());
                }
            }
        }
    };
    let result = tokio::select! {
        result = udp_to_tuic => result,
        result = tuic_to_udp => result,
        result = control_closed => result,
        result = idle => result,
    };
    // Dissociate failure must not mask the association result.
    if let Err(error) = client.dissociate_udp(assoc_id).await {
        tracing::debug!("TUIC dissociate failed: {error:?}");
    }
    result
}

async fn run_client_datagram_dispatch(
    connection: quinn::Connection,
    inner: std::sync::Weak<TuicClientInner>,
) {
    loop {
        let datagram = match connection.read_datagram().await {
            Ok(datagram) => datagram,
            Err(error) => {
                tracing::debug!("TUIC client datagram receiver stopped: {error:?}");
                return;
            }
        };
        let Some(inner) = inner.upgrade() else {
            return;
        };
        if let Err(error) = handle_client_packet_bytes(&inner, &datagram).await {
            tracing::debug!("invalid TUIC client datagram: {error:?}");
        }
    }
}

async fn run_client_uni_dispatch(
    connection: quinn::Connection,
    inner: std::sync::Weak<TuicClientInner>,
) {
    loop {
        let mut stream = match connection.accept_uni().await {
            Ok(stream) => stream,
            Err(error) => {
                tracing::debug!("TUIC client unidirectional receiver stopped: {error:?}");
                return;
            }
        };
        let Some(inner) = inner.upgrade() else {
            return;
        };
        crate::client_tasks::spawn_client_task(async move {
            let result = async {
                let bytes = tokio::time::timeout(
                    crate::io_util::HANDSHAKE_TIMEOUT,
                    stream.read_to_end(TUIC_MAX_UNI_COMMAND),
                )
                .await
                .context("TUIC unidirectional command timed out")?
                .context("read TUIC unidirectional command")?;
                handle_client_packet_bytes(&inner, &Bytes::from(bytes)).await
            }
            .await;
            if let Err(error) = result {
                tracing::debug!("invalid TUIC client unidirectional command: {error:?}");
            }
        });
    }
}

async fn handle_client_packet_bytes(inner: &TuicClientInner, bytes: &Bytes) -> Result<()> {
    ensure!(bytes.len() >= 2, "TUIC command is too short");
    ensure!(
        bytes[0] == TUIC_VERSION,
        "unsupported TUIC version {}",
        bytes[0]
    );
    match bytes[1] {
        CMD_PACKET => {
            let packet = parse_packet_command(bytes)?;
            let packet = match single_fragment(packet) {
                Ok(packet) => packet,
                Err(packet) => {
                    let mut fragments = inner.udp_fragments.lock().await;
                    push_fragment(&mut fragments, packet)?
                }
            };
            if let Some(packet) = packet {
                let sender = inner
                    .udp_sessions
                    .lock()
                    .await
                    .get(&packet.assoc_id)
                    .cloned();
                if let Some(sender) = sender {
                    let _ = sender.try_send(packet);
                }
            }
            Ok(())
        }
        CMD_HEARTBEAT => Ok(()),
        other => bail!("unexpected TUIC client command type {other}"),
    }
}

async fn handle_tuic_connection(
    connection: quinn::Connection,
    users: Arc<HashMap<[u8; 16], TuicUser>>,
    udp_enabled: bool,
    core: ProxyCore,
) -> Result<()> {
    let peer = connection.remote_address();
    let auth = Arc::new(TuicAuthState::new());
    // Both monitor tasks must end with the connection: they hold
    // the auth state (and thus the CoreSession), so leaking them
    // kept disconnected users counted as online / occupying
    // device slots forever. They select on connection.closed()
    // and are aborted when this handler returns.
    let auth_deadline_handle = {
        // Authentication deadline, consistent with the other
        // server handshakes: a connection that never
        // authenticates (heartbeats alone keep QUIC alive)
        // must not hold its admission permit indefinitely.
        let connection = connection.clone();
        let auth = auth.clone();
        crate::client_tasks::spawn_client_task(async move {
            let timed_out = tokio::select! {
                _ = connection.closed() => false,
                result = tokio::time::timeout(
                    crate::io_util::HANDSHAKE_TIMEOUT,
                    auth.wait_session(),
                ) => result.is_err(),
            };
            if timed_out {
                // Wake every waiter instead of leaving them parked.
                auth.set_error("TUIC authentication timed out".to_string())
                    .await;
                connection.close(VarInt::from_u32(0), b"auth timeout");
            }
        })
    };
    let cancel_handle = {
        // User removed at the panel (quota/expire/ban): close the
        // whole QUIC connection once the authenticated session is
        // cancelled, so no fresh streams/datagrams can be opened
        // on it. (RsNode also restarts the TUIC listener on
        // credential change; this covers the core-only path.)
        let connection = connection.clone();
        let auth = auth.clone();
        crate::client_tasks::spawn_client_task(async move {
            let session = tokio::select! {
                _ = connection.closed() => return,
                session = auth.wait_session() => session,
            };
            if let Ok(session) = session {
                tokio::select! {
                    _ = connection.closed() => {}
                    _ = session.cancelled() => {
                        connection.close(VarInt::from_u32(0), b"session cancelled");
                    }
                }
            }
        })
    };
    let udp_sessions: ServerUdpSessions = Arc::new(Mutex::new(HashMap::new()));
    let udp_fragments: SharedFragments = Arc::new(Mutex::new(HashMap::new()));

    let uni_handle = {
        let connection = connection.clone();
        let auth = auth.clone();
        let udp_sessions = udp_sessions.clone();
        let udp_fragments = udp_fragments.clone();
        let core = core.clone();
        crate::client_tasks::spawn_client_task(async move {
            run_server_uni_loop(
                connection,
                users,
                auth,
                udp_sessions,
                udp_fragments,
                udp_enabled,
                core,
                peer,
            )
            .await
        })
    };

    let datagram_handle = {
        let connection = connection.clone();
        let auth = auth.clone();
        let udp_sessions = udp_sessions.clone();
        let udp_fragments = udp_fragments.clone();
        crate::client_tasks::spawn_client_task(async move {
            run_server_datagram_loop(connection, auth, udp_sessions, udp_fragments, udp_enabled)
                .await
        })
    };

    loop {
        match connection.accept_bi().await {
            Ok((send, recv)) => {
                let Some(stream_permit) = crate::admission::try_acquire_stream() else {
                    tracing::warn!("global stream budget exhausted; dropping TUIC stream");
                    continue;
                };
                let auth = auth.clone();
                crate::client_tasks::spawn_client_task(async move {
                    let _stream_permit = stream_permit;
                    if let Err(error) = handle_server_bi_stream(send, recv, auth).await {
                        tracing::warn!("TUIC TCP relay failed: {error:?}");
                    }
                });
            }
            Err(error) => {
                uni_handle.abort();
                datagram_handle.abort();
                auth_deadline_handle.abort();
                cancel_handle.abort();
                // Drop the CoreSession promptly so the user stops
                // counting as online / occupying a device slot.
                auth.clear().await;
                return Err(error).context("accept TUIC bidirectional stream");
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_server_uni_loop(
    connection: quinn::Connection,
    users: Arc<HashMap<[u8; 16], TuicUser>>,
    auth: Arc<TuicAuthState>,
    udp_sessions: ServerUdpSessions,
    udp_fragments: SharedFragments,
    udp_enabled: bool,
    core: ProxyCore,
    peer: SocketAddr,
) {
    loop {
        let mut stream = match connection.accept_uni().await {
            Ok(stream) => stream,
            Err(error) => {
                tracing::debug!("TUIC server unidirectional receiver stopped: {error:?}");
                return;
            }
        };
        // Uni command streams count against the global stream
        // budget like bidi streams (per-connection cap alone
        // allows 1024 tasks per admitted connection).
        let Some(stream_permit) = crate::admission::try_acquire_stream() else {
            tracing::warn!("global stream budget exhausted; dropping TUIC uni stream");
            let _ = stream.stop(quinn::VarInt::from_u32(0));
            continue;
        };
        let connection = connection.clone();
        let users = users.clone();
        let auth = auth.clone();
        let udp_sessions = udp_sessions.clone();
        let udp_fragments = udp_fragments.clone();
        let core = core.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _stream_permit = stream_permit;
            let result = async {
                // Preface bound: a uni command stream that never
                // finishes must not pin this task.
                let bytes = tokio::time::timeout(
                    crate::io_util::HANDSHAKE_TIMEOUT,
                    stream.read_to_end(TUIC_MAX_UNI_COMMAND),
                )
                .await
                .context("TUIC server unidirectional command timed out")?
                .context("read TUIC server unidirectional command")?;
                handle_server_command_bytes(
                    &connection,
                    &Bytes::from(bytes),
                    &users,
                    &auth,
                    &udp_sessions,
                    &udp_fragments,
                    udp_enabled,
                    &core,
                    peer,
                    TuicUdpRelayMode::Quic,
                )
                .await
            }
            .await;
            if let Err(error) = result {
                tracing::debug!("TUIC server unidirectional command failed: {error:?}");
            }
        });
    }
}

async fn run_server_datagram_loop(
    connection: quinn::Connection,
    auth: Arc<TuicAuthState>,
    udp_sessions: ServerUdpSessions,
    udp_fragments: SharedFragments,
    udp_enabled: bool,
) {
    // Periodic idle/fragment cleanup, as in Hysteria2's datagram
    // dispatch. This loop always runs for the connection, so it
    // also reaps associations created via uni-stream packets.
    let mut cleanup = tokio::time::interval(UDP_FRAGMENT_TIMEOUT);
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let datagram = match tokio::select! {
            _ = cleanup.tick() => {
                cleanup_server_udp_state(&udp_sessions, &udp_fragments).await;
                continue;
            }
            datagram = connection.read_datagram() => datagram,
        } {
            Ok(datagram) => datagram,
            Err(error) => {
                tracing::debug!("TUIC server datagram receiver stopped: {error:?}");
                return;
            }
        };
        if let Err(error) = handle_server_datagram_bytes(
            &connection,
            &datagram,
            &auth,
            &udp_sessions,
            &udp_fragments,
            udp_enabled,
            TuicUdpRelayMode::Native,
        )
        .await
        {
            tracing::debug!("TUIC server datagram command failed: {error:?}");
        }
    }
}

async fn handle_server_datagram_bytes(
    connection: &quinn::Connection,
    bytes: &Bytes,
    auth: &Arc<TuicAuthState>,
    udp_sessions: &ServerUdpSessions,
    udp_fragments: &SharedFragments,
    udp_enabled: bool,
    mode: TuicUdpRelayMode,
) -> Result<()> {
    ensure!(bytes.len() >= 2, "TUIC datagram command is too short");
    ensure!(
        bytes[0] == TUIC_VERSION,
        "unsupported TUIC version {}",
        bytes[0]
    );
    match bytes[1] {
        CMD_PACKET => {
            handle_server_packet_bytes(
                connection,
                bytes,
                auth,
                udp_sessions,
                udp_fragments,
                udp_enabled,
                mode,
            )
            .await
        }
        CMD_HEARTBEAT => Ok(()),
        other => {
            tracing::debug!("ignoring unknown TUIC datagram command type {other}");
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_server_command_bytes(
    connection: &quinn::Connection,
    bytes: &Bytes,
    users: &HashMap<[u8; 16], TuicUser>,
    auth: &Arc<TuicAuthState>,
    udp_sessions: &ServerUdpSessions,
    udp_fragments: &SharedFragments,
    udp_enabled: bool,
    core: &ProxyCore,
    peer: SocketAddr,
    mode: TuicUdpRelayMode,
) -> Result<()> {
    ensure!(bytes.len() >= 2, "TUIC command is too short");
    ensure!(
        bytes[0] == TUIC_VERSION,
        "unsupported TUIC version {}",
        bytes[0]
    );
    match bytes[1] {
        CMD_AUTHENTICATE => {
            if auth.try_session().await.is_some() {
                // Already authenticated: a second authenticate
                // must neither switch the billed user nor kill
                // the established connection.
                return Ok(());
            }
            if let Err(error) =
                authenticate_tuic_connection(connection, &bytes[2..], users, auth, core, peer).await
            {
                auth.set_error(format!("{error:?}")).await;
                connection.close(VarInt::from_u32(0), b"auth failed");
                return Err(error);
            }
            Ok(())
        }
        CMD_PACKET => {
            let _ = parse_packet_command(bytes)?;
            // Bounded: a client that never authenticates must not
            // pin this task (and its buffers) forever.
            match tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, auth.wait_session()).await
            {
                Ok(Ok(_)) => {}
                _ => return Ok(()),
            }
            handle_server_packet_bytes(
                connection,
                bytes,
                auth,
                udp_sessions,
                udp_fragments,
                udp_enabled,
                mode,
            )
            .await
        }
        CMD_DISSOCIATE => {
            ensure!(
                bytes.len() == 4,
                "TUIC dissociate command length is invalid"
            );
            let _assoc_id = u16::from_be_bytes([bytes[2], bytes[3]]);
            match tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, auth.wait_session()).await
            {
                Ok(Ok(_)) => {}
                _ => return Ok(()),
            }
            udp_sessions.lock().await.remove(&_assoc_id);
            Ok(())
        }
        CMD_HEARTBEAT => Ok(()),
        other => {
            // Future clients may add commands; dropping the
            // unknown one keeps the connection usable.
            tracing::debug!("ignoring unknown TUIC command type {other}");
            Ok(())
        }
    }
}

async fn handle_server_packet_bytes(
    connection: &quinn::Connection,
    bytes: &Bytes,
    auth: &Arc<TuicAuthState>,
    udp_sessions: &ServerUdpSessions,
    udp_fragments: &SharedFragments,
    udp_enabled: bool,
    mode: TuicUdpRelayMode,
) -> Result<()> {
    ensure!(udp_enabled, "TUIC UDP is disabled by server config");
    // Drop pre-auth packets instead of waiting for auth: this runs
    // on the connection's single datagram dispatch task, so waiting
    // here head-of-line blocks every association. The uni-stream
    // caller waits for auth (bounded) before calling, so legitimate
    // stream-mode packets still find the session present.
    let Some(session) = auth.try_session().await else {
        tracing::debug!("dropping TUIC UDP packet received before authentication");
        return Ok(());
    };
    ensure!(!session.is_cancelled(), "core session cancelled");
    let packet = parse_packet_command(bytes)?;
    let packet = match single_fragment(packet) {
        Ok(packet) => packet,
        Err(packet) => {
            let mut fragments = udp_fragments.lock().await;
            push_fragment(&mut fragments, packet)?
        }
    };
    let Some(packet) = packet else {
        return Ok(());
    };
    let Some(udp_session) = get_server_udp_session(
        connection,
        udp_sessions,
        packet.assoc_id,
        mode,
        false,
        session.clone(),
    )
    .await?
    else {
        tracing::debug!(
            assoc_id = packet.assoc_id,
            "TUIC UDP session limit reached; dropping packet"
        );
        return Ok(());
    };
    if udp_session
        .outbound
        .try_send((packet.target, packet.payload))
        .is_err()
        && let Some(total) = udp_session.drops.record()
    {
        tracing::debug!(
            assoc_id = packet.assoc_id,
            total,
            "TUIC UDP outbound queue full; dropping packets"
        );
    }
    *udp_session.mode.lock().unwrap_or_else(|e| e.into_inner()) = mode;
    udp_session.touch();
    Ok(())
}

async fn authenticate_tuic_connection(
    connection: &quinn::Connection,
    payload: &[u8],
    users: &HashMap<[u8; 16], TuicUser>,
    auth: &Arc<TuicAuthState>,
    core: &ProxyCore,
    peer: SocketAddr,
) -> Result<()> {
    ensure!(
        payload.len() == 48,
        "TUIC authenticate payload length is invalid"
    );
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&payload[..16]);
    let token = &payload[16..48];
    let user = users.get(&uuid).context("TUIC user is not configured")?;
    let expected = tuic_token(connection, &uuid, &user.password)?;
    ensure!(
        constant_time_eq(token, &expected),
        "TUIC authentication failed"
    );
    let session = core.authenticate_from(&user.uuid, peer).await?;
    // Concurrent second auth loses the race and is ignored; its
    // session drops here, releasing the device slot it took.
    let _ = auth.set_session(session).await;
    Ok(())
}

async fn handle_server_bi_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    auth: Arc<TuicAuthState>,
) -> Result<()> {
    // The whole preface (header, target, auth wait) is bounded: a
    // slow-loris stream or a client that never authenticates must
    // not pin a task indefinitely.
    let (target, session) = tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, async {
        let mut header = [0u8; 2];
        recv.read_exact(&mut header)
            .await
            .context("read TUIC bidirectional command header")?;
        ensure!(
            header[0] == TUIC_VERSION,
            "unsupported TUIC version {}",
            header[0]
        );
        ensure!(
            header[1] == CMD_CONNECT,
            "unexpected TUIC bidirectional command type {}",
            header[1]
        );
        let target = read_tuic_address(&mut recv)
            .await?
            .context("TUIC connect target address is none")?;
        let session = auth.wait_session().await?;
        ensure!(!session.is_cancelled(), "core session cancelled");
        Ok::<_, anyhow::Error>((target, session))
    })
    .await
    .context("TUIC connect preface timed out")??;
    let remote = match crate::server_routing::dial_tcp_routed(&session, &target, &mut recv).await {
        Ok(remote) => remote,
        Err(error) => {
            let _ = send.finish();
            return Err(error)
                .with_context(|| format!("connect TUIC target {}", target_name(&target)));
        }
    };
    let (remote_reader, remote_writer) = tokio::io::split(remote);
    relay_split_counted(recv, send, remote_reader, remote_writer, session, "TUIC").await
}

/// Three-phase get-or-create, mirroring Hysteria2's
/// `get_or_create_server_udp_session`: check under the lock,
/// bind/spawn unlocked (a slow bind must not stall every other
/// association's lookup — the previous form held the sessions
/// lock across `bind_dual_stack().await`), then relock and
/// recheck before inserting. A concurrent creator for the same
/// id wins the insert; the loser's session is dropped, which
/// aborts its response/send tasks via Drop. The cap is
/// rechecked at insert so concurrent creators cannot overshoot
/// it. `Ok(None)` = cap reached; caller drops the packet.
async fn get_or_create_session<S, F, Fut>(
    sessions: &Arc<Mutex<HashMap<u16, Arc<S>>>>,
    assoc_id: u16,
    cap: usize,
    is_dead: fn(&S) -> bool,
    create: F,
) -> Result<Option<Arc<S>>>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Arc<S>>>,
{
    {
        let mut sessions = sessions.lock().await;
        if let Some(session) = sessions.get(&assoc_id).cloned() {
            if !is_dead(&session) {
                return Ok(Some(session));
            }
            sessions.remove(&assoc_id);
        }
        if !udp_session_creation_allowed(sessions.len(), cap) {
            return Ok(None);
        }
    }
    let session = create().await?;
    {
        let mut sessions = sessions.lock().await;
        if let Some(existing) = sessions.get(&assoc_id).cloned() {
            if !is_dead(&existing) {
                return Ok(Some(existing));
            }
            sessions.remove(&assoc_id);
        }
        if !udp_session_creation_allowed(sessions.len(), cap) {
            return Ok(None);
        }
        sessions.insert(assoc_id, session.clone());
    }
    Ok(Some(session))
}

async fn get_server_udp_session(
    connection: &quinn::Connection,
    sessions: &ServerUdpSessions,
    assoc_id: u16,
    mode: TuicUdpRelayMode,
    _bind_ipv6: bool,
    core: CoreSession,
) -> Result<Option<Arc<ServerUdpSession>>> {
    get_or_create_session(
        sessions,
        assoc_id,
        MAX_SERVER_UDP_SESSIONS,
        ServerUdpSession::is_dead,
        || async {
            let socket = Arc::new(crate::server_routing::RoutedUdpSocket::bind_dual_stack().await?);
            let last_seen = Arc::new(StdMutex::new(Instant::now()));
            let session_mode = Arc::new(StdMutex::new(mode));
            let response_mode = session_mode.clone();
            let response_socket = socket.clone();
            let response_connection = connection.clone();
            let response_core = core.clone();
            let response_last_seen = last_seen.clone();
            let response_handle = crate::client_tasks::spawn_client_task(async move {
                if let Err(error) = run_server_udp_responses(
                    response_connection,
                    assoc_id,
                    response_socket,
                    response_mode,
                    response_core,
                    response_last_seen,
                )
                .await
                {
                    tracing::warn!("TUIC UDP response loop failed: {error:?}");
                }
            });
            let (outbound, mut outbound_rx) =
                mpsc::channel::<(ProxyTarget, Bytes)>(UDP_OUTBOUND_QUEUE);
            let send_socket = socket.clone();
            let send_core = core.clone();
            let send_handle = crate::client_tasks::spawn_client_task(async move {
                while let Some((target, payload)) = outbound_rx.recv().await {
                    if let Err(error) = send_socket
                        .send_routed_counted(&send_core, &target, &payload)
                        .await
                    {
                        tracing::debug!(
                            ?error,
                            assoc_id,
                            target = %target_name(&target),
                            "send TUIC UDP payload failed"
                        );
                    }
                }
            });
            Ok(Arc::new(ServerUdpSession {
                mode: session_mode,
                last_seen,
                drops: crate::io_util::DropCounter::new(),
                outbound,
                response_handle: StdMutex::new(response_handle),
                send_handle: StdMutex::new(send_handle),
            }))
        },
    )
    .await
}

async fn run_server_udp_responses(
    connection: quinn::Connection,
    assoc_id: u16,
    socket: Arc<crate::server_routing::RoutedUdpSocket>,
    mode: Arc<StdMutex<TuicUdpRelayMode>>,
    core: CoreSession,
    last_seen: Arc<StdMutex<Instant>>,
) -> Result<()> {
    let mut packet_id = 1u16;
    loop {
        let (source, payload) = tokio::select! {
            _ = core.cancelled() => return Ok(()),
            result = socket.recv() => {
                result.context("receive TUIC UDP response")?
            }
        };
        *last_seen.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
        core.record_download(payload.len()).await?;
        let current_mode = *mode.lock().unwrap_or_else(|e| e.into_inner());
        let (delivered, sent) = send_packet_commands_counted(
            &connection,
            current_mode,
            assoc_id,
            packet_id,
            &source,
            &payload,
        )
        .await;
        if let Err(error) = sent {
            // Charged before sending (quota/limiter gate); a
            // failed send must not bill the undelivered
            // remainder (fragments already sent stay billed).
            // A transient send failure (queue full) drops only
            // this packet — it must not kill the association and
            // change the NAT mapping. A closed connection ends
            // the loop.
            core.unrecord_download(payload.len() - delivered.min(payload.len()));
            if connection.close_reason().is_some() {
                return Ok(());
            }
            tracing::debug!(assoc_id, "TUIC UDP response send failed: {error:?}");
        }
        packet_id = packet_id.wrapping_add(1);
    }
}

/// Reap idle UDP associations and stale fragment buffers.
/// Dropping a session aborts its response/send tasks via Drop.
async fn cleanup_server_udp_state(sessions: &ServerUdpSessions, fragments: &SharedFragments) {
    let now = Instant::now();
    fragments.lock().await.retain(|_, buffer| {
        now.saturating_duration_since(buffer.created_at) <= UDP_FRAGMENT_TIMEOUT
    });
    let expired = {
        let mut guard = sessions.lock().await;
        let ids = guard
            .iter()
            .filter_map(|(id, session)| {
                let last_seen = *session.last_seen.lock().unwrap_or_else(|e| e.into_inner());
                (now.saturating_duration_since(last_seen) >= UDP_SESSION_IDLE_TIMEOUT)
                    .then_some(*id)
            })
            .collect::<Vec<_>>();
        ids.into_iter()
            .filter_map(|id| guard.remove(&id))
            .collect::<Vec<_>>()
    };
    drop(expired);
}

/// Sends one UDP packet, possibly fragmented. Reports payload
/// bytes in fragments that were fully handed to the transport
/// before any failure, so billing refunds exactly the
/// undelivered remainder (previously a fragment prefix success
/// still refunded the whole packet).
async fn send_packet_commands_counted(
    connection: &quinn::Connection,
    mode: TuicUdpRelayMode,
    assoc_id: u16,
    packet_id: u16,
    target: &ProxyTarget,
    payload: &[u8],
) -> (usize, Result<()>) {
    let max_frame_len = match mode {
        TuicUdpRelayMode::Native => match connection.max_datagram_size() {
            Some(size) => size,
            None => {
                return (
                    0,
                    Err(anyhow::anyhow!(
                        "TUIC native UDP datagram size is not available"
                    )),
                );
            }
        },
        TuicUdpRelayMode::Quic => usize::MAX,
    };
    let frames = match encode_packet_fragments(assoc_id, packet_id, target, payload, max_frame_len)
    {
        Ok(frames) => frames,
        Err(error) => return (0, Err(error)),
    };
    let mut delivered = 0usize;
    for (frame, fragment_payload) in frames {
        let header = frame.len() - fragment_payload;
        let result = match mode {
            TuicUdpRelayMode::Native => connection
                .send_datagram_wait(Bytes::from(frame))
                .await
                .context("send TUIC native UDP datagram"),
            TuicUdpRelayMode::Quic => {
                let mut stream = match connection.open_uni().await {
                    Ok(stream) => stream,
                    Err(error) => {
                        return (
                            delivered,
                            Err(error).context("open TUIC UDP unidirectional stream"),
                        );
                    }
                };
                let mut written = 0usize;
                let mut write_result = Ok(());
                while written < frame.len() {
                    match stream.write(&frame[written..]).await {
                        Ok(0) => {
                            write_result =
                                Err(anyhow::anyhow!("write TUIC UDP stream returned zero"));
                            break;
                        }
                        Ok(n) => written += n.min(frame.len() - written),
                        Err(error) => {
                            write_result = Err(error).context("write TUIC UDP stream command");
                            break;
                        }
                    }
                }
                if write_result.is_err() {
                    delivered += written.saturating_sub(header).min(fragment_payload);
                    return (delivered, write_result);
                }
                stream.finish().context("finish TUIC UDP stream command")
            }
        };
        if let Err(error) = result {
            return (delivered, Err(error));
        }
        delivered += fragment_payload;
    }
    (delivered, Ok(()))
}

fn encode_packet_fragments(
    assoc_id: u16,
    packet_id: u16,
    target: &ProxyTarget,
    payload: &[u8],
    max_frame_len: usize,
) -> Result<Vec<(Vec<u8>, usize)>> {
    // Each frame carries its payload length for delivered-byte
    // accounting in send_packet_commands_counted.
    let address = encode_tuic_address(Some(target))?;
    let none_address = encode_tuic_address(None)?;
    let first_capacity = max_packet_payload_len(max_frame_len, address.len())?;
    if payload.len() <= first_capacity {
        return Ok(vec![(
            encode_packet_command(assoc_id, packet_id, 1, 0, Some(target), payload)?,
            payload.len(),
        )]);
    }
    let next_capacity = max_packet_payload_len(max_frame_len, none_address.len())?;
    let rest = payload.len() - first_capacity;
    let total = 1 + rest.div_ceil(next_capacity);
    ensure!(
        total <= u8::MAX as usize,
        "TUIC UDP packet needs too many fragments"
    );
    let mut frames = Vec::with_capacity(total);
    let mut offset = 0usize;
    let first = &payload[..first_capacity];
    frames.push((
        encode_packet_command(assoc_id, packet_id, total as u8, 0, Some(target), first)?,
        first.len(),
    ));
    offset += first.len();
    for frag_id in 1..total {
        let take = next_capacity.min(payload.len() - offset);
        frames.push((
            encode_packet_command(
                assoc_id,
                packet_id,
                total as u8,
                frag_id as u8,
                None,
                &payload[offset..offset + take],
            )?,
            take,
        ));
        offset += take;
    }
    Ok(frames)
}

fn max_packet_payload_len(max_frame_len: usize, address_len: usize) -> Result<usize> {
    let header_len = PACKET_COMMAND_FIXED_LEN + address_len;
    ensure!(
        header_len < max_frame_len,
        "TUIC packet command header exceeds peer datagram limit"
    );
    Ok((max_frame_len - header_len).min(u16::MAX as usize))
}

fn encode_packet_command(
    assoc_id: u16,
    packet_id: u16,
    frag_total: u8,
    frag_id: u8,
    target: Option<&ProxyTarget>,
    payload: &[u8],
) -> Result<Vec<u8>> {
    ensure!(
        payload.len() <= u16::MAX as usize,
        "TUIC packet fragment payload too large"
    );
    let address = encode_tuic_address(target)?;
    let mut bytes = Vec::with_capacity(PACKET_COMMAND_FIXED_LEN + address.len() + payload.len());
    bytes.push(TUIC_VERSION);
    bytes.push(CMD_PACKET);
    bytes.extend_from_slice(&assoc_id.to_be_bytes());
    bytes.extend_from_slice(&packet_id.to_be_bytes());
    bytes.push(frag_total);
    bytes.push(frag_id);
    bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&address);
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

fn parse_packet_command(bytes: &Bytes) -> Result<TuicPacketCommand> {
    ensure!(
        bytes.len() >= PACKET_COMMAND_FIXED_LEN,
        "TUIC packet command is too short"
    );
    ensure!(
        bytes[0] == TUIC_VERSION,
        "unsupported TUIC version {}",
        bytes[0]
    );
    ensure!(bytes[1] == CMD_PACKET, "TUIC command is not Packet");
    let assoc_id = u16::from_be_bytes([bytes[2], bytes[3]]);
    let packet_id = u16::from_be_bytes([bytes[4], bytes[5]]);
    let frag_total = bytes[6];
    let frag_id = bytes[7];
    let size = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    ensure!(frag_total > 0, "TUIC packet frag_total is zero");
    ensure!(
        frag_id < frag_total,
        "TUIC packet frag_id {} >= frag_total {}",
        frag_id,
        frag_total
    );
    let (target, address_len) = parse_tuic_address(&bytes[10..])?;
    let payload_offset = 10 + address_len;
    ensure!(
        bytes.len() >= payload_offset + size,
        "TUIC packet payload is shorter than SIZE"
    );
    ensure!(
        bytes.len() == payload_offset + size,
        "TUIC packet has trailing bytes after payload"
    );
    if frag_total == 1 || frag_id == 0 {
        ensure!(
            target.is_some(),
            "TUIC first packet fragment address is none"
        );
    } else {
        ensure!(
            target.is_none(),
            "TUIC non-first packet fragment address is not none"
        );
    }
    Ok(TuicPacketCommand {
        assoc_id,
        packet_id,
        frag_total,
        frag_id,
        target,
        payload: bytes.slice(payload_offset..payload_offset + size),
    })
}

/// Single-fragment packets (the overwhelming majority) skip
/// the fragments-map lock entirely. `Err(packet)` hands a
/// multi-fragment packet back for the locked path; validation
/// errors are indistinguishable from the locked path's.
fn single_fragment(
    packet: TuicPacketCommand,
) -> std::result::Result<Option<TuicPacket>, TuicPacketCommand> {
    if packet.frag_total != 1 {
        return Err(packet);
    }
    // Validation mirrors push_fragment; on failure fall through
    // to the locked path, which raises the same error.
    if packet.frag_id >= packet.frag_total
        || packet.payload.len() > MAX_UDP_PAYLOAD
        || packet.target.is_none()
    {
        return Err(packet);
    }
    Ok(Some(TuicPacket {
        assoc_id: packet.assoc_id,
        target: packet.target.expect("checked above"),
        payload: packet.payload,
    }))
}

fn push_fragment(
    fragments: &mut HashMap<(u16, u16), TuicFragmentBuffer>,
    packet: TuicPacketCommand,
) -> Result<Option<TuicPacket>> {
    ensure!(
        packet.frag_total > 0 && packet.frag_id < packet.frag_total,
        "invalid TUIC fragment index"
    );
    ensure!(
        packet.payload.len() <= MAX_UDP_PAYLOAD,
        "TUIC UDP payload too large"
    );
    if packet.frag_total == 1 {
        return Ok(Some(TuicPacket {
            assoc_id: packet.assoc_id,
            target: packet.target.context("TUIC single packet has no address")?,
            payload: packet.payload,
        }));
    }
    let now = Instant::now();
    fragments.retain(|_, buffer| {
        now.saturating_duration_since(buffer.created_at) <= UDP_FRAGMENT_TIMEOUT
    });
    ensure!(
        fragments.len() < MAX_PENDING_PACKETS
            || fragments.contains_key(&(packet.assoc_id, packet.packet_id)),
        "TUIC fragment map exceeded"
    );
    let key = (packet.assoc_id, packet.packet_id);
    let buffer = fragments.entry(key).or_insert_with(|| TuicFragmentBuffer {
        target: None,
        created_at: now,
        fragments: FragmentPayload::new(packet.frag_total),
    });
    ensure!(
        buffer.fragments.count() == packet.frag_total as usize,
        "TUIC packet fragment count changed"
    );
    if packet.frag_id == 0 {
        // A duplicate frag_id=0 must not rewrite the target of a
        // packet already being reassembled.
        if let Some(existing) = &buffer.target {
            ensure!(
                packet.target.as_ref() == Some(existing),
                "TUIC fragment target changed"
            );
        } else {
            buffer.target = packet.target;
        }
    }
    let Some(payload) = buffer
        .fragments
        .insert(packet.frag_id, packet.payload.to_vec())?
    else {
        return Ok(None);
    };
    let target = buffer
        .target
        .clone()
        .context("TUIC fragmented packet has no address")?;
    fragments.remove(&key);
    Ok(Some(TuicPacket {
        assoc_id: key.0,
        target,
        payload: Bytes::from(payload),
    }))
}

async fn write_command<W>(writer: &mut W, command: u8, payload: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(&[TUIC_VERSION, command]).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

fn encode_tuic_address(target: Option<&ProxyTarget>) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    match target {
        None => bytes.push(ADDR_NONE),
        Some(ProxyTarget::Ip(addr)) => match addr.ip() {
            IpAddr::V4(ip) => {
                bytes.push(ADDR_IPV4);
                bytes.extend_from_slice(&ip.octets());
                bytes.extend_from_slice(&addr.port().to_be_bytes());
            }
            IpAddr::V6(ip) => {
                bytes.push(ADDR_IPV6);
                bytes.extend_from_slice(&ip.octets());
                bytes.extend_from_slice(&addr.port().to_be_bytes());
            }
        },
        Some(ProxyTarget::Domain(host, port)) => {
            ensure!(
                host.len() <= u8::MAX as usize,
                "TUIC domain address too long"
            );
            bytes.push(ADDR_DOMAIN);
            bytes.push(host.len() as u8);
            bytes.extend_from_slice(host.as_bytes());
            bytes.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(bytes)
}

async fn read_tuic_address<R>(reader: &mut R) -> Result<Option<ProxyTarget>>
where
    R: AsyncRead + Unpin,
{
    let mut kind = [0u8; 1];
    reader
        .read_exact(&mut kind)
        .await
        .context("read TUIC address type")?;
    match kind[0] {
        ADDR_NONE => Ok(None),
        ADDR_DOMAIN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            let mut host = vec![0u8; len[0] as usize];
            reader.read_exact(&mut host).await?;
            let mut port = [0u8; 2];
            reader.read_exact(&mut port).await?;
            Ok(Some(ProxyTarget::Domain(
                String::from_utf8(host).context("decode TUIC domain address")?,
                u16::from_be_bytes(port),
            )))
        }
        ADDR_IPV4 => {
            let mut addr = [0u8; 6];
            reader.read_exact(&mut addr).await?;
            Ok(Some(ProxyTarget::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3])),
                u16::from_be_bytes([addr[4], addr[5]]),
            ))))
        }
        ADDR_IPV6 => {
            let mut addr = [0u8; 18];
            reader.read_exact(&mut addr).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&addr[..16]);
            Ok(Some(ProxyTarget::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                u16::from_be_bytes([addr[16], addr[17]]),
            ))))
        }
        other => bail!("unsupported TUIC address type {other}"),
    }
}

fn parse_tuic_address(bytes: &[u8]) -> Result<(Option<ProxyTarget>, usize)> {
    ensure!(!bytes.is_empty(), "TUIC address is empty");
    match bytes[0] {
        ADDR_NONE => Ok((None, 1)),
        ADDR_DOMAIN => {
            ensure!(bytes.len() >= 2, "TUIC domain address missing length");
            let len = bytes[1] as usize;
            let port_offset = 2 + len;
            ensure!(
                bytes.len() >= port_offset + 2,
                "TUIC domain address missing port"
            );
            ensure!(len > 0, "TUIC domain address is empty");
            let port = u16::from_be_bytes([bytes[port_offset], bytes[port_offset + 1]]);
            ensure!(port != 0, "TUIC target port is zero");
            Ok((
                Some(ProxyTarget::Domain(
                    String::from_utf8(bytes[2..port_offset].to_vec())
                        .context("decode TUIC domain address")?,
                    port,
                )),
                port_offset + 2,
            ))
        }
        ADDR_IPV4 => {
            ensure!(bytes.len() >= 7, "TUIC IPv4 address is too short");
            Ok((
                Some(ProxyTarget::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(bytes[1], bytes[2], bytes[3], bytes[4])),
                    u16::from_be_bytes([bytes[5], bytes[6]]),
                ))),
                7,
            ))
        }
        ADDR_IPV6 => {
            ensure!(bytes.len() >= 19, "TUIC IPv6 address is too short");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[1..17]);
            Ok((
                Some(ProxyTarget::Ip(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(octets)),
                    u16::from_be_bytes([bytes[17], bytes[18]]),
                ))),
                19,
            ))
        }
        other => bail!("unsupported TUIC address type {other}"),
    }
}

fn tuic_token(connection: &quinn::Connection, uuid: &[u8; 16], password: &str) -> Result<[u8; 32]> {
    let mut token = [0u8; 32];
    connection
        .export_keying_material(&mut token, uuid, password.as_bytes())
        .map_err(|_| anyhow!("export TUIC token keying material"))?;
    Ok(token)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (left, right) in left.iter().zip(right) {
        diff |= left ^ right;
    }
    diff == 0
}

fn tuic_users(config: &TuicServerConfig) -> Result<Vec<TuicUser>> {
    let mut users = Vec::new();
    if !config.uuid.trim().is_empty() || !config.password.trim().is_empty() {
        let uuid = config.uuid.trim();
        let password = config.password.as_str();
        ensure!(
            !uuid.is_empty(),
            "TUIC server uuid is required when password is set"
        );
        ensure!(
            !password.trim().is_empty(),
            "TUIC server password is required when uuid is set"
        );
        parse_uuid(uuid)?;
        users.push(TuicUser {
            uuid: uuid.to_string(),
            password: password.to_string(),
        });
    }
    for user in &config.users {
        users.push(parse_tuic_user(user)?);
    }
    ensure!(!users.is_empty(), "TUIC server needs at least one user");
    Ok(users)
}

fn tuic_user_map(config: &TuicServerConfig) -> Result<HashMap<[u8; 16], TuicUser>> {
    let mut map = HashMap::new();
    for user in tuic_users(config)? {
        let uuid = parse_uuid(&user.uuid)?;
        ensure!(map.insert(uuid, user).is_none(), "duplicate TUIC user UUID");
    }
    Ok(map)
}

async fn resolve_host_addr(host: &str, port: u16) -> Result<SocketAddr> {
    crate::io_util::lookup_host_timeout(host, port)
        .await
        .with_context(|| format!("resolve TUIC peer {host}:{port}"))?
        .into_iter()
        .next()
        .with_context(|| format!("TUIC peer resolved to no addresses: {host}:{port}"))
}

fn build_client_endpoint(config: &TuicClientConfig, bind_ipv6: bool) -> Result<Endpoint> {
    let mut tls = Arc::unwrap_or_clone(tls::client_config_with_custom_root_material_options(
        config.insecure,
        &config.ca_cert_paths,
        &config.ca_certificates,
        config.disable_system_roots,
        &config.pinned_cert_sha256,
    )?);
    tls.alpn_protocols = alpn_protocols(&config.alpn_protocols);
    let quic_tls =
        QuicClientConfig::try_from(Arc::new(tls)).context("build TUIC QUIC TLS client config")?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_tls));
    client_config.transport_config(Arc::new(tuic_transport_config(&config.congestion_control)?));
    let bind_addr = if bind_ipv6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let socket = socket_protect::bind_tunnel_udp_std(bind_addr)?;
    let mut endpoint = Endpoint::new(
        quic::server_endpoint_config(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .context("bind TUIC UDP endpoint")?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}

fn build_server_endpoint(config: &TuicServerConfig) -> Result<Endpoint> {
    let crypto = quic::server_crypto(
        tls::present_path(&config.cert_path),
        tls::present_path(&config.key_path),
        &config.certificates,
        config.key.as_deref(),
        "TUIC server TLS",
        server_alpn_protocols(),
        &config.ech,
    )?;
    let mut server_config = quinn::ServerConfig::with_crypto(crypto);
    server_config.transport_config(Arc::new(tuic_transport_config(&config.congestion_control)?));
    let socket = socket_protect::bind_tunnel_udp_std(config.listen)?;
    Endpoint::new(
        quic::server_endpoint_config(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .context("bind TUIC server endpoint")
}

fn tuic_transport_config(congestion_control: &str) -> Result<quinn::TransportConfig> {
    let mut transport_config = quic::transport_config_with_idle_timeout(
        DEFAULT_QUIC_IDLE_TIMEOUT,
        "build TUIC idle timeout",
    )?;
    transport_config
        .stream_receive_window(VarInt::from_u32(TUIC_STREAM_RECEIVE_WINDOW))
        .receive_window(VarInt::from_u32(TUIC_CONN_RECEIVE_WINDOW))
        .send_window(u64::from(TUIC_CONN_RECEIVE_WINDOW))
        .max_concurrent_bidi_streams(VarInt::from_u32(TUIC_MAX_INCOMING_STREAMS))
        .max_concurrent_uni_streams(VarInt::from_u32(TUIC_MAX_INCOMING_STREAMS))
        .datagram_receive_buffer_size(Some(TUIC_DATAGRAM_BUFFER_SIZE))
        .datagram_send_buffer_size(TUIC_DATAGRAM_BUFFER_SIZE);
    quic::apply_congestion_controller(
        &mut transport_config,
        congestion_control,
        QuicCongestion::Cubic,
        quic::BBR_CUBIC_RENO_CONGESTION_CONTROLS,
        "TUIC",
        "congestion_control",
    )?;
    Ok(transport_config)
}

/// Server ALPN: h3 only, matching sing-box (same Shadowrocket
/// alpn="h2" trap as Hysteria2 — auth ok, then no streams).
/// Panel/configured values are ignored server-side on both the
/// rustls and BoringSSL/ECH paths (`quic::server_crypto`).
fn server_alpn_protocols() -> Vec<Vec<u8>> {
    vec![TUIC_H3_ALPN.to_vec()]
}

/// Client ALPN offering: h3 first, plus any configured values
/// for servers that expect a custom TUIC ALPN.
fn alpn_protocols(values: &[String]) -> Vec<Vec<u8>> {
    let values = values
        .iter()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(|value| value.as_bytes().to_vec())
        .collect::<Vec<_>>();
    let mut alpn = vec![TUIC_H3_ALPN.to_vec(), b"h2".to_vec(), b"http/1.1".to_vec()];
    for value in values {
        if !alpn.contains(&value) {
            alpn.push(value);
        }
    }
    alpn
}

fn heartbeat_interval(seconds: u64) -> Option<Duration> {
    if seconds == 0 {
        None
    } else {
        Some(Duration::from_secs(seconds))
    }
}

async fn run_tuic_heartbeat(connection: quinn::Connection, heartbeat_interval: Duration) {
    let mut ticker = tokio::time::interval(heartbeat_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if let Err(error) = connection
            .send_datagram_wait(Bytes::from_static(&[TUIC_VERSION, CMD_HEARTBEAT]))
            .await
        {
            tracing::debug!("TUIC heartbeat stopped: {error:?}");
            return;
        }
    }
}

#[cfg(test)]
mod tests;
