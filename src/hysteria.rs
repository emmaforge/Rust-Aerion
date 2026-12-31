//! Hysteria v1 server (panel protocol `hysteria` with version != 2,
//! as xbnode builds it for sing-box: users with `auth_str` = UUID,
//! `up_mbps`/`down_mbps`, optional xplus obfs password string).
//!
//! Wire protocol per the official v1 specification
//! (v1.hysteria.network/docs/protocol, protocol version 0x03):
//! QUIC + datagrams, a control stream carrying client/server hello
//! (bandwidth negotiation + auth data), per-request data streams
//! for TCP and UDP-session setup, and UDP messages over datagrams
//! with fragmentation. The `xplus` obfuscation layer
//! (`[16-byte salt][payload XOR SHA-256(key+salt)]`) is supported.
//!
//! Congestion control is BBR via quinn: the negotiated bandwidth
//! values are advertised exactly as the spec requires, but Brutal
//! CC is not implemented (same stance as Hysteria2 `cc_rx`), and
//! the panel upload limit is enforced through the core session
//! limiter. Auth, billing, cutoff and routing integrate with
//! [`ProxyCore`] / [`crate::server_routing`] like every other
//! protocol server here.

use std::net::Ipv4Addr;

use crate::core::{CoreSession, CoreUserLimits, ProxyCore, relay_split_counted};
use crate::protocol::{ProxyTarget, target_name};
use crate::quic::{self, QuicCongestion};
use crate::tls;
use crate::udp_fragments::{FragmentPayload, MAX_PENDING_PACKETS, MAX_UDP_PAYLOAD};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, UdpPoller, VarInt};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context as TaskContext, Poll, ready};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

const PROTOCOL_VERSION: u8 = 0x03;
const REQUEST_TCP: u8 = 0x00;
const REQUEST_UDP: u8 = 0x01;
const MAX_AUTH_LEN: usize = 4096;
const MAX_HOST_LEN: usize = 2048;
const MAX_MESSAGE_LEN: usize = 4096;
const XPLUS_SALT_LEN: usize = 16;
const UDP_FRAGMENT_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct HysteriaServerConfig {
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
    /// xplus obfuscation password (sing-box `obfs` string field).
    pub obfs_password: Option<String>,
    /// Client upload limit in Mbps (panel `up_mbps`); advertised as
    /// the server receive rate and enforced by the core limiter.
    pub upload_bandwidth: Option<u64>,
    /// Client download limit in Mbps (panel `down_mbps`); advertised
    /// as the server send rate.
    pub download_bandwidth: Option<u64>,
    pub udp: bool,
    pub auth_timeout: Duration,
}

/// Bounded per-session outbound queue; see the Hysteria2
/// `UDP_OUTBOUND_QUEUE` rationale. This replaces the previous
/// unbounded spawn-per-datagram: a fast sender could otherwise
/// create tasks (and queued payloads) without limit behind one
/// slow target. Queue-full drops are never billed.
const UDP_OUTBOUND_QUEUE: usize = 128;
/// Explicit per-connection UDP session cap (was only implied by
/// the bidi-stream limit).
const MAX_UDP_SESSIONS: usize = 1024;

impl std::fmt::Debug for HysteriaServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HysteriaServerConfig")
            .field("listen", &self.listen)
            .field("password", &"<redacted>")
            .field("users", &self.users.len())
            .field(
                "obfs_password",
                &self.obfs_password.as_ref().map(|_| "<redacted>"),
            )
            .field("udp", &self.udp)
            .finish_non_exhaustive()
    }
}

struct UdpSession {
    last_seen: Arc<StdMutex<Instant>>,
    drops: crate::io_util::DropCounter,
    outbound: mpsc::Sender<(ProxyTarget, Vec<u8>)>,
    response_handle: StdMutex<JoinHandle<()>>,
    send_handle: StdMutex<JoinHandle<()>>,
    /// When this session was created by self-healing a dead
    /// predecessor (`None` for a fresh REQUEST_UDP session).
    /// Bounds heal rate: a session that dies immediately after
    /// every heal must not turn each datagram into a socket
    /// bind + task pair.
    healed_at: Option<Instant>,
    /// True while the REQUEST_UDP control stream that created
    /// this session is open. Idle cleanup must not reap such a
    /// session: the client has no way to learn it died and its
    /// datagrams would blackhole until it reopens the session.
    /// Stream close removes the session explicitly.
    control_open: std::sync::atomic::AtomicBool,
}

/// Minimum interval between self-heals of one UDP session id.
const UDP_SESSION_HEAL_INTERVAL: Duration = Duration::from_secs(1);

impl UdpSession {
    /// See TUIC's `ServerUdpSession::is_dead`: a session whose
    /// response/send task ended must be recreated on the next
    /// datagram, not blackholed until the idle reaper — uplink
    /// touches would keep it alive indefinitely. Poison-tolerant:
    /// a panicked task must not wedge the check itself.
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

    /// Whether a dead session may be healed now (rate limit
    /// above). A fresh session's first death heals immediately.
    fn heal_allowed(&self, now: Instant) -> bool {
        self.healed_at.is_none_or(|healed_at| {
            now.saturating_duration_since(healed_at) >= UDP_SESSION_HEAL_INTERVAL
        })
    }
}

impl Drop for UdpSession {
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

/// Bind a UDP session socket and spawn its response/send task
/// pair. Shared by REQUEST_UDP setup and dead-session
/// self-healing, so a healed session is identical in shape to
/// a fresh one (same session id, new socket).
async fn create_udp_session(
    session_id: u32,
    connection: &quinn::Connection,
    session: &CoreSession,
    healed_at: Option<Instant>,
) -> Result<Arc<UdpSession>> {
    let socket = Arc::new(
        crate::server_routing::RoutedUdpSocket::bind_dual_stack()
            .await
            .context("bind Hysteria UDP session socket")?,
    );
    let last_seen = Arc::new(StdMutex::new(Instant::now()));
    let response_handle = {
        let socket = socket.clone();
        let connection = connection.clone();
        let session = session.clone();
        let last_seen = last_seen.clone();
        crate::client_tasks::spawn_client_task(async move {
            if let Err(error) =
                relay_udp_responses(session_id, socket, connection, session, last_seen).await
            {
                tracing::debug!(?error, session_id, "Hysteria UDP response relay ended");
            }
        })
    };
    let (outbound, mut outbound_rx) = mpsc::channel::<(ProxyTarget, Vec<u8>)>(UDP_OUTBOUND_QUEUE);
    let send_handle = {
        let socket = socket.clone();
        let session = session.clone();
        let last_seen = last_seen.clone();
        crate::client_tasks::spawn_client_task(async move {
            while let Some((target, payload)) = outbound_rx.recv().await {
                if let Err(error) = socket
                    .send_routed_counted(&session, &target, &payload)
                    .await
                {
                    tracing::debug!(
                        ?error,
                        session_id,
                        target = %target_name(&target),
                        "send Hysteria UDP payload failed"
                    );
                }
                *last_seen.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
            }
        })
    };
    Ok(Arc::new(UdpSession {
        last_seen,
        drops: crate::io_util::DropCounter::new(),
        outbound,
        response_handle: StdMutex::new(response_handle),
        send_handle: StdMutex::new(send_handle),
        healed_at,
        control_open: std::sync::atomic::AtomicBool::new(true),
    }))
}

/// Look up the session a datagram belongs to, self-healing it
/// in place (same id) if its tasks died. Only existing entries
/// heal: a miss (unknown or already-closed id) returns `None`
/// and the datagram drops, exactly as before — a closed
/// session must not be revived by stray datagrams. The create
/// closure runs only when a heal is actually needed and
/// allowed, and the replacement is installed only if the dead
/// entry is still the table's entry for the id (it may have
/// been removed by stream close / idle cleanup while the new
/// socket bound; then the healed session is dropped and the
/// datagram with it).
async fn get_or_heal_udp_session<F, Fut>(
    sessions: &UdpSessions,
    session_id: u32,
    create: F,
) -> Option<Arc<UdpSession>>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Arc<UdpSession>>>,
{
    let existing = sessions.lock().await.get(&session_id).cloned()?;
    if !existing.is_dead() {
        return Some(existing);
    }
    if !existing.heal_allowed(Instant::now()) {
        return None;
    }
    let healed = match create().await {
        Ok(healed) => healed,
        Err(error) => {
            tracing::debug!(?error, session_id, "Hysteria UDP session heal failed");
            return None;
        }
    };
    let mut guard = sessions.lock().await;
    match guard.get(&session_id) {
        Some(current) if Arc::ptr_eq(current, &existing) => {
            guard.insert(session_id, healed.clone());
            Some(healed)
        }
        // Removed while healing (closed id): do not revive.
        // Replaced meanwhile: use the replacement if it lives.
        Some(current) if !current.is_dead() => Some(current.clone()),
        _ => None,
    }
}

type UdpSessions = Arc<Mutex<HashMap<u32, Arc<UdpSession>>>>;

struct FragmentBuffer {
    host: String,
    port: u16,
    created_at: Instant,
    fragments: FragmentPayload,
}

type UdpFragments = Arc<Mutex<HashMap<(u32, u16), FragmentBuffer>>>;

#[derive(Debug, Clone, PartialEq, Eq)]
struct UdpMessage {
    session_id: u32,
    host: String,
    port: u16,
    msg_id: u16,
    frag_id: u8,
    frag_count: u8,
    payload: Vec<u8>,
}

pub async fn run_hysteria_server(config: HysteriaServerConfig) -> Result<()> {
    ensure!(
        !config.password.is_empty() || config.users.iter().any(|user| !user.is_empty()),
        "Hysteria server requires at least one user credential"
    );
    let limits = CoreUserLimits {
        upload_limit_bps: config
            .upload_bandwidth
            .filter(|mbps| *mbps > 0)
            .map(|mbps| mbps.saturating_mul(125_000)),
        download_limit_bps: config
            .download_bandwidth
            .filter(|mbps| *mbps > 0)
            .map(|mbps| mbps.saturating_mul(125_000)),
        ..CoreUserLimits::default()
    };
    // User id is the credential itself (panel auth_str = UUID),
    // never "default", so standalone billing attributes correctly.
    let mut credentials: Vec<String> = Vec::new();
    if !config.password.is_empty() {
        credentials.push(config.password.clone());
    }
    for user in &config.users {
        if !user.is_empty() && !credentials.contains(user) {
            credentials.push(user.clone());
        }
    }
    let core = ProxyCore::new(
        credentials
            .iter()
            .map(|credential| {
                let mut user = crate::core::CoreUser::password(
                    crate::core::credential_user_id(credential),
                    credential.clone(),
                );
                user.upload_limit_bps = limits.upload_limit_bps;
                user.download_limit_bps = limits.download_limit_bps;
                user
            })
            .collect(),
    )?;
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_hysteria_server_with_core(config, core).await
}

pub async fn run_hysteria_server_with_core(
    config: HysteriaServerConfig,
    core: ProxyCore,
) -> Result<()> {
    let socket = std::net::UdpSocket::bind(config.listen)
        .with_context(|| format!("bind Hysteria server UDP socket on {}", config.listen))?;
    socket
        .set_nonblocking(true)
        .context("set Hysteria server UDP socket nonblocking")?;
    run_hysteria_server_socket_with_core(socket, config, core).await
}

pub async fn run_hysteria_server_socket_with_core(
    socket: std::net::UdpSocket,
    config: HysteriaServerConfig,
    core: ProxyCore,
) -> Result<()> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    let endpoint = build_server_endpoint(socket, &config)?;
    tracing::info!("Hysteria server listening on {}", endpoint.local_addr()?);
    let config = Arc::new(config);
    while let Some(incoming) = endpoint.accept().await {
        let Some(admission) = crate::admission::try_admit(incoming.remote_address()) else {
            incoming.refuse();
            continue;
        };
        let config = config.clone();
        let core = core.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _admission = admission;
            let peer = incoming.remote_address();
            let started = std::time::Instant::now();
            match tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, incoming).await {
                Ok(Ok(connection)) => {
                    if let Err(error) = handle_connection(connection, config, core).await {
                        crate::gated_warn!("Hysteria connection failed: {error:?}");
                    }
                }
                Ok(Err(error)) => tracing::warn!(
                    "Hysteria QUIC handshake failed from {peer} after {:?}: {error:?}",
                    started.elapsed()
                ),
                Err(_) => tracing::warn!(
                    "Hysteria QUIC handshake timed out from {peer} after {:?}",
                    started.elapsed()
                ),
            }
        });
    }
    Ok(())
}

fn build_server_endpoint(
    socket: std::net::UdpSocket,
    config: &HysteriaServerConfig,
) -> Result<Endpoint> {
    let (certs, key) = tls::server_identity(
        tls::present_path(&config.cert_path),
        tls::present_path(&config.key_path),
        &config.certificates,
        config.key.as_deref(),
        "Hysteria server TLS",
    )?;
    let mut tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build Hysteria TLS server config")?;
    // Official v1 clients offer "hysteria"; xbnode writes alpn
    // ["h3"] into the sing-box inbound, so accept both.
    tls_config.alpn_protocols = vec![b"hysteria".to_vec(), b"h3".to_vec()];
    let crypto =
        QuicServerConfig::try_from(tls_config).context("build Hysteria QUIC TLS server config")?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quic::transport_config_with_idle_timeout(
        Duration::from_secs(30),
        "build Hysteria idle timeout",
    )?;
    transport
        .stream_receive_window(VarInt::from_u32(8 * 1024 * 1024))
        .receive_window(VarInt::from_u32(20 * 1024 * 1024))
        .send_window(20 * 1024 * 1024)
        // Lazy queue cap; see HY2_DATAGRAM_BUFFER_SIZE.
        .datagram_receive_buffer_size(Some(2 * 1024 * 1024))
        .datagram_send_buffer_size(2 * 1024 * 1024)
        .max_concurrent_bidi_streams(VarInt::from_u32(1024))
        // Hysteria v1 has no unidirectional streams; cap them
        // low and drain (below) so they cannot accumulate.
        .max_concurrent_uni_streams(VarInt::from_u32(16));
    quic::apply_congestion_controller(
        &mut transport,
        "bbr",
        QuicCongestion::Bbr,
        quic::BBR_RENO_CONGESTION_CONTROLS,
        "Hysteria",
        "congestion_control",
    )?;
    server_config.transport_config(Arc::new(transport));
    if let Some(password) = config
        .obfs_password
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let socket = XplusUdpSocket::new(socket, password.as_bytes().to_vec())
            .context("wrap Hysteria xplus UDP server socket")?;
        return Endpoint::new_with_abstract_socket(
            quic::server_endpoint_config(),
            Some(server_config),
            Arc::new(socket),
            Arc::new(quinn::TokioRuntime),
        )
        .context("bind Hysteria xplus server endpoint");
    }
    Endpoint::new(
        quic::server_endpoint_config(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .context("bind Hysteria server endpoint")
}

async fn handle_connection(
    connection: quinn::Connection,
    config: Arc<HysteriaServerConfig>,
    core: ProxyCore,
) -> Result<()> {
    let session = authenticate(&connection, &config, &core).await?;
    {
        // Drain post-auth uni streams (protocol has none, but a
        // client opening them must not exhaust stream credit or
        // pin tasks): first byte within the preface bound, then
        // discard until close.
        let connection = connection.clone();
        crate::client_tasks::spawn_client_task(async move {
            loop {
                let mut recv = match connection.accept_uni().await {
                    Ok(recv) => recv,
                    Err(_) => return,
                };
                let Some(stream_permit) = crate::admission::try_acquire_stream() else {
                    tracing::warn!("global stream budget exhausted; dropping Hysteria uni stream");
                    let _ = recv.stop(quinn::VarInt::from_u32(0));
                    continue;
                };
                crate::client_tasks::spawn_client_task(async move {
                    let _stream_permit = stream_permit;
                    let mut buf = [0u8; 4096];
                    match tokio::time::timeout(
                        crate::io_util::HANDSHAKE_TIMEOUT,
                        recv.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(Some(_))) => {}
                        _ => {
                            let _ = recv.stop(quinn::VarInt::from_u32(0));
                            return;
                        }
                    }
                    while matches!(recv.read(&mut buf).await, Ok(Some(_))) {}
                });
            }
        });
    }
    let udp_sessions: UdpSessions = Arc::new(Mutex::new(HashMap::new()));
    if config.udp {
        crate::client_tasks::spawn_client_task(handle_datagrams(
            connection.clone(),
            udp_sessions.clone(),
            Arc::new(Mutex::new(HashMap::new())),
            session.clone(),
        ));
    }
    let next_session_id = Arc::new(AtomicU32::new(1));
    loop {
        let accepted = tokio::select! {
            _ = session.cancelled() => {
                connection.close(VarInt::from_u32(0), b"session cancelled");
                return Ok(());
            }
            accepted = connection.accept_bi() => accepted,
        };
        let (send, recv) = match accepted {
            Ok(stream) => stream,
            Err(quinn::ConnectionError::ApplicationClosed(_))
            | Err(quinn::ConnectionError::LocallyClosed)
            | Err(quinn::ConnectionError::ConnectionClosed(_)) => return Ok(()),
            Err(error) => return Err(error).context("accept Hysteria data stream"),
        };
        let Some(stream_permit) = crate::admission::try_acquire_stream() else {
            tracing::warn!("global stream budget exhausted; dropping Hysteria stream");
            continue;
        };
        let config = config.clone();
        let session = session.clone();
        let udp_sessions = udp_sessions.clone();
        let connection = connection.clone();
        let next_session_id = next_session_id.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _stream_permit = stream_permit;
            if let Err(error) = handle_data_stream(
                send,
                recv,
                config,
                session,
                udp_sessions,
                connection,
                next_session_id,
            )
            .await
            {
                tracing::warn!("Hysteria data stream failed: {error:?}");
            }
        });
    }
}

/// Control-stream handshake. The server hello is sent whether or
/// not the client is authorized, per spec.
async fn authenticate(
    connection: &quinn::Connection,
    config: &HysteriaServerConfig,
    core: &ProxyCore,
) -> Result<CoreSession> {
    // One deadline for accept + hello: per-stage timeouts let
    // a slow-drip peer hold pre-auth state for 2x auth_timeout.
    let deadline = tokio::time::Instant::now() + config.auth_timeout;
    let (mut send, mut recv) = tokio::time::timeout_at(deadline, connection.accept_bi())
        .await
        .context("Hysteria control stream timed out")?
        .context("accept Hysteria control stream")?;
    let hello = tokio::time::timeout_at(deadline, read_client_hello(&mut recv))
        .await
        .context("Hysteria client hello timed out")??;
    let server_send_bps = negotiate_bps(config.download_bandwidth, hello.recv_bps);
    let server_recv_bps = negotiate_bps(config.upload_bandwidth, hello.send_bps);
    // O(1) credential check via the core's password-hash index
    // instead of an O(users) scan whose short-circuit timing
    // leaked the matching user's position. The presented auth
    // is hashed first, so lookup timing cannot leak password
    // bytes; existence is revealed by the hello OK flag anyway.
    let session = match async {
        ensure!(
            hello.version == PROTOCOL_VERSION,
            "Hysteria authentication failed"
        );
        core.authenticate_password_hash_from(
            &crate::protocol::password_hash(&hello.auth),
            connection.remote_address(),
        )
        .await
    }
    .await
    {
        Ok(session) => session,
        Err(error) => {
            reject_hello(
                connection,
                &mut send,
                config,
                server_send_bps,
                server_recv_bps,
            )
            .await?;
            return Err(error);
        }
    };
    write_server_hello(&mut send, true, server_send_bps, server_recv_bps, "").await?;
    let _ = send.finish();
    Ok(session)
}

/// Send the OK=0 server hello, then give the client a bounded
/// grace period to read it and disconnect before this task drops
/// the connection. Dropping the last `Connection` handle makes
/// quinn emit CONNECTION_CLOSE immediately; on a fast loopback
/// that close can be processed by the peer before it reads the
/// buffered hello, surfacing as "connection lost" instead of the
/// spec-mandated auth-failure hello. A client that never reads or
/// never disconnects only holds the task for the grace period.
async fn reject_hello(
    connection: &quinn::Connection,
    send: &mut quinn::SendStream,
    config: &HysteriaServerConfig,
    server_send_bps: u64,
    server_recv_bps: u64,
) -> Result<()> {
    write_server_hello(
        send,
        false,
        server_send_bps,
        server_recv_bps,
        "authentication failed",
    )
    .await?;
    let _ = send.finish();
    let grace = config.auth_timeout.min(Duration::from_secs(2));
    let _ = tokio::time::timeout(grace, async {
        // FIN acknowledged (hello bytes received by the peer),
        // then the peer's own disconnect after seeing OK=0.
        let _ = send.stopped().await;
        let _ = connection.closed().await;
    })
    .await;
    Ok(())
}

fn negotiate_bps(configured_mbps: Option<u64>, client_bps: u64) -> u64 {
    // Panel 0 Mbps means "no limit", like a 0 in the client hello.
    let configured = configured_mbps
        .filter(|mbps| *mbps > 0)
        .map(|mbps| mbps.saturating_mul(125_000));
    match (configured, client_bps) {
        (Some(limit), 0) => limit,
        (Some(limit), client) => limit.min(client),
        (None, client) => client,
    }
}

struct ClientHello {
    version: u8,
    send_bps: u64,
    recv_bps: u64,
    auth: String,
}

async fn read_client_hello(recv: &mut quinn::RecvStream) -> Result<ClientHello> {
    let mut head = [0u8; 1 + 8 + 8 + 2];
    recv.read_exact(&mut head)
        .await
        .context("read Hysteria client hello")?;
    let auth_len = usize::from(u16::from_be_bytes([head[17], head[18]]));
    ensure!(auth_len <= MAX_AUTH_LEN, "Hysteria auth data too long");
    let mut auth = vec![0u8; auth_len];
    recv.read_exact(&mut auth)
        .await
        .context("read Hysteria auth data")?;
    Ok(ClientHello {
        version: head[0],
        send_bps: u64::from_be_bytes(head[1..9].try_into().expect("8 bytes")),
        recv_bps: u64::from_be_bytes(head[9..17].try_into().expect("8 bytes")),
        auth: String::from_utf8(auth).context("decode Hysteria auth data")?,
    })
}

async fn write_server_hello(
    send: &mut quinn::SendStream,
    ok: bool,
    send_bps: u64,
    recv_bps: u64,
    message: &str,
) -> Result<()> {
    let mut hello = Vec::with_capacity(1 + 8 + 8 + 2 + message.len());
    hello.push(u8::from(ok));
    hello.extend_from_slice(&send_bps.to_be_bytes());
    hello.extend_from_slice(&recv_bps.to_be_bytes());
    hello.extend_from_slice(&(message.len() as u16).to_be_bytes());
    hello.extend_from_slice(message.as_bytes());
    tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, send.write_all(&hello))
        .await
        .context("write Hysteria server hello timed out")?
        .context("write Hysteria server hello")
}

async fn handle_data_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    config: Arc<HysteriaServerConfig>,
    session: CoreSession,
    udp_sessions: UdpSessions,
    connection: quinn::Connection,
    next_session_id: Arc<AtomicU32>,
) -> Result<()> {
    // Preface bound: request header+target must arrive promptly;
    // the relay after it is unbounded.
    let (kind, target) =
        match tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, read_request(&mut recv))
            .await
            .context("Hysteria stream preface timed out")
            .and_then(|result| result)
        {
            Ok(request) => request,
            Err(error) => {
                let _ = write_response(&mut send, false, 0, &error.to_string()).await;
                let _ = send.finish();
                return Err(error);
            }
        };
    if session.is_cancelled() {
        let _ = send.finish();
        bail!("core session cancelled");
    }
    match kind {
        REQUEST_TCP => {
            let remote =
                match crate::server_routing::dial_tcp_routed(&session, &target, &mut recv).await {
                    Ok(remote) => remote,
                    Err(error) => {
                        let detail = format!("{error:#}");
                        let _ = write_response(&mut send, false, 0, &detail).await;
                        let _ = send.finish();
                        return Err(error).with_context(|| {
                            format!("connect Hysteria destination {}", target_name(&target))
                        });
                    }
                };
            write_response(&mut send, true, 0, "").await?;
            let (remote_reader, remote_writer) = tokio::io::split(remote);
            relay_split_counted(
                recv,
                send,
                remote_reader,
                remote_writer,
                session,
                "Hysteria",
            )
            .await
        }
        REQUEST_UDP => {
            if !config.udp {
                write_response(&mut send, false, 0, "UDP relay is disabled").await?;
                let _ = send.finish();
                bail!("Hysteria UDP request while UDP relay is disabled");
            }
            // Per spec the request target is advisory only; the
            // session relays to whatever each datagram names.
            let session_id = allocate_session_id(&udp_sessions, &next_session_id).await;
            let udp_session = create_udp_session(session_id, &connection, &session, None).await?;
            {
                let mut sessions = udp_sessions.lock().await;
                if sessions.len() >= MAX_UDP_SESSIONS {
                    drop(sessions);
                    drop(udp_session);
                    write_response(&mut send, false, 0, "UDP session limit reached").await?;
                    let _ = send.finish();
                    bail!("Hysteria UDP session limit reached");
                }
                sessions.insert(session_id, udp_session);
            }
            write_response(&mut send, true, session_id, "").await?;
            // The client holds this stream open for the session's
            // lifetime; closing it terminates the session.
            let mut buffer = [0u8; 1024];
            loop {
                tokio::select! {
                    _ = session.cancelled() => break,
                    read = recv.read(&mut buffer) => {
                        match read {
                            Ok(Some(_)) => continue,
                            _ => break,
                        }
                    }
                }
            }
            if let Some(removed) = udp_sessions.lock().await.remove(&session_id) {
                removed
                    .control_open
                    .store(false, std::sync::atomic::Ordering::Relaxed);
            }
            let _ = send.finish();
            Ok(())
        }
        other => {
            write_response(&mut send, false, 0, "unsupported request type").await?;
            let _ = send.finish();
            bail!("unsupported Hysteria request type {other}");
        }
    }
}

async fn allocate_session_id(sessions: &UdpSessions, next: &AtomicU32) -> u32 {
    loop {
        let id = next.fetch_add(1, Ordering::Relaxed);
        if id != 0 && !sessions.lock().await.contains_key(&id) {
            return id;
        }
    }
}

async fn read_request(recv: &mut quinn::RecvStream) -> Result<(u8, ProxyTarget)> {
    let mut head = [0u8; 3];
    recv.read_exact(&mut head)
        .await
        .context("read Hysteria request")?;
    let host_len = usize::from(u16::from_be_bytes([head[1], head[2]]));
    ensure!(
        host_len <= MAX_HOST_LEN,
        "Hysteria request host length invalid"
    );
    let mut host = vec![0u8; host_len];
    recv.read_exact(&mut host)
        .await
        .context("read Hysteria request host")?;
    let mut port = [0u8; 2];
    recv.read_exact(&mut port)
        .await
        .context("read Hysteria request port")?;
    let host = String::from_utf8(host).context("decode Hysteria request host")?;
    let port = u16::from_be_bytes(port);
    // UDP request target is advisory; standard clients send a
    // placeholder (empty / 0.0.0.0:0 / [::]:0). TCP targets
    // must be real and validated.
    let placeholder =
        host.is_empty() || (port == 0 && matches!(host.as_str(), "0.0.0.0" | "::" | "[::]"));
    if placeholder {
        ensure!(
            head[0] == REQUEST_UDP,
            "Hysteria TCP request target must not be a placeholder"
        );
        return Ok((
            head[0],
            ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
        ));
    }
    ensure!(port != 0, "Hysteria request port must not be 0");
    let target = match host.parse::<IpAddr>() {
        Ok(ip) => ProxyTarget::Ip(SocketAddr::new(ip, port)),
        Err(_) => ProxyTarget::Domain(host, port),
    };
    target.validate()?;
    Ok((head[0], target.canonicalized()))
}

async fn write_response(
    send: &mut quinn::SendStream,
    ok: bool,
    session_id: u32,
    message: &str,
) -> Result<()> {
    let message = if message.len() > MAX_MESSAGE_LEN {
        let mut end = MAX_MESSAGE_LEN;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        &message[..end]
    } else {
        message
    };
    let mut response = Vec::with_capacity(1 + 4 + 2 + message.len());
    response.push(u8::from(ok));
    response.extend_from_slice(&session_id.to_be_bytes());
    response.extend_from_slice(&(message.len() as u16).to_be_bytes());
    response.extend_from_slice(message.as_bytes());
    tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, send.write_all(&response))
        .await
        .context("write Hysteria response timed out")?
        .context("write Hysteria response")
}

async fn handle_datagrams(
    connection: quinn::Connection,
    sessions: UdpSessions,
    fragments: UdpFragments,
    session: CoreSession,
) {
    let mut cleanup = tokio::time::interval(UDP_FRAGMENT_TIMEOUT);
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let datagram = tokio::select! {
            _ = session.cancelled() => return,
            _ = cleanup.tick() => {
                cleanup_udp_state(&sessions, &fragments).await;
                continue;
            }
            datagram = connection.read_datagram() => datagram,
        };
        let datagram = match datagram {
            Ok(datagram) => datagram,
            Err(_) => return,
        };
        let message = match decode_udp_message(&datagram) {
            Ok(message) => message,
            Err(error) => {
                tracing::debug!(?error, "invalid Hysteria UDP datagram");
                continue;
            }
        };
        let message = match reassemble(message, &fragments).await {
            Ok(Some(message)) => message,
            Ok(None) => continue,
            Err(error) => {
                tracing::debug!(?error, "invalid Hysteria UDP fragment");
                continue;
            }
        };
        // A datagram hitting a dead entry rebuilds the session
        // in place under the same id, then enqueues below; a
        // miss (unknown/closed id) still drops.
        let session_id = message.session_id;
        let Some(udp_session) = get_or_heal_udp_session(&sessions, session_id, || {
            create_udp_session(session_id, &connection, &session, Some(Instant::now()))
        })
        .await
        else {
            continue;
        };
        // Enqueue only: a slow DNS resolution for one datagram must
        // not stall every other UDP session, and the bounded queue
        // caps how much one fast sender can pile up behind it.
        let target = match message.host.parse::<IpAddr>() {
            Ok(ip) => ProxyTarget::Ip(SocketAddr::new(ip, message.port)),
            Err(_) => ProxyTarget::Domain(message.host, message.port),
        };
        if target.validate().is_err() {
            continue;
        }
        let target = target.canonicalized();
        if udp_session
            .outbound
            .try_send((target, message.payload))
            .is_err()
            && let Some(total) = udp_session.drops.record()
        {
            tracing::debug!(
                session_id = message.session_id,
                total,
                "Hysteria UDP outbound queue full; dropping datagrams"
            );
        }
        *udp_session
            .last_seen
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }
}

async fn relay_udp_responses(
    session_id: u32,
    socket: Arc<crate::server_routing::RoutedUdpSocket>,
    connection: quinn::Connection,
    session: CoreSession,
    last_seen: Arc<StdMutex<Instant>>,
) -> Result<()> {
    loop {
        let (source, payload) = tokio::select! {
            _ = session.cancelled() => return Ok(()),
            closed = connection.closed() => {
                let _ = closed;
                return Ok(());
            }
            result = socket.recv() => {
                result.context("receive Hysteria UDP response")?
            }
        };
        let read = payload.len();
        *last_seen.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
        let (source_host, source_port) = match &source {
            ProxyTarget::Ip(addr) => {
                let addr = crate::protocol::canonicalize_socket_addr(*addr);
                (addr.ip().to_string(), addr.port())
            }
            ProxyTarget::Domain(host, port) => (host.clone(), *port),
        };
        let messages = encode_udp_messages(
            session_id,
            next_msg_id(),
            source_host,
            source_port,
            &payload,
            connection.max_datagram_size(),
        )?;
        // Charge only after encoding succeeds (mirrors Hy2).
        session.record_download(read).await?;
        let mut unsent = read;
        for message in &messages {
            match encode_udp_message(message)
                .map(Bytes::from)
                .and_then(|bytes| {
                    connection
                        .send_datagram(bytes)
                        .map_err(|error| anyhow::anyhow!(error))
                }) {
                Ok(()) => unsent -= message.payload.len(),
                Err(error) => {
                    // One failed datagram must not kill the whole
                    // session's downlink; refund only unsent bytes.
                    session.unrecord_download(unsent);
                    tracing::debug!(?error, session_id, "send Hysteria UDP response failed");
                    break;
                }
            }
        }
    }
}

fn next_msg_id() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

async fn cleanup_udp_state(sessions: &UdpSessions, fragments: &UdpFragments) {
    let now = Instant::now();
    fragments.lock().await.retain(|_, buffer| {
        now.saturating_duration_since(buffer.created_at) < UDP_FRAGMENT_TIMEOUT
    });
    let expired: Vec<Arc<UdpSession>> = {
        let mut guard = sessions.lock().await;
        let ids: Vec<u32> = guard
            .iter()
            .filter_map(|(id, session)| {
                let last_seen = *session.last_seen.lock().unwrap_or_else(|e| e.into_inner());
                (!session
                    .control_open
                    .load(std::sync::atomic::Ordering::Relaxed)
                    && now.saturating_duration_since(last_seen) >= UDP_SESSION_IDLE_TIMEOUT)
                    .then_some(*id)
            })
            .collect();
        ids.into_iter().filter_map(|id| guard.remove(&id)).collect()
    };
    drop(expired);
}

fn decode_udp_message(bytes: &[u8]) -> Result<UdpMessage> {
    ensure!(
        bytes.len() >= 4 + 2 + 2 + 2 + 1 + 1 + 2,
        "Hysteria UDP datagram too short"
    );
    let session_id = u32::from_be_bytes(bytes[0..4].try_into().expect("4 bytes"));
    let host_len = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    ensure!(
        host_len > 0 && host_len <= MAX_HOST_LEN,
        "Hysteria UDP host length invalid"
    );
    let mut offset = 6;
    ensure!(
        bytes.len() >= offset + host_len + 2 + 2 + 1 + 1 + 2,
        "Hysteria UDP datagram truncated"
    );
    let host = std::str::from_utf8(&bytes[offset..offset + host_len])
        .context("decode Hysteria UDP host")?
        .to_string();
    offset += host_len;
    let port = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
    offset += 2;
    let msg_id = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
    offset += 2;
    let frag_id = bytes[offset];
    let frag_count = bytes[offset + 1];
    offset += 2;
    let data_len = usize::from(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]));
    offset += 2;
    ensure!(port != 0, "Hysteria UDP target port is zero");
    ensure!(
        bytes.len() == offset + data_len,
        "Hysteria UDP datagram has trailing bytes"
    );
    Ok(UdpMessage {
        session_id,
        host,
        port,
        msg_id,
        frag_id,
        frag_count,
        payload: bytes[offset..offset + data_len].to_vec(),
    })
}

fn encode_udp_message(message: &UdpMessage) -> Result<Vec<u8>> {
    ensure!(
        message.host.len() <= MAX_HOST_LEN,
        "Hysteria UDP host too long"
    );
    ensure!(
        message.payload.len() <= u16::MAX as usize,
        "Hysteria UDP payload too long"
    );
    let mut encoded = Vec::with_capacity(14 + message.host.len() + message.payload.len());
    encoded.extend_from_slice(&message.session_id.to_be_bytes());
    encoded.extend_from_slice(&(message.host.len() as u16).to_be_bytes());
    encoded.extend_from_slice(message.host.as_bytes());
    encoded.extend_from_slice(&message.port.to_be_bytes());
    encoded.extend_from_slice(&message.msg_id.to_be_bytes());
    encoded.push(message.frag_id);
    encoded.push(message.frag_count);
    encoded.extend_from_slice(&(message.payload.len() as u16).to_be_bytes());
    encoded.extend_from_slice(&message.payload);
    Ok(encoded)
}

fn encode_udp_messages(
    session_id: u32,
    msg_id: u16,
    host: String,
    port: u16,
    payload: &[u8],
    max_datagram_size: Option<usize>,
) -> Result<Vec<UdpMessage>> {
    let header_len = 14 + host.len();
    let max_datagram_size = max_datagram_size.unwrap_or(usize::MAX);
    if header_len + payload.len() <= max_datagram_size {
        return Ok(vec![UdpMessage {
            session_id,
            host,
            port,
            msg_id,
            frag_id: 0,
            frag_count: 1,
            payload: payload.to_vec(),
        }]);
    }
    ensure!(
        header_len < max_datagram_size,
        "Hysteria UDP header exceeds peer datagram limit"
    );
    let chunk_len = max_datagram_size - header_len;
    if payload.is_empty() {
        return Ok(vec![UdpMessage {
            session_id,
            host,
            port,
            msg_id,
            frag_id: 0,
            frag_count: 1,
            payload: Vec::new(),
        }]);
    }
    let frag_count = payload.len().div_ceil(chunk_len);
    ensure!(
        frag_count <= u8::MAX as usize,
        "Hysteria UDP packet requires too many fragments"
    );
    Ok(payload
        .chunks(chunk_len)
        .enumerate()
        .map(|(index, chunk)| UdpMessage {
            session_id,
            host: host.clone(),
            port,
            msg_id,
            frag_id: index as u8,
            frag_count: frag_count as u8,
            payload: chunk.to_vec(),
        })
        .collect())
}

async fn reassemble(message: UdpMessage, fragments: &UdpFragments) -> Result<Option<UdpMessage>> {
    ensure!(
        message.frag_count > 0,
        "Hysteria UDP frag_count must be positive"
    );
    ensure!(
        message.frag_id < message.frag_count,
        "Hysteria UDP frag_id out of range"
    );
    ensure!(
        message.payload.len() <= MAX_UDP_PAYLOAD,
        "Hysteria UDP payload too large"
    );
    if message.frag_count == 1 {
        return Ok(Some(message));
    }
    let key = (message.session_id, message.msg_id);
    let mut guard = fragments.lock().await;
    let now = Instant::now();
    if guard.len() >= MAX_PENDING_PACKETS {
        guard.retain(|_, entry| {
            now.saturating_duration_since(entry.created_at) < UDP_FRAGMENT_TIMEOUT
        });
    }
    ensure!(
        guard.len() < MAX_PENDING_PACKETS || guard.contains_key(&key),
        "Hysteria fragment map exceeded"
    );
    let entry = guard.entry(key).or_insert_with(|| FragmentBuffer {
        host: message.host.clone(),
        port: message.port,
        created_at: Instant::now(),
        fragments: FragmentPayload::new(message.frag_count),
    });
    ensure!(
        entry.fragments.count() == usize::from(message.frag_count),
        "Hysteria UDP frag_count changed for packet"
    );
    ensure!(
        entry.host == message.host && entry.port == message.port,
        "Hysteria UDP fragment target changed for packet"
    );
    // Fragment expiry runs from the first fragment: refreshing
    // created_at per fragment let a trickle pin the buffer
    // (and one of MAX_PENDING_PACKETS slots) indefinitely.
    let _ = now;
    let Some(payload) = entry.fragments.insert(message.frag_id, message.payload)? else {
        return Ok(None);
    };
    let entry = guard.remove(&key).expect("fragment buffer exists");
    Ok(Some(UdpMessage {
        session_id: key.0,
        host: entry.host,
        port: entry.port,
        msg_id: key.1,
        frag_id: 0,
        frag_count: 1,
        payload,
    }))
}

// ------------------------------------------------------------- xplus obfs

struct XplusUdpSocket {
    io: UdpSocket,
    may_fragment: bool,
    key: Vec<u8>,
    recv_buffer: StdMutex<Vec<u8>>,
}
impl std::fmt::Debug for XplusUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XplusUdpSocket").finish_non_exhaustive()
    }
}

impl XplusUdpSocket {
    fn new(socket: std::net::UdpSocket, key: Vec<u8>) -> io::Result<Self> {
        let may_fragment = !crate::socket_protect::set_udp_dont_fragment(&socket);
        Ok(Self {
            io: UdpSocket::from_std(socket)?,
            may_fragment,
            key,
            recv_buffer: StdMutex::new(Vec::new()),
        })
    }
}

fn xplus_xor(key: &[u8], salt: &[u8; XPLUS_SALT_LEN], input: &[u8], output: &mut [u8]) {
    debug_assert_eq!(input.len(), output.len());
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(salt);
    let hash = hasher.finalize();
    for (index, (out, plain)) in output.iter_mut().zip(input).enumerate() {
        *out = plain ^ hash[index % 32];
    }
}

impl XplusUdpSocket {
    fn send_one(&self, contents: &[u8], destination: SocketAddr) -> io::Result<()> {
        let mut salt = [0u8; XPLUS_SALT_LEN];
        getrandom::fill(&mut salt)
            .map_err(|error| io::Error::other(format!("generate Hysteria xplus salt: {error}")))?;
        let total = XPLUS_SALT_LEN + contents.len();
        let mut stack = [0u8; 2048];
        let mut heap;
        let packet: &mut [u8] = if total <= stack.len() {
            &mut stack[..total]
        } else {
            heap = vec![0u8; total];
            &mut heap
        };
        packet[..XPLUS_SALT_LEN].copy_from_slice(&salt);
        xplus_xor(&self.key, &salt, contents, &mut packet[XPLUS_SALT_LEN..]);
        // EMSGSIZE is expected for MTU probes over the DF socket:
        // swallow it like quinn-udp does, or it kills the
        // connection instead of merely failing the probe.
        let written = match self.io.try_send_to(packet, destination) {
            Ok(written) => written,
            Err(error) if crate::socket_protect::is_message_too_large(&error) => return Ok(()),
            Err(error) => return Err(error),
        };
        if written == total {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write full Hysteria xplus packet",
            ))
        }
    }
}

impl AsyncUdpSocket for XplusUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(XplusUdpPoller {
            socket: self,
            future: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if let Some(segment_size) = transmit.segment_size
            && segment_size > 0
            && segment_size < transmit.contents.len()
        {
            for segment in transmit.contents.chunks(segment_size) {
                self.send_one(segment, transmit.destination)?;
            }
            return Ok(());
        }
        self.send_one(transmit.contents, transmit.destination)
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            let mut buffer = self.recv_buffer.lock().unwrap_or_else(|e| e.into_inner());
            buffer.resize(bufs[0].len().max(2048) + XPLUS_SALT_LEN, 0);
            match self.io.try_recv_from(&mut buffer) {
                Ok((read, addr)) => {
                    if read <= XPLUS_SALT_LEN {
                        continue;
                    }
                    if read - XPLUS_SALT_LEN > bufs[0].len() {
                        continue; // oversized: drop, never truncate
                    }
                    let mut salt = [0u8; XPLUS_SALT_LEN];
                    salt.copy_from_slice(&buffer[..XPLUS_SALT_LEN]);
                    let output_len = read - XPLUS_SALT_LEN;
                    xplus_xor(
                        &self.key,
                        &salt,
                        &buffer[XPLUS_SALT_LEN..read],
                        &mut bufs[0][..output_len],
                    );
                    meta[0] = RecvMeta {
                        addr,
                        len: output_len,
                        stride: output_len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.may_fragment
    }
}

type IoFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

struct XplusUdpPoller {
    socket: Arc<XplusUdpSocket>,
    future: Option<IoFuture>,
}

impl fmt::Debug for XplusUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XplusUdpPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for XplusUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.future.is_none() {
            let socket = this.socket.clone();
            this.future = Some(Box::pin(async move { socket.io.writable().await }));
        }
        let result = this
            .future
            .as_mut()
            .expect("xplus writable future set")
            .as_mut()
            .poll(cx);
        if result.is_ready() {
            this.future = None;
        }
        result
    }
}

#[cfg(test)]
mod tests;
