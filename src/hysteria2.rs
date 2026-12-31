mod masquerade;

pub use masquerade::{MasqueradeConfig, parse_masquerade_value};

use crate::core::{CoreSession, CoreUserLimits, ProxyCore, relay_split_counted};
use crate::listener;
use crate::protocol::{ProxyTarget, target_name};
use crate::quic::{self, QuicCongestion};
use crate::udp_fragments::{FragmentPayload, MAX_PENDING_PACKETS, MAX_UDP_PAYLOAD};
use crate::{socket_protect, socks, tls, uot};
use anyhow::{Context, Result, bail, ensure};
use blake2::Blake2bVar;
use blake2::digest::{Update, VariableOutput};
use bytes::{Buf, Bytes};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, UdpPoller, VarInt};
use rustls::RootCertStore;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::task::{Context as TaskContext, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc};
use tokio::task::{JoinHandle, JoinSet};

const H3_ALPN: &[u8] = b"h3";
const AUTH_URI: &str = "https://hysteria/auth";
const AUTH_PATH: &str = "/auth";
const AUTH_HOST: &str = "hysteria";
const HY2_TCP_REQUEST_ID: u64 = 0x401;
/// HTTP/3 HEADERS frame type. A post-auth bidirectional stream
/// starting with this is an HTTP/3 request (typically a duplicate
/// auth request from a client retry/race), not a proxy stream:
/// reference Hy2 servers dispatch on the first varint via the
/// HTTP/3 stream hijacker, so we must do the same instead of
/// rejecting it as an unsupported proxy request id.
const H3_HEADERS_FRAME_TYPE: u64 = 0x01;
const MAX_H3_HEADERS_FRAME_LEN: u64 = 64 * 1024;
pub const DEFAULT_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_QUIC_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const HY2_STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
const HY2_CONN_RECEIVE_WINDOW: u32 = 20 * 1024 * 1024;
const HY2_MAX_INCOMING_STREAMS: u32 = 1024;
/// Datagram queue cap per connection (send and receive).
/// Quinn allocates lazily as datagrams queue, so this bounds
/// worst-case memory a peer can pin by flooding UDP faster
/// than it drains: 2 MiB still queues ~1400 MTU-sized
/// datagrams, far beyond any burst a UDP association absorbs
/// usefully, at a quarter of the old 8 MiB exposure. The
/// stream/connection flow-control windows above are untouched:
/// those size the bandwidth-delay product for bulk TCP and
/// slashing them would cap throughput on high-RTT paths.
const HY2_DATAGRAM_BUFFER_SIZE: usize = 2 * 1024 * 1024;
const MAX_ADDRESS_LEN: u64 = 2048;
const MAX_PADDING_LEN: u64 = 4096;
const UDP_FRAGMENT_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Server UDP sessions per connection. Each session owns a
/// socket (FD) plus two tasks, and session_id is client-chosen
/// u32, so without a cap one authenticated client could pin
/// unbounded FDs/tasks until the idle cleanup noticed. 1024
/// concurrent UDP flows per connection is far above legitimate
/// use; excess new sessions drop their datagram, existing
/// sessions are unaffected.
const MAX_SERVER_UDP_SESSIONS: usize = 1024;

fn udp_session_creation_allowed(current: usize) -> bool {
    current < MAX_SERVER_UDP_SESSIONS
}
const SALAMANDER_SALT_LEN: usize = 8;
const SALAMANDER_KEY_LEN: usize = 32;
const SALAMANDER_MIN_PASSWORD_LEN: usize = 4;

#[derive(Clone)]
pub struct Hysteria2ClientConfig {
    pub listen: SocketAddr,
    pub server_host: String,
    pub server_port: u16,
    pub password: String,
    pub sni: String,
    pub insecure: bool,
    pub certificate_fingerprint: Option<String>,
    pub ca_cert_paths: Vec<PathBuf>,
    pub ca_certificates: Vec<String>,
    pub disable_system_roots: bool,
    pub pinned_cert_sha256: Vec<String>,
    pub obfs: Option<String>,
    pub obfs_password: Option<String>,
    pub upload_bandwidth: Option<u64>,
    pub download_bandwidth: Option<u64>,
    pub udp: bool,
    pub congestion_control: String,
}

#[derive(Clone)]
pub struct Hysteria2ServerConfig {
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
    pub obfs: Option<String>,
    pub obfs_password: Option<String>,
    pub upload_bandwidth: Option<u64>,
    pub udp: bool,
    pub cc_rx: String,
    pub congestion_control: String,
    pub auth_timeout: Duration,
    /// HTTP/3 masquerade for unauthenticated requests; `None`
    /// serves the fixed OK page.
    pub masquerade: Option<MasqueradeConfig>,
    /// Extra ALPN values from panel/config; server always also
    /// accepts h3 (clients configured with panel ALPN must not
    /// fail handshake with no_application_protocol).
    pub alpn_protocols: Vec<String>,
    /// ECH server keys; when configured, QUIC TLS terminates
    /// through BoringSSL (rustls has no server ECH).
    pub ech: Option<crate::tls_ech::TlsEchServerKeys>,
}

impl std::fmt::Debug for Hysteria2ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2ClientConfig")
            .field("listen", &self.listen)
            .field("server_host", &self.server_host)
            .field("server_port", &self.server_port)
            .field("password", &"<redacted>")
            .field(
                "obfs_password",
                &self.obfs_password.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Hysteria2ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hysteria2ServerConfig")
            .field("listen", &self.listen)
            .field("password", &"<redacted>")
            .field("users", &self.users.len())
            .field(
                "obfs_password",
                &self.obfs_password.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for SalamanderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderConfig")
            .field("password", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for SalamanderUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderUdpSocket")
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct Hysteria2Client {
    inner: Arc<Hysteria2ClientInner>,
}

struct Hysteria2ClientInner {
    endpoint: Endpoint,
    connection: quinn::Connection,
    h3_driver: JoinSet<()>,
    datagram_handle: OnceLock<JoinHandle<()>>,
    h3_sender: Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
    udp_enabled: bool,
    upload_limiter: Hy2ByteRateLimiter,
    udp_sessions: Mutex<HashMap<u32, mpsc::Sender<UdpMessage>>>,
    udp_fragments: Mutex<HashMap<(u32, u16), UdpFragmentBuffer>>,
    next_udp_session_id: AtomicU32,
    next_udp_packet_id: AtomicU16,
}

pub struct Hysteria2TcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    client: Hysteria2Client,
}

pub struct Hysteria2UdpSession {
    client: Hysteria2Client,
    session_id: u32,
    incoming: mpsc::Receiver<UdpMessage>,
}

#[derive(Debug)]
struct Hy2ByteRateLimiter {
    bytes_per_second: Option<u64>,
    next: StdMutex<Instant>,
}

impl Hy2ByteRateLimiter {
    fn new(mbps: Option<u64>) -> Self {
        Self {
            bytes_per_second: mbps.map(|mbps| mbps.saturating_mul(125_000)),
            next: StdMutex::new(Instant::now()),
        }
    }

    async fn wait(&self, bytes: usize) {
        let Some(bytes_per_second) = self.bytes_per_second.filter(|rate| *rate > 0) else {
            return;
        };
        let delay = {
            let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let start = if *next > now { *next } else { now };
            let duration = Duration::from_secs_f64(bytes as f64 / bytes_per_second as f64);
            // Cap the reservation horizon: concurrent/cancelled
            // reservations must not push `next` arbitrarily far
            // into the future and stall later sends.
            *next = (start + duration).min(now + Duration::from_secs(10));
            start.saturating_duration_since(now)
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UdpMessage {
    session_id: u32,
    packet_id: u16,
    fragment_id: u8,
    fragment_count: u8,
    address: String,
    /// Slice of the received datagram (zero-copy decode); only
    /// fragment reassembly materializes a fresh buffer.
    payload: Bytes,
}

struct UdpFragmentBuffer {
    address: String,
    created_at: Instant,
    fragments: FragmentPayload,
}

type ServerUdpSessions = Arc<Mutex<HashMap<u32, Arc<ServerUdpSession>>>>;
type ServerUdpFragments = Arc<Mutex<HashMap<(u32, u16), UdpFragmentBuffer>>>;

/// Bounded per-session outbound queue between the connection's
/// datagram dispatch task and the routed send. Dispatch must never
/// await a send: one slow target (DNS resolution, routing, a full
/// relay association) would otherwise head-of-line block every UDP
/// session on the connection, reintroducing at the application
/// layer exactly the blocking QUIC datagrams exist to avoid.
/// 128 matches the RoutedUdpSocket reply queue; a full queue drops
/// the datagram (UDP semantics — the sender retransmits if it
/// cares) and the dropped packet is never billed, because billing
/// happens inside `send_routed_counted` on the sender task.
const UDP_OUTBOUND_QUEUE: usize = 128;

struct ServerUdpSession {
    /// Last packet in either direction; drives the idle reaper.
    /// Shared with the response task so receive-only flows are
    /// not reaped while responses are still arriving (the
    /// uplink-only timestamp this replaced killed them after
    /// the idle timeout despite active downlink traffic).
    last_seen: Arc<StdMutex<Instant>>,
    drops: crate::io_util::DropCounter,
    /// Dispatch enqueues here; a dedicated per-session task drains
    /// it in order, so per-session packet order is preserved while
    /// different sessions send concurrently.
    outbound: mpsc::Sender<(ProxyTarget, Bytes)>,
    response_handle: StdMutex<JoinHandle<()>>,
    send_handle: StdMutex<JoinHandle<()>>,
}

impl ServerUdpSession {
    /// A session whose response or send task has ended (send
    /// error, quota, panic) would otherwise blackhole traffic
    /// until the idle reaper noticed — and uplink packets keep
    /// refreshing `last_seen`, so it might never notice. The
    /// next datagram recreates the session instead.
    fn is_dead(&self) -> bool {
        self.response_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_finished()
            || self
                .send_handle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_finished()
    }
}

#[derive(Clone, PartialEq, Eq)]
struct SalamanderConfig {
    password: Vec<u8>,
}

struct SalamanderUdpSocket {
    io: UdpSocket,
    /// True when DF could not be set: quinn must not run MTU
    /// discovery over a socket whose probes can IP-fragment.
    may_fragment: bool,
    password: Vec<u8>,
    recv_buffer: StdMutex<Vec<u8>>,
}

type IoFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

struct SalamanderUdpPoller {
    socket: Arc<SalamanderUdpSocket>,
    future: Option<IoFuture>,
}

impl Drop for Hysteria2ClientInner {
    fn drop(&mut self) {
        let _ = &self.endpoint;
        let _ = &self.h3_sender;
        self.connection.close(VarInt::from_u32(0), b"client closed");
        self.h3_driver.abort_all();
        if let Some(handle) = self.datagram_handle.get() {
            handle.abort();
        }
    }
}

impl Drop for ServerUdpSession {
    fn drop(&mut self) {
        self.response_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .abort();
        self.send_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .abort();
    }
}

impl SalamanderConfig {
    fn new(password: &str) -> Result<Self> {
        ensure!(
            password.len() >= SALAMANDER_MIN_PASSWORD_LEN,
            "Hysteria2 salamander obfs password must be at least {SALAMANDER_MIN_PASSWORD_LEN} bytes"
        );
        Ok(Self {
            password: password.as_bytes().to_vec(),
        })
    }
}

impl SalamanderUdpSocket {
    fn new(socket: std::net::UdpSocket, config: SalamanderConfig) -> io::Result<Self> {
        let may_fragment = !socket_protect::set_udp_dont_fragment(&socket);
        Ok(Self {
            io: UdpSocket::from_std(socket)?,
            may_fragment,
            password: config.password,
            recv_buffer: StdMutex::new(Vec::new()),
        })
    }
}

impl SalamanderUdpSocket {
    fn send_one(&self, contents: &[u8], destination: SocketAddr) -> io::Result<()> {
        let mut salt = [0u8; SALAMANDER_SALT_LEN];
        getrandom::fill(&mut salt)
            .map_err(|error| io::Error::other(format!("generate HY2 salamander salt: {error}")))?;
        // Stack buffer for the common datagram size (MTU-bounded);
        // heap only for oversized contents. Was a zero-filled
        // allocation per packet.
        let total = SALAMANDER_SALT_LEN + contents.len();
        let mut stack = [0u8; 2048];
        let mut heap;
        let packet: &mut [u8] = if total <= stack.len() {
            &mut stack[..total]
        } else {
            heap = vec![0u8; total];
            &mut heap
        };
        packet[..SALAMANDER_SALT_LEN].copy_from_slice(&salt);
        salamander_xor(
            &self.password,
            &salt,
            contents,
            &mut packet[SALAMANDER_SALT_LEN..],
        );
        // EMSGSIZE is expected for MTU probes over the DF socket:
        // swallow it like quinn-udp does, or it kills the
        // connection instead of merely failing the probe.
        let written = match self.io.try_send_to(packet, destination) {
            Ok(written) => written,
            Err(error) if socket_protect::is_message_too_large(&error) => return Ok(()),
            Err(error) => return Err(error),
        };
        if written == total {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write full HY2 salamander packet",
            ))
        }
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SalamanderUdpPoller {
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
            // Size for the largest datagram a client may send
            // before learning our transport parameters (quic-go
            // Initial datagrams are 1280 bytes, plus salt), not
            // just quinn's receive buffer: truncating a datagram
            // here silently destroys the packet inside it.
            buffer.resize(bufs[0].len().max(2048) + SALAMANDER_SALT_LEN, 0);
            match self.io.try_recv_from(&mut buffer) {
                Ok((read, addr)) => {
                    if read <= SALAMANDER_SALT_LEN {
                        continue;
                    }
                    if read - SALAMANDER_SALT_LEN > bufs[0].len() {
                        tracing::debug!(
                            read,
                            capacity = bufs[0].len(),
                            "dropping oversized HY2 salamander datagram"
                        );
                        continue;
                    }
                    let mut salt = [0u8; SALAMANDER_SALT_LEN];
                    salt.copy_from_slice(&buffer[..SALAMANDER_SALT_LEN]);
                    let output_len = read - SALAMANDER_SALT_LEN;
                    salamander_xor(
                        &self.password,
                        &salt,
                        &buffer[SALAMANDER_SALT_LEN..read],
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

impl fmt::Debug for SalamanderUdpPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderUdpPoller")
            .finish_non_exhaustive()
    }
}

impl UdpPoller for SalamanderUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.future.is_none() {
            let socket = this.socket.clone();
            this.future = Some(Box::pin(async move { socket.io.writable().await }));
        }
        let result = this
            .future
            .as_mut()
            .expect("HY2 writable future set")
            .as_mut()
            .poll(cx);
        if result.is_ready() {
            this.future = None;
        }
        result
    }
}

impl Hysteria2Client {
    pub async fn connect(config: Hysteria2ClientConfig) -> Result<Self> {
        // Total deadline for DNS + QUIC handshake + H3 setup +
        // auth, not just whichever caller remembered to wrap
        // this (the shared-client pool used 30s; direct callers
        // had no bound at all).
        tokio::time::timeout(Duration::from_secs(30), Self::connect_inner(config))
            .await
            .context("Hysteria2 connect timed out")?
    }

    async fn connect_inner(config: Hysteria2ClientConfig) -> Result<Self> {
        let remote_addr = resolve_host_addr(&config.server_host, config.server_port).await?;
        let endpoint = build_client_endpoint(&config, remote_addr.is_ipv6())?;
        let connection = endpoint
            .connect(remote_addr, &config.sni)
            .with_context(|| format!("connect Hysteria2 server {remote_addr}"))?
            .await
            .context("complete Hysteria2 QUIC handshake")?;
        let (mut h3_driver, mut h3_sender) =
            h3::client::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .context("initialize Hysteria2 HTTP/3 client")?;
        let mut driver_tasks = JoinSet::new();
        driver_tasks.spawn(async move {
            let error = h3_driver.wait_idle().await;
            tracing::debug!(?error, "Hysteria2 HTTP/3 client driver exited");
        });
        let udp_enabled = authenticate_client(&mut h3_sender, &config).await?;
        let inner = Arc::new(Hysteria2ClientInner {
            endpoint,
            connection,
            h3_driver: driver_tasks,
            datagram_handle: OnceLock::new(),
            h3_sender: Mutex::new(h3_sender),
            udp_enabled: udp_enabled && config.udp,
            upload_limiter: Hy2ByteRateLimiter::new(config.upload_bandwidth),
            udp_sessions: Mutex::new(HashMap::new()),
            udp_fragments: Mutex::new(HashMap::new()),
            next_udp_session_id: AtomicU32::new(1),
            next_udp_packet_id: AtomicU16::new(1),
        });
        // Spawn only after construction: a task may run immediately on another worker.
        inner
            .datagram_handle
            .set(crate::client_tasks::spawn_client_task(
                Self::dispatch_datagrams(inner.connection.clone(), Arc::downgrade(&inner)),
            ))
            .expect("HY2 datagram task initialized once");
        Ok(Self { inner })
    }

    fn is_alive(&self) -> bool {
        self.inner.connection.close_reason().is_none()
    }

    pub async fn open_tcp(&self, target: ProxyTarget) -> Result<Hysteria2TcpStream> {
        tokio::time::timeout(Duration::from_secs(30), self.open_tcp_inner(target))
            .await
            .context("Hysteria2 open TCP stream timed out")?
    }

    async fn open_tcp_inner(&self, target: ProxyTarget) -> Result<Hysteria2TcpStream> {
        let address = target_name(&target);
        let (mut send, mut recv) = self
            .inner
            .connection
            .open_bi()
            .await
            .with_context(|| format!("open Hysteria2 TCP stream to {address}"))?;
        let mut request = Vec::new();
        encode_varint(HY2_TCP_REQUEST_ID, &mut request)?;
        encode_varint(address.len() as u64, &mut request)?;
        request.extend_from_slice(address.as_bytes());
        let padding = random_hysteria_padding_bytes()?;
        encode_varint(padding.len() as u64, &mut request)?;
        request.extend_from_slice(&padding);
        self.wait_upload(request.len()).await;
        send.write_all(&request)
            .await
            .context("write Hysteria2 TCP request")?;
        read_tcp_response(&mut recv)
            .await
            .with_context(|| format!("open Hysteria2 destination {address}"))?;
        Ok(Hysteria2TcpStream {
            send,
            recv,
            client: self.clone(),
        })
    }

    pub async fn open_udp_session(&self) -> Result<Hysteria2UdpSession> {
        ensure!(
            self.udp_enabled(),
            "Hysteria2 server did not enable UDP relay"
        );
        let session_id = self.next_udp_session_id();
        let incoming = self.register_udp_session(session_id).await;
        Ok(Hysteria2UdpSession {
            client: self.clone(),
            session_id,
            incoming,
        })
    }

    fn udp_enabled(&self) -> bool {
        self.inner.udp_enabled
    }

    fn next_udp_session_id(&self) -> u32 {
        loop {
            let id = self
                .inner
                .next_udp_session_id
                .fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    async fn register_udp_session(&self, session_id: u32) -> mpsc::Receiver<UdpMessage> {
        let (tx, rx) = mpsc::channel(128);
        self.inner.udp_sessions.lock().await.insert(session_id, tx);
        rx
    }

    async fn unregister_udp_session(&self, session_id: u32) {
        self.inner.udp_sessions.lock().await.remove(&session_id);
    }

    async fn wait_upload(&self, bytes: usize) {
        self.inner.upload_limiter.wait(bytes).await;
    }

    async fn send_udp(&self, session_id: u32, target: &ProxyTarget, payload: &[u8]) -> Result<()> {
        self.wait_upload(payload.len()).await;
        let packet_id = self
            .inner
            .next_udp_packet_id
            .fetch_add(1, Ordering::Relaxed);
        for (datagram, _) in encode_udp_datagrams(
            session_id,
            packet_id,
            &target_name(target),
            payload,
            self.inner.connection.max_datagram_size(),
        )? {
            self.inner
                .connection
                .send_datagram(datagram)
                .context("send Hysteria2 UDP datagram")?;
        }
        Ok(())
    }

    async fn dispatch_datagrams(
        connection: quinn::Connection,
        inner: std::sync::Weak<Hysteria2ClientInner>,
    ) {
        let mut cleanup = tokio::time::interval(UDP_FRAGMENT_TIMEOUT);
        cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let datagram = match tokio::select! {
                datagram = connection.read_datagram() => datagram,
                _ = cleanup.tick() => {
                    let Some(inner) = inner.upgrade() else { return; };
                    cleanup_udp_fragments(&inner.udp_fragments).await;
                    continue;
                }
            } {
                Ok(datagram) => datagram,
                Err(error) => {
                    if let Some(inner) = inner.upgrade() {
                        inner.udp_sessions.lock().await.clear();
                    }
                    debug_connection_closed_as_udp_end(error);
                    return;
                }
            };
            let Some(inner) = inner.upgrade() else {
                return;
            };
            let message = match decode_udp_message(&datagram) {
                Ok(message) => message,
                Err(error) => {
                    tracing::debug!(?error, "invalid Hysteria2 UDP datagram");
                    continue;
                }
            };
            let sender = inner
                .udp_sessions
                .lock()
                .await
                .get(&message.session_id)
                .cloned();
            let Some(sender) = sender else {
                continue;
            };
            let message = match reassemble_udp_message(message, &inner.udp_fragments).await {
                Ok(Some(message)) => message,
                Ok(None) => continue,
                Err(error) => {
                    tracing::debug!(?error, "invalid Hysteria2 UDP fragment");
                    continue;
                }
            };
            // Datagram delivery must not let one slow association block the connection.
            let _ = sender.try_send(message);
        }
    }
}

impl Hysteria2TcpStream {
    pub async fn read_payload(&mut self) -> Result<Option<Vec<u8>>> {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
        let Some(read) = self
            .recv
            .read(&mut buffer)
            .await
            .context("read Hysteria2 TCP payload")?
        else {
            return Ok(None);
        };
        if read == 0 {
            return Ok(None);
        }
        Ok(Some(buffer.into_vec(read)))
    }

    pub async fn write_payload(&mut self, payload: &[u8]) -> Result<()> {
        self.client.wait_upload(payload.len()).await;
        self.send
            .write_all(payload)
            .await
            .context("write Hysteria2 TCP payload")
    }

    pub fn finish(&mut self) -> Result<()> {
        self.send.finish().context("finish Hysteria2 send stream")
    }

    pub fn into_parts(self) -> (quinn::SendStream, quinn::RecvStream) {
        let Hysteria2TcpStream { send, recv, .. } = self;
        (send, recv)
    }
}

impl Hysteria2UdpSession {
    pub async fn send_to(&self, target: &ProxyTarget, payload: &[u8]) -> Result<()> {
        self.client.send_udp(self.session_id, target, payload).await
    }

    pub async fn recv_from(&mut self) -> Result<Option<(ProxyTarget, Vec<u8>)>> {
        let Some(message) = self.incoming.recv().await else {
            return Ok(None);
        };
        Ok(Some((
            parse_host_port(&message.address)?,
            message.payload.to_vec(),
        )))
    }

    pub async fn close(mut self) {
        let session_id = std::mem::take(&mut self.session_id);
        if session_id != 0 {
            self.client.unregister_udp_session(session_id).await;
        }
    }
}

impl Drop for Hysteria2UdpSession {
    fn drop(&mut self) {
        if self.session_id == 0 {
            return;
        }
        let client = self.client.clone();
        let session_id = self.session_id;
        // Drop may run outside a runtime; never panic there.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            // audit22 L05: Drop spawn must not panic on shutdown.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handle.spawn(async move {
                    client.unregister_udp_session(session_id).await;
                });
            }));
        }
    }
}

pub async fn run_hysteria2_client(config: Hysteria2ClientConfig) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind local Hysteria2 SOCKS listener on {}", config.listen))?;
    run_hysteria2_client_listener(listener, config).await
}

pub async fn run_hysteria2_client_listener(
    listener: TcpListener,
    config: Hysteria2ClientConfig,
) -> Result<()> {
    run_hysteria2_client_listener_with_core(listener, config, None).await
}

pub async fn run_hysteria2_client_listener_with_core(
    listener: TcpListener,
    config: Hysteria2ClientConfig,
    core: Option<ProxyCore>,
) -> Result<()> {
    let shared = Arc::new(SharedHysteria2Client::new(config));
    tracing::info!(
        "Hysteria2 client listening on socks5://{}",
        listener.local_addr()?
    );
    if let Ok(addr) = listener.local_addr() {
        listener::warn_if_non_loopback_client_listener("Hysteria2", addr);
    }
    let admission = listener::LocalClientAdmission::new();
    loop {
        let (stream, peer) = match listener::accept_client(&listener).await {
            Ok(v) => v,
            Err(listener::AcceptError::Cancelled) => return Ok(()),
            Err(listener::AcceptError::Io(error)) => {
                return Err(error).context("accept SOCKS client");
            }
        };
        let Some(permit) = admission.try_admit() else {
            continue;
        };
        let shared = shared.clone();
        let core = core.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _permit = permit;
            if let Err(error) = handle_hy2_socks_client(stream, shared, core, peer).await {
                crate::gated_warn!("Hysteria2 SOCKS client {peer} failed: {error:?}");
            }
        });
    }
}

struct SharedHysteria2Client {
    config: Hysteria2ClientConfig,
    client: Mutex<Option<Hysteria2Client>>,
}

impl SharedHysteria2Client {
    fn new(config: Hysteria2ClientConfig) -> Self {
        Self {
            config,
            client: Mutex::new(None),
        }
    }

    async fn get_or_connect(&self) -> Result<Hysteria2Client> {
        let mut guard = self.client.lock().await;
        if let Some(client) = guard.as_ref()
            && client.is_alive()
        {
            return Ok(client.clone());
        }
        guard.take();
        // Bounded: the lock is held across connect, so a hung
        // handshake must not block every SOCKS request forever.
        let client = tokio::time::timeout(
            Duration::from_secs(30),
            Hysteria2Client::connect(self.config.clone()),
        )
        .await
        .context("Hysteria2 connect timed out")??;
        guard.replace(client.clone());
        Ok(client)
    }
}

pub async fn run_hysteria2_server(config: Hysteria2ServerConfig) -> Result<()> {
    let core = ProxyCore::from_credentials_with_limits(
        &config.password,
        &config.users,
        CoreUserLimits {
            upload_limit_bps: config
                .upload_bandwidth
                .map(|mbps| mbps.saturating_mul(125_000)),
            ..CoreUserLimits::default()
        },
    );
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_hysteria2_server_with_core(config, core).await
}

pub async fn run_hysteria2_server_with_core(
    config: Hysteria2ServerConfig,
    core: ProxyCore,
) -> Result<()> {
    let socket = bind_server_udp_socket(config.listen)?;
    run_hysteria2_server_socket_with_core(socket, config, core).await
}

pub async fn run_hysteria2_server_socket_with_core(
    socket: std::net::UdpSocket,
    config: Hysteria2ServerConfig,
    core: ProxyCore,
) -> Result<()> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    let endpoint = build_server_endpoint(socket, &config)?;
    tracing::info!("Hysteria2 server listening on {}", endpoint.local_addr()?);
    while let Some(incoming) = endpoint.accept().await {
        let Some(admission) = crate::admission::try_admit(incoming.remote_address()) else {
            incoming.refuse();
            continue;
        };
        let cc_rx = config.cc_rx.clone();
        let udp = config.udp;
        let auth_timeout = config.auth_timeout;
        let masquerade = config.masquerade.clone();
        let core = core.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _admission = admission;
            let peer = incoming.remote_address();
            let started = std::time::Instant::now();
            tracing::debug!(%peer, stage = "quic_handshake_start", "Hysteria2 connection incoming");
            // Handshake deadline: a peer that never completes
            // the QUIC handshake must not pin the task and its
            // admission permit until the idle timeout.
            match tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, incoming).await {
                Ok(Ok(connection)) => {
                    let (alpn, ech, sni) = handshake_log_fields(&connection);
                    tracing::debug!(
                        %peer,
                        stage = "quic_handshake_ok",
                        alpn,
                        ech,
                        sni,
                        elapsed_ms = elapsed_ms(started),
                        "Hysteria2 QUIC handshake complete"
                    );
                    if let Err(error) = handle_hy2_connection(
                        connection,
                        cc_rx,
                        udp,
                        auth_timeout,
                        masquerade,
                        core,
                        started,
                    )
                    .await
                    {
                        tracing::warn!(
                            %peer,
                            stage = "connection_failed",
                            elapsed_ms = elapsed_ms(started),
                            "Hysteria2 connection failed: {error:?}"
                        );
                    } else {
                        tracing::debug!(
                            %peer,
                            stage = "connection_closed",
                            elapsed_ms = elapsed_ms(started),
                            "Hysteria2 connection closed"
                        );
                    }
                }
                Ok(Err(error)) => tracing::warn!(
                    %peer,
                    stage = "quic_handshake_failed",
                    elapsed_ms = elapsed_ms(started),
                    "Hysteria2 QUIC handshake failed: {error:?}"
                ),
                Err(_) => tracing::warn!(
                    %peer,
                    stage = "quic_handshake_timeout",
                    elapsed_ms = elapsed_ms(started),
                    "Hysteria2 QUIC handshake timed out"
                ),
            }
        });
    }
    Ok(())
}

async fn handle_hy2_socks_client(
    mut local: TcpStream,
    shared: Arc<SharedHysteria2Client>,
    core: Option<ProxyCore>,
    peer: SocketAddr,
) -> Result<()> {
    let _session = if let Some(core) = core.as_ref() {
        Some(
            core.authenticate_from(&shared.config.password, peer)
                .await?,
        )
    } else {
        None
    };
    match socks::read_request(&mut local).await? {
        socks::SocksRequest::Connect(target) => {
            let session = match shared.get_or_connect().await {
                Ok(session) => session,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut local, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            let stream = match session.open_tcp(target.clone()).await {
                Ok(stream) => stream,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut local, socks::reply_code_for_error(&error)).await;
                    return Err(error);
                }
            };
            socks::write_reply(&mut local, socks::REPLY_SUCCEEDED).await?;
            tracing::debug!("Hysteria2 proxying {}", target_name(&target));
            relay_hy2_tcp(local, stream, session).await
        }
        socks::SocksRequest::UdpAssociate => {
            let session = match shared.get_or_connect().await {
                Ok(session) => session,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut local, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            handle_hy2_udp_associate(local, session).await
        }
    }
}

async fn relay_hy2_tcp(
    local: TcpStream,
    stream: Hysteria2TcpStream,
    session: Hysteria2Client,
) -> Result<()> {
    let (mut local_reader, mut local_writer) = local.into_split();
    let Hysteria2TcpStream {
        mut send, mut recv, ..
    } = stream;
    let (uplink_gate, downlink_gate) = crate::relay::DrainGate::pair();
    let uplink = async {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
        loop {
            let read = uplink_gate
                .gated(async {
                    local_reader
                        .read(&mut buffer)
                        .await
                        .context("read local TCP payload")
                })
                .await?;
            if read == 0 {
                let _ = send.finish();
                downlink_gate.mark_done();
                return Ok::<(), anyhow::Error>(());
            }
            session.wait_upload(read).await;
            send.write_all(&buffer[..read])
                .await
                .context("write Hysteria2 TCP payload")?;
        }
    };
    let downlink = async {
        let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
        loop {
            let Some(read) = downlink_gate
                .gated(async {
                    recv.read(&mut buffer)
                        .await
                        .context("read Hysteria2 TCP payload")
                })
                .await?
            else {
                // Target FIN: half-close local now (see AnyTLS
                // client relay) instead of after both directions.
                let _ = local_writer.shutdown().await;
                uplink_gate.mark_done();
                return Ok::<(), anyhow::Error>(());
            };
            if read == 0 {
                let _ = local_writer.shutdown().await;
                uplink_gate.mark_done();
                return Ok::<(), anyhow::Error>(());
            }
            local_writer
                .write_all(&buffer[..read])
                .await
                .context("write local TCP payload")?;
        }
    };
    // Half-close drain: local EOF must not truncate downlink.
    let result = tokio::try_join!(uplink, downlink).map(|_| ());
    let _ = local_writer.shutdown().await;
    result
}

fn monotonic_secs_udp() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

async fn handle_hy2_udp_associate(mut control: TcpStream, session: Hysteria2Client) -> Result<()> {
    if !session.udp_enabled() {
        socks::write_reply(&mut control, 0x07).await?;
        bail!("Hysteria2 server did not enable UDP relay");
    }
    let bind_ip = crate::protocol::associate_bind_ip(control.local_addr()?.ip());
    let udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .with_context(|| format!("bind Hysteria2 SOCKS UDP associate socket on {bind_ip}:0"))?;
    let control_ip = control.peer_addr().map(|addr| addr.ip()).ok();
    socks::write_reply_with_bind(&mut control, 0x00, udp.local_addr()?).await?;
    let session_id = session.next_udp_session_id();
    let mut incoming = session.register_udp_session(session_id).await;
    let udp = Arc::new(udp);
    let (client_tx, mut client_rx) = mpsc::channel::<SocketAddr>(8);
    let activity = Arc::new(AtomicU64::new(monotonic_secs_udp()));

    let udp_to_hy2 = {
        let udp = udp.clone();
        let session = session.clone();
        let activity = activity.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let (read, peer) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive SOCKS UDP packet")?;
                if !crate::protocol::udp_peer_allowed(control_ip, peer.ip()) {
                    continue;
                }
                let Ok((target, payload)) = uot::parse_socks_udp_packet(&buffer[..read]) else {
                    continue;
                };
                let _ = client_tx.try_send(peer);
                activity.store(monotonic_secs_udp(), Ordering::Relaxed);
                if session
                    .send_udp(session_id, &target, payload)
                    .await
                    .is_err()
                    && !session.is_alive()
                {
                    bail!("Hysteria2 connection closed");
                }
            }
        }
    };

    let hy2_to_udp = {
        let udp = udp.clone();
        let activity = activity.clone();
        async move {
            let mut peer = None;
            loop {
                tokio::select! {
                    next_peer = client_rx.recv() => if let Some(next_peer) = next_peer { peer = Some(next_peer); },
                    message = incoming.recv() => {
                        let Some(message) = message else { return Ok::<(), anyhow::Error>(()); };
                        let Ok(source) = parse_host_port(&message.address) else { continue; };
                        let Ok(response) = uot::encode_socks_udp_packet(&source, &message.payload)
                        else { continue; };
                        let Some(peer) = peer else { continue; };
                        activity.store(monotonic_secs_udp(), Ordering::Relaxed);
                        let _ = udp.send_to(&response, peer).await;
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
                .context("read SOCKS UDP control connection")?;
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
    let result = tokio::select! { result = udp_to_hy2 => result, result = hy2_to_udp => result, result = control_closed => result, result = idle => result };
    session.unregister_udp_session(session_id).await;
    result
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

/// (alpn, ech, sni) for handshake logs. ECH state only exists on
/// the BoringSSL path; rustls reports `ech=n/a`.
fn handshake_log_fields(connection: &quinn::Connection) -> (String, String, String) {
    let Some(data) = connection.handshake_data() else {
        return ("<none>".into(), "<unknown>".into(), "<none>".into());
    };
    #[cfg(feature = "server-ech")]
    if let Some(data) = data.downcast_ref::<crate::quic_boring::BoringHandshakeData>() {
        return (
            data.alpn
                .as_deref()
                .map(|alpn| String::from_utf8_lossy(alpn).into_owned())
                .unwrap_or_else(|| "<none>".into()),
            if data.ech_accepted {
                "accepted".into()
            } else {
                "not_accepted".into()
            },
            data.server_name.clone().unwrap_or_else(|| "<none>".into()),
        );
    }
    if let Some(data) = data.downcast_ref::<quinn::crypto::rustls::HandshakeData>() {
        return (
            data.protocol
                .as_deref()
                .map(|alpn| String::from_utf8_lossy(alpn).into_owned())
                .unwrap_or_else(|| "<none>".into()),
            "n/a".into(),
            data.server_name.clone().unwrap_or_else(|| "<none>".into()),
        );
    }
    ("<unknown>".into(), "<unknown>".into(), "<unknown>".into())
}

async fn handle_hy2_connection(
    connection: quinn::Connection,
    cc_rx: String,
    udp_enabled: bool,
    auth_timeout: Duration,
    masquerade: Option<MasqueradeConfig>,
    core: ProxyCore,
    started: Instant,
) -> Result<()> {
    let peer = connection.remote_address();
    let (mut h3, session) = authenticate_server(
        &connection,
        &cc_rx,
        udp_enabled,
        auth_timeout,
        masquerade.as_ref(),
        &core,
        started,
    )
    .await?;
    tracing::debug!(
        %peer,
        stage = "auth_done_waiting_streams",
        udp_enabled,
        elapsed_ms = elapsed_ms(started),
        "Hysteria2 authenticated; waiting for TCP streams"
    );
    let _keep_h3_alive = &mut h3;
    // Post-auth the h3 connection object is kept alive but no
    // longer polled (the raw accept_bi loop owns bidi streams,
    // quic-go-hijacker style), so nothing accepts unidirectional
    // streams the client opens after auth (retry transports'
    // control/QPACK streams). Unaccepted uni streams exhaust
    // stream credit and strict clients stall. Drain them here:
    // accept, log the type, discard. This does not compete with
    // the h3 layer, which only polls accept_recv pre-auth.
    {
        let connection = connection.clone();
        crate::client_tasks::spawn_client_task(async move {
            loop {
                let mut recv = match connection.accept_uni().await {
                    Ok(recv) => recv,
                    Err(_) => return,
                };
                let stream_id = recv.id();
                // Uni streams count against the global stream
                // budget too: each one pins a drain task for the
                // connection's lifetime.
                let Some(stream_permit) = crate::admission::try_acquire_stream() else {
                    tracing::warn!("global stream budget exhausted; dropping Hysteria2 uni stream");
                    let _ = recv.stop(quinn::VarInt::from_u32(0));
                    continue;
                };
                crate::client_tasks::spawn_client_task(async move {
                    let _stream_permit = stream_permit;
                    let mut buf = [0u8; 4096];
                    // Preface bound on the first read (stream type
                    // byte): a uni stream that never sends must
                    // not pin this drain task. After the first
                    // bytes, control/QPACK streams legitimately
                    // idle for the connection's lifetime.
                    match tokio::time::timeout(
                        crate::io_util::HANDSHAKE_TIMEOUT,
                        recv.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(Some(n))) if n > 0 => {
                            tracing::debug!(
                                stage = "post_auth_uni_stream",
                                stream = ?stream_id,
                                first_byte = buf[0],
                                "Hysteria2 post-auth uni stream drained"
                            );
                        }
                        _ => {
                            let _ = recv.stop(quinn::VarInt::from_u32(0));
                            return;
                        }
                    }
                    loop {
                        match recv.read(&mut buf).await {
                            Ok(Some(_)) => {}
                            _ => return,
                        }
                    }
                });
            }
        });
    }
    if udp_enabled {
        crate::client_tasks::spawn_client_task(handle_server_udp_datagrams(
            connection.clone(),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashMap::new())),
            session.clone(),
        ));
    }
    loop {
        // User removed at the panel (quota/expire/ban): close the
        // whole QUIC connection, not just live streams, so the
        // client cannot keep opening fresh streams on it.
        let accepted = tokio::select! {
            _ = session.cancelled() => {
                tracing::debug!(
                    %peer,
                    stage = "session_cancelled",
                    elapsed_ms = elapsed_ms(started),
                    "Hysteria2 session cancelled; closing connection"
                );
                connection.close(quinn::VarInt::from_u32(0), b"session cancelled");
                return Ok(());
            }
            accepted = connection.accept_bi() => accepted,
        };
        let (send, recv) = match accepted {
            Ok(stream) => stream,
            Err(
                error @ (quinn::ConnectionError::ApplicationClosed(_)
                | quinn::ConnectionError::LocallyClosed
                | quinn::ConnectionError::ConnectionClosed(_)),
            ) => {
                tracing::debug!(
                    %peer,
                    stage = "accept_bi_closed",
                    elapsed_ms = elapsed_ms(started),
                    "Hysteria2 stream accept ended: {error:?}"
                );
                return Ok(());
            }
            Err(error) => return Err(error).context("accept Hysteria2 TCP stream"),
        };
        let stream_id = recv.id();
        tracing::debug!(
            %peer,
            stage = "bidi_stream_accepted",
            stream = ?stream_id,
            elapsed_ms = elapsed_ms(started),
            "Hysteria2 bidirectional stream accepted"
        );
        let Some(stream_permit) = crate::admission::try_acquire_stream() else {
            tracing::warn!(%peer, "global stream budget exhausted; dropping Hysteria2 stream");
            continue;
        };
        let session = session.clone();
        let cc_rx = cc_rx.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _stream_permit = stream_permit;
            let stream_started = Instant::now();
            match handle_hy2_tcp_stream(send, recv, session, &cc_rx, udp_enabled, peer).await {
                Ok(()) => tracing::debug!(
                    %peer,
                    stage = "bidi_stream_done",
                    stream = ?stream_id,
                    stream_elapsed_ms = elapsed_ms(stream_started),
                    "Hysteria2 bidirectional stream finished"
                ),
                Err(error) => tracing::debug!(
                    %peer,
                    stage = "bidi_stream_failed",
                    stream = ?stream_id,
                    stream_elapsed_ms = elapsed_ms(stream_started),
                    "Hysteria2 TCP stream failed: {error:?}"
                ),
            }
        });
    }
}

/// HTTP/3 connection wrapper that tolerates duplicate
/// unidirectional control/QPACK streams.
///
/// RFC 9114 says a second control stream is a connection error,
/// and the `h3` crate enforces that. Real Hy2 clients in the
/// wild (Shadowrocket) open a second HTTP/3 transport on the
/// same QUIC connection when retrying auth, which produces a
/// second control stream and made the whole connection die with
/// H3_STREAM_CREATION_ERROR before auth could complete. The
/// reference quic-go based servers survive these clients, so we
/// filter duplicate control/encoder/decoder uni streams out
/// below the h3 layer: the first of each type is passed through
/// (with its peeked prefix replayed), later duplicates get
/// STOP_SENDING on that stream only. Accepted streams also
/// carry the uni receive budget (`crate::quic::H3UniRecvBudget`:
/// frame-aware control cap plus cumulative cap for every kind),
/// with the peeked prefix bytes counted against it.
struct TolerantH3Connection {
    inner: h3_quinn::Connection,
    pending: Option<PendingUniStream>,
    seen_control: bool,
    seen_encoder: bool,
    seen_decoder: bool,
    peer: SocketAddr,
    started: Instant,
}

struct PendingUniStream {
    stream: h3_quinn::RecvStream,
    buf: Vec<u8>,
}

struct PrefixedRecvStream {
    /// Peeked bytes, already accounted against the budget in
    /// `inner` before construction; replayed once, not
    /// re-counted.
    prefix: Option<Bytes>,
    inner: crate::quic::BudgetedUniRecvStream,
}

impl h3::quic::RecvStream for PrefixedRecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Option<Self::Buf>, h3::quic::StreamErrorIncoming>> {
        if let Some(prefix) = self.prefix.take()
            && !prefix.is_empty()
        {
            return Poll::Ready(Ok(Some(prefix)));
        }
        <crate::quic::BudgetedUniRecvStream as h3::quic::RecvStream>::poll_data(&mut self.inner, cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        <crate::quic::BudgetedUniRecvStream as h3::quic::RecvStream>::stop_sending(
            &mut self.inner,
            error_code,
        );
    }

    fn recv_id(&self) -> h3::quic::StreamId {
        <crate::quic::BudgetedUniRecvStream as h3::quic::RecvStream>::recv_id(&self.inner)
    }
}

/// Decode a QUIC varint from the front of `buf`; `None` means
/// more bytes are needed.
fn peek_varint(buf: &[u8]) -> Option<u64> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &buf[1..len] {
        value = (value << 8) | u64::from(*byte);
    }
    Some(value)
}

impl h3::quic::OpenStreams<Bytes> for TolerantH3Connection {
    type SendStream = h3_quinn::SendStream<Bytes>;
    // Bidi receive halves carry the pre-decode HEADERS budget
    // (see crate::quic::H3RecvBudget): max_field_section_size
    // alone is checked only after h3 buffers the whole frame.
    type BidiStream = crate::quic::BudgetedBidiStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Self::BidiStream, h3::quic::StreamErrorIncoming>> {
        match self.inner.poll_open_bidi(cx) {
            Poll::Ready(Ok(stream)) => {
                Poll::Ready(Ok(crate::quic::BudgetedBidiStream::new(stream)))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_open_send(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Self::SendStream, h3::quic::StreamErrorIncoming>> {
        self.inner.poll_open_send(cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        <h3_quinn::Connection as h3::quic::OpenStreams<Bytes>>::close(
            &mut self.inner,
            code,
            reason,
        );
    }
}

impl h3::quic::Connection<Bytes> for TolerantH3Connection {
    type RecvStream = PrefixedRecvStream;
    type OpenStreams = crate::quic::BudgetedOpenStreams;

    fn poll_accept_bidi(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Self::BidiStream, h3::quic::ConnectionErrorIncoming>> {
        match <h3_quinn::Connection as h3::quic::Connection<Bytes>>::poll_accept_bidi(
            &mut self.inner,
            cx,
        ) {
            Poll::Ready(Ok(stream)) => {
                Poll::Ready(Ok(crate::quic::BudgetedBidiStream::new(stream)))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_accept_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Self::RecvStream, h3::quic::ConnectionErrorIncoming>> {
        use h3::quic::RecvStream as _;
        loop {
            if self.pending.is_none() {
                let stream = ready!(
                    <h3_quinn::Connection as h3::quic::Connection<Bytes>>::poll_accept_recv(
                        &mut self.inner,
                        cx
                    )
                )?;
                self.pending = Some(PendingUniStream {
                    stream,
                    buf: Vec::new(),
                });
            }
            let mut closed_before_type = false;
            let pending = self.pending.as_mut().expect("pending set above");
            // Peek the stream-type varint (at most 8 bytes).
            while peek_varint(&pending.buf).is_none() && pending.buf.len() < 8 {
                match pending.stream.poll_data(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(Some(chunk))) => {
                        // A prefix larger than the whole uni
                        // budget is over budget whatever the
                        // stream type turns out to be; refuse it
                        // without copying the chunk into `buf`.
                        if pending.buf.len() + chunk.len() > crate::quic::H3_UNI_STREAM_BUDGET_BYTES
                        {
                            tracing::debug!(
                                peer = %self.peer,
                                stage = "uni_stream_over_budget",
                                stream = ?pending.stream.recv_id(),
                                "Hysteria2 uni stream prefix exceeded receive budget; dropping it"
                            );
                            pending.stream.stop_sending(crate::quic::H3_FRAME_ERROR);
                            self.pending = None;
                            break;
                        }
                        pending.buf.extend_from_slice(&chunk);
                    }
                    Poll::Ready(Ok(None)) => {
                        closed_before_type = true;
                        break;
                    }
                    Poll::Ready(Err(error)) => {
                        tracing::debug!(
                            ?error,
                            "Hysteria2 uni stream failed while peeking type; dropping it"
                        );
                        self.pending = None;
                        break;
                    }
                }
            }
            if closed_before_type {
                // Closed before/without a type header: hand it
                // to h3, which tolerates that. The prefix still
                // counts against the uni budget.
                let mut pending = self.pending.take().expect("pending set");
                let mut budget = crate::quic::H3UniRecvBudget::default();
                if let Err(error_code) = budget.process(&pending.buf) {
                    pending.stream.stop_sending(error_code);
                    continue;
                }
                return Poll::Ready(Ok(PrefixedRecvStream {
                    prefix: Some(Bytes::from(pending.buf)),
                    inner: crate::quic::BudgetedUniRecvStream::with_budget(pending.stream, budget),
                }));
            }
            let Some(pending) = self.pending.as_ref() else {
                continue;
            };
            let stream_type = peek_varint(&pending.buf).unwrap_or(u64::MAX);
            let mut pending = self.pending.take().expect("pending set");
            // Count the peeked prefix against the uni budget
            // before marking the type as seen: an over-budget
            // first control/encoder/decoder stream is dropped
            // with STOP_SENDING and must not make a later,
            // well-formed retry stream look like a duplicate.
            let mut budget = crate::quic::H3UniRecvBudget::default();
            if let Err(error_code) = budget.process(&pending.buf) {
                tracing::debug!(
                    peer = %self.peer,
                    stage = "uni_stream_over_budget",
                    stream = ?pending.stream.recv_id(),
                    stream_type,
                    error_code,
                    elapsed_ms = elapsed_ms(self.started),
                    "Hysteria2 uni stream prefix exceeded receive budget; dropping it"
                );
                pending.stream.stop_sending(error_code);
                continue;
            }
            let duplicate = match stream_type {
                0x00 => std::mem::replace(&mut self.seen_control, true),
                0x02 => std::mem::replace(&mut self.seen_encoder, true),
                0x03 => std::mem::replace(&mut self.seen_decoder, true),
                _ => false,
            };
            let stream_type_name = match stream_type {
                0x00 => "control",
                0x01 => "push",
                0x02 => "qpack_encoder",
                0x03 => "qpack_decoder",
                _ => "other",
            };
            tracing::debug!(
                peer = %self.peer,
                stage = "uni_stream_accepted",
                stream = ?pending.stream.recv_id(),
                stream_type,
                stream_type_name,
                duplicate,
                elapsed_ms = elapsed_ms(self.started),
                "Hysteria2 HTTP/3 uni stream accepted"
            );
            if duplicate {
                tracing::debug!(
                    peer = %self.peer,
                    stage = "uni_stream_duplicate_dropped",
                    stream = ?pending.stream.recv_id(),
                    stream_type,
                    stream_type_name,
                    elapsed_ms = elapsed_ms(self.started),
                    "Hysteria2 duplicate HTTP/3 uni stream dropped (client retry transport)"
                );
                pending
                    .stream
                    .stop_sending(crate::quic::H3_STREAM_CREATION_ERROR);
                continue;
            }
            return Poll::Ready(Ok(PrefixedRecvStream {
                prefix: Some(Bytes::from(pending.buf)),
                inner: crate::quic::BudgetedUniRecvStream::with_budget(pending.stream, budget),
            }));
        }
    }

    fn opener(&self) -> Self::OpenStreams {
        crate::quic::BudgetedOpenStreams::new(<h3_quinn::Connection as h3::quic::Connection<
            Bytes,
        >>::opener(&self.inner))
    }
}

async fn authenticate_server(
    connection: &quinn::Connection,
    cc_rx: &str,
    udp_enabled: bool,
    auth_timeout: Duration,
    masquerade: Option<&MasqueradeConfig>,
    core: &ProxyCore,
    started: Instant,
) -> Result<(
    h3::server::Connection<TolerantH3Connection, Bytes>,
    CoreSession,
)> {
    let peer = connection.remote_address();
    // enable_datagram: quic-go's http3 server (sing-box/official
    // Hy2) sends SETTINGS_H3_DATAGRAM=1. The h3 crate defaults
    // it to 0; strict clients (Shadowrocket) then treat the
    // connection as datagram-incapable and never open proxy
    // streams after auth, even though QUIC datagrams are enabled
    // at the transport layer.
    let mut h3_builder = h3::server::builder();
    h3_builder.enable_datagram(true);
    // Match quic-go's http3 server (sing-box/official Hy2): it
    // sends no grease setting/frame/uni-stream, and its
    // MAX_FIELD_SECTION_SIZE is a sane bound, not VarInt::MAX
    // (the h3 crate default, 2^62-1). Strict clients
    // (Shadowrocket) stall after auth / on a second connection
    // against the grease + huge-settings combination while
    // sing-box/mihomo tolerate it.
    h3_builder.send_grease(false);
    h3_builder.max_field_section_size(crate::quic::H3_HEADERS_BUDGET_BYTES as u64);
    let timeout = tokio::time::sleep(auth_timeout);
    tokio::pin!(timeout);
    let mut h3 = tokio::select! {
        _ = &mut timeout => bail!("Hysteria2 auth request timed out"),
        built = h3_builder.build(TolerantH3Connection {
            inner: h3_quinn::Connection::new(connection.clone()),
            pending: None,
            seen_control: false,
            seen_encoder: false,
            seen_decoder: false,
            peer,
            started,
        }) => built.context("initialize Hysteria2 HTTP/3 server")?,
    };
    // Per-connection auth throttling (audit9 auditor3 M-06):
    // the auth window previously accepted unlimited credential
    // guesses, each with a warn log. Cap failed auth attempts
    // (and total pre-auth requests) per connection; masquerade
    // semantics for the attempts within the cap are unchanged.
    const MAX_FAILED_AUTH_ATTEMPTS: usize = 5;
    const MAX_PRE_AUTH_REQUESTS: usize = 64;
    let mut failed_auth_attempts = 0usize;
    let mut pre_auth_requests = 0usize;
    tracing::debug!(
        %peer,
        stage = "h3_server_ready",
        elapsed_ms = elapsed_ms(started),
        "Hysteria2 HTTP/3 server ready; waiting for auth request"
    );
    loop {
        let resolver = tokio::select! {
            _ = &mut timeout => {
                tracing::warn!(
                    %peer,
                    stage = "auth_timeout",
                    elapsed_ms = elapsed_ms(started),
                    "Hysteria2 auth request timed out"
                );
                bail!("Hysteria2 auth request timed out")
            }
            resolver = h3.accept() => resolver.context("accept Hysteria2 HTTP/3 request")?.context("Hysteria2 connection closed before auth")?,
        };
        // resolve_request waits for the request headers; it must
        // stay inside the auth deadline or a peer that opens a
        // stream and withholds headers pins the auth task (and its
        // admission permit) past auth_timeout indefinitely.
        let (request, mut stream) = tokio::select! {
            _ = &mut timeout => {
                tracing::warn!(
                    %peer,
                    stage = "auth_timeout_resolve",
                    elapsed_ms = elapsed_ms(started),
                    "Hysteria2 auth request headers timed out"
                );
                bail!("Hysteria2 auth request timed out")
            }
            resolved = resolver.resolve_request() => {
                resolved.context("resolve Hysteria2 HTTP/3 request")?
            }
        };
        pre_auth_requests += 1;
        if pre_auth_requests > MAX_PRE_AUTH_REQUESTS {
            tracing::warn!(
                %peer,
                stage = "auth_request_flood",
                elapsed_ms = elapsed_ms(started),
                "Hysteria2 pre-auth request limit exceeded; closing"
            );
            bail!("Hysteria2 pre-auth request limit exceeded");
        }
        let is_auth = is_auth_request(&request);
        tracing::debug!(
            %peer,
            stage = "h3_request_received",
            method = %request.method(),
            is_auth_request = is_auth,
            // Header names only — never values (Hysteria-Auth is
            // a secret). Inline so the collect/join only runs
            // when debug logging is actually enabled.
            header_names = %request
                .headers()
                .keys()
                .map(|name| name.as_str())
                .collect::<Vec<_>>()
                .join(","),
            elapsed_ms = elapsed_ms(started),
            "Hysteria2 HTTP/3 request received"
        );
        if !is_auth {
            tracing::debug!(
                %peer,
                stage = "auth_rejected_not_auth_request",
                elapsed_ms = elapsed_ms(started),
                "Hysteria2 request is not an auth request; serving masquerade"
            );
            spawn_masquerade(masquerade.cloned(), request, stream);
            continue;
        }
        if request.headers().get_all("Hysteria-Auth").iter().count() > 1 {
            // Duplicate credentials are ambiguous; masquerade
            // like a bad credential instead of picking the first.
            failed_auth_attempts += 1;
            if failed_auth_attempts >= MAX_FAILED_AUTH_ATTEMPTS {
                bail!("Hysteria2 auth attempt limit exceeded");
            }
            spawn_masquerade(masquerade.cloned(), request, stream);
            continue;
        }
        let auth = request
            .headers()
            .get("Hysteria-Auth")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_string();
        // O(1) credential check via the core's password-hash
        // index instead of an O(users) scan whose short-circuit
        // timing leaked the matching user's position; the auth
        // string is hashed first, so lookup timing cannot leak
        // password bytes. Masquerade semantics preserved exactly:
        // unknown credential -> masquerade and keep waiting;
        // known credential whose session open fails (limits,
        // revocation race) -> error propagates below, as before.
        let auth_hash = crate::protocol::password_hash(&auth);
        if core.validate_password_hash(&auth_hash).is_err() {
            failed_auth_attempts += 1;
            // Warn once per connection, then debug: a guessing
            // peer must not turn the log into the DoS.
            if failed_auth_attempts == 1 {
                tracing::warn!(
                    %peer,
                    stage = "auth_rejected_bad_credentials",
                    auth_header_present = request.headers().contains_key("Hysteria-Auth"),
                    elapsed_ms = elapsed_ms(started),
                    "Hysteria2 auth rejected; serving masquerade"
                );
            } else {
                tracing::debug!(
                    %peer,
                    stage = "auth_rejected_bad_credentials",
                    failed_auth_attempts,
                    elapsed_ms = elapsed_ms(started),
                    "Hysteria2 auth rejected; serving masquerade"
                );
            }
            if failed_auth_attempts >= MAX_FAILED_AUTH_ATTEMPTS {
                tracing::warn!(
                    %peer,
                    stage = "auth_attempt_limit",
                    failed_auth_attempts,
                    elapsed_ms = elapsed_ms(started),
                    "Hysteria2 auth attempt limit exceeded; closing"
                );
                bail!("Hysteria2 auth attempt limit exceeded");
            }
            spawn_masquerade(masquerade.cloned(), request, stream);
            continue;
        }
        let session = core
            .authenticate_password_hash_from(&auth_hash, connection.remote_address())
            .await?;
        let response = http::Response::builder()
            .status(http::StatusCode::from_u16(233).context("build Hysteria2 auth status")?)
            .header("Hysteria-UDP", if udp_enabled { "true" } else { "false" })
            .header("Hysteria-CC-RX", cc_rx)
            .header("Hysteria-Padding", random_hysteria_padding()?)
            // quic-go's http3 server emits content-length: 0 for
            // a handler that only writes the status; strict
            // clients wait for an explicit body length.
            .header("content-length", "0")
            .body(())
            .context("build Hysteria2 auth response")?;
        tokio::select! {
            _ = &mut timeout => bail!("Hysteria2 auth request timed out"),
            sent = stream.send_response(response) => {
                sent.context("send Hysteria2 auth response")?;
            }
        }
        // Drain any auth request body (some clients send padding
        // bytes with content-length > 0) before FIN, bounded so
        // a client that keeps the stream open cannot stall auth.
        let drain = async {
            let mut drained = 0usize;
            while let Ok(Some(chunk)) = stream.recv_data().await {
                drained += chunk.remaining();
                if drained > 64 * 1024 {
                    break;
                }
            }
            drained
        };
        // Drain stays inside the auth deadline: a fixed 2s
        // drain could overrun a shorter auth_timeout.
        let drained = tokio::select! {
            _ = &mut timeout => bail!("Hysteria2 auth request timed out"),
            drained = tokio::time::timeout(Duration::from_secs(2), drain) => {
                drained.unwrap_or(0)
            }
        };
        tracing::debug!(
            %peer,
            stage = "auth_body_drained",
            drained_bytes = drained,
            elapsed_ms = elapsed_ms(started),
            "Hysteria2 auth request body drained"
        );
        tokio::select! {
            _ = &mut timeout => bail!("Hysteria2 auth request timed out"),
            finished = stream.finish() => {
                finished.context("finish Hysteria2 auth stream")?;
            }
        }
        tracing::debug!(
            %peer,
            stage = "auth_ok",
            udp_enabled,
            elapsed_ms = elapsed_ms(started),
            "Hysteria2 auth ok"
        );
        return Ok((h3, session));
    }
}

fn is_auth_request(request: &http::Request<()>) -> bool {
    if request.method() != http::Method::POST || request.uri().path() != AUTH_PATH {
        return false;
    }
    let Some(authority) = request.uri().authority() else {
        return false;
    };
    let authority = authority.as_str();
    if authority.contains('@') {
        return false;
    }
    // Accept hysteria and hysteria:<port> (some clients include
    // the port in :authority); anything else is masquerade.
    let host = match authority.rsplit_once(':') {
        Some((host, port))
            if !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u32>().is_ok_and(|port| port <= 65535) =>
        {
            host
        }
        _ => authority,
    };
    host.eq_ignore_ascii_case(AUTH_HOST)
}

/// Serve a masquerade request in its own task so a slow proxy/file
/// response cannot block the auth attempt on the same connection.
/// Masquerade is served pre-auth only: after auth the raw
/// `accept_bi` loop owns bidirectional streams and dispatches on
/// the first varint (0x401 proxy request vs HTTP/3 HEADERS frame)
/// the way quic-go's stream hijacker does; post-auth HTTP/3
/// requests are answered with the auth-ok response, since the
/// connection is already authenticated. Probers are
/// unauthenticated by definition and only reach this path.
fn spawn_masquerade<S>(
    config: Option<MasqueradeConfig>,
    request: http::Request<()>,
    mut stream: h3::server::RequestStream<S, Bytes>,
) where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
{
    // Aggregate cap: masquerade is unauthenticated, so serving
    // tasks are rationed process-wide (see MasqueradeLimiter).
    // Excess request streams are dropped rather than queued —
    // under a probing flood the decoy degrades, the node does
    // not accumulate unbounded tasks/buffers.
    let limiter = masquerade::MasqueradeLimiter::global().clone();
    let Some(task_permit) = limiter.try_acquire_task() else {
        tracing::debug!("Hysteria2 masquerade concurrency cap reached; dropping request");
        return;
    };
    crate::client_tasks::spawn_client_task(async move {
        let _task_permit = task_permit;
        // Bounded: a prober that never finishes its request stream
        // must not pin the task (and its buffers) forever.
        let served = tokio::time::timeout(
            Duration::from_secs(30),
            masquerade::serve_masquerade(config.as_ref(), &limiter, request, &mut stream),
        )
        .await;
        match served {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::debug!(?error, "Hysteria2 masquerade request failed");
            }
            Err(_) => {
                tracing::debug!("Hysteria2 masquerade request timed out");
            }
        }
    });
}

fn random_hysteria_padding() -> Result<String> {
    Ok(String::from_utf8_lossy(&random_hysteria_padding_bytes()?).into_owned())
}

fn random_hysteria_padding_bytes() -> Result<Vec<u8>> {
    let mut len = [0u8; 1];
    getrandom::fill(&mut len).context("generate Hysteria2 padding length")?;
    let len = 16 + usize::from(len[0] % 48);
    let mut padding = vec![0u8; len];
    getrandom::fill(&mut padding).context("generate Hysteria2 padding")?;
    for byte in &mut padding {
        *byte = b'A' + (*byte % 26);
    }
    Ok(padding)
}

async fn handle_hy2_tcp_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    session: CoreSession,
    cc_rx: &str,
    udp_enabled: bool,
    peer: SocketAddr,
) -> Result<()> {
    let stream_id = recv.id();
    let stream_started = Instant::now();
    // Dispatch on the first varint like the reference HTTP/3
    // stream hijacker: 0x401 is a TCP proxy request, 0x01 is an
    // HTTP/3 HEADERS frame (duplicate auth request from a client
    // retry/race on an already-authenticated connection).
    // Rejecting the latter as a proxy request and answering with
    // TCP-response bytes corrupts the client's HTTP/3 layer and
    // can tear down the whole connection.
    // One shared preface deadline for classification + target.
    let preface_deadline = tokio::time::Instant::now() + crate::io_util::HANDSHAKE_TIMEOUT;
    let request_id = match tokio::time::timeout_at(preface_deadline, read_varint(&mut recv))
        .await
        .context("Hysteria2 stream preface timed out")
        .and_then(|result| result)
    {
        Ok(request_id) => request_id,
        Err(error) => {
            write_tcp_response(&mut send, 1, &error.to_string()).await?;
            let _ = send.finish();
            return Err(error);
        }
    };
    let stream_kind = match request_id {
        HY2_TCP_REQUEST_ID => "tcp_proxy",
        H3_HEADERS_FRAME_TYPE => "h3_headers",
        _ => "unknown",
    };
    tracing::debug!(
        %peer,
        stage = "bidi_stream_classified",
        stream = ?stream_id,
        stream_kind,
        request_id = format_args!("{request_id:#x}"),
        stream_elapsed_ms = elapsed_ms(stream_started),
        "Hysteria2 bidirectional stream classified"
    );
    if request_id == H3_HEADERS_FRAME_TYPE {
        tracing::debug!(
            %peer,
            stage = "post_auth_h3_request",
            stream = ?stream_id,
            stream_elapsed_ms = elapsed_ms(stream_started),
            "Hysteria2 post-auth HTTP/3 request stream; answering auth-ok"
        );
        tokio::time::timeout_at(
            preface_deadline,
            handle_post_auth_headers_frame(&mut recv, &mut send, cc_rx, udp_enabled),
        )
        .await
        .context("Hysteria2 post-auth headers preface timed out")??;
        let _ = send.finish();
        return Ok(());
    }
    let target = match tokio::time::timeout_at(
        preface_deadline,
        read_tcp_request_after_id(&mut recv, request_id),
    )
    .await
    .context("Hysteria2 stream preface timed out")
    .and_then(|result| result)
    {
        Ok(target) => target,
        Err(error) => {
            tracing::warn!(
                %peer,
                stage = "bidi_stream_rejected",
                stream = ?stream_id,
                stream_kind,
                request_id = format_args!("{request_id:#x}"),
                stream_elapsed_ms = elapsed_ms(stream_started),
                "Hysteria2 stream rejected: {error:#}"
            );
            write_tcp_response(&mut send, 1, &error.to_string()).await?;
            let _ = send.finish();
            return Err(error);
        }
    };
    tracing::debug!(
        %peer,
        stage = "tcp_proxy_request",
        stream = ?stream_id,
        target = %target_name(&target),
        stream_elapsed_ms = elapsed_ms(stream_started),
        "Hysteria2 TCP proxy request"
    );
    if session.is_cancelled() {
        let _ = send.finish();
        return Err(anyhow::anyhow!("core session cancelled"));
    }
    let dial_started = Instant::now();
    let remote = match crate::server_routing::dial_tcp_routed(&session, &target, &mut recv).await {
        Ok(remote) => remote,
        Err(error) => {
            tracing::warn!(
                %peer,
                stage = "tcp_dial_failed",
                stream = ?stream_id,
                target = %target_name(&target),
                dial_elapsed_ms = elapsed_ms(dial_started),
                stream_elapsed_ms = elapsed_ms(stream_started),
                "Hysteria2 TCP dial failed: {error:#}"
            );
            let detail = format!("{error:#}");
            write_tcp_response(&mut send, 1, &detail).await?;
            let _ = send.finish();
            return Err(error).with_context(|| {
                format!("connect Hysteria2 destination {}", target_name(&target))
            });
        }
    };
    write_tcp_response(&mut send, 0, "").await?;
    tracing::debug!(
        %peer,
        stage = "tcp_proxy_connected",
        stream = ?stream_id,
        target = %target_name(&target),
        dial_elapsed_ms = elapsed_ms(dial_started),
        stream_elapsed_ms = elapsed_ms(stream_started),
        "Hysteria2 TCP proxy connected; relaying"
    );
    let (remote_reader, remote_writer) = tokio::io::split(remote);
    relay_split_counted(
        recv,
        send,
        remote_reader,
        remote_writer,
        session,
        "Hysteria2",
    )
    .await
}

async fn handle_server_udp_datagrams(
    connection: quinn::Connection,
    sessions: ServerUdpSessions,
    fragments: ServerUdpFragments,
    session: CoreSession,
) {
    let mut cleanup = tokio::time::interval(UDP_FRAGMENT_TIMEOUT);
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let datagram = match tokio::select! {
            _ = session.cancelled() => return,
            _ = cleanup.tick() => { cleanup_server_udp_state(&sessions, &fragments).await; continue; }
            datagram = connection.read_datagram() => datagram,
        } {
            Ok(datagram) => datagram,
            Err(error) => {
                debug_connection_closed_as_udp_end(error);
                return;
            }
        };
        let message = match decode_udp_message(&datagram) {
            Ok(message) => message,
            Err(error) => {
                tracing::debug!(?error, "invalid Hysteria2 UDP datagram");
                continue;
            }
        };
        let message = match reassemble_udp_message(message, &fragments).await {
            Ok(Some(message)) => message,
            Ok(None) => continue,
            Err(error) => {
                tracing::debug!(?error, "invalid Hysteria2 UDP fragment");
                continue;
            }
        };
        let target = match parse_host_port(&message.address) {
            Ok(target) => target,
            Err(error) => {
                tracing::debug!(?error, address = %message.address, "parse Hysteria2 UDP target failed");
                continue;
            }
        };
        let udp_session = match get_or_create_server_udp_session(
            message.session_id,
            &connection,
            &sessions,
            session.clone(),
        )
        .await
        {
            Ok(Some(session)) => session,
            Ok(None) => {
                tracing::debug!(
                    session_id = message.session_id,
                    "Hysteria2 UDP session limit reached; dropping datagram"
                );
                continue;
            }
            Err(error) => {
                tracing::warn!(
                    ?error,
                    session_id = message.session_id,
                    "create Hysteria2 UDP session failed"
                );
                continue;
            }
        };
        // Enqueue only: the per-session sender task performs the
        // routed, billed send. A full queue drops this datagram
        // rather than stalling dispatch for every other session.
        if udp_session
            .outbound
            .try_send((target, message.payload))
            .is_err()
            && let Some(total) = udp_session.drops.record()
        {
            tracing::debug!(
                session_id = message.session_id,
                total,
                "Hysteria2 UDP outbound queue full; dropping datagrams"
            );
        }
        *udp_session
            .last_seen
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }
}

/// `Ok(None)` = session cap reached; caller drops the datagram.
async fn get_or_create_server_udp_session(
    session_id: u32,
    connection: &quinn::Connection,
    sessions: &ServerUdpSessions,
    core: CoreSession,
) -> Result<Option<Arc<ServerUdpSession>>> {
    {
        let mut sessions = sessions.lock().await;
        if let Some(session) = sessions.get(&session_id).cloned() {
            if !session.is_dead() {
                return Ok(Some(session));
            }
            sessions.remove(&session_id);
        }
        if !udp_session_creation_allowed(sessions.len()) {
            return Ok(None);
        }
    }
    let socket = Arc::new(crate::server_routing::RoutedUdpSocket::bind_dual_stack().await?);
    let last_seen = Arc::new(StdMutex::new(Instant::now()));
    let response_socket = socket.clone();
    let response_connection = connection.clone();
    let response_core = core.clone();
    let response_last_seen = last_seen.clone();
    let handle = crate::client_tasks::spawn_client_task(async move {
        if let Err(error) = relay_server_udp_responses(
            session_id,
            response_socket,
            response_connection,
            response_core,
            response_last_seen,
        )
        .await
        {
            tracing::warn!(?error, session_id, "Hysteria2 UDP response relay failed");
        }
    });
    let (outbound, mut outbound_rx) = mpsc::channel::<(ProxyTarget, Bytes)>(UDP_OUTBOUND_QUEUE);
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
                    session_id,
                    target = %target_name(&target),
                    "send Hysteria2 UDP payload failed"
                );
            }
        }
    });
    let session = Arc::new(ServerUdpSession {
        last_seen,
        drops: crate::io_util::DropCounter::new(),
        outbound,
        response_handle: StdMutex::new(handle),
        send_handle: StdMutex::new(send_handle),
    });
    {
        let mut sessions = sessions.lock().await;
        if let Some(existing) = sessions.get(&session_id).cloned() {
            if !existing.is_dead() {
                return Ok(Some(existing));
            }
            sessions.remove(&session_id);
        }
        // Re-check at insert: concurrent creators must not
        // overshoot the cap. Dropping `session` aborts its
        // response/send tasks via Drop.
        if !udp_session_creation_allowed(sessions.len()) {
            return Ok(None);
        }
        sessions.insert(session_id, session.clone());
    }
    Ok(Some(session))
}

async fn relay_server_udp_responses(
    session_id: u32,
    socket: Arc<crate::server_routing::RoutedUdpSocket>,
    connection: quinn::Connection,
    core: CoreSession,
    last_seen: Arc<StdMutex<Instant>>,
) -> Result<()> {
    // Packet ids only need uniqueness within (session, id)
    // fragment reassembly; a per-session counter avoids the
    // process-global atomic every downlink packet used to hit.
    let mut next_packet_id: u16 = 1;
    loop {
        let (source, payload) = tokio::select! {
            _ = core.cancelled() => return Ok(()),
            closed = connection.closed() => { debug_connection_closed_as_udp_end(closed); return Ok(()); }
            result = socket.recv() => result.context("receive Hysteria2 UDP response")?,
        };
        *last_seen.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
        // Encode before charging so an encode failure does not
        // bill an undelivered packet; refund the unsent fragment
        // payload if a datagram send fails (mirrors Hysteria).
        let packet_id = next_packet_id;
        next_packet_id = next_packet_id.wrapping_add(1);
        let datagrams = encode_udp_datagrams(
            session_id,
            packet_id,
            &target_name(&source),
            &payload,
            connection.max_datagram_size(),
        )?;
        core.record_download(payload.len()).await?;
        let mut unsent = payload.len();
        for (datagram, chunk_len) in datagrams {
            match connection.send_datagram(datagram) {
                Ok(()) => unsent -= chunk_len,
                Err(error) => {
                    // Transient queue-full drops one packet; it
                    // must not kill the session and change the
                    // NAT mapping. Closed connection ends loop.
                    core.unrecord_download(unsent);
                    if connection.close_reason().is_some() {
                        return Ok(());
                    }
                    tracing::debug!(
                        ?error,
                        session_id,
                        "send Hysteria2 UDP response datagram failed"
                    );
                    break;
                }
            }
        }
    }
}

async fn cleanup_server_udp_state(sessions: &ServerUdpSessions, fragments: &ServerUdpFragments) {
    cleanup_udp_fragments(fragments).await;
    let now = Instant::now();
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

async fn authenticate_client(
    sender: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    config: &Hysteria2ClientConfig,
) -> Result<bool> {
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(AUTH_URI)
        .header("Hysteria-Auth", config.password.as_str())
        .header("Hysteria-CC-RX", client_cc_rx(config))
        .header("Hysteria-Padding", random_hysteria_padding()?)
        .body(())
        .context("build Hysteria2 auth request")?;
    let mut stream = sender
        .send_request(request)
        .await
        .context("send Hysteria2 auth request")?;
    stream
        .finish()
        .await
        .context("finish Hysteria2 auth request")?;
    let response = stream
        .recv_response()
        .await
        .context("read Hysteria2 auth response")?;
    ensure!(
        response.status().as_u16() == 233,
        "Hysteria2 authentication rejected with HTTP {}",
        response.status()
    );
    ensure!(
        response.headers().get_all("Hysteria-UDP").iter().count() <= 1,
        "Hysteria2 auth response duplicates Hysteria-UDP"
    );
    if let Some(cc_rx) = response
        .headers()
        .get("Hysteria-CC-RX")
        .and_then(|value| value.to_str().ok())
    {
        ensure!(
            cc_rx.trim().bytes().all(|b| b.is_ascii_digit()) && !cc_rx.trim().is_empty(),
            "Hysteria2 auth response has invalid Hysteria-CC-RX"
        );
    }
    match response
        .headers()
        .get("Hysteria-UDP")
        .and_then(|value| value.to_str().ok())
    {
        None => Ok(false),
        Some(value) if value.eq_ignore_ascii_case("true") => Ok(true),
        Some(value) if value.eq_ignore_ascii_case("false") => Ok(false),
        Some(value) => bail!("Hysteria2 auth response has invalid Hysteria-UDP {value:?}"),
    }
}

fn client_cc_rx(config: &Hysteria2ClientConfig) -> String {
    config
        .download_bandwidth
        .map(|mbps| mbps.saturating_mul(125_000).to_string())
        .unwrap_or_else(|| "0".to_string())
}

fn build_client_endpoint(config: &Hysteria2ClientConfig, bind_ipv6: bool) -> Result<Endpoint> {
    let transport_config = hy2_transport_config(&config.congestion_control)?;
    let mut tls = if let Some(fingerprint) = config
        .certificate_fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(
                tls::CertificateFingerprintVerifier::from_sha256(fingerprint)?,
            ))
            .with_no_client_auth()
    } else if config.insecure {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(tls::InsecureVerifier))
            .with_no_client_auth()
    } else if !config.pinned_cert_sha256.is_empty() {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(
                tls::CertificatePinsVerifier::from_sha256_values(&config.pinned_cert_sha256)?,
            ))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        if !config.disable_system_roots {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        for path in &config.ca_cert_paths {
            for cert in tls::load_certs(path)? {
                roots.add(cert).with_context(|| {
                    format!("add Hysteria2 custom root certificate {}", path.display())
                })?;
            }
        }
        for (index, pem) in config.ca_certificates.iter().enumerate() {
            for cert in tls::load_certs_from_pem(
                &format!("Hysteria2 inline custom root certificate {}", index + 1),
                pem,
            )? {
                roots.add(cert).with_context(|| {
                    format!("add Hysteria2 inline custom root certificate {}", index + 1)
                })?;
            }
        }
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    tls.alpn_protocols = vec![H3_ALPN.to_vec()];
    let quic_tls = QuicClientConfig::try_from(Arc::new(tls))
        .context("build Hysteria2 QUIC TLS client config")?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_tls));
    client_config.transport_config(Arc::new(transport_config));
    let socket = bind_client_udp_socket(bind_ipv6)?;
    if let Some(obfs) = salamander_config(config.obfs.as_deref(), config.obfs_password.as_deref())?
    {
        let socket = SalamanderUdpSocket::new(socket, obfs)
            .context("wrap Hysteria2 salamander UDP socket")?;
        let mut endpoint = Endpoint::new_with_abstract_socket(
            quic::server_endpoint_config(),
            None,
            Arc::new(socket),
            Arc::new(quinn::TokioRuntime),
        )
        .context("bind Hysteria2 salamander UDP endpoint")?;
        endpoint.set_default_client_config(client_config);
        return Ok(endpoint);
    }
    let mut endpoint = Endpoint::new(
        quic::server_endpoint_config(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .context("bind Hysteria2 UDP endpoint")?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}

/// Server ALPN: h3 only, matching sing-box. Hy2 is HTTP/3; if
/// h2/http/1.1 are also offered, clients that list them first
/// (e.g. Shadowrocket carrying the panel's generic TLS ALPN)
/// can end up with alpn="h2" selected — auth then succeeds but
/// the client never opens TCP streams and the connection times
/// out. Panel/configured ALPN values are deliberately ignored
/// on the server side (both rustls and BoringSSL/ECH paths go
/// through `quic::server_crypto` with this list); a client that
/// does not offer h3 fails the handshake, as with sing-box.
fn server_alpn_protocols() -> Vec<Vec<u8>> {
    vec![H3_ALPN.to_vec()]
}

fn build_server_endpoint(
    socket: std::net::UdpSocket,
    config: &Hysteria2ServerConfig,
) -> Result<Endpoint> {
    let crypto = quic::server_crypto(
        tls::present_path(&config.cert_path),
        tls::present_path(&config.key_path),
        &config.certificates,
        config.key.as_deref(),
        "Hysteria2 server TLS",
        server_alpn_protocols(),
        &config.ech,
    )?;
    let mut server_config = quinn::ServerConfig::with_crypto(crypto);
    server_config.transport_config(Arc::new(hy2_transport_config(&config.congestion_control)?));
    if let Some(obfs) = salamander_config(config.obfs.as_deref(), config.obfs_password.as_deref())?
    {
        let socket = SalamanderUdpSocket::new(socket, obfs)
            .context("wrap Hysteria2 salamander UDP server socket")?;
        return Endpoint::new_with_abstract_socket(
            quic::server_endpoint_config(),
            Some(server_config),
            Arc::new(socket),
            Arc::new(quinn::TokioRuntime),
        )
        .context("bind Hysteria2 salamander server endpoint");
    }
    Endpoint::new(
        quic::server_endpoint_config(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .context("bind Hysteria2 server endpoint")
}

fn hy2_transport_config(congestion_control: &str) -> Result<quinn::TransportConfig> {
    let mut transport_config = quic::transport_config_with_idle_timeout(
        DEFAULT_QUIC_IDLE_TIMEOUT,
        "build Hysteria2 idle timeout",
    )?;
    transport_config
        // Client opens proxy TCP streams to the server: the limit
        // belongs in the shared config so the server side gets it
        // (quinn default is only 100, stalling stream 101+).
        .max_concurrent_bidi_streams(VarInt::from_u32(HY2_MAX_INCOMING_STREAMS))
        // Uni streams are only H3 control/QPACK (+ retry
        // duplicates); cap well below the bidi budget.
        .max_concurrent_uni_streams(VarInt::from_u32(64))
        .stream_receive_window(VarInt::from_u32(HY2_STREAM_RECEIVE_WINDOW))
        .receive_window(VarInt::from_u32(HY2_CONN_RECEIVE_WINDOW))
        .send_window(u64::from(HY2_CONN_RECEIVE_WINDOW))
        .datagram_receive_buffer_size(Some(HY2_DATAGRAM_BUFFER_SIZE))
        .datagram_send_buffer_size(HY2_DATAGRAM_BUFFER_SIZE);
    quic::apply_congestion_controller(
        &mut transport_config,
        congestion_control,
        QuicCongestion::Bbr,
        quic::BBR_RENO_CONGESTION_CONTROLS,
        "Hysteria2",
        "congestion_control",
    )?;
    Ok(transport_config)
}

fn bind_client_udp_socket(bind_ipv6: bool) -> Result<std::net::UdpSocket> {
    if bind_ipv6 {
        socket_protect::bind_tunnel_udp_std(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
            .or_else(|_| {
                socket_protect::bind_tunnel_udp_std(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                    0,
                ))
            })
            .context("bind Hysteria2 UDP socket")
    } else {
        socket_protect::bind_tunnel_udp_std(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            .context("bind Hysteria2 UDP socket")
    }
}

fn bind_server_udp_socket(addr: SocketAddr) -> Result<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind(addr)
        .with_context(|| format!("bind Hysteria2 server UDP socket on {addr}"))?;
    socket
        .set_nonblocking(true)
        .context("set Hysteria2 server UDP socket nonblocking")?;
    // Enlarged buffers only (no outbound bind_device on a listen
    // socket): kernel-default receive buffers drop under burst.
    socket_protect::configure_udp_socket_buffers(&socket2::SockRef::from(&socket));
    Ok(socket)
}

fn salamander_config(
    obfs: Option<&str>,
    password: Option<&str>,
) -> Result<Option<SalamanderConfig>> {
    let Some(obfs) = obfs.map(str::trim).filter(|value| !value.is_empty()) else {
        ensure!(
            password.unwrap_or_default().is_empty(),
            "Hysteria2 obfs password requires salamander obfs"
        );
        return Ok(None);
    };
    // Gecko is explicitly rejected, not silently treated as
    // salamander: its frame format (fragmented long-header packets
    // with msgID/chunkIdx/totalChunks/padLen headers inside the
    // salamander XOR layer) is not specified in any local
    // reference — xbnode's pinned sing-box fork implements only
    // salamander (`protocol/hysteria2/inbound.go` rejects other
    // obfs types) — so a byte-exact implementation cannot be
    // verified here. Faking it would break real gecko clients
    // silently; an explicit error lets the panel/operator see it.
    ensure!(
        obfs.eq_ignore_ascii_case("salamander"),
        "Hysteria2 obfs {obfs} is not implemented (only salamander); gecko is explicitly rejected"
    );
    // Password verbatim (only the obfs type name is trimmed):
    // a spaced salamander password must derive the same key as
    // the peer's untrimmed configuration.
    let password = password
        .filter(|value| !value.is_empty())
        .context("Hysteria2 salamander obfs password is required")?;
    Ok(Some(SalamanderConfig::new(password)?))
}

async fn resolve_host_addr(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    crate::io_util::lookup_host_timeout(host, port)
        .await
        .with_context(|| format!("resolve {host}:{port}"))?
        .into_iter()
        .next()
        .with_context(|| format!("{host}:{port} resolved to no addresses"))
}

async fn read_tcp_request_after_id<R>(reader: &mut R, request_id: u64) -> Result<ProxyTarget>
where
    R: AsyncRead + Unpin,
{
    ensure!(
        request_id == HY2_TCP_REQUEST_ID,
        "unsupported Hysteria2 request id {request_id:#x}"
    );
    let address_len = read_varint(reader).await?;
    ensure!(address_len > 0, "Hysteria2 address is required");
    ensure!(
        address_len <= MAX_ADDRESS_LEN,
        "Hysteria2 address is too long"
    );
    let mut address = vec![0u8; address_len as usize];
    reader
        .read_exact(&mut address)
        .await
        .context("read Hysteria2 target address")?;
    let padding_len = read_varint(reader).await?;
    ensure!(
        padding_len <= MAX_PADDING_LEN,
        "Hysteria2 padding is too long"
    );
    discard_exact(reader, padding_len as usize).await?;
    parse_host_port(std::str::from_utf8(&address).context("decode Hysteria2 target address")?)
}

/// Answer a post-auth HTTP/3 HEADERS frame (frame type already
/// consumed) with the Hy2 auth-ok response. The connection is
/// already authenticated, so a duplicate auth request gets the
/// same 233 response as the first one; the request header block
/// itself does not need QPACK decoding (which would require the
/// dynamic-table state owned by the HTTP/3 driver).
async fn handle_post_auth_headers_frame<R, W>(
    reader: &mut R,
    writer: &mut W,
    cc_rx: &str,
    udp_enabled: bool,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let frame_len = read_varint(reader)
        .await
        .context("read HEADERS frame length")?;
    ensure!(
        frame_len <= MAX_H3_HEADERS_FRAME_LEN,
        "Hysteria2 post-auth HEADERS frame too large: {frame_len}"
    );
    discard_exact(reader, frame_len as usize)
        .await
        .context("discard HEADERS frame")?;
    let padding = random_hysteria_padding()?;
    let block = encode_qpack_stateless_headers(&[
        (":status", "233"),
        ("hysteria-udp", if udp_enabled { "true" } else { "false" }),
        ("hysteria-cc-rx", cc_rx),
        ("hysteria-padding", &padding),
        ("content-length", "0"),
    ]);
    let mut frame = Vec::with_capacity(block.len() + 4);
    encode_varint(H3_HEADERS_FRAME_TYPE, &mut frame)?;
    encode_varint(block.len() as u64, &mut frame)?;
    frame.extend_from_slice(&block);
    writer
        .write_all(&frame)
        .await
        .context("write post-auth HEADERS response")?;
    writer.flush().await.context("flush HEADERS response")?;
    // Drain any trailing request frames (DATA padding body)
    // until the client half-closes, bounded, so dropping the
    // recv stream does not STOP_SENDING mid-request and error
    // the client's HTTP/3 layer.
    let drain = async {
        let mut buf = [0u8; 4096];
        let mut drained = 0usize;
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    drained += n;
                    if drained > 64 * 1024 {
                        break;
                    }
                }
            }
        }
        drained
    };
    let _ = tokio::time::timeout(Duration::from_secs(2), drain).await;
    Ok(())
}

/// Stateless QPACK header block (RFC 9204): Required Insert
/// Count 0, no dynamic-table references, literal field lines
/// without name references and without Huffman coding. Any
/// QPACK decoder accepts this regardless of dynamic-table state.
fn encode_qpack_stateless_headers(fields: &[(&str, &str)]) -> Vec<u8> {
    fn prefix_int(out: &mut Vec<u8>, prefix_bits: u32, prefix_value: u8, mut value: usize) {
        let max_prefix = (1usize << prefix_bits) - 1;
        if value < max_prefix {
            out.push(prefix_value | value as u8);
            return;
        }
        out.push(prefix_value | max_prefix as u8);
        value -= max_prefix;
        while value >= 128 {
            out.push((value % 128) as u8 | 0x80);
            value /= 128;
        }
        out.push(value as u8);
    }
    // Header block prefix: RIC=0, sign=0, delta base=0.
    let mut out = vec![0x00, 0x00];
    for (name, value) in fields {
        // Literal field line without name reference: 001 N=0 H=0,
        // name length as 3-bit prefix integer.
        prefix_int(&mut out, 3, 0x20, name.len());
        out.extend_from_slice(name.as_bytes());
        // Value: H=0, length as 7-bit prefix integer.
        prefix_int(&mut out, 7, 0x00, value.len());
        out.extend_from_slice(value.as_bytes());
    }
    out
}

async fn read_tcp_response(recv: &mut quinn::RecvStream) -> Result<()> {
    let status = recv
        .read_u8()
        .await
        .context("read Hysteria2 TCP response status")?;
    let message_len = read_varint(recv).await?;
    ensure!(
        message_len <= MAX_ADDRESS_LEN,
        "Hysteria2 TCP response message too long"
    );
    let mut message = vec![0u8; message_len as usize];
    if message_len > 0 {
        recv.read_exact(&mut message)
            .await
            .context("read Hysteria2 TCP response message")?;
    }
    let padding_len = read_varint(recv).await?;
    ensure!(
        padding_len <= MAX_PADDING_LEN,
        "Hysteria2 TCP response padding too long"
    );
    discard_exact(recv, padding_len as usize).await?;
    if status != 0 {
        bail!(
            "Hysteria2 TCP stream rejected: {}",
            String::from_utf8_lossy(&message)
        );
    }
    Ok(())
}

async fn write_tcp_response<W>(writer: &mut W, status: u8, message: &str) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut response = Vec::with_capacity(1 + message.len() + 2);
    response.push(status);
    encode_varint(message.len() as u64, &mut response)?;
    response.extend_from_slice(message.as_bytes());
    let padding = random_hysteria_padding_bytes()?;
    encode_varint(padding.len() as u64, &mut response)?;
    response.extend_from_slice(&padding);
    tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        writer.write_all(&response),
    )
    .await
    .context("write Hysteria2 TCP response timed out")?
    .context("write Hysteria2 TCP response")
}

pub fn encode_varint(value: u64, output: &mut Vec<u8>) -> Result<()> {
    if value < (1 << 6) {
        output.push(value as u8);
    } else if value < (1 << 14) {
        output.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < (1 << 30) {
        output.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else if value < (1 << 62) {
        output.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    } else {
        bail!("Hysteria2 varint value is too large: {value}");
    }
    Ok(())
}

pub async fn read_varint<R>(reader: &mut R) -> Result<u64>
where
    R: AsyncRead + Unpin,
{
    let first = reader.read_u8().await.context("read Hysteria2 varint")?;
    let len = 1usize << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for _ in 1..len {
        value = (value << 8) | u64::from(reader.read_u8().await.context("read Hysteria2 varint")?);
    }
    Ok(value)
}

fn read_varint_from_slice(bytes: &mut &[u8]) -> Result<u64> {
    ensure!(!bytes.is_empty(), "Hysteria2 varint is truncated");
    let first = bytes[0];
    let len = 1usize << (first >> 6);
    ensure!(bytes.len() >= len, "Hysteria2 varint is truncated");
    let mut value = u64::from(first & 0x3f);
    for byte in &bytes[1..len] {
        value = (value << 8) | u64::from(*byte);
    }
    *bytes = &bytes[len..];
    Ok(value)
}

async fn discard_exact<R>(reader: &mut R, length: usize) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut remaining = length;
    let mut buffer = [0u8; 1024];
    while remaining > 0 {
        let take = remaining.min(buffer.len());
        reader
            .read_exact(&mut buffer[..take])
            .await
            .context("discard Hysteria2 padding")?;
        remaining -= take;
    }
    Ok(())
}

fn decode_udp_message(datagram: &Bytes) -> Result<UdpMessage> {
    let mut bytes: &[u8] = datagram;
    ensure!(bytes.len() >= 8, "Hysteria2 UDP datagram is too short");
    let session_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let packet_id = u16::from_be_bytes([bytes[4], bytes[5]]);
    let fragment_id = bytes[6];
    let fragment_count = bytes[7];
    bytes = &bytes[8..];
    let address_len = read_varint_from_slice(&mut bytes)?;
    ensure!(address_len > 0, "Hysteria2 UDP address is required");
    ensure!(
        address_len <= MAX_ADDRESS_LEN,
        "Hysteria2 UDP address is too long"
    );
    ensure!(
        bytes.len() >= address_len as usize,
        "Hysteria2 UDP address is truncated"
    );
    let (address, payload) = bytes.split_at(address_len as usize);
    let payload_offset = datagram.len() - payload.len();
    Ok(UdpMessage {
        session_id,
        packet_id,
        fragment_id,
        fragment_count,
        address: std::str::from_utf8(address)
            .context("decode Hysteria2 UDP address")?
            .to_string(),
        payload: datagram.slice(payload_offset..),
    })
}
#[cfg(test)]
fn encode_udp_message(message: &UdpMessage) -> Result<Vec<u8>> {
    let address = message.address.as_bytes();
    let mut encoded = Vec::with_capacity(8 + address.len() + message.payload.len() + 8);
    encoded.extend_from_slice(&message.session_id.to_be_bytes());
    encoded.extend_from_slice(&message.packet_id.to_be_bytes());
    encoded.push(message.fragment_id);
    encoded.push(message.fragment_count);
    encode_varint(address.len() as u64, &mut encoded)?;
    encoded.extend_from_slice(address);
    encoded.extend_from_slice(&message.payload);
    Ok(encoded)
}

/// Encode straight to wire datagrams: the unfragmented common
/// case is one allocation + one payload copy (was payload
/// to_vec + encode copy + Bytes::from).
/// Returns each datagram with the payload bytes it carries, so
/// billing can refund exactly the unsent fragments on failure.
fn encode_udp_datagrams(
    session_id: u32,
    packet_id: u16,
    address: &str,
    payload: &[u8],
    max_datagram_size: Option<usize>,
) -> Result<Vec<(Bytes, usize)>> {
    let max_datagram_size = max_datagram_size.unwrap_or(usize::MAX);
    let header_len = encoded_udp_header_len(address)?;
    let encode_one = |fragment_id: u8, fragment_count: u8, chunk: &[u8]| -> Result<Bytes> {
        let mut encoded = Vec::with_capacity(header_len + chunk.len());
        encoded.extend_from_slice(&session_id.to_be_bytes());
        encoded.extend_from_slice(&packet_id.to_be_bytes());
        encoded.push(fragment_id);
        encoded.push(fragment_count);
        encode_varint(address.len() as u64, &mut encoded)?;
        encoded.extend_from_slice(address.as_bytes());
        encoded.extend_from_slice(chunk);
        Ok(Bytes::from(encoded))
    };
    if header_len + payload.len() <= max_datagram_size {
        return Ok(vec![(encode_one(0, 1, payload)?, payload.len())]);
    }
    ensure!(
        header_len < max_datagram_size,
        "Hysteria2 UDP datagram header exceeds peer limit"
    );
    let fragment_payload_len = max_datagram_size - header_len;
    let fragment_count = payload.len().div_ceil(fragment_payload_len);
    ensure!(
        fragment_count <= u8::MAX as usize,
        "Hysteria2 UDP packet requires too many fragments"
    );
    payload
        .chunks(fragment_payload_len)
        .enumerate()
        .map(|(index, chunk)| {
            Ok((
                encode_one(index as u8, fragment_count as u8, chunk)?,
                chunk.len(),
            ))
        })
        .collect()
}

fn encoded_udp_header_len(address: &str) -> Result<usize> {
    let mut varint = Vec::new();
    encode_varint(address.len() as u64, &mut varint)?;
    Ok(8 + varint.len() + address.len())
}

async fn reassemble_udp_message(
    message: UdpMessage,
    fragments: &Mutex<HashMap<(u32, u16), UdpFragmentBuffer>>,
) -> Result<Option<UdpMessage>> {
    ensure!(
        message.fragment_count > 0,
        "Hysteria2 UDP fragment_count must be positive"
    );
    ensure!(
        message.fragment_id < message.fragment_count,
        "Hysteria2 UDP fragment_id must be less than fragment_count"
    );
    ensure!(
        message.payload.len() <= MAX_UDP_PAYLOAD,
        "Hysteria2 UDP payload too large"
    );
    if message.fragment_count == 1 {
        return Ok(Some(message));
    }
    let key = (message.session_id, message.packet_id);
    let mut guard = fragments.lock().await;
    let now = Instant::now();
    if guard.len() >= MAX_PENDING_PACKETS
        || guard.get(&key).is_some_and(|entry| {
            now.saturating_duration_since(entry.created_at) >= UDP_FRAGMENT_TIMEOUT
        })
    {
        guard.retain(|_, entry| {
            now.saturating_duration_since(entry.created_at) < UDP_FRAGMENT_TIMEOUT
        });
    }
    ensure!(
        guard.len() < MAX_PENDING_PACKETS || guard.contains_key(&key),
        "Hysteria2 fragment map exceeded"
    );
    let entry = guard.entry(key).or_insert_with(|| UdpFragmentBuffer {
        address: message.address.clone(),
        created_at: Instant::now(),
        fragments: FragmentPayload::new(message.fragment_count),
    });
    ensure!(
        entry.fragments.count() == usize::from(message.fragment_count),
        "Hysteria2 UDP fragment_count changed for packet"
    );
    ensure!(
        entry.address == message.address,
        "Hysteria2 UDP fragment address changed for packet"
    );
    let Some(payload) = entry
        .fragments
        .insert(message.fragment_id, message.payload.to_vec())?
    else {
        return Ok(None);
    };
    let entry = guard
        .remove(&key)
        .expect("Hysteria2 fragment buffer exists");
    Ok(Some(UdpMessage {
        session_id: key.0,
        packet_id: key.1,
        fragment_id: 0,
        fragment_count: 1,
        address: entry.address,
        payload: Bytes::from(payload),
    }))
}

async fn cleanup_udp_fragments(fragments: &Mutex<HashMap<(u32, u16), UdpFragmentBuffer>>) {
    let now = Instant::now();
    fragments.lock().await.retain(|_, buffer| {
        now.saturating_duration_since(buffer.created_at) < UDP_FRAGMENT_TIMEOUT
    });
}

fn debug_connection_closed_as_udp_end(error: quinn::ConnectionError) {
    match error {
        quinn::ConnectionError::ApplicationClosed(_)
        | quinn::ConnectionError::LocallyClosed
        | quinn::ConnectionError::ConnectionClosed(_) => {}
        error => tracing::warn!(?error, "Hysteria2 UDP datagram receiver stopped"),
    }
}

fn parse_host_port(value: &str) -> Result<ProxyTarget> {
    // No whitespace trimming: " example.com : 443 " is not a
    // target any client legitimately sends (audit9 L-14).
    ensure!(
        !value.chars().any(|c| c.is_whitespace() || c.is_control()),
        "Hysteria2 target address contains whitespace"
    );
    if let Ok(addr) = value.parse::<SocketAddr>() {
        ensure!(addr.port() != 0, "Hysteria2 target port is zero");
        return Ok(ProxyTarget::Ip(addr).canonicalized());
    }
    let (host, port) = value
        .rsplit_once(':')
        .context("Hysteria2 target address must be host:port")?;
    let port_text = port;
    ensure!(
        !port_text.is_empty() && port_text.bytes().all(|b| b.is_ascii_digit()),
        "Hysteria2 target port must be decimal digits"
    );
    let port = port_text
        .parse::<u16>()
        .context("parse Hysteria2 target port")?;
    ensure!(port != 0, "Hysteria2 target port is zero");
    ensure!(!host.is_empty(), "Hysteria2 target host is required");
    ensure!(
        !host.contains(['@', '/', ' ', '\t']),
        "Hysteria2 target host is invalid"
    );
    let bracketed = host.starts_with('[');
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    match host.parse::<IpAddr>() {
        Ok(ip) => Ok(ProxyTarget::Ip(SocketAddr::new(ip, port)).canonicalized()),
        Err(_) => {
            ensure!(
                !bracketed,
                "bracketed Hysteria2 target must be an IP literal"
            );
            let target = ProxyTarget::Domain(host.to_string(), port);
            target.validate()?;
            Ok(target.canonicalized())
        }
    }
}

fn salamander_xor(
    password: &[u8],
    salt: &[u8; SALAMANDER_SALT_LEN],
    input: &[u8],
    output: &mut [u8],
) {
    debug_assert_eq!(input.len(), output.len());
    let key = salamander_key(password, salt);
    for (index, (plain, cipher)) in output.iter_mut().zip(input).enumerate() {
        *plain = *cipher ^ key[index % SALAMANDER_KEY_LEN];
    }
}

fn salamander_key(password: &[u8], salt: &[u8; SALAMANDER_SALT_LEN]) -> [u8; SALAMANDER_KEY_LEN] {
    let mut key = [0u8; SALAMANDER_KEY_LEN];
    let mut hasher = Blake2bVar::new(SALAMANDER_KEY_LEN).expect("valid BLAKE2b output length");
    hasher.update(password);
    hasher.update(salt);
    hasher
        .finalize_variable(&mut key)
        .expect("valid BLAKE2b output buffer length");
    key
}

#[cfg(test)]
mod tests;
