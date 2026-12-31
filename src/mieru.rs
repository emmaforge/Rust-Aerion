use crate::core::{CoreSession, CoreUser, ProxyCore, relay_bidirectional_counted};
use crate::protocol::{canonicalize_socket_addr, target_name};
use crate::socket_protect;
use crate::task_abort::TaskAbort;
use crate::uot;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, split};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::Instant;

mod congestion;
mod crypto;
mod pattern;
mod socks;
mod wire;

use congestion::Cubic;
use crypto::{
    MieruCipher, check_user_from_hint, current_mieru_key, hash_mieru_password, mieru_key_epoch,
};
pub use pattern::{
    MieruNoncePattern, MieruNonceType, MieruPaddingPattern, MieruTcpFragment, MieruTrafficPattern,
};
use pattern::{random_padding, write_with_possible_fragment};
use socks::{
    SOCKS_CMD_CONNECT, SOCKS_CMD_UDP_ASSOCIATE, SOCKS_NO_ACCEPTABLE, SOCKS_NO_AUTH, SOCKS_VERSION,
    SocksRequest, read_packet_over_stream, read_socks_greeting, read_socks_request,
    read_socks_request_raw, read_socks_response_raw, write_packet_over_stream_counted,
    write_socks_reply_with_bind,
};
use wire::{
    ACK_CLIENT_TO_SERVER, ACK_SERVER_TO_CLIENT, ACK_WINDOW_SIZE, CLOSE_CONN_REQUEST,
    CLOSE_CONN_RESPONSE, CLOSE_SESSION_REQUEST, CLOSE_SESSION_RESPONSE, DATA_CLIENT_TO_SERVER,
    DATA_SERVER_TO_CLIENT, MAX_PDU, MAX_SESSION_OPEN_PAYLOAD, MieruDataAckMetadata, MieruMetadata,
    MieruReplayCache, MieruSegment, MieruSessionMetadata, OPEN_SESSION_REQUEST,
    OPEN_SESSION_RESPONSE, PACKET_METADATA_LEN, PACKET_OVERHEAD, PACKET_RETRANSMIT_INTERVAL_MS,
    STATUS_OK, decode_mieru_packet_segment, decode_mieru_packet_segment_for_server,
    encode_mieru_packet_segment, read_first_server_segment, read_mieru_segment,
    replay_checked_protocol,
};

/// UDP (packet) sessions with no inbound segment for this long
/// are expired: heartbeats arrive every ~5s, so 120s is 24
/// missed beats. Without expiry a vanished/spoofed peer pinned
/// the session, its socket and a heartbeat stream forever.
const PACKET_SESSION_IDLE_SECS: u64 = 120;
/// Concurrent packet-server packet handlers. Excess packets are
/// dropped (UDP retransmission recovers) instead of queueing
/// unboundedly behind trial decryption.
const MAX_PACKET_HANDLERS: usize = 256;
/// Staging depth between the stream read loop and one session's
/// receive-budget wait (see route_session_segment).
const STREAM_STAGING_QUEUE: usize = 64;

fn unix_secs_now() -> u64 {
    // Monotonic seconds (name kept for call sites): idle expiry
    // must not jump with wall-clock adjustments.
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

fn next_entry_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

pub const MIERU_DEFAULT_MTU: usize = 1400;
const DEFAULT_MTU: usize = MIERU_DEFAULT_MTU;
const NONCE_LEN: usize = 24;
const AEAD_OVERHEAD: usize = 16;
pub const MIERU_KEY_LEN: usize = 32;
const KEY_LEN: usize = MIERU_KEY_LEN;
const KEY_ITER: usize = 64;
const KEY_REFRESH_SECS: u64 = 120;
const MAX_PENDING_SEGMENTS: usize = 1024;
const SESSION_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);
const SESSION_HEARTBEAT_JITTER_MS: i32 = 1000;
const SESSION_CLEAN_INTERVAL: Duration = Duration::from_secs(5);
const PACKET_TX_COUNT_LIMIT: u8 = 20;
const PACKET_SOCKET_BUFFER: usize = 4 * 1024 * 1024;
const MAX_PACKET_PEERS: usize = 1024;
/// Sessions per session table (one TCP underlay, the shared UDP
/// packet-server table, or a client underlay). Session ids are
/// client-chosen u32, so without a cap one authenticated
/// client could pin unbounded sockets/tasks/buffers.
const MAX_MIERU_SESSIONS: usize = 1024;

fn mieru_session_table_full(current: usize) -> bool {
    current >= MAX_MIERU_SESSIONS
}
/// Bounded per-session outbound command queue. Data commands
/// are already capped by the session send-budget semaphore
/// (8 permits, held until the output task sends), but Ack
/// commands are generated per received segment: a peer
/// flooding data/acks behind a stalled writer queued them
/// without limit. Capacity leaves ample room above the Data
/// cap plus Close/SendSegment; Ack commands additionally drop
/// once the queue is SESSION_OUTBOUND_ACK_DEPTH deep (below),
/// so they can never crowd Data/Close out.
const SESSION_OUTBOUND_QUEUE: usize = 64;
const SESSION_OUTBOUND_ACK_DEPTH: usize = 32;

/// Enqueue an Ack-class command, dropping it when the outbound
/// queue is already deep. Acks are cumulative and superseded
/// by the next one (and by the window fields on Data/heartbeat
/// segments), so dropping under congestion is safe; queueing
/// them unboundedly behind a stalled writer is not.
fn try_send_ack_command(tx: &mpsc::Sender<SessionCommand>, command: SessionCommand) {
    let depth = tx.max_capacity().saturating_sub(tx.capacity());
    if depth < SESSION_OUTBOUND_ACK_DEPTH {
        let _ = tx.try_send(command);
    }
}
const PACKET_PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const SESSION_RECEIVE_BYTES: usize = 1024 * 1024;
const RECEIVE_ITEM_OVERHEAD: usize = std::mem::size_of::<ReceivedPayload>() + 64;
/// Bounded inbound queue depth. Every queued payload holds a
/// ReceiveFlow permit of at least RECEIVE_ITEM_OVERHEAD bytes
/// against SESSION_RECEIVE_BYTES, so the byte budget already
/// caps live items below this depth; the channel bound is a
/// hard backstop that can never be the binding constraint in
/// correct operation (try_send failure drops + frees permit).
const SESSION_INBOUND_QUEUE: usize = SESSION_RECEIVE_BYTES / RECEIVE_ITEM_OVERHEAD + 16;

#[derive(Clone)]
pub struct MieruUser {
    pub username: String,
    pub password: String,
    pub hashed_password: Option<[u8; MIERU_KEY_LEN]>,
}
impl std::fmt::Debug for MieruUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MieruUser").finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct MieruClientConfig {
    pub listen: SocketAddr,
    pub server_host: String,
    pub server_port: u16,
    pub username: String,
    pub password: String,
    pub hashed_password: Option<[u8; MIERU_KEY_LEN]>,
    pub mtu: usize,
    /// SOCKS UDP associate gate (mihomo `udp`).
    pub udp: bool,
    pub transport: MieruTransport,
    pub traffic_pattern: Option<MieruTrafficPattern>,
}
impl std::fmt::Debug for MieruClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MieruClientConfig").finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct MieruServerConfig {
    pub listen: SocketAddr,
    /// Standalone servers block private/reserved destinations
    /// (SSRF guard) unless this is set. Ignored when an embedder
    /// installs its own router on the core (NodeRS path).
    pub allow_private_destinations: bool,
    pub username: String,
    pub password: String,
    pub users: Vec<MieruUser>,
    pub mtu: usize,
    pub user_hint_mandatory: bool,
    pub transport: MieruTransport,
    pub traffic_pattern: Option<MieruTrafficPattern>,
}
impl std::fmt::Debug for MieruServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MieruServerConfig").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub enum MieruTransport {
    #[default]
    Tcp,
    Udp,
}

#[derive(Clone)]
struct MieruUserSecret {
    username: String,
    password: String,
    hashed_password: [u8; KEY_LEN],
}
impl std::fmt::Debug for MieruUserSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MieruUserSecret").finish_non_exhaustive()
    }
}

struct MieruStreamWriter<W = OwnedWriteHalf> {
    inner: W,
    cipher: Option<MieruCipher>,
    traffic_pattern: Option<MieruTrafficPattern>,
    buffer: Vec<u8>,
}

struct MieruPacketWriter {
    socket: Arc<UdpSocket>,
    peer: Option<SocketAddr>,
    candidates: Vec<SocketAddr>,
    cipher: MieruCipher,
    mtu: usize,
    traffic_pattern: Option<MieruTrafficPattern>,
    family_fallback: bool,
}

struct MieruPacketPeer {
    cipher: MieruCipher,
    user: MieruUserSecret,
    writer: Arc<Mutex<MieruAnyWriter>>,
    key_epoch: u64,
    last_rx: Instant,
}

impl MieruPacketPeer {
    fn decode(
        &self,
        packet: &[u8],
        key_epoch: u64,
        user_hint_mandatory: bool,
        replay: &MieruReplayCache,
    ) -> Result<MieruSegment> {
        ensure!(
            self.key_epoch == key_epoch,
            "Mieru cached key epoch expired"
        );
        ensure!(
            packet.len() >= PACKET_METADATA_LEN,
            "Mieru packet is too short"
        );
        ensure!(
            !user_hint_mandatory
                || check_user_from_hint(self.user.username.as_bytes(), &packet[..NONCE_LEN]),
            "Mieru UDP user hint did not match cached user"
        );
        // Packet ciphers are stateless (nonce travels with the
        // packet), so decode on a clone: callers can drop the
        // peers lock before the AEAD work.
        let mut cipher = self.cipher.clone();
        let segment = decode_mieru_packet_segment(&mut cipher, packet)?;
        if replay_checked_protocol(segment.metadata.protocol()) {
            replay.check_and_store(&self.user.hashed_password, &packet[..PACKET_METADATA_LEN])?;
        }
        Ok(segment)
    }
}

fn configure_mieru_packet_socket(socket: &UdpSocket) -> Result<()> {
    let socket = socket2::SockRef::from(socket);
    socket
        .set_recv_buffer_size(PACKET_SOCKET_BUFFER)
        .context("set Mieru UDP receive buffer")?;
    socket
        .set_send_buffer_size(PACKET_SOCKET_BUFFER)
        .context("set Mieru UDP send buffer")?;
    Ok(())
}

enum MieruAnyWriter {
    Stream(MieruStreamWriter),
    Packet(MieruPacketWriter),
}

type SendPermitFuture =
    Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, tokio::sync::AcquireError>> + Send>>;
type SendReserveFuture = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<SessionCommand>, mpsc::error::SendError<()>>>
            + Send,
    >,
>;

pub struct MieruSession {
    // Inbound is byte-bounded by the ReceiveFlow semaphore
    // (every queued payload holds a permit against
    // SESSION_RECEIVE_BYTES) and depth-bounded by
    // SESSION_INBOUND_QUEUE as a hard backstop.
    inbound: mpsc::Receiver<ReceivedPayload>,
    outbound: mpsc::Sender<SessionCommand>,
    read_buffer: Vec<u8>,
    read_pos: usize,
    read_permit: Option<OwnedSemaphorePermit>,
    receive_flow: Option<(Arc<ReceiveFlow>, u8)>,
    close_sent: bool,
    send_budget: Arc<Semaphore>,
    send_permit: Option<SendPermitFuture>,
    /// Send-budget permit held while waiting for an outbound
    /// queue slot, and that slot reservation itself: Data must
    /// backpressure (Pending), never drop or error, when the
    /// bounded outbound queue is momentarily full.
    send_budget_permit: Option<OwnedSemaphorePermit>,
    send_reserve: Option<SendReserveFuture>,
}

#[derive(Debug)]
enum SessionCommand {
    Data(Vec<u8>, OwnedSemaphorePermit),
    SendSegment(MieruSegment),
    SendAck { protocol: u8, immediate: bool },
    PeerAck { un_ack_seq: u32, window_size: u16 },
    Close,
}

#[derive(Clone)]
struct ClientUnderlay {
    writer: Arc<Mutex<MieruAnyWriter>>,
    sessions: MieruSessionMap,
    reliable: bool,
    closed: Arc<Mutex<Option<String>>>,
    had_session: Arc<AtomicBool>,
    abort: Arc<TaskAbort>,
}

struct SharedMieruClientSession {
    config: MieruClientConfig,
    underlay: Mutex<Option<ClientUnderlay>>,
}

/// Authenticated identity a server session is bound to: username plus the
/// hashed password the packet was authenticated with. Session IDs are only
/// 32 bits and chosen by the client, so routing by ID alone would let any
/// authenticated user inject into, close, or redirect another user's UDP
/// session by guessing its ID. `None` marks client-side entries, whose map
/// is private to one underlay.
type MieruSessionOwner = (Arc<str>, [u8; KEY_LEN]);

#[derive(Clone)]
struct MieruSessionEntry {
    /// Unique per entry instance: a stale output task must not
    /// remove a same-owner successor that reused the session ID.
    id: u64,
    /// Last inbound segment time (unix secs), for UDP idle expiry.
    last_active: Arc<AtomicU64>,
    inbound: mpsc::Sender<ReceivedPayload>,
    outbound: mpsc::Sender<SessionCommand>,
    ordered: bool,
    recv: Arc<Mutex<MieruReceiveState>>,
    flow: Arc<ReceiveFlow>,
    writer: Arc<Mutex<MieruAnyWriter>>,
    owner: Option<MieruSessionOwner>,
    /// Stream (unordered) sessions: staging queue drained by a
    /// per-session router task so waiting for this session's
    /// receive budget does not stall the underlay read loop.
    staging: Option<mpsc::Sender<(Vec<u8>, u32)>>,
}

impl MieruSessionEntry {
    fn is_owned_by(&self, user: &MieruUserSecret) -> bool {
        self.owner
            .as_ref()
            .is_some_and(|(username, hashed_password)| {
                username.as_ref() == user.username
                    && crate::protocol::constant_time_eq(hashed_password, &user.hashed_password)
            })
    }

    fn touch(&self) {
        self.last_active.store(unix_secs_now(), Ordering::Relaxed);
    }

    fn idle_expired(&self) -> bool {
        unix_secs_now().saturating_sub(self.last_active.load(Ordering::Relaxed))
            > PACKET_SESSION_IDLE_SECS
    }
}

/// Drain one stream session's staging queue: reserve receive
/// budget (the wait that used to block the whole underlay read
/// loop behind one slow consumer), deliver in order, then ack.
fn spawn_stream_router(
    inbound: mpsc::Sender<ReceivedPayload>,
    outbound: mpsc::Sender<SessionCommand>,
    flow: Arc<ReceiveFlow>,
    ack_protocol: u8,
) -> mpsc::Sender<(Vec<u8>, u32)> {
    let (tx, mut rx) = mpsc::channel::<(Vec<u8>, u32)>(STREAM_STAGING_QUEUE);
    crate::client_tasks::spawn_client_task(async move {
        while let Some((payload, seq)) = rx.recv().await {
            let Ok(reserved) = flow.reserve_stream(payload).await else {
                return;
            };
            deliver_session_payload(&inbound, reserved);
            flow.un_ack_seq
                .store(seq.wrapping_add(1), Ordering::Relaxed);
            try_send_ack_command(
                &outbound,
                SessionCommand::SendAck {
                    protocol: ack_protocol,
                    immediate: false,
                },
            );
        }
    });
    tx
}

#[derive(Debug, Default)]
struct MieruReceiveState {
    next_seq: u32,
    pending: BTreeMap<u32, ReceivedPayload>,
}

#[derive(Debug)]
struct ReceivedPayload {
    payload: Vec<u8>,
    permit: OwnedSemaphorePermit,
}

struct ReceiveFlow {
    budget: Arc<Semaphore>,
    pending: AtomicU32,
    un_ack_seq: AtomicU32,
    window: AtomicU32,
    packet_size: usize,
    refresh_lock: std::sync::Mutex<()>,
}

impl ReceiveFlow {
    fn new(mtu: usize) -> Arc<Self> {
        let flow = Arc::new(Self {
            budget: Arc::new(Semaphore::new(SESSION_RECEIVE_BYTES)),
            pending: AtomicU32::new(0),
            un_ack_seq: AtomicU32::new(0),
            window: AtomicU32::new(0),
            packet_size: mtu.saturating_sub(PACKET_OVERHEAD).clamp(1, MAX_PDU)
                + AEAD_OVERHEAD
                + RECEIVE_ITEM_OVERHEAD,
            refresh_lock: std::sync::Mutex::new(()),
        });
        flow.refresh();
        flow
    }

    fn refresh(&self) -> (u32, u32) {
        let _guard = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
        let window = (self.budget.available_permits() / self.packet_size).min(
            usize::from(ACK_WINDOW_SIZE)
                .saturating_sub(self.pending.load(Ordering::Relaxed) as usize),
        ) as u32;
        (self.window.swap(window, Ordering::Relaxed), window)
    }

    fn ack(&self, mut ack: MieruDataAckMetadata) -> MieruDataAckMetadata {
        ack.un_ack_seq = self.un_ack_seq.load(Ordering::Relaxed);
        ack.window_size = self.refresh().1 as u16;
        ack
    }

    fn reserve_packet(&self, payload: Vec<u8>, reordered: bool) -> Option<ReceivedPayload> {
        let bytes = u32::try_from(payload.capacity().checked_add(RECEIVE_ITEM_OVERHEAD)?).ok()?;
        // Keep room for a missing head packet. Otherwise a full reorder queue
        // could prevent the very packet needed to drain it from being accepted.
        let headroom = if reordered {
            (u16::MAX as usize + AEAD_OVERHEAD + RECEIVE_ITEM_OVERHEAD) as u32
        } else {
            0
        };
        let mut reservation = self
            .budget
            .clone()
            .try_acquire_many_owned(bytes + headroom)
            .ok()?;
        let permit = reservation.split(bytes as usize)?;
        Some(ReceivedPayload { payload, permit })
    }

    async fn reserve_stream(&self, payload: Vec<u8>) -> Result<ReceivedPayload> {
        let bytes = payload
            .capacity()
            .checked_add(RECEIVE_ITEM_OVERHEAD)
            .context("Mieru receive size overflow")?;
        ensure!(
            bytes <= SESSION_RECEIVE_BYTES,
            "Mieru receive payload exceeds buffer budget"
        );
        let permit = self
            .budget
            .clone()
            .acquire_many_owned(bytes as u32)
            .await
            .context("Mieru receive budget closed")?;
        Ok(ReceivedPayload { payload, permit })
    }
}

type MieruSessionMap = Arc<Mutex<HashMap<u32, MieruSessionEntry>>>;

impl MieruUser {
    pub fn password(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            hashed_password: None,
        }
    }

    pub fn hashed_password(
        username: impl Into<String>,
        hashed_password: [u8; MIERU_KEY_LEN],
    ) -> Self {
        Self {
            username: username.into(),
            password: String::new(),
            hashed_password: Some(hashed_password),
        }
    }

    fn into_secret(self) -> MieruUserSecret {
        // Verbatim: username/password are hash material on both
        // ends; trimming here made spaced credentials derive a
        // different key than the (untrimmed) client.
        let username = self.username;
        let password = self.password;
        let hashed_password = self
            .hashed_password
            .unwrap_or_else(|| hash_mieru_password(password.as_bytes(), username.as_bytes()));
        MieruUserSecret {
            username,
            password,
            hashed_password,
        }
    }
}

impl MieruUserSecret {
    fn owner_key(&self) -> MieruSessionOwner {
        (Arc::from(self.username.as_str()), self.hashed_password)
    }

    fn core_credential(&self) -> String {
        if self.password.is_empty() {
            hex::encode(self.hashed_password)
        } else {
            self.password.clone()
        }
    }
}

impl MieruTransport {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            // audit19 L09: "raw" is the xray spelling of TCP
            // (network: raw already meant TCP in compat).
            "" | "tcp" | "stream" | "raw" => Ok(Self::Tcp),
            "udp" | "packet" => Ok(Self::Udp),
            other => bail!("unsupported Mieru transport: {other}"),
        }
    }
}

impl MieruClientConfig {
    fn mtu(&self) -> usize {
        if self.mtu == 0 {
            DEFAULT_MTU
        } else {
            self.mtu.clamp(128, 32768)
        }
    }

    fn hashed_password(&self) -> [u8; KEY_LEN] {
        self.hashed_password.unwrap_or_else(|| {
            hash_mieru_password(self.password.as_bytes(), self.username.as_bytes())
        })
    }
}

impl MieruServerConfig {
    fn mtu(&self) -> usize {
        if self.mtu == 0 {
            DEFAULT_MTU
        } else {
            self.mtu.clamp(128, 32768)
        }
    }

    fn effective_users(&self) -> Vec<MieruUserSecret> {
        let mut users = Vec::new();
        // Passwords are verbatim: a whitespace-only password
        // is a real credential, not an absent one.
        if !self.password.is_empty() {
            let username = if self.username.trim().is_empty() {
                "default".to_string()
            } else {
                self.username.clone()
            };
            users.push(MieruUser::password(username, self.password.clone()).into_secret());
        }
        for user in &self.users {
            // An entry with no username, or no password and no
            // hashed password, can never authenticate safely:
            // its hint is empty and its key derives from empty
            // material. Drop it instead of offering it as a
            // trial-decryption candidate.
            if user.username.trim().is_empty()
                || (user.password.is_empty() && user.hashed_password.is_none())
            {
                tracing::warn!("ignoring Mieru user entry with empty username/password");
                continue;
            }
            users.push(user.clone().into_secret());
        }
        users
    }
}

impl SharedMieruClientSession {
    fn new(config: MieruClientConfig) -> Self {
        Self {
            config,
            underlay: Mutex::new(None),
        }
    }

    async fn get_or_connect(&self) -> Result<(ClientUnderlay, bool)> {
        {
            let guard = self.underlay.lock().await;
            if let Some(underlay) = guard.as_ref()
                && underlay.is_alive().await
            {
                return Ok((underlay.clone(), true));
            }
        }

        let mut guard = self.underlay.lock().await;
        if let Some(underlay) = guard.as_ref() {
            if underlay.is_alive().await {
                return Ok((underlay.clone(), true));
            }
            guard.take();
        }

        let underlay = connect_mieru_underlay(&self.config).await?;
        guard.replace(underlay.clone());
        Ok((underlay, false))
    }

    async fn invalidate(&self, stale: &ClientUnderlay) {
        let mut guard = self.underlay.lock().await;
        if guard
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(&current.abort, &stale.abort))
        {
            guard.take();
        }
        stale.abort.trigger();
    }
}

impl<W: AsyncWrite + Unpin> MieruStreamWriter<W> {
    fn new(
        inner: W,
        cipher: Option<MieruCipher>,
        traffic_pattern: Option<MieruTrafficPattern>,
    ) -> Self {
        Self {
            inner,
            cipher,
            traffic_pattern,
            buffer: Vec::new(),
        }
    }

    fn set_cipher(&mut self, cipher: MieruCipher) {
        self.cipher = Some(cipher);
    }

    async fn write_segment(&mut self, mut segment: MieruSegment) -> Result<()> {
        let cipher = self
            .cipher
            .as_mut()
            .context("Mieru stream send cipher is not initialized")?;
        let padding = self
            .traffic_pattern
            .as_ref()
            .and_then(|pattern| pattern.padding.as_ref());
        let max_middle_padding_len = padding
            .and_then(|padding| padding.max_middle_padding_len)
            .unwrap_or(255)
            .clamp(0, 255) as usize;
        let max_end_padding_len = padding
            .and_then(|padding| padding.max_end_padding_len)
            .unwrap_or(255)
            .clamp(0, 255) as usize;
        let is_session = matches!(&segment.metadata, MieruMetadata::Session(_));
        let prefix_padding;
        let suffix_padding;
        match &mut segment.metadata {
            MieruMetadata::Session(metadata) => {
                ensure!(
                    segment.payload.len() <= u16::MAX as usize,
                    "Mieru session payload is too large"
                );
                prefix_padding = Vec::new();
                suffix_padding = random_padding(max_end_padding_len)?;
                metadata.payload_len = segment.payload.len() as u16;
                metadata.suffix_len = suffix_padding.len() as u8;
            }
            MieruMetadata::DataAck(metadata) => {
                ensure!(
                    segment.payload.len() <= u16::MAX as usize,
                    "Mieru data payload is too large"
                );
                prefix_padding = random_padding(max_middle_padding_len)?;
                suffix_padding = random_padding(max_end_padding_len)?;
                metadata.payload_len = segment.payload.len() as u16;
                metadata.prefix_len = prefix_padding.len() as u8;
                metadata.suffix_len = suffix_padding.len() as u8;
            }
        }
        let data_to_send = &mut self.buffer;
        data_to_send.clear();
        data_to_send.reserve(segment.payload.len() + NONCE_LEN + 2 * AEAD_OVERHEAD + 32 + 510);
        cipher.encrypt_into(&segment.metadata.marshal()?, data_to_send)?;
        data_to_send.extend_from_slice(&prefix_padding);
        if !segment.payload.is_empty() {
            cipher.encrypt_into(&segment.payload, data_to_send)?;
        }
        data_to_send.extend_from_slice(&suffix_padding);
        if is_session {
            write_with_possible_fragment(&mut self.inner, data_to_send, &self.traffic_pattern)
                .await
                .context("write Mieru stream segment")?;
        } else {
            self.inner
                .write_all(data_to_send)
                .await
                .context("write Mieru stream segment")?;
        }
        self.inner.flush().await.context("flush Mieru segment")
    }

    async fn shutdown(&mut self) -> Result<()> {
        self.inner.shutdown().await.context("shutdown Mieru writer")
    }
}

impl MieruPacketWriter {
    fn new(
        socket: Arc<UdpSocket>,
        peer: Option<SocketAddr>,
        candidates: Vec<SocketAddr>,
        cipher: MieruCipher,
        mtu: usize,
        traffic_pattern: Option<MieruTrafficPattern>,
    ) -> Self {
        Self {
            socket,
            peer,
            candidates,
            cipher,
            mtu,
            traffic_pattern,
            family_fallback: false,
        }
    }

    fn lock_peer(&mut self, peer: SocketAddr) {
        self.peer = Some(peer);
    }

    async fn write_segment(&mut self, segment: MieruSegment) -> Result<()> {
        let packet = encode_mieru_packet_segment(
            &mut self.cipher,
            segment,
            self.mtu,
            self.traffic_pattern.as_ref(),
        )?;
        if let Some(peer) = self.peer {
            socket_protect::send_to_dual_stack(&self.socket, &packet, peer)
                .await
                .with_context(|| format!("send Mieru UDP packet to {peer}"))?;
            return Ok(());
        }
        ensure!(
            !self.candidates.is_empty(),
            "Mieru UDP writer has no destination"
        );
        let prefer_v4 = self.candidates.iter().any(SocketAddr::is_ipv4);
        let destinations: Vec<SocketAddr> = if !self.family_fallback && prefer_v4 {
            self.family_fallback = true;
            self.candidates
                .iter()
                .copied()
                .filter(SocketAddr::is_ipv4)
                .collect()
        } else {
            self.candidates.clone()
        };
        let mut sent = false;
        let mut last_error = None;
        for peer in destinations {
            match socket_protect::send_to_dual_stack(&self.socket, &packet, peer).await {
                Ok(_) => sent = true,
                Err(error) => last_error = Some(error),
            }
        }
        if sent {
            Ok(())
        } else {
            Err(last_error
                .map(Into::into)
                .unwrap_or_else(|| anyhow::anyhow!("send Mieru UDP packet failed")))
        }
    }
}

impl MieruAnyWriter {
    fn set_cipher(&mut self, cipher: MieruCipher) {
        match self {
            Self::Stream(writer) => writer.set_cipher(cipher),
            Self::Packet(writer) => writer.cipher = cipher,
        }
    }

    fn lock_packet_peer(&mut self, peer: SocketAddr) {
        if let Self::Packet(writer) = self {
            writer.lock_peer(peer);
        }
    }

    fn packet_peer(&self) -> Option<SocketAddr> {
        match self {
            Self::Packet(writer) => writer.peer,
            Self::Stream(_) => None,
        }
    }

    async fn write_segment(&mut self, segment: MieruSegment) -> Result<()> {
        match self {
            Self::Stream(writer) => writer.write_segment(segment).await,
            Self::Packet(writer) => writer.write_segment(segment).await,
        }
    }

    async fn shutdown(&mut self) -> Result<()> {
        match self {
            Self::Stream(writer) => writer.shutdown().await,
            Self::Packet(_) => Ok(()),
        }
    }
}

impl MieruSession {
    fn new(
        inbound: mpsc::Receiver<ReceivedPayload>,
        outbound: mpsc::Sender<SessionCommand>,
    ) -> Self {
        Self {
            inbound,
            outbound,
            read_buffer: Vec::new(),
            read_pos: 0,
            read_permit: None,
            receive_flow: None,
            close_sent: false,
            send_budget: Arc::new(Semaphore::new(8)),
            send_permit: None,
            send_budget_permit: None,
            send_reserve: None,
        }
    }

    fn with_receive_flow(mut self, entry: &MieruSessionEntry, protocol: u8) -> Self {
        if entry.ordered {
            self.receive_flow = Some((entry.flow.clone(), protocol));
        }
        self
    }

    fn release_received_payload(&mut self) {
        self.read_permit.take();
        if let Some((flow, protocol)) = &self.receive_flow {
            let (previous, window) = flow.refresh();
            if previous == 0 && window > 0 {
                // Reopen a zero window without waiting for traffic from a
                // sender that is correctly waiting for receive credit.
                try_send_ack_command(
                    &self.outbound,
                    SessionCommand::SendAck {
                        protocol: *protocol,
                        immediate: false,
                    },
                );
            }
        }
    }
}

impl AsyncRead for MieruSession {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.read_pos < self.read_buffer.len() {
                let len = buf
                    .remaining()
                    .min(self.read_buffer.len().saturating_sub(self.read_pos));
                let end = self.read_pos + len;
                buf.put_slice(&self.read_buffer[self.read_pos..end]);
                self.read_pos = end;
                if self.read_pos == self.read_buffer.len() {
                    self.read_buffer.clear();
                    self.read_pos = 0;
                    self.release_received_payload();
                }
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.inbound).poll_recv(cx) {
                Poll::Ready(Some(payload)) => {
                    if payload.payload.is_empty() {
                        continue;
                    }
                    self.read_buffer = payload.payload;
                    self.read_permit = Some(payload.permit);
                    self.read_pos = 0;
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for MieruSession {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.outbound.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Mieru session output closed",
            )));
        }
        if self.send_budget_permit.is_none() {
            if self.send_permit.is_none() {
                self.send_permit = Some(Box::pin(self.send_budget.clone().acquire_owned()));
            }
            let permit = match self.send_permit.as_mut().unwrap().as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => {
                    self.send_permit = None;
                    result.map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "Mieru send budget closed")
                    })?
                }
            };
            self.send_budget_permit = Some(permit);
        }
        if self.send_reserve.is_none() {
            self.send_reserve = Some(Box::pin(self.outbound.clone().reserve_owned()));
        }
        let slot = match self.send_reserve.as_mut().unwrap().as_mut().poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(result) => {
                self.send_reserve = None;
                match result {
                    Ok(slot) => slot,
                    Err(_) => {
                        self.send_budget_permit = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "Mieru session output closed",
                        )));
                    }
                }
            }
        };
        let n = buf.len().min(MAX_PDU);
        let permit = self
            .send_budget_permit
            .take()
            .expect("send budget permit held while reserving");
        slot.send(SessionCommand::Data(buf[..n].to_vec(), permit));
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if !self.close_sent {
            // Close must not be lost to a full queue: Ack depth is
            // capped well below capacity and Data by its semaphore,
            // so a slot is available in practice.
            let _ = self.outbound.try_send(SessionCommand::Close);
            self.close_sent = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for MieruSession {
    fn drop(&mut self) {
        if !self.close_sent {
            // Close must not be lost to a full queue: Ack depth is
            // capped well below capacity and Data by its semaphore,
            // so a slot is available in practice.
            let _ = self.outbound.try_send(SessionCommand::Close);
            self.close_sent = true;
        }
    }
}

pub async fn run_mieru_client(config: MieruClientConfig) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind Mieru SOCKS listener on {}", config.listen))?;
    run_mieru_client_listener(listener, config).await
}

pub async fn run_mieru_client_listener(
    listener: TcpListener,
    config: MieruClientConfig,
) -> Result<()> {
    run_mieru_client_listener_with_core(listener, config, None).await
}

pub async fn run_mieru_client_listener_with_core(
    listener: TcpListener,
    config: MieruClientConfig,
    core: Option<ProxyCore>,
) -> Result<()> {
    tracing::info!(
        "Mieru client listening on socks5://{}",
        listener.local_addr()?
    );
    if let Ok(addr) = listener.local_addr() {
        crate::listener::warn_if_non_loopback_client_listener("Mieru", addr);
    }
    let admission = crate::listener::LocalClientAdmission::new();
    let shared = Arc::new(SharedMieruClientSession::new(config));
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept SOCKS client")?;
        let Some(permit) = admission.try_admit() else {
            continue;
        };
        let shared = shared.clone();
        let core = core.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _permit = permit;
            if let Err(error) = handle_mieru_socks_client(stream, shared, core, peer).await {
                crate::gated_warn!("Mieru SOCKS client {peer} failed: {error:?}");
            }
        });
    }
}

pub async fn run_mieru_server(config: MieruServerConfig) -> Result<()> {
    let core_users = config
        .effective_users()
        .into_iter()
        .map(|user| CoreUser::password(user.username.clone(), user.core_credential()))
        .collect();
    let core = ProxyCore::new(core_users)?;
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_mieru_server_with_core(config, core).await
}

pub async fn run_mieru_server_with_core(config: MieruServerConfig, core: ProxyCore) -> Result<()> {
    if config.transport == MieruTransport::Udp {
        let socket = socket_protect::bind_tunnel_udp(config.listen)
            .await
            .with_context(|| format!("bind Mieru UDP server on {}", config.listen))?;
        return run_mieru_packet_server_socket_with_core(socket, config, core).await;
    }
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind Mieru server on {}", config.listen))?;
    run_mieru_server_listener_with_core(listener, config, core).await
}

pub async fn run_mieru_server_listener_with_core(
    listener: TcpListener,
    config: MieruServerConfig,
    core: ProxyCore,
) -> Result<()> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    let users: Arc<[MieruUserSecret]> = config.effective_users().into();
    ensure!(!users.is_empty(), "Mieru server has no configured users");
    ensure!(
        config.transport != MieruTransport::Udp,
        "Mieru TCP listener requires TCP transport"
    );
    tracing::info!("Mieru server listening on {}", listener.local_addr()?);
    let replay = Arc::new(MieruReplayCache::new());
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept Mieru client")?;
        let Some(admission) = crate::admission::try_admit(peer) else {
            continue;
        };
        let users = users.clone();
        let core = core.clone();
        let mtu = config.mtu();
        let user_hint_mandatory = config.user_hint_mandatory;
        let traffic_pattern = config.traffic_pattern.clone();
        let replay = replay.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _admission = admission;
            if let Err(error) = handle_mieru_underlay_server(
                stream,
                users,
                core,
                mtu,
                user_hint_mandatory,
                traffic_pattern,
                peer,
                replay,
            )
            .await
            {
                crate::gated_warn!("Mieru underlay {peer} failed: {error:?}");
            }
        });
    }
}

pub async fn run_mieru_packet_server_socket_with_core(
    socket: UdpSocket,
    config: MieruServerConfig,
    core: ProxyCore,
) -> Result<()> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    let users = config.effective_users();
    ensure!(!users.is_empty(), "Mieru server has no configured users");
    ensure!(
        config.transport == MieruTransport::Udp,
        "Mieru UDP socket requires UDP transport"
    );
    run_mieru_packet_server(config, core, users, socket).await
}

pub fn parse_mieru_user(value: &str) -> Result<MieruUser> {
    // No trim: leading/trailing spaces are part of the credential
    // (hash material); only emptiness is judged on the trimmed form.
    ensure!(!value.trim().is_empty(), "Mieru user entry is empty");
    if let Some((username, password)) = value.split_once(':').or_else(|| value.split_once('=')) {
        ensure!(!username.trim().is_empty(), "Mieru username is empty");
        // Whitespace-only password is a real verbatim
        // credential, matching the config `password` field.
        ensure!(!password.is_empty(), "Mieru user password is empty");
        return Ok(MieruUser::password(username, password));
    }
    Ok(MieruUser::password(value, value))
}

async fn handle_mieru_socks_client(
    mut local: TcpStream,
    shared: Arc<SharedMieruClientSession>,
    core: Option<ProxyCore>,
    peer: SocketAddr,
) -> Result<()> {
    let credential = if shared.config.username.is_empty() {
        shared.config.password.clone()
    } else {
        shared.config.username.clone()
    };
    // The core session must reach the relay: without it the
    // client path billed nothing, ignored rate limits, and
    // never observed cancellation.
    let core_session = if let Some(core) = core.as_ref() {
        Some(core.authenticate_from(&credential, peer).await?)
    } else {
        None
    };
    // One deadline for the whole pre-relay exchange (greeting,
    // request, underlay connect, session open, request write,
    // response read, including the stale-underlay retry): the
    // greeting/request reads were bounded individually, but the
    // greeting reply, open_session, the request write and the
    // response read had no bound at all, so a blackhole peer on
    // either side pinned the local client task forever — twice
    // over when the retry re-ran the same stall.
    let deadline = tokio::time::Instant::now() + crate::io_util::HANDSHAKE_TIMEOUT * 2;
    let greeting = tokio::time::timeout_at(deadline, read_socks_greeting(&mut local))
        .await
        .context("Mieru SOCKS greeting timed out")??;
    if !greeting[2..].contains(&SOCKS_NO_AUTH) {
        let _ = tokio::time::timeout_at(
            deadline,
            local.write_all(&[SOCKS_VERSION, SOCKS_NO_ACCEPTABLE]),
        )
        .await;
        bail!("SOCKS client did not offer no-auth method");
    }
    tokio::time::timeout_at(deadline, local.write_all(&[SOCKS_VERSION, SOCKS_NO_AUTH]))
        .await
        .context("Mieru SOCKS greeting reply timed out")??;

    let request = tokio::time::timeout_at(deadline, read_socks_request_raw(&mut local))
        .await
        .context("Mieru SOCKS request timed out")??;
    let command = request[1];
    if command == SOCKS_CMD_UDP_ASSOCIATE && !shared.config.udp {
        let _ = tokio::time::timeout_at(
            deadline,
            write_socks_reply_with_bind(
                &mut local,
                crate::socks::REPLY_COMMAND_NOT_SUPPORTED,
                unspecified_v4(),
            ),
        )
        .await;
        bail!("Mieru UDP is disabled by client config");
    }
    let (mut session, response) = match tokio::time::timeout_at(deadline, async {
        let mut attempt = 0u8;
        loop {
            let (underlay, reused) = shared.get_or_connect().await?;
            let result = async {
                let mut session = underlay.open_session(shared.config.mtu()).await?;
                session.write_all(&request).await?;
                let response = read_socks_response_raw(&mut session).await?;
                Ok::<_, anyhow::Error>((session, response))
            }
            .await;
            match result {
                Ok(pair) => break Ok::<_, anyhow::Error>(pair),
                Err(error) if reused && attempt == 0 => {
                    attempt += 1;
                    shared.invalidate(&underlay).await;
                    tracing::debug!(
                        "retrying Mieru SOCKS request after stale underlay failure: {error:#}"
                    );
                }
                Err(error) => break Err(error),
            }
        }
    })
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(error)) => {
            let _ = tokio::time::timeout(
                crate::io_util::HANDSHAKE_TIMEOUT,
                write_socks_reply_with_bind(
                    &mut local,
                    crate::socks::reply_code_for_proxy_error(&error),
                    unspecified_v4(),
                ),
            )
            .await;
            return Err(error);
        }
        Err(_) => {
            let error = anyhow::anyhow!("Mieru SOCKS open timed out");
            let _ = tokio::time::timeout(
                crate::io_util::HANDSHAKE_TIMEOUT,
                write_socks_reply_with_bind(
                    &mut local,
                    crate::socks::reply_code_for_proxy_error(&error),
                    unspecified_v4(),
                ),
            )
            .await;
            return Err(error);
        }
    };
    match command {
        SOCKS_CMD_CONNECT => {
            tokio::time::timeout(
                crate::io_util::HANDSHAKE_TIMEOUT,
                local.write_all(&response),
            )
            .await
            .context("Mieru SOCKS response write timed out")??;
            ensure!(response[1] == 0, "remote SOCKS CONNECT failed");
            match core_session {
                Some(core_session) => {
                    relay_bidirectional_counted(&mut local, &mut session, core_session, "Mieru")
                        .await
                        .context("relay Mieru TCP stream")?;
                }
                None => {
                    tokio::io::copy_bidirectional(&mut local, &mut session)
                        .await
                        .context("relay Mieru TCP stream")?;
                }
            }
            Ok(())
        }
        SOCKS_CMD_UDP_ASSOCIATE => {
            handle_mieru_client_udp(local, session, response, core_session).await
        }
        other => bail!("unsupported SOCKS command for Mieru client: {other:#x}"),
    }
}

async fn handle_mieru_client_udp(
    mut control: TcpStream,
    session: MieruSession,
    response: Vec<u8>,
    core_session: Option<CoreSession>,
) -> Result<()> {
    if response[1] != 0 {
        let _ = tokio::time::timeout(
            crate::io_util::HANDSHAKE_TIMEOUT,
            control.write_all(&response),
        )
        .await;
        bail!("remote SOCKS UDP ASSOCIATE failed");
    }
    let bind_ip = crate::protocol::associate_bind_ip(control.local_addr()?.ip());
    let udp = Arc::new(
        socket_protect::bind_udp(SocketAddr::new(bind_ip, 0))
            .await
            .with_context(|| format!("bind local Mieru UDP associate socket on {bind_ip}:0"))?,
    );
    tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        write_socks_reply_with_bind(&mut control, 0, udp.local_addr()?),
    )
    .await
    .context("Mieru SOCKS bind reply timed out")??;

    let (mut session_reader, session_writer) = split(session);
    let session_writer = Arc::new(Mutex::new(session_writer));
    let peer = Arc::new(Mutex::new(None::<SocketAddr>));
    // Lock the association to the first sender from the control
    // connection's IP; later packets from elsewhere must not
    // steal the downlink (same-NAT-IP senders remain
    // indistinguishable, as with any SOCKS UDP associate).
    // Fail-closed: without a known control IP nobody may use
    // the association.
    let control_ip = control.peer_addr().map(|addr| addr.ip()).ok();
    let last_activity = Arc::new(AtomicU64::new(unix_secs_now()));

    let udp_to_tunnel = {
        let udp = udp.clone();
        let peer = peer.clone();
        let session_writer = session_writer.clone();
        let last_activity = last_activity.clone();
        let core_session = core_session.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let (read, source) = match udp.recv_from(&mut buffer).await {
                    Ok(received) => received,
                    Err(error) if is_ignorable_udp_recv_error(&error) => continue,
                    Err(error) => return Err(error.into()),
                };
                if !crate::protocol::udp_peer_allowed(control_ip, source.ip()) {
                    continue;
                }
                // Parse before locking the reply peer: a
                // malformed datagram must not claim the
                // association. Payload length is the billed
                // quantity (SOCKS header excluded, as elsewhere).
                let payload_len = match uot::parse_socks_udp_packet(&buffer[..read]) {
                    Ok((_target, payload)) => payload.len(),
                    Err(_) => continue,
                };
                {
                    let mut locked = peer.lock().await;
                    match *locked {
                        None => *locked = Some(source),
                        Some(existing) if existing != source => continue,
                        _ => {}
                    }
                }
                last_activity.store(unix_secs_now(), Ordering::Relaxed);
                if let Some(session) = &core_session {
                    session.record_upload(payload_len).await?;
                }
                let (delivered, written) = write_packet_over_stream_counted(
                    &mut *session_writer.lock().await,
                    &buffer[..read],
                )
                .await;
                if let Err(error) = written {
                    if let Some(session) = &core_session {
                        let delivered_payload = delivered
                            .saturating_sub(read - payload_len)
                            .min(payload_len);
                        session.unrecord_upload(payload_len - delivered_payload);
                    }
                    return Err(error);
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };

    let tunnel_to_udp = {
        let udp = udp.clone();
        let peer = peer.clone();
        let last_activity = last_activity.clone();
        let core_session = core_session.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                // A malformed packet-over-stream frame means the
                // stream is desynchronized; that stays fatal.
                let read = read_packet_over_stream(&mut session_reader, &mut buffer).await?;
                // Downlink before any uplink: drop the packet,
                // do not kill the association.
                let Some(peer) = *peer.lock().await else {
                    tracing::debug!("Mieru UDP downlink before peer known; dropping");
                    continue;
                };
                let payload_len = match uot::parse_socks_udp_packet(&buffer[..read]) {
                    Ok((_target, payload)) => payload.len(),
                    Err(_) => continue,
                };
                last_activity.store(unix_secs_now(), Ordering::Relaxed);
                if let Some(session) = &core_session {
                    session.record_download(payload_len).await?;
                }
                if udp.send_to(&buffer[..read], peer).await.is_err()
                    && let Some(session) = &core_session
                {
                    session.unrecord_download(payload_len);
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };

    let idle_expired = {
        let last_activity = last_activity.clone();
        async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                if unix_secs_now().saturating_sub(last_activity.load(Ordering::Relaxed)) > 300 {
                    return Ok::<(), anyhow::Error>(());
                }
            }
        }
    };

    let control_closed = async {
        let mut one = [0u8; 1];
        loop {
            if control.read(&mut one).await? == 0 {
                return Ok::<(), anyhow::Error>(());
            }
        }
    };

    tokio::select! {
        _ = async {
            match &core_session {
                Some(session) => session.cancelled().await,
                None => std::future::pending().await,
            }
        } => Err(anyhow::anyhow!("core session cancelled")),
        result = udp_to_tunnel => result,
        result = tunnel_to_udp => result,
        result = control_closed => result,
        result = idle_expired => result,
    }
}

async fn connect_mieru_underlay(config: &MieruClientConfig) -> Result<ClientUnderlay> {
    // Handshake bound: a peer that accepts then never speaks
    // must not pin the task/admission permit forever.
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        connect_mieru_underlay_inner(config),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect_mieru_underlay timed out"))?
}

async fn connect_mieru_underlay_inner(config: &MieruClientConfig) -> Result<ClientUnderlay> {
    if config.transport == MieruTransport::Udp {
        return connect_mieru_packet_underlay(config).await;
    }
    let stream =
        socket_protect::connect_tcp_host_port(config.server_host.as_str(), config.server_port)
            .await
            .with_context(|| {
                format!(
                    "connect Mieru server {}:{}",
                    config.server_host, config.server_port
                )
            })?;
    let (reader, writer) = stream.into_split();
    let key = current_mieru_key(&config.hashed_password())?;
    let traffic_pattern = config.traffic_pattern.clone();
    let send = MieruCipher::new(key, true, config.username.clone(), traffic_pattern.as_ref());
    let recv = MieruCipher::new(key, true, config.username.clone(), traffic_pattern.as_ref());
    let writer = Arc::new(Mutex::new(MieruAnyWriter::Stream(MieruStreamWriter::new(
        writer,
        Some(send),
        traffic_pattern,
    ))));
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let closed = Arc::new(Mutex::new(None));
    let had_session = Arc::new(AtomicBool::new(false));
    let abort = Arc::new(TaskAbort::new());
    crate::client_tasks::spawn_client_task(run_mieru_client_read_loop(
        reader,
        recv,
        writer.clone(),
        sessions.clone(),
        closed.clone(),
        abort.clone(),
    ));
    crate::client_tasks::spawn_client_task(run_mieru_underlay_cleaner(
        sessions.clone(),
        Some(writer.clone()),
        Some(closed.clone()),
        abort.clone(),
        had_session.clone(),
    ));
    Ok(ClientUnderlay {
        writer,
        sessions,
        reliable: false,
        closed,
        had_session,
        abort,
    })
}

async fn connect_mieru_packet_underlay(config: &MieruClientConfig) -> Result<ClientUnderlay> {
    // Handshake bound: a peer that accepts then never speaks
    // must not pin the task/admission permit forever.
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        connect_mieru_packet_underlay_inner(config),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect_mieru_packet_underlay timed out"))?
}

async fn connect_mieru_packet_underlay_inner(config: &MieruClientConfig) -> Result<ClientUnderlay> {
    let candidates = tokio::net::lookup_host((config.server_host.as_str(), config.server_port))
        .await
        .with_context(|| {
            format!(
                "resolve Mieru UDP server {}:{}",
                config.server_host, config.server_port
            )
        })?
        .map(canonicalize_socket_addr)
        .collect::<Vec<_>>();
    ensure!(
        !candidates.is_empty(),
        "Mieru UDP server resolved to no addresses: {}:{}",
        config.server_host,
        config.server_port
    );
    let socket = if candidates.iter().any(SocketAddr::is_ipv6) {
        Arc::new(socket_protect::bind_dual_stack_tunnel_udp().await?)
    } else {
        Arc::new(
            socket_protect::bind_tunnel_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
                .await?,
        )
    };
    configure_mieru_packet_socket(&socket)?;
    let key = current_mieru_key(&config.hashed_password())?;
    let send = MieruCipher::new(
        key,
        false,
        config.username.clone(),
        config.traffic_pattern.as_ref(),
    );
    let recv = MieruCipher::new(
        key,
        false,
        config.username.clone(),
        config.traffic_pattern.as_ref(),
    );
    let mtu = config.mtu();
    let writer = Arc::new(Mutex::new(MieruAnyWriter::Packet(MieruPacketWriter::new(
        socket.clone(),
        None,
        candidates.clone(),
        send,
        mtu,
        config.traffic_pattern.clone(),
    ))));
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let closed = Arc::new(Mutex::new(None));
    let had_session = Arc::new(AtomicBool::new(false));
    let abort = Arc::new(TaskAbort::new());
    crate::client_tasks::spawn_client_task(run_mieru_packet_client_read_loop(
        socket,
        candidates,
        recv,
        writer.clone(),
        sessions.clone(),
        closed.clone(),
        abort.clone(),
        config.hashed_password(),
    ));
    crate::client_tasks::spawn_client_task(run_mieru_underlay_cleaner(
        sessions.clone(),
        Some(writer.clone()),
        Some(closed.clone()),
        abort.clone(),
        had_session.clone(),
    ));
    Ok(ClientUnderlay {
        writer,
        sessions,
        reliable: true,
        closed,
        had_session,
        abort,
    })
}

impl ClientUnderlay {
    async fn is_alive(&self) -> bool {
        !self.abort.is_triggered() && self.closed.lock().await.is_none()
    }

    async fn open_session(&self, mtu: usize) -> Result<MieruSession> {
        if self.abort.is_triggered() {
            bail!("Mieru underlay is closed");
        }
        if let Some(error) = self.closed.lock().await.clone() {
            bail!("Mieru underlay is closed: {error}");
        }
        let mut session_id = random_u32()?;
        while session_id == 0 || self.sessions.lock().await.contains_key(&session_id) {
            session_id = random_u32()?;
        }
        let (inbound_tx, inbound_rx) = mpsc::channel(SESSION_INBOUND_QUEUE);
        let (outbound_tx, outbound_rx) = mpsc::channel(SESSION_OUTBOUND_QUEUE);
        let flow = ReceiveFlow::new(mtu);
        let receive_flow = flow.clone();
        let entry_id = next_entry_id();
        let last_active = Arc::new(AtomicU64::new(unix_secs_now()));
        let staging = (!self.reliable).then(|| {
            spawn_stream_router(
                inbound_tx.clone(),
                outbound_tx.clone(),
                flow.clone(),
                ACK_CLIENT_TO_SERVER,
            )
        });
        let entry = MieruSessionEntry {
            id: entry_id,
            last_active: last_active.clone(),
            inbound: inbound_tx,
            outbound: outbound_tx.clone(),
            ordered: self.reliable,
            recv: Arc::new(Mutex::new(MieruReceiveState::default())),
            flow,
            writer: self.writer.clone(),
            owner: None,
            staging,
        };
        let session = MieruSession::new(inbound_rx, outbound_tx)
            .with_receive_flow(&entry, ACK_CLIENT_TO_SERVER);
        {
            // audit16 L17: final id choice + insert in one
            // critical section (check-then-insert raced).
            let mut sessions = self.sessions.lock().await;
            ensure!(
                !mieru_session_table_full(sessions.len()),
                "Mieru session table exceeds {MAX_MIERU_SESSIONS} sessions"
            );
            while session_id == 0 || sessions.contains_key(&session_id) {
                session_id = random_u32()?;
            }
            sessions.insert(session_id, entry);
        }
        self.had_session.store(true, Ordering::Relaxed);
        crate::client_tasks::spawn_client_task(run_mieru_session_output(
            session_id,
            true,
            false,
            self.writer.clone(),
            outbound_rx,
            self.reliable,
            mtu,
            receive_flow,
            self.sessions.clone(),
            Some(self.abort.clone()),
            None,
            entry_id,
            last_active,
        ));
        Ok(session)
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_mieru_underlay_server(
    stream: TcpStream,
    users: Arc<[MieruUserSecret]>,
    core: ProxyCore,
    mtu: usize,
    user_hint_mandatory: bool,
    traffic_pattern: Option<MieruTrafficPattern>,
    peer: SocketAddr,
    replay: Arc<MieruReplayCache>,
) -> Result<()> {
    let (reader, writer) = stream.into_split();
    let writer = Arc::new(Mutex::new(MieruAnyWriter::Stream(MieruStreamWriter::new(
        writer,
        None,
        traffic_pattern.clone(),
    ))));
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let abort = Arc::new(TaskAbort::new());
    let had_session = Arc::new(AtomicBool::new(false));
    let cleaner = crate::client_tasks::spawn_client_task(run_mieru_underlay_cleaner(
        sessions.clone(),
        Some(writer.clone()),
        None,
        abort.clone(),
        had_session.clone(),
    ));
    let result = run_mieru_server_read_loop(
        reader,
        writer.clone(),
        sessions.clone(),
        users,
        core,
        mtu,
        user_hint_mandatory,
        traffic_pattern,
        peer,
        replay,
        abort.clone(),
        had_session,
    )
    .await;
    abort.trigger();
    cleaner.abort();
    let _ = writer.lock().await.shutdown().await;
    sessions.lock().await.clear();
    result
}

async fn run_mieru_client_read_loop(
    mut reader: OwnedReadHalf,
    mut recv: MieruCipher,
    writer: Arc<Mutex<MieruAnyWriter>>,
    sessions: MieruSessionMap,
    closed: Arc<Mutex<Option<String>>>,
    abort: Arc<TaskAbort>,
) {
    let result: Result<()> = async {
        let mut first_read = true;
        loop {
            tokio::select! {
                _ = abort.cancelled() => {
                    return Ok(());
                }
                segment = read_mieru_segment(&mut reader, &mut recv, first_read) => {
                    let segment = segment?;
                    first_read = false;
                    match segment.metadata.protocol() {
                        OPEN_SESSION_RESPONSE | DATA_SERVER_TO_CLIENT => {
                            if let Some(un_ack_seq) = segment.metadata.un_ack_seq() {
                                ack_session_segments(
                                    &sessions,
                                    segment.metadata.session_id(),
                                    un_ack_seq,
                                    segment.metadata.window_size(),
                                )
                                .await;
                            }
                            route_session_segment(&sessions, segment, None).await?;
                        }
                        CLOSE_SESSION_REQUEST => {
                            let session_id = segment.metadata.session_id();
                            write_close_response(&writer, session_id).await?;
                            close_mieru_session_entry(&sessions, session_id).await;
                        }
                        CLOSE_SESSION_RESPONSE => {
                            close_mieru_session_entry(&sessions, segment.metadata.session_id())
                                .await;
                        }
                        ACK_SERVER_TO_CLIENT => {
                            ack_session_segments(
                                &sessions,
                                segment.metadata.session_id(),
                                segment.metadata.un_ack_seq().unwrap_or(0),
                                segment.metadata.window_size(),
                            )
                            .await;
                        }
                        CLOSE_CONN_REQUEST | CLOSE_CONN_RESPONSE => {}
                        other => bail!("unexpected Mieru client segment protocol {other}"),
                    }
                }
            }
        }
    }
    .await;
    if let Err(error) = result {
        let message = format!("{error:?}");
        *closed.lock().await = Some(message.clone());
        sessions.lock().await.clear();
        abort.trigger();
        tracing::debug!("Mieru client read loop stopped: {message}");
    } else {
        *closed.lock().await = Some("Mieru underlay closed".to_string());
        sessions.lock().await.clear();
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_mieru_server_read_loop(
    mut reader: OwnedReadHalf,
    writer: Arc<Mutex<MieruAnyWriter>>,
    sessions: MieruSessionMap,
    users: Arc<[MieruUserSecret]>,
    core: ProxyCore,
    mtu: usize,
    user_hint_mandatory: bool,
    traffic_pattern: Option<MieruTrafficPattern>,
    peer: SocketAddr,
    replay: Arc<MieruReplayCache>,
    abort: Arc<TaskAbort>,
    had_session: Arc<AtomicBool>,
) -> Result<()> {
    let mut recv = None::<MieruCipher>;
    let mut user = None::<MieruUserSecret>;
    loop {
        if recv.is_none() {
            let (cipher, matched_user, segment) = tokio::select! {
                _ = abort.cancelled() => return Ok(()),
                result = tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, read_first_server_segment(
                    &mut reader,
                    &users,
                    user_hint_mandatory,
                    traffic_pattern.as_ref(),
                    replay.as_ref(),
                )) => result.context("Mieru authentication timed out")??,
            };
            writer
                .lock()
                .await
                .set_cipher(cipher.clone_reset_implicit());
            recv = Some(cipher);
            user = Some(matched_user);
            let result = handle_server_segment(
                segment,
                writer.clone(),
                sessions.clone(),
                core.clone(),
                user.clone().expect("Mieru user is set"),
                mtu,
                false,
                peer,
                Some(abort.clone()),
                Some(had_session.clone()),
            )
            .await;
            if let Err(error) = result {
                // One session's open/auth/route failure must not
                // tear down the whole underlay and every session.
                tracing::debug!("Mieru session segment failed: {error:?}");
            }
            continue;
        }
        let segment = tokio::select! {
            _ = abort.cancelled() => return Ok(()),
            result = read_mieru_segment(
                &mut reader,
                recv.as_mut().expect("Mieru receive cipher is set"),
                false,
            ) => result?,
        };
        if let Err(error) = handle_server_segment(
            segment,
            writer.clone(),
            sessions.clone(),
            core.clone(),
            user.clone().expect("Mieru user is set"),
            mtu,
            false,
            peer,
            Some(abort.clone()),
            Some(had_session.clone()),
        )
        .await
        {
            tracing::debug!("Mieru session segment failed: {error:?}");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_mieru_packet_client_read_loop(
    socket: Arc<UdpSocket>,
    candidates: Vec<SocketAddr>,
    mut recv: MieruCipher,
    writer: Arc<Mutex<MieruAnyWriter>>,
    sessions: MieruSessionMap,
    closed: Arc<Mutex<Option<String>>>,
    abort: Arc<TaskAbort>,
    hashed_password: [u8; KEY_LEN],
) {
    // A captured server CLOSE packet replayed later would kill
    // a successor session reusing the ID; reject exact repeats.
    let replay = MieruReplayCache::new();
    let result: Result<()> = async {
        let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize);
        loop {
            tokio::select! {
                _ = abort.cancelled() => {
                    return Ok(());
                }
                received = socket.recv_from(&mut buffer) => {
                    let (read, peer) = match received {
                        Ok(received) => received,
                        Err(error) if is_ignorable_udp_recv_error(&error) => continue,
                        Err(error) => {
                            return Err(error).context("receive Mieru UDP packet");
                        }
                    };
                    let peer = canonicalize_socket_addr(peer);
                    {
                        // Eligibility check only; the peer locks
                        // after the segment decodes and passes
                        // replay, so a spoofed/garbage datagram
                        // from a candidate address cannot claim
                        // the association.
                        let writer = writer.lock().await;
                        match writer.packet_peer() {
                            Some(locked) if peer != locked => continue,
                            None if !candidates.contains(&peer) => continue,
                            _ => {}
                        }
                    }
                    let segment = match decode_mieru_packet_segment(&mut recv, &buffer[..read]) {
                        Ok(segment) => segment,
                        Err(error) => {
                            tracing::debug!("drop undecodable Mieru UDP packet from {peer}: {error:?}");
                            continue;
                        }
                    };
                    if replay_checked_protocol(segment.metadata.protocol())
                        && replay
                            .check_and_store(
                                &hashed_password,
                                &buffer[..PACKET_METADATA_LEN.min(read)],
                            )
                            .is_err()
                    {
                        tracing::debug!("drop replayed Mieru UDP close packet from {peer}");
                        continue;
                    }
                    writer.lock().await.lock_packet_peer(peer);
                    match segment.metadata.protocol() {
                        OPEN_SESSION_RESPONSE | DATA_SERVER_TO_CLIENT => {
                            if let Some(un_ack_seq) = segment.metadata.un_ack_seq() {
                                ack_session_segments(
                                    &sessions,
                                    segment.metadata.session_id(),
                                    un_ack_seq,
                                    segment.metadata.window_size(),
                                )
                                .await;
                            }
                            route_session_segment(&sessions, segment, Some(ACK_CLIENT_TO_SERVER))
                                .await?;
                        }
                        CLOSE_SESSION_REQUEST => {
                            let session_id = segment.metadata.session_id();
                            write_close_response(&writer, session_id).await?;
                            close_mieru_session_entry(&sessions, session_id).await;
                        }
                        CLOSE_SESSION_RESPONSE => {
                            close_mieru_session_entry(&sessions, segment.metadata.session_id())
                                .await;
                        }
                        ACK_SERVER_TO_CLIENT => {
                            ack_session_segments(
                                &sessions,
                                segment.metadata.session_id(),
                                segment.metadata.un_ack_seq().unwrap_or(0),
                                segment.metadata.window_size(),
                            )
                            .await;
                        }
                        CLOSE_CONN_REQUEST | CLOSE_CONN_RESPONSE => {}
                        other => bail!("unexpected Mieru UDP client segment protocol {other}"),
                    }
                }
            }
        }
    }
    .await;
    if let Err(error) = result {
        let message = format!("{error:?}");
        *closed.lock().await = Some(message.clone());
        sessions.lock().await.clear();
        abort.trigger();
        tracing::debug!("Mieru UDP client read loop stopped: {message}");
    } else {
        *closed.lock().await = Some("Mieru underlay closed".to_string());
        sessions.lock().await.clear();
    }
}

async fn run_mieru_packet_server(
    config: MieruServerConfig,
    core: ProxyCore,
    users: Vec<MieruUserSecret>,
    socket: UdpSocket,
) -> Result<()> {
    let mtu = config.mtu();
    ensure!(
        mtu > PACKET_OVERHEAD,
        "Mieru UDP packet MTU must be larger than {PACKET_OVERHEAD}"
    );
    configure_mieru_packet_socket(&socket)?;
    let socket = Arc::new(socket);
    tracing::info!("Mieru UDP server listening on {}", socket.local_addr()?);
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let replay = Arc::new(MieruReplayCache::new());
    let abort = Arc::new(TaskAbort::new());
    crate::client_tasks::spawn_client_task(run_mieru_underlay_cleaner(
        sessions.clone(),
        None,
        None,
        abort,
        Arc::new(AtomicBool::new(false)),
    ));
    let users: Arc<[MieruUserSecret]> = users.into();
    let peers = Arc::new(Mutex::new(HashMap::<SocketAddr, MieruPacketPeer>::new()));
    // Bounded handler concurrency: previously every packet was
    // decoded and handled serially in the recv loop, so one
    // flood of trial-decryption work (or one slow segment
    // handler) stalled all peers and overflowed the socket
    // buffer. Excess packets drop; UDP retransmission recovers.
    // Handlers may reorder packets; the session reorder buffer
    // and retransmission already handle that.
    let handlers = Arc::new(Semaphore::new(MAX_PACKET_HANDLERS));
    let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize);
    let mut clean_at = Instant::now() + SESSION_CLEAN_INTERVAL;
    loop {
        let (read, peer) = match socket.recv_from(&mut buffer).await {
            Ok(received) => received,
            Err(error) if is_ignorable_udp_recv_error(&error) => continue,
            Err(error) => {
                return Err(error).context("receive Mieru UDP client packet");
            }
        };
        let peer = canonicalize_socket_addr(peer);
        if Instant::now() >= clean_at {
            peers
                .lock()
                .await
                .retain(|_, cached| cached.last_rx.elapsed() < PACKET_PEER_IDLE_TIMEOUT);
            clean_at = Instant::now() + SESSION_CLEAN_INTERVAL;
        }
        let Ok(permit) = handlers.clone().try_acquire_owned() else {
            continue;
        };
        let packet = buffer[..read].to_vec();
        let socket = socket.clone();
        let sessions = sessions.clone();
        let core = core.clone();
        let users = users.clone();
        let peers = peers.clone();
        let replay = replay.clone();
        let user_hint_mandatory = config.user_hint_mandatory;
        let traffic_pattern = config.traffic_pattern.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _permit = permit;
            if let Err(error) = handle_mieru_packet(
                packet,
                peer,
                socket,
                sessions,
                core,
                users,
                peers,
                replay,
                mtu,
                user_hint_mandatory,
                traffic_pattern,
            )
            .await
            {
                // One bad segment must not kill the packet server.
                tracing::debug!("Mieru UDP packet from {peer} failed: {error:?}");
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_mieru_packet(
    packet: Vec<u8>,
    peer: SocketAddr,
    socket: Arc<UdpSocket>,
    sessions: MieruSessionMap,
    core: ProxyCore,
    users: Arc<[MieruUserSecret]>,
    peers: Arc<Mutex<HashMap<SocketAddr, MieruPacketPeer>>>,
    replay: Arc<MieruReplayCache>,
    mtu: usize,
    user_hint_mandatory: bool,
    traffic_pattern: Option<MieruTrafficPattern>,
) -> Result<()> {
    let key_epoch = mieru_key_epoch()?;
    let cached = {
        let peers = peers.lock().await;
        peers.get(&peer).map(|cached| MieruPacketPeer {
            cipher: cached.cipher.clone(),
            user: cached.user.clone(),
            writer: cached.writer.clone(),
            key_epoch: cached.key_epoch,
            last_rx: cached.last_rx,
        })
    };
    if let Some(cached) = cached
        && let Ok(segment) = cached.decode(&packet, key_epoch, user_hint_mandatory, &replay)
    {
        // Every packet still passes AEAD, timestamp, hint and replay checks.
        // Reuse the authenticated underlay key and writer until key rotation.
        if let Some(entry) = peers.lock().await.get_mut(&peer) {
            entry.last_rx = Instant::now();
        }
        return handle_server_segment(
            segment,
            cached.writer.clone(),
            sessions,
            core,
            cached.user.clone(),
            mtu,
            true,
            peer,
            None,
            None,
        )
        .await;
    }
    let (segment, user, cipher) = match decode_mieru_packet_segment_for_server(
        &packet,
        &users,
        user_hint_mandatory,
        traffic_pattern.as_ref(),
        &replay,
    ) {
        Ok(decoded) => decoded,
        Err(error) => {
            tracing::debug!("drop undecodable Mieru UDP packet from {peer}: {error:?}");
            return Ok(());
        }
    };
    let session_id = segment.metadata.session_id();
    // Rebinding an existing session's writer to this peer/cipher is what
    // lets a client roam, so it must only happen for the session's owner:
    // otherwise any authenticated user who guesses a session ID could
    // redirect that session's downstream traffic to themselves.
    let peer_writer = {
        let peers = peers.lock().await;
        peers
            .get(&peer)
            .filter(|cached| {
                cached.user.username == user.username
                    && crate::protocol::constant_time_eq(
                        &cached.user.hashed_password,
                        &user.hashed_password,
                    )
            })
            .map(|cached| cached.writer.clone())
    };
    let existing = owned_session_writer(&sessions, session_id, &user)
        .await
        .or(peer_writer);
    let writer = if let Some(existing) = existing {
        {
            let mut writer = existing.lock().await;
            writer.lock_packet_peer(peer);
            writer.set_cipher(cipher.clone());
        }
        existing
    } else {
        Arc::new(Mutex::new(MieruAnyWriter::Packet(MieruPacketWriter::new(
            socket,
            Some(peer),
            Vec::new(),
            cipher.clone(),
            mtu,
            traffic_pattern.clone(),
        ))))
    };
    {
        let mut peers = peers.lock().await;
        if peers.len() < MAX_PACKET_PEERS || peers.contains_key(&peer) {
            peers.insert(
                peer,
                MieruPacketPeer {
                    cipher,
                    user: user.clone(),
                    writer: writer.clone(),
                    key_epoch,
                    last_rx: Instant::now(),
                },
            );
        }
    }
    handle_server_segment(
        segment, writer, sessions, core, user, mtu, true, peer, None, None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_server_segment(
    segment: MieruSegment,
    writer: Arc<Mutex<MieruAnyWriter>>,
    sessions: MieruSessionMap,
    core: ProxyCore,
    user: MieruUserSecret,
    mtu: usize,
    reliable: bool,
    peer: SocketAddr,
    abort: Option<Arc<TaskAbort>>,
    had_session: Option<Arc<AtomicBool>>,
) -> Result<()> {
    // A segment may only touch an existing session owned by the user it
    // authenticated as. Drop cross-user segments silently: no payload
    // injection, no ACK/window manipulation, no close, and no response that
    // would confirm the guessed session ID exists.
    {
        let session_id = segment.metadata.session_id();
        let sessions = sessions.lock().await;
        if let Some(entry) = sessions.get(&session_id)
            && !entry.is_owned_by(&user)
        {
            tracing::debug!(
                "drop Mieru segment for session {session_id} from non-owner {}",
                user.username
            );
            return Ok(());
        }
    }
    match segment.metadata.protocol() {
        OPEN_SESSION_REQUEST => {
            let session_id = segment.metadata.session_id();
            if session_id == 0 {
                // Drop only this open request; erroring would
                // tear down the whole underlay (see L-24).
                tracing::debug!("dropping Mieru open request with reserved session ID 0");
                return Ok(());
            }
            {
                let locked = sessions.lock().await;
                if locked.contains_key(&session_id) {
                    drop(locked);
                    route_session_segment(
                        &sessions,
                        segment,
                        reliable.then_some(ACK_SERVER_TO_CLIENT),
                    )
                    .await?;
                    return Ok(());
                }
                if mieru_session_table_full(locked.len()) {
                    // Drop the open request rather than erroring:
                    // an error here would tear down the whole
                    // underlay and every other session on it. The
                    // client sees no open response and retries.
                    tracing::debug!(
                        session_id,
                        "Mieru session table full ({MAX_MIERU_SESSIONS}); dropping open request"
                    );
                    return Ok(());
                }
            }
            let core_session = core
                .authenticate_from(&user.core_credential(), peer)
                .await?;
            let (inbound_tx, inbound_rx) = mpsc::channel(SESSION_INBOUND_QUEUE);
            let (outbound_tx, outbound_rx) = mpsc::channel(SESSION_OUTBOUND_QUEUE);
            let flow = ReceiveFlow::new(mtu);
            let receive_flow = flow.clone();
            let entry_id = next_entry_id();
            let last_active = Arc::new(AtomicU64::new(unix_secs_now()));
            let staging = (!reliable).then(|| {
                spawn_stream_router(
                    inbound_tx.clone(),
                    outbound_tx.clone(),
                    flow.clone(),
                    ACK_SERVER_TO_CLIENT,
                )
            });
            let entry = MieruSessionEntry {
                id: entry_id,
                last_active: last_active.clone(),
                inbound: inbound_tx.clone(),
                outbound: outbound_tx.clone(),
                ordered: reliable,
                recv: Arc::new(Mutex::new(MieruReceiveState::default())),
                flow,
                writer: writer.clone(),
                owner: Some(user.owner_key()),
                staging,
            };
            let session = MieruSession::new(inbound_rx, outbound_tx.clone())
                .with_receive_flow(&entry, ACK_SERVER_TO_CLIENT);
            {
                // Check-and-insert under one lock: a session that appeared
                // while authenticating must not be overwritten.
                let mut locked = sessions.lock().await;
                if let Some(existing) = locked.get(&session_id) {
                    let owned = existing.is_owned_by(&user);
                    drop(locked);
                    if owned {
                        route_session_segment(
                            &sessions,
                            segment,
                            reliable.then_some(ACK_SERVER_TO_CLIENT),
                        )
                        .await?;
                    }
                    return Ok(());
                }
                // Recheck at insert: concurrent opens all passed
                // the pre-auth check below the cap. Dropping the
                // entry/session here (output not yet spawned)
                // refuses this open without tearing down the
                // underlay.
                if mieru_session_table_full(locked.len()) {
                    tracing::debug!(
                        session_id,
                        "Mieru session table full ({MAX_MIERU_SESSIONS}); dropping open request"
                    );
                    return Ok(());
                }
                locked.insert(session_id, entry);
            }
            if let Some(had_session) = had_session.as_ref() {
                had_session.store(true, Ordering::Relaxed);
            }
            crate::client_tasks::spawn_client_task(run_mieru_session_output(
                session_id,
                false,
                false,
                writer.clone(),
                outbound_rx,
                reliable,
                mtu,
                receive_flow,
                sessions.clone(),
                abort,
                Some(user.owner_key()),
                entry_id,
                last_active,
            ));
            if outbound_tx
                .try_send(SessionCommand::SendSegment(MieruSegment {
                    metadata: MieruMetadata::Session(MieruSessionMetadata {
                        protocol: OPEN_SESSION_RESPONSE,
                        session_id,
                        seq: 0,
                        status_code: STATUS_OK,
                        payload_len: 0,
                        suffix_len: 0,
                    }),
                    payload: Vec::new(),
                }))
                .is_err()
            {
                bail!("Mieru session {session_id} output queue closed before open response");
            }
            route_session_segment(&sessions, segment, reliable.then_some(ACK_SERVER_TO_CLIENT))
                .await?;
            crate::client_tasks::spawn_client_task(async move {
                if let Err(error) = handle_mieru_server_socks_session(session, core_session).await {
                    tracing::warn!("Mieru session {session_id} failed: {error:?}");
                }
            });
        }
        DATA_CLIENT_TO_SERVER => {
            if let Some(un_ack_seq) = segment.metadata.un_ack_seq() {
                ack_session_segments(
                    &sessions,
                    segment.metadata.session_id(),
                    un_ack_seq,
                    segment.metadata.window_size(),
                )
                .await;
            }
            route_session_segment(&sessions, segment, reliable.then_some(ACK_SERVER_TO_CLIENT))
                .await?;
        }
        CLOSE_SESSION_REQUEST => {
            let session_id = segment.metadata.session_id();
            write_close_response(&writer, session_id).await?;
            let owner = user.owner_key();
            close_owned_mieru_session_entry(&sessions, session_id, Some(&owner), None).await;
        }
        CLOSE_SESSION_RESPONSE => {
            let owner = user.owner_key();
            close_owned_mieru_session_entry(
                &sessions,
                segment.metadata.session_id(),
                Some(&owner),
                None,
            )
            .await;
        }
        ACK_CLIENT_TO_SERVER => {
            ack_session_segments(
                &sessions,
                segment.metadata.session_id(),
                segment.metadata.un_ack_seq().unwrap_or(0),
                segment.metadata.window_size(),
            )
            .await;
        }
        CLOSE_CONN_REQUEST | CLOSE_CONN_RESPONSE => {}
        other => bail!("unexpected Mieru server segment protocol {other}"),
    }
    Ok(())
}

struct OutstandingSegment {
    segment: MieruSegment,
    attempts: u8,
    sent: Instant,
}

struct PacketSendWindow {
    peer_ack: u32,
    peer_window: usize,
    congestion: Cubic,
    duplicate_acks: u8,
    fast_retransmit: bool,
    recovery_until: Option<u32>,
    rto: Duration,
    srtt: Option<f64>,
    rtt_var: f64,
}

impl Default for PacketSendWindow {
    fn default() -> Self {
        Self {
            peer_ack: 0,
            peer_window: 32,
            congestion: Cubic::new(MAX_PENDING_SEGMENTS),
            duplicate_acks: 0,
            fast_retransmit: false,
            recovery_until: None,
            rto: Duration::from_millis(PACKET_RETRANSMIT_INTERVAL_MS),
            srtt: None,
            rtt_var: 0.0,
        }
    }
}

impl PacketSendWindow {
    fn can_send(&self, next_seq: u32, in_flight: usize) -> bool {
        in_flight < self.congestion.window()
            && next_seq.wrapping_sub(self.peer_ack) < self.peer_window as u32
    }

    fn ack(
        &mut self,
        ack: u32,
        window: u16,
        next_seq: u32,
        unacked: &mut BTreeMap<u32, OutstandingSegment>,
    ) -> usize {
        let advance = ack.wrapping_sub(self.peer_ack);
        if advance >= (1 << 31) || ack.wrapping_sub(next_seq) < (1 << 31) && ack != next_seq {
            return 0;
        }
        self.peer_window = usize::from(window).min(MAX_PENDING_SEGMENTS);
        if advance == 0 && unacked.contains_key(&ack) {
            self.duplicate_acks = self.duplicate_acks.saturating_add(1);
            if self.duplicate_acks == 3 && unacked[&ack].attempts == 1 {
                self.fast_retransmit = true;
            }
        } else {
            self.duplicate_acks = 0;
            self.fast_retransmit = false;
        }
        let now = Instant::now();
        let window_limited = unacked.len() * 2 >= self.congestion.window();
        let mut acknowledged = 0;
        let mut sample = None;
        // Remove only the acknowledged prefix, including sequence wraparound.
        // Scanning all outstanding segments on every ACK is quadratic in flight size.
        while let Some((&seq, _)) = unacked
            .range(self.peer_ack..)
            .next()
            .or_else(|| unacked.first_key_value())
        {
            if ack.wrapping_sub(seq) == 0 || ack.wrapping_sub(seq) >= (1 << 31) {
                break;
            }
            let segment = unacked.remove(&seq).unwrap();
            acknowledged += 1;
            if segment.attempts == 1 {
                sample = Some(now.saturating_duration_since(segment.sent).as_secs_f64());
            }
        }
        self.peer_ack = ack;
        if let Some(end) = self.recovery_until {
            if ack.wrapping_sub(end) < (1 << 31) {
                self.recovery_until = None;
            } else if advance > 0
                && unacked
                    .get(&ack)
                    .is_some_and(|segment| segment.attempts == 1)
            {
                // A partial cumulative ACK exposes another hole in the same flight.
                self.fast_retransmit = true;
            }
        }
        if let Some(sample) = sample {
            if let Some(srtt) = self.srtt {
                self.rtt_var = 0.75 * self.rtt_var + 0.25 * (srtt - sample).abs();
                self.srtt = Some(0.875 * srtt + 0.125 * sample);
            } else {
                self.srtt = Some(sample);
                self.rtt_var = sample / 2.0;
            }
            // Timer granularity and delayed ACKs must not make a stable RTT
            // expire its oldest segment just before the next ACK is handled.
            self.rto = Duration::from_secs_f64(
                (self.srtt.unwrap() + (4.0 * self.rtt_var).max(0.01) + 0.001).clamp(0.1, 3.0),
            );
        }
        if self.recovery_until.is_some() {
            return acknowledged;
        }
        let rtt = self.rtt();
        self.congestion.ack(acknowledged, rtt, now, window_limited);
        acknowledged
    }

    fn rtt(&self) -> Duration {
        Duration::from_secs_f64(self.srtt.unwrap_or(0.1).max(0.001))
    }

    fn on_retransmit(&mut self, next_seq: u32, timeout: bool) {
        if self.recovery_until.is_none() {
            self.congestion.loss(timeout);
            self.recovery_until = Some(next_seq);
        }
        self.fast_retransmit = false;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_mieru_session_output(
    session_id: u32,
    is_client: bool,
    close_underlay_on_close: bool,
    writer: Arc<Mutex<MieruAnyWriter>>,
    mut outbound: mpsc::Receiver<SessionCommand>,
    reliable: bool,
    mtu: usize,
    receive_flow: Arc<ReceiveFlow>,
    sessions: MieruSessionMap,
    abort: Option<Arc<TaskAbort>>,
    owner: Option<MieruSessionOwner>,
    entry_id: u64,
    last_active: Arc<AtomicU64>,
) {
    let mut flow = PacketSendWindow::default();
    let (mut data_packets, mut ack_packets, mut fast_retransmits, mut timeout_retransmits) =
        (0u64, 0u64, 0u64, 0u64);
    let result: Result<()> = async {
        let mut next_seq = if is_client { 0 } else { 1 };
        let mut opened = !is_client;
        let mut unacked = BTreeMap::<u32, OutstandingSegment>::new();
        let mut pending = VecDeque::<(Vec<u8>, OwnedSemaphorePermit, usize)>::new();
        let mut pending_ack: Option<MieruDataAckMetadata> = None;
        let mut ack_at = Instant::now();
        let mut closing = false;
        let mut last_tx = Instant::now();
        let mut heartbeat_at = last_tx + heartbeat_interval()?;
        loop {
            let oldest_seq = unacked.range(flow.peer_ack..).next()
                .or_else(|| unacked.first_key_value()).map(|(&seq, _)| seq);
            let retransmit_at = if flow.fast_retransmit { Instant::now() } else {
                oldest_seq.map(|seq| {
                    let segment = &unacked[&seq];
                    segment.sent + (flow.rto * (1u32 << segment.attempts.saturating_sub(1).min(4)))
                        .min(Duration::from_secs(3))
                }).unwrap_or(heartbeat_at)
            };
            if closing && pending.is_empty() && unacked.is_empty() && pending_ack.is_none() {
                let _ = writer.lock().await.write_segment(MieruSegment {
                    metadata: MieruMetadata::Session(MieruSessionMetadata {
                        protocol: CLOSE_SESSION_REQUEST, session_id, seq: next_seq,
                        status_code: STATUS_OK, payload_len: 0, suffix_len: 0,
                    }),
                    payload: Vec::new(),
                }).await;
                if close_underlay_on_close { let _ = writer.lock().await.shutdown().await; }
                return Ok::<(), anyhow::Error>(());
            }
            tokio::select! {
                command = outbound.recv() => {
                    let Some(command) = command else {
                        return Ok::<(), anyhow::Error>(());
                    };
                    match command {
                        SessionCommand::Data(payload, permit) => {
                            pending.push_back((payload, permit, 0));
                        }
                        SessionCommand::SendSegment(segment) => {
                            write_output_segment(&writer, segment, reliable, &mut unacked).await?;
                            last_tx = Instant::now();
                            heartbeat_at = last_tx + heartbeat_interval()?;
                        }
                        SessionCommand::SendAck {
                            protocol,
                            immediate,
                        } => {
                            let ack = MieruDataAckMetadata {
                                protocol, session_id, seq: next_seq.wrapping_sub(1),
                                un_ack_seq: 0, window_size: 0, fragment: 0, prefix_len: 0, payload_len: 0, suffix_len: 0,
                            };
                            if immediate {
                                // Preserve duplicate ACKs for fast hole recovery.
                                pending_ack = None;
                                writer.lock().await.write_segment(MieruSegment {
                                    metadata: MieruMetadata::DataAck(receive_flow.ack(ack)), payload: Vec::new(),
                                }).await?;
                                ack_packets += 1;
                                last_tx = Instant::now();
                                heartbeat_at = last_tx + heartbeat_interval()?;
                            } else {
                                if pending_ack.is_none() { ack_at = Instant::now() + Duration::from_millis(1); }
                                pending_ack = Some(ack);
                            }
                        }
                        SessionCommand::PeerAck { un_ack_seq, window_size } => {
                            flow.ack(un_ack_seq, window_size, next_seq, &mut unacked);
                        }
                        SessionCommand::Close => { closing = true; }

                    }
                }
                _ = tokio::time::sleep_until(ack_at), if pending_ack.is_some() => {
                    let ack = pending_ack.take().unwrap();
                    writer.lock().await.write_segment(MieruSegment {
                        metadata: MieruMetadata::DataAck(receive_flow.ack(ack)), payload: Vec::new(),
                    }).await?;
                    ack_packets += 1;
                    last_tx = Instant::now();
                    heartbeat_at = last_tx + heartbeat_interval()?;
                }
                _ = tokio::time::sleep_until(retransmit_at), if reliable && !unacked.is_empty() => {
                    // Cumulative ACKs mean retransmitting the first hole is
                    // enough. Never resend the whole in-flight window at once.
                    if let Some(outstanding) = oldest_seq.and_then(|seq| unacked.get_mut(&seq)) {
                        let timeout = flow.rto * (1u32 << outstanding.attempts.saturating_sub(1).min(4));
                        if flow.fast_retransmit || outstanding.sent.elapsed() >= timeout.min(Duration::from_secs(3)) {
                            ensure!(outstanding.attempts < PACKET_TX_COUNT_LIMIT,
                                "too many retransmissions of Mieru segment {}", outstanding.segment.metadata.seq());
                            if flow.fast_retransmit { fast_retransmits += 1; } else { timeout_retransmits += 1; }
                            let timeout = !flow.fast_retransmit;
                            writer.lock().await.write_segment(outstanding.segment.clone()).await?;
                            outstanding.attempts += 1;
                            outstanding.sent = Instant::now();
                            flow.on_retransmit(next_seq, timeout);
                            last_tx = Instant::now();
                            heartbeat_at = last_tx + heartbeat_interval()?;
                        }
                    }
                }
                _ = std::future::ready(()), if !pending.is_empty() && (!reliable || flow.can_send(next_seq, unacked.len())) => {
                    let (payload, _, offset) = pending.front_mut().unwrap();
                    let max_chunk = if reliable {
                        mtu.checked_sub(PACKET_OVERHEAD).filter(|size| *size > 0)
                            .context("Mieru UDP packet MTU is too small")?.min(MAX_PDU)
                    } else { MAX_PDU };
                    let open = is_client && !opened;
                    let n = if open && payload.len() > MAX_SESSION_OPEN_PAYLOAD.min(max_chunk) {
                        0
                    } else { (payload.len() - *offset).min(max_chunk) };
                    let metadata = if open {
                        MieruMetadata::Session(MieruSessionMetadata {
                            protocol: OPEN_SESSION_REQUEST, session_id, seq: next_seq,
                            status_code: STATUS_OK, payload_len: 0, suffix_len: 0,
                        })
                    } else {
                        MieruMetadata::DataAck(MieruDataAckMetadata {
                            protocol: if is_client { DATA_CLIENT_TO_SERVER } else { DATA_SERVER_TO_CLIENT },
                            session_id, seq: next_seq, un_ack_seq: receive_flow.un_ack_seq.load(Ordering::Relaxed),
                            window_size: receive_flow.refresh().1 as u16, fragment: 0, prefix_len: 0, payload_len: 0, suffix_len: 0,
                        })
                    };
                    let segment = MieruSegment { metadata, payload: payload[*offset..*offset+n].to_vec() };
                    if reliable {
                        let rtt = flow.rtt();
                        flow.congestion.sent(Instant::now(), unacked.len(), rtt);
                    }
                    write_output_segment(&writer, segment, reliable, &mut unacked).await?;
                    data_packets += 1;
                    // DATA carries the current cumulative ACK and receive window.
                    if !open { pending_ack = None; }
                    next_seq = next_seq.wrapping_add(1);
                    opened = true;
                    *offset += n;
                    if *offset == payload.len() { pending.pop_front(); }
                    last_tx = Instant::now();
                    heartbeat_at = last_tx + heartbeat_interval()?;
                    // Let receive and relay tasks consume each bounded burst.
                    tokio::task::yield_now().await;
                }
                _ = tokio::time::sleep_until(heartbeat_at), if opened => {
                    // UDP session whose peer vanished (or was
                    // spoofed): stop heartbeating into the void
                    // and expire instead of pinning the session.
                    if reliable
                        && unix_secs_now()
                            .saturating_sub(last_active.load(Ordering::Relaxed))
                            > PACKET_SESSION_IDLE_SECS
                    {
                        return Ok::<(), anyhow::Error>(());
                    }
                    writer
                        .lock()
                        .await
                        .write_segment(MieruSegment {
                            metadata: MieruMetadata::DataAck(MieruDataAckMetadata {
                                protocol: if is_client {
                                    ACK_CLIENT_TO_SERVER
                                } else {
                                    ACK_SERVER_TO_CLIENT
                                },
                                session_id,
                                seq: next_seq.saturating_sub(1),
                                un_ack_seq: receive_flow.un_ack_seq.load(Ordering::Relaxed),
                                window_size: receive_flow.refresh().1 as u16,
                                fragment: 0,
                                prefix_len: 0,
                                payload_len: 0,
                                suffix_len: 0,
                            }),
                            payload: Vec::new(),
                        })
                        .await?;
                    last_tx = Instant::now();
                    heartbeat_at = last_tx + heartbeat_interval()?;
                }
            }
        }
    }
    .await;
    if reliable {
        tracing::debug!(
            session_id,
            data_packets,
            ack_packets,
            fast_retransmits,
            timeout_retransmits,
            congestion_window = flow.congestion.window(),
            rto_ms = flow.rto.as_secs_f64() * 1000.0,
            srtt_ms = flow.srtt.map(|rtt| rtt * 1000.0),
            "Mieru UDP transport stats"
        );
    }
    // Only remove our own entry: a successor session reusing this ID (same
    // or another user) must survive this task's late exit.
    close_owned_mieru_session_entry(&sessions, session_id, owner.as_ref(), Some(entry_id)).await;
    if let Err(error) = result {
        tracing::debug!("Mieru session {session_id} output stopped: {error:?}");
        if !reliable && let Some(abort) = abort {
            abort.trigger();
            let _ = writer.lock().await.shutdown().await;
        }
    }
}

async fn write_output_segment(
    writer: &Arc<Mutex<MieruAnyWriter>>,
    segment: MieruSegment,
    reliable: bool,
    unacked: &mut BTreeMap<u32, OutstandingSegment>,
) -> Result<()> {
    let seq = segment.metadata.seq();
    let should_track = reliable
        && matches!(
            segment.metadata.protocol(),
            OPEN_SESSION_REQUEST
                | OPEN_SESSION_RESPONSE
                | DATA_CLIENT_TO_SERVER
                | DATA_SERVER_TO_CLIENT
        );
    writer.lock().await.write_segment(segment.clone()).await?;
    if should_track {
        unacked.insert(
            seq,
            OutstandingSegment {
                segment,
                attempts: 1,
                sent: Instant::now(),
            },
        );
    }
    Ok(())
}

async fn run_mieru_underlay_cleaner(
    sessions: MieruSessionMap,
    writer: Option<Arc<Mutex<MieruAnyWriter>>>,
    closed: Option<Arc<Mutex<Option<String>>>>,
    abort: Arc<TaskAbort>,
    had_session: Arc<AtomicBool>,
) {
    let mut ticker = tokio::time::interval_at(
        Instant::now() + SESSION_CLEAN_INTERVAL,
        SESSION_CLEAN_INTERVAL,
    );
    loop {
        tokio::select! {
            _ = abort.cancelled() => return,
            _ = ticker.tick() => {}
        }
        {
            let mut sessions = sessions.lock().await;
            // Packet-server table (writer None): also expire UDP
            // sessions idle past the heartbeat horizon. Dropping
            // the entry closes its inbound sender, so the socks
            // session task sees EOF and releases its socket.
            let expire_idle = writer.is_none();
            sessions.retain(|_, entry| {
                !entry.outbound.is_closed() && !(expire_idle && entry.idle_expired())
            });
            if writer.is_none() || !had_session.load(Ordering::Relaxed) || !sessions.is_empty() {
                continue;
            }
        }
        if let Some(closed) = closed.as_ref() {
            let mut guard = closed.lock().await;
            if guard.is_none() {
                *guard = Some("Mieru underlay closed on idle".to_string());
            }
        }
        abort.trigger();
        if let Some(writer) = writer.as_ref() {
            let _ = writer.lock().await.shutdown().await;
        }
        return;
    }
}

async fn close_mieru_session_entry(sessions: &MieruSessionMap, session_id: u32) {
    sessions.lock().await.remove(&session_id);
}

/// Remove a session only if it still belongs to `owner` (`None` matches
/// client-side entries). A stale close must not evict a successor session
/// that reused the ID.
async fn close_owned_mieru_session_entry(
    sessions: &MieruSessionMap,
    session_id: u32,
    owner: Option<&MieruSessionOwner>,
    entry_id: Option<u64>,
) {
    let mut sessions = sessions.lock().await;
    if sessions.get(&session_id).is_some_and(|entry| {
        entry.owner.as_ref() == owner && entry_id.is_none_or(|id| entry.id == id)
    }) {
        sessions.remove(&session_id);
    }
}

/// Writer of an existing session, but only for its authenticated owner.
/// This is the roaming/redirect path: handing another user's writer to the
/// caller would let them rebind its peer and cipher to themselves.
async fn owned_session_writer(
    sessions: &MieruSessionMap,
    session_id: u32,
    user: &MieruUserSecret,
) -> Option<Arc<Mutex<MieruAnyWriter>>> {
    sessions
        .lock()
        .await
        .get(&session_id)
        .filter(|entry| entry.is_owned_by(user))
        .map(|entry| entry.writer.clone())
}

fn jittered_heartbeat_interval_ms() -> Result<u64> {
    let jitter_ms = random_heartbeat_jitter_ms()?;
    Ok((SESSION_HEARTBEAT_INTERVAL.as_millis() as i64 + i64::from(jitter_ms)) as u64)
}

fn heartbeat_interval() -> Result<Duration> {
    Ok(Duration::from_millis(jittered_heartbeat_interval_ms()?))
}

fn random_heartbeat_jitter_ms() -> Result<i32> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).context("generate Mieru heartbeat jitter")?;
    let range = (SESSION_HEARTBEAT_JITTER_MS * 2 + 1) as u32;
    Ok((u32::from_le_bytes(bytes) % range) as i32 - SESSION_HEARTBEAT_JITTER_MS)
}

async fn route_session_segment(
    sessions: &MieruSessionMap,
    segment: MieruSegment,
    ack_protocol: Option<u8>,
) -> Result<()> {
    let session_id = segment.metadata.session_id();
    let seq = segment.metadata.seq();
    let payload = segment.payload;
    let entry = sessions.lock().await.get(&session_id).cloned();
    if let Some(entry) = entry {
        entry.touch();
        if let Some(staging) = &entry.staging {
            // Stream session: hand off to the per-session router
            // so this session's receive-budget wait cannot stall
            // the underlay read loop for every other session.
            // Only a full staging queue (64 segments already
            // waiting on a slow consumer) backpressures here;
            // dropping would corrupt the byte stream.
            let _ = staging.send((payload, seq)).await;
            return Ok(());
        }
        let (un_ack_seq, immediate) = if entry.ordered {
            let mut recv = entry.recv.lock().await;
            let mut immediate = seq != recv.next_seq;
            if seq == recv.next_seq {
                if let Some(payload) = entry.flow.reserve_packet(payload, false) {
                    deliver_session_payload(&entry.inbound, payload);
                    recv.next_seq = recv.next_seq.wrapping_add(1);
                    loop {
                        let next_seq = recv.next_seq;
                        let Some(payload) = recv.pending.remove(&next_seq) else {
                            break;
                        };
                        deliver_session_payload(&entry.inbound, payload);
                        recv.next_seq = recv.next_seq.wrapping_add(1);
                    }
                } else {
                    // Do not acknowledge bytes that could not be retained.
                    immediate = true;
                }
            } else if seq.wrapping_sub(recv.next_seq) < MAX_PENDING_SEGMENTS as u32 {
                // Keep the receive window bounded. Late packets are duplicates;
                // packets beyond it are retried after the cumulative ACK advances.
                if !recv.pending.contains_key(&seq)
                    && let Some(payload) = entry.flow.reserve_packet(payload, true)
                {
                    recv.pending.insert(seq, payload);
                }
            }
            entry
                .flow
                .pending
                .store(recv.pending.len() as u32, Ordering::Relaxed);
            entry.flow.refresh();
            (recv.next_seq, immediate)
        } else {
            let payload = entry.flow.reserve_stream(payload).await?;
            deliver_session_payload(&entry.inbound, payload);
            (seq.wrapping_add(1), false)
        };
        entry.flow.un_ack_seq.store(un_ack_seq, Ordering::Relaxed);
        if let Some(protocol) = ack_protocol {
            try_send_ack_command(
                &entry.outbound,
                SessionCommand::SendAck {
                    protocol,
                    immediate,
                },
            );
        }
    }
    Ok(())
}

fn deliver_session_payload(sender: &mpsc::Sender<ReceivedPayload>, payload: ReceivedPayload) {
    if !payload.payload.is_empty() && sender.try_send(payload).is_err() {
        // Queue full/closed: drop the payload; its ReceiveFlow
        // permit frees with it. Depth is sized above the byte
        // budget's item cap, so full means a stalled consumer
        // already holding the whole budget.
        tracing::debug!("Mieru session inbound queue full; dropping payload");
    }
}

async fn ack_session_segments(
    sessions: &MieruSessionMap,
    session_id: u32,
    un_ack_seq: u32,
    window_size: u16,
) {
    let entry = sessions.lock().await.get(&session_id).cloned();
    if let Some(entry) = entry {
        entry.touch();
        try_send_ack_command(
            &entry.outbound,
            SessionCommand::PeerAck {
                un_ack_seq,
                window_size,
            },
        );
    }
}

async fn write_close_response(writer: &Arc<Mutex<MieruAnyWriter>>, session_id: u32) -> Result<()> {
    writer
        .lock()
        .await
        .write_segment(MieruSegment {
            metadata: MieruMetadata::Session(MieruSessionMetadata {
                protocol: CLOSE_SESSION_RESPONSE,
                session_id,
                seq: 0,
                status_code: STATUS_OK,
                payload_len: 0,
                suffix_len: 0,
            }),
            payload: Vec::new(),
        })
        .await
}

async fn handle_mieru_server_socks_session(
    mut session: MieruSession,
    core_session: CoreSession,
) -> Result<()> {
    let request = tokio::select! {
        _ = core_session.cancelled() => bail!("core session cancelled"),
        result = tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, read_socks_request(&mut session)) =>
            result.context("Mieru SOCKS request timed out")??,
    };
    match request {
        SocksRequest::Connect(target) => {
            let mut remote =
                match crate::server_routing::dial_tcp_routed(&core_session, &target, &mut session)
                    .await
                {
                    Ok(remote) => remote,
                    Err(error) => {
                        let _ = write_socks_reply_with_bind(
                            &mut session,
                            crate::socks::reply_code_for_error(&error),
                            unspecified_v4(),
                        )
                        .await;
                        let _ = session.shutdown().await;
                        return Err(error);
                    }
                };
            let bind = unspecified_v4();
            write_socks_reply_with_bind(&mut session, 0, bind).await?;
            tracing::debug!("Mieru opened {}", target_name(&target));
            relay_bidirectional_counted(&mut session, &mut remote, core_session, "Mieru").await
        }
        SocksRequest::UdpAssociate => handle_mieru_server_udp(session, core_session).await,
    }
}

/// Idle cap for a Mieru UDP association, aligned with the
/// VLESS/Trojan/VMess stream-carried UDP associations (60s).
/// This was 300s; unified to 60s so every stream-carried
/// association reaps on the same bound (a client that wants a
/// longer-lived mapping sends keepalive packets, as it must
/// already do for VLESS/Trojan/VMess). The SOCKS inbound keeps
/// its separate 300s because its control connection is a
/// distinct TCP connection with its own lifetime.
const MIERU_UDP_IDLE_TIMEOUT_SECS: u64 = 60;

async fn handle_mieru_server_udp(
    mut session: MieruSession,
    core_session: CoreSession,
) -> Result<()> {
    let udp = Arc::new(
        crate::server_routing::RoutedUdpSocket::bind_dual_stack()
            .await
            .context("bind Mieru UDP")?,
    );
    write_socks_reply_with_bind(&mut session, 0, udp.direct_socket().local_addr()?).await?;
    let (mut reader, writer) = split(session);
    let writer = Arc::new(Mutex::new(writer));
    let last_activity = Arc::new(AtomicU64::new(unix_secs_now()));
    let udp_to_remote = {
        let udp = udp.clone();
        let core_session = core_session.clone();
        let last_activity = last_activity.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let read = read_packet_over_stream(&mut reader, &mut buffer).await?;
                // A malformed packet or one packet's DNS/send
                // failure drops that packet; it must not kill
                // the whole association. A routing Block is
                // already Ok(false) and likewise just drops the
                // packet. Session cancellation still ends it.
                let (target, payload) = match uot::parse_socks_udp_packet(&buffer[..read]) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        tracing::debug!(?error, "discard invalid Mieru UDP packet");
                        continue;
                    }
                };
                last_activity.store(unix_secs_now(), Ordering::Relaxed);
                if let Err(error) = udp
                    .send_routed_counted(&core_session, &target, payload)
                    .await
                {
                    if core_session.is_cancelled() {
                        return Err(error);
                    }
                    tracing::debug!(
                        ?error,
                        target = %target_name(&target),
                        "send Mieru UDP payload failed; dropping packet"
                    );
                }
                last_activity.store(unix_secs_now(), Ordering::Relaxed);
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };
    let remote_to_udp = {
        let udp = udp.clone();
        let core_session = core_session.clone();
        let last_activity = last_activity.clone();
        async move {
            loop {
                let (source, payload) = match udp.recv().await {
                    Ok(received) => received,
                    Err(error)
                        if error
                            .downcast_ref::<io::Error>()
                            .is_some_and(is_ignorable_udp_recv_error) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                // Encode before charging; an unencodable reply
                // drops that packet unbilled, not the association.
                let packet = match uot::encode_socks_udp_packet(&source, &payload) {
                    Ok(packet) => packet,
                    Err(error) => {
                        tracing::debug!(?error, "discard unencodable Mieru UDP reply");
                        continue;
                    }
                };
                last_activity.store(unix_secs_now(), Ordering::Relaxed);
                core_session.record_download(payload.len()).await?;
                let (delivered, written) =
                    write_packet_over_stream_counted(&mut *writer.lock().await, &packet).await;
                if let Err(error) = written {
                    let delivered_payload = delivered
                        .saturating_sub(packet.len() - payload.len())
                        .min(payload.len());
                    core_session.unrecord_download(payload.len() - delivered_payload);
                    return Err(error);
                }
                last_activity.store(unix_secs_now(), Ordering::Relaxed);
            }
            #[allow(unreachable_code)]
            Ok::<(), anyhow::Error>(())
        }
    };
    let idle_expired = async move {
        loop {
            tokio::time::sleep(Duration::from_secs(MIERU_UDP_IDLE_TIMEOUT_SECS / 4)).await;
            if unix_secs_now().saturating_sub(last_activity.load(Ordering::Relaxed))
                >= MIERU_UDP_IDLE_TIMEOUT_SECS
            {
                tracing::debug!("Mieru UDP association idle; closing");
                return Ok::<(), anyhow::Error>(());
            }
        }
    };
    tokio::select! {
        _ = core_session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = udp_to_remote => result,
        result = remote_to_udp => result,
        result = idle_expired => result,
    }
}

fn unspecified_v4() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
}

fn is_ignorable_udp_recv_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

fn random_u32() -> Result<u32> {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).context("generate Mieru session ID")?;
    Ok(u32::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests;
