use crate::core::{CoreSession, ProxyCore};
use crate::padding::PaddingScheme;
use crate::protocol::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, Frame, ProxyTarget,
    decode_target, encode_target, parse_settings, read_auth_preface_hash, read_frame, target_name,
    write_frame,
};
use crate::task_abort::TaskAbort;
use crate::tls::{self, ServerTlsAcceptor, ServerTlsMaterial, ServerTlsStream, TlsEchServerKeys};
use crate::uot;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{HashMap, HashSet};
use std::io::{IoSlice, Read};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, WriteHalf, split};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::{Duration, interval};

fn monotonic_secs() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

const MAX_PENDING_UOT: usize = 256;
const MAX_SESSION_STREAMS: usize = 1024;
/// Pending SYN (SYN seen, no PSH yet) bounds: a client could
/// otherwise pin the full 1024-stream table with bare SYNs
/// forever. Real clients send the target PSH immediately.
const MAX_PENDING_SYN: usize = 256;
const PENDING_SYN_TIMEOUT: Duration = Duration::from_secs(30);
/// Downlink writer queue bounds: frames are queued to a dedicated
/// writer task instead of holding a mutex across socket writes,
/// so one slow client cannot head-of-line block every stream
/// (and the heartbeat) behind a single write. The byte budget
/// bounds queued memory; the write timeout kills a connection
/// whose client stopped reading.
const MAX_QUEUED_DOWNLINK_BYTES: usize = 8 * 1024 * 1024;
const DOWNLINK_QUEUE_FRAMES: usize = 256;
const ANYTLS_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Bound for a must-deliver control frame sent from the frame
/// loop (settings). The loop must never park indefinitely on
/// the downlink byte budget: while it waits it reads no frames
/// and sends no heartbeats, so a client that stopped reading
/// froze the whole connection until the writer's 30s timeout.
/// Droppable control frames (FIN, heartbeat) do not even wait
/// this long — they try_send and drop under congestion.
const FRAME_LOOP_SEND_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PENDING_DIALS: usize = 32;
const MAX_UOT_BUFFER: usize = 192 * 1024; // audit26 L07: max packet (~65.8KiB) + max frame (~65.5KiB)
/// Queued-uplink byte budgets. Frame-count queues alone let one
/// connection pin ~2 GiB (1024 streams x 32 frames x 64 KiB) when
/// targets stop consuming; bytes are what memory costs, so bytes
/// are what is budgeted — per stream (fairness) and per
/// connection (total). A stream that exhausts its budget is
/// closed with FIN instead of blocking the connection's frame
/// loop (and every other stream + heartbeat) behind it.
const MAX_QUEUED_UPLINK_PER_STREAM: usize = 1024 * 1024;
const MAX_QUEUED_UPLINK_PER_CONNECTION: usize = 8 * 1024 * 1024;

/// One queued uplink payload holding its budget permits until the
/// stream task consumes it.
struct QueuedPayload {
    data: Vec<u8>,
    _permits: (OwnedSemaphorePermit, OwnedSemaphorePermit),
}

fn try_queue_payload(
    connection_budget: &Arc<Semaphore>,
    stream_budget: &Arc<Semaphore>,
    data: Vec<u8>,
) -> Option<QueuedPayload> {
    let len = u32::try_from(data.len()).ok()?;
    let stream_permit = stream_budget.clone().try_acquire_many_owned(len).ok()?;
    let connection_permit = connection_budget.clone().try_acquire_many_owned(len).ok()?;
    Some(QueuedPayload {
        data,
        _permits: (stream_permit, connection_permit),
    })
}

struct OutFrame {
    cmd: u8,
    stream_id: u32,
    payload: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

/// Handle to the connection's dedicated writer task. Producers
/// enqueue frames (byte-budgeted); only the writer task touches
/// the socket, with a per-frame write timeout that aborts the
/// whole connection on a stalled client.
/// Per-connection cap on spawned congested-FIN retries
/// (audit13 M-B): past it FINs drop (best-effort; the client
/// has its own timeout) instead of accumulating unbounded
/// semaphore waiters under a flood of unknown-stream frames.
const MAX_FIN_RETRIES: usize = 64;
/// Congested-FIN retry bound. Shorter than the writer timeout
/// so a delayed FIN is less likely to land after the client
/// reused the stream id (the protocol has no generation).
const FIN_RETRY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
struct AnyTlsWriter {
    tx: mpsc::Sender<OutFrame>,
    budget: Arc<Semaphore>,
    fin_retry_permits: Arc<Semaphore>,
    fin_retry_ids: Arc<std::sync::Mutex<HashSet<u32>>>,
}

impl AnyTlsWriter {
    fn new(tx: mpsc::Sender<OutFrame>, budget: Arc<Semaphore>) -> Self {
        Self {
            tx,
            budget,
            fin_retry_permits: Arc::new(Semaphore::new(MAX_FIN_RETRIES)),
            fin_retry_ids: Arc::new(std::sync::Mutex::new(HashSet::new())),
        }
    }
}

impl AnyTlsWriter {
    async fn send_frame(&self, cmd: u8, stream_id: u32, payload: &[u8]) -> Result<()> {
        ensure!(
            payload.len() <= MAX_QUEUED_DOWNLINK_BYTES,
            "AnyTLS frame payload exceeds downlink budget"
        );
        let permit = self
            .budget
            .clone()
            .acquire_many_owned(payload.len().max(1) as u32)
            .await
            .map_err(|_| anyhow::anyhow!("AnyTLS writer closed"))?;
        self.tx
            .send(OutFrame {
                cmd,
                stream_id,
                payload: payload.to_vec(),
                _permit: permit,
            })
            .await
            .map_err(|_| anyhow::anyhow!("AnyTLS writer closed"))
    }

    /// Non-blocking enqueue for droppable control frames (FIN,
    /// heartbeat): returns false instead of waiting when the
    /// byte budget or frame queue is full. The frame loop uses
    /// this so congestion can never stall frame reading.
    fn try_send_frame(&self, cmd: u8, stream_id: u32, payload: &[u8]) -> bool {
        if payload.len() > MAX_QUEUED_DOWNLINK_BYTES {
            return false;
        }
        let Ok(permit) = self
            .budget
            .clone()
            .try_acquire_many_owned(payload.len().max(1) as u32)
        else {
            return false;
        };
        self.tx
            .try_send(OutFrame {
                cmd,
                stream_id,
                payload: payload.to_vec(),
                _permit: permit,
            })
            .is_ok()
    }

    /// Enqueue with a hard bound, for must-deliver control
    /// frames sent from the frame loop. On timeout the caller
    /// fails the connection rather than parking the loop
    /// behind a client that stopped reading.
    async fn send_frame_bounded(
        &self,
        cmd: u8,
        stream_id: u32,
        payload: &[u8],
        bound: Duration,
    ) -> Result<()> {
        tokio::time::timeout(bound, self.send_frame(cmd, stream_id, payload))
            .await
            .map_err(|_| anyhow::anyhow!("AnyTLS downlink congested; closing connection"))?
    }

    /// Enqueue payload, reporting into `enqueued` how many
    /// payload bytes were accepted into the writer queue before
    /// any failure/cancellation. The downlink paths charge
    /// before enqueueing (limiter gate) and refund exactly the
    /// bytes still in the enqueue stage — waiting on the byte
    /// budget or the frame queue — when the stream aborts or
    /// the writer dies: those bytes provably never reached the
    /// client. Bytes already queued stay billed (the writer
    /// may still deliver them; that split is unmeasurable,
    /// same boundary as the relay flush semantics).
    async fn send_payload_tracked(
        &self,
        stream_id: u32,
        payload: &[u8],
        enqueued: &AtomicUsize,
    ) -> Result<()> {
        for chunk in payload.chunks(crate::protocol::MAX_FRAME_PAYLOAD_LEN) {
            self.send_frame(CMD_PSH, stream_id, chunk).await?;
            enqueued.fetch_add(chunk.len(), Ordering::Relaxed);
        }
        Ok(())
    }
}

/// RAII refund for the charged-but-never-enqueued part of an
/// AnyTLS downlink payload: dropping it armed (enqueue error,
/// stream abort, connection abort, task abort) refunds exactly
/// the billed bytes that never entered the writer queue.
/// `enqueued` counts framed-packet bytes accepted into the
/// queue; `header` of those are overhead ahead of the billed
/// payload. Disarm once the whole payload is queued.
struct EnqueueRefundGuard {
    session: CoreSession,
    billed: usize,
    header: usize,
    enqueued: Arc<AtomicUsize>,
    armed: bool,
}

impl EnqueueRefundGuard {
    fn new(session: &CoreSession, billed: usize, header: usize) -> Self {
        Self {
            session: session.clone(),
            billed,
            header,
            enqueued: Arc::new(AtomicUsize::new(0)),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for EnqueueRefundGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let delivered = self
            .enqueued
            .load(Ordering::Relaxed)
            .saturating_sub(self.header)
            .min(self.billed);
        if delivered < self.billed {
            self.session.unrecord_download(self.billed - delivered);
        }
    }
}

fn spawn_anytls_writer(
    mut writer: WriteHalf<EarlyDataTlsStream>,
    connection_abort: Arc<TaskAbort>,
) -> AnyTlsWriter {
    let (tx, mut rx) = mpsc::channel::<OutFrame>(DOWNLINK_QUEUE_FRAMES);
    let budget = Arc::new(Semaphore::new(MAX_QUEUED_DOWNLINK_BYTES));
    tokio::spawn(async move {
        loop {
            let frame = tokio::select! {
                _ = connection_abort.cancelled() => break,
                frame = rx.recv() => match frame {
                    Some(frame) => frame,
                    None => break,
                },
            };
            let written = tokio::time::timeout(
                ANYTLS_WRITE_TIMEOUT,
                write_frame(&mut writer, frame.cmd, frame.stream_id, &frame.payload),
            )
            .await;
            match written {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::debug!("AnyTLS writer failed: {error:?}");
                    connection_abort.trigger();
                    break;
                }
                Err(_) => {
                    tracing::debug!("AnyTLS writer timed out; closing connection");
                    connection_abort.trigger();
                    break;
                }
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), writer.shutdown()).await;
    });
    AnyTlsWriter::new(tx, budget)
}

/// Global stream-budget permit shared between the control
/// entry and the stream task(s): after a client FIN half-close
/// the control drops while the downlink keeps draining, and
/// the stream must stay counted until the task ends.
type SharedStreamPermit = Arc<crate::admission::StreamPermit>;

struct StreamControl {
    sender: mpsc::Sender<QueuedPayload>,
    stream_budget: Arc<Semaphore>,
    abort: Arc<TaskAbort>,
    /// Client CMD_FIN signal: interrupts a rate-limiter wait in
    /// the uplink queue (queued remainder is dropped, not
    /// trickled to the target after FIN) without aborting the
    /// downlink drain.
    fin: Arc<TaskAbort>,
    _stream_permit: SharedStreamPermit,
    /// False after a client CMD_FIN half-close: dropping the
    /// control then only closes the uplink queue; the downlink
    /// drains to remote EOF instead of being aborted (which
    /// truncated delayed responses after client half-close).
    abort_on_drop: bool,
}

struct ConnectionAbortGuard(Arc<TaskAbort>);

impl Drop for ConnectionAbortGuard {
    fn drop(&mut self) {
        self.0.trigger();
    }
}

impl Drop for StreamControl {
    fn drop(&mut self) {
        if self.abort_on_drop {
            self.abort.trigger();
        }
    }
}

#[derive(Clone)]
pub struct ServerConfig {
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
    pub padding_scheme: Vec<String>,
    pub heartbeat_interval_secs: u64,
    pub ech: Option<TlsEchServerKeys>,
    /// Panel multiplex switch: when enabled, `max_streams`
    /// (if set) caps concurrent streams per TLS connection.
    /// Disabled keeps the historical behaviour — the wire
    /// protocol is inherently multiplexed, so standard
    /// clients packing streams are still accepted up to the
    /// protocol table limit.
    pub multiplex: crate::client::AnyTlsMultiplexOptions,
}
impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("ServerConfig").finish_non_exhaustive()
    }
}

struct EarlyDataTlsStream {
    early_data: Vec<u8>,
    early_pos: usize,
    inner: ServerTlsStream,
}

impl EarlyDataTlsStream {
    fn new(inner: ServerTlsStream, early_data: Vec<u8>) -> Self {
        Self {
            early_data,
            early_pos: 0,
            inner,
        }
    }
}

impl AsyncRead for EarlyDataTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.early_pos < self.early_data.len() {
            let len = buf.remaining().min(self.early_data.len() - self.early_pos);
            let end = self.early_pos + len;
            buf.put_slice(&self.early_data[self.early_pos..end]);
            self.early_pos = end;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for EarlyDataTlsStream {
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

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn run_server(config: ServerConfig) -> Result<()> {
    let core = ProxyCore::from_credentials(&config.password, &config.users);
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_server_with_core(config, core).await
}

pub async fn run_server_with_core(config: ServerConfig, core: ProxyCore) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind Aerion server on {}", config.listen))?;
    run_server_listener_with_core(listener, config, core).await
}

pub async fn run_server_listener(listener: TcpListener, config: ServerConfig) -> Result<()> {
    let core = ProxyCore::from_credentials(&config.password, &config.users);
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_server_listener_with_core(listener, config, core).await
}

pub async fn run_server_listener_with_core(
    listener: TcpListener,
    config: ServerConfig,
    core: ProxyCore,
) -> Result<()> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    ensure!(
        (1..=3600).contains(&config.heartbeat_interval_secs),
        "AnyTLS heartbeat interval must be between 1 and 3600 seconds"
    );
    config.multiplex.validate()?;
    let tls_config = tls::build_server_tls_acceptor(&ServerTlsMaterial {
        cert_path: tls::present_path(&config.cert_path).map(PathBuf::from),
        key_path: tls::present_path(&config.key_path).map(PathBuf::from),
        certificates: config.certificates.clone(),
        key: config.key.clone(),
        label: "AnyTLS server TLS".to_string(),
        alpn_protocols: Vec::new(),
        early_data: false,
        ech: config.ech.clone(),
    })?;
    let acceptor = tls_config;
    let padding = PaddingScheme::from_lines(config.padding_scheme.clone())?;
    tracing::info!("server listening on {}", listener.local_addr()?);
    loop {
        let (stream, peer) = crate::listener::accept_tcp(&listener)
            .await
            .context("accept Aerion client")?;
        let Some(admission) = crate::admission::try_admit(peer) else {
            continue;
        };
        let acceptor = acceptor.clone();
        let padding = padding.clone();
        let core = core.clone();
        let heartbeat_interval_secs = config.heartbeat_interval_secs;
        let max_session_streams = max_session_streams(&config.multiplex);
        tokio::spawn(async move {
            let _admission = admission;
            if let Err(error) = handle_client(
                stream,
                acceptor,
                padding,
                core,
                heartbeat_interval_secs,
                max_session_streams,
                peer,
            )
            .await
            {
                // audit27: per-connection failure warn is
                // attacker-paced; gate process-wide.
                static CLIENT_FAIL_GATE: crate::admission::WarnGate =
                    crate::admission::WarnGate::new();
                if CLIENT_FAIL_GATE.allow(Duration::from_secs(1)) {
                    tracing::warn!("client {peer} failed: {error:?}");
                }
            }
        });
    }
}

/// Per-connection stream cap. Multiplex enabled with an
/// explicit `max_streams` caps at that value; otherwise the
/// protocol table limit applies (historical behaviour,
/// including for standard clients that pack streams while
/// the panel switch is off).
fn max_session_streams(multiplex: &crate::client::AnyTlsMultiplexOptions) -> usize {
    if multiplex.enabled && multiplex.max_streams > 0 {
        (multiplex.max_streams as usize).min(MAX_SESSION_STREAMS)
    } else {
        MAX_SESSION_STREAMS
    }
}

async fn handle_client(
    stream: TcpStream,
    acceptor: ServerTlsAcceptor,
    padding: PaddingScheme,
    core: ProxyCore,
    heartbeat_interval_secs: u64,
    max_session_streams: usize,
    peer: SocketAddr,
) -> Result<()> {
    let (tls_stream, session) = tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, async {
        let mut tls_stream = acceptor.accept(stream).await.context("accept TLS client")?;
        let mut early_data = Vec::new();
        if let Some(mut data) = tls_stream.rustls_early_data() {
            data.read_to_end(&mut early_data)
                .context("read TLS early data")?;
        }
        let mut tls_stream = EarlyDataTlsStream::new(tls_stream, early_data);
        let hash = read_auth_preface_hash(&mut tls_stream).await?;
        let session = core.authenticate_password_hash_from(&hash, peer).await?;
        Ok::<_, anyhow::Error>((tls_stream, session))
    })
    .await
    .context("AnyTLS authentication timed out")??;
    let connection = ConnectionAbortGuard(Arc::new(TaskAbort::new()));
    tokio::select! {
        _ = session.cancelled() => bail!("core session cancelled"),
        result = serve_session(tls_stream, padding, session.clone(), heartbeat_interval_secs, max_session_streams, connection.0.clone()) => result,
    }
}

async fn serve_session(
    tls_stream: EarlyDataTlsStream,
    padding: PaddingScheme,
    session: CoreSession,
    heartbeat_interval_secs: u64,
    max_session_streams: usize,
    connection_abort: Arc<TaskAbort>,
) -> Result<()> {
    let (mut reader, writer) = split(tls_stream);
    let writer = spawn_anytls_writer(writer, connection_abort.clone());
    let mut received_settings = false;
    let mut sent_padding_scheme = false;
    let mut pending: HashMap<u32, (std::time::Instant, SharedStreamPermit)> = HashMap::new();
    let mut pending_uot: HashMap<
        u32,
        (ProxyTarget, Vec<u8>, std::time::Instant, SharedStreamPermit),
    > = HashMap::new();
    let mut streams: HashMap<u32, StreamControl> = HashMap::new();
    // Half-closed streams (client FIN received, downlink still
    // draining): they keep counting against the per-connection
    // stream cap until their task actually ends, so a
    // SYN->PSH->FIN cycle cannot stack unbounded downlinks
    // past max_streams.
    let mut half_closed: HashMap<u32, Arc<TaskAbort>> = HashMap::new();
    let mut last_settings_at: Option<std::time::Instant> = None;
    // audit16 L29: unknown-PSH FIN / heartbeat reply limiters
    // (per-id 100ms capped map + heartbeat min interval).
    let mut last_unknown_fin: std::collections::HashMap<u32, std::time::Instant> =
        std::collections::HashMap::new();
    let mut last_heart_reply: Option<std::time::Instant> = None;
    // audit17 L13: global FIN window (16/100ms, like Flux RST)
    // for repeatable FIN paths + 1/s warn limiter.
    let mut fin_window: std::collections::VecDeque<std::time::Instant> =
        std::collections::VecDeque::new();
    let mut last_open_warn: Option<std::time::Instant> = None;
    let mut last_syn_cleanup: Option<std::time::Instant> = None;
    let mut syn_probe_cursor: usize = 0;
    let mut sent_settings_alert = false;
    let dial_budget = Arc::new(Semaphore::new(MAX_PENDING_DIALS));
    let uplink_budget = Arc::new(Semaphore::new(MAX_QUEUED_UPLINK_PER_CONNECTION));
    let mut heartbeat = interval(Duration::from_secs(heartbeat_interval_secs));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;
    // Reaper tick independent of heartbeat: finished-stream
    // and pending cleanup must not wait up to a 3600s
    // heartbeat interval.
    let mut reaper = interval(Duration::from_secs(5));
    reaper.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    reaper.tick().await;
    // Dead-peer bound: heartbeats go out every interval and a
    // live client answers; a session with no frame at all for
    // ten intervals (floor 10 min) is a half-open corpse
    // pinning admission/stream budget.
    let idle_limit = Duration::from_secs(heartbeat_interval_secs.saturating_mul(10).max(600));
    let mut last_frame_at = std::time::Instant::now();

    loop {
        let frame = {
            let next_frame = read_frame(&mut reader);
            tokio::pin!(next_frame);
            loop {
                tokio::select! {
                    _ = session.cancelled() => bail!("core session cancelled"),
                    frame = &mut next_frame => break frame?,
                    _ = reaper.tick() => {
                        if last_frame_at.elapsed() > idle_limit {
                            bail!("AnyTLS session idle beyond heartbeat limit");
                        }
                        streams.retain(|_, control| !control.abort.is_triggered());
                        half_closed.retain(|_, abort| !abort.is_triggered());
                        expire_pending(&mut pending, &mut pending_uot, &writer, &mut fin_window);
                    }
                    _ = heartbeat.tick() => {
                        if received_settings {
                            // Droppable: a heartbeat that cannot
                            // queue behind a congested downlink
                            // must not park the frame loop; the
                            // next tick retries.
                            let _ = writer.try_send_frame(CMD_HEART_REQUEST, 0, &[]);
                        }
                    }
                }
            }
        };
        last_frame_at = std::time::Instant::now();
        match frame.cmd {
            CMD_SYN => {
                if frame.stream_id == 0 {
                    // 0 is the control/heartbeat id; a stream
                    // there would collide with control frames.
                    continue;
                }
                if !received_settings {
                    let _ = writer.try_send_frame(CMD_ALERT, 0, b"client did not send settings");
                    bail!("client did not send settings before SYN");
                }
                // Duplicate SYN for a live/pending id: ignore it.
                // Recording it as pending would let the id reopen
                // with a bare PSH after the stream ends.
                // audit21 L05: duplicate fast path first --
                // a SYN flood for one live id must not pay
                // full-table retain/expire per frame. Pending
                // entries only count while unexpired.
                let now = std::time::Instant::now();
                let duplicate = streams
                    .get(&frame.stream_id)
                    .is_some_and(|control| !control.abort.is_triggered())
                    || half_closed
                        .get(&frame.stream_id)
                        .is_some_and(|abort| !abort.is_triggered())
                    || pending.get(&frame.stream_id).is_some_and(|(since, _)| {
                        now.saturating_duration_since(*since) < PENDING_SYN_TIMEOUT
                    })
                    || pending_uot
                        .get(&frame.stream_id)
                        .is_some_and(|(_, _, since, _)| {
                            now.saturating_duration_since(*since) < PENDING_SYN_TIMEOUT
                        });
                if duplicate {
                    static DUP_SYN_GATE: crate::admission::WarnGate =
                        crate::admission::WarnGate::new();
                    if DUP_SYN_GATE.allow(Duration::from_secs(1)) {
                        tracing::debug!("ignoring duplicate AnyTLS SYN {}", frame.stream_id);
                    }
                    continue;
                }
                // audit26 L07: fresh-id SYN flood at the cap must
                // not pay full-table expire+retain per frame;
                // cleanup at most every 50ms (reaper backs up).
                let cleanup_due = last_syn_cleanup.is_none_or(|at| {
                    now.saturating_duration_since(at) >= Duration::from_millis(50)
                });
                if cleanup_due {
                    last_syn_cleanup = Some(now);
                    expire_pending(&mut pending, &mut pending_uot, &writer, &mut fin_window);
                    streams.retain(|_, control| !control.abort.is_triggered());
                    half_closed.retain(|_, abort| !abort.is_triggered());
                }
                // audit27: the 50ms cleanup throttle must not
                // reject a legitimate SYN on stale counts
                // (aborted streams / expired pending still in
                // the tables). Before rejecting, probe a
                // bounded slice for stale entries; only a
                // positive probe pays the full cleanup, so a
                // flood against a genuinely full table stays
                // O(1)-ish per frame.
                let over_cap =
                    |pending: &std::collections::HashMap<_, _>,
                     streams: &std::collections::HashMap<_, _>,
                     pending_uot: &std::collections::HashMap<_, _>,
                     half_closed: &std::collections::HashMap<_, _>| {
                        pending.len() >= MAX_PENDING_SYN
                            || streams.len() + pending.len() + pending_uot.len() + half_closed.len()
                                >= max_session_streams
                    };
                if !cleanup_due && over_cap(&pending, &streams, &pending_uot, &half_closed) {
                    // audit28: rotating 64-entry probe window so
                    // stale entries beyond the first 64 are found
                    // within a few SYNs without O(table) floods.
                    let cursor = syn_probe_cursor;
                    syn_probe_cursor = syn_probe_cursor.wrapping_add(64);
                    let stale_probe = streams
                        .values()
                        .cycle()
                        .skip(cursor % streams.len().max(1))
                        .take(64.min(streams.len()))
                        .any(|control| control.abort.is_triggered())
                        || half_closed
                            .values()
                            .cycle()
                            .skip(cursor % half_closed.len().max(1))
                            .take(64.min(half_closed.len()))
                            .any(|abort| abort.is_triggered())
                        || pending
                            .values()
                            .cycle()
                            .skip(cursor % pending.len().max(1))
                            .take(64.min(pending.len()))
                            .any(|(since, _)| {
                                now.saturating_duration_since(*since) >= PENDING_SYN_TIMEOUT
                            })
                        || pending_uot
                            .values()
                            .cycle()
                            .skip(cursor % pending_uot.len().max(1))
                            .take(64.min(pending_uot.len()))
                            .any(|(_, _, since, _)| {
                                now.saturating_duration_since(*since) >= PENDING_SYN_TIMEOUT
                            });
                    if stale_probe {
                        last_syn_cleanup = Some(now);
                        expire_pending(&mut pending, &mut pending_uot, &writer, &mut fin_window);
                        streams.retain(|_, control| !control.abort.is_triggered());
                        half_closed.retain(|_, abort| !abort.is_triggered());
                    }
                }
                if over_cap(&pending, &streams, &pending_uot, &half_closed) {
                    // Refuse this stream only; the connection and
                    // its other streams stay up. FIN is globally
                    // rate-limited (audit17 L13).
                    if fin_budget_allow(&mut fin_window) {
                        send_fin(&writer, frame.stream_id);
                    }
                    continue;
                }
                // Global stream budget, taken at SYN so pending
                // streams count too (1024/session times
                // connection admission otherwise multiplies out).
                let Some(stream_permit) = crate::admission::try_acquire_stream() else {
                    // audit19 L06: process-wide gate; per-
                    // connection gates aggregate under flood.
                    static BUDGET_WARN: crate::admission::WarnGate =
                        crate::admission::WarnGate::new();
                    if BUDGET_WARN.allow(Duration::from_secs(1)) {
                        tracing::warn!(
                            "global stream budget exhausted; refusing AnyTLS stream {}",
                            frame.stream_id
                        );
                    }
                    if fin_budget_allow(&mut fin_window) {
                        send_fin(&writer, frame.stream_id);
                    }
                    continue;
                };
                pending.insert(
                    frame.stream_id,
                    (std::time::Instant::now(), Arc::new(stream_permit)),
                );
            }
            CMD_PSH if streams.contains_key(&frame.stream_id) => {
                let (sender, stream_budget) = {
                    let control = streams.get(&frame.stream_id).expect("stream key exists");
                    (control.sender.clone(), control.stream_budget.clone())
                };
                // Never await queue space in the frame loop: a
                // slow target would head-of-line block every other
                // stream and the heartbeat. A stream over its byte
                // budget (or with a full queue) is closed instead.
                let queued = try_queue_payload(&uplink_budget, &stream_budget, frame.payload);
                let accepted = match queued {
                    Some(payload) => sender.try_send(payload).is_ok(),
                    None => false,
                };
                if !accepted {
                    streams.remove(&frame.stream_id);
                    // audit18 L03: every FIN exit shares the budget.
                    if fin_budget_allow(&mut fin_window) {
                        send_fin(&writer, frame.stream_id);
                    }
                }
            }
            CMD_PSH if pending_uot.contains_key(&frame.stream_id) => {
                let stream_id = frame.stream_id;
                let over_buffer = {
                    let (_, payload, _, _) = pending_uot
                        .get_mut(&stream_id)
                        .expect("pending UOT stream key exists");
                    if payload.len() + frame.payload.len() > MAX_UOT_BUFFER {
                        true
                    } else {
                        payload.extend_from_slice(&frame.payload);
                        false
                    }
                };
                if over_buffer {
                    pending_uot.remove(&stream_id);
                    if fin_budget_allow(&mut fin_window) {
                        send_fin(&writer, stream_id);
                    }
                    continue;
                }
                let complete = {
                    let (_, payload, _, _) = pending_uot
                        .get(&stream_id)
                        .expect("pending UOT stream key exists");
                    uot::v2_request_complete(payload)
                };
                match complete {
                    Ok(true) => {
                        let (target, payload, _, stream_permit) = pending_uot
                            .remove(&stream_id)
                            .expect("pending UOT stream key exists");
                        match encode_target(&target) {
                            Ok(mut frame_payload) => {
                                frame_payload.extend_from_slice(&payload);
                                match open_stream(
                                    Frame {
                                        cmd: CMD_PSH,
                                        stream_id,
                                        payload: frame_payload,
                                    },
                                    writer.clone(),
                                    session.clone(),
                                    connection_abort.clone(),
                                    dial_budget.clone(),
                                    uplink_budget.clone(),
                                    stream_permit,
                                )
                                .await
                                {
                                    Ok((opened_id, control)) => {
                                        streams.insert(opened_id, control);
                                    }
                                    Err(error) => {
                                        if last_open_warn
                                            .is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
                                        {
                                            last_open_warn = Some(std::time::Instant::now());
                                            tracing::warn!("open stream failed: {error:?}");
                                        }
                                        if fin_budget_allow(&mut fin_window) {
                                            send_fin(&writer, stream_id);
                                        }
                                    }
                                }
                            }
                            Err(error) => {
                                if last_open_warn
                                    .is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
                                {
                                    last_open_warn = Some(std::time::Instant::now());
                                    tracing::warn!("open UOT stream failed: {error:?}");
                                }
                                if fin_budget_allow(&mut fin_window) {
                                    send_fin(&writer, stream_id);
                                }
                            }
                        }
                    }
                    Ok(false) => {}
                    Err(error) => {
                        if last_open_warn.is_none_or(|at| at.elapsed() >= Duration::from_secs(1)) {
                            last_open_warn = Some(std::time::Instant::now());
                            tracing::warn!("pending UOT request invalid: {error:?}");
                        }
                        pending_uot.remove(&stream_id);
                        if fin_budget_allow(&mut fin_window) {
                            send_fin(&writer, stream_id);
                        }
                    }
                }
            }
            CMD_PSH if pending.contains_key(&frame.stream_id) => {
                let stream_id = frame.stream_id;
                let (_, stream_permit) = pending
                    .remove(&stream_id)
                    .expect("pending stream key exists");
                let decoded = decode_target(&frame.payload).and_then(|(target, initial)| {
                    let incomplete_uot = uot::is_magic_target(&target)
                        && !uot::is_legacy_magic_target(&target)
                        && !uot::v2_request_complete(initial)?;
                    Ok((target, initial.to_vec(), incomplete_uot))
                });
                match decoded {
                    Ok((target, initial_payload, true)) => {
                        if pending_uot.len() >= MAX_PENDING_UOT {
                            if fin_budget_allow(&mut fin_window) {
                                send_fin(&writer, stream_id);
                            }
                            continue;
                        }
                        pending_uot.insert(
                            stream_id,
                            (
                                target,
                                initial_payload,
                                std::time::Instant::now(),
                                stream_permit,
                            ),
                        );
                    }
                    Ok((_, _, false)) => {
                        match open_stream(
                            frame,
                            writer.clone(),
                            session.clone(),
                            connection_abort.clone(),
                            dial_budget.clone(),
                            uplink_budget.clone(),
                            stream_permit,
                        )
                        .await
                        {
                            Ok((opened_id, control)) => {
                                streams.insert(opened_id, control);
                            }
                            Err(error) => {
                                if last_open_warn
                                    .is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
                                {
                                    last_open_warn = Some(std::time::Instant::now());
                                    tracing::warn!("open stream failed: {error:?}");
                                }
                                if fin_budget_allow(&mut fin_window) {
                                    send_fin(&writer, stream_id);
                                }
                            }
                        }
                    }
                    Err(error) => {
                        if last_open_warn.is_none_or(|at| at.elapsed() >= Duration::from_secs(1)) {
                            last_open_warn = Some(std::time::Instant::now());
                            tracing::warn!("invalid AnyTLS stream target: {error:?}");
                        }
                        if fin_budget_allow(&mut fin_window) {
                            send_fin(&writer, stream_id);
                        }
                    }
                }
            }
            CMD_PSH => {
                if frame.stream_id == 0 {
                    continue;
                }
                // Unknown/finished/rejected stream: FIN so the
                // client fails fast instead of writing into a
                // black hole until its own timeout. Rate
                // limited per id (audit16 L29) like Flux RST.
                let now = std::time::Instant::now();
                let allowed = last_unknown_fin
                    .get(&frame.stream_id)
                    .is_none_or(|at| now.duration_since(*at) >= Duration::from_millis(100));
                if allowed {
                    if last_unknown_fin.len() >= 256 {
                        last_unknown_fin
                            .retain(|_, at| now.duration_since(*at) < Duration::from_secs(1));
                    }
                    if last_unknown_fin.len() < 256 && fin_budget_allow(&mut fin_window) {
                        last_unknown_fin.insert(frame.stream_id, now);
                        send_fin(&writer, frame.stream_id);
                    }
                }
            }
            CMD_FIN => {
                if frame.stream_id == 0 {
                    continue;
                }
                if let Some(mut control) = streams.remove(&frame.stream_id) {
                    control.abort_on_drop = false;
                    control.fin.trigger();
                    // Keep counting against the per-connection
                    // cap while the downlink drains.
                    if !control.abort.is_triggered() {
                        half_closed.insert(frame.stream_id, control.abort.clone());
                    }
                }
                pending.remove(&frame.stream_id);
                pending_uot.remove(&frame.stream_id);
            }
            CMD_HEART_REQUEST => {
                // audit16 L29: heartbeat replies at most 10/s.
                let now = std::time::Instant::now();
                if last_heart_reply
                    .is_none_or(|at| now.duration_since(at) >= Duration::from_millis(100))
                {
                    last_heart_reply = Some(now);
                    let _ = writer.try_send_frame(CMD_HEART_RESPONSE, frame.stream_id, &[]);
                }
            }
            CMD_SETTINGS => {
                // Flood guard: settings are tiny and immutable
                // per connection; oversized or rapid-repeat
                // frames are ignored without parsing a map.
                if frame.payload.len() > 4096 {
                    // Say why once instead of silently ignoring
                    // and then killing the connection at SYN
                    // with a misleading "no settings" alert.
                    if !sent_settings_alert {
                        sent_settings_alert = true;
                        let _ = writer.try_send_frame(CMD_ALERT, 0, b"settings frame too large");
                    }
                    continue;
                }
                if received_settings
                    && let Some(last) = last_settings_at
                    && last.elapsed() < Duration::from_secs(1)
                {
                    continue;
                }
                last_settings_at = Some(std::time::Instant::now());
                let settings = parse_settings(&frame.payload);
                let first_settings = !received_settings;
                received_settings = true;
                let padding_mismatch =
                    settings.get("padding-md5").map(String::as_str) != Some(padding.md5());
                // Repeated settings with a matching padding scheme
                // get no response: answering every repeat let a
                // client amplify one small frame into the full
                // padding scheme + server settings indefinitely.
                // A mismatching repeat is answered at most once
                // per connection for the same reason: the scheme
                // is immutable for this connection and the TLS
                // transport is reliable, so a client that keeps
                // reporting the old md5 after being sent the
                // scheme gains nothing from further copies.
                if !first_settings && !padding_mismatch {
                    continue;
                }
                if padding_mismatch && sent_padding_scheme {
                    continue;
                }
                if padding_mismatch {
                    sent_padding_scheme = true;
                    writer
                        .send_frame_bounded(
                            CMD_UPDATE_PADDING_SCHEME,
                            0,
                            padding.raw_text().as_bytes(),
                            FRAME_LOOP_SEND_TIMEOUT,
                        )
                        .await?;
                }
                writer
                    .send_frame_bounded(CMD_SERVER_SETTINGS, 0, b"v=2", FRAME_LOOP_SEND_TIMEOUT)
                    .await?;
            }
            CMD_WASTE | CMD_SERVER_SETTINGS | CMD_UPDATE_PADDING_SCHEME => {}
            CMD_ALERT => {
                // Alert is a notification, not a fatal error:
                // log it and keep the connection (unknown
                // commands are already ignored for the same
                // forward-compatibility reason).
                crate::protocol::log_alert_limited("client", &frame.payload);
            }
            _ => {}
        }
    }
}

/// audit17 L13 global FIN budget: 16 per rolling 100ms.
fn fin_budget_allow(window: &mut std::collections::VecDeque<std::time::Instant>) -> bool {
    let now = std::time::Instant::now();
    while window
        .front()
        .is_some_and(|at| now.duration_since(*at) >= Duration::from_millis(100))
    {
        window.pop_front();
    }
    if window.len() >= 16 {
        return false;
    }
    window.push_back(now);
    true
}

fn send_fin(writer: &AnyTlsWriter, stream_id: u32) {
    // Non-blocking for the caller: a FIN must never park the
    // frame loop (or a stream task) behind a full downlink
    // queue. But dropping it outright under congestion left
    // the client holding a dead stream forever, so a congested
    // FIN retries from a spawned bounded send. The retry is
    // capped per connection and deduplicated per stream id
    // (audit13 M-B): unknown-stream PSH floods otherwise spawn
    // one 30s semaphore waiter per frame, unbounded. Past the
    // cap (or for a duplicate id) the FIN drops — best-effort,
    // the client has its own timeout.
    if writer.try_send_frame(CMD_FIN, stream_id, &[]) {
        return;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    // Permit before dedup insert (audit14 L-37): inserting
    // first swallowed duplicate FINs during the window, then
    // permit failure removed the id with no retry ever queued.
    let Ok(permit) = writer.fin_retry_permits.clone().try_acquire_owned() else {
        static FIN_RETRY_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
        if FIN_RETRY_GATE.allow(Duration::from_secs(1)) {
            tracing::debug!(
                "dropping congested AnyTLS FIN for stream {stream_id}: retry cap reached"
            );
        }
        return;
    };
    {
        let mut ids = writer
            .fin_retry_ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !ids.insert(stream_id) {
            return;
        }
    }
    let writer = writer.clone();
    tokio::spawn(async move {
        let _permit = permit;
        let _ = writer
            .send_frame_bounded(CMD_FIN, stream_id, &[], FIN_RETRY_TIMEOUT)
            .await;
        writer
            .fin_retry_ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&stream_id);
    });
}

/// Reap pending SYN / pending-UOT entries older than
/// `PENDING_SYN_TIMEOUT`, FINning them so the client learns the
/// stream is gone instead of waiting on a SYNACK that never
/// comes. All expired ids are removed first and their FINs are
/// try_sent without awaiting: the old serial 5s-bounded FIN per
/// id could stall the frame loop for ~2560s at the pending caps
/// (256 + 256) when the downlink queue was full — no frames
/// read, no heartbeat, connection apparently dead. FINs that do
/// not fit the congested queue retry from spawned bounded
/// sends (see `send_fin`). Synchronous: it never awaits.
fn expire_pending(
    pending: &mut HashMap<u32, (std::time::Instant, SharedStreamPermit)>,
    pending_uot: &mut HashMap<u32, (ProxyTarget, Vec<u8>, std::time::Instant, SharedStreamPermit)>,
    writer: &AnyTlsWriter,
    // audit18 L03: expiry FINs share the global FIN budget.
    fin_window: &mut std::collections::VecDeque<std::time::Instant>,
) {
    let now = std::time::Instant::now();
    let mut expired: Vec<u32> = pending
        .iter()
        .filter(|(_, (since, _))| now.saturating_duration_since(*since) >= PENDING_SYN_TIMEOUT)
        .map(|(id, _)| *id)
        .collect();
    expired.extend(
        pending_uot
            .iter()
            .filter(|(_, (_, _, since, _))| {
                now.saturating_duration_since(*since) >= PENDING_SYN_TIMEOUT
            })
            .map(|(id, _)| *id),
    );
    for id in expired {
        pending.remove(&id);
        pending_uot.remove(&id);
        // Same bounded-retry path as every other FIN
        // (audit13 L-23), under the shared FIN budget
        // (audit18 L03); over-budget expiries rely on the
        // client's own stream timeout.
        if fin_budget_allow(fin_window) {
            send_fin(writer, id);
        }
    }
}

async fn open_stream(
    frame: Frame,
    writer: AnyTlsWriter,
    session: CoreSession,
    connection_abort: Arc<TaskAbort>,
    dial_budget: Arc<Semaphore>,
    uplink_budget: Arc<Semaphore>,
    stream_permit: SharedStreamPermit,
) -> Result<(u32, StreamControl)> {
    let stream_id = frame.stream_id;
    let (target, initial_payload) = decode_target(&frame.payload)?;
    if uot::is_magic_target(&target) {
        return open_uot_stream(
            stream_id,
            &target,
            initial_payload,
            writer,
            session,
            connection_abort,
            uplink_budget,
            stream_permit,
        )
        .await;
    }
    let (sender, receiver) = mpsc::channel::<QueuedPayload>(32);
    let stream_budget = Arc::new(Semaphore::new(MAX_QUEUED_UPLINK_PER_STREAM));
    let abort = Arc::new(TaskAbort::new());
    let fin = Arc::new(TaskAbort::new());
    if !initial_payload.is_empty() {
        let queued = try_queue_payload(&uplink_budget, &stream_budget, initial_payload.to_vec())
            .context("AnyTLS uplink budget exhausted")?;
        sender
            .try_send(queued)
            .map_err(|_| anyhow::anyhow!("queue initial stream payload"))?;
    }
    let task_abort = abort.clone();
    let task_fin = fin.clone();
    let sniff_prefix = initial_payload.to_vec();
    let task_permit = stream_permit.clone();
    tokio::spawn(async move {
        let _stream_permit = task_permit;
        let result = tokio::select! {
            _ = connection_abort.cancelled() => Ok(()),
            result = run_tcp_stream(stream_id, target, writer, session, connection_abort.clone(), task_abort.clone(), task_fin, receiver, dial_budget, sniff_prefix) => result,
        };
        task_abort.trigger();
        if let Err(error) = result {
            static WARN_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
            if WARN_GATE.allow(Duration::from_secs(1)) {
                tracing::warn!("open stream {stream_id} failed: {error:#}");
            }
        }
    });
    Ok((
        stream_id,
        StreamControl {
            sender,
            stream_budget,
            abort,
            fin,
            _stream_permit: stream_permit,
            abort_on_drop: true,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_stream(
    stream_id: u32,
    target: ProxyTarget,
    writer: AnyTlsWriter,
    session: CoreSession,
    connection_abort: Arc<TaskAbort>,
    abort: Arc<TaskAbort>,
    fin: Arc<TaskAbort>,
    mut receiver: mpsc::Receiver<QueuedPayload>,
    dial_budget: Arc<Semaphore>,
    sniff_prefix: Vec<u8>,
) -> Result<()> {
    let remote = match tokio::select! {
        biased;
        _ = abort.cancelled() => return Ok(()),
        remote = tokio::time::timeout(Duration::from_secs(15), async {
            let _permit = dial_budget.acquire_owned().await.context("AnyTLS dial budget closed")?;
            ensure!(!abort.is_triggered(), "AnyTLS stream cancelled");
            crate::server_routing::dial_tcp_routed_prefix(&session, &target, &sniff_prefix)
                .await
        }) => match remote {
            Ok(res) => res,
            Err(_) => {
                let err = std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("AnyTLS dial {} timed out", target_name(&target)),
                );
                Err(err).context("AnyTLS dial timed out")
            }
        },
    } {
        Ok(remote) => remote,
        Err(error) => {
            // Generic failure only: dial error detail (outbound
            // tags, resolution internals) stays in server logs.
            tracing::debug!("AnyTLS dial failed for stream {stream_id}: {error:#}");
            tokio::select! {
                biased;
                _ = abort.cancelled() => return Ok(()),
                result = writer.send_frame_bounded(CMD_SYNACK, stream_id, b"dial failed", ANYTLS_WRITE_TIMEOUT) => result?,
            }
            return Err(error);
        }
    };
    tokio::select! {
        biased;
        _ = abort.cancelled() => return Ok(()),
        result = writer.send_frame_bounded(CMD_SYNACK, stream_id, &[], ANYTLS_WRITE_TIMEOUT) => result?,
    }
    let (mut remote_reader, mut remote_writer) = tokio::io::split(remote);
    tracing::debug!("opened stream {stream_id} to {}", target_name(&target));

    let sent_fin = Arc::new(AtomicBool::new(false));
    let downlink_done = Arc::new(AtomicBool::new(false));
    let downlink_activity = Arc::new(std::sync::atomic::AtomicU64::new(monotonic_secs()));
    let downlink_writer = writer.clone();
    let downlink_sent_fin = sent_fin.clone();
    let downlink_done_flag = downlink_done.clone();
    let downlink_activity_flag = downlink_activity.clone();
    let downlink_session = session.clone();
    let downlink_abort = abort.clone();
    let downlink_connection_abort = connection_abort.clone();
    let mut downlink_handle = tokio::spawn(async move {
        let result = tokio::select! {
            _ = downlink_connection_abort.cancelled() => Ok(()),
            result = async {
            let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
            loop {
                let read = tokio::select! {
                    _ = downlink_abort.cancelled() => return Ok::<(), anyhow::Error>(()),
                    read = remote_reader.read(&mut buffer) => match read {
                        Ok(read) => read,
                        Err(error) => {
                            if !downlink_sent_fin.swap(true, Ordering::AcqRel) {
                                send_fin(&downlink_writer, stream_id);
                            }
                            return Err(error).context("read target payload");
                        }
                    }
                };
                if read == 0 {
                    if !downlink_sent_fin.swap(true, Ordering::AcqRel) {
                        downlink_writer
                            .send_frame_bounded(
                                CMD_FIN,
                                stream_id,
                                &[],
                                ANYTLS_WRITE_TIMEOUT,
                            )
                            .await?;
                    }
                    return Ok(());
                }
                downlink_activity_flag.store(
                    monotonic_secs(),
                    Ordering::SeqCst,
                );
                tokio::select! {
                    _ = downlink_abort.cancelled() => return Ok(()),
                    result = downlink_session.record_download(read) => result?,
                }
                // Enqueue to the writer task (byte-budgeted):
                // backpressure waits here, per-stream, instead of
                // holding a connection-wide lock across the socket
                // write. Charged bytes still in the enqueue stage
                // when the stream/connection aborts or the writer
                // dies are refunded by the guard; bytes already
                // queued stay billed.
                let mut guard = EnqueueRefundGuard::new(&downlink_session, read, 0);
                let enqueued = guard.enqueued.clone();
                tokio::select! {
                    _ = downlink_abort.cancelled() => return Ok(()),
                    result = downlink_writer.send_payload_tracked(stream_id, &buffer[..read], &enqueued) => result?,
                }
                guard.disarm();
            }
            } => result,
        };
        downlink_done_flag.store(true, Ordering::SeqCst);
        if result.is_err() {
            // Error/abort ends the whole stream; a clean
            // downlink EOF only half-closes — the uplink may
            // keep sending (bounded by the uplink idle check
            // below once downlink is done).
            downlink_abort.trigger();
            if let Err(error) = result {
                static WARN_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
                if WARN_GATE.allow(Duration::from_secs(1)) {
                    tracing::warn!("stream {stream_id} downlink failed: {error:?}");
                }
            }
        }
    });

    let uplink_session = session;
    let uplink_abort = abort.clone();
    let result = tokio::select! {
        _ = connection_abort.cancelled() => Ok(()),
        _ = uplink_abort.cancelled() => Ok(()),
        result = async {
        let mut idle_ticks = 0u32;
        loop {
            let payload = match tokio::time::timeout(Duration::from_secs(15), receiver.recv()).await {
                Ok(Some(payload)) => payload,
                Ok(None) => break,
                Err(_) => {
                    // Downlink already EOFed and the client
                    // sends nothing: do not pin the stream
                    // (and its permits) indefinitely.
                    if downlink_done.load(Ordering::SeqCst) {
                        idle_ticks += 1;
                        if idle_ticks >= 8 {
                            // 8 x 15s = 120s without uplink
                            // progress after downlink EOF.
                            break;
                        }
                    }
                    continue;
                }
            };
            idle_ticks = 0;
            let payload = payload.data;
            // Client FIN interrupts a rate-limiter wait: the
            // queued remainder is dropped instead of trickling
            // to the target long after FIN (and pinning the
            // target writer). Biased toward the record so a
            // chunk the limiter admits immediately is still
            // delivered even if FIN already arrived; cancelling
            // the record refunds its limiter reservation and
            // the chunk is neither forwarded nor billed.
            let recorded = tokio::select! {
                biased;
                result = uplink_session.record_upload(payload.len()) => result,
                _ = fin.cancelled() => break,
            };
            recorded?;
            crate::relay::write_counted(
                &mut remote_writer,
                &payload,
                &uplink_session,
                true,
            )
            .await
            .context("write target payload")?;
        }
        Ok::<(), anyhow::Error>(())
        } => result,
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), remote_writer.shutdown()).await;
    if result.is_ok() && !connection_abort.is_triggered() {
        // Uplink half-closed: drain downlink under a 120s
        // no-progress bound (not a 120s total cap: a slow but
        // progressing download must not be truncated).
        loop {
            match tokio::time::timeout(Duration::from_secs(5), &mut downlink_handle).await {
                Ok(_) => break,
                Err(_) => {
                    if monotonic_secs().saturating_sub(downlink_activity.load(Ordering::SeqCst))
                        >= 120
                    {
                        break;
                    }
                }
            }
        }
    }
    uplink_abort.trigger();
    if let Err(error) = result {
        if !connection_abort.is_triggered() && !sent_fin.swap(true, Ordering::AcqRel) {
            send_fin(&writer, stream_id);
        }
        static WARN_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
        if WARN_GATE.allow(Duration::from_secs(1)) {
            tracing::warn!("stream {stream_id} uplink failed: {error:?}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

/// FIN that waits for the UOT SYNACK gate first (audit13
/// L-22), bounded so a lost SYNACK cannot wedge it.
fn send_fin_after_synack(
    writer: AnyTlsWriter,
    stream_id: u32,
    mut synack_rx: tokio::sync::watch::Receiver<bool>,
) {
    if *synack_rx.borrow() {
        send_fin(&writer, stream_id);
        return;
    }
    tokio::spawn(async move {
        let _ = tokio::time::timeout(
            FRAME_LOOP_SEND_TIMEOUT + Duration::from_secs(5),
            synack_rx.wait_for(|open| *open),
        )
        .await;
        send_fin(&writer, stream_id);
    });
}

#[allow(clippy::too_many_arguments)]
async fn open_uot_stream(
    stream_id: u32,
    target: &ProxyTarget,
    initial_payload: &[u8],
    writer: AnyTlsWriter,
    session: CoreSession,
    connection_abort: Arc<TaskAbort>,
    uplink_budget: Arc<Semaphore>,
    stream_permit: SharedStreamPermit,
) -> Result<(u32, StreamControl)> {
    let (request, initial_packet) = uot::decode_request_for_target(target, initial_payload)?;
    let udp = crate::server_routing::RoutedUdpSocket::bind_dual_stack()
        .await
        .context("bind AnyTLS UOT UDP socket")?;
    let udp = Arc::new(udp);
    let (sender, mut receiver) = mpsc::channel::<QueuedPayload>(32);
    let stream_budget = Arc::new(Semaphore::new(MAX_QUEUED_UPLINK_PER_STREAM));
    let abort = Arc::new(TaskAbort::new());
    tracing::debug!("opened UOT stream {stream_id}");
    let is_connect = request.is_connect;
    let downlink_destination = request.destination.clone();

    if !initial_packet.is_empty() {
        let queued = try_queue_payload(&uplink_budget, &stream_budget, initial_packet.to_vec())
            .context("AnyTLS uplink budget exhausted")?;
        sender
            .try_send(queued)
            .map_err(|_| anyhow::anyhow!("queue initial legacy UOT packet"))?;
    }
    // SYNACK only after the initial packet is queued, so the
    // client never sees success-then-FIN for a queue failure.
    // try_send first; under congestion spawn the bounded send
    // off the frame loop instead of head-of-line blocking it.
    // The downlink task waits on `synack_queued` before its
    // first PSH so data can never overtake a congested SYNACK
    // on the wire (third-party clients may drop PSH for a
    // stream they have not seen SYNACKed).
    // Watch gate so both downlink PSH and uplink FIN wait for
    // the SYNACK to enter the writer queue (audit13 L-22:
    // FIN used to overtake a congested SYNACK).
    let (synack_tx, synack_rx) = tokio::sync::watch::channel(false);
    if writer.try_send_frame(CMD_SYNACK, stream_id, &[]) {
        let _ = synack_tx.send(true);
    } else {
        let writer = writer.clone();
        tokio::spawn(async move {
            let _ = writer
                .send_frame_bounded(CMD_SYNACK, stream_id, &[], FRAME_LOOP_SEND_TIMEOUT)
                .await;
            // Open the gate even on failure: the connection is
            // congested to death either way, and wedging the
            // downlink behind a lost SYNACK helps nobody.
            let _ = synack_tx.send(true);
        });
    }

    let uot_activity = Arc::new(std::sync::atomic::AtomicU64::new(monotonic_secs()));
    // Exactly one FIN per UOT stream, whichever direction ends
    // first (idle expiry, error, or downlink drain complete):
    // without it the client keeps a dead association and the
    // next packet is silently lost.
    let uot_fin_sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let uplink_udp = udp.clone();
    let request = Arc::new(request);
    let uplink_session = session.clone();
    let uplink_abort = abort.clone();
    let uplink_activity = uot_activity.clone();
    let uplink_connection_abort = connection_abort.clone();
    let uplink_permit = stream_permit.clone();
    let uplink_writer = writer.clone();
    let uplink_fin_sent = uot_fin_sent.clone();
    let uplink_synack_rx = synack_rx.clone();
    tokio::spawn(async move {
        let _stream_permit = uplink_permit;
        let result = tokio::select! {
            _ = uplink_connection_abort.cancelled() => Ok(false),
            _ = uplink_abort.cancelled() => Ok(false),
            result = async {
            let mut pending = bytes::BytesMut::new();
            let mut idle_expired = false;
            loop {
                let packet = tokio::select! {
                    _ = uplink_abort.cancelled() => break,
                    packet = tokio::time::timeout(Duration::from_secs(15), receiver.recv()) => {
                        match packet {
                            Ok(Some(packet)) => packet.data,
                            Ok(None) => break,
                            Err(_) => {
                                // Idle UOT association: 180s
                                // without a packet either way
                                // ends the stream instead of
                                // pinning socket+permit forever.
                                if monotonic_secs().saturating_sub(uplink_activity.load(Ordering::SeqCst)) >= 180 {
                                    idle_expired = true;
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                };
                uplink_activity.store(
                    monotonic_secs(),
                    Ordering::SeqCst,
                );
                ensure!(
                    pending.len() + packet.len() <= MAX_UOT_BUFFER,
                    "pending UOT buffer exceeded"
                );
                pending.extend_from_slice(&packet);
                while let Some((target, payload, connected)) =
                    uot::take_stream_packet(&request, &mut pending)?
                {
                    let target = if connected {
                        &request.destination
                    } else {
                        &target
                    };
                    uplink_udp
                        .send_routed_counted(&uplink_session, target, &payload)
                        .await
                        .context("send UDP payload")?;
                }
            }
            Ok::<bool, anyhow::Error>(idle_expired)
            } => result,
        };
        match result {
            Err(error) => {
                uplink_abort.trigger();
                if !uplink_fin_sent.swap(true, Ordering::AcqRel) {
                    send_fin_after_synack(
                        uplink_writer.clone(),
                        stream_id,
                        uplink_synack_rx.clone(),
                    );
                }
                static WARN_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
                if WARN_GATE.allow(Duration::from_secs(1)) {
                    tracing::warn!("UOT stream {stream_id} uplink failed: {error:?}");
                }
            }
            Ok(true) => {
                // Idle expiry ends the whole association, not
                // just the uplink: tell the client with FIN so
                // its next packet opens a fresh association
                // instead of vanishing into this dead one.
                uplink_abort.trigger();
                if !uplink_fin_sent.swap(true, Ordering::AcqRel) {
                    send_fin_after_synack(
                        uplink_writer.clone(),
                        stream_id,
                        uplink_synack_rx.clone(),
                    );
                }
            }
            Ok(false) => {
                // Clean uplink end (client FIN) half-closes:
                // downlink keeps draining until its own idle
                // bound, then sends the FIN.
            }
        }
    });

    let downlink_udp = udp.clone();
    let downlink_writer = writer.clone();
    let downlink_session = session;
    let downlink_abort = abort.clone();
    let downlink_activity = uot_activity.clone();
    let downlink_permit = stream_permit.clone();
    let downlink_fin_sent = uot_fin_sent.clone();
    tokio::spawn(async move {
        let _stream_permit = downlink_permit;
        // SYNACK ordering gate (see open_uot_stream): no PSH
        // before the SYNACK has entered the writer queue.
        let mut synack_rx = synack_rx;
        let _ = synack_rx.wait_for(|open| *open).await;
        let result: Result<()> = tokio::select! {
            _ = connection_abort.cancelled() => Ok(()),
            result = async {
            loop {
                let (source, payload) = loop {
                    tokio::select! {
                        _ = downlink_abort.cancelled() => return Ok(()),
                        received = tokio::time::timeout(Duration::from_secs(15), async {
                            if is_connect {
                                downlink_udp
                                    .recv_from_expected(&downlink_destination, &downlink_session)
                                    .await
                                    .context("receive connected UDP payload")
                            } else {
                                downlink_udp
                                    .recv()
                                    .await
                                    .context("receive UDP payload")
                            }
                        }) => match received {
                            Ok(received) => break received?,
                            Err(_) => {
                                if monotonic_secs()
                                    .saturating_sub(downlink_activity.load(Ordering::SeqCst))
                                    >= 180
                                {
                                    return Ok(());
                                }
                            }
                        }
                    }
                };
                downlink_activity.store(
                    monotonic_secs(),
                    Ordering::SeqCst,
                );
                let read = payload.len();
                let packet = if is_connect {
                    uot::encode_connect_packet(&payload)?
                } else {
                    uot::encode_associate_packet(&source, &payload)?
                };
                tokio::select! {
                    _ = downlink_abort.cancelled() => return Ok(()),
                    result = downlink_session.record_download(read) => result?,
                }
                // Same enqueue-stage refund as the TCP downlink;
                // the UOT packet header ahead of the billed
                // payload is not billed.
                let mut guard = EnqueueRefundGuard::new(
                    &downlink_session,
                    read,
                    packet.len().saturating_sub(read),
                );
                let enqueued = guard.enqueued.clone();
                tokio::select! {
                    _ = downlink_abort.cancelled() => return Ok(()),
                    result = downlink_writer.send_payload_tracked(stream_id, &packet, &enqueued) => result?,
                }
                guard.disarm();
            }
            } => result,
        };
        downlink_abort.trigger();
        // Downlink end (idle expiry, error, abort) is terminal
        // for the association: FIN so the client does not keep
        // sending into a dead stream. Deduped against the
        // uplink task's FIN; a client that FINned first
        // tolerates the answering FIN (half-close semantics).
        if !connection_abort.is_triggered() && !downlink_fin_sent.swap(true, Ordering::AcqRel) {
            send_fin(&downlink_writer, stream_id);
        }
        if let Err(error) = result {
            static WARN_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
            if WARN_GATE.allow(Duration::from_secs(1)) {
                tracing::warn!("UOT stream {stream_id} downlink failed: {error:?}");
            }
        }
    });

    Ok((
        stream_id,
        StreamControl {
            sender,
            stream_budget,
            abort,
            // UOT has no rate-limited uplink queue to interrupt;
            // FIN still closes the sender via control drop.
            fin: Arc::new(TaskAbort::new()),
            _stream_permit: stream_permit,
            abort_on_drop: true,
        },
    ))
}

#[cfg(test)]
mod frame_loop_send_tests {
    use super::*;

    fn test_writer(
        queue_frames: usize,
        budget_bytes: usize,
    ) -> (AnyTlsWriter, mpsc::Receiver<OutFrame>) {
        let (tx, rx) = mpsc::channel(queue_frames);
        (
            AnyTlsWriter::new(tx, Arc::new(Semaphore::new(budget_bytes))),
            rx,
        )
    }

    #[tokio::test]
    async fn expire_pending_fins_all_expired_without_blocking_on_full_queue() {
        // Regression: expire_pending used to await a 5s-bounded
        // FIN per expired id serially — at the 256+256 pending
        // caps with a full downlink queue that stalled the frame
        // loop for ~2560s. Now every expired id is removed and
        // its FIN try_sent; a full queue drops FINs instead of
        // blocking.
        let (writer, mut rx) = test_writer(4, MAX_QUEUED_DOWNLINK_BYTES);
        // Fill the downlink queue completely.
        for id in 0..4 {
            assert!(writer.try_send_frame(CMD_PSH, id, b"x"));
        }
        assert!(!writer.try_send_frame(CMD_FIN, 99, &[]));

        let old = std::time::Instant::now() - PENDING_SYN_TIMEOUT - Duration::from_secs(1);
        let permit =
            || Arc::new(crate::admission::try_acquire_stream().expect("stream budget available"));
        let mut pending: HashMap<u32, (std::time::Instant, SharedStreamPermit)> = (0
            ..MAX_PENDING_SYN as u32)
            .map(|id| (id, (old, permit())))
            .collect();
        let mut pending_uot: HashMap<
            u32,
            (ProxyTarget, Vec<u8>, std::time::Instant, SharedStreamPermit),
        > = (0..MAX_PENDING_UOT as u32)
            .map(|id| {
                (
                    1000 + id,
                    (
                        ProxyTarget::Domain("example.com".into(), 53),
                        Vec::new(),
                        old,
                        permit(),
                    ),
                )
            })
            .collect();
        // Fresh entries must survive.
        pending.insert(7777, (std::time::Instant::now(), permit()));

        let started = std::time::Instant::now();
        expire_pending(
            &mut pending,
            &mut pending_uot,
            &writer,
            &mut std::collections::VecDeque::new(),
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "expire_pending blocked on a full downlink queue"
        );
        assert_eq!(pending.len(), 1);
        assert!(pending.contains_key(&7777));
        assert!(pending_uot.is_empty());
        // Only the pre-filled frames are queued. Congested
        // FINs retry from bounded spawns (audit13 M-B/L-23),
        // and audit18 L03 caps expiry FINs at the shared
        // 16/100ms budget: exactly the budget in flight, the
        // rest dropped, never one task per expired id.
        assert_eq!(writer.fin_retry_ids.lock().unwrap().len(), 16);
        let mut queued = 0;
        while rx.try_recv().is_ok() {
            queued += 1;
        }
        assert_eq!(queued, 4);
    }

    #[tokio::test]
    async fn expire_pending_delivers_fins_when_queue_has_room() {
        let (writer, mut rx) = test_writer(16, MAX_QUEUED_DOWNLINK_BYTES);
        let old = std::time::Instant::now() - PENDING_SYN_TIMEOUT - Duration::from_secs(1);
        let permit =
            || Arc::new(crate::admission::try_acquire_stream().expect("stream budget available"));
        let mut pending: HashMap<u32, (std::time::Instant, SharedStreamPermit)> =
            [(1, (old, permit())), (2, (old, permit()))]
                .into_iter()
                .collect();
        let mut pending_uot: HashMap<
            u32,
            (ProxyTarget, Vec<u8>, std::time::Instant, SharedStreamPermit),
        > = HashMap::new();
        expire_pending(
            &mut pending,
            &mut pending_uot,
            &writer,
            &mut std::collections::VecDeque::new(),
        );
        assert!(pending.is_empty());
        let mut fin_ids: Vec<u32> = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            assert_eq!(frame.cmd, CMD_FIN);
            fin_ids.push(frame.stream_id);
        }
        fin_ids.sort_unstable();
        assert_eq!(fin_ids, vec![1, 2]);
    }

    #[tokio::test]
    async fn bounded_send_times_out_instead_of_parking_forever() {
        // Byte budget exhausted: send_frame would park until the
        // writer drains; the bounded variant must fail fast so
        // the frame loop can close the connection.
        let (writer, _rx) = test_writer(16, 0);
        let started = std::time::Instant::now();
        let result = writer
            .send_frame_bounded(CMD_SERVER_SETTINGS, 0, b"v=2", Duration::from_millis(50))
            .await;
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
        // And try_send drops immediately under the same budget.
        assert!(!writer.try_send_frame(CMD_HEART_REQUEST, 0, &[]));
    }

    #[tokio::test]
    async fn send_fin_retry_spawn_is_bounded_and_deduplicated() {
        // audit13 M-B: flood of unknown-stream FINs under
        // congestion must not spawn unbounded retry tasks.
        let (writer, _rx) = test_writer(1, MAX_QUEUED_DOWNLINK_BYTES);
        assert!(writer.try_send_frame(CMD_PSH, 0, b"x"));
        for id in 0..500u32 {
            send_fin(&writer, id);
            send_fin(&writer, id); // duplicate: deduped
        }
        assert_eq!(writer.fin_retry_ids.lock().unwrap().len(), MAX_FIN_RETRIES);
        assert_eq!(
            writer.fin_retry_permits.available_permits(),
            0,
            "retry permits exhausted at the cap"
        );
    }
}
