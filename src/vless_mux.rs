use crate::core::CoreSession;
use crate::protocol::ProxyTarget;
use anyhow::{Context, Result, bail, ensure};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::AbortHandle;

const STATUS_NEW: u8 = 0x01;
const STATUS_KEEP: u8 = 0x02;
const STATUS_END: u8 = 0x03;
const STATUS_KEEPALIVE: u8 = 0x04;
const OPTION_DATA: u8 = 0x01;
const OPTION_ERROR: u8 = 0x02;
const NETWORK_TCP: u8 = 0x01;
const NETWORK_UDP: u8 = 0x02;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x02;
const ATYP_IPV6: u8 = 0x03;
const STREAM_CHUNK_LEN: usize = 8 * 1024;
const MAX_MUX_SESSIONS: usize = 256;
const MAX_MUX_METADATA: usize = 4096;
const MAX_MUX_PAYLOAD: usize = 16 * 1024;
/// Bounded client-bound frame queue: at most this many frames
/// (each <= MAX_MUX_PAYLOAD) wait for the writer task, so a
/// slow client backpressures substream readers instead of
/// growing memory. One writer task owns the client stream, so
/// frames stay atomic without a global write lock held across
/// `write_all` (the old head-of-line block: one slow substream
/// write stalled every other substream's downlink).
const CLIENT_FRAME_QUEUE: usize = 64;
/// Per-substream uplink queue depth; a slow target backpressures
/// only its own substream (its worker task), not frame reading
/// for the whole mux connection.
const UPLINK_FRAME_QUEUE: usize = 16;
/// Global queued-uplink byte budget per mux connection, so
/// MAX_MUX_SESSIONS full queues cannot multiply into unbounded
/// memory. Exhaustion backpressures the frame reader, which is
/// the correct TCP-like signal to the client.
const UPLINK_QUEUED_BYTES: usize = 4 * 1024 * 1024;

static NEXT_SESSION_GENERATION: AtomicU64 = AtomicU64::new(1);
type Sessions = Arc<Mutex<HashMap<u16, Arc<SessionEntry>>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetNetwork {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FrameTarget {
    network: TargetNetwork,
    destination: ProxyTarget,
}

#[derive(Debug)]
struct Frame {
    session_id: u16,
    status: u8,
    has_data: bool,
    has_error: bool,
    target: Option<FrameTarget>,
    payload: Vec<u8>,
}

struct SessionEntry {
    generation: u64,
    uplink: mpsc::Sender<UplinkFrame>,
    aborts: Mutex<AbortList>,
    /// Global stream-budget permit. The entry Arc is shared
    /// with the substream task, so the substream stays counted
    /// until both the table entry and the task are gone.
    _stream_permit: crate::admission::StreamPermit,
}

/// Abort handles plus a shutdown latch, under one lock. The
/// downlink task is spawned after dialling and only then
/// registered; if shutdown ran in between, the old plain Vec
/// missed the downlink handle and left an orphan task
/// forwarding/billing until remote EOF. With the latch checked
/// under the same lock shutdown sets it under, a late
/// registration aborts immediately instead.
#[derive(Default)]
struct AbortList {
    shutdown: bool,
    handles: Vec<AbortHandle>,
}

/// One client-bound frame for the writer task. Download data
/// was already recorded by the producing substream task;
/// `refund` is an RAII guard that unrecords the undelivered
/// remainder if the frame never fully reaches the client —
/// write failure, queue teardown, or writer-task abort after
/// the flush timeout all refund by drop, by delivered progress.
enum ClientFrame {
    Data {
        session_id: u16,
        target: Option<FrameTarget>,
        payload: Vec<u8>,
        refund: Option<RefundGuard>,
    },
    End {
        session_id: u16,
        has_error: bool,
    },
}

/// Per-connection client writer. The END-spawn bound lives
/// here, not in a process-global semaphore: one abusive
/// connection must not exhaust END delivery for everyone
/// (audit9 auditor2 L20).
#[derive(Clone)]
struct ClientWriter {
    tx: mpsc::Sender<ClientFrame>,
    end_permits: Arc<Semaphore>,
}

impl ClientWriter {
    fn new(tx: mpsc::Sender<ClientFrame>) -> Self {
        Self {
            tx,
            end_permits: Arc::new(Semaphore::new(256)),
        }
    }
    // TrySendError hands the frame back for retry; boxing it
    // would add an allocation to the hot path for no gain.
    #[allow(clippy::result_large_err)]
    fn try_send(
        &self,
        frame: ClientFrame,
    ) -> std::result::Result<(), mpsc::error::TrySendError<ClientFrame>> {
        self.tx.try_send(frame)
    }
    async fn send(
        &self,
        frame: ClientFrame,
    ) -> std::result::Result<(), mpsc::error::SendError<ClientFrame>> {
        self.tx.send(frame).await
    }
}

/// One uplink frame for a substream worker. Upload billing
/// happens in the worker right before the write (limiter wait
/// included), so a rate-limited or slow substream never blocks
/// frame reading for other substreams, and queued-but-undelivered
/// bytes are never billed. The semaphore permit bounds total
/// queued uplink bytes per mux connection.
/// Refunds recorded-but-undelivered bytes if the holding task
/// is aborted (session teardown) between record and delivery;
/// disarmed once delivery is queued/written. Without it an
/// abort in that window would bill bytes never delivered.
struct RefundGuard {
    session: CoreSession,
    bytes: usize,
    delivered: usize,
    download: bool,
    armed: bool,
}

impl RefundGuard {
    fn download(session: &CoreSession, bytes: usize) -> Self {
        Self {
            session: session.clone(),
            bytes,
            delivered: 0,
            download: true,
            armed: true,
        }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
    fn set_delivered(&mut self, delivered: usize) {
        self.delivered = delivered.min(self.bytes);
    }
}

impl Drop for RefundGuard {
    fn drop(&mut self) {
        if self.armed {
            let refund = self.bytes - self.delivered.min(self.bytes);
            if refund > 0 {
                if self.download {
                    self.session.unrecord_download(refund);
                } else {
                    self.session.unrecord_upload(refund);
                }
            }
        }
    }
}

struct UplinkFrame {
    target: Option<FrameTarget>,
    payload: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

impl SessionEntry {
    async fn shutdown(&self) {
        let aborts = {
            let mut list = self.aborts.lock().unwrap_or_else(|e| e.into_inner());
            list.shutdown = true;
            list.handles.clone()
        };
        for abort in aborts {
            abort.abort();
        }
    }

    fn add_abort(&self, abort: AbortHandle) {
        let mut list = self.aborts.lock().unwrap_or_else(|e| e.into_inner());
        if list.shutdown {
            // Entry already shut down before this task (the
            // downlink) registered: abort it now instead of
            // leaving an orphan.
            abort.abort();
        } else {
            list.handles.push(abort);
        }
    }

    fn is_shutdown(&self) -> bool {
        self.aborts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shutdown
    }
}

/// Cleanup guard for a substream task: on panic/abort/drop,
/// if this generation is still in the table, remove it and
/// send END so the slot/permit and the client do not hang.
/// Normal teardown removes the entry first, making this a no-op.
struct SubstreamCleanupGuard {
    sessions: Sessions,
    writer: ClientWriter,
    session_id: u16,
    generation: u64,
}

impl Drop for SubstreamCleanupGuard {
    fn drop(&mut self) {
        if take_session_if_generation_matches(&self.sessions, self.session_id, self.generation)
            .is_some()
        {
            write_end_frame_try(&self.writer, self.session_id, true);
        }
    }
}

fn monotonic_secs() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}

pub async fn relay_server<S>(stream: S, session: CoreSession) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, writer) = split(stream);
    let (client_tx, client_rx) = mpsc::channel(CLIENT_FRAME_QUEUE);
    let client_tx = ClientWriter::new(client_tx);
    let writer_task = tokio::spawn(run_client_writer(writer, client_rx));
    let sessions = Arc::new(Mutex::new(HashMap::new()));
    let uplink_budget = Arc::new(Semaphore::new(UPLINK_QUEUED_BYTES));
    let last_frame_secs = Arc::new(AtomicU64::new(monotonic_secs()));

    // Writer death must terminate the whole mux connection:
    // otherwise the reader keeps accepting NEW, dialing and
    // billing uplink into a black hole.
    let mut writer_task = writer_task;
    let result = tokio::select! {
        result = relay_frames(
            &mut reader,
            client_tx.clone(),
            sessions.clone(),
            session,
            uplink_budget,
            last_frame_secs.clone(),
        ) => result,
        _ = async {
            // Zero-substream idle mux reaped after 600s so it
            // cannot pin the admission permit forever.
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                let idle = monotonic_secs()
                    .saturating_sub(last_frame_secs.load(Ordering::Relaxed));
                if idle >= 600
                    && sessions.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
                {
                    break;
                }
            }
        } => Ok(()),
        _ = &mut writer_task => Err(anyhow::anyhow!("mux client writer ended")),
    };
    close_all_sessions(sessions).await;
    drop(client_tx);
    // Let the writer flush queued frames (refunding any that
    // fail) before tearing it down; a client that stopped
    // reading must not pin the connection forever.
    if tokio::time::timeout(std::time::Duration::from_secs(2), &mut writer_task)
        .await
        .is_err()
    {
        writer_task.abort();
    }
    result
}

/// Owns the client stream: writes queued frames atomically in
/// FIFO order (per-substream order preserved by its single
/// producer task). On write failure, refunds the failed frame
/// and every queued download frame, then exits; producers see
/// the closed channel and refund their own in-flight frame.
async fn run_client_writer<W>(mut writer: W, mut frames: mpsc::Receiver<ClientFrame>)
where
    W: AsyncWrite + Unpin,
{
    while let Some(frame) = frames.recv().await {
        // Write this frame plus any already-queued frames, then
        // flush once: without a flush, small frames (END, sparse
        // data) can sit in a TLS writer's buffer indefinitely.
        let mut batch = vec![frame];
        while let Ok(queued) = frames.try_recv() {
            batch.push(queued);
            if batch.len() >= CLIENT_FRAME_QUEUE {
                break;
            }
        }
        let mut batch = batch.into_iter();
        let mut failed = false;
        for frame in &mut batch {
            let (encoded, mut refund, payload_len) = match frame {
                ClientFrame::Data {
                    session_id,
                    target,
                    payload,
                    refund,
                } => (
                    encode_frame(session_id, STATUS_KEEP, target.as_ref(), &payload, false),
                    refund,
                    payload.len(),
                ),
                ClientFrame::End {
                    session_id,
                    has_error,
                } => (
                    encode_frame(session_id, STATUS_END, None, &[], has_error),
                    None,
                    0,
                ),
            };
            let encoded = match encoded {
                Ok(encoded) => encoded,
                Err(_) => {
                    failed = true;
                    break;
                }
            };
            let header = encoded.len() - payload_len;
            let mut written = 0usize;
            while written < encoded.len() {
                match writer.write(&encoded[written..]).await {
                    Ok(0) => {
                        failed = true;
                        break;
                    }
                    Ok(n) => {
                        written += n.min(encoded.len() - written);
                        if let Some(guard) = &mut refund {
                            guard.set_delivered(written.saturating_sub(header).min(payload_len));
                        }
                    }
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            if failed {
                // `refund`, the rest of the batch, and the queue
                // all refund their undelivered remainder by drop.
                drop(refund);
                break;
            }
            if let Some(guard) = &mut refund {
                guard.disarm();
            }
        }
        if failed {
            drop(batch);
            while frames.try_recv().is_ok() {}
            return;
        }
        if writer.flush().await.is_err() {
            // Batch frames were fully written (flush split is
            // unmeasurable, relay semantics); queued frames
            // refund by drop.
            while frames.try_recv().is_ok() {}
            return;
        }
    }
}

pub async fn relay_single_tcp_client_counted<S, L>(
    mut mux_stream: S,
    local: L,
    target: ProxyTarget,
    session: CoreSession,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    L: AsyncRead + AsyncWrite + Unpin,
{
    let session_id = 1;
    let (mut local_reader, mut local_writer) = split(local);
    let (mut mux_reader, mut mux_writer) = split(&mut mux_stream);
    mux_writer
        .write_all(&encode_frame(
            session_id,
            STATUS_NEW,
            Some(&FrameTarget {
                network: TargetNetwork::Tcp,
                destination: target,
            }),
            &[],
            false,
        )?)
        .await
        .context("write VLESS mux new frame")?;
    mux_writer
        .flush()
        .await
        .context("flush VLESS mux new frame")?;

    let (uplink_gate, downlink_gate) = crate::relay::DrainGate::pair();
    let local_to_mux = async {
        let mut buffer = vec![0u8; STREAM_CHUNK_LEN];
        loop {
            let read = uplink_gate
                .gated(async {
                    local_reader
                        .read(&mut buffer)
                        .await
                        .context("read local TCP")
                })
                .await?;
            if read == 0 {
                mux_writer
                    .write_all(&encode_frame(session_id, STATUS_END, None, &[], false)?)
                    .await
                    .context("write VLESS mux end frame")?;
                mux_writer
                    .flush()
                    .await
                    .context("flush VLESS mux end frame")?;
                downlink_gate.mark_done();
                return Ok::<(), anyhow::Error>(());
            }
            session.record_upload(read).await?;
            let frame = match encode_frame(session_id, STATUS_KEEP, None, &buffer[..read], false) {
                Ok(frame) => frame,
                Err(error) => {
                    session.unrecord_upload(read);
                    return Err(error);
                }
            };
            crate::relay::write_frame_counted(&mut mux_writer, &frame, read, &session, true)
                .await
                .context("write VLESS mux data frame")?;
            mux_writer
                .flush()
                .await
                .context("flush VLESS mux data frame")?;
        }
    };

    let mux_to_local = async {
        loop {
            let frame = downlink_gate.gated(read_frame(&mut mux_reader)).await?;
            let Some(frame) = frame else {
                let _ = local_writer.shutdown().await;
                uplink_gate.mark_done();
                return Ok::<(), anyhow::Error>(());
            };
            if frame.session_id != session_id {
                continue;
            }
            if frame.status == STATUS_END {
                if frame.has_error {
                    bail!("VLESS mux stream ended with error");
                }
                // Target FIN (STATUS_END): half-close local now
                // so the SOCKS client sees EOF while the uplink
                // drains under the DrainGate bound.
                let _ = local_writer.shutdown().await;
                uplink_gate.mark_done();
                return Ok::<(), anyhow::Error>(());
            }
            if frame.has_data {
                session.record_download(frame.payload.len()).await?;
                crate::relay::write_counted(&mut local_writer, &frame.payload, &session, false)
                    .await
                    .context("write local TCP from mux")?;
                local_writer
                    .flush()
                    .await
                    .context("flush local TCP from mux")?;
            }
        }
    };

    // Half-close drain (DrainGate): local EOF must not
    // truncate delayed downlink; no total-duration cap.
    let result = tokio::try_join!(local_to_mux, mux_to_local).map(|_| ());
    let _ = mux_writer
        .write_all(&encode_frame(session_id, STATUS_END, None, &[], false)?)
        .await;
    let _ = local_writer.shutdown().await;
    result
}

async fn relay_frames<R>(
    reader: &mut R,
    writer: ClientWriter,
    sessions: Sessions,
    session: CoreSession,
    uplink_budget: Arc<Semaphore>,
    last_frame_secs: Arc<AtomicU64>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    loop {
        // An idle mux connection must die with the session (user
        // removed at the panel); without this it could open fresh
        // substreams indefinitely after removal.
        let frame = tokio::select! {
            _ = session.cancelled() => {
                return Err(anyhow::anyhow!("core session cancelled"));
            }
            frame = read_frame(reader) => frame?,
        };
        let Some(frame) = frame else {
            return Ok(());
        };
        last_frame_secs.store(monotonic_secs(), Ordering::Relaxed);
        match frame.status {
            STATUS_NEW => {
                handle_new(
                    frame,
                    writer.clone(),
                    &sessions,
                    session.clone(),
                    &uplink_budget,
                )
                .await?
            }
            STATUS_KEEP => {
                handle_keep(
                    frame,
                    writer.clone(),
                    &sessions,
                    session.clone(),
                    &uplink_budget,
                )
                .await?
            }
            STATUS_END => shutdown_session(&sessions, frame.session_id).await,
            STATUS_KEEPALIVE => {}
            other => bail!("unsupported mux status {other:#x}"),
        }
    }
}

async fn handle_new(
    frame: Frame,
    writer: ClientWriter,
    sessions: &Sessions,
    session: CoreSession,
    uplink_budget: &Arc<Semaphore>,
) -> Result<()> {
    // A failed NEW (missing target, cap, dial failure) closes
    // only this substream with END(has_error); it must never
    // tear down the whole mux connection and its healthy
    // substreams. Dialling runs in the substream task, so the
    // frame loop never waits on DNS/connect either.
    if session.is_cancelled() {
        write_end_frame_try(&writer, frame.session_id, true);
        return Ok(());
    }
    let Some(target) = frame.target.clone() else {
        write_end_frame_try(&writer, frame.session_id, true);
        return Ok(());
    };
    if let Some(previous) = take_session(sessions, frame.session_id) {
        previous.shutdown().await;
    }
    {
        let map = sessions.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_MUX_SESSIONS {
            drop(map);
            write_end_frame_try(&writer, frame.session_id, true);
            return Ok(());
        }
    }
    let Some(stream_permit) = crate::admission::try_acquire_stream() else {
        tracing::warn!("global stream budget exhausted; refusing VLESS mux substream");
        write_end_frame_try(&writer, frame.session_id, true);
        return Ok(());
    };
    let entry = match target.network {
        TargetNetwork::Tcp => spawn_tcp_session(
            frame.session_id,
            target.destination,
            if frame.has_data {
                frame.payload.clone()
            } else {
                Vec::new()
            },
            writer.clone(),
            sessions.clone(),
            session.clone(),
            stream_permit,
        ),
        TargetNetwork::Udp => spawn_udp_session(
            frame.session_id,
            target.destination,
            writer.clone(),
            sessions.clone(),
            session.clone(),
            stream_permit,
        ),
    };
    if insert_session(sessions, frame.session_id, entry.clone()).is_err() {
        entry.shutdown().await;
        write_end_frame_try(&writer, frame.session_id, true);
        return Ok(());
    }
    if frame.has_data && send_frame_to_session(&entry, None, frame.payload, uplink_budget).is_err()
    {
        shutdown_session(sessions, frame.session_id).await;
        write_end_frame_try(&writer, frame.session_id, true);
    }
    Ok(())
}

async fn handle_keep(
    frame: Frame,
    writer: ClientWriter,
    sessions: &Sessions,
    session: CoreSession,
    uplink_budget: &Arc<Semaphore>,
) -> Result<()> {
    if !frame.has_data {
        return Ok(());
    }
    let Some(entry) = get_session(sessions, frame.session_id) else {
        write_end_frame_try(&writer, frame.session_id, false);
        return Ok(());
    };
    let _ = &session;
    // Non-blocking enqueue: a substream whose queue/budget is
    // full is closed alone instead of freezing frame reading
    // for every other substream.
    if send_frame_to_session(&entry, frame.target, frame.payload, uplink_budget).is_err() {
        shutdown_session(sessions, frame.session_id).await;
        write_end_frame_try(&writer, frame.session_id, true);
    }
    Ok(())
}

fn spawn_tcp_session(
    session_id: u16,
    destination: ProxyTarget,
    initial_payload: Vec<u8>,
    writer: ClientWriter,
    sessions: Sessions,
    session: CoreSession,
    stream_permit: crate::admission::StreamPermit,
) -> Arc<SessionEntry> {
    let generation = next_session_generation();
    let (uplink_tx, mut uplink_rx) = mpsc::channel::<UplinkFrame>(UPLINK_FRAME_QUEUE);
    let entry = Arc::new(SessionEntry {
        generation,
        uplink: uplink_tx,
        aborts: Mutex::new(AbortList::default()),
        _stream_permit: stream_permit,
    });
    // The substream task dials (sniffing the NEW frame's initial
    // payload when present, so protocol/domain rules apply),
    // then owns the remote writer; a downlink task is spawned
    // once connected. Dial failure ends only this substream.
    let task_entry = entry.clone();
    let task = tokio::spawn(async move {
        let _cleanup = SubstreamCleanupGuard {
            sessions: sessions.clone(),
            writer: writer.clone(),
            session_id,
            generation,
        };
        let remote = match crate::server_routing::dial_tcp_routed_prefix(
            &session,
            &destination,
            &initial_payload,
        )
        .await
        {
            Ok(remote) => remote,
            Err(error) => {
                tracing::debug!(%error, "mux TCP dial failed for substream {session_id}");
                if take_session_if_generation_matches(&sessions, session_id, generation).is_some() {
                    let _ = write_end_frame(&writer, session_id, true).await;
                }
                return;
            }
        };
        if task_entry.is_shutdown() {
            return;
        }
        let (remote_reader, mut remote_writer) = tokio::io::split(remote);
        let downlink_task = tokio::spawn({
            let writer = writer.clone();
            let sessions = sessions.clone();
            let session = session.clone();
            let entry = task_entry.clone();
            async move {
                let has_error =
                    relay_tcp_to_client(session_id, remote_reader, writer.clone(), session)
                        .await
                        .is_err();
                let finished_current =
                    take_session_if_generation_matches(&sessions, session_id, generation).is_some();
                if finished_current {
                    let _ = write_end_frame(&writer, session_id, has_error).await;
                }
                // Downlink EOF/error ends the substream
                // (first-finisher): abort the uplink task so
                // queued frames stop being recorded/written
                // after END. Aborting our own handle too is
                // harmless; this task is already finishing.
                // A frame caught between record and write is
                // refunded by its RefundGuard on drop.
                entry.shutdown().await;
            }
        });
        task_entry.add_abort(downlink_task.abort_handle());
        // Uplink loop: record (limiter wait included) then
        // write, refund on failure. A slow target or a
        // rate-limited user stalls only this substream.
        let mut uplink_error = false;
        while let Some(frame) = uplink_rx.recv().await {
            if frame.target.is_some() {
                tracing::debug!("mux TCP session received a per-frame target override");
                uplink_error = true;
                break;
            }
            if session.record_upload(frame.payload.len()).await.is_err() {
                uplink_error = true;
                break;
            }
            if crate::relay::write_counted(&mut remote_writer, &frame.payload, &session, true)
                .await
                .is_err()
            {
                uplink_error = true;
                break;
            }
        }
        let _ = remote_writer.shutdown().await;
        // Uplink failure must remove the entry and END the
        // substream (M-04); channel close means teardown
        // already removed it, so take returns None there.
        if uplink_error
            && take_session_if_generation_matches(&sessions, session_id, generation).is_some()
        {
            write_end_frame_try(&writer, session_id, true);
        }
        // Uplink ended (write/record error): first-finisher,
        // stop the downlink from forwarding/billing further.
        task_entry.shutdown().await;
    });
    entry.add_abort(task.abort_handle());
    entry
}

fn spawn_udp_session(
    session_id: u16,
    destination: ProxyTarget,
    writer: ClientWriter,
    sessions: Sessions,
    session: CoreSession,
    stream_permit: crate::admission::StreamPermit,
) -> Arc<SessionEntry> {
    let generation = next_session_generation();
    let (uplink_tx, mut uplink_rx) = mpsc::channel::<UplinkFrame>(UPLINK_FRAME_QUEUE);
    let entry = Arc::new(SessionEntry {
        generation,
        uplink: uplink_tx,
        aborts: Mutex::new(AbortList::default()),
        _stream_permit: stream_permit,
    });
    let task_entry = entry.clone();
    let task = tokio::spawn(async move {
        let _cleanup = SubstreamCleanupGuard {
            sessions: sessions.clone(),
            writer: writer.clone(),
            session_id,
            generation,
        };
        let socket = match crate::server_routing::RoutedUdpSocket::bind_dual_stack().await {
            Ok(socket) => Arc::new(socket),
            Err(error) => {
                tracing::debug!(%error, "mux UDP bind failed for substream {session_id}");
                if take_session_if_generation_matches(&sessions, session_id, generation).is_some() {
                    let _ = write_end_frame(&writer, session_id, true).await;
                }
                return;
            }
        };
        if task_entry.is_shutdown() {
            return;
        }
        let downlink_task = tokio::spawn({
            let writer = writer.clone();
            let sessions = sessions.clone();
            let session = session.clone();
            let socket = socket.clone();
            let entry = task_entry.clone();
            async move {
                let has_error = relay_udp_to_client(session_id, socket, writer.clone(), session)
                    .await
                    .is_err();
                let finished_current =
                    take_session_if_generation_matches(&sessions, session_id, generation).is_some();
                if finished_current {
                    let _ = write_end_frame(&writer, session_id, has_error).await;
                }
                // Same first-finisher teardown as TCP: stop the
                // uplink from sending/billing after END.
                entry.shutdown().await;
            }
        });
        task_entry.add_abort(downlink_task.abort_handle());
        let mut uplink_error = false;
        while let Some(frame) = uplink_rx.recv().await {
            let destination = match &frame.target {
                Some(target) => {
                    if target.network != TargetNetwork::Udp {
                        tracing::debug!("mux UDP session received a non-UDP target override");
                        uplink_error = true;
                        break;
                    }
                    &target.destination
                }
                None => &destination,
            };
            if socket
                .send_routed_counted(&session, destination, &frame.payload)
                .await
                .is_err()
            {
                uplink_error = true;
                break;
            }
        }
        if uplink_error
            && take_session_if_generation_matches(&sessions, session_id, generation).is_some()
        {
            write_end_frame_try(&writer, session_id, true);
        }
        task_entry.shutdown().await;
    });
    entry.add_abort(task.abort_handle());
    entry
}

/// Queue one uplink frame to its substream worker without
/// blocking the frame loop: budget or queue exhaustion is an
/// error the caller turns into closing that one substream.
fn send_frame_to_session(
    entry: &SessionEntry,
    target: Option<FrameTarget>,
    payload: Vec<u8>,
    uplink_budget: &Arc<Semaphore>,
) -> Result<()> {
    let permit = uplink_budget
        .clone()
        .try_acquire_many_owned(payload.len().max(1) as u32)
        .map_err(|_| anyhow::anyhow!("mux uplink budget exhausted"))?;
    entry
        .uplink
        .try_send(UplinkFrame {
            target,
            payload,
            _permit: permit,
        })
        .map_err(|_| anyhow::anyhow!("mux substream queue full or worker ended"))
}

async fn relay_tcp_to_client(
    session_id: u16,
    mut reader: tokio::io::ReadHalf<crate::server_routing::BoxedStream>,
    writer: ClientWriter,
    session: CoreSession,
) -> Result<()> {
    let mut buffer = vec![0u8; STREAM_CHUNK_LEN];
    loop {
        let read = reader
            .read(&mut buffer)
            .await
            .context("read mux TCP response")?;
        if read == 0 {
            return Ok(());
        }
        session.record_download(read).await?;
        // The guard travels with the frame: send failure,
        // producer abort mid-send, queue teardown and writer
        // abort all refund the undelivered remainder by drop.
        let queued = writer
            .send(ClientFrame::Data {
                session_id,
                target: None,
                payload: buffer[..read].to_vec(),
                refund: Some(RefundGuard::download(&session, read)),
            })
            .await;
        if queued.is_err() {
            bail!("mux client writer ended");
        }
    }
}

async fn relay_udp_to_client(
    session_id: u16,
    socket: Arc<crate::server_routing::RoutedUdpSocket>,
    writer: ClientWriter,
    session: CoreSession,
) -> Result<()> {
    loop {
        let (source, payload) = socket.recv().await.context("receive mux UDP")?;
        if payload.len() > MAX_MUX_PAYLOAD {
            // Our own reader rejects frames over the cap; drop
            // the datagram unbilled instead of killing the
            // whole mux session on encode/read mismatch.
            tracing::debug!("dropping oversized mux UDP datagram {}", payload.len());
            continue;
        }
        session.record_download(payload.len()).await?;
        let bytes = payload.len();
        let queued = writer
            .send(ClientFrame::Data {
                session_id,
                target: Some(FrameTarget {
                    network: TargetNetwork::Udp,
                    destination: source,
                }),
                payload,
                refund: Some(RefundGuard::download(&session, bytes)),
            })
            .await;
        if queued.is_err() {
            bail!("mux client writer ended");
        }
    }
}

/// Non-blocking END for the frame loop: a full client queue
/// must not stall reading; the writer is already backpressured
/// and the substream is gone either way.
fn write_end_frame_try(writer: &ClientWriter, session_id: u16, has_error: bool) {
    // Non-blocking for the caller, but not droppable: a lost
    // END hangs the substream. Spawn a bounded async send.
    if writer
        .try_send(ClientFrame::End {
            session_id,
            has_error,
        })
        .is_err()
    {
        // Bounded spawn: a slow-reading client flooding frames
        // for unknown sessions must not create unbounded tasks.
        // Past the bound the END drops; the queue is already
        // full and hundreds of ENDs are pending.
        let Ok(permit) = writer.end_permits.clone().try_acquire_owned() else {
            tracing::debug!("mux END spawn bound reached; dropping END for {session_id}");
            return;
        };
        let writer = writer.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                writer.send(ClientFrame::End {
                    session_id,
                    has_error,
                }),
            )
            .await;
        });
    }
}

async fn write_end_frame(writer: &ClientWriter, session_id: u16, has_error: bool) -> Result<()> {
    writer
        .send(ClientFrame::End {
            session_id,
            has_error,
        })
        .await
        .map_err(|_| anyhow::anyhow!("mux client writer ended"))
}

/// Frame-completion bound once the first byte of a frame has
/// arrived: a peer that trickles one byte and then stalls must
/// not pin the mux connection (and its admission permit)
/// forever. Idle at a frame boundary stays unbounded (the
/// zero-substream reaper owns that case server-side).
const FRAME_COMPLETION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

async fn read_frame<R>(reader: &mut R) -> Result<Option<Frame>>
where
    R: AsyncRead + Unpin,
{
    // First byte unbounded (idle at a frame boundary); the rest
    // of the frame must complete inside the deadline.
    let mut first = [0u8; 1];
    match reader.read(&mut first).await {
        Ok(0) => return Ok(None),
        Ok(_) => {}
        Err(error) => return Err(error).context("read VLESS mux metadata length"),
    }
    tokio::time::timeout(FRAME_COMPLETION_TIMEOUT, read_frame_rest(reader, first[0]))
        .await
        .map_err(|_| anyhow::anyhow!("VLESS mux frame completion timed out"))?
}

async fn read_frame_rest<R>(reader: &mut R, first_byte: u8) -> Result<Option<Frame>>
where
    R: AsyncRead + Unpin,
{
    let mut len_bytes = [first_byte, 0u8];
    reader
        .read_exact(&mut len_bytes[1..])
        .await
        .context("read VLESS mux metadata length")?;
    let metadata_len = u16::from_be_bytes(len_bytes);
    ensure!(
        metadata_len >= 4,
        "short VLESS mux metadata length {metadata_len}"
    );
    ensure!(
        metadata_len as usize <= MAX_MUX_METADATA,
        "VLESS mux metadata length {metadata_len} exceeds {MAX_MUX_METADATA}"
    );

    let mut metadata = vec![0u8; metadata_len as usize];
    reader
        .read_exact(&mut metadata)
        .await
        .context("read VLESS mux metadata")?;

    let session_id = u16::from_be_bytes([metadata[0], metadata[1]]);
    let status = metadata[2];
    ensure!(
        metadata[3] & !(OPTION_DATA | OPTION_ERROR) == 0,
        "unsupported VLESS mux option bits {:#x}",
        metadata[3]
    );
    let has_data = metadata[3] & OPTION_DATA != 0;
    let has_error = metadata[3] & OPTION_ERROR != 0;

    let target = if status == STATUS_NEW {
        ensure!(metadata.len() >= 5, "VLESS mux new frame missing network");
        let (target, consumed) = parse_target(metadata[4], &metadata[5..])?;
        ensure!(
            metadata.len() == 5 + consumed || target.network == TargetNetwork::Udp,
            "unsupported VLESS mux metadata tail"
        );
        Some(target)
    } else if status == STATUS_KEEP && metadata.len() > 4 {
        ensure!(
            metadata[4] == NETWORK_UDP,
            "unsupported VLESS mux keep metadata network {}",
            metadata[4]
        );
        let (target, _) = parse_target(metadata[4], &metadata[5..])?;
        Some(target)
    } else {
        None
    };

    // Session id 0 is the XUDP session: XUDP frames carry
    // [0, 0] plus a GlobalID instead of a mux session id, so
    // rejecting 0 outright killed every XUDP association.
    // A TCP substream still needs a real id; UDP NEW/KEEP/END
    // and keepalive may use 0.
    ensure!(
        session_id != 0
            || status == STATUS_KEEPALIVE
            || status == STATUS_END
            || status == STATUS_KEEP
            || target
                .as_ref()
                .is_some_and(|target| target.network == TargetNetwork::Udp),
        "VLESS mux TCP session id must not be 0"
    );

    let payload = if has_data {
        let payload_len = read_u16(reader, "read VLESS mux payload length").await? as usize;
        ensure!(
            payload_len <= MAX_MUX_PAYLOAD,
            "VLESS mux payload length {payload_len} exceeds {MAX_MUX_PAYLOAD}"
        );
        let mut payload = vec![0u8; payload_len];
        reader
            .read_exact(&mut payload)
            .await
            .context("read VLESS mux payload")?;
        payload
    } else {
        Vec::new()
    };

    Ok(Some(Frame {
        session_id,
        status,
        has_data,
        has_error,
        target,
        payload,
    }))
}

fn parse_target(network: u8, bytes: &[u8]) -> Result<(FrameTarget, usize)> {
    let network = match network {
        NETWORK_TCP => TargetNetwork::Tcp,
        NETWORK_UDP => TargetNetwork::Udp,
        other => bail!("unsupported VLESS mux network type {other:#x}"),
    };
    let (destination, consumed) = parse_destination(bytes)?;
    Ok((
        FrameTarget {
            network,
            destination,
        },
        consumed,
    ))
}

fn parse_destination(bytes: &[u8]) -> Result<(ProxyTarget, usize)> {
    let (target, consumed) = parse_destination_unchecked(bytes)?;
    target.validate()?;
    Ok((target.canonicalized(), consumed))
}

fn parse_destination_unchecked(bytes: &[u8]) -> Result<(ProxyTarget, usize)> {
    ensure!(bytes.len() >= 3, "short VLESS mux destination");
    let port = u16::from_be_bytes([bytes[0], bytes[1]]);
    match bytes[2] {
        ATYP_IPV4 => {
            ensure!(bytes.len() >= 7, "short VLESS mux IPv4 destination");
            Ok((
                ProxyTarget::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(bytes[3], bytes[4], bytes[5], bytes[6])),
                    port,
                )),
                7,
            ))
        }
        ATYP_IPV6 => {
            ensure!(bytes.len() >= 19, "short VLESS mux IPv6 destination");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[3..19]);
            Ok((
                ProxyTarget::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)),
                19,
            ))
        }
        ATYP_DOMAIN => {
            ensure!(bytes.len() >= 4, "short VLESS mux domain destination");
            let len = bytes[3] as usize;
            ensure!(bytes.len() >= 4 + len, "short VLESS mux domain destination");
            Ok((
                ProxyTarget::Domain(
                    String::from_utf8(bytes[4..4 + len].to_vec())
                        .context("decode VLESS mux domain")?,
                    port,
                ),
                4 + len,
            ))
        }
        other => bail!("unsupported VLESS mux address type {other:#x}"),
    }
}

fn encode_frame(
    session_id: u16,
    status: u8,
    target: Option<&FrameTarget>,
    payload: &[u8],
    has_error: bool,
) -> Result<Vec<u8>> {
    ensure!(
        payload.len() <= MAX_MUX_PAYLOAD,
        "VLESS mux payload too large"
    );
    let mut metadata = Vec::new();
    metadata.extend_from_slice(&session_id.to_be_bytes());
    metadata.push(status);
    let mut option = 0u8;
    if !payload.is_empty() {
        option |= OPTION_DATA;
    }
    if has_error {
        option |= OPTION_ERROR;
    }
    metadata.push(option);
    if let Some(target) = target {
        metadata.push(match target.network {
            TargetNetwork::Tcp => NETWORK_TCP,
            TargetNetwork::Udp => NETWORK_UDP,
        });
        write_destination(&mut metadata, &target.destination)?;
    }
    let mut encoded = Vec::new();
    encoded.extend_from_slice(&(metadata.len() as u16).to_be_bytes());
    encoded.extend_from_slice(&metadata);
    if !payload.is_empty() {
        encoded.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        encoded.extend_from_slice(payload);
    }
    Ok(encoded)
}

fn write_destination(buffer: &mut Vec<u8>, destination: &ProxyTarget) -> Result<()> {
    let port = match destination {
        ProxyTarget::Ip(addr) => addr.port(),
        ProxyTarget::Domain(_, port) => *port,
    };
    buffer.extend_from_slice(&port.to_be_bytes());
    match destination {
        ProxyTarget::Ip(addr) => match addr.ip() {
            IpAddr::V4(ip) => {
                buffer.push(ATYP_IPV4);
                buffer.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                buffer.push(ATYP_IPV6);
                buffer.extend_from_slice(&ip.octets());
            }
        },
        ProxyTarget::Domain(host, _) => {
            ensure!(host.len() <= u8::MAX as usize, "VLESS mux domain too long");
            buffer.push(ATYP_DOMAIN);
            buffer.push(host.len() as u8);
            buffer.extend_from_slice(host.as_bytes());
        }
    }
    Ok(())
}

async fn close_all_sessions(sessions: Sessions) {
    let entries = {
        let mut sessions = sessions.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *sessions)
            .into_values()
            .collect::<Vec<_>>()
    };
    for session in entries {
        session.shutdown().await;
    }
}

async fn shutdown_session(sessions: &Sessions, session_id: u16) {
    if let Some(session) = take_session(sessions, session_id) {
        session.shutdown().await;
    }
}

fn insert_session(sessions: &Sessions, session_id: u16, session: Arc<SessionEntry>) -> Result<()> {
    let mut map = sessions.lock().unwrap_or_else(|e| e.into_inner());
    ensure!(
        map.len() < MAX_MUX_SESSIONS || map.contains_key(&session_id),
        "VLESS mux session count exceeds {MAX_MUX_SESSIONS}"
    );
    map.insert(session_id, session);
    Ok(())
}

fn get_session(sessions: &Sessions, session_id: u16) -> Option<Arc<SessionEntry>> {
    sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&session_id)
        .cloned()
}

fn take_session(sessions: &Sessions, session_id: u16) -> Option<Arc<SessionEntry>> {
    sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&session_id)
}

fn take_session_if_generation_matches(
    sessions: &Sessions,
    session_id: u16,
    generation: u64,
) -> Option<Arc<SessionEntry>> {
    let mut sessions = sessions.lock().unwrap_or_else(|e| e.into_inner());
    let current = sessions.get(&session_id)?;
    if current.generation != generation {
        return None;
    }
    sessions.remove(&session_id)
}

fn next_session_generation() -> u64 {
    NEXT_SESSION_GENERATION.fetch_add(1, Ordering::Relaxed)
}

async fn read_u16<R>(reader: &mut R, context: &str) -> Result<u16>
where
    R: AsyncRead + Unpin,
{
    let mut bytes = [0u8; 2];
    reader
        .read_exact(&mut bytes)
        .await
        .with_context(|| context.to_string())?;
    Ok(u16::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests;
