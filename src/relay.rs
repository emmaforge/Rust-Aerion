use crate::core::CoreSession;
use anyhow::{Context, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;

/// Idle bound for the surviving direction after the peer direction
/// EOFs (half-close drain). Progress resets it; a direction that
/// makes no progress for this long after its peer finished is
/// torn down instead of pinning the relay (and its session)
/// forever. Established bidirectional idle is unaffected: the
/// bound only arms once one side has finished.
pub(crate) const HALF_CLOSE_DRAIN_IDLE: Duration = Duration::from_secs(120);

/// Half-close draining is the default since the 2026-12-27 audit
/// fix round (KK's call: correctness over the old first-finisher
/// house rule in AGENTS.md, which truncated the surviving
/// direction on any FIN). `AERION_RELAY_HALF_CLOSE=0` restores
/// first-finisher behaviour as an operational escape hatch on
/// every relay path (generic, splice, and the Sudoku/mux
/// half-closed entry point). The env var is read once, on first
/// use, and cached for the process lifetime: per-connection
/// reads cost a syscall each and made hot env edits apply
/// inconsistently across connections.
pub(crate) fn half_close_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    // audit20 L09: env_bool warns on non-Unicode and truncates
    // unknown values (var().ok() silently defaulted).
    *ENABLED.get_or_init(|| crate::io_util::env_bool("AERION_RELAY_HALF_CLOSE", true))
}

#[cfg(test)]
fn parse_half_close_env(value: Option<&str>) -> bool {
    // audit18 L25: unknown spellings warn + default on.
    match value {
        None => true,
        // audit19 L12: empty placeholder is unset.
        Some(value) if value.trim().is_empty() => true,
        Some(value) => crate::io_util::parse_env_bool(value).unwrap_or_else(|| {
            tracing::warn!(
                value = ?value.chars().take(64).collect::<String>(),
                "unrecognized AERION_RELAY_HALF_CLOSE value; using default (on)"
            );
            true
        }),
    }
}

/// Cross-linked EOF signal between the two relay directions: a
/// pump that EOFs marks its gate, which arms the drain-idle bound
/// in the sibling pump.
#[derive(Default)]
pub(crate) struct DrainGate {
    peer_done: AtomicBool,
    notify: Notify,
}

impl DrainGate {
    pub(crate) fn pair() -> (Arc<Self>, Arc<Self>) {
        (Arc::new(Self::default()), Arc::new(Self::default()))
    }

    pub(crate) fn mark_done(&self) {
        self.peer_done.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub(crate) fn peer_done(&self) -> bool {
        self.peer_done.load(Ordering::SeqCst)
    }

    /// Run `future` unbounded while the peer direction is alive;
    /// once the peer has finished, bound it by the drain idle
    /// timeout. The future is pinned and reused across the
    /// peer-done wakeup, so cancelling the wait never drops the
    /// operation itself (only the final timeout does, which is
    /// the teardown we want).
    pub(crate) async fn gated<F, T>(&self, future: F) -> Result<T>
    where
        F: std::future::Future<Output = Result<T>>,
    {
        self.gated_with(HALF_CLOSE_DRAIN_IDLE, future).await
    }

    pub(crate) async fn gated_with<F, T>(&self, idle: Duration, future: F) -> Result<T>
    where
        F: std::future::Future<Output = Result<T>>,
    {
        tokio::pin!(future);
        if !self.peer_done() {
            // Register for the wakeup before polling the future so
            // a peer EOF racing the check cannot be missed.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.peer_done() {
                tokio::select! {
                    result = &mut future => return result,
                    _ = &mut notified => {}
                }
            }
        }
        tokio::time::timeout(idle, &mut future)
            .await
            .map_err(|_| anyhow::anyhow!("half-close drain idle timeout"))?
    }
}

/// Relay buffers start small and grow only when a direction actually
/// fills them: most connections are idle or trickling, so a fixed
/// large buffer per direction wastes memory at scale. Bulk transfers
/// grow (8 -> 16 -> 32 -> 64 -> 128 KiB) only after repeated full
/// reads. The 128 KiB ceiling quarters the per-chunk cost
/// (read + accounting + write + flush) versus the old 32 KiB cap,
/// which plain (unframed, unencrypted) VLESS exposes directly:
/// at ~5.9 Gbps a 32 KiB chunk means ~22k chunks/s per relay leg.
/// Returned buffers are pooled to avoid alloc/free churn
/// fragmenting the allocator arenas; the pool cap shrinks with the
/// larger ceiling so retained pool memory stays <= 2 MiB.
const RELAY_BUFFER_INITIAL: usize = 8 * 1024;
const RELAY_BUFFER_MAX: usize = 128 * 1024;
const RELAY_BUFFER_POOL_CAP: usize = 16;

static RELAY_BUFFER_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

pub(crate) struct RelayBuffer(Vec<u8>);

impl RelayBuffer {
    fn acquire() -> Self {
        Self::acquire_sized(RELAY_BUFFER_INITIAL)
    }

    /// Pooled fixed-size buffer for protocol pumps whose chunk size
    /// is part of their framing behaviour (VMess/Vision): same
    /// alloc/free churn saving as the relay, without the adaptive
    /// resize changing frame sizes.
    pub(crate) fn acquire_sized(size: usize) -> Self {
        let pooled = RELAY_BUFFER_POOL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop();
        match pooled {
            Some(mut buffer) => {
                buffer.resize(size, 0);
                Self(buffer)
            }
            None => Self(vec![0u8; size]),
        }
    }

    /// Take the allocation out as a Vec of `len` bytes (for
    /// read-into-owned APIs); the buffer does not return to the
    /// pool in this case.
    pub(crate) fn into_vec(self, len: usize) -> Vec<u8> {
        let mut buffer = std::mem::ManuallyDrop::new(self);
        let mut vec = std::mem::take(&mut buffer.0);
        vec.truncate(len);
        vec
    }

    /// Grow after a completely full read; no-op at max size.
    fn grow_if_full(&mut self, read: usize) {
        if read == self.0.len() && self.0.len() < RELAY_BUFFER_MAX {
            let next = (self.0.len() * 2).min(RELAY_BUFFER_MAX);
            self.0.resize(next, 0);
        }
    }
}

impl std::ops::Deref for RelayBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::DerefMut for RelayBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for RelayBuffer {
    fn drop(&mut self) {
        // Scrub plaintext before pooling: a later whole-buffer
        // sender must never leak a previous connection's bytes.
        self.0.fill(0);
        let buffer = std::mem::take(&mut self.0);
        if buffer.capacity() > RELAY_BUFFER_MAX {
            return;
        }
        let mut pool = RELAY_BUFFER_POOL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pool.len() < RELAY_BUFFER_POOL_CAP {
            pool.push(buffer);
        }
    }
}

/// Pooled 64 KiB-class UDP receive scratch. A UDP session that
/// parks in `recv_from` necessarily holds one buffer, but it
/// should not *own* a fresh zero-filled allocation for its whole
/// life, and thousands of sessions ending together should not
/// dump thousands of 64 KiB blocks into the allocator arenas at
/// once (fragmentation / RSS retention, the jemalloc/mimalloc
/// arena problem in miniature). Buffers are borrowed from a
/// capped pool and returned on drop; the pool retains at most
/// `UDP_BUFFER_POOL_CAP` blocks (2 MiB) however many sessions
/// churn through it.
const UDP_BUFFER_POOL_CAP: usize = 32;
const UDP_BUFFER_MAX_CAPACITY: usize = 128 * 1024;

static UDP_BUFFER_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

pub(crate) struct UdpBuffer(Vec<u8>);

impl UdpBuffer {
    pub(crate) fn acquire(size: usize) -> Self {
        let pooled = UDP_BUFFER_POOL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop();
        match pooled {
            Some(mut buffer) => {
                buffer.resize(size, 0);
                Self(buffer)
            }
            None => Self(vec![0u8; size]),
        }
    }
}

impl std::ops::Deref for UdpBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::DerefMut for UdpBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for UdpBuffer {
    fn drop(&mut self) {
        self.0.fill(0);
        let buffer = std::mem::take(&mut self.0);
        if buffer.capacity() > UDP_BUFFER_MAX_CAPACITY {
            return;
        }
        let mut pool = UDP_BUFFER_POOL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pool.len() < UDP_BUFFER_POOL_CAP {
            pool.push(buffer);
        }
    }
}

pub async fn relay_bidirectional_counted<A, B>(
    left: &mut A,
    right: &mut B,
    session: CoreSession,
    label: &str,
) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (left_reader, left_writer) = tokio::io::split(left);
    let (right_reader, right_writer) = tokio::io::split(right);
    relay_split_counted(
        left_reader,
        left_writer,
        right_reader,
        right_writer,
        session,
        label,
    )
    .await
}

pub async fn relay_split_counted<LR, LW, RR, RW>(
    left_reader: LR,
    left_writer: LW,
    right_reader: RR,
    right_writer: RW,
    session: CoreSession,
    label: &str,
) -> Result<()>
where
    LR: AsyncRead + Unpin,
    LW: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    RW: AsyncWrite + Unpin,
{
    relay_split_with_close_mode(
        left_reader,
        left_writer,
        right_reader,
        right_writer,
        session,
        label,
        half_close_enabled(),
    )
    .await
}

// Sudoku's record and mux transports expose directional FIN. Drain the other
// direction after FIN, while retaining cancellation, limits and accounting.
// The half-close escape hatch applies here too: with
// `AERION_RELAY_HALF_CLOSE=0` this falls back to first-finisher
// like every other relay path.
pub(crate) async fn relay_bidirectional_half_closed_counted<A, B>(
    left: &mut A,
    right: &mut B,
    session: CoreSession,
    label: &str,
) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (left_reader, left_writer) = tokio::io::split(left);
    let (right_reader, right_writer) = tokio::io::split(right);
    relay_split_with_close_mode(
        left_reader,
        left_writer,
        right_reader,
        right_writer,
        session,
        label,
        half_close_enabled(),
    )
    .await
}

async fn relay_split_with_close_mode<LR, LW, RR, RW>(
    mut left_reader: LR,
    mut left_writer: LW,
    mut right_reader: RR,
    mut right_writer: RW,
    session: CoreSession,
    label: &str,
    half_close: bool,
) -> Result<()>
where
    LR: AsyncRead + Unpin,
    LW: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    RW: AsyncWrite + Unpin,
{
    let uplink_session = session.clone();
    // Each pump watches the sibling's gate: EOF in one direction
    // shuts down that direction's writer and arms the drain-idle
    // bound in the other, so a FIN never truncates data still in
    // flight the other way, yet a stalled survivor cannot pin
    // the relay forever.
    let (uplink_gate, downlink_gate) = DrainGate::pair();
    let uplink = pump(
        &mut left_reader,
        &mut right_writer,
        &uplink_session,
        true,
        label,
        half_close,
        &uplink_gate,
        &downlink_gate,
    );
    let downlink = pump(
        &mut right_reader,
        &mut left_writer,
        &session,
        false,
        label,
        half_close,
        &downlink_gate,
        &uplink_gate,
    );
    let forwarding = async {
        if half_close {
            // Both directions run to their own EOF; the first
            // error tears the relay down (dropping the sibling).
            tokio::pin!(uplink);
            tokio::pin!(downlink);
            let mut uplink_done = false;
            let mut downlink_done = false;
            loop {
                tokio::select! {
                    result = &mut uplink, if !uplink_done => {
                        result?;
                        uplink_done = true;
                    }
                    result = &mut downlink, if !downlink_done => {
                        result?;
                        downlink_done = true;
                    }
                }
                if uplink_done && downlink_done {
                    return Ok::<(), anyhow::Error>(());
                }
            }
        } else {
            tokio::select! {
                result = uplink => result,
                result = downlink => result,
            }
        }
    };
    let result = tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = forwarding => result,
    };
    let reset = result
        .as_ref()
        .is_err_and(crate::socket_protect::is_connection_reset_error);
    if !reset {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let _ = tokio::join!(right_writer.shutdown(), left_writer.shutdown());
        })
        .await;
    }
    result
}

/// One relay direction. After a completely full chunk the flush is
/// deferred and raced against the next read (biased to the read):
/// in bulk flow the next read is already ready, so the flush poll
/// is skipped entirely; the moment the read would block, the flush
/// runs, so an exact-full interactive request can never sit in a
/// buffered writer. Partial chunks flush immediately, as does any
/// chunk for a rate-limited session (deferred bytes must not wait
/// behind the next chunk's token wait). Cancelling a pending flush
/// when a read wins is safe for AsyncWrite implementations: their
/// buffered state stays consistent and the next flush resumes it.
#[allow(clippy::too_many_arguments)]
async fn pump<R, W>(
    reader: &mut R,
    writer: &mut W,
    session: &CoreSession,
    upload: bool,
    label: &str,
    half_close: bool,
    gate: &DrainGate,
    peer_gate: &DrainGate,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let direction = if upload { "uplink" } else { "downlink" };
    let mut buffer = RelayBuffer::acquire();
    let mut pending_flush = false;
    // Bound deferred flushing: a writer whose write() only
    // buffers internally (returning Ok without kernel
    // backpressure) could otherwise accumulate unboundedly
    // while reads keep winning the biased race. Force a flush
    // after this many consecutive full chunks (<= 1 MiB).
    let mut deferred_chunks = 0usize;
    const MAX_DEFERRED_FLUSH_CHUNKS: usize = 8;
    loop {
        // Once the peer direction has EOFed, reads (and writes
        // below) are drain-idle bounded; before that the relay
        // may idle indefinitely like a plain TCP connection.
        let read = if pending_flush {
            let read_or_flush = async {
                tokio::select! {
                    biased;
                    read = reader.read(&mut buffer.0) => {
                        Ok::<Option<usize>, anyhow::Error>(Some(
                            read.with_context(|| format!("read {label} {direction}"))?,
                        ))
                    }
                    flushed = writer.flush() => {
                        flushed.with_context(|| format!("flush {label} {direction}"))?;
                        Ok(None)
                    }
                }
            };
            match gate.gated(read_or_flush).await? {
                Some(read) => read,
                None => {
                    pending_flush = false;
                    deferred_chunks = 0;
                    continue;
                }
            }
        } else {
            gate.gated(async {
                reader
                    .read(&mut buffer.0)
                    .await
                    .with_context(|| format!("read {label} {direction}"))
            })
            .await?
        };
        if read == 0 {
            if pending_flush {
                // Bounded like the shutdown below: a buffered
                // writer flushing to a dead peer must not pin
                // this pump (and the relay/session) forever.
                // The chunk was already billed when written;
                // a flush timeout surfaces as an error exactly
                // like a flush failure always has.
                flush_eof(writer, label, direction, EOF_FLUSH_TIMEOUT).await?;
            }
            if half_close {
                // Propagate FIN to the peer writer; the sibling
                // direction keeps draining (idle-bounded).
                let _ = tokio::time::timeout(Duration::from_secs(5), writer.shutdown()).await;
                peer_gate.mark_done();
            }
            return Ok(());
        }
        // The record (rate-limit wait) is drain-gated like the
        // read/write/flush around it: after the peer direction
        // EOFs, a low-limit chunk whose limiter wait exceeds
        // the drain-idle bound tears the relay down instead of
        // pinning it far past the bound. Cancelling the record
        // future mid-wait refunds the limiter reservation and
        // the chunk is neither forwarded nor billed (quota
        // reservation happens synchronously after the wait, so
        // there is no billed-but-undelivered window).
        gate.gated(async {
            if upload {
                session.record_upload(read).await
            } else {
                session.record_download(read).await
            }
        })
        .await?;
        // Segmented gating: each partial write gets a fresh
        // drain-idle bound, so a slow peer that keeps accepting
        // bytes is never killed for exceeding the bound over
        // the whole chunk; only a segment that stalls for the
        // full bound after the peer direction EOFed is.
        write_counted_gated(writer, &buffer.0[..read], session, upload, gate)
            .await
            .with_context(|| format!("write {label} {direction}"))?;
        // Flush-failure billing semantics (accepted, exact):
        // once `write_counted` succeeds the chunk is billed in
        // full, even if the following flush fails or is still
        // pending when the sibling direction ends. The bytes
        // were handed to the writer; a buffered writer may have
        // delivered some or all of them before erroring, and
        // that split is not measurable from here. Refunding on
        // flush failure would let delivered bytes go unbilled,
        // so the bounded over-bill is at most the one chunk
        // sitting in the writer's buffer at failure time.
        deferred_chunks += 1;
        pending_flush = read == buffer.0.len()
            && !session.rate_limited(upload)
            && deferred_chunks < MAX_DEFERRED_FLUSH_CHUNKS;
        if !pending_flush {
            gate.gated(async {
                writer
                    .flush()
                    .await
                    .with_context(|| format!("flush {label} {direction}"))
            })
            .await?;
            deferred_chunks = 0;
        }
        buffer.grow_if_full(read);
    }
}

/// Bound for flushing a pending buffered chunk after EOF,
/// matching the writer-shutdown bound in the relay teardown.
const EOF_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

async fn flush_eof<W>(writer: &mut W, label: &str, direction: &str, timeout: Duration) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    tokio::time::timeout(timeout, writer.flush())
        .await
        .map_err(|_| anyhow::anyhow!("flush {label} {direction} timed out"))?
        .with_context(|| format!("flush {label} {direction}"))
}

/// Write all bytes, refunding the unwritten remainder on failure
/// so billing counts delivered payload exactly. The chunk was
/// recorded before writing (limiter/quota gate); a failed or
/// partial write must not bill bytes the peer never received.
/// Cancellation-safe: if the future is dropped mid-write (sibling
/// direction finished, session cancelled), the guard refunds
/// exactly the bytes not yet handed to the writer.
pub(crate) async fn write_counted<W>(
    writer: &mut W,
    buffer: &[u8],
    session: &CoreSession,
    upload: bool,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_counted_inner(writer, buffer, session, upload, None).await
}

/// `write_counted` with the drain gate applied per write
/// segment: once the peer direction has EOFed, each individual
/// `write` must complete within the drain-idle bound, and every
/// accepted segment resets that bound. A slow-but-progressing
/// peer therefore survives arbitrarily long chunks, while a
/// stalled segment still tears the relay down. Refund semantics
/// are identical to `write_counted`, including on gate timeout.
pub(crate) async fn write_counted_gated<W>(
    writer: &mut W,
    buffer: &[u8],
    session: &CoreSession,
    upload: bool,
    gate: &DrainGate,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_counted_inner(
        writer,
        buffer,
        session,
        upload,
        Some((gate, HALF_CLOSE_DRAIN_IDLE)),
    )
    .await
}

async fn write_counted_inner<W>(
    writer: &mut W,
    buffer: &[u8],
    session: &CoreSession,
    upload: bool,
    gate: Option<(&DrainGate, Duration)>,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    struct RefundGuard<'a> {
        session: &'a CoreSession,
        upload: bool,
        remaining: usize,
    }
    impl Drop for RefundGuard<'_> {
        fn drop(&mut self) {
            if self.remaining > 0 {
                refund(self.session, self.upload, self.remaining);
            }
        }
    }
    let mut guard = RefundGuard {
        session,
        upload,
        remaining: buffer.len(),
    };
    let mut written = 0;
    while written < buffer.len() {
        let segment = match gate {
            Some((gate, idle)) => {
                gate.gated_with(idle, async {
                    writer
                        .write(&buffer[written..])
                        .await
                        .map_err(anyhow::Error::from)
                })
                .await
            }
            None => writer.write(&buffer[written..]).await.map_err(Into::into),
        };
        match segment {
            Ok(0) => anyhow::bail!("write returned zero"),
            Ok(n) => {
                // Clamp a buggy writer reporting more than it was
                // given: the refund guard must never underflow.
                written += n.min(buffer.len() - written);
                guard.remaining = buffer.len() - written;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Write one framed packet whose billed payload is the last
/// `billed` bytes of `frame` (the rest is header/trailer
/// overhead), refunding exactly the billed payload that never
/// reached the writer. A partial write that delivered part of
/// the payload keeps that part billed — the old per-protocol
/// shape refunded the whole packet on any error, under-billing
/// every partially-written UDP-over-stream packet. Same
/// cancellation contract as `write_counted`: dropping the
/// future mid-write refunds the undelivered remainder.
/// Flush is the caller's concern and, per the relay flush
/// semantics, a flush failure after a successful write does
/// not refund (the split is unmeasurable).
pub(crate) async fn write_frame_counted<W>(
    writer: &mut W,
    frame: &[u8],
    billed: usize,
    session: &CoreSession,
    upload: bool,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let billed = billed.min(frame.len());
    let header = frame.len() - billed;
    struct RefundGuard<'a> {
        session: &'a CoreSession,
        upload: bool,
        billed: usize,
        delivered: usize,
    }
    impl Drop for RefundGuard<'_> {
        fn drop(&mut self) {
            let amount = self.billed - self.delivered;
            if amount > 0 {
                refund(self.session, self.upload, amount);
            }
        }
    }
    let mut guard = RefundGuard {
        session,
        upload,
        billed,
        delivered: 0,
    };
    let mut written = 0usize;
    while written < frame.len() {
        match writer.write(&frame[written..]).await {
            Ok(0) => anyhow::bail!("write returned zero"),
            Ok(n) => {
                written += n.min(frame.len() - written);
                guard.delivered = written.saturating_sub(header).min(billed);
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn refund(session: &CoreSession, upload: bool, bytes: usize) {
    if upload {
        session.unrecord_upload(bytes);
    } else {
        session.unrecord_download(bytes);
    }
}

/// Relay two raw TCP streams. On Linux this splices socket -> pipe
/// -> socket in the kernel: plain (unframed, unencrypted) payload
/// never copies through user space, which profiling showed is
/// essentially all of the plain-VLESS CPU cost (utime ~0, the rest
/// kernel copy/TCP work) and the whole gap to splice-based cores.
/// Accounting semantics match the generic pump exactly, with the
/// record point moved to the only place it can be exact here:
/// bytes are spliced into the pipe (not yet delivered), recorded
/// (limiter/quota gate), then spliced out; a record failure drops
/// the pipe chunk undelivered and unbilled, and a write failure or
/// cancellation refunds the recorded-but-undelivered remainder.
/// Anywhere splice is unavailable (non-Linux, pipe creation
/// failure) this falls back to the generic counted relay.
pub async fn relay_tcp_counted(
    mut left: tokio::net::TcpStream,
    mut right: tokio::net::TcpStream,
    session: CoreSession,
    label: &str,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        if let Some((up_pipe, down_pipe)) = splice::Pipe::pair() {
            // The half-close escape hatch covers the splice
            // path too, not just the generic relay.
            return splice::relay(
                left,
                right,
                up_pipe,
                down_pipe,
                session,
                label,
                half_close_enabled(),
            )
            .await;
        }
    }
    relay_bidirectional_counted(&mut left, &mut right, session, label).await
}

#[cfg(target_os = "linux")]
mod splice {
    use super::{CoreSession, DrainGate, Result, refund};
    use anyhow::Context;
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::sync::Arc;
    use tokio::io::Interest;
    use tokio::net::TcpStream;

    /// Pipe capacity target per direction. Bounds in-flight bytes
    /// (pipe pages allocate only as filled), the rate-limiter
    /// burst granularity, and how much one chunk can overshoot a
    /// just-lowered quota check. The kernel may grant less
    /// (`fs.pipe-max-size`); the granted size is what we use.
    const SPLICE_CHUNK: usize = 512 * 1024;

    pub(super) struct Pipe {
        read: OwnedFd,
        write: OwnedFd,
        capacity: usize,
    }

    impl Pipe {
        fn new() -> Option<Self> {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: fds is a valid 2-element array; on success
            // both entries are fresh owned descriptors.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
                return None;
            }
            // SAFETY: pipe2 succeeded, so both fds are owned by us.
            let read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            // Best effort: a smaller granted pipe still works, it
            // just splices in smaller chunks.
            // SAFETY: write is a valid pipe fd; F_SETPIPE_SZ takes
            // the requested size by value.
            let granted = unsafe {
                libc::fcntl(
                    write.as_raw_fd(),
                    libc::F_SETPIPE_SZ,
                    SPLICE_CHUNK as libc::c_int,
                )
            };
            let capacity = if granted > 0 {
                granted as usize
            } else {
                // SAFETY: write is a valid pipe fd.
                let current = unsafe { libc::fcntl(write.as_raw_fd(), libc::F_GETPIPE_SZ) };
                if current > 0 {
                    current as usize
                } else {
                    64 * 1024
                }
            };
            Some(Self {
                read,
                write,
                capacity,
            })
        }

        pub(super) fn pair() -> Option<(Self, Self)> {
            Some((Self::new()?, Self::new()?))
        }
    }

    fn splice_once(fd_in: libc::c_int, fd_out: libc::c_int, len: usize) -> std::io::Result<usize> {
        loop {
            // SAFETY: both fds are valid and owned by the caller
            // for the duration of the call; null offsets are the
            // required form for socket/pipe splice.
            let moved = unsafe {
                libc::splice(
                    fd_in,
                    std::ptr::null_mut(),
                    fd_out,
                    std::ptr::null_mut(),
                    len,
                    (libc::SPLICE_F_NONBLOCK | libc::SPLICE_F_MOVE) as libc::c_uint,
                )
            };
            if moved >= 0 {
                return Ok(moved as usize);
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    pub(super) async fn relay(
        left: TcpStream,
        right: TcpStream,
        up_pipe: Pipe,
        down_pipe: Pipe,
        session: CoreSession,
        label: &str,
        half_close: bool,
    ) -> Result<()> {
        let left = Arc::new(left);
        let right = Arc::new(right);
        let uplink_session = session.clone();
        let (up_gate, down_gate) = DrainGate::pair();
        let uplink = pump(
            left.clone(),
            right.clone(),
            up_pipe,
            &uplink_session,
            true,
            label,
            up_gate.clone(),
            down_gate.clone(),
        );
        let downlink = pump(
            right.clone(),
            left.clone(),
            down_pipe,
            &session,
            false,
            label,
            down_gate,
            up_gate,
        );
        // Half-close draining, matching the generic relay: each
        // pump shuts down its writer on EOF and the sibling
        // direction keeps draining until its own EOF, so a FIN
        // in one direction never truncates the response still
        // in flight in the other. With the escape hatch off
        // (`AERION_RELAY_HALF_CLOSE=0`) the first direction to
        // finish ends the relay and drops the sibling; the
        // dropped pump's refund guard returns any recorded
        // bytes still sitting in its pipe, exactly as on
        // cancellation.
        let forwarding = async {
            if half_close {
                tokio::try_join!(uplink, downlink).map(|_| ())
            } else {
                tokio::select! {
                    result = uplink => result,
                    result = downlink => result,
                }
            }
        };
        let result = tokio::select! {
            _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
            result = forwarding => result,
        };
        let reset = result
            .as_ref()
            .is_err_and(crate::socket_protect::is_connection_reset_error);
        if !reset {
            // Write-side FIN on both sockets, mirroring the
            // generic relay's writer shutdown.
            // SAFETY: both fds are valid sockets owned by the Arcs.
            unsafe {
                libc::shutdown(right.as_fd().as_raw_fd(), libc::SHUT_WR);
                libc::shutdown(left.as_fd().as_raw_fd(), libc::SHUT_WR);
            }
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn pump(
        reader: Arc<TcpStream>,
        writer: Arc<TcpStream>,
        pipe: Pipe,
        session: &CoreSession,
        upload: bool,
        label: &str,
        gate: Arc<DrainGate>,
        peer_gate: Arc<DrainGate>,
    ) -> Result<()> {
        let direction = if upload { "uplink" } else { "downlink" };
        // Recorded bytes still sitting in the pipe: refunded on
        // any exit that leaves them undelivered (write failure,
        // sibling direction finishing, session cancellation).
        struct RefundGuard<'a> {
            session: &'a CoreSession,
            upload: bool,
            remaining: usize,
        }
        impl Drop for RefundGuard<'_> {
            fn drop(&mut self) {
                if self.remaining > 0 {
                    refund(self.session, self.upload, self.remaining);
                }
            }
        }
        let mut guard = RefundGuard {
            session,
            upload,
            remaining: 0,
        };
        loop {
            // A rate-limited chunk waits in the pipe while the
            // limiter paces it; cap that hold at the generic
            // relay's chunk size so limiter waits cannot pin
            // 512 KiB of pipe pages per direction. Re-evaluated
            // per chunk (one atomic load) so a limit imposed or
            // cancelled mid-session takes effect immediately.
            let chunk_cap = if session.rate_limited(upload) {
                128 * 1024
            } else {
                pipe.capacity
            };
            peer_gate
                .gated(async {
                    reader
                        .readable()
                        .await
                        .with_context(|| format!("read {label} {direction}"))
                })
                .await?;
            let read_fd = reader.as_fd().as_raw_fd();
            let pipe_write = pipe.write.as_raw_fd();
            let moved = match reader.try_io(Interest::READABLE, || {
                splice_once(read_fd, pipe_write, chunk_cap)
            }) {
                Ok(moved) => moved,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(error) => {
                    return Err(error).with_context(|| format!("read {label} {direction}"));
                }
            };
            if moved == 0 {
                // Propagate FIN to the peer; the sibling pump
                // keeps draining the reverse direction.
                // SAFETY: writer fd is a valid socket owned by
                // the Arc for the duration of the call.
                unsafe {
                    libc::shutdown(writer.as_fd().as_raw_fd(), libc::SHUT_WR);
                }
                gate.mark_done();
                return Ok(());
            }
            // Gate before delivery, exactly like the generic pump
            // records before writing. On failure the chunk stays
            // in the pipe and is dropped with it: not delivered,
            // not billed.
            peer_gate
                .gated(async {
                    if upload {
                        session.record_upload(moved).await
                    } else {
                        session.record_download(moved).await
                    }
                })
                .await?;
            guard.remaining = moved;
            while guard.remaining > 0 {
                peer_gate
                    .gated(async {
                        writer
                            .writable()
                            .await
                            .with_context(|| format!("write {label} {direction}"))
                    })
                    .await?;
                let pipe_read = pipe.read.as_raw_fd();
                let write_fd = writer.as_fd().as_raw_fd();
                let remaining = guard.remaining;
                match writer.try_io(Interest::WRITABLE, || {
                    splice_once(pipe_read, write_fd, remaining)
                }) {
                    Ok(0) => anyhow::bail!("write {label} {direction} returned zero"),
                    Ok(written) => guard.remaining -= written,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(error) => {
                        return Err(error).with_context(|| format!("write {label} {direction}"));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
