use std::io::{self, IoSlice, Read as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Counts dropped UDP packets (bounded-queue overflow and the
/// like) and rate-limits the accompanying log line: the first
/// drop and every 1024th are reported, the rest are only
/// counted. A per-packet `debug!` on the drop path turns a
/// flood that is already saturating a queue into a second,
/// self-inflicted formatting/logging load exactly when the
/// node can least afford it.
#[derive(Debug, Default)]
pub(crate) struct DropCounter {
    dropped: AtomicU64,
}

impl DropCounter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Record one drop. Returns the running total when this
    /// drop should be logged, `None` when it should stay silent.
    pub(crate) fn record(&self) -> Option<u64> {
        let total = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
        (total == 1 || total.is_multiple_of(1024)).then_some(total)
    }
}

/// audit18 L25: uniform env boolean parsing -- case-insensitive
/// known spellings, unknown values warn and take the default
/// (a typo like "flase" used to silently keep a default-on
/// switch on, and "TRUE" silently failed to enable).
pub(crate) fn env_bool(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => default,
        // audit19 L12: non-Unicode used to silently take the
        // default; the operator believes the switch is set.
        Err(std::env::VarError::NotUnicode(value)) => {
            tracing::warn!(
                env = name,
                value = ?value.to_string_lossy().chars().take(64).collect::<String>(),
                default,
                "non-Unicode boolean env value; using default"
            );
            default
        }
        // Empty (systemd Environment=FOO= placeholder) is unset.
        Ok(value) if value.trim().is_empty() => default,
        Ok(value) => parse_env_bool(&value).unwrap_or_else(|| {
            tracing::warn!(
                env = name,
                value = ?value.chars().take(64).collect::<String>(),
                default,
                "unrecognized boolean env value; using default"
            );
            default
        }),
    }
}

pub(crate) fn parse_env_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Uniform random in `[0, bound)` via rejection sampling.
/// Plain `% bound` on a random word is biased toward low
/// residues — a fingerprintable skew in padding/table choices.
/// `bound` must be non-zero.
pub(crate) fn random_below(bound: u64) -> anyhow::Result<u64> {
    anyhow::ensure!(bound > 0, "random_below bound must be non-zero");
    // Accept only below the largest multiple of bound that
    // fits in 2^64; reject the biased tail.
    let rem = ((u64::MAX % bound) + 1) % bound;
    let limit = u64::MAX - rem;
    loop {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes)
            .map_err(|error| anyhow::anyhow!("generate randomness: {error}"))?;
        let value = u64::from_le_bytes(bytes);
        if value <= limit {
            return Ok(value % bound);
        }
    }
}

/// Reserve `len` bytes against a bounded UDP uplink queue's byte
/// budget. Packet-count caps alone do not bound memory: 256
/// queued 64 KiB datagrams pin 16 MiB per session. Returns
/// false (reserving nothing) when the budget would be exceeded;
/// the caller drops the packet, which is never billed because
/// recording happens in the queue worker's send path. Pair a
/// successful reserve with [`release_queued_bytes`] when the
/// packet leaves the queue (or fails to enter it).
pub(crate) fn try_reserve_queued_bytes(queued: &AtomicUsize, len: usize, cap: usize) -> bool {
    // CAS loop instead of fetch_add-then-rollback: the rollback
    // version transiently pushes the counter over cap, so a
    // concurrent reservation that would have fitted is falsely
    // refused. Here the counter never exceeds cap.
    let mut current = queued.load(Ordering::Relaxed);
    loop {
        let Some(next) = current.checked_add(len) else {
            return false;
        };
        if next > cap {
            return false;
        }
        match queued.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

pub(crate) fn release_queued_bytes(queued: &AtomicUsize, len: usize) {
    // Saturating release: a double-release bug must degrade to
    // "budget fully available", not wrap the counter to a huge
    // value that blocks the queue forever.
    let _ = queued.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_sub(len))
    });
}

/// A queued packet's reservation against two byte budgets at
/// once: its session's and a runtime-wide shared one. A
/// per-session cap alone does not bound memory when the session
/// table itself is large (1024 NAT sessions x 4 MiB = 4 GiB
/// theoretical), so every queued packet also reserves against
/// the shared budget. Reservation is all-or-nothing: if either
/// budget refuses, the other is rolled back and nothing is
/// held. The reservation travels inside the queued packet and
/// releases on drop, so every exit path — worker dequeue
/// (explicit [`release`](Self::release)), `try_send` failure
/// (the error hands the packet back and it is dropped), and a
/// panicking worker dropping its receiver with packets still
/// queued — returns both budgets exactly once. A packet that
/// never enters the queue is never billed: recording happens
/// in the worker's send path, after dequeue.
pub(crate) struct QueuedBytesReservation {
    session: Arc<AtomicUsize>,
    global: Arc<AtomicUsize>,
    len: usize,
    armed: bool,
}

impl QueuedBytesReservation {
    pub(crate) fn try_new(
        session: &Arc<AtomicUsize>,
        session_cap: usize,
        global: &Arc<AtomicUsize>,
        global_cap: usize,
        len: usize,
    ) -> Option<Self> {
        if !try_reserve_queued_bytes(session, len, session_cap) {
            return None;
        }
        if !try_reserve_queued_bytes(global, len, global_cap) {
            release_queued_bytes(session, len);
            return None;
        }
        Some(Self {
            session: session.clone(),
            global: global.clone(),
            len,
            armed: true,
        })
    }

    /// Release both budgets now (worker dequeue). Consuming, so
    /// the drop that follows cannot release a second time.
    pub(crate) fn release(mut self) {
        self.armed = false;
        release_queued_bytes(&self.session, self.len);
        release_queued_bytes(&self.global, self.len);
    }
}

impl Drop for QueuedBytesReservation {
    fn drop(&mut self) {
        if self.armed {
            release_queued_bytes(&self.session, self.len);
            release_queued_bytes(&self.global, self.len);
        }
    }
}

/// A bounded queue whose single worker task is restarted on
/// demand if it panicked. The Shadowsocks UDP NAT uplink
/// workers used to be fire-and-forget spawns: a panic left the
/// NAT entry in the table with a dead channel, and every later
/// packet for that session was silently dropped until the idle
/// reaper removed the entry — while uplink touches kept
/// refreshing it, so effectively forever. Here the sender and
/// the worker handle live behind one lock; asking for the
/// sender checks `is_finished` under that lock and, if the
/// worker died, spawns a fresh worker + channel and swaps the
/// sender atomically, so concurrent callers restart it exactly
/// once and the surrounding session state (socket, downlink,
/// session id) is untouched. Packets still queued in the dead
/// worker's channel are dropped with it; their
/// [`QueuedBytesReservation`]s release both budgets on drop,
/// and dropped UDP packets are never billed.
pub(crate) struct RestartableQueue<T> {
    sender: StdMutex<mpsc::Sender<T>>,
    worker: StdMutex<JoinHandle<()>>,
    capacity: usize,
    spawn: Arc<dyn Fn(mpsc::Receiver<T>) -> JoinHandle<()> + Send + Sync>,
}

impl<T> RestartableQueue<T> {
    pub(crate) fn new(
        capacity: usize,
        spawn: impl Fn(mpsc::Receiver<T>) -> JoinHandle<()> + Send + Sync + 'static,
    ) -> Self {
        // mpsc::channel(0) panics; a zero capacity is a caller
        // bug we absorb as the smallest usable queue instead of
        // crashing the packet path.
        let capacity = capacity.max(1);
        let spawn: Arc<dyn Fn(mpsc::Receiver<T>) -> JoinHandle<()> + Send + Sync> = Arc::new(spawn);
        let (sender, receiver) = mpsc::channel(capacity);
        let worker = spawn(receiver);
        Self {
            sender: StdMutex::new(sender),
            worker: StdMutex::new(worker),
            capacity,
            spawn,
        }
    }

    /// The current sender, restarting the worker first if it
    /// finished (panicked: the channel cannot close while this
    /// queue holds a sender). The check-and-swap holds the
    /// sender lock throughout, so racing callers see either the
    /// old finished worker (one of them restarts it) or the new
    /// live one — never two restarts. Restarting spawns a task,
    /// so call from within the Tokio runtime (the packet
    /// handlers that own these queues always do).
    pub(crate) fn sender(&self) -> mpsc::Sender<T> {
        let mut sender = self
            .sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut worker = self
            .worker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if worker.is_finished() {
            let (new_sender, receiver) = mpsc::channel(self.capacity);
            // The spawn closure is caller code; if it panics we
            // must not unwind while holding both locks (poisoning
            // them for every later caller). Catch, drop the
            // guards, then resume the panic with queue state
            // untouched so a later call can retry the restart.
            let spawn = self.spawn.clone();
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| spawn(receiver))) {
                Ok(new_worker) => {
                    *worker = new_worker;
                    *sender = new_sender;
                }
                Err(payload) => {
                    drop(worker);
                    drop(sender);
                    std::panic::resume_unwind(payload);
                }
            }
        }
        sender.clone()
    }

    #[cfg(test)]
    pub(crate) fn worker_is_finished(&self) -> bool {
        self.worker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_finished()
    }
}

/// Bound for every post-auth stream *preface* (request header /
/// target / first uni-stream command) as well as handshakes: a
/// peer that opens a stream and then dribbles or withholds the
/// preface must not pin a task indefinitely. The timeout covers
/// the preface only — established streams relay without it, so
/// legitimate long-lived streams are unaffected.
///
/// Stream-count budget: each QUIC listener caps concurrent
/// streams per connection explicitly in its transport config
/// (Hy2/TUIC/Hysteria/Naive 1024 bidi, uni 16-1024 per protocol;
/// Flux 4/4 — one channel stream per connection), and this
/// preface bound caps how long an unstarted stream can hold its
/// slot. A global cross-connection stream budget additionally
/// caps total concurrent server streams process-wide
/// (`admission::try_acquire_stream`, default 32768,
/// `AERION_MAX_STREAMS` to tune/disable); see admission.rs for
/// the covered entry points.
pub(crate) const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Bound for one DNS resolution (`lookup_host`). The system
/// resolver has no caller-visible deadline: a blackholed DNS
/// server otherwise pins the dial/handshake task (and any
/// admission permit it holds) for the resolver's own retry
/// schedule, which can be minutes. 10s matches the 5-15s range
/// the existing resolve paths use.
pub(crate) const DNS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// `lookup_host` with [`DNS_TIMEOUT`], collecting every answer.
/// Every DNS call site goes through here (or an equivalent
/// explicit timeout) so no entry point can hang on resolution.
pub(crate) async fn lookup_host_timeout(
    host: &str,
    port: u16,
) -> io::Result<Vec<std::net::SocketAddr>> {
    match tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host, port))).await {
        Ok(Ok(addrs)) => Ok(addrs.collect()),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("resolve {host}:{port} timed out"),
        )),
    }
}

/// Read exactly `len` bytes without pre-allocating `len` up front.
///
/// Frame-length fields are peer-controlled and, on the WebSocket /
/// gRPC transports, arrive before any user authentication: a peer
/// declaring a 16 MiB frame and then sending nothing must not pin
/// 16 MiB of zeroed heap per connection/stream. Allocation here
/// grows only as bytes actually arrive (initial reserve capped at
/// 64 KiB), so pinned memory stays proportional to bytes received.
pub(crate) async fn read_exact_incremental<R>(reader: &mut R, len: usize) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut out = Vec::with_capacity(len.min(64 * 1024));
    while out.len() < len {
        if out.capacity() == out.len() {
            // Grow only as bytes arrive, in bounded steps.
            out.reserve((len - out.len()).min(64 * 1024));
        }
        let remaining = len - out.len();
        let spare = out.spare_capacity_mut();
        let want = remaining.min(spare.len());
        let mut buf = ReadBuf::uninit(&mut spare[..want]);
        reader.read_buf(&mut buf).await?;
        let read = buf.filled().len();
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "frame payload truncated",
            ));
        }
        // SAFETY: read_buf initialized the first `read` spare
        // bytes; len only advances over those.
        unsafe { out.set_len(out.len() + read) };
    }
    Ok(out)
}

// Callers retain their writer lock for the whole frame and decide when to flush.
// Handles partial writes and writers whose default write_vectored is scalar.
pub(crate) async fn write_all_vectored<W: AsyncWrite + Unpin>(
    writer: &mut W,
    buffers: &mut [IoSlice<'_>],
) -> io::Result<()> {
    let mut remaining = buffers;
    while !remaining.is_empty() {
        // Empty payload/padding must not turn a valid empty frame into WriteZero.
        IoSlice::advance_slices(&mut remaining, 0);
        if remaining.is_empty() {
            break;
        }
        let written = writer.write_vectored(remaining).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        // Clamp a buggy writer over-reporting: advance_slices
        // panics when written exceeds the total slice length.
        let total: usize = remaining.iter().map(|slice| slice.len()).sum();
        IoSlice::advance_slices(&mut remaining, written.min(total));
    }
    Ok(())
}

pub(crate) async fn write_frame_parts<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &[u8],
    payload: &[u8],
) -> io::Result<()> {
    write_parts(writer, &[header, payload]).await
}

/// Write several parts as one frame: vectored when the writer
/// supports it (zero copy), otherwise coalesced into a single
/// buffer so record/mux writers do not encode each part as a
/// separate record.
pub(crate) async fn write_parts<W: AsyncWrite + Unpin>(
    writer: &mut W,
    parts: &[&[u8]],
) -> io::Result<()> {
    if writer.is_write_vectored() {
        let mut slices: Vec<IoSlice<'_>> = parts.iter().map(|part| IoSlice::new(part)).collect();
        write_all_vectored(writer, &mut slices).await
    } else {
        let total: usize = parts.iter().map(|part| part.len()).sum();
        let mut frame = Vec::with_capacity(total);
        for part in parts {
            frame.extend_from_slice(part);
        }
        writer.write_all(&frame).await
    }
}

/// Read an operator-supplied local file with a hard size cap,
/// refusing anything that is not a regular file.
///
/// The metadata check runs *before* `open`: opening a FIFO for
/// reading blocks until a writer appears, so a config path
/// pointing at a FIFO (typo, stale mount, hostile symlink swap)
/// would hang startup forever instead of failing. A symlink to
/// a regular file is fine (certbot-style layouts). On Unix the
/// open itself is also `O_NONBLOCK` and the opened handle is
/// re-checked, closing the swap-between-check-and-open race;
/// `O_NONBLOCK` is a no-op for regular files. The read is
/// capped at `max_bytes + 1` so a file that grows after the
/// metadata check still cannot exceed the budget.
pub(crate) fn read_regular_file_capped(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let max_bytes_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if metadata.len() > max_bytes_u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} is {} bytes, over the {max_bytes}-byte limit",
                path.display(),
                metadata.len()
            ),
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK: 0o4000 on Linux/Android, 0x0004 on
        // macOS/iOS/BSD. (libc is not a dependency on every
        // Unix target, hence the literal.)
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        options.custom_flags(nonblock);
    }
    let mut file = options.open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let mut bytes = Vec::with_capacity((opened.len() as usize).min(64 * 1024));
    file.by_ref()
        .take(max_bytes_u64.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} exceeds the {max_bytes}-byte limit", path.display()),
        ));
    }
    Ok(bytes)
}

/// UTF-8 variant of [`read_regular_file_capped`] for config and
/// rule-set text files.
pub(crate) fn read_regular_file_to_string_capped(
    path: &Path,
    max_bytes: usize,
) -> io::Result<String> {
    let bytes = read_regular_file_capped(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not valid UTF-8: {error}", path.display()),
        )
    })
}

#[cfg(test)]
mod tests;
