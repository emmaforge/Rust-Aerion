//! Sing-box / mihomo multiplex layer ("sing-mux"), server and
//! client (session pool with smux/yamux/h2mux).
//!
//! Wire summary (from the sing-mux protocol as implemented by sing-box
//! and mihomo, which share the `sing-mux` library):
//!
//! * The client opens an ordinary TCP connection through the proxy
//!   protocol (VLESS/VMess/Trojan/...) to the magic destination
//!   `sp.mux.sing-box.arpa:444`. Authentication therefore happens in
//!   the carrying protocol, exactly once, before any mux frame; the
//!   per-stream destinations inside are then subject to the same
//!   routing/private-IP rules as a normal connection.
//! * First bytes are a session preface: `version(1) protocol(1)` and,
//!   for version 1, `padding(1)` plus, when padding is on, a
//!   `u16be` length and that many skipped bytes. Protocol is
//!   0=smux, 1=yamux, 2=h2mux; the server auto-negotiates, matching
//!   sing-box inbound behaviour (the panel's protocol/max_connections/
//!   min_streams/max_streams fields are client-side tuning only).
//! * With padding, the first 16 writes in each direction are framed
//!   as `u16be data_len, u16be pad_len, data, pad`.
//! * smux frames: `ver(1) cmd(1) len(u16le) sid(u32le) payload`;
//!   cmd 0=SYN 1=FIN 2=PSH 3=NOP and, in version 2, 4=UPD carrying
//!   `consumed(u32le) window(u32le)`. Version 1 has no flow control.
//! * yamux frames: `ver(1)=0 type(1) flags(u16be) sid(u32be)
//!   len(u32be)`; type 0=data 1=window-update 2=ping 3=goaway,
//!   flags SYN=1 ACK=2 FIN=4 RST=8, initial window 256 KiB.
//! * h2mux is plain HTTP/2 prior-knowledge; each stream is a
//!   CONNECT request.
//! * Every stream starts with `flags(u16be)` (1=UDP, 2=per-packet
//!   address) and a SOCKS-style destination, and the server answers
//!   one status byte (0=ok, 1=error + uvarint length + message)
//!   before payload. UDP payloads are `u16be`-length-prefixed, with a
//!   SOCKS address per packet when flag 2 is set.
//! * A TCP stream to `_BrutalBwExchange` is the TCP-Brutal bandwidth
//!   exchange. Brutal needs the Linux kernel module and a setsockopt
//!   on the raw TCP socket, which this layer cannot reach through
//!   TLS/transports, so it is answered with an explicit error (the
//!   same answer a sing-box server without brutal enabled gives) and
//!   RsNode rejects brutal-enabled panel config at apply time.

use crate::core::CoreSession;
use crate::protocol::{ProxyTarget, target_name};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc};

pub const MUX_DESTINATION: &str = "sp.mux.sing-box.arpa";
pub const MUX_PORT: u16 = 444;
const BRUTAL_EXCHANGE_DOMAIN: &str = "_BrutalBwExchange";

const PROTO_SMUX: u8 = 0;
const PROTO_YAMUX: u8 = 1;
const PROTO_H2MUX: u8 = 2;

const MAX_STREAMS: usize = 256;

/// audit18 L30: global stream-budget refusal warn at most
/// 1/s process-wide (frame-rate Open flood otherwise floods
/// the log exactly when it needs to stay readable).
fn budget_warn_allowed() -> bool {
    // audit19 L17: monotonic gate (wall-clock CAS was
    // suppressed for the whole rollback window).
    static GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
    GATE.allow(Duration::from_secs(1))
}
const MAX_QUEUED_BYTES: usize = 4 * 1024 * 1024;
const CONTROL_QUEUE_FRAMES: usize = 256;
const DATA_CHUNK: usize = 16 * 1024;
const YAMUX_INITIAL_WINDOW: i64 = 256 * 1024;
const YAMUX_MAX_FRAME: u32 = 1024 * 1024;
const SMUX_V2_WINDOW: u32 = 64 * 1024;
const SMUX_V2_INITIAL_PEER_WINDOW: u32 = 256 * 1024;
const MAX_PEER_WINDOW: i64 = 64 * 1024 * 1024;
const PREFACE_TIMEOUT: Duration = Duration::from_secs(10);
/// A frame whose header arrived must complete its payload
/// within this bound (same口径 as Sudoku mux): a peer that
/// stalls mid-frame otherwise pins the whole session reader,
/// every substream behind it, and the admission/stream
/// permits until it disconnects on its own.
const FRAME_COMPLETION_TIMEOUT: Duration = Duration::from_secs(30);
const STREAM_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
/// A mux session with zero live streams idle this long is
/// reaped (server admission permit / client pool connection),
/// matching the AnyTLS server idle floor. Sessions with live
/// streams are never reaped by this.
const MUX_ZERO_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

fn monotonic_secs() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_secs()
}
/// Bound on the decoded h2mux header list a peer may send us,
/// server and client side alike (the `h2` default is 16 MiB).
/// h2mux streams are bare CONNECT requests / 200 responses;
/// 1 MiB matches the other h2 servers in the tree.
const H2_MAX_HEADER_LIST_SIZE: u32 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MultiplexServerOptions {
    pub enabled: bool,
    pub padding: bool,
    pub brutal_enabled: bool,
    pub brutal_up_mbps: u32,
    pub brutal_down_mbps: u32,
}

impl MultiplexServerOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.brutal_enabled,
            "multiplex brutal (TCP Brutal) is not implemented in this build; \
             it requires the Linux tcp-brutal kernel module"
        );
        Ok(())
    }
}

pub fn is_mux_destination(target: &ProxyTarget) -> bool {
    matches!(target, ProxyTarget::Domain(host, port)
        if host.eq_ignore_ascii_case(MUX_DESTINATION) && *port == MUX_PORT)
}

/// Serve one multiplex session over an already-authenticated stream.
pub async fn serve<S>(
    mut stream: S,
    session: CoreSession,
    options: MultiplexServerOptions,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    ensure!(options.enabled, "multiplex is not enabled on this inbound");
    let preface = tokio::time::timeout(PREFACE_TIMEOUT, read_preface(&mut stream))
        .await
        .context("multiplex preface timeout")??;
    if !options.padding && preface.padding {
        // Client-led padding: the preface flag is the wire
        // truth, so a padded client is served padded even
        // when the inbound did not configure padding (the
        // alternative is desync or killing a working client).
        // Logged so the asymmetry is not silent.
        static WARN_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
        if WARN_GATE.allow(std::time::Duration::from_secs(1)) {
            tracing::warn!(
                "multiplex client negotiated padding but inbound padding is off; serving padded session"
            );
        }
    }
    if options.padding && !preface.padding {
        // Padding is negotiated by the preface flag, not a
        // server-side requirement: the panel multiplex object
        // is shared with subscription generation, and a client
        // whose subscription did not carry padding (or that
        // ignores it) must not lose the whole session. Serve
        // unpadded and say so in the log; padded clients still
        // get the PaddingStream below.
        static WARN_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
        if WARN_GATE.allow(std::time::Duration::from_secs(1)) {
            tracing::warn!(
                "multiplex padding configured but client did not negotiate it; serving unpadded session"
            );
        }
    }
    tracing::debug!(
        "multiplex session protocol={} padding={}",
        preface.protocol,
        preface.padding
    );
    if preface.padding {
        let stream = PaddingStream::new(stream);
        serve_protocol(stream, preface.protocol, session, options).await
    } else {
        serve_protocol(stream, preface.protocol, session, options).await
    }
}

async fn serve_protocol<S>(
    stream: S,
    protocol: u8,
    session: CoreSession,
    options: MultiplexServerOptions,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match protocol {
        PROTO_SMUX => serve_frame_session(stream, FrameProtocol::Smux, session, options).await,
        PROTO_YAMUX => serve_frame_session(stream, FrameProtocol::Yamux, session, options).await,
        PROTO_H2MUX => serve_h2_session(stream, session, options).await,
        other => bail!("unsupported multiplex protocol {other}"),
    }
}

struct Preface {
    protocol: u8,
    padding: bool,
}

async fn read_preface<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Preface> {
    let version = stream.read_u8().await.context("read multiplex version")?;
    ensure!(version <= 1, "unsupported multiplex version {version}");
    let protocol = stream.read_u8().await.context("read multiplex protocol")?;
    ensure!(
        matches!(protocol, PROTO_SMUX | PROTO_YAMUX | PROTO_H2MUX),
        "unsupported multiplex protocol {protocol}"
    );
    let mut padding = false;
    if version == 1 {
        let flag = stream
            .read_u8()
            .await
            .context("read multiplex padding flag")?;
        ensure!(flag <= 1, "invalid multiplex padding flag {flag}");
        padding = flag == 1;
        if padding {
            let len = stream
                .read_u16()
                .await
                .context("read multiplex padding length")? as usize;
            let mut skipped = 0usize;
            let mut scratch = [0u8; 512];
            while skipped < len {
                let want = (len - skipped).min(scratch.len());
                stream
                    .read_exact(&mut scratch[..want])
                    .await
                    .context("skip multiplex preface padding")?;
                skipped += want;
            }
        }
    }
    Ok(Preface { protocol, padding })
}

// ---------------------------------------------------------------------
// Padding layer: first 16 frames in each direction are length-framed.
// ---------------------------------------------------------------------

const PADDING_FRAMES: usize = 16;

struct PaddingStream<S> {
    inner: S,
    read_frames_left: usize,
    read_header: [u8; 4],
    read_header_filled: usize,
    read_data_left: Option<usize>,
    read_pad_left: usize,
    /// Frame-completion deadline for a padding frame that has
    /// started (partial header, data or pad outstanding).
    /// Without it a peer stalling inside the padding layer
    /// produces no plaintext, so the mux frame-header deadline
    /// never starts and the session reader pins indefinitely
    /// (audit12 M-02). Set once at the frame's first byte and
    /// NOT reset by progress bytes (audit13 M-A: a 1-byte/29s
    /// drip otherwise pins the session forever); cleared at
    /// frame boundaries so idle sessions are untouched.
    read_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    write_frames_left: usize,
    write_pending: Vec<u8>,
    write_pending_pos: usize,
    /// Plaintext length of the framed chunk in write_pending that
    /// has not yet been reported to the caller. poll_write only
    /// reports Ok once the frame is actually flushed; on Pending
    /// the caller retries with the same buffer and gets this
    /// count without the data being framed twice.
    write_pending_chunk: usize,
    rng_state: u64,
}

impl<S> PaddingStream<S> {
    fn new(inner: S) -> Self {
        let mut seed_bytes = [0u8; 8];
        let seed = if getrandom::fill(&mut seed_bytes).is_ok() {
            u64::from_le_bytes(seed_bytes)
        } else {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x9e3779b97f4a7c15)
                ^ (std::process::id() as u64) << 32
        };
        Self {
            inner,
            read_frames_left: PADDING_FRAMES,
            read_header: [0; 4],
            read_header_filled: 0,
            read_data_left: None,
            read_pad_left: 0,
            read_deadline: None,
            write_frames_left: PADDING_FRAMES,
            write_pending: Vec::new(),
            write_pending_pos: 0,
            write_pending_chunk: 0,
            rng_state: seed | 1,
        }
    }

    fn note_read_progress(&mut self) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        // Fixed frame-completion deadline: only the first byte
        // of a frame arms it; later progress must not extend it.
        if self.read_deadline.is_none() {
            let deadline = tokio::time::Instant::now() + FRAME_COMPLETION_TIMEOUT;
            self.read_deadline = Some(Box::pin(tokio::time::sleep_until(deadline)));
        }
    }

    fn read_mid_frame(&self) -> bool {
        self.read_frames_left > 0 && (self.read_header_filled > 0 || self.read_data_left.is_some())
    }

    fn next_padding_len(&mut self) -> usize {
        // xorshift64; padding length is not security-sensitive.
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng_state = x;
        256 + (x % 512) as usize
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PaddingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.read_frames_left == 0 {
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            if self.read_mid_frame()
                && let Some(sleep) = &mut self.read_deadline
                && sleep.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "multiplex padding frame completion timed out",
                )));
            }
            if let Some(data_left) = self.read_data_left {
                if data_left == 0 {
                    // Skip this frame's padding, then move to next frame.
                    if self.read_pad_left > 0 {
                        let mut scratch = [0u8; 512];
                        let want = self.read_pad_left.min(scratch.len());
                        let mut read_buf = ReadBuf::new(&mut scratch[..want]);
                        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut read_buf))?;
                        let read = read_buf.filled().len();
                        if read == 0 {
                            return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                        }
                        self.read_pad_left -= read;
                        self.note_read_progress();
                        continue;
                    }
                    self.read_data_left = None;
                    self.read_header_filled = 0;
                    self.read_frames_left -= 1;
                    self.read_deadline = None;
                    continue;
                }
                let want = data_left.min(buf.remaining());
                if want == 0 {
                    return Poll::Ready(Ok(()));
                }
                let mut limited = buf.take(want);
                ready!(Pin::new(&mut self.inner).poll_read(cx, &mut limited))?;
                let read = limited.filled().len();
                // SAFETY of accounting: `take` shares the buffer; advance
                // the parent by what the limited view filled.
                unsafe {
                    buf.assume_init(read);
                }
                buf.advance(read);
                if read == 0 {
                    return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
                }
                self.read_data_left = Some(data_left - read);
                self.note_read_progress();
                return Poll::Ready(Ok(()));
            }
            // Reading a 4-byte frame header.
            let filled = self.read_header_filled;
            let mut header_tmp = self.read_header;
            let mut header_buf = ReadBuf::new(&mut header_tmp[filled..]);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut header_buf))?;
            let read = header_buf.filled().len();
            self.read_header = header_tmp;
            if read == 0 {
                if self.read_header_filled == 0 {
                    return Poll::Ready(Ok(())); // clean EOF at frame boundary
                }
                return Poll::Ready(Err(std::io::ErrorKind::UnexpectedEof.into()));
            }
            self.read_header_filled += read;
            self.note_read_progress();
            if self.read_header_filled == 4 {
                let data_len = u16::from_be_bytes([self.read_header[0], self.read_header[1]]);
                let pad_len = u16::from_be_bytes([self.read_header[2], self.read_header[3]]);
                self.read_data_left = Some(data_len as usize);
                self.read_pad_left = pad_len as usize;
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PaddingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.write_pending_pos < self.write_pending.len() {
            // Flush the previously framed chunk before accepting more;
            // returning Pending makes the caller retry the same buffer.
            match self.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {
                    if self.write_pending_chunk > 0 {
                        let chunk = self.write_pending_chunk;
                        self.write_pending_chunk = 0;
                        return Poll::Ready(Ok(chunk));
                    }
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        } else if self.write_pending_chunk > 0 {
            let chunk = self.write_pending_chunk;
            self.write_pending_chunk = 0;
            return Poll::Ready(Ok(chunk));
        }
        if self.write_frames_left == 0 {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = buf.len().min(32 * 1024);
        let pad_len = self.next_padding_len();
        self.write_pending.clear();
        self.write_pending_pos = 0;
        self.write_pending
            .extend_from_slice(&(chunk as u16).to_be_bytes());
        self.write_pending
            .extend_from_slice(&(pad_len as u16).to_be_bytes());
        self.write_pending.extend_from_slice(&buf[..chunk]);
        self.write_pending.resize(4 + chunk + pad_len, 0);
        self.write_frames_left -= 1;
        self.write_pending_chunk = chunk;
        match self.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => {
                self.write_pending_chunk = 0;
                Poll::Ready(Ok(chunk))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            // Not yet written: do not claim the bytes. The retry
            // with the same buffer completes via write_pending_chunk.
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.poll_flush_pending(cx))?;
        // Keep write_pending_chunk: if poll_write returned
        // Pending, the caller retries the same buffer and must
        // be told those bytes were accepted, not frame them a
        // second time. Clearing it here duplicated the chunk.
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        ready!(self.poll_flush_pending(cx))?;
        self.write_pending_chunk = 0;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncWrite + Unpin> PaddingStream<S> {
    fn poll_flush_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        while self.write_pending_pos < self.write_pending.len() {
            let written = ready!(
                Pin::new(&mut self.inner)
                    .poll_write(cx, &self.write_pending[self.write_pending_pos..])
            )?;
            if written == 0 {
                return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
            }
            self.write_pending_pos += written;
        }
        self.write_pending.clear();
        self.write_pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------
// Stream abstraction handed to the per-stream handler.
// ---------------------------------------------------------------------

enum ReadEvent {
    Data(Bytes),
    Fin,
    Reset,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameProtocol {
    Smux,
    Yamux,
}

struct FlowState {
    // yamux send window (bytes we may still send).
    send_window: i64,
    // smux v2: peer's consumed/window and our written counter.
    peer_consumed: u32,
    peer_window: u32,
    written: u32,
    // receive side accounting.
    received: u64,
    consumed: u64,
    update_sent_consumed: u64,
    fin_received: bool,
    fin_sent: bool,
    fin_pending: bool,
    reset: bool,
    write_waiters: Vec<std::task::Waker>,
}

impl FlowState {
    fn new() -> Self {
        Self {
            send_window: YAMUX_INITIAL_WINDOW,
            peer_consumed: 0,
            peer_window: SMUX_V2_INITIAL_PEER_WINDOW,
            written: 0,
            received: 0,
            consumed: 0,
            update_sent_consumed: 0,
            fin_received: false,
            fin_sent: false,
            fin_pending: false,
            reset: false,
            write_waiters: Vec::new(),
        }
    }
}

struct StreamShared {
    id: u32,
    state: Mutex<FlowState>,
    notify_arc: Arc<Notify>,
    data_tx: mpsc::UnboundedSender<ReadEvent>,
    ctx: Weak<FrameCtx>,
}

impl StreamShared {
    fn wake_writers(&self) {
        let waiters = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut state.write_waiters)
        };
        for waker in waiters {
            waker.wake();
        }
        self.notify_arc.notify_waiters();
    }
}

/// One queued data/FIN frame. `billed_payload` is the payload
/// byte count already recorded against the server session when
/// the frame was queued (0 on the client side and for FIN): if
/// the writer dies or is aborted with frames still queued, the
/// undelivered part is refunded instead of billed-and-lost
/// (aligning with the vless_mux writer guard).
struct QueuedFrame {
    bytes: Bytes,
    billed_payload: usize,
}

impl QueuedFrame {
    fn unbilled(bytes: Bytes) -> Self {
        Self {
            bytes,
            billed_payload: 0,
        }
    }
}

struct FrameCtx {
    protocol: FrameProtocol,
    smux_version: AtomicU8,
    frame_tx: mpsc::Sender<QueuedFrame>,
    /// Server-side session download frames are billed against;
    /// `None` on the client side.
    bill_session: Option<CoreSession>,
    control_tx: mpsc::Sender<Bytes>,
    writer_closed: AtomicBool,
    writer_closed_notify: Notify,
    streams: Mutex<HashMap<u32, Arc<StreamShared>>>,
    queued_bytes: AtomicUsize,
    queued_notify: Notify,
    write_notify_arc: Arc<Notify>,
    write_waiters: Mutex<Vec<std::task::Waker>>,
    last_frame_secs: AtomicU64,
}

impl FrameCtx {
    fn lock_streams(&self) -> std::sync::MutexGuard<'_, HashMap<u32, Arc<StreamShared>>> {
        self.streams.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remove `shared` from the stream table only if the table
    /// still holds *this* stream object for its id.
    ///
    /// Stream ids are reused: a stream can finish, its id be
    /// re-registered by a new stream, and only then does a
    /// lagging teardown path for the old stream run (handler
    /// task exit, `FrameStream` drop, FIN/RST handling racing
    /// the reader). Removing by id alone would evict the new
    /// stream — its data frames then find no entry and are
    /// discarded while its handler waits forever. Every removal
    /// site goes through here so teardown can only ever remove
    /// itself. Returns whether an entry was removed.
    fn remove_stream_if_current(&self, shared: &Arc<StreamShared>) -> bool {
        let mut streams = self.lock_streams();
        match streams.get(&shared.id) {
            Some(current) if Arc::ptr_eq(current, shared) => {
                streams.remove(&shared.id);
                true
            }
            _ => false,
        }
    }

    /// Writer task exit: wake *everyone* who can be parked on
    /// it (audit9 auditor2 M1). Only notifying
    /// writer_closed_notify left poll_write/poll_shutdown
    /// waiters (ctx.write_waiters), flow-window waiters
    /// (per-stream write_waiters) and the reader backpressure
    /// loop (queued_notify) parked forever when the frame
    /// queue was full, pinning the session and its permits.
    fn mark_writer_closed(&self) {
        self.writer_closed.store(true, Ordering::Relaxed);
        self.writer_closed_notify.notify_waiters();
        self.queued_notify.notify_waiters();
        self.write_notify_arc.notify_waiters();
        let waiters = {
            let mut waiters = self.write_waiters.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *waiters)
        };
        for waker in waiters {
            waker.wake();
        }
        let streams: Vec<Arc<StreamShared>> = self.lock_streams().values().cloned().collect();
        for shared in streams {
            shared.wake_writers();
        }
    }

    fn send_control(&self, frame: Bytes) -> bool {
        // Bounded queue: a ping/RST flood must not grow memory without
        // limit while the writer is blocked on a slow client. Dropping
        // a control frame under flood is safe (ping ACK / RST are
        // advisory; a dropped SYN ACK surfaces as a client Open
        // timeout, and window updates are re-sent on later consumption
        // because update_sent_consumed only advances when queued).
        self.control_tx.try_send(frame).is_ok()
    }

    fn send_ping_ack(&self, frame: Bytes) {
        // Reserve most of the control queue for critical frames
        // (SYN ACK, window updates); ping ACKs are droppable.
        if self.control_tx.capacity() > CONTROL_QUEUE_FRAMES * 3 / 4 {
            let _ = self.control_tx.try_send(frame);
        }
    }

    fn encode_data(&self, id: u32, payload: &[u8]) -> Bytes {
        match self.protocol {
            FrameProtocol::Smux => {
                encode_smux_frame(self.smux_version.load(Ordering::Relaxed), 2, id, payload)
            }
            FrameProtocol::Yamux => encode_yamux_frame(0, 0, id, payload),
        }
    }

    fn encode_fin(&self, id: u32) -> Bytes {
        match self.protocol {
            FrameProtocol::Smux => {
                encode_smux_frame(self.smux_version.load(Ordering::Relaxed), 1, id, &[])
            }
            FrameProtocol::Yamux => encode_yamux_frame(0, 4, id, &[]),
        }
    }

    fn encode_reset(&self, id: u32) -> Bytes {
        match self.protocol {
            // smux has no RST; FIN is the closest stream teardown.
            FrameProtocol::Smux => self.encode_fin(id),
            FrameProtocol::Yamux => encode_yamux_frame(1, 8, id, &[]),
        }
    }
}

fn encode_smux_frame(version: u8, cmd: u8, id: u32, payload: &[u8]) -> Bytes {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.push(if version == 0 { 1 } else { version });
    frame.push(cmd);
    frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    frame.extend_from_slice(&id.to_le_bytes());
    frame.extend_from_slice(payload);
    Bytes::from(frame)
}

fn encode_yamux_frame(kind: u8, flags: u16, id: u32, payload: &[u8]) -> Bytes {
    encode_yamux_header(kind, flags, id, payload.len() as u32, payload)
}

fn encode_yamux_header(kind: u8, flags: u16, id: u32, length: u32, payload: &[u8]) -> Bytes {
    let mut frame = Vec::with_capacity(12 + payload.len());
    frame.push(0);
    frame.push(kind);
    frame.extend_from_slice(&flags.to_be_bytes());
    frame.extend_from_slice(&id.to_be_bytes());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(payload);
    Bytes::from(frame)
}

struct FrameStream {
    shared: Arc<StreamShared>,
    rx: mpsc::UnboundedReceiver<ReadEvent>,
    current: Bytes,
    current_pos: usize,
    read_eof: bool,
    /// Client pool stream-slot counter, decremented on drop
    /// (`None` on the server side, where the stream map is the cap).
    count_guard: Option<Arc<AtomicUsize>>,
}

impl FrameStream {
    fn on_consumed(&self, bytes: usize) {
        let Some(ctx) = self.shared.ctx.upgrade() else {
            return;
        };
        ctx.queued_bytes.fetch_sub(bytes, Ordering::Relaxed);
        ctx.queued_notify.notify_waiters();
        let update = {
            let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            state.consumed += bytes as u64;
            let delta = state.consumed - state.update_sent_consumed;
            let frame = match ctx.protocol {
                FrameProtocol::Smux => {
                    if ctx.smux_version.load(Ordering::Relaxed) == 2 && delta >= 16 * 1024 {
                        let mut payload = Vec::with_capacity(8);
                        payload.extend_from_slice(&(state.consumed as u32).to_le_bytes());
                        payload.extend_from_slice(&SMUX_V2_WINDOW.to_le_bytes());
                        Some(encode_smux_frame(2, 4, self.shared.id, &payload))
                    } else {
                        None
                    }
                }
                FrameProtocol::Yamux => {
                    if delta >= (YAMUX_INITIAL_WINDOW as u64) / 2 {
                        Some(encode_yamux_header(1, 0, self.shared.id, delta as u32, &[]))
                    } else {
                        None
                    }
                }
            };
            frame.map(|frame| (frame, state.consumed))
        };
        if let Some((frame, consumed)) = update
            && ctx.control_tx.try_send(frame).is_ok()
        {
            let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            state.update_sent_consumed = state.update_sent_consumed.max(consumed);
        }
    }
}

impl Drop for FrameStream {
    fn drop(&mut self) {
        if let Some(counter) = &self.count_guard {
            counter.fetch_sub(1, Ordering::Relaxed);
        }
        // Return queued-but-unconsumed bytes to the session budget so
        // a handler that dies with data queued cannot leak the cap.
        // Close first: a concurrent deliver_data send landing
        // after the drain but before the receiver field drops
        // would leak its queued_bytes accounting forever.
        self.rx.close();
        if let Some(ctx) = self.shared.ctx.upgrade() {
            let mut queued = self.current.len() - self.current_pos;
            while let Ok(event) = self.rx.try_recv() {
                if let ReadEvent::Data(data) = event {
                    queued += data.len();
                }
            }
            if queued > 0 {
                ctx.queued_bytes.fetch_sub(queued, Ordering::Relaxed);
                ctx.queued_notify.notify_waiters();
            }
            // Dropping without shutdown must still tell the
            // peer (best-effort reset via the control queue),
            // or its handler waits on drain/idle. A queued FIN
            // (fin_sent) already covers teardown.
            let needs_reset = {
                let state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
                !state.fin_sent && !state.reset
            };
            if needs_reset {
                ctx.send_control(ctx.encode_reset(self.shared.id));
            }
            // Free the stream slot (client pool capacity and the
            // server stream cap) even when the peer never FINs.
            ctx.remove_stream_if_current(&self.shared);
        }
    }
}

impl AsyncRead for FrameStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.current_pos < self.current.len() {
                let want = (self.current.len() - self.current_pos).min(buf.remaining());
                buf.put_slice(&self.current[self.current_pos..self.current_pos + want]);
                self.current_pos += want;
                if self.current_pos >= self.current.len() {
                    self.current = Bytes::new();
                    self.current_pos = 0;
                }
                self.on_consumed(want);
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            if self
                .shared
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .reset
            {
                self.read_eof = true;
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "multiplex session closed",
                )));
            }
            match ready!(self.rx.poll_recv(cx)) {
                Some(ReadEvent::Data(data)) => {
                    self.current = data;
                    self.current_pos = 0;
                }
                Some(ReadEvent::Fin) | None => {
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Some(ReadEvent::Reset) => {
                    self.read_eof = true;
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        "multiplex stream reset by peer",
                    )));
                }
            }
        }
    }
}

impl AsyncWrite for FrameStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(ctx) = self.shared.ctx.upgrade() else {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        };
        if ctx.writer_closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        // audit24 L25: allowance/reset check, reserve, and
        // queueing happen under one state lock. The old two-lock
        // shape let reset_stream/UPD land between check and
        // reserve, queueing stale data after RST or overshooting
        // a shrunk window by a chunk. try_reserve/permit.send
        // are non-blocking and the writer never takes this lock.
        let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.reset || state.fin_sent || state.fin_pending {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        let allowance = match ctx.protocol {
            FrameProtocol::Yamux => state.send_window,
            FrameProtocol::Smux => {
                if ctx.smux_version.load(Ordering::Relaxed) == 2 {
                    let inflight = state.written.wrapping_sub(state.peer_consumed) as i32;
                    state.peer_window as i64 - inflight as i64
                } else {
                    i64::MAX
                }
            }
        };
        if allowance <= 0 {
            if !state.write_waiters.iter().any(|w| w.will_wake(cx.waker())) {
                state.write_waiters.push(cx.waker().clone());
            }
            return Poll::Pending;
        }
        let chunk = (buf.len() as i64).min(allowance).min(DATA_CHUNK as i64) as usize;
        match ctx.frame_tx.try_reserve() {
            Ok(permit) => {
                state.written = state.written.wrapping_add(chunk as u32);
                state.send_window -= chunk as i64;
                let frame = ctx.encode_data(self.shared.id, &buf[..chunk]);
                permit.send(QueuedFrame {
                    bytes: frame,
                    billed_payload: if ctx.bill_session.is_some() { chunk } else { 0 },
                });
                Poll::Ready(Ok(chunk))
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                drop(state);
                {
                    let mut waiters = ctx.write_waiters.lock().unwrap_or_else(|e| e.into_inner());
                    if !waiters.iter().any(|w| w.will_wake(cx.waker())) {
                        waiters.push(cx.waker().clone());
                    }
                }
                if ctx.frame_tx.capacity() > 0 || ctx.writer_closed.load(Ordering::Relaxed) {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
            Err(_) => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        // Frames are queued to the session writer task in order; there
        // is no additional per-stream buffering to flush.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        {
            let state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.fin_sent || state.reset {
                return Poll::Ready(Ok(()));
            }
        }
        let Some(ctx) = self.shared.ctx.upgrade() else {
            return Poll::Ready(Ok(()));
        };
        // FIN must not overtake queued data, so it goes through
        // the same bounded queue. If full, stay Pending and let
        // the writer wake us (it wakes write_waiters after each
        // batch): spawning a delayed FIN sender let a reused
        // stream id register first and the stale FIN kill it.
        let frame = ctx.encode_fin(self.shared.id);
        match ctx.frame_tx.try_send(QueuedFrame::unbilled(frame)) {
            Ok(()) => {
                let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
                state.fin_sent = true;
                state.fin_pending = false;
                Poll::Ready(Ok(()))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                {
                    let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.fin_pending = true;
                }
                let mut waiters = ctx.write_waiters.lock().unwrap_or_else(|e| e.into_inner());
                if !waiters.iter().any(|w| w.will_wake(cx.waker())) {
                    waiters.push(cx.waker().clone());
                }
                drop(waiters);
                if ctx.frame_tx.capacity() > 0 || ctx.writer_closed.load(Ordering::Relaxed) {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Ok(())),
        }
    }
}

enum MuxStream {
    Frame(FrameStream),
    H2(H2Stream),
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            MuxStream::Frame(stream) => Pin::new(stream).poll_read(cx, buf),
            MuxStream::H2(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            MuxStream::Frame(stream) => Pin::new(stream).poll_write(cx, buf),
            MuxStream::H2(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            MuxStream::Frame(stream) => Pin::new(stream).poll_flush(cx),
            MuxStream::H2(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            MuxStream::Frame(stream) => Pin::new(stream).poll_shutdown(cx),
            MuxStream::H2(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

// ---------------------------------------------------------------------
// smux / yamux session engine.
// ---------------------------------------------------------------------

/// Refunds billed-but-undelivered download payload when the
/// writer task exits or is aborted: frames still in the queue
/// plus the undelivered part of the batch that was in flight.
/// `batch_written` is updated by the vectored write as bytes
/// reach the writer, so an abort mid-write refunds only what
/// never made it out — the old guard refunded the whole batch,
/// including payload already delivered. A batch that completed
/// (write + flush) is cleared from `batch` before the next
/// recv, so delivered bytes are never refunded.
struct WriterRefundGuard {
    session: Option<CoreSession>,
    ctx: Arc<FrameCtx>,
    rx: mpsc::Receiver<QueuedFrame>,
    batch: Vec<(usize, usize)>, // (frame_len, billed_payload)
    batch_written: Arc<AtomicUsize>,
}

impl Drop for WriterRefundGuard {
    fn drop(&mut self) {
        // Abort-safe writer-closed marking: teardown aborts the
        // writer task, skipping its tail, and queue-full
        // poll_write/poll_shutdown waiters would park forever
        // holding stream permits (audit12 M-03).
        self.ctx.mark_writer_closed();
        let Some(session) = &self.session else {
            return;
        };
        let mut refund =
            batch_undelivered_billed(&self.batch, self.batch_written.load(Ordering::Relaxed));
        while let Ok(frame) = self.rx.try_recv() {
            refund += frame.billed_payload;
        }
        if refund > 0 {
            session.unrecord_download(refund);
        }
    }
}

/// Billed payload not delivered when a batch write stops after
/// `written` bytes: per frame, payload delivered is the part of
/// the frame past its header that made it out.
fn batch_undelivered_billed(batch: &[(usize, usize)], written: usize) -> usize {
    let mut offset = 0usize;
    let mut refund = 0usize;
    for (frame_len, billed) in batch {
        let header = frame_len - billed;
        let delivered = written.saturating_sub(offset + header).min(*billed);
        refund += billed - delivered;
        offset += frame_len;
    }
    refund
}

async fn mux_zero_stream_idle_watchdog(ctx: Arc<FrameCtx>) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let idle = monotonic_secs().saturating_sub(ctx.last_frame_secs.load(Ordering::Relaxed));
        if idle >= MUX_ZERO_STREAM_IDLE_TIMEOUT.as_secs() && ctx.lock_streams().is_empty() {
            return;
        }
    }
}

async fn serve_frame_session<S>(
    stream: S,
    protocol: FrameProtocol,
    session: CoreSession,
    options: MultiplexServerOptions,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (frame_tx, frame_rx) = mpsc::channel::<QueuedFrame>(256);
    let (control_tx, mut control_rx) = mpsc::channel::<Bytes>(CONTROL_QUEUE_FRAMES);
    let ctx = Arc::new(FrameCtx {
        protocol,
        smux_version: AtomicU8::new(0),
        frame_tx,
        bill_session: Some(session.clone()),
        control_tx,
        writer_closed: AtomicBool::new(false),
        writer_closed_notify: Notify::new(),
        streams: Mutex::new(HashMap::new()),
        queued_bytes: AtomicUsize::new(0),
        queued_notify: Notify::new(),
        write_notify_arc: Arc::new(Notify::new()),
        write_waiters: Mutex::new(Vec::new()),
        last_frame_secs: AtomicU64::new(monotonic_secs()),
    });
    let writer_ctx = ctx.clone();
    let writer_session = session.clone();
    let writer_task = crate::client_tasks::spawn_client_task(async move {
        let mut guard = WriterRefundGuard {
            session: Some(writer_session),
            ctx: writer_ctx.clone(),
            rx: frame_rx,
            batch: Vec::new(),
            batch_written: Arc::new(AtomicUsize::new(0)),
        };
        let mut control_streak = 0usize;
        // Reused batch buffer: frames already queued when the
        // writer wakes are written with one writev + one flush +
        // one waiter wakeup, instead of a flush/notify/lock cycle
        // per frame (write-combining, the batching half of the
        // DPDK/Seastar lesson that applies to a stream mux).
        let mut batch: Vec<QueuedFrame> = Vec::with_capacity(64);
        'writer: loop {
            batch.clear();
            // Control frames go first (ACKs/window updates unblock the
            // peer), but cap the streak so a ping flood cannot starve
            // queued data frames indefinitely.
            let frame = if control_streak >= 16 {
                match guard.rx.try_recv() {
                    Ok(frame) => {
                        control_streak = 0;
                        frame
                    }
                    Err(_) => {
                        control_streak = 0;
                        tokio::select! {
                            biased;
                            control = control_rx.recv() => match control {
                                Some(frame) => QueuedFrame::unbilled(frame),
                                None => break,
                            },
                            frame = guard.rx.recv() => match frame {
                                Some(frame) => frame,
                                None => break,
                            },
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    control = control_rx.recv() => match control {
                        Some(frame) => {
                            control_streak += 1;
                            QueuedFrame::unbilled(frame)
                        }
                        None => break,
                    },
                    frame = guard.rx.recv() => match frame {
                        Some(frame) => {
                            control_streak = 0;
                            frame
                        }
                        None => break,
                    },
                }
            };
            batch.push(frame);
            while batch.len() < 64 {
                let next = if control_streak < 16 {
                    match control_rx.try_recv() {
                        Ok(frame) => {
                            control_streak += 1;
                            Some(QueuedFrame::unbilled(frame))
                        }
                        Err(_) => match guard.rx.try_recv() {
                            Ok(frame) => {
                                control_streak = 0;
                                Some(frame)
                            }
                            Err(_) => None,
                        },
                    }
                } else {
                    match guard.rx.try_recv() {
                        Ok(frame) => {
                            control_streak = 0;
                            Some(frame)
                        }
                        Err(_) => None,
                    }
                };
                match next {
                    Some(frame) => batch.push(frame),
                    None => break,
                }
            }
            guard.batch_written.store(0, Ordering::Relaxed);
            guard.batch = batch
                .iter()
                .map(|frame| (frame.bytes.len(), frame.billed_payload))
                .collect();
            let frames: Vec<Bytes> = batch.iter().map(|frame| frame.bytes.clone()).collect();
            // Bounded batch write (audit14 L-11): a peer that
            // stops reading must not pin the writer (and every
            // stream handler/permit behind it) indefinitely.
            let (written, write_error) = match tokio::time::timeout(
                Duration::from_secs(30),
                write_all_vectored(&mut writer, &frames, &guard.batch_written),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => (
                    guard.batch_written.load(Ordering::Relaxed),
                    Some(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "multiplex writer batch timed out",
                    )),
                ),
            };
            if write_error.is_some() {
                // Refund the undelivered billed part of this
                // batch now; the guard refunds the queued rest
                // on drop.
                if let Some(session) = &guard.session {
                    let refund = batch_undelivered_billed(&guard.batch, written);
                    if refund > 0 {
                        session.unrecord_download(refund);
                    }
                }
                guard.batch.clear();
                break 'writer;
            }
            if !matches!(
                tokio::time::timeout(Duration::from_secs(30), writer.flush()).await,
                Ok(Ok(()))
            ) {
                // Flush failure/timeout: the batch is still in the
                // writer's buffer and the connection is broken,
                // so refund its billed payload (bounded by one
                // batch) instead of silently keeping the charge
                // for bytes that never reached the client, and
                // stop the writer so queued frames refund via
                // the guard instead of piling onto a dead stream.
                if let Some(session) = &guard.session {
                    let refund: usize = guard.batch.iter().map(|(_, billed)| billed).sum();
                    if refund > 0 {
                        session.unrecord_download(refund);
                    }
                }
                guard.batch.clear();
                break 'writer;
            }
            guard.batch.clear();
            writer_ctx.write_notify_arc.notify_waiters();
            let waiters = {
                let mut waiters = writer_ctx
                    .write_waiters
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *waiters)
            };
            for waker in waiters {
                waker.wake();
            }
        }
        // Mark closed before the bounded shutdown
        // (audit13 L-05): a slow peer must not delay the
        // reader's writer-closed signal or pin this task.
        writer_ctx.mark_writer_closed();
        let _ = tokio::time::timeout(Duration::from_secs(5), writer.shutdown()).await;
    });

    let result = tokio::select! {
        result = frame_reader_loop(&mut reader, &ctx, &session, options) => result,
        _ = mux_zero_stream_idle_watchdog(ctx.clone()) => Ok(()),
    };
    // Tear down: reset every stream handler and stop the writer.
    let streams: Vec<Arc<StreamShared>> = ctx.lock_streams().drain().map(|(_, v)| v).collect();
    for shared in streams {
        let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        state.reset = true;
        drop(state);
        let _ = shared.data_tx.send(ReadEvent::Reset);
        shared.wake_writers();
    }
    ctx.mark_writer_closed();
    drop(ctx);
    writer_task.abort();
    result
}

/// Write every frame in the batch, vectored where the stream
/// supports it, handling partial writes across slice boundaries.
/// Returns bytes written and the error, if any, so callers can
/// refund exactly the billed payload that never made it out.
async fn write_all_vectored<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frames: &[Bytes],
    progress: &AtomicUsize,
) -> (usize, Option<std::io::Error>) {
    let mut slices: Vec<std::io::IoSlice<'_>> = frames
        .iter()
        .map(|frame| std::io::IoSlice::new(frame))
        .collect();
    let mut slices = slices.as_mut_slice();
    let mut total = 0usize;
    while !slices.is_empty() {
        match writer.write_vectored(slices).await {
            Ok(0) => return (total, Some(std::io::ErrorKind::WriteZero.into())),
            Ok(written) => {
                // Clamp a buggy writer over-reporting, and publish
                // progress so an abort refunds only the rest.
                let remaining: usize = slices.iter().map(|slice| slice.len()).sum();
                let written = written.min(remaining);
                total += written;
                progress.store(total, Ordering::Relaxed);
                std::io::IoSlice::advance_slices(&mut slices, written);
            }
            Err(error) => return (total, Some(error)),
        }
    }
    (total, None)
}

async fn frame_reader_loop<R: AsyncRead + Unpin>(
    reader: &mut R,
    ctx: &Arc<FrameCtx>,
    session: &CoreSession,
    options: MultiplexServerOptions,
) -> Result<()> {
    loop {
        // Session-wide receive backpressure, mirroring smux's token
        // bucket: stop reading when too much is queued for handlers.
        // Enable-before-check on every Notify wait: notify_waiters
        // stores no permit, so checking the condition first and
        // only then registering `notified()` loses a wakeup that
        // lands in between (queue drained / writer closed) and
        // parks this reader forever.
        loop {
            let queued = ctx.queued_notify.notified();
            tokio::pin!(queued);
            queued.as_mut().enable();
            if ctx.queued_bytes.load(Ordering::Relaxed) < MAX_QUEUED_BYTES {
                break;
            }
            if ctx.writer_closed.load(Ordering::Relaxed) {
                bail!("multiplex writer closed");
            }
            let writer_closed = ctx.writer_closed_notify.notified();
            tokio::pin!(writer_closed);
            writer_closed.as_mut().enable();
            if ctx.writer_closed.load(Ordering::Relaxed) {
                bail!("multiplex writer closed");
            }
            tokio::select! {
                _ = session.cancelled() => bail!("core session cancelled"),
                _ = &mut writer_closed => bail!("multiplex writer closed"),
                _ = &mut queued => {}
            }
        }
        let writer_closed = ctx.writer_closed_notify.notified();
        tokio::pin!(writer_closed);
        writer_closed.as_mut().enable();
        if ctx.writer_closed.load(Ordering::Relaxed) {
            bail!("multiplex writer closed");
        }
        let header = tokio::select! {
            _ = session.cancelled() => bail!("core session cancelled"),
            _ = &mut writer_closed => bail!("multiplex writer closed"),
            header = read_frame_header(reader, ctx.protocol) => header?,
        };
        let Some(header) = header else {
            return Ok(()); // clean EOF
        };
        ctx.last_frame_secs
            .store(monotonic_secs(), Ordering::Relaxed);
        match ctx.protocol {
            FrameProtocol::Smux => handle_smux_frame(reader, ctx, session, options, header).await?,
            FrameProtocol::Yamux => {
                if !handle_yamux_frame(reader, ctx, session, options, header).await? {
                    return Ok(());
                }
            }
        }
    }
}

struct FrameHeader {
    version: u8,
    kind: u8,
    flags: u16,
    id: u32,
    length: u32,
}

async fn read_frame_header<R: AsyncRead + Unpin>(
    reader: &mut R,
    protocol: FrameProtocol,
) -> Result<Option<FrameHeader>> {
    match protocol {
        FrameProtocol::Smux => {
            let mut header = [0u8; 8];
            match read_exact_or_eof(reader, &mut header).await? {
                false => Ok(None),
                true => Ok(Some(FrameHeader {
                    version: header[0],
                    kind: header[1],
                    flags: 0,
                    id: u32::from_le_bytes([header[4], header[5], header[6], header[7]]),
                    length: u16::from_le_bytes([header[2], header[3]]) as u32,
                })),
            }
        }
        FrameProtocol::Yamux => {
            let mut header = [0u8; 12];
            match read_exact_or_eof(reader, &mut header).await? {
                false => Ok(None),
                true => Ok(Some(FrameHeader {
                    version: header[0],
                    kind: header[1],
                    flags: u16::from_be_bytes([header[2], header[3]]),
                    id: u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
                    length: u32::from_be_bytes([header[8], header[9], header[10], header[11]]),
                })),
            }
        }
    }
}

/// Returns false on clean EOF before the first byte. Waiting
/// for the first byte is unbounded (idle sessions are
/// legitimate); once a header has started it must complete
/// within FRAME_COMPLETION_TIMEOUT, like a payload.
async fn read_exact_or_eof<R: AsyncRead + Unpin>(reader: &mut R, buf: &mut [u8]) -> Result<bool> {
    let mut filled = 0;
    let mut deadline: Option<tokio::time::Instant> = None;
    while filled < buf.len() {
        let read = match deadline {
            None => reader.read(&mut buf[filled..]).await,
            Some(deadline) => {
                match tokio::time::timeout_at(deadline, reader.read(&mut buf[filled..])).await {
                    Ok(read) => read,
                    Err(_) => bail!("multiplex frame header completion timed out"),
                }
            }
        }
        .context("read multiplex frame header")?;
        if read == 0 {
            ensure!(filled == 0, "truncated multiplex frame header");
            return Ok(false);
        }
        if deadline.is_none() {
            deadline = Some(tokio::time::Instant::now() + FRAME_COMPLETION_TIMEOUT);
        }
        filled += read;
    }
    Ok(true)
}

fn open_stream(
    ctx: &Arc<FrameCtx>,
    id: u32,
    session: &CoreSession,
    options: MultiplexServerOptions,
) -> Option<mpsc::UnboundedSender<ReadEvent>> {
    // Unbounded per-stream queue: the session queued-bytes cap (checked
    // before each frame read) bounds total memory, and the engine
    // never blocks behind one slow stream handler (head-of-line
    // blocking would stall window updates for every other stream).
    let (data_tx, data_rx) = mpsc::unbounded_channel();
    let shared = Arc::new(StreamShared {
        id,
        state: Mutex::new(FlowState::new()),
        notify_arc: Arc::new(Notify::new()),
        ctx: Arc::downgrade(ctx),
        data_tx: data_tx.clone(),
    });
    let stream_permit = {
        let mut streams = ctx.lock_streams();
        if streams.contains_key(&id) {
            // Duplicate SYN: keep the existing stream (a reset
            // would kill it); log so it is not silent.
            // audit20 L12: gate frame-rate duplicate SYN debug.
            static DUP_SYN_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
            if DUP_SYN_GATE.allow(Duration::from_secs(1)) {
                tracing::debug!("ignoring duplicate multiplex SYN {id}");
            }
            return None;
        }
        // Per-session cap plus the global stream budget
        // (256/session times connection admission otherwise
        // multiplies into unbounded stream tasks).
        if streams.len() >= MAX_STREAMS {
            ctx.send_control(ctx.encode_reset(id));
            return None;
        }
        let Some(permit) = crate::admission::try_acquire_stream() else {
            if budget_warn_allowed() {
                tracing::warn!("global stream budget exhausted; resetting multiplex stream");
            }
            ctx.send_control(ctx.encode_reset(id));
            return None;
        };
        streams.insert(id, shared.clone());
        permit
    };
    if ctx.protocol == FrameProtocol::Yamux {
        // ACK the SYN so the client's Open() completes.
        ctx.send_control(encode_yamux_header(1, 2, id, 0, &[]));
    }
    let stream = MuxStream::Frame(FrameStream {
        shared: shared.clone(),
        rx: data_rx,
        current: Bytes::new(),
        current_pos: 0,
        read_eof: false,
        count_guard: None,
    });
    let session = session.clone();
    let ctx = ctx.clone();
    crate::client_tasks::spawn_client_task(async move {
        let _stream_permit = stream_permit;
        // Inner task so a handler panic still runs cleanup
        // (FIN/reset via shutdown, table removal) instead of
        // leaking the stream entry until session close.
        let ctx_inner = ctx.clone();
        let shared_inner = shared.clone();
        let handle = crate::client_tasks::spawn_client_task(async move {
            let mut stream = stream;
            if let Err(error) = handle_stream(&mut stream, session, options).await {
                tracing::debug!("multiplex stream {id} failed: {error:#}");
            }
            let _ = stream.shutdown().await;
        });
        if let Err(error) = handle.await {
            static MUX_PANIC_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
            if MUX_PANIC_GATE.allow(std::time::Duration::from_secs(1)) {
                tracing::warn!("multiplex stream {id} handler panicked: {error}");
            }
            ctx_inner.send_control(ctx_inner.encode_reset(id));
        }
        ctx.remove_stream_if_current(&shared);
        shared.wake_writers();
        drop(shared_inner);
    });
    Some(data_tx)
}

fn get_stream(ctx: &Arc<FrameCtx>, id: u32) -> Option<Arc<StreamShared>> {
    ctx.lock_streams().get(&id).cloned()
}

async fn deliver_data(
    ctx: &Arc<FrameCtx>,
    shared: &Arc<StreamShared>,
    payload: Bytes,
) -> Result<()> {
    // Split into bounded events so one huge frame cannot monopolise
    // the per-stream queue accounting.
    let mut offset = 0;
    while offset < payload.len() {
        let end = (offset + DATA_CHUNK).min(payload.len());
        let chunk = payload.slice(offset..end);
        let chunk_len = chunk.len();
        ctx.queued_bytes.fetch_add(chunk_len, Ordering::Relaxed);
        if shared.data_tx.send(ReadEvent::Data(chunk)).is_err() {
            ctx.queued_bytes.fetch_sub(chunk_len, Ordering::Relaxed);
            // Handler is gone; tear the stream down.
            ctx.remove_stream_if_current(shared);
            ctx.send_control(ctx.encode_reset(shared.id));
            return Ok(());
        }
        offset = end;
    }
    Ok(())
}

/// Read one frame payload under the frame-completion bound,
/// abandoning the frame (and with it the session) when the
/// core session is cancelled or the writer dies. Cancelling
/// the read_exact is safe: the session is torn down, so there
/// is no frame resynchronisation to preserve.
async fn read_payload<R: AsyncRead + Unpin>(
    reader: &mut R,
    length: usize,
    ctx: &Arc<FrameCtx>,
    session: Option<&CoreSession>,
) -> Result<Bytes> {
    let writer_closed = ctx.writer_closed_notify.notified();
    tokio::pin!(writer_closed);
    writer_closed.as_mut().enable();
    if ctx.writer_closed.load(Ordering::Relaxed) {
        bail!("multiplex writer closed");
    }
    let mut payload = vec![0u8; length];
    let read = async {
        reader
            .read_exact(&mut payload)
            .await
            .context("read multiplex frame payload")
    };
    tokio::pin!(read);
    tokio::select! {
        result = &mut read => {
            result?;
        }
        _ = tokio::time::sleep(FRAME_COMPLETION_TIMEOUT) => {
            bail!("multiplex frame payload completion timed out");
        }
        _ = &mut writer_closed => bail!("multiplex writer closed"),
        _ = async {
            match session {
                Some(session) => session.cancelled().await,
                None => std::future::pending().await,
            }
        } => bail!("core session cancelled"),
    }
    Ok(Bytes::from(payload))
}

async fn handle_smux_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    ctx: &Arc<FrameCtx>,
    session: &CoreSession,
    options: MultiplexServerOptions,
    header: FrameHeader,
) -> Result<()> {
    ensure!(
        matches!(header.version, 1 | 2),
        "unsupported smux version {}",
        header.version
    );
    let known = ctx.smux_version.load(Ordering::Relaxed);
    if known == 0 {
        ctx.smux_version.store(header.version, Ordering::Relaxed);
    } else {
        ensure!(
            known == header.version,
            "smux version changed mid-session ({known} -> {})",
            header.version
        );
    }
    match header.kind {
        0 => {
            // SYN
            if header.length > 0 {
                let _ = read_payload(reader, header.length as usize, ctx, Some(session)).await?;
                // Malformed stream open: reset it so the client
                // fails fast instead of waiting out its timeout.
                ctx.send_control(ctx.encode_reset(header.id));
                return Ok(());
            }
            if header.id == 0 || header.id.is_multiple_of(2) {
                ctx.send_control(ctx.encode_reset(header.id));
                return Ok(()); // invalid stream id: reset, keep session
            }
            open_stream(ctx, header.id, session, options);
        }
        1 => {
            // FIN
            if header.length > 0 {
                let _ = read_payload(reader, header.length as usize, ctx, Some(session)).await?;
            }
            if let Some(shared) = get_stream(ctx, header.id) {
                let first_fin = {
                    let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    let first = !state.fin_received;
                    state.fin_received = true;
                    first
                };
                // Duplicate FINs must not queue unbounded events
                // behind a handler that stopped reading at EOF.
                if first_fin {
                    let _ = shared.data_tx.send(ReadEvent::Fin);
                }
                shared.wake_writers();
            }
        }
        2 => {
            // PSH
            let payload = read_payload(reader, header.length as usize, ctx, Some(session)).await?;
            if payload.is_empty() {
                return Ok(());
            }
            let Some(shared) = get_stream(ctx, header.id) else {
                return Ok(()); // data for a closed stream: discard
            };
            let stream_error = {
                let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                if state.fin_received {
                    true // data after FIN
                } else {
                    state.received += payload.len() as u64;
                    // Client may initially send up to its 256 KiB guess
                    // before our first UPD shrinks the window to 64 KiB.
                    header.version == 2
                        && state.received - state.consumed
                            > (SMUX_V2_INITIAL_PEER_WINDOW + SMUX_V2_WINDOW) as u64
                }
            };
            if stream_error {
                // Frame sync is intact (payload already consumed):
                // reset only this stream, not the whole session.
                reset_stream(ctx, &shared).await;
                ctx.send_control(ctx.encode_reset(header.id));
                return Ok(());
            }
            deliver_data(ctx, &shared, payload).await?;
        }
        3 => {
            // NOP keepalive
            if header.length > 0 {
                let _ = read_payload(reader, header.length as usize, ctx, Some(session)).await?;
            }
        }
        4 => {
            // UPD (v2 only)
            if header.version != 2 || header.length != 8 {
                if header.length > 0 {
                    let _ =
                        read_payload(reader, header.length as usize, ctx, Some(session)).await?;
                }
                return Ok(());
            }
            let payload = read_payload(reader, 8, ctx, Some(session)).await?;
            let consumed = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let window = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
            if let Some(shared) = get_stream(ctx, header.id) {
                let stream_error = {
                    let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    let inflight = state.written.wrapping_sub(consumed) as i32;
                    if window as i64 > MAX_PEER_WINDOW || inflight < 0 {
                        true
                    } else {
                        state.peer_consumed = consumed;
                        state.peer_window = window;
                        false
                    }
                };
                if stream_error {
                    reset_stream(ctx, &shared).await;
                    ctx.send_control(ctx.encode_reset(header.id));
                    return Ok(());
                }
                shared.wake_writers();
            }
        }
        _other => {
            // Unknown command: frame length is known, skip its
            // payload and keep the session in sync.
            if header.length > 0 {
                let _ = read_payload(reader, header.length as usize, ctx, Some(session)).await?;
            }
        }
    }
    Ok(())
}

/// Returns false when the session should end (goaway).
async fn handle_yamux_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    ctx: &Arc<FrameCtx>,
    session: &CoreSession,
    options: MultiplexServerOptions,
    header: FrameHeader,
) -> Result<bool> {
    ensure!(
        header.version == 0,
        "unsupported yamux version {}",
        header.version
    );
    // Unknown yamux flag bits are masked, not session-fatal:
    // a future extension bit must not kill the whole session.
    let header = FrameHeader {
        flags: header.flags & 0x000f,
        ..header
    };
    match header.kind {
        2 => {
            // Ping: SYN asks, ACK answers.
            if header.flags & 1 != 0 {
                ctx.send_ping_ack(encode_yamux_header(2, 2, 0, header.length, &[]));
            }
            return Ok(true);
        }
        3 => {
            // GoAway
            return Ok(false);
        }
        0 | 1 => {}
        other => bail!("unsupported yamux frame type {other}"),
    }
    if header.flags & 1 != 0 && header.id != 0 && header.id % 2 == 1 {
        // SYN (invalid ids are ignored; any payload is discarded
        // below because no stream exists for them)
        open_stream(ctx, header.id, session, options);
    }
    let shared = get_stream(ctx, header.id);
    if header.kind == 1 {
        // Window update
        if let Some(shared) = &shared {
            if header.flags & 8 != 0 {
                reset_stream(ctx, shared).await;
            } else if header.length > 0 {
                let overflow = {
                    let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.send_window += header.length as i64;
                    state.send_window > MAX_PEER_WINDOW
                };
                if overflow {
                    reset_stream(ctx, shared).await;
                    return Ok(true);
                }
                shared.wake_writers();
            }
        }
        return Ok(true);
    }
    // Data frame; length may be 0 for pure FIN/RST.
    ensure!(
        header.length <= YAMUX_MAX_FRAME,
        "yamux frame too large: {}",
        header.length
    );
    let payload = if header.length > 0 {
        read_payload(reader, header.length as usize, ctx, Some(session)).await?
    } else {
        Bytes::new()
    };
    let Some(shared) = shared else {
        return Ok(true); // discard data for a closed stream
    };
    if header.flags & 8 != 0 {
        reset_stream(ctx, &shared).await;
        return Ok(true);
    }
    if !payload.is_empty() {
        let stream_error = {
            let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.fin_received {
                true
            } else {
                state.received += payload.len() as u64;
                state.received - state.consumed > YAMUX_INITIAL_WINDOW as u64
            }
        };
        if stream_error {
            reset_stream(ctx, &shared).await;
            return Ok(true);
        }
        deliver_data(ctx, &shared, payload).await?;
    }
    if header.flags & 4 != 0 {
        let first_fin = {
            let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            let first = !state.fin_received;
            state.fin_received = true;
            first
        };
        if first_fin {
            let _ = shared.data_tx.send(ReadEvent::Fin);
        }
        shared.wake_writers();
    }
    Ok(true)
}

async fn reset_stream(ctx: &Arc<FrameCtx>, shared: &Arc<StreamShared>) {
    {
        let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        state.reset = true;
    }
    let _ = shared.data_tx.send(ReadEvent::Reset);
    shared.wake_writers();
    ctx.remove_stream_if_current(shared);
}

// ---------------------------------------------------------------------
// h2mux session engine (HTTP/2 prior knowledge, CONNECT streams).
// ---------------------------------------------------------------------

struct H2Stream {
    recv: h2::RecvStream,
    send: h2::SendStream<Bytes>,
    current: Bytes,
    current_pos: usize,
    read_eof: bool,
    write_finished: bool,
    count_guard: Option<Arc<AtomicUsize>>,
    /// Session last-activity clock, refreshed on stream close
    /// so zero-stream idle is measured from the last close.
    last_used: Option<Arc<AtomicU64>>,
}

impl Drop for H2Stream {
    fn drop(&mut self) {
        if let Some(counter) = &self.count_guard {
            counter.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(last_used) = &self.last_used {
            last_used.store(monotonic_secs(), Ordering::Relaxed);
        }
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.current_pos < self.current.len() {
                let want = (self.current.len() - self.current_pos).min(buf.remaining());
                buf.put_slice(&self.current[self.current_pos..self.current_pos + want]);
                self.current_pos += want;
                if self.current_pos >= self.current.len() {
                    let len = self.current.len();
                    self.current = Bytes::new();
                    self.current_pos = 0;
                    let _ = self.recv.flow_control().release_capacity(len);
                }
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            match ready!(self.recv.poll_data(cx)) {
                Some(Ok(data)) => {
                    if data.is_empty() {
                        let _ = self.recv.flow_control().release_capacity(0);
                        continue;
                    }
                    self.current = data;
                    self.current_pos = 0;
                }
                Some(Err(error)) => {
                    self.read_eof = true;
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionReset,
                        format!("h2mux stream error: {error}"),
                    )));
                }
                None => {
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.write_finished {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = buf.len().min(DATA_CHUNK);
        self.send.reserve_capacity(chunk);
        match ready!(self.send.poll_capacity(cx)) {
            Some(Ok(capacity)) => {
                let send_len = chunk.min(capacity);
                if send_len == 0 {
                    // No self-wake busy loop: h2 wakes us when
                    // capacity is granted.
                    return Poll::Pending;
                }
                match self
                    .send
                    .send_data(Bytes::copy_from_slice(&buf[..send_len]), false)
                {
                    Ok(()) => Poll::Ready(Ok(send_len)),
                    Err(error) => Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        format!("h2mux send failed: {error}"),
                    ))),
                }
            }
            Some(Err(error)) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                format!("h2mux stream not ready: {error}"),
            ))),
            None => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.write_finished {
            self.write_finished = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

async fn serve_h2_session<S>(
    stream: S,
    session: CoreSession,
    options: MultiplexServerOptions,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(YAMUX_INITIAL_WINDOW as u32)
        .initial_connection_window_size(MAX_QUEUED_BYTES as u32)
        .max_concurrent_streams(MAX_STREAMS as u32)
        .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
        .max_frame_size(16 * 1024);
    let mut connection = tokio::time::timeout(PREFACE_TIMEOUT, builder.handshake(stream))
        .await
        .context("h2mux handshake timeout")?
        .context("h2mux handshake")?;
    // Zero-stream idle reap, same口径 as frame sessions: an
    // authenticated client holding an h2mux session with no
    // streams must not pin the admission permit forever.
    let active_streams = Arc::new(AtomicUsize::new(0));
    let last_used = Arc::new(AtomicU64::new(monotonic_secs()));
    loop {
        let accepted = tokio::select! {
            _ = session.cancelled() => break Err(anyhow::anyhow!("core session cancelled")),
            _ = tokio::time::sleep(Duration::from_secs(60)) => {
                let idle = monotonic_secs()
                    .saturating_sub(last_used.load(Ordering::Relaxed));
                if active_streams.load(Ordering::Relaxed) == 0
                    && idle >= MUX_ZERO_STREAM_IDLE_TIMEOUT.as_secs()
                {
                    break Ok(());
                }
                continue;
            }
            accepted = connection.accept() => accepted,
        };
        let Some(accepted) = accepted else {
            break Ok(());
        };
        let (request, mut respond) = match accepted {
            Ok(pair) => pair,
            Err(error) => break Err(anyhow::anyhow!("h2mux accept failed: {error}")),
        };
        // The CONNECT authority is not validated: the real
        // sing-mux client (sing-box and mihomo alike) sends the
        // fixed authority "localhost" with no port, and the
        // upstream server ignores the value entirely. It carries
        // no routing or security meaning here -- the session is
        // already authenticated by the carrying protocol and the
        // per-stream destination arrives in-stream -- so any
        // authority opens a mux stream (an absent one is reset
        // by the h2 layer before it reaches here), and the 200
        // still precedes the in-stream request, as the protocol
        // defines. Validating it against the mux destination
        // broke h2mux interop deterministically (400 on every
        // stream).
        if request.method() != http::Method::CONNECT {
            // audit19 L17: gated + bounded debug.
            static GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
            if GATE.allow(Duration::from_secs(1)) {
                tracing::debug!(
                    "refusing h2mux stream method={} authority={:?}",
                    request.method(),
                    request.uri().authority().map(|a| a
                        .as_str()
                        .chars()
                        .take(128)
                        .collect::<String>())
                );
            }
            let response = http::Response::builder()
                .status(http::StatusCode::BAD_REQUEST)
                .body(())
                .expect("static response");
            let _ = respond.send_response(response, true);
            continue;
        }
        let Some(stream_permit) = crate::admission::try_acquire_stream() else {
            if budget_warn_allowed() {
                tracing::warn!("global stream budget exhausted; refusing h2mux stream");
            }
            let response = http::Response::builder()
                .status(http::StatusCode::SERVICE_UNAVAILABLE)
                .body(())
                .expect("static response");
            let _ = respond.send_response(response, true);
            continue;
        };
        let response = http::Response::builder()
            .status(http::StatusCode::OK)
            .body(())
            .expect("static response");
        let send = match respond.send_response(response, false) {
            Ok(send) => send,
            Err(_) => continue,
        };
        let (_, recv) = request.into_parts();
        let session = session.clone();
        active_streams.fetch_add(1, Ordering::Relaxed);
        last_used.store(monotonic_secs(), Ordering::Relaxed);
        let active_streams = active_streams.clone();
        let last_used = last_used.clone();
        crate::client_tasks::spawn_client_task(async move {
            let _stream_permit = stream_permit;
            let mut stream = MuxStream::H2(H2Stream {
                recv,
                send,
                current: Bytes::new(),
                current_pos: 0,
                read_eof: false,
                write_finished: false,
                count_guard: Some(active_streams),
                last_used: Some(last_used),
            });
            if let Err(error) = handle_stream(&mut stream, session, options).await {
                tracing::debug!("h2mux stream failed: {error:#}");
            }
            let _ = stream.shutdown().await;
        });
    }
}

// ---------------------------------------------------------------------
// Per-stream handler: stream request, routing, relay.
// ---------------------------------------------------------------------

struct StreamRequest {
    udp: bool,
    packet_addr: bool,
    destination: ProxyTarget,
}

async fn handle_stream(
    stream: &mut MuxStream,
    session: CoreSession,
    options: MultiplexServerOptions,
) -> Result<()> {
    tracing::debug!("multiplex stream opened");
    let request = tokio::time::timeout(STREAM_REQUEST_TIMEOUT, read_stream_request(stream))
        .await
        .context("multiplex stream request timeout")??;
    if !request.udp
        && matches!(&request.destination, ProxyTarget::Domain(host, _) if host == BRUTAL_EXCHANGE_DOMAIN)
    {
        return handle_brutal_exchange(stream, options).await;
    }
    tracing::debug!(
        "multiplex stream request udp={} dest={}",
        request.udp,
        target_name(&request.destination)
    );
    if request.udp {
        handle_udp_stream(stream, session, request).await
    } else {
        handle_tcp_stream(stream, session, request.destination).await
    }
}

async fn read_stream_request(stream: &mut MuxStream) -> Result<StreamRequest> {
    let flags = stream.read_u16().await.context("read stream flags")?;
    // Unknown flag bits are advisory/future extensions: mask
    // them off instead of refusing the stream (same口径 as
    // Sudoku KIP flags). Only bit0 (UDP) and bit1 (packet
    // address) are defined today.
    let destination = read_socks_addr(stream).await?;
    Ok(StreamRequest {
        udp: flags & 1 != 0,
        packet_addr: flags & 2 != 0,
        destination,
    })
}

async fn read_socks_addr(stream: &mut MuxStream) -> Result<ProxyTarget> {
    let atyp = stream.read_u8().await.context("read stream address type")?;
    let target = match atyp {
        0x01 => {
            let mut octets = [0u8; 4];
            stream
                .read_exact(&mut octets)
                .await
                .context("read IPv4 destination")?;
            let port = stream.read_u16().await.context("read destination port")?;
            ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        0x04 => {
            let mut octets = [0u8; 16];
            stream
                .read_exact(&mut octets)
                .await
                .context("read IPv6 destination")?;
            let port = stream.read_u16().await.context("read destination port")?;
            ProxyTarget::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        0x03 => {
            let len = stream.read_u8().await.context("read domain length")? as usize;
            ensure!(len > 0, "empty multiplex destination domain");
            let mut domain = vec![0u8; len];
            stream
                .read_exact(&mut domain)
                .await
                .context("read domain destination")?;
            let domain = String::from_utf8(domain).context("destination domain is not UTF-8")?;
            let port = stream.read_u16().await.context("read destination port")?;
            ProxyTarget::Domain(domain, port)
        }
        other => bail!("unsupported multiplex address type {other:#x}"),
    };
    Ok(target)
}

fn encode_socks_addr(target: &ProxyTarget) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match target {
        ProxyTarget::Ip(addr) => match addr.ip() {
            IpAddr::V4(ip) => {
                out.push(0x01);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(0x04);
                out.extend_from_slice(&ip.octets());
            }
        },
        ProxyTarget::Domain(host, _) => {
            // Never silently truncate: a truncated domain can
            // resolve to a different host than requested.
            ensure!(
                !host.is_empty() && host.len() <= 255,
                "multiplex target domain length {} out of range",
                host.len()
            );
            out.push(0x03);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    let port = match target {
        ProxyTarget::Ip(addr) => addr.port(),
        ProxyTarget::Domain(_, port) => *port,
    };
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

async fn write_stream_error(stream: &mut MuxStream, message: &str) {
    let message = &message.as_bytes()[..message.len().min(512)];
    let mut out = vec![1u8];
    // uvarint length
    let mut len = message.len() as u64;
    loop {
        let mut byte = (len & 0x7f) as u8;
        len >>= 7;
        if len != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(message);
    let _ = stream.write_all(&out).await;
    let _ = stream.flush().await;
}

async fn handle_tcp_stream(
    stream: &mut MuxStream,
    session: CoreSession,
    destination: ProxyTarget,
) -> Result<()> {
    ensure!(
        !is_mux_destination(&destination),
        "nested multiplex destination is not allowed"
    );
    // Sniffing dial: per-stream payload is inspected for protocol /
    // domain rules exactly like a non-muxed connection, and the
    // destination decision (private-IP block, block toggles, panel
    // routes) is made before any payload reaches the destination.
    let mut remote =
        match crate::server_routing::dial_tcp_routed(&session, &destination, stream).await {
            Ok(remote) => remote,
            Err(error) => {
                tracing::debug!(
                    "multiplex dial {} failed: {error:#}",
                    target_name(&destination)
                );
                write_stream_error(stream, "connection failed").await;
                return Ok(());
            }
        };
    stream
        .write_all(&[0])
        .await
        .context("write stream status")?;
    stream.flush().await.context("flush stream status")?;
    let result = crate::relay::relay_bidirectional_half_closed_counted(
        stream,
        &mut remote,
        session,
        "multiplex",
    )
    .await;
    tracing::debug!("multiplex tcp relay finished: {result:?}");
    result
}

async fn handle_brutal_exchange(
    stream: &mut MuxStream,
    options: MultiplexServerOptions,
) -> Result<()> {
    let _client_receive_bps = tokio::time::timeout(STREAM_REQUEST_TIMEOUT, stream.read_u64())
        .await
        .context("brutal exchange timeout")?
        .context("read brutal request")?;
    // Status byte first (the client's Read goes through the stream
    // response), then the brutal response proper.
    let message = if options.brutal_enabled {
        "TCP Brutal is not supported by this server build"
    } else {
        "brutal is not enabled by the server"
    };
    let mut out = vec![0u8, 0u8]; // stream status ok, brutal ok=false
    let mut len = message.len() as u64;
    loop {
        let mut byte = (len & 0x7f) as u8;
        len >>= 7;
        if len != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(message.as_bytes());
    stream
        .write_all(&out)
        .await
        .context("write brutal response")?;
    stream.flush().await.context("flush brutal response")?;
    Ok(())
}

async fn handle_udp_stream(
    stream: &mut MuxStream,
    session: CoreSession,
    request: StreamRequest,
) -> Result<()> {
    let socket = crate::server_routing::RoutedUdpSocket::bind_dual_stack()
        .await
        .context("bind multiplex UDP")?;
    stream
        .write_all(&[0])
        .await
        .context("write stream status")?;
    stream.flush().await.context("flush stream status")?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Persistent partial-packet buffer: the select below cancels
    // the packet-read future whenever a downlink datagram wins,
    // and a half-read packet must survive that cancellation
    // instead of desynchronising the packet stream.
    let mut packet_reader = UdpPacketReader::default();
    loop {
        tokio::select! {
            _ = session.cancelled() => bail!("core session cancelled"),
            packet = tokio::time::timeout(UDP_IDLE_TIMEOUT, packet_reader.next(&mut reader, request.packet_addr)) => {
                let packet = match packet {
                    Ok(Ok(Some(packet))) => packet,
                    Ok(Ok(None)) => return Ok(()),
                    Ok(Err(error)) => return Err(error),
                    Err(_) => return Ok(()), // idle timeout
                };
                let (destination, payload) = packet;
                let destination = destination.unwrap_or_else(|| request.destination.clone());
                if let Err(error) = socket
                    .send_routed_counted(&session, &destination, &payload)
                    .await
                {
                    tracing::debug!(
                        "multiplex UDP send {} failed: {error:#}",
                        target_name(&destination)
                    );
                    continue;
                }
            }
            received = socket.recv() => {
                let (source, payload) = received.context("receive multiplex UDP")?;
                let mut out = Vec::with_capacity(payload.len() + 32);
                if request.packet_addr {
                    out.extend_from_slice(&encode_socks_addr(&source)?);
                }
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(&payload);
                session.record_download(payload.len()).await?;
                // Exact partial-write refund; a flush failure
                // after the frame was written does not refund
                // (relay flush semantics).
                crate::relay::write_frame_counted(
                    &mut writer,
                    &out,
                    payload.len(),
                    &session,
                    false,
                )
                .await
                .context("write multiplex UDP packet")?;
                writer.flush().await.context("flush multiplex UDP packet")?;
            }
        }
    }
}

#[derive(Default)]
struct UdpPacketReader {
    buffer: Vec<u8>,
}

impl UdpPacketReader {
    async fn next<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        packet_addr: bool,
    ) -> Result<Option<(Option<ProxyTarget>, Vec<u8>)>> {
        loop {
            if let Some((packet, consumed)) = parse_udp_packet(&self.buffer, packet_addr)? {
                self.buffer.drain(..consumed);
                return Ok(Some(packet));
            }
            // Bound the partial packet: max address + u16 payload.
            ensure!(
                self.buffer.len() <= 512 + u16::MAX as usize,
                "multiplex UDP packet exceeds maximum size"
            );
            let mut chunk = [0u8; 16 * 1024];
            let read = reader.read(&mut chunk).await.context("read UDP packet")?;
            if read == 0 {
                if self.buffer.is_empty() {
                    return Ok(None);
                }
                bail!("truncated multiplex UDP packet");
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

/// Parse one packet from the front of `buffer`; `Ok(None)` means
/// more bytes are needed. Pure function so partial packets are
/// never consumed until complete.
type ParsedUdpPacket = ((Option<ProxyTarget>, Vec<u8>), usize);

fn parse_udp_packet(buffer: &[u8], packet_addr: bool) -> Result<Option<ParsedUdpPacket>> {
    let mut offset = 0usize;
    let destination = if packet_addr {
        match parse_socks_addr_slice(buffer)? {
            Some((target, consumed)) => {
                offset = consumed;
                Some(target)
            }
            None => return Ok(None),
        }
    } else {
        None
    };
    if buffer.len() < offset + 2 {
        return Ok(None);
    }
    let length = u16::from_be_bytes([buffer[offset], buffer[offset + 1]]) as usize;
    offset += 2;
    if buffer.len() < offset + length {
        return Ok(None);
    }
    let payload = buffer[offset..offset + length].to_vec();
    Ok(Some(((destination, payload), offset + length)))
}

fn parse_socks_addr_slice(buffer: &[u8]) -> Result<Option<(ProxyTarget, usize)>> {
    let Some(&atyp) = buffer.first() else {
        return Ok(None);
    };
    match atyp {
        0x01 => {
            if buffer.len() < 1 + 4 + 2 {
                return Ok(None);
            }
            let mut octets = [0u8; 4];
            octets.copy_from_slice(&buffer[1..5]);
            let port = u16::from_be_bytes([buffer[5], buffer[6]]);
            Ok(Some((
                ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port)),
                7,
            )))
        }
        0x04 => {
            if buffer.len() < 1 + 16 + 2 {
                return Ok(None);
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buffer[1..17]);
            let port = u16::from_be_bytes([buffer[17], buffer[18]]);
            Ok(Some((
                ProxyTarget::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)),
                19,
            )))
        }
        0x03 => {
            if buffer.len() < 2 {
                return Ok(None);
            }
            let len = buffer[1] as usize;
            ensure!(len > 0, "empty packet destination domain");
            if buffer.len() < 2 + len + 2 {
                return Ok(None);
            }
            let domain = String::from_utf8(buffer[2..2 + len].to_vec())
                .context("packet domain is not UTF-8")?;
            let port = u16::from_be_bytes([buffer[2 + len], buffer[3 + len]]);
            Ok(Some((ProxyTarget::Domain(domain, port), 2 + len + 2)))
        }
        other => bail!("unsupported packet address type {other:#x}"),
    }
}

// ---------------------------------------------------------------------
// Client side: session pool over a carrying-protocol dialer.
// ---------------------------------------------------------------------

use crate::vless_transport::BoxedTransportStream;
use std::future::Future;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MuxProtocol {
    #[default]
    Smux,
    Yamux,
    H2mux,
}

impl MuxProtocol {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "smux" => Ok(Self::Smux),
            "yamux" => Ok(Self::Yamux),
            "h2mux" => Ok(Self::H2mux),
            other => bail!("unsupported multiplex protocol {other:?} (smux/yamux/h2mux)"),
        }
    }

    fn wire_id(self) -> u8 {
        match self {
            Self::Smux => PROTO_SMUX,
            Self::Yamux => PROTO_YAMUX,
            Self::H2mux => PROTO_H2MUX,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MultiplexClientOptions {
    pub enabled: bool,
    pub protocol: MuxProtocol,
    pub max_connections: u32,
    pub min_streams: u32,
    pub max_streams: u32,
    pub padding: bool,
    pub brutal_enabled: bool,
}

impl MultiplexClientOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.max_connections <= 1024,
            "multiplex max_connections must be at most 1024"
        );
        ensure!(
            self.max_streams as usize <= MAX_STREAMS,
            "multiplex max_streams exceeds {MAX_STREAMS}"
        );
        ensure!(
            self.min_streams as usize <= MAX_STREAMS
                && (self.max_streams == 0 || self.min_streams <= self.max_streams),
            "multiplex min_streams must not exceed max_streams"
        );
        ensure!(
            !self.brutal_enabled,
            "multiplex brutal (TCP Brutal) is not implemented in this build; \
             it requires the Linux tcp-brutal kernel module"
        );
        Ok(())
    }
}

/// Dials the carrying protocol to the mux destination
/// (`sp.mux.sing-box.arpa:444`) with its handshake completed; the
/// returned stream is ready for the mux preface.
pub type MuxDialer = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<BoxedTransportStream>> + Send>> + Send + Sync,
>;

enum ClientSession {
    Frame {
        ctx: Arc<FrameCtx>,
        next_id: AtomicU32,
        /// Reserved stream slots (in-flight opens + live streams).
        reserved: Arc<AtomicUsize>,
        dead: Arc<AtomicBool>,
        /// Writer/reader task handles: both tasks hold the ctx
        /// (which holds the queue senders), so without aborting
        /// them a dead or dropped session leaks task+connection.
        tasks: Vec<tokio::task::AbortHandle>,
    },
    H2 {
        send: tokio::sync::Mutex<h2::client::SendRequest<Bytes>>,
        streams: Arc<AtomicUsize>,
        dead: Arc<AtomicBool>,
        last_used: Arc<AtomicU64>,
        /// Connection driver task (audit13 L-09): dropping the
        /// session aborts it like the Frame variant instead of
        /// waiting out the 600s zero-stream idle reap.
        driver: tokio::task::AbortHandle,
    },
}

/// Atomically reserve one stream slot under `capacity`.
/// Check-then-increment across an await (the old pool flow:
/// observe count, return session, increment when the stream was
/// finally created) let concurrent opens all pass the check and
/// overshoot max_streams.
fn try_reserve_slot(counter: &Arc<AtomicUsize>, capacity: usize) -> bool {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        if current >= capacity {
            return false;
        }
        match counter.compare_exchange_weak(
            current,
            current + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

/// RAII stream-slot reservation: released on drop unless taken
/// over by the created stream's count guard.
struct StreamSlot {
    counter: Option<Arc<AtomicUsize>>,
}

impl StreamSlot {
    fn take(&mut self) -> Option<Arc<AtomicUsize>> {
        self.counter.take()
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        if let Some(counter) = &self.counter {
            counter.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Drop for ClientSession {
    fn drop(&mut self) {
        match self {
            Self::Frame { tasks, .. } => {
                for task in tasks.drain(..) {
                    task.abort();
                }
            }
            Self::H2 { driver, .. } => driver.abort(),
        }
    }
}

impl ClientSession {
    fn stream_count(&self) -> usize {
        match self {
            Self::Frame { reserved, .. } => reserved.load(Ordering::Relaxed),
            Self::H2 { streams, .. } => streams.load(Ordering::Relaxed),
        }
    }

    fn try_reserve(&self, capacity: usize) -> Option<StreamSlot> {
        let counter = match self {
            Self::Frame { reserved, .. } => reserved,
            Self::H2 { streams, .. } => streams,
        };
        try_reserve_slot(counter, capacity).then(|| StreamSlot {
            counter: Some(counter.clone()),
        })
    }

    fn is_dead(&self) -> bool {
        match self {
            Self::Frame { dead, ctx, .. } => {
                dead.load(Ordering::Relaxed) || ctx.writer_closed.load(Ordering::Relaxed)
            }
            Self::H2 { dead, .. } => dead.load(Ordering::Relaxed),
        }
    }
}

pub struct MuxClientPool {
    options: MultiplexClientOptions,
    dialer: MuxDialer,
    sessions: tokio::sync::Mutex<Vec<Arc<ClientSession>>>,
}

impl std::fmt::Debug for MuxClientPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxClientPool")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl MuxClientPool {
    pub fn new(options: MultiplexClientOptions, dialer: MuxDialer) -> Result<Arc<Self>> {
        options.validate()?;
        ensure!(
            options.enabled,
            "multiplex client pool requires enabled options"
        );
        Ok(Arc::new(Self {
            options,
            dialer,
            sessions: tokio::sync::Mutex::new(Vec::new()),
        }))
    }

    fn session_capacity(&self) -> usize {
        if self.options.max_streams > 0 {
            (self.options.max_streams as usize).min(MAX_STREAMS)
        } else {
            MAX_STREAMS
        }
    }

    /// Pick (or dial) a session and atomically reserve one stream
    /// slot on it before returning, so concurrent opens cannot
    /// overshoot the per-session capacity between selection and
    /// stream creation.
    async fn session(&self) -> Result<(Arc<ClientSession>, StreamSlot)> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            {
                let mut sessions = self.sessions.lock().await;
                sessions.retain(|session| !session.is_dead());
                let capacity = self.session_capacity();
                // Prefer the least-loaded session with room, unless
                // min_streams asks to spread onto a fresh connection.
                let spread = self.options.min_streams > 0
                    && sessions
                        .iter()
                        .all(|session| session.stream_count() >= self.options.min_streams as usize)
                    && !sessions.is_empty();
                let max_connections = if self.options.max_connections > 0 {
                    self.options.max_connections as usize
                } else {
                    64
                };
                if !spread || sessions.len() >= max_connections {
                    let mut candidates: Vec<&Arc<ClientSession>> = sessions.iter().collect();
                    candidates.sort_by_key(|session| session.stream_count());
                    for session in candidates {
                        if let Some(slot) = session.try_reserve(capacity) {
                            return Ok((session.clone(), slot));
                        }
                    }
                }
                if sessions.len() < max_connections {
                    // Dial while holding the pool lock so concurrent
                    // opens share the new session instead of racing
                    // to create several (dial is loopback-fast in
                    // the RsNode topology; correctness over latency).
                    let session = tokio::time::timeout_at(deadline, self.dial_session())
                        .await
                        .map_err(|_| anyhow::anyhow!("multiplex dial timed out"))??;
                    sessions.push(session.clone());
                    if let Some(slot) = session.try_reserve(capacity) {
                        return Ok((session, slot));
                    }
                }
            }
            ensure!(
                tokio::time::Instant::now() < deadline,
                "multiplex pool exhausted (max_connections/max_streams reached)"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn dial_session(&self) -> Result<Arc<ClientSession>> {
        let mut stream = (self.dialer)()
            .await
            .context("dial multiplex carrying connection")?;
        // Preface: version 1, protocol, padding flag (+ padding).
        let mut preface = vec![
            1u8,
            self.options.protocol.wire_id(),
            u8::from(self.options.padding),
        ];
        if self.options.padding {
            let pad_len = 256u16;
            preface.extend_from_slice(&pad_len.to_be_bytes());
            // Random padding, not a 256-zero fingerprint.
            let start = preface.len();
            preface.resize(start + pad_len as usize, 0);
            let _ = getrandom::fill(&mut preface[start..]);
        }
        stream
            .write_all(&preface)
            .await
            .context("write multiplex preface")?;
        stream.flush().await.context("flush multiplex preface")?;
        match self.options.protocol {
            MuxProtocol::H2mux => {
                let stream: BoxedTransportStream = if self.options.padding {
                    Box::new(PaddingStream::new(stream))
                } else {
                    stream
                };
                let mut builder = h2::client::Builder::new();
                builder.max_header_list_size(H2_MAX_HEADER_LIST_SIZE);
                let (send, connection) = builder
                    .handshake(stream)
                    .await
                    .context("h2mux client handshake")?;
                let dead = Arc::new(AtomicBool::new(false));
                let streams = Arc::new(AtomicUsize::new(0));
                let last_used = Arc::new(AtomicU64::new(monotonic_secs()));
                let driver_dead = dead.clone();
                let driver_streams = streams.clone();
                let driver_last_used = last_used.clone();
                let driver = crate::client_tasks::spawn_client_task(async move {
                    // Zero-stream idle reap: dropping the
                    // connection future closes the transport;
                    // pool retain(is_dead) then evicts it.
                    let idle_reap = async {
                        loop {
                            tokio::time::sleep(Duration::from_secs(60)).await;
                            let idle = monotonic_secs()
                                .saturating_sub(driver_last_used.load(Ordering::Relaxed));
                            if driver_streams.load(Ordering::Relaxed) == 0
                                && idle >= MUX_ZERO_STREAM_IDLE_TIMEOUT.as_secs()
                            {
                                return;
                            }
                        }
                    };
                    tokio::select! {
                        _ = connection => {}
                        _ = idle_reap => {}
                    }
                    driver_dead.store(true, Ordering::Relaxed);
                });
                Ok(Arc::new(ClientSession::H2 {
                    send: tokio::sync::Mutex::new(send),
                    streams,
                    dead,
                    last_used,
                    driver: driver.abort_handle(),
                }))
            }
            MuxProtocol::Smux | MuxProtocol::Yamux => {
                let protocol = if self.options.protocol == MuxProtocol::Smux {
                    FrameProtocol::Smux
                } else {
                    FrameProtocol::Yamux
                };
                if self.options.padding {
                    let stream = PaddingStream::new(stream);
                    Ok(Arc::new(start_frame_client_session(stream, protocol)))
                } else {
                    Ok(Arc::new(start_frame_client_session(stream, protocol)))
                }
            }
        }
    }

    /// Open a TCP stream to `target` through the pool; the server
    /// status byte is consumed, so errors surface here.
    pub async fn open_tcp(
        &self,
        target: &ProxyTarget,
    ) -> Result<Box<dyn crate::vless_transport::TransportStream>> {
        let mut stream = self.open_stream(0, target).await?;
        read_stream_status(&mut stream).await?;
        Ok(stream)
    }

    /// Open a UDP stream with per-packet addresses.
    pub async fn open_udp(&self) -> Result<MuxUdpStream> {
        let destination = ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        let mut stream = self.open_stream(1 | 2, &destination).await?;
        read_stream_status(&mut stream).await?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(MuxUdpStream {
            packet_reader: UdpPacketReader::default(),
            reader,
            writer,
        })
    }

    async fn open_stream(
        &self,
        flags: u16,
        target: &ProxyTarget,
    ) -> Result<Box<dyn crate::vless_transport::TransportStream>> {
        let (session, mut slot) = self.session().await?;
        let mut stream: Box<dyn crate::vless_transport::TransportStream> = match &*session {
            ClientSession::Frame { ctx, next_id, .. } => {
                // Allocate an id that is not currently registered:
                // after u32 wraparound a blind fetch_add could
                // reissue a live stream's id and the insert would
                // evict it. Skipping in-use ids under the table
                // lock makes registration atomic with allocation.
                let (data_tx, data_rx) = mpsc::unbounded_channel();
                let (id, shared) = {
                    let mut streams = ctx.lock_streams();
                    loop {
                        let id = next_id.fetch_add(2, Ordering::Relaxed);
                        if id == 0 || streams.contains_key(&id) {
                            continue;
                        }
                        let shared = Arc::new(StreamShared {
                            id,
                            state: Mutex::new(FlowState::new()),
                            notify_arc: Arc::new(Notify::new()),
                            ctx: Arc::downgrade(ctx),
                            data_tx,
                        });
                        streams.insert(id, shared.clone());
                        break (id, shared);
                    }
                };
                let syn = match ctx.protocol {
                    FrameProtocol::Smux => encode_smux_frame(2, 0, id, &[]),
                    FrameProtocol::Yamux => encode_yamux_header(1, 1, id, 0, &[]),
                };
                if !ctx.send_control(syn) {
                    ctx.remove_stream_if_current(&shared);
                    bail!("multiplex control queue full; SYN not sent");
                }
                Box::new(FrameStream {
                    shared,
                    rx: data_rx,
                    current: Bytes::new(),
                    current_pos: 0,
                    read_eof: false,
                    count_guard: slot.take(),
                })
            }
            ClientSession::H2 {
                send,
                streams,
                last_used,
                ..
            } => {
                last_used.store(monotonic_secs(), Ordering::Relaxed);
                // Match the sing-mux wire shape: the upstream
                // client sends the fixed CONNECT authority
                // "localhost" (no port), not the mux destination.
                let request = http::Request::builder()
                    .method(http::Method::CONNECT)
                    .uri("localhost")
                    .body(())
                    .context("build h2mux CONNECT request")?;
                // Clone the SendRequest under the lock, then
                // wait for stream credit WITHOUT holding it
                // (audit13 L-07): concurrent opens on this
                // session no longer serialize behind one
                // ready() wait. Each ready clone issues its
                // own request.
                let send_clone = send.lock().await.clone();
                let mut ready = tokio::time::timeout(STREAM_REQUEST_TIMEOUT, send_clone.ready())
                    .await
                    .context("h2mux connection ready timeout")?
                    .context("h2mux connection not ready")?;
                let (response, send_stream) = ready
                    .send_request(request, false)
                    .context("send h2mux CONNECT request")?;
                let response = tokio::time::timeout(STREAM_REQUEST_TIMEOUT, response)
                    .await
                    .context("h2mux CONNECT response timeout")?
                    .context("h2mux CONNECT failed")?;
                ensure!(
                    response.status().is_success(),
                    "h2mux CONNECT rejected with {}",
                    response.status()
                );
                let (_, recv) = response.into_parts();
                // Slot was reserved atomically at selection time;
                // the stream guard now owns releasing it.
                let _ = streams;
                let count_guard = slot.take();
                Box::new(H2Stream {
                    recv,
                    send: send_stream,
                    current: Bytes::new(),
                    current_pos: 0,
                    read_eof: false,
                    write_finished: false,
                    count_guard,
                    last_used: Some(last_used.clone()),
                })
            }
        };
        let mut request = Vec::with_capacity(32);
        request.extend_from_slice(&flags.to_be_bytes());
        request.extend_from_slice(&encode_socks_addr(target)?);
        tokio::time::timeout(STREAM_REQUEST_TIMEOUT, async {
            stream
                .write_all(&request)
                .await
                .context("write multiplex stream request")?;
            stream
                .flush()
                .await
                .context("flush multiplex stream request")
        })
        .await
        .context("write multiplex stream request timed out")??;
        Ok(stream)
    }
}

async fn read_stream_status(
    stream: &mut Box<dyn crate::vless_transport::TransportStream>,
) -> Result<()> {
    // One deadline for status byte *and* the error length/message:
    // timing only the status byte let a peer dribble the error
    // message forever and pin the open call.
    tokio::time::timeout(STREAM_REQUEST_TIMEOUT, async {
        let status = stream
            .read_u8()
            .await
            .context("read multiplex stream status")?;
        if status == 0 {
            return Ok(());
        }
        // Error: uvarint length + message.
        let mut len: u64 = 0;
        let mut shift = 0;
        loop {
            let byte = stream
                .read_u8()
                .await
                .context("read multiplex error length")?;
            len |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
            ensure!(shift < 64, "multiplex error length overflow");
        }
        ensure!(len <= 4096, "multiplex error message too large");
        let mut message = vec![0u8; len as usize];
        stream
            .read_exact(&mut message)
            .await
            .context("read multiplex error message")?;
        bail!(
            "multiplex stream rejected: {}",
            String::from_utf8_lossy(&message)
        )
    })
    .await
    .context("multiplex stream status timeout")?
}

/// UDP over a mux stream with per-packet addresses.
pub struct MuxUdpStream {
    packet_reader: UdpPacketReader,
    reader: tokio::io::ReadHalf<Box<dyn crate::vless_transport::TransportStream>>,
    writer: tokio::io::WriteHalf<Box<dyn crate::vless_transport::TransportStream>>,
}

impl MuxUdpStream {
    pub async fn send_packet(&mut self, target: &ProxyTarget, payload: &[u8]) -> Result<()> {
        ensure!(
            payload.len() <= u16::MAX as usize,
            "multiplex UDP packet too large"
        );
        let mut out = Vec::with_capacity(payload.len() + 32);
        out.extend_from_slice(&encode_socks_addr(target)?);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        self.writer
            .write_all(&out)
            .await
            .context("write multiplex UDP packet")?;
        self.writer
            .flush()
            .await
            .context("flush multiplex UDP packet")
    }

    pub async fn recv_packet(&mut self) -> Result<Option<(ProxyTarget, Vec<u8>)>> {
        match self.packet_reader.next(&mut self.reader, true).await? {
            Some((Some(source), payload)) => Ok(Some((source, payload))),
            Some((None, _)) => bail!("multiplex UDP packet without source address"),
            None => Ok(None),
        }
    }
}

fn start_frame_client_session<S>(stream: S, protocol: FrameProtocol) -> ClientSession
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (frame_tx, mut frame_rx) = mpsc::channel::<QueuedFrame>(256);
    let (control_tx, mut control_rx) = mpsc::channel::<Bytes>(CONTROL_QUEUE_FRAMES);
    let ctx = Arc::new(FrameCtx {
        protocol,
        // Client speaks smux v2 (flow control), like sing-box.
        smux_version: AtomicU8::new(2),
        frame_tx,
        bill_session: None,
        control_tx,
        writer_closed: AtomicBool::new(false),
        writer_closed_notify: Notify::new(),
        streams: Mutex::new(HashMap::new()),
        queued_bytes: AtomicUsize::new(0),
        queued_notify: Notify::new(),
        write_notify_arc: Arc::new(Notify::new()),
        write_waiters: Mutex::new(Vec::new()),
        last_frame_secs: AtomicU64::new(monotonic_secs()),
    });
    let dead = Arc::new(AtomicBool::new(false));
    let writer_task = {
        let ctx = ctx.clone();
        let dead = dead.clone();
        crate::client_tasks::spawn_client_task(async move {
            // Abort-safe: pool drop aborts this task, skipping
            // its tail; the guard still marks writer-closed and
            // dead so waiters wake (audit12 M-03).
            struct WriterGuard {
                ctx: Arc<FrameCtx>,
                dead: Arc<AtomicBool>,
            }
            impl Drop for WriterGuard {
                fn drop(&mut self) {
                    self.ctx.mark_writer_closed();
                    self.dead.store(true, Ordering::Relaxed);
                }
            }
            let _guard = WriterGuard {
                ctx: ctx.clone(),
                dead: dead.clone(),
            };
            let mut control_streak = 0usize;
            loop {
                // Control-first with the same streak cap as the
                // server writer: a ping/window-update flood
                // from a faulty upstream must not starve data.
                let frame = if control_streak >= 16 {
                    match frame_rx.try_recv() {
                        Ok(frame) => {
                            control_streak = 0;
                            frame.bytes
                        }
                        Err(_) => {
                            control_streak = 0;
                            tokio::select! {
                                biased;
                                control = control_rx.recv() => match control {
                                    Some(frame) => frame,
                                    None => break,
                                },
                                frame = frame_rx.recv() => match frame {
                                    Some(frame) => frame.bytes,
                                    None => break,
                                },
                            }
                        }
                    }
                } else {
                    tokio::select! {
                        biased;
                        control = control_rx.recv() => match control {
                            Some(frame) => {
                                control_streak += 1;
                                frame
                            }
                            None => break,
                        },
                        frame = frame_rx.recv() => match frame {
                            Some(frame) => {
                                control_streak = 0;
                                frame.bytes
                            }
                            None => break,
                        },
                    }
                };
                // Bounded write (audit14 L-11): a poisoned
                // session whose upstream stops reading is
                // marked dead by the guard instead of being
                // reselected from the pool forever.
                let write_result = tokio::time::timeout(Duration::from_secs(30), async {
                    writer.write_all(&frame).await?;
                    writer.flush().await
                })
                .await;
                if !matches!(write_result, Ok(Ok(()))) {
                    break;
                }
                let waiters = {
                    let mut waiters = ctx
                        .write_waiters
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    std::mem::take(&mut *waiters)
                };
                for waker in waiters {
                    waker.wake();
                }
            }
            ctx.mark_writer_closed();
            dead.store(true, Ordering::Relaxed);
            let _ = tokio::time::timeout(Duration::from_secs(5), writer.shutdown()).await;
        })
    };
    let writer_abort = writer_task.abort_handle();
    let reader_task = {
        let ctx = ctx.clone();
        let dead = dead.clone();
        crate::client_tasks::spawn_client_task(async move {
            // Abort-safe cleanup: pool drop aborts reader+writer
            // together; without the guard the reset sweep below
            // could be skipped and live stream poll_reads park
            // forever (audit12 M-03).
            struct ReaderGuard {
                ctx: Arc<FrameCtx>,
                dead: Arc<AtomicBool>,
                writer_abort: tokio::task::AbortHandle,
            }
            impl Drop for ReaderGuard {
                fn drop(&mut self) {
                    self.writer_abort.abort();
                    self.dead.store(true, Ordering::Relaxed);
                    let streams: Vec<Arc<StreamShared>> = self
                        .ctx
                        .lock_streams()
                        .drain()
                        .map(|(_, value)| value)
                        .collect();
                    for shared in streams {
                        {
                            let mut state = shared.state.lock().unwrap_or_else(|e| e.into_inner());
                            state.reset = true;
                        }
                        let _ = shared.data_tx.send(ReadEvent::Reset);
                        shared.wake_writers();
                    }
                }
            }
            let _guard = ReaderGuard {
                ctx: ctx.clone(),
                dead: dead.clone(),
                writer_abort,
            };
            tokio::select! {
                _ = client_frame_reader_loop(&mut reader, &ctx) => {}
                _ = mux_zero_stream_idle_watchdog(ctx.clone()) => {}
            }
        })
    };
    ClientSession::Frame {
        ctx,
        next_id: AtomicU32::new(1),
        reserved: Arc::new(AtomicUsize::new(0)),
        dead,
        tasks: vec![writer_task.abort_handle(), reader_task.abort_handle()],
    }
}

async fn client_frame_reader_loop<R: AsyncRead + Unpin>(
    reader: &mut R,
    ctx: &Arc<FrameCtx>,
) -> Result<()> {
    loop {
        // Enable-before-check, same lost-wakeup guard as the
        // server reader: a drain + notify_waiters landing between
        // the load and the notified() registration would park
        // this reader permanently (no cancellation branch here).
        loop {
            let queued = ctx.queued_notify.notified();
            tokio::pin!(queued);
            queued.as_mut().enable();
            if ctx.queued_bytes.load(Ordering::Relaxed) < MAX_QUEUED_BYTES {
                break;
            }
            if ctx.writer_closed.load(Ordering::Relaxed) {
                bail!("multiplex writer closed");
            }
            let writer_closed = ctx.writer_closed_notify.notified();
            tokio::pin!(writer_closed);
            writer_closed.as_mut().enable();
            if ctx.writer_closed.load(Ordering::Relaxed) {
                bail!("multiplex writer closed");
            }
            tokio::select! {
                _ = &mut writer_closed => bail!("multiplex writer closed"),
                _ = &mut queued => {}
            }
        }
        let writer_closed = ctx.writer_closed_notify.notified();
        tokio::pin!(writer_closed);
        writer_closed.as_mut().enable();
        if ctx.writer_closed.load(Ordering::Relaxed) {
            bail!("multiplex writer closed");
        }
        let header = tokio::select! {
            _ = &mut writer_closed => bail!("multiplex writer closed"),
            header = read_frame_header(reader, ctx.protocol) => header?,
        };
        let Some(header) = header else {
            return Ok(());
        };
        ctx.last_frame_secs
            .store(monotonic_secs(), Ordering::Relaxed);
        match ctx.protocol {
            FrameProtocol::Smux => {
                ensure!(
                    matches!(header.version, 1 | 2),
                    "unsupported smux version {}",
                    header.version
                );
                match header.kind {
                    1 => {
                        // Mirror the server reader: FIN/NOP carry
                        // no payload; a nonzero length would
                        // desynchronise the frame stream.
                        ensure!(header.length == 0, "smux FIN with payload");
                        if let Some(shared) = get_stream(ctx, header.id) {
                            let first_fin = {
                                let mut state =
                                    shared.state.lock().unwrap_or_else(|e| e.into_inner());
                                let first = !state.fin_received;
                                state.fin_received = true;
                                first
                            };
                            // Duplicate FINs must not pile into
                            // the unbounded read queue.
                            if first_fin {
                                let _ = shared.data_tx.send(ReadEvent::Fin);
                            }
                            shared.wake_writers();
                            // Keep the table entry until local
                            // drop: window updates (UPD) for a
                            // still-uploading stream must not be
                            // discarded after peer FIN.
                        }
                    }
                    2 => {
                        let payload =
                            read_payload(reader, header.length as usize, ctx, None).await?;
                        if payload.is_empty() {
                            continue;
                        }
                        if let Some(shared) = get_stream(ctx, header.id) {
                            {
                                let mut state =
                                    shared.state.lock().unwrap_or_else(|e| e.into_inner());
                                ensure!(
                                    !state.fin_received,
                                    "smux data after FIN on stream {}",
                                    header.id
                                );
                                state.received += payload.len() as u64;
                                if header.version == 2 {
                                    let buffered = state.received - state.consumed;
                                    ensure!(
                                        buffered
                                            <= (SMUX_V2_INITIAL_PEER_WINDOW + SMUX_V2_WINDOW)
                                                as u64,
                                        "smux v2 receive window exceeded on stream {}",
                                        header.id
                                    );
                                }
                            }
                            deliver_data(ctx, &shared, payload).await?;
                        }
                    }
                    3 => {
                        ensure!(header.length == 0, "smux NOP with payload");
                    }
                    4 => {
                        ensure!(header.version == 2, "smux UPD in version 1 session");
                        ensure!(header.length == 8, "smux UPD length {}", header.length);
                        let payload = read_payload(reader, 8, ctx, None).await?;
                        let consumed =
                            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                        let window =
                            u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
                        ensure!(
                            window as i64 <= MAX_PEER_WINDOW,
                            "smux peer window too large: {window}"
                        );
                        if let Some(shared) = get_stream(ctx, header.id) {
                            {
                                let mut state =
                                    shared.state.lock().unwrap_or_else(|e| e.into_inner());
                                let inflight = state.written.wrapping_sub(consumed) as i32;
                                ensure!(inflight >= 0, "smux peer consumed more than written");
                                ensure!(
                                    consumed.wrapping_sub(state.peer_consumed) as i32 >= 0,
                                    "smux peer consumed rolled back"
                                );
                                state.peer_consumed = consumed;
                                state.peer_window = window;
                            }
                            shared.wake_writers();
                        }
                    }
                    other => bail!("unsupported smux command {other} from server"),
                }
            }
            FrameProtocol::Yamux => {
                ensure!(
                    header.version == 0,
                    "unsupported yamux version {}",
                    header.version
                );
                // Unknown flag bits masked (see server side).
                let header = FrameHeader {
                    flags: header.flags & 0x000f,
                    ..header
                };
                match header.kind {
                    2 => {
                        if header.flags & 1 != 0 {
                            ctx.send_ping_ack(encode_yamux_header(2, 2, 0, header.length, &[]));
                        }
                    }
                    3 => return Ok(()), // goaway
                    0 | 1 => {
                        // The server never opens streams to us; a
                        // SYN here is a protocol violation, not a
                        // stream to adopt.
                        ensure!(
                            header.flags & 1 == 0,
                            "yamux SYN from server on stream {}",
                            header.id
                        );
                        let shared = get_stream(ctx, header.id);
                        if header.kind == 1 {
                            if let Some(shared) = &shared {
                                if header.flags & 8 != 0 {
                                    reset_stream(ctx, shared).await;
                                } else if header.length > 0 {
                                    {
                                        let mut state =
                                            shared.state.lock().unwrap_or_else(|e| e.into_inner());
                                        state.send_window += header.length as i64;
                                        ensure!(
                                            state.send_window <= MAX_PEER_WINDOW,
                                            "yamux send window overflow on stream {}",
                                            header.id
                                        );
                                    }
                                    shared.wake_writers();
                                }
                            }
                            continue;
                        }
                        ensure!(
                            header.length <= YAMUX_MAX_FRAME,
                            "yamux frame too large: {}",
                            header.length
                        );
                        let payload = if header.length > 0 {
                            read_payload(reader, header.length as usize, ctx, None).await?
                        } else {
                            Bytes::new()
                        };
                        let Some(shared) = shared else {
                            continue;
                        };
                        if header.flags & 8 != 0 {
                            reset_stream(ctx, &shared).await;
                            continue;
                        }
                        if !payload.is_empty() {
                            {
                                let mut state =
                                    shared.state.lock().unwrap_or_else(|e| e.into_inner());
                                ensure!(
                                    !state.fin_received,
                                    "yamux data after FIN on stream {}",
                                    header.id
                                );
                                state.received += payload.len() as u64;
                                let buffered = state.received - state.consumed;
                                ensure!(
                                    buffered <= YAMUX_INITIAL_WINDOW as u64,
                                    "yamux receive window exceeded on stream {}",
                                    header.id
                                );
                            }
                            deliver_data(ctx, &shared, payload).await?;
                        }
                        if header.flags & 4 != 0 {
                            let first_fin = {
                                let mut state =
                                    shared.state.lock().unwrap_or_else(|e| e.into_inner());
                                let first = !state.fin_received;
                                state.fin_received = true;
                                first
                            };
                            if first_fin {
                                let _ = shared.data_tx.send(ReadEvent::Fin);
                            }
                            shared.wake_writers();
                            // Keep entry until local drop so
                            // window updates still land.
                        }
                    }
                    other => bail!("unsupported yamux frame type {other} from server"),
                }
            }
        }
    }
}

/// Serve one SOCKS UDP ASSOCIATE through a mux pool (billing via
/// the core session, exactly like protocol-native UDP paths).
pub async fn serve_socks_udp_associate(
    mut control: tokio::net::TcpStream,
    pool: &MuxClientPool,
    session: CoreSession,
) -> Result<()> {
    let bind_ip = crate::protocol::associate_bind_ip(control.local_addr()?.ip());
    let local = Arc::new(
        tokio::net::UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .context("bind multiplex SOCKS UDP associate socket")?,
    );
    // Open upstream before reporting success.
    let mut mux = pool.open_udp().await?;
    crate::socks::write_reply_with_bind(
        &mut control,
        crate::socks::REPLY_SUCCEEDED,
        local.local_addr()?,
    )
    .await?;
    let control_ip = control.peer_addr().map(|addr| addr.ip()).ok();
    let mut client: Option<SocketAddr> = None;
    let mut last_activity = std::time::Instant::now();
    let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 512);
    let mut control_byte = [0u8; 1];
    loop {
        tokio::select! {
            _ = session.cancelled() => bail!("core session cancelled"),
            _ = tokio::time::sleep(Duration::from_secs(15)) => {
                if last_activity.elapsed() >= UDP_IDLE_TIMEOUT {
                    return Ok(());
                }
                continue;
            }
            received = local.recv_from(&mut buffer) => {
                let (read, from) = received.context("receive multiplex SOCKS UDP packet")?;
                // Only the control connection's IP may use the
                // association (fail-closed), and the reply
                // client locks only on a parsed packet.
                if !crate::protocol::udp_peer_allowed(control_ip, from.ip()) {
                    continue;
                }
                let Ok((target, payload)) =
                    crate::uot::parse_socks_udp_packet(&buffer[..read])
                else {
                    continue;
                };
                match client {
                    None => client = Some(from),
                    Some(addr) if addr != from => continue,
                    _ => {}
                }
                last_activity = std::time::Instant::now();
                let payload = payload.to_vec();
                session.record_upload(payload.len()).await?;
                if mux.send_packet(&target, &payload).await.is_err() {
                    session.unrecord_upload(payload.len());
                    bail!("multiplex UDP send failed");
                }
            }
            packet = mux.recv_packet() => {
                let Some((source, payload)) = packet? else {
                    return Ok(());
                };
                last_activity = std::time::Instant::now();
                if let Some(client) = client {
                    session.record_download(payload.len()).await?;
                    let encoded = match crate::uot::encode_socks_udp_packet(&source, &payload) {
                        Ok(encoded) => encoded,
                        Err(_) => {
                            session.unrecord_download(payload.len());
                            continue;
                        }
                    };
                    if local.send_to(&encoded, client).await.is_err() {
                        session.unrecord_download(payload.len());
                    }
                }
            }
            read = control.read(&mut control_byte) => {
                if matches!(read, Ok(0) | Err(_)) {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
