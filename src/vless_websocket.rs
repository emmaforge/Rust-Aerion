use crate::vless_http;
use crate::vless_transport::VlessTransportConfig;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose};
use sha1::{Digest, Sha1};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll, ready};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf, split,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

const OPCODE_CONTINUATION: u8 = 0x0;
const OPCODE_TEXT: u8 = 0x1;
const OPCODE_BINARY: u8 = 0x2;
const OPCODE_CLOSE: u8 = 0x8;
const OPCODE_PING: u8 = 0x9;
const OPCODE_PONG: u8 = 0xa;
/// Single-frame cap. Normal clients frame at <=64 KiB; 2 MiB is
/// generous headroom while bounding pre-auth memory per frame.
const MAX_WEBSOCKET_FRAME: usize = 2 * 1024 * 1024;
/// Queued inbound byte budget per connection (reader task ->
/// consumer), so queue depth cannot multiply frame size into
/// unbounded pre-auth memory.
const MAX_QUEUED_INBOUND_BYTES: usize = 4 * 1024 * 1024;
/// Queued outbound byte budget per connection (producer ->
/// writer task). The frame-count queue alone let 64 queued
/// 128 KiB relay frames pin ~8 MiB per slow client before any
/// backpressure; the byte budget (same shape as AnyTLS /
/// vless_mux) caps queued outbound memory at ~4 MiB, with at
/// most one additional pending frame held by the producer while
/// it waits for budget. Control frames (pong/close, <=125 B
/// payload) bypass the budget so shutdown is never gated on
/// draining data first; channel FIFO still orders them after
/// queued data.
const MAX_QUEUED_OUTBOUND_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy)]
enum WebSocketRole {
    Client,
    Server,
}

type BudgetWaitFuture = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<OwnedSemaphorePermit, tokio::sync::AcquireError>>
            + Send,
    >,
>;
type ReserveWaitFuture = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    tokio::sync::mpsc::OwnedPermit<WriterMsg>,
                    tokio::sync::mpsc::error::SendError<()>,
                >,
            > + Send,
    >,
>;

pub struct WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    reader: mpsc::Receiver<Result<(Vec<u8>, OwnedSemaphorePermit), String>>,
    current: Vec<u8>,
    current_pos: usize,
    current_permit: Option<OwnedSemaphorePermit>,
    /// All outbound frames (data, pong replies from the reader
    /// task, close) go through one writer task so frames never
    /// interleave on the wire.
    writer_tx: mpsc::Sender<WriterMsg>,
    outbound_budget: Arc<Semaphore>,
    role: WebSocketRole,
    /// (frame, budgeted): data frames acquire outbound budget
    /// before queueing; the close frame does not.
    pending_frame: Option<(Vec<u8>, bool)>,
    pending_permit: Option<OwnedSemaphorePermit>,
    budget_wait: Option<BudgetWaitFuture>,
    pending_payload_len: Option<usize>,
    reserve_wait: Option<ReserveWaitFuture>,
    flush_wait: Option<oneshot::Receiver<()>>,
    shutdown_wait: Option<oneshot::Receiver<()>>,
    close_sent: bool,
    read_task: tokio::task::JoinHandle<()>,
    write_task: tokio::task::JoinHandle<()>,
    _marker: std::marker::PhantomData<S>,
}

enum WriterMsg {
    /// The permit (data frames) is held until the frame has
    /// been written, so queued + in-flight bytes are budgeted.
    Frame(Vec<u8>, Option<OwnedSemaphorePermit>),
    Flush(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Drop for WebSocketStream<S> {
    fn drop(&mut self) {
        self.read_task.abort();
        self.write_task.abort();
    }
}

async fn run_writer<S>(mut writer: WriteHalf<S>, mut messages: mpsc::Receiver<WriterMsg>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    while let Some(message) = messages.recv().await {
        match message {
            WriterMsg::Frame(frame, _permit) => {
                if writer.write_all(&frame).await.is_err() {
                    return;
                }
                // Drain queued frames before flushing once.
                loop {
                    match messages.try_recv() {
                        Ok(WriterMsg::Frame(frame, _permit)) => {
                            if writer.write_all(&frame).await.is_err() {
                                return;
                            }
                        }
                        Ok(WriterMsg::Flush(ack)) => {
                            let _ = writer.flush().await;
                            let _ = ack.send(());
                        }
                        Ok(WriterMsg::Shutdown(ack)) => {
                            let _ = writer.flush().await;
                            let _ = writer.shutdown().await;
                            let _ = ack.send(());
                            return;
                        }
                        Err(_) => break,
                    }
                }
                if writer.flush().await.is_err() {
                    return;
                }
            }
            WriterMsg::Flush(ack) => {
                let _ = writer.flush().await;
                let _ = ack.send(());
            }
            WriterMsg::Shutdown(ack) => {
                let _ = writer.flush().await;
                let _ = writer.shutdown().await;
                let _ = ack.send(());
                return;
            }
        }
    }
    let _ = writer.shutdown().await;
}

struct WebSocketFrame {
    opcode: u8,
    fin: bool,
    payload: Vec<u8>,
}

pub async fn client<S>(
    mut stream: S,
    transport: &VlessTransportConfig,
    default_host: &str,
) -> Result<WebSocketStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let key = websocket_key()?;
    vless_http::write_upgrade_request(
        &mut stream,
        transport,
        default_host,
        &[
            ("Sec-WebSocket-Version", "13".to_string()),
            ("Sec-WebSocket-Key", key.clone()),
        ],
    )
    .await?;
    let response = vless_http::read_http_head(&mut stream).await?;
    vless_http::ensure_status_101(&response, "VLESS WebSocket")?;
    vless_http::ensure_upgrade_headers(&response, "websocket")?;
    let accept = vless_http::header_value_unique(&response, "Sec-WebSocket-Accept")
        .context("VLESS WebSocket response missing Sec-WebSocket-Accept")?;
    ensure!(
        accept == websocket_accept(&key),
        "VLESS WebSocket response has invalid Sec-WebSocket-Accept"
    );
    Ok(WebSocketStream::new(stream, WebSocketRole::Client))
}

pub async fn server<S>(
    mut stream: S,
    transport: &VlessTransportConfig,
) -> Result<WebSocketStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let request = vless_http::read_http_head(&mut stream).await?;
    server_with_head(stream, transport, &request).await
}

pub(crate) async fn server_with_head<S>(
    mut stream: S,
    transport: &VlessTransportConfig,
    request: &str,
) -> Result<WebSocketStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    vless_http::ensure_request_path(request, &transport.path)?;
    vless_http::ensure_upgrade_headers(request, "websocket")?;
    let version = vless_http::header_value_unique(request, "Sec-WebSocket-Version")
        .context("VLESS WebSocket request missing/duplicate Sec-WebSocket-Version")?;
    ensure!(
        version == "13",
        "unsupported Sec-WebSocket-Version {version}"
    );
    let key = vless_http::header_value_unique(request, "Sec-WebSocket-Key")
        .context("VLESS WebSocket request missing/duplicate Sec-WebSocket-Key")?;
    // RFC 6455: the key is base64 of a 16-byte nonce.
    ensure!(
        general_purpose::STANDARD
            .decode(key)
            .is_ok_and(|nonce| nonce.len() == 16),
        "VLESS WebSocket Sec-WebSocket-Key is not a 16-byte base64 nonce"
    );
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        websocket_accept(key)
    );
    stream
        .write_all(response.as_bytes())
        .await
        .context("write VLESS WebSocket handshake response")?;
    stream
        .flush()
        .await
        .context("flush VLESS WebSocket handshake")?;
    Ok(WebSocketStream::new(stream, WebSocketRole::Server))
}

impl<S> WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn new(stream: S, role: WebSocketRole) -> Self {
        let (reader, writer) = split(stream);
        let (writer_tx, writer_rx) = mpsc::channel(64);
        let write_task = tokio::spawn(run_writer(writer, writer_rx));
        let (tx, rx) = mpsc::channel(8);
        let budget = Arc::new(Semaphore::new(MAX_QUEUED_INBOUND_BYTES));
        let pong_tx = writer_tx.clone();
        let read_task = tokio::spawn(async move {
            if let Err(error) = read_frames(reader, tx.clone(), role, pong_tx, budget).await {
                let _ = tx.send(Err(format!("{error:?}"))).await;
            }
        });
        Self {
            reader: rx,
            current: Vec::new(),
            current_pos: 0,
            current_permit: None,
            writer_tx,
            outbound_budget: Arc::new(Semaphore::new(MAX_QUEUED_OUTBOUND_BYTES)),
            role,
            pending_frame: None,
            pending_permit: None,
            budget_wait: None,
            pending_payload_len: None,
            reserve_wait: None,
            flush_wait: None,
            shutdown_wait: None,
            close_sent: false,
            read_task,
            write_task,
            _marker: std::marker::PhantomData,
        }
    }

    fn poll_reserve_writer(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<
        Result<tokio::sync::mpsc::OwnedPermit<WriterMsg>, tokio::sync::mpsc::error::SendError<()>>,
    > {
        if self.reserve_wait.is_none() {
            let tx = self.writer_tx.clone();
            self.reserve_wait = Some(Box::pin(async move { tx.reserve_owned().await }));
        }
        let wait = self.reserve_wait.as_mut().expect("reserve wait present");
        match Pin::new(wait).poll(cx) {
            Poll::Ready(result) => {
                self.reserve_wait = None;
                Poll::Ready(result)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_queue_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        let Some((frame, budgeted)) = &self.pending_frame else {
            return Poll::Ready(Ok(()));
        };
        // Byte budget first: while waiting for a channel slot
        // the frame already counts against the budget, and a
        // flush/shutdown reserve is never held hostage by a
        // producer waiting for budget. `poll_write` only
        // reports success once the frame is queued, so caller
        // billing/refund guards see the same contract as
        // before (billed bytes are queued-or-error, never
        // silently accepted beyond the budget).
        if *budgeted && self.pending_permit.is_none() {
            if self.budget_wait.is_none() {
                let budget = self.outbound_budget.clone();
                let bytes = frame.len().clamp(1, MAX_QUEUED_OUTBOUND_BYTES) as u32;
                self.budget_wait = Some(Box::pin(
                    async move { budget.acquire_many_owned(bytes).await },
                ));
            }
            let wait = self.budget_wait.as_mut().expect("budget wait present");
            match ready!(Pin::new(wait).poll(cx)) {
                Ok(permit) => {
                    self.budget_wait = None;
                    self.pending_permit = Some(permit);
                }
                Err(_) => {
                    self.budget_wait = None;
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "websocket writer budget closed",
                    )));
                }
            }
        }
        match ready!(self.as_mut().get_mut().poll_reserve_writer(cx)) {
            Ok(permit) => {
                let (frame, _) = self.pending_frame.take().expect("pending frame present");
                let budget_permit = self.pending_permit.take();
                permit.send(WriterMsg::Frame(frame, budget_permit));
                Poll::Ready(Ok(()))
            }
            Err(_) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "websocket writer ended",
            ))),
        }
    }
}

impl<S> AsyncRead for WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.current_pos < self.current.len() {
                let len = buf.remaining().min(self.current.len() - self.current_pos);
                let end = self.current_pos + len;
                buf.put_slice(&self.current[self.current_pos..end]);
                self.current_pos = end;
                if self.current_pos == self.current.len() {
                    self.current.clear();
                    self.current_pos = 0;
                    self.current_permit = None;
                }
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut self.reader).poll_recv(cx)) {
                Some(Ok((payload, _permit))) if payload.is_empty() => continue,
                Some(Ok((payload, permit))) => {
                    self.current = payload;
                    self.current_pos = 0;
                    self.current_permit = Some(permit);
                }
                Some(Err(error)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        error,
                    )));
                }
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<S> AsyncWrite for WebSocketStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.pending_payload_len.is_none() {
            // Queue any earlier frame first (frame atomicity /
            // ordering), then frame this payload.
            ready!(self.as_mut().poll_queue_frame(cx))?;
            let masked = matches!(self.role, WebSocketRole::Client);
            let mut frame = Vec::new();
            build_frame_into(&mut frame, OPCODE_BINARY, buf, masked)
                .map_err(std::io::Error::other)?;
            self.pending_frame = Some((frame, true));
            self.pending_payload_len = Some(buf.len());
        }
        ready!(self.as_mut().poll_queue_frame(cx))?;
        Poll::Ready(Ok(self.pending_payload_len.take().unwrap()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.as_mut().poll_queue_frame(cx))?;
        self.pending_payload_len = None;
        if self.flush_wait.is_none() {
            let (ack_tx, ack_rx) = oneshot::channel();
            match ready!(self.as_mut().get_mut().poll_reserve_writer(cx)) {
                Ok(permit) => {
                    permit.send(WriterMsg::Flush(ack_tx));
                    self.flush_wait = Some(ack_rx);
                }
                Err(_) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "websocket writer ended",
                    )));
                }
            }
        }
        let wait = self.flush_wait.as_mut().expect("flush wait present");
        match ready!(Pin::new(wait).poll(cx)) {
            Ok(()) => {
                self.flush_wait = None;
                Poll::Ready(Ok(()))
            }
            Err(_) => {
                self.flush_wait = None;
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "websocket writer ended during flush",
                )))
            }
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        ready!(self.as_mut().poll_queue_frame(cx))?;
        self.pending_payload_len = None;
        if !self.close_sent {
            self.pending_frame = Some((
                build_frame(
                    OPCODE_CLOSE,
                    &[],
                    matches!(self.role, WebSocketRole::Client),
                )
                .map_err(std::io::Error::other)?,
                false,
            ));
            self.close_sent = true;
            ready!(self.as_mut().poll_queue_frame(cx))?;
        }
        if self.shutdown_wait.is_none() {
            let (ack_tx, ack_rx) = oneshot::channel();
            match ready!(self.as_mut().get_mut().poll_reserve_writer(cx)) {
                Ok(permit) => {
                    permit.send(WriterMsg::Shutdown(ack_tx));
                    self.shutdown_wait = Some(ack_rx);
                }
                Err(_) => return Poll::Ready(Ok(())),
            }
        }
        let wait = self.shutdown_wait.as_mut().expect("shutdown wait present");
        match ready!(Pin::new(wait).poll(cx)) {
            Ok(()) | Err(_) => {
                self.shutdown_wait = None;
                Poll::Ready(Ok(()))
            }
        }
    }
}

/// Validate one chunk of a (possibly fragmented) text message
/// incrementally. `tail` carries at most 3 bytes: the prefix of
/// a multi-byte UTF-8 sequence split across fragments. At
/// message end (`fin`) a non-empty tail is a truncated
/// sequence and therefore invalid.
fn validate_text_chunk(tail: &mut Vec<u8>, payload: &[u8], fin: bool) -> Result<()> {
    if tail.is_empty() {
        // Fast path: validate in place, no copy of the frame.
        match std::str::from_utf8(payload) {
            Ok(_) => {}
            Err(error) => {
                ensure!(
                    error.error_len().is_none(),
                    "WebSocket text message is not valid UTF-8"
                );
                *tail = payload[error.valid_up_to()..].to_vec();
                ensure!(tail.len() <= 3, "WebSocket text message is not valid UTF-8");
            }
        }
        if fin {
            ensure!(tail.is_empty(), "WebSocket text message is not valid UTF-8");
        }
        return Ok(());
    }
    let mut buf = std::mem::take(tail);
    buf.extend_from_slice(payload);
    match std::str::from_utf8(&buf) {
        Ok(_) => {}
        Err(error) => {
            ensure!(
                error.error_len().is_none(),
                "WebSocket text message is not valid UTF-8"
            );
            // Incomplete sequence at the end: keep only those
            // bytes (at most 3) for the next fragment.
            *tail = buf[error.valid_up_to()..].to_vec();
            ensure!(tail.len() <= 3, "WebSocket text message is not valid UTF-8");
        }
    }
    if fin {
        ensure!(tail.is_empty(), "WebSocket text message is not valid UTF-8");
    }
    Ok(())
}

async fn read_frames<S>(
    mut reader: ReadHalf<S>,
    sender: mpsc::Sender<Result<(Vec<u8>, OwnedSemaphorePermit), String>>,
    role: WebSocketRole,
    writer_tx: mpsc::Sender<WriterMsg>,
    budget: Arc<Semaphore>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut fragmented = false;
    // Incremental UTF-8 validation state: only the incomplete
    // tail (<=3 bytes) of a split multi-byte sequence is kept.
    // Accumulating the whole text message for a final check let
    // an authenticated peer grow memory without bound by
    // streaming endless text fragments (each frame individually
    // capped, the copy was not).
    let mut text_utf8_tail: Vec<u8> = Vec::new();
    let mut in_text_message = false;
    loop {
        let Some(frame) = read_frame_role(&mut reader, Some(role)).await? else {
            return Ok(());
        };
        match frame.opcode {
            OPCODE_BINARY | OPCODE_TEXT => {
                ensure!(
                    !fragmented,
                    "WebSocket data frame inside fragmented message"
                );
                fragmented = !frame.fin;
                if frame.opcode == OPCODE_TEXT {
                    // RFC 6455: text messages are UTF-8 (checked
                    // across fragment boundaries).
                    in_text_message = true;
                    validate_text_chunk(&mut text_utf8_tail, &frame.payload, frame.fin)?;
                    if frame.fin {
                        in_text_message = false;
                    }
                }
                let permit = budget
                    .clone()
                    .acquire_many_owned(frame.payload.len() as u32)
                    .await
                    .map_err(|_| anyhow::anyhow!("websocket inbound budget closed"))?;
                if sender.send(Ok((frame.payload, permit))).await.is_err() {
                    return Ok(());
                }
            }
            OPCODE_CONTINUATION => {
                ensure!(
                    fragmented,
                    "WebSocket continuation without fragmented message"
                );
                fragmented = !frame.fin;
                if in_text_message {
                    validate_text_chunk(&mut text_utf8_tail, &frame.payload, frame.fin)?;
                    if frame.fin {
                        in_text_message = false;
                    }
                }
                let permit = budget
                    .clone()
                    .acquire_many_owned(frame.payload.len() as u32)
                    .await
                    .map_err(|_| anyhow::anyhow!("websocket inbound budget closed"))?;
                if sender.send(Ok((frame.payload, permit))).await.is_err() {
                    return Ok(());
                }
            }
            OPCODE_CLOSE => {
                ensure!(
                    frame.payload.len() != 1,
                    "WebSocket close payload of 1 byte is invalid"
                );
                if frame.payload.len() >= 2 {
                    let code = u16::from_be_bytes([frame.payload[0], frame.payload[1]]);
                    ensure!(
                        matches!(code, 1000..=1014 | 3000..=4999) && !matches!(code, 1004..=1006),
                        "WebSocket close code {code} is invalid on the wire"
                    );
                    ensure!(
                        std::str::from_utf8(&frame.payload[2..]).is_ok(),
                        "WebSocket close reason is not valid UTF-8"
                    );
                }
                // RFC 6455: echo a close frame (same status
                // payload) before dropping, best-effort.
                if let Ok(close) = build_frame(
                    OPCODE_CLOSE,
                    &frame.payload,
                    matches!(role, WebSocketRole::Client),
                ) {
                    let _ = writer_tx.try_send(WriterMsg::Frame(close, None));
                }
                return Ok(());
            }
            OPCODE_PING => {
                // RFC 6455: pong must echo the ping payload.
                // Best-effort queue: a full writer queue means the
                // connection is already backpressured to death.
                let pong = build_frame(
                    OPCODE_PONG,
                    &frame.payload,
                    matches!(role, WebSocketRole::Client),
                )?;
                let _ = writer_tx.try_send(WriterMsg::Frame(pong, None));
            }
            OPCODE_PONG => {}
            other => bail!("unsupported WebSocket opcode {other:#x}"),
        }
    }
}

#[cfg(test)]
async fn read_frame<R>(reader: &mut R) -> Result<Option<WebSocketFrame>>
where
    R: AsyncRead + Unpin,
{
    read_frame_role(reader, None).await
}

async fn read_frame_role<R>(
    reader: &mut R,
    role: Option<WebSocketRole>,
) -> Result<Option<WebSocketFrame>>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 2];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error).context("read WebSocket frame header"),
    }
    let fin = header[0] & 0x80 != 0;
    ensure!(
        header[0] & 0x70 == 0,
        "WebSocket RSV bits set without negotiated extension"
    );
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    // RFC 6455 mask direction: clients mask, servers do not.
    // Accepting the wrong direction is both a spec violation and
    // a fingerprintable tell.
    match role {
        Some(WebSocketRole::Server) => {
            ensure!(masked, "unmasked WebSocket frame from client")
        }
        Some(WebSocketRole::Client) => {
            ensure!(!masked, "masked WebSocket frame from server")
        }
        None => {}
    }
    ensure!(
        opcode < OPCODE_CLOSE || fin,
        "fragmented WebSocket control frame"
    );
    let mut len = u64::from(header[1] & 0x7f);
    // Extended length + mask in one read (was up to two more
    // read_exact calls per frame).
    let ext_len = match len {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    let mut ext = [0u8; 12];
    let ext_total = ext_len + if masked { 4 } else { 0 };
    if ext_total > 0 {
        reader
            .read_exact(&mut ext[..ext_total])
            .await
            .context("read WebSocket frame extended header")?;
    }
    if len == 126 {
        len = u64::from(u16::from_be_bytes([ext[0], ext[1]]));
        ensure!(
            len >= 126,
            "WebSocket frame uses non-minimal length encoding"
        );
    } else if len == 127 {
        len = u64::from_be_bytes(ext[..8].try_into().expect("8-byte length"));
        ensure!(
            len >> 63 == 0,
            "WebSocket frame length has the reserved high bit set"
        );
        ensure!(
            len > 65535,
            "WebSocket frame uses non-minimal length encoding"
        );
    }
    // Compare in u64: `len as usize` truncates on 32-bit.
    ensure!(
        len <= MAX_WEBSOCKET_FRAME as u64,
        "WebSocket frame length {len} exceeds {MAX_WEBSOCKET_FRAME}"
    );
    // RFC 6455: control frames carry at most 125 bytes. Rejecting
    // larger ones also removes a pre-auth allocation vector via
    // ping/pong/close frames with a huge declared length.
    ensure!(
        opcode < OPCODE_CLOSE || len <= 125,
        "WebSocket control frame length {len} exceeds 125"
    );
    let mut mask = [0u8; 4];
    if masked {
        // A zero masking key is a legal RFC 6455 value (some
        // implementations deliberately use it); rejecting it
        // has no security benefit.
        mask.copy_from_slice(&ext[ext_len..ext_len + 4]);
    }
    // Incremental: the declared length is peer-controlled and
    // pre-auth, so never pre-allocate it (see io_util).
    let mut payload = crate::io_util::read_exact_incremental(reader, len as usize)
        .await
        .context("read WebSocket frame payload")?;
    if masked {
        let mask_word = u64::from_ne_bytes([
            mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
        ]);
        let (chunks, remainder) = payload.as_chunks_mut::<8>();
        for chunk in chunks {
            let value = u64::from_ne_bytes(*chunk) ^ mask_word;
            chunk.copy_from_slice(&value.to_ne_bytes());
        }
        for (index, byte) in remainder.iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    }
    Ok(Some(WebSocketFrame {
        opcode,
        fin,
        payload,
    }))
}

fn build_frame(opcode: u8, payload: &[u8], masked: bool) -> Result<Vec<u8>> {
    let mut frame = Vec::with_capacity(payload.len() + 16);
    build_frame_into(&mut frame, opcode, payload, masked)?;
    Ok(frame)
}

fn build_frame_into(frame: &mut Vec<u8>, opcode: u8, payload: &[u8], masked: bool) -> Result<()> {
    ensure!(
        payload.len() <= MAX_WEBSOCKET_FRAME,
        "WebSocket payload length {} exceeds {MAX_WEBSOCKET_FRAME}",
        payload.len()
    );
    frame.reserve(payload.len() + 16);
    frame.push(0x80 | opcode);
    let mask_bit = if masked { 0x80 } else { 0 };
    match payload.len() {
        0..=125 => frame.push(mask_bit | payload.len() as u8),
        126..=65535 => {
            frame.push(mask_bit | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        _ => {
            frame.push(mask_bit | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
    }
    if masked {
        let mut mask = [0u8; 4];
        getrandom::fill(&mut mask).context("generate WebSocket mask")?;
        frame.extend_from_slice(&mask);
        let start = frame.len();
        frame.extend_from_slice(payload);
        for (index, byte) in frame[start..].iter_mut().enumerate() {
            *byte ^= mask[index % 4];
        }
    } else {
        frame.extend_from_slice(payload);
    }
    Ok(())
}

fn websocket_key() -> Result<String> {
    let mut key = [0u8; 16];
    getrandom::fill(&mut key).context("generate WebSocket key")?;
    Ok(general_purpose::STANDARD.encode(key))
}

fn websocket_accept(key: &str) -> String {
    let mut sha1 = Sha1::new();
    sha1.update(key.as_bytes());
    sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    general_purpose::STANDARD.encode(sha1.finalize())
}

#[cfg(test)]
mod tests;
