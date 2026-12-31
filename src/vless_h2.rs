use crate::vless_transport::VlessTransportConfig;
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use bytes::{Buf as _, Bytes};
use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex,
};

const PIPE_CAPACITY: usize = 64 * 1024;
const COPY_BUFFER_LEN: usize = 16 * 1024;
const MAX_GRPC_FRAME: usize = 4 * 1024 * 1024;
/// Bound on the decoded header list a peer may send us, server
/// and client side alike (the `h2` default is 16 MiB). Legit
/// VLESS/gRPC requests and responses carry a handful of small
/// headers; 1 MiB matches the Naive/XHTTP h2 servers and the
/// HTTP/3 field-section budget.
const MAX_HEADER_LIST_SIZE: u32 = 1024 * 1024;

fn h2_client_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder.max_header_list_size(MAX_HEADER_LIST_SIZE);
    // 1 MiB stream / 4 MiB connection windows (h2 defaults are
    // 64 KiB): WAN BDP otherwise caps single-stream throughput.
    builder.initial_window_size(1024 * 1024);
    builder.initial_connection_window_size(4 * 1024 * 1024);
    builder
}

pub struct H2TransportStream {
    reader: DuplexStream,
    writer: DuplexStream,
    /// Client connection driver (audit13 M-E): previously a
    /// bare spawn with a discarded handle, so dropping the
    /// stream (drain abort) left the h2 driver answering
    /// pings forever on the old configuration. Drop aborts
    /// it. Body pumps register in the task tree but flush
    /// via pipe closure instead of abort-on-drop.
    tasks: Vec<tokio::task::AbortHandle>,
    /// Body pumps: not abort-on-drop (buffered echo must
    /// flush), but grace-aborted 10s after drop (audit14
    /// L-10) so a silent/slow peer cannot pin pumps and h2
    /// stream state forever after the handler ended.
    pump_tasks: Vec<tokio::task::AbortHandle>,
}

impl Drop for H2TransportStream {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        if !self.pump_tasks.is_empty()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let pumps = std::mem::take(&mut self.pump_tasks);
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                runtime.spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                    for pump in pumps {
                        pump.abort();
                    }
                });
            }));
        }
    }
}

impl AsyncRead for H2TransportStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for H2TransportStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

pub async fn client<S>(
    stream: S,
    transport: &VlessTransportConfig,
    default_host: &str,
) -> Result<H2TransportStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // audit16 L15: build the request before spawning the
    // driver, and abort the driver if send_request fails --
    // a deterministic bad host/header must not leak a driver
    // + connection per dial attempt.
    let host = transport.request_host(default_host);
    let request = build_client_request("POST", &host, transport, false)?;
    let (mut client, connection) = tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        h2_client_builder().handshake(stream),
    )
    .await
    .context("start VLESS HTTP/2 client connection timed out")?
    .context("start VLESS HTTP/2 client connection")?;
    let driver = crate::client_tasks::spawn_client_task(async move {
        if let Err(error) = connection.await {
            crate::gated_warn!("VLESS HTTP/2 client connection failed: {error:?}");
        }
    });
    let (response, request_body) = match client.send_request(request, false) {
        Ok(parts) => parts,
        Err(error) => {
            driver.abort();
            return Err(error).context("send VLESS HTTP/2 request");
        }
    };
    Ok(stream_from_client_parts(
        response,
        request_body,
        false,
        driver.abort_handle(),
    ))
}

pub async fn grpc_client<S>(
    stream: S,
    transport: &VlessTransportConfig,
    default_host: &str,
) -> Result<H2TransportStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // audit16 L15: build the request before spawning the
    // driver, and abort the driver if send_request fails --
    // a deterministic bad host/header must not leak a driver
    // + connection per dial attempt.
    let host = transport.request_host(default_host);
    let request = build_client_request("POST", &host, transport, true)?;
    let (mut client, connection) = tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        h2_client_builder().handshake(stream),
    )
    .await
    .context("start VLESS gRPC client connection timed out")?
    .context("start VLESS gRPC client connection")?;
    let driver = crate::client_tasks::spawn_client_task(async move {
        if let Err(error) = connection.await {
            crate::gated_warn!("VLESS gRPC client connection failed: {error:?}");
        }
    });
    let (response, request_body) = match client.send_request(request, false) {
        Ok(parts) => parts,
        Err(error) => {
            driver.abort();
            return Err(error).context("send VLESS gRPC request");
        }
    };
    Ok(stream_from_client_parts(
        response,
        request_body,
        true,
        driver.abort_handle(),
    ))
}

pub async fn serve<S, F, Fut>(
    stream: S,
    transport: &VlessTransportConfig,
    mut handler: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnMut(H2TransportStream) -> Fut,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let grpc = transport.kind == crate::vless_transport::VlessTransportKind::Grpc;
    // Bounded like every other server handshake: a peer that
    // stalls inside the HTTP/2 preface/SETTINGS exchange must not
    // pin the connection (and its admission permit) indefinitely.
    let mut connection = tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        h2::server::Builder::new()
            .max_concurrent_streams(128)
            .max_header_list_size(MAX_HEADER_LIST_SIZE)
            .initial_window_size(1024 * 1024)
            .initial_connection_window_size(4 * 1024 * 1024)
            .handshake(stream),
    )
    .await
    .context("accept proxy h2 connection timed out")?
    .context("accept proxy h2 connection")?;
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            request = connection.accept() => {
                let Some(request) = request else { break };
                let (request, mut respond) = request.context("accept proxy h2 request")?;
                let (parts, body) = request.into_parts();
                let valid = if grpc {
                    ensure_grpc_request(&parts, transport)
                } else {
                    ensure_http2_request(&parts, transport)
                };
                if let Err(error) = valid {
                    tracing::debug!("reject proxy h2 request: {error:?}");
                    // A single stream's respond failure (RST)
                    // must not kill the whole connection.
                    if let Ok(response) =
                        http::Response::builder().status(404).body(())
                    {
                        let _ = respond.send_response(response, true);
                    }
                    continue;
                }
                let Some(stream_permit) = crate::admission::try_acquire_stream() else {
                    tracing::warn!(
                        "global stream budget exhausted; refusing proxy h2 stream"
                    );
                    if let Ok(response) =
                        http::Response::builder().status(503).body(())
                    {
                        let _ = respond.send_response(response, true);
                    }
                    continue;
                };
                let mut response = http::Response::builder().status(200);
                if grpc {
                    response = response.header("content-type", "application/grpc")
                        .header("trailer", "grpc-status, grpc-message");
                } else {
                    response = response.header("cache-control", "no-store");
                }
                let sender = match response.body(()) {
                    Ok(response) => match respond.send_response(response, false) {
                        Ok(sender) => sender,
                        Err(error) => {
                            tracing::debug!("proxy h2 respond failed for one stream: {error:?}");
                            continue;
                        }
                    },
                    Err(error) => {
                        tracing::debug!("proxy h2 response build failed: {error:?}");
                        continue;
                    }
                };
                let handler_future = handler(stream_from_h2_parts(body, sender, grpc));
                tasks.spawn(async move {
                    let _stream_permit = stream_permit;
                    handler_future.await
                });
            }
            result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(result) = result {
                    match result {
                        Ok(Ok(())) => {},
                        Ok(Err(error)) => tracing::debug!("proxy h2 stream failed: {error:?}"),
                        Err(error) => tracing::warn!("proxy h2 stream task failed: {error:?}"),
                    }
                }
            }
            // Idle reaper: a connection with no active streams
            // (never authenticated, or finished) must not pin its
            // admission permit forever. The sleep restarts on
            // every loop iteration, i.e. on every request or
            // stream completion, so only a truly idle connection
            // is closed; clients reopen on demand.
            _ = tokio::time::sleep(std::time::Duration::from_secs(120)), if tasks.is_empty() => {
                tracing::debug!("closing idle proxy h2 connection");
                break;
            }
        }
    }
    // Dropping JoinSet cancels handlers when the physical connection closes.
    Ok(())
}

fn build_client_request(
    method: &str,
    host: &str,
    transport: &VlessTransportConfig,
    grpc: bool,
) -> Result<http::Request<()>> {
    let uri = format!("https://{}{}", host, transport.path)
        .parse::<http::Uri>()
        .with_context(|| format!("build VLESS HTTP/2 URI for host {host}"))?;
    let mut builder = http::Request::builder()
        .method(method)
        .uri(uri)
        .header(http::header::HOST, host);
    if grpc {
        builder = builder
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .header("te", "trailers");
    }
    let mut seen: Vec<String> = Vec::new();
    for (key, value) in &transport.headers {
        if key.eq_ignore_ascii_case("host") {
            continue;
        }
        let lower = key.to_ascii_lowercase();
        ensure!(
            !seen.contains(&lower),
            "VLESS HTTP/2 transport header {key} is duplicated"
        );
        seen.push(lower.clone());
        if grpc {
            ensure!(
                !matches!(lower.as_str(), "content-type" | "te"),
                "VLESS gRPC transport header {key} duplicates a built-in header"
            );
        }
        builder = builder.header(key.as_str(), value.as_str());
    }
    builder.body(()).context("build VLESS HTTP/2 request")
}

fn ensure_http2_request(
    parts: &http::request::Parts,
    transport: &VlessTransportConfig,
) -> Result<()> {
    ensure!(
        parts.method == http::Method::POST || parts.method == http::Method::PUT,
        "VLESS HTTP/2 method must be POST or PUT"
    );
    let path = parts.uri.path();
    ensure!(
        path == transport.path,
        "unexpected VLESS HTTP/2 path {path}, expected {}",
        transport.path
    );
    ensure_request_host(parts, transport, "VLESS HTTP/2")
}

fn ensure_grpc_request(
    parts: &http::request::Parts,
    transport: &VlessTransportConfig,
) -> Result<()> {
    ensure!(
        parts.method == http::Method::POST,
        "gRPC method must be POST"
    );
    let path = parts.uri.path();
    ensure!(
        path == transport.path,
        "unexpected gRPC path {path}, expected {}",
        transport.path
    );
    ensure!(
        parts
            .headers
            .get_all(http::header::CONTENT_TYPE)
            .iter()
            .count()
            <= 1,
        "gRPC request duplicates Content-Type"
    );
    let content_type = parts
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    ensure!(
        content_type.eq_ignore_ascii_case("application/grpc")
            || content_type
                .to_ascii_lowercase()
                .starts_with("application/grpc+"),
        "invalid gRPC content-type {content_type}"
    );
    ensure_request_host(parts, transport, "VLESS gRPC")
}

fn ensure_request_host(
    parts: &http::request::Parts,
    transport: &VlessTransportConfig,
    name: &str,
) -> Result<()> {
    let Some(expected) = transport
        .host
        .as_deref()
        .map(str::trim)
        .filter(|host| !host.is_empty())
    else {
        return Ok(());
    };
    let authority = parts.uri.authority().map(|authority| authority.as_str());
    let host_header = parts
        .headers
        .get(http::header::HOST)
        .and_then(|value| value.to_str().ok());
    if let (Some(authority), Some(host_header)) = (authority, host_header) {
        ensure!(
            normalize_host(authority) == normalize_host(host_header),
            "{name} :authority {authority} and Host {host_header} disagree"
        );
    }
    let host = authority.or(host_header).unwrap_or_default();
    ensure!(
        normalize_host(host) == normalize_host(expected),
        "unexpected {name} host {host}, expected {expected}"
    );
    Ok(())
}

fn stream_from_h2_parts(
    body: h2::RecvStream,
    sender: h2::SendStream<Bytes>,
    grpc: bool,
) -> H2TransportStream {
    let (body_sink, reader) = duplex(PIPE_CAPACITY);
    let (writer, body_source) = duplex(PIPE_CAPACITY);

    let response_pump = crate::client_tasks::spawn_client_task(async move {
        let result = if grpc {
            pump_grpc_body_to_pipe(&mut H2BodyReader::new(body), body_sink).await
        } else {
            pump_h2_body_to_pipe(H2BodyReader::new(body), body_sink).await
        };
        if let Err(error) = result {
            tracing::warn!("VLESS h2 response body pump failed: {error:?}");
        }
    });
    let request_pump = crate::client_tasks::spawn_client_task(async move {
        let result = if grpc {
            pump_pipe_to_grpc_body(body_source, sender).await
        } else {
            pump_pipe_to_h2_body(body_source, sender).await
        };
        if let Err(error) = result {
            tracing::warn!("VLESS h2 request body pump failed: {error:?}");
        }
    });

    // Pumps are registered in the client-task tree but NOT
    // abort-on-drop: when the handler finishes, the request
    // pump must still flush buffered echo bytes to the peer
    // (aborting it here truncated responses, audit13 M-E
    // regression). Drop grace-aborts them after 10s
    // (audit14 L-10).
    H2TransportStream {
        reader,
        writer,
        tasks: Vec::new(),
        pump_tasks: vec![response_pump.abort_handle(), request_pump.abort_handle()],
    }
}

fn stream_from_client_parts(
    response: h2::client::ResponseFuture,
    sender: h2::SendStream<Bytes>,
    grpc: bool,
    driver: tokio::task::AbortHandle,
) -> H2TransportStream {
    let (body_sink, reader) = duplex(PIPE_CAPACITY);
    let (writer, body_source) = duplex(PIPE_CAPACITY);

    let response_pump = crate::client_tasks::spawn_client_task(async move {
        let result = pump_client_response(response, body_sink, grpc).await;
        if let Err(error) = result {
            tracing::warn!("VLESS h2 client response pump failed: {error:?}");
        }
    });
    let request_pump = crate::client_tasks::spawn_client_task(async move {
        let result = if grpc {
            pump_pipe_to_grpc_body(body_source, sender).await
        } else {
            pump_pipe_to_h2_body(body_source, sender).await
        };
        if let Err(error) = result {
            tracing::warn!("VLESS h2 client request body pump failed: {error:?}");
        }
    });

    // Only the connection driver is abort-on-drop (one
    // connection per client stream in production); pumps
    // flush-and-end via pipe closure, grace-aborted like
    // the server side.
    H2TransportStream {
        reader,
        writer,
        tasks: vec![driver],
        pump_tasks: vec![response_pump.abort_handle(), request_pump.abort_handle()],
    }
}

async fn pump_client_response(
    response: h2::client::ResponseFuture,
    sink: DuplexStream,
    grpc: bool,
) -> Result<()> {
    let response = response.await.context("read VLESS h2 response")?;
    ensure!(
        response.status().is_success(),
        "VLESS h2 server returned {}",
        response.status()
    );
    if grpc {
        ensure!(
            response
                .headers()
                .get_all(http::header::CONTENT_TYPE)
                .iter()
                .count()
                <= 1,
            "VLESS gRPC response duplicates Content-Type"
        );
        let content_type = response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        ensure!(
            content_type.eq_ignore_ascii_case("application/grpc")
                || content_type
                    .to_ascii_lowercase()
                    .starts_with("application/grpc+"),
            "VLESS gRPC response has invalid content-type {content_type}"
        );
        if let Some(status) = response
            .headers()
            .get("grpc-status")
            .and_then(|value| value.to_str().ok())
        {
            ensure!(
                status == "0",
                "VLESS gRPC server returned grpc-status {status}"
            );
        }
        let mut reader = H2BodyReader::new(response.into_body());
        pump_grpc_body_to_pipe(&mut reader, sink).await?;
        if let Ok(Some(trailers)) = reader.body.trailers().await
            && let Some(status) = trailers
                .get("grpc-status")
                .and_then(|value| value.to_str().ok())
        {
            ensure!(
                status == "0",
                "VLESS gRPC server returned grpc-status {status}"
            );
        }
        return Ok(());
    }
    pump_h2_body_to_pipe(H2BodyReader::new(response.into_body()), sink).await
}

async fn pump_h2_body_to_pipe<R>(mut reader: R, mut sink: DuplexStream) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    tokio::io::copy(&mut reader, &mut sink)
        .await
        .context("copy VLESS HTTP/2 body")?;
    sink.shutdown().await.ok();
    Ok(())
}

async fn pump_grpc_body_to_pipe<R>(reader: &mut R, mut sink: DuplexStream) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    loop {
        let Some(payload) = read_grpc_frame(reader).await? else {
            sink.shutdown().await.ok();
            return Ok(());
        };
        sink.write_all(&payload)
            .await
            .context("write VLESS gRPC payload into pipe")?;
    }
}

async fn pump_pipe_to_h2_body(
    mut source: DuplexStream,
    mut sender: h2::SendStream<Bytes>,
) -> Result<()> {
    let mut buffer = [0u8; COPY_BUFFER_LEN];
    loop {
        let read = source
            .read(&mut buffer)
            .await
            .context("read VLESS HTTP/2 payload")?;
        if read == 0 {
            send_h2_data(&mut sender, Bytes::new(), true)
                .await
                .context("finish VLESS HTTP/2 body")?;
            return Ok(());
        }
        send_h2_data(&mut sender, Bytes::copy_from_slice(&buffer[..read]), false)
            .await
            .context("write VLESS HTTP/2 payload")?;
    }
}

async fn pump_pipe_to_grpc_body(
    mut source: DuplexStream,
    mut sender: h2::SendStream<Bytes>,
) -> Result<()> {
    let mut buffer = [0u8; COPY_BUFFER_LEN];
    loop {
        let read = source
            .read(&mut buffer)
            .await
            .context("read VLESS gRPC payload")?;
        if read == 0 {
            send_grpc_trailers(&mut sender, "0", None)
                .await
                .context("finish VLESS gRPC body")?;
            return Ok(());
        }
        send_h2_data(&mut sender, encode_grpc_frame(&buffer[..read]), false)
            .await
            .context("write VLESS gRPC payload")?;
    }
}

async fn send_h2_data(
    sender: &mut h2::SendStream<Bytes>,
    data: Bytes,
    end_of_stream: bool,
) -> Result<()> {
    if data.is_empty() {
        sender
            .send_data(data, end_of_stream)
            .context("write empty VLESS h2 data frame")?;
        return Ok(());
    }
    let mut offset = 0usize;
    while offset < data.len() {
        sender.reserve_capacity(data.len() - offset);
        let capacity = poll_fn(|cx| sender.poll_capacity(cx))
            .await
            .ok_or_else(|| anyhow!("VLESS h2 stream closed"))?
            .context("reserve VLESS h2 capacity")?;
        if capacity == 0 {
            // poll_capacity normally pends until the window
            // opens; a 0 return would busy-yield, so back off.
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            continue;
        }
        let take = capacity.min(data.len() - offset);
        let end = end_of_stream && offset + take == data.len();
        sender
            .send_data(data.slice(offset..offset + take), end)
            .context("write VLESS h2 data frame")?;
        offset += take;
    }
    Ok(())
}

async fn send_grpc_trailers(
    sender: &mut h2::SendStream<Bytes>,
    grpc_status: &str,
    grpc_message: Option<&str>,
) -> Result<()> {
    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        "grpc-status",
        http::HeaderValue::from_str(grpc_status).context("encode gRPC status trailer")?,
    );
    if let Some(message) = grpc_message.filter(|value| !value.is_empty()) {
        trailers.insert(
            "grpc-message",
            http::HeaderValue::from_str(message).context("encode gRPC message trailer")?,
        );
    }
    sender
        .send_trailers(trailers)
        .context("write gRPC trailers")?;
    Ok(())
}

async fn read_grpc_frame<R>(reader: &mut R) -> Result<Option<Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 5];
    // Read the first byte separately: EOF there is a clean end,
    // EOF inside the header is truncation, not end-of-stream.
    if reader
        .read(&mut header[..1])
        .await
        .context("read gRPC frame header")?
        == 0
    {
        return Ok(None);
    }
    reader
        .read_exact(&mut header[1..])
        .await
        .context("read gRPC frame header (truncated)")?;
    ensure!(header[0] == 0, "compressed gRPC messages are not supported");
    let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    ensure!(
        length <= MAX_GRPC_FRAME,
        "gRPC frame length {length} exceeds {MAX_GRPC_FRAME}"
    );
    // Incremental: the declared length is peer-controlled and
    // pre-auth (up to 128 streams per connection), so never
    // pre-allocate it (see io_util).
    let message = crate::io_util::read_exact_incremental(reader, length)
        .await
        .context("read gRPC frame payload")?;
    // Protobuf Hunk { bytes data = 1 }: unknown fields are
    // skipped by wire type (forward compatibility), field 1
    // must appear exactly once.
    let mut cursor = 0usize;
    let mut data: Option<Vec<u8>> = None;
    while cursor < message.len() {
        let key = read_varint(&message, &mut cursor).context("read gRPC hunk field key")?;
        let field = key >> 3;
        let wire = key & 0x07;
        ensure!(field > 0, "gRPC hunk field number 0 is invalid");
        match wire {
            0 => {
                read_varint(&message, &mut cursor).context("skip gRPC varint field")?;
            }
            1 => {
                ensure!(cursor + 8 <= message.len(), "truncated gRPC 64-bit field");
                cursor += 8;
            }
            2 => {
                let len = read_varint(&message, &mut cursor).context("read gRPC field length")?;
                let len = usize::try_from(len).context("gRPC field length does not fit usize")?;
                ensure!(
                    cursor
                        .checked_add(len)
                        .is_some_and(|end| end <= message.len()),
                    "invalid gRPC field payload length"
                );
                if field == 1 {
                    ensure!(data.is_none(), "gRPC hunk duplicates data field");
                    data = Some(message[cursor..cursor + len].to_vec());
                }
                cursor += len;
            }
            5 => {
                ensure!(cursor + 4 <= message.len(), "truncated gRPC 32-bit field");
                cursor += 4;
            }
            other => bail!("unsupported gRPC hunk wire type {other}"),
        }
    }
    let data = data.context("gRPC hunk is missing data field")?;
    Ok(Some(data))
}

fn encode_grpc_frame(payload: &[u8]) -> Bytes {
    let mut message = Vec::with_capacity(payload.len() + 8);
    message.push(0x0a);
    write_varint(payload.len() as u64, &mut message);
    message.extend_from_slice(payload);

    let mut frame = Vec::with_capacity(message.len() + 5);
    frame.push(0);
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(&message);
    Bytes::from(frame)
}

fn read_varint(bytes: &[u8], cursor: &mut usize) -> Result<u64> {
    let mut shift = 0u32;
    let mut value = 0u64;
    loop {
        ensure!(*cursor < bytes.len(), "truncated gRPC varint");
        let byte = bytes[*cursor];
        *cursor += 1;
        ensure!(shift < 63 || byte & 0x7f <= 1, "gRPC varint overflows u64");
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        ensure!(shift < 64, "gRPC varint is too large");
    }
}

fn write_varint(mut value: u64, output: &mut Vec<u8>) {
    while value >= 0x80 {
        output.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}

struct H2BodyReader {
    body: h2::RecvStream,
    current: Option<Bytes>,
}

impl Unpin for H2BodyReader {}

impl H2BodyReader {
    fn new(body: h2::RecvStream) -> Self {
        Self {
            body,
            current: None,
        }
    }
}

impl AsyncRead for H2BodyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if let Some(current) = self.current.as_mut() {
                let take = current.len().min(buf.remaining());
                buf.put_slice(&current[..take]);
                current.advance(take);
                if current.is_empty() {
                    self.current = None;
                }
                return Poll::Ready(Ok(()));
            }
            match self.body.poll_data(cx) {
                Poll::Ready(Some(Ok(bytes))) => {
                    let _ = self.body.flow_control().release_capacity(bytes.len());
                    if bytes.is_empty() {
                        continue;
                    }
                    self.current = Some(bytes);
                }
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(std::io::Error::other(error)));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

fn normalize_host(host: &str) -> String {
    let host = host.trim().trim_end_matches('.');
    // [v6]:port -> v6; host:port -> host; bare v6 (multiple
    // colons, no brackets) is the host itself, not host:port —
    // splitting at the first colon truncated it to one group.
    let host = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            // [v6], [v6]:port only; [v6]garbage must not
            // normalize to the bare v6 and match an expected host.
            Some((host, tail))
                if tail.is_empty()
                    || tail.strip_prefix(':').is_some_and(|port| {
                        !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
                    }) =>
            {
                host
            }
            _ => return host.to_ascii_lowercase(),
        }
    } else if host.matches(':').count() == 1 {
        host.split_once(':').map(|(host, _)| host).unwrap_or(host)
    } else {
        host
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests;
