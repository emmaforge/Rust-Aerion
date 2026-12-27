use crate::core::{CoreSession, ProxyCore};
use crate::padding::PaddingScheme;
use crate::protocol::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, Frame, ProxyTarget,
    decode_target, encode_target, parse_settings, read_auth_preface_hash, read_frame, target_name,
    write_frame, write_payload_chunks,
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, WriteHalf, split};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::time::{Duration, interval};

const MAX_PENDING_UOT: usize = 256;
const MAX_SESSION_STREAMS: usize = 1024;
const MAX_PENDING_DIALS: usize = 32;
const MAX_UOT_BUFFER: usize = 64 * 1024;

struct StreamControl {
    sender: mpsc::Sender<Vec<u8>>,
    abort: Arc<TaskAbort>,
}

struct ConnectionAbortGuard(Arc<TaskAbort>);

impl Drop for ConnectionAbortGuard {
    fn drop(&mut self) {
        self.0.trigger();
    }
}

impl Drop for StreamControl {
    fn drop(&mut self) {
        self.abort.trigger();
    }
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub password: String,
    pub users: Vec<String>,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub certificates: Vec<String>,
    pub key: Option<String>,
    pub padding_scheme: Vec<String>,
    pub heartbeat_interval_secs: u64,
    pub ech: Option<TlsEchServerKeys>,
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
    run_server_listener_with_core(listener, config, core).await
}

pub async fn run_server_listener_with_core(
    listener: TcpListener,
    config: ServerConfig,
    core: ProxyCore,
) -> Result<()> {
    ensure!(
        config.heartbeat_interval_secs > 0,
        "AnyTLS heartbeat interval must be positive"
    );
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
        tokio::spawn(async move {
            let _admission = admission;
            if let Err(error) = handle_client(
                stream,
                acceptor,
                padding,
                core,
                heartbeat_interval_secs,
                peer,
            )
            .await
            {
                tracing::warn!("client {peer} failed: {error:?}");
            }
        });
    }
}

async fn handle_client(
    stream: TcpStream,
    acceptor: ServerTlsAcceptor,
    padding: PaddingScheme,
    core: ProxyCore,
    heartbeat_interval_secs: u64,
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
        result = serve_session(tls_stream, padding, session.clone(), heartbeat_interval_secs, connection.0.clone()) => result,
    }
}

async fn serve_session(
    tls_stream: EarlyDataTlsStream,
    padding: PaddingScheme,
    session: CoreSession,
    heartbeat_interval_secs: u64,
    connection_abort: Arc<TaskAbort>,
) -> Result<()> {
    let (mut reader, writer) = split(tls_stream);
    let writer = Arc::new(Mutex::new(writer));
    let mut received_settings = false;
    let mut pending = HashSet::new();
    let mut pending_uot: HashMap<u32, (ProxyTarget, Vec<u8>)> = HashMap::new();
    let mut streams: HashMap<u32, StreamControl> = HashMap::new();
    let dial_budget = Arc::new(Semaphore::new(MAX_PENDING_DIALS));
    let mut heartbeat = interval(Duration::from_secs(heartbeat_interval_secs));
    heartbeat.tick().await;

    loop {
        let frame = {
            let next_frame = read_frame(&mut reader);
            tokio::pin!(next_frame);
            loop {
                tokio::select! {
                    _ = session.cancelled() => bail!("core session cancelled"),
                    frame = &mut next_frame => break frame?,
                    _ = heartbeat.tick() => {
                        streams.retain(|_, control| !control.abort.is_triggered());
                        if received_settings {
                            let mut writer = writer.lock().await;
                            write_frame(&mut *writer, CMD_HEART_REQUEST, 0, &[]).await?;
                        }
                    }
                }
            }
        };
        match frame.cmd {
            CMD_SYN => {
                ensure!(
                    streams.len() + pending.len() + pending_uot.len() < MAX_SESSION_STREAMS,
                    "AnyTLS session stream limit exceeded"
                );
                if !received_settings {
                    let mut writer = writer.lock().await;
                    write_frame(&mut *writer, CMD_ALERT, 0, b"client did not send settings")
                        .await?;
                    bail!("client did not send settings before SYN");
                }
                pending.insert(frame.stream_id);
            }
            CMD_PSH if streams.contains_key(&frame.stream_id) => {
                let sender = streams
                    .get(&frame.stream_id)
                    .expect("stream key exists")
                    .sender
                    .clone();
                if sender.send(frame.payload).await.is_err() {
                    streams.remove(&frame.stream_id);
                }
            }
            CMD_PSH if pending_uot.contains_key(&frame.stream_id) => {
                let stream_id = frame.stream_id;
                let (_, payload) = pending_uot
                    .get_mut(&stream_id)
                    .expect("pending UOT stream key exists");
                ensure!(
                    payload.len() + frame.payload.len() <= MAX_UOT_BUFFER,
                    "pending UOT buffer exceeded"
                );
                payload.extend_from_slice(&frame.payload);
                if uot::v2_request_complete(payload)? {
                    let (target, payload) = pending_uot
                        .remove(&stream_id)
                        .expect("pending UOT stream key exists");
                    let mut frame_payload = encode_target(&target)?;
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
                    )
                    .await
                    {
                        Ok((opened_id, control)) => {
                            streams.insert(opened_id, control);
                        }
                        Err(error) => {
                            tracing::warn!("open stream failed: {error:?}");
                        }
                    }
                }
            }
            CMD_PSH if pending.remove(&frame.stream_id) => {
                let (target, initial_payload) = decode_target(&frame.payload)?;
                if uot::is_magic_target(&target)
                    && !uot::is_legacy_magic_target(&target)
                    && !uot::v2_request_complete(initial_payload)?
                {
                    pending_uot.insert(frame.stream_id, (target, initial_payload.to_vec()));
                    ensure!(
                        pending_uot.len() <= MAX_PENDING_UOT,
                        "pending UOT stream map exceeded"
                    );
                    continue;
                }
                match open_stream(
                    frame,
                    writer.clone(),
                    session.clone(),
                    connection_abort.clone(),
                    dial_budget.clone(),
                )
                .await
                {
                    Ok((stream_id, control)) => {
                        streams.insert(stream_id, control);
                    }
                    Err(error) => {
                        tracing::warn!("open stream failed: {error:?}");
                    }
                }
            }
            CMD_FIN => {
                streams.remove(&frame.stream_id);
                pending.remove(&frame.stream_id);
                pending_uot.remove(&frame.stream_id);
            }
            CMD_HEART_REQUEST => {
                let mut writer = writer.lock().await;
                write_frame(&mut *writer, CMD_HEART_RESPONSE, frame.stream_id, &[]).await?;
            }
            CMD_SETTINGS => {
                let settings = parse_settings(&frame.payload);
                received_settings = true;
                if settings.get("padding-md5").map(String::as_str) != Some(padding.md5()) {
                    let mut writer = writer.lock().await;
                    write_frame(
                        &mut *writer,
                        CMD_UPDATE_PADDING_SCHEME,
                        0,
                        padding.raw_text().as_bytes(),
                    )
                    .await?;
                }
                let mut writer = writer.lock().await;
                write_frame(&mut *writer, CMD_SERVER_SETTINGS, 0, b"v=2").await?;
            }
            CMD_WASTE | CMD_SERVER_SETTINGS | CMD_UPDATE_PADDING_SCHEME => {}
            CMD_ALERT => {
                bail!("client alert: {}", String::from_utf8_lossy(&frame.payload));
            }
            _ => {}
        }
    }
}

async fn open_stream(
    frame: Frame,
    writer: Arc<Mutex<WriteHalf<EarlyDataTlsStream>>>,
    session: CoreSession,
    connection_abort: Arc<TaskAbort>,
    dial_budget: Arc<Semaphore>,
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
        )
        .await;
    }
    let (sender, receiver) = mpsc::channel::<Vec<u8>>(32);
    let abort = Arc::new(TaskAbort::new());
    if !initial_payload.is_empty() {
        sender
            .send(initial_payload.to_vec())
            .await
            .context("queue initial stream payload")?;
    }
    let task_abort = abort.clone();
    let sniff_prefix = initial_payload.to_vec();
    tokio::spawn(async move {
        let result = tokio::select! {
            _ = connection_abort.cancelled() => Ok(()),
            result = run_tcp_stream(stream_id, target, writer, session, connection_abort.clone(), task_abort.clone(), receiver, dial_budget, sniff_prefix) => result,
        };
        task_abort.trigger();
        if let Err(error) = result {
            tracing::warn!("open stream {stream_id} failed: {error:#}");
        }
    });
    Ok((stream_id, StreamControl { sender, abort }))
}

async fn run_tcp_stream(
    stream_id: u32,
    target: ProxyTarget,
    writer: Arc<Mutex<WriteHalf<EarlyDataTlsStream>>>,
    session: CoreSession,
    connection_abort: Arc<TaskAbort>,
    abort: Arc<TaskAbort>,
    mut receiver: mpsc::Receiver<Vec<u8>>,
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
            let mut writer = tokio::select! {
                biased;
                _ = abort.cancelled() => return Ok(()),
                writer = writer.lock() => writer,
            };
            let detail = format!("{error:#}");
            let detail_bytes = &detail.as_bytes()[..detail.len().min(4096)];
            write_frame(&mut *writer, CMD_SYNACK, stream_id, detail_bytes).await?;
            return Err(error);
        }
    };
    {
        let mut writer = tokio::select! {
            biased;
            _ = abort.cancelled() => return Ok(()),
            writer = writer.lock() => writer,
        };
        write_frame(&mut *writer, CMD_SYNACK, stream_id, &[]).await?;
    }
    let (mut remote_reader, mut remote_writer) = tokio::io::split(remote);
    tracing::debug!("opened stream {stream_id} to {}", target_name(&target));

    let sent_fin = Arc::new(AtomicBool::new(false));
    let downlink_writer = writer.clone();
    let downlink_sent_fin = sent_fin.clone();
    let downlink_session = session.clone();
    let downlink_abort = abort.clone();
    let downlink_connection_abort = connection_abort.clone();
    tokio::spawn(async move {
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
                                let mut writer = downlink_writer.lock().await;
                                let _ = write_frame(&mut *writer, CMD_FIN, stream_id, &[]).await;
                            }
                            return Err(error).context("read target payload");
                        }
                    }
                };
                if read == 0 {
                    if !downlink_sent_fin.swap(true, Ordering::AcqRel) {
                        let mut writer = downlink_writer.lock().await;
                        write_frame(&mut *writer, CMD_FIN, stream_id, &[]).await?;
                    }
                    return Ok(());
                }
                tokio::select! {
                    _ = downlink_abort.cancelled() => return Ok(()),
                    result = downlink_session.record_download(read) => result?,
                }
                {
                    let mut writer = tokio::select! {
                        _ = downlink_abort.cancelled() => return Ok(()),
                        writer = downlink_writer.lock() => writer,
                    };
                    // A stream FIN cannot cancel a partially written mux frame.
                    // Only closing the whole TLS connection may interrupt it.
                    let written =
                        write_payload_chunks(&mut *writer, stream_id, &buffer[..read]).await;
                    if written.is_err() {
                        downlink_session.unrecord_download(read);
                    }
                    written?;
                }
            }
            } => result,
        };
        downlink_abort.trigger();
        if let Err(error) = result {
            tracing::warn!("stream {stream_id} downlink failed: {error:?}");
        }
    });

    let uplink_session = session;
    let uplink_abort = abort.clone();
    let result = tokio::select! {
        _ = connection_abort.cancelled() => Ok(()),
        _ = uplink_abort.cancelled() => Ok(()),
        result = async {
        while let Some(payload) = receiver.recv().await {
            uplink_session.record_upload(payload.len()).await?;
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
    uplink_abort.trigger();
    if let Err(error) = result {
        if !connection_abort.is_triggered() && !sent_fin.swap(true, Ordering::AcqRel) {
            let mut writer = writer.lock().await;
            let _ = write_frame(&mut *writer, CMD_FIN, stream_id, &[]).await;
        }
        tracing::warn!("stream {stream_id} uplink failed: {error:?}");
    }
    Ok(())
}

#[cfg(test)]
mod tests;

async fn open_uot_stream(
    stream_id: u32,
    target: &ProxyTarget,
    initial_payload: &[u8],
    writer: Arc<Mutex<WriteHalf<EarlyDataTlsStream>>>,
    session: CoreSession,
    connection_abort: Arc<TaskAbort>,
) -> Result<(u32, StreamControl)> {
    let (request, initial_packet) = uot::decode_request_for_target(target, initial_payload)?;
    let udp = crate::server_routing::RoutedUdpSocket::bind_dual_stack()
        .await
        .context("bind AnyTLS UOT UDP socket")?;
    {
        let mut writer = writer.lock().await;
        write_frame(&mut *writer, CMD_SYNACK, stream_id, &[]).await?;
    }
    let udp = Arc::new(udp);
    let (sender, mut receiver) = mpsc::channel::<Vec<u8>>(32);
    let abort = Arc::new(TaskAbort::new());
    tracing::debug!("opened UOT stream {stream_id}");
    let is_connect = request.is_connect;
    let downlink_destination = request.destination.clone();

    if !initial_packet.is_empty() {
        sender
            .send(initial_packet.to_vec())
            .await
            .context("queue initial legacy UOT packet")?;
    }

    let uplink_udp = udp.clone();
    let request = Arc::new(request);
    let uplink_session = session.clone();
    let uplink_abort = abort.clone();
    let uplink_connection_abort = connection_abort.clone();
    tokio::spawn(async move {
        let result = tokio::select! {
            _ = uplink_connection_abort.cancelled() => Ok(()),
            _ = uplink_abort.cancelled() => Ok(()),
            result = async {
            let mut pending = Vec::new();
            loop {
                let packet = tokio::select! {
                    _ = uplink_abort.cancelled() => break,
                    packet = receiver.recv() => {
                        let Some(packet) = packet else {
                            break;
                        };
                        packet
                    }
                };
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
            Ok::<(), anyhow::Error>(())
            } => result,
        };
        uplink_abort.trigger();
        if let Err(error) = result {
            tracing::warn!("UOT stream {stream_id} uplink failed: {error:?}");
        }
    });

    let downlink_udp = udp.clone();
    let downlink_writer = writer.clone();
    let downlink_session = session;
    let downlink_abort = abort.clone();
    tokio::spawn(async move {
        let result: Result<()> = tokio::select! {
            _ = connection_abort.cancelled() => Ok(()),
            result = async {
            loop {
                let (source, payload) = tokio::select! {
                    _ = downlink_abort.cancelled() => return Ok(()),
                    received = async {
                        if is_connect {
                            downlink_udp
                                .recv_from_expected(&downlink_destination)
                                .await
                                .context("receive connected UDP payload")
                        } else {
                            downlink_udp
                                .recv()
                                .await
                                .context("receive UDP payload")
                        }
                    } => received?,
                };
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
                {
                    let mut writer = tokio::select! {
                        _ = downlink_abort.cancelled() => return Ok(()),
                        writer = downlink_writer.lock() => writer,
                    };
                    let written = write_payload_chunks(&mut *writer, stream_id, &packet).await;
                    if written.is_err() {
                        downlink_session.unrecord_download(read);
                    }
                    written?;
                }
            }
            } => result,
        };
        downlink_abort.trigger();
        if let Err(error) = result {
            tracing::warn!("UOT stream {stream_id} downlink failed: {error:?}");
        }
    });

    Ok((stream_id, StreamControl { sender, abort }))
}
