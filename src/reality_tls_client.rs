use crate::reality::{RealityClientConfig, build_reality_client_hello_with_alpn};
use crate::utls::UtlsFingerprint;
use crate::vless_vision::VisionControl;
use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::{Hmac, Mac};
use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::pin::Pin;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[derive(Default)]
struct WriteProgress {
    pending: AtomicUsize,
    closed: AtomicBool,
    // Every flush/shutdown waiter registers; a single slot let
    // concurrent waiters overwrite each other's waker and hang
    // (audit9 auditor6 low).
    wakers: Mutex<Vec<std::task::Waker>>,
}
impl WriteProgress {
    fn register(&self, waker: &std::task::Waker) {
        let mut wakers = self.wakers.lock().unwrap_or_else(|e| e.into_inner());
        if !wakers.iter().any(|w| w.will_wake(waker)) {
            wakers.push(waker.clone());
        }
    }
    fn wake(&self) {
        let wakers = std::mem::take(&mut *self.wakers.lock().unwrap_or_else(|e| e.into_inner()));
        for waker in wakers {
            waker.wake();
        }
    }
}
use std::task::{Context as TaskContext, Poll};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex,
};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::sync::mpsc::{Receiver, Sender, channel};
use tokio::task::JoinHandle;
use x25519_dalek::{PublicKey, StaticSecret};

const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_MAX_PLAINTEXT_LEN: usize = 16 * 1024;
const TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC: u8 = 20;
const TLS_CONTENT_TYPE_ALERT: u8 = 21;
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 22;
const TLS_CONTENT_TYPE_APPLICATION_DATA: u8 = 23;
const TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET: u8 = 4;
const TLS_HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS: u8 = 8;
const TLS_HANDSHAKE_TYPE_CERTIFICATE: u8 = 11;
const TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY: u8 = 15;
const TLS_HANDSHAKE_TYPE_FINISHED: u8 = 20;
const TLS_HANDSHAKE_TYPE_KEY_UPDATE: u8 = 24;
const TLS_ALERT_WARNING: u8 = 1;
const TLS_ALERT_CLOSE_NOTIFY: u8 = 0;
const TLS_GROUP_X25519: u16 = 29;
const TLS_SIGNATURE_SCHEME_ED25519: u16 = 0x0807;
const TLS13_LABEL_PREFIX: &[u8] = b"tls13 ";
const TLS13_SERVER_CERT_VERIFY_CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify";
const REALITY_PIPE_CAPACITY: usize = 256 * 1024;

type HmacSha512 = Hmac<Sha512>;

pub struct RealityTlsClientStream {
    reader: DuplexStream,
    writer: DuplexStream,
    read_task: JoinHandle<Result<()>>,
    write_task: JoinHandle<Result<()>>,
    progress: Arc<WriteProgress>,
    read_permit: Option<Sender<()>>,
    permit_needed: bool,
}

impl Drop for RealityTlsClientStream {
    fn drop(&mut self) {
        self.read_task.abort();
        self.write_task.abort();
    }
}

impl AsyncRead for RealityTlsClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.reader).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.permit_needed = true;
        }
        if result.is_pending() && self.permit_needed {
            if let Some(permit) = &self.read_permit {
                // Bounded(1) + try_send: permits only mean "the
                // consumer read", one outstanding is enough and
                // an unbounded queue could pile up (audit9 low).
                let _ = permit.try_send(());
            }
            self.permit_needed = false;
        }
        result
    }
}

impl AsyncWrite for RealityTlsClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.progress.pending.fetch_add(buf.len(), Ordering::AcqRel);
        let result = Pin::new(&mut self.writer).poll_write(cx, buf);
        let written = match &result {
            Poll::Ready(Ok(n)) => *n,
            _ => 0,
        };
        self.progress
            .pending
            .fetch_sub(buf.len() - written, Ordering::AcqRel);
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        self.progress.register(cx.waker());
        if self.progress.pending.load(Ordering::Acquire) == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.progress.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "REALITY writer stopped",
            )));
        }
        Poll::Pending
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        // Shutdown must drain (audit9 M-05): plaintext already
        // accepted into the pipe has to reach the wire, and the
        // close_notify/FIN the outbound pump sends on pipe EOF
        // must complete, before Ready. Otherwise the usual
        // write -> shutdown().await -> drop sequence aborts the
        // pump and truncates the tail.
        self.progress.register(cx.waker());
        if self.progress.pending.load(Ordering::Acquire) > 0 {
            if self.progress.closed.load(Ordering::Acquire) {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "REALITY writer stopped with data undelivered",
                )));
            }
            return Poll::Pending;
        }
        match Pin::new(&mut self.writer).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {}
            other => return other,
        }
        if self.progress.closed.load(Ordering::Acquire) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

pub(crate) async fn connect(
    stream: TcpStream,
    config: &RealityClientConfig,
    server_name: &str,
    fingerprint: UtlsFingerprint,
    alpn_protocols: Option<Vec<Vec<u8>>>,
    vision: Option<Arc<VisionControl>>,
) -> Result<RealityTlsClientStream> {
    // Internal total deadline for the whole handshake
    // (ClientHello write, ServerHello, encrypted handshake,
    // Finished write). Callers wrapped this inconsistently
    // (Trojan 15s, VLESS 30s, direct callers unbounded), and a
    // blackhole peer otherwise pinned the dial task forever.
    tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT,
        connect_inner(
            stream,
            config,
            server_name,
            fingerprint,
            alpn_protocols,
            vision,
        ),
    )
    .await
    .context("REALITY handshake timed out")?
}

async fn connect_inner(
    mut stream: TcpStream,
    config: &RealityClientConfig,
    server_name: &str,
    fingerprint: UtlsFingerprint,
    alpn_protocols: Option<Vec<Vec<u8>>>,
    vision: Option<Arc<VisionControl>>,
) -> Result<RealityTlsClientStream> {
    let built =
        build_reality_client_hello_with_alpn(config, server_name, fingerprint, alpn_protocols)
            .context("build REALITY ClientHello")?;
    // What we offered, parsed back from the exact ClientHello
    // bytes, so ServerHello/EncryptedExtensions selections can
    // be validated against the offer (session-id echo, cipher,
    // key_share group, ALPN, extension set).
    let offer = parse_client_hello_offer(&built.client_hello.handshake)
        .context("parse REALITY ClientHello offer")?;
    stream
        .write_all(&built.client_hello.record)
        .await
        .context("write REALITY ClientHello")?;
    stream.flush().await.context("flush REALITY ClientHello")?;

    let server_hello = read_server_hello(&mut stream)
        .await
        .context("read REALITY ServerHello")?;
    let parsed_server = parse_server_hello(&server_hello, &offer)?;
    let suite = CipherSuite::from_id(parsed_server.cipher_suite)?;

    let shared_secret = StaticSecret::from(built.client_hello.private_key)
        .diffie_hellman(&PublicKey::from(parsed_server.x25519_public_key));
    ensure!(
        shared_secret.was_contributory(),
        "REALITY server X25519 key_share is a low-order point"
    );
    let shared_secret = shared_secret.to_bytes();
    let mut transcript = TranscriptHash::new(suite.hash_kind());
    transcript.update(&built.client_hello.handshake);
    transcript.update(&server_hello);

    let mut key_schedule = Tls13KeySchedule::new(suite.hash_kind());
    key_schedule.input_secret(&shared_secret);
    let server_hello_hash = transcript.finish();
    let client_handshake_secret = key_schedule
        .derive_secret(b"c hs traffic", &server_hello_hash)
        .context("derive REALITY client handshake traffic secret")?;
    let server_handshake_secret = key_schedule
        .derive_secret(b"s hs traffic", &server_hello_hash)
        .context("derive REALITY server handshake traffic secret")?;
    let mut handshake_reader = RecordCipher::new(suite, &server_handshake_secret)
        .context("create REALITY handshake reader")?;
    let mut handshake_writer = RecordCipher::new(suite, &client_handshake_secret)
        .context("create REALITY handshake writer")?;

    read_server_handshake_messages(
        &mut stream,
        &mut handshake_reader,
        suite,
        &built.auth_key,
        &offer,
        &mut transcript,
        &server_handshake_secret,
    )
    .await?;
    let after_server_finished_hash = transcript.finish();

    let client_finished = build_finished(
        suite.hash_kind(),
        &client_handshake_secret,
        &after_server_finished_hash,
    )
    .context("build REALITY client Finished")?;
    let client_finished_record = handshake_writer
        .encrypt_record(TLS_CONTENT_TYPE_HANDSHAKE, &client_finished)
        .context("encrypt REALITY client Finished")?;
    stream
        .write_all(&client_finished_record)
        .await
        .context("write REALITY client Finished")?;
    stream
        .flush()
        .await
        .context("flush REALITY client Finished")?;

    key_schedule.input_empty();
    let client_application_secret = key_schedule
        .derive_secret(b"c ap traffic", &after_server_finished_hash)
        .context("derive REALITY client application traffic secret")?;
    let server_application_secret = key_schedule
        .derive_secret(b"s ap traffic", &after_server_finished_hash)
        .context("derive REALITY server application traffic secret")?;
    let reader_cipher = RecordCipher::new(suite, &server_application_secret)
        .context("create REALITY application reader")?;
    let writer_cipher = RecordCipher::new(suite, &client_application_secret)
        .context("create REALITY application writer")?;
    Ok(spawn_reality_stream(
        stream,
        reader_cipher,
        writer_cipher,
        vision,
    ))
}

fn spawn_reality_stream(
    stream: TcpStream,
    reader_cipher: RecordCipher,
    writer_cipher: RecordCipher,
    vision: Option<Arc<VisionControl>>,
) -> RealityTlsClientStream {
    let (inbound_sink, reader) = duplex(REALITY_PIPE_CAPACITY);
    let (writer, outbound_source) = duplex(REALITY_PIPE_CAPACITY);
    let (stream_reader, stream_writer) = stream.into_split();
    let control = Arc::new(ControlQueue::default());
    let (permit_tx, permit_rx) = channel(1);
    let read_vision = vision.clone();
    let read_control = control.clone();
    let read_task = tokio::spawn(async move {
        pump_inbound(
            stream_reader,
            inbound_sink,
            reader_cipher,
            read_control,
            read_vision,
            permit_rx,
        )
        .await
    });
    let progress = Arc::new(WriteProgress::default());
    let write_progress = progress.clone();
    let vision_enabled = vision.is_some();
    let write_task = tokio::spawn(async move {
        let result = pump_outbound(
            stream_writer,
            outbound_source,
            writer_cipher,
            control,
            vision,
            &write_progress,
        )
        .await;
        write_progress.closed.store(true, Ordering::Release);
        write_progress.wake();
        result
    });
    RealityTlsClientStream {
        reader,
        writer,
        read_task,
        write_task,
        progress,
        read_permit: vision_enabled.then_some(permit_tx),
        permit_needed: false,
    }
}

async fn pump_inbound(
    mut stream: tokio::net::tcp::OwnedReadHalf,
    mut sink: DuplexStream,
    mut cipher: RecordCipher,
    control: Arc<ControlQueue>,
    vision: Option<Arc<VisionControl>>,
    mut permit: Receiver<()>,
) -> Result<()> {
    let mut record_payload = Vec::with_capacity(TLS_MAX_PLAINTEXT_LEN + 256);
    let mut post_handshake_ccs = 0usize;
    let mut key_update_requested = false;
    // Post-handshake handshake messages may span records
    // (audit9 L-R2); reassemble instead of requiring one
    // record per message.
    let mut handshake_buf: Vec<u8> = Vec::new();
    let mut empty_records = 0usize;
    let mut session_tickets = 0usize;
    loop {
        if vision.as_ref().is_some_and(|v| v.read_direct()) {
            tokio::io::copy(&mut stream, &mut sink).await?;
            sink.shutdown().await?;
            return Ok(());
        }
        let Some(record_content_type) =
            read_tls_record_into(&mut stream, &mut record_payload).await?
        else {
            try_send_control(&control, OutboundControl::CloseNotify);
            sink.shutdown().await.ok();
            return Ok(());
        };
        match record_content_type {
            TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC => {
                // Same cap as the handshake phases: a post-
                // handshake CCS flood otherwise loops forever
                // consuming records without bound.
                post_handshake_ccs += 1;
                ensure!(
                    post_handshake_ccs <= 4,
                    "too many REALITY ChangeCipherSpec records"
                );
                ensure!(
                    record_payload == [1],
                    "invalid REALITY ChangeCipherSpec payload"
                );
            }
            TLS_CONTENT_TYPE_ALERT => {
                // Post-handshake alerts are encrypted in TLS 1.3.
                // A plaintext alert here is unauthenticated: a
                // path attacker could inject close_notify and
                // truncate the stream into a clean EOF (audit9
                // auditor4 M3). Never treat it as graceful.
                bail!(
                    "REALITY peer sent plaintext alert after handshake {:?}",
                    record_payload
                );
            }
            TLS_CONTENT_TYPE_APPLICATION_DATA => {
                // Inbound AEAD record limit: ask the peer to
                // rekey at 3/4 of the limit; if it keeps
                // sending past the limit without a KeyUpdate,
                // close instead of exceeding the bound.
                ensure!(
                    cipher.sequence < cipher.suite.record_limit(),
                    "REALITY peer exceeded the AEAD record limit without KeyUpdate"
                );
                let content_type = cipher
                    .decrypt_record_in_place(record_content_type, &mut record_payload)
                    .context("decrypt REALITY application record")?;
                if cipher.sequence >= cipher.suite.record_limit() * 3 / 4 && !key_update_requested {
                    key_update_requested = true;
                    try_send_control(&control, OutboundControl::KeyUpdateRequest);
                }
                match content_type {
                    TLS_CONTENT_TYPE_APPLICATION_DATA => {
                        if record_payload.is_empty() {
                            empty_records += 1;
                            ensure!(
                                empty_records <= 64,
                                "REALITY peer flooding empty application records"
                            );
                        } else {
                            empty_records = 0;
                        }
                        sink.write_all(&record_payload)
                            .await
                            .context("write REALITY plaintext into pipe")?;
                        if vision.is_some() && permit.recv().await.is_none() {
                            return Ok(());
                        }
                    }
                    TLS_CONTENT_TYPE_ALERT => {
                        if record_payload.len() == 2
                            && record_payload[0] == TLS_ALERT_WARNING
                            && record_payload[1] == TLS_ALERT_CLOSE_NOTIFY
                        {
                            try_send_control(&control, OutboundControl::CloseNotify);
                            sink.shutdown().await.ok();
                            return Ok(());
                        }
                        bail!("REALITY peer sent encrypted alert {:?}", record_payload);
                    }
                    TLS_CONTENT_TYPE_HANDSHAKE => {
                        if record_payload.is_empty() {
                            empty_records += 1;
                            ensure!(
                                empty_records <= 64,
                                "REALITY peer flooding empty handshake records"
                            );
                        } else {
                            empty_records = 0;
                        }
                        ensure!(
                            handshake_buf.len() + record_payload.len() <= 256 * 1024,
                            "REALITY post-handshake message exceeds size bound"
                        );
                        handshake_buf.extend_from_slice(&record_payload);
                        loop {
                            if handshake_buf.len() < 4 {
                                break;
                            }
                            let message_len = read_u24_at(
                                &handshake_buf,
                                1,
                                "REALITY post-handshake message length",
                            )? as usize;
                            ensure!(
                                message_len <= 256 * 1024,
                                "REALITY post-handshake message exceeds size bound"
                            );
                            if handshake_buf.len() < 4 + message_len {
                                break;
                            }
                            let message: Vec<u8> = handshake_buf.drain(..4 + message_len).collect();
                            if message[0] == TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET {
                                session_tickets += 1;
                                ensure!(
                                    session_tickets <= 1024,
                                    "REALITY peer flooding NewSessionTicket"
                                );
                            }
                            handle_post_handshake_message(&mut cipher, &message, &control)?;
                        }
                        if cipher.sequence < cipher.suite.record_limit() * 3 / 4 {
                            key_update_requested = false;
                        }
                    }
                    other => bail!("unexpected REALITY inner content type {other}"),
                }
            }
            other => bail!("unexpected REALITY record type {other}"),
        }
    }
}

async fn pump_outbound(
    mut stream: tokio::net::tcp::OwnedWriteHalf,
    mut source: DuplexStream,
    mut cipher: RecordCipher,
    control: Arc<ControlQueue>,
    vision: Option<Arc<VisionControl>>,
    progress: &WriteProgress,
) -> Result<()> {
    let mut buffer = vec![0u8; TLS_MAX_PLAINTEXT_LEN];
    let mut write_buf = Vec::with_capacity(4 * (TLS_MAX_PLAINTEXT_LEN + 32));
    loop {
        tokio::select! {
            biased;
            _ = control.notify.notified() => {
                let (key_update, close_notify) = control.take();
                if close_notify {
                    if !vision.as_ref().is_some_and(|v| v.read_direct() || v.write_direct()) {
                        send_close_notify(&mut stream, &mut cipher).await.ok();
                    }
                    stream.shutdown().await.ok();
                    return Ok(());
                }
                if let Some(request_update) = key_update {
                    ensure!(!vision.as_ref().is_some_and(|v| v.write_direct()), "REALITY KeyUpdate after Vision DIRECT");
                    send_key_update(&mut stream, &mut cipher, request_update).await?;
                }
            }
            read = source.read(&mut buffer) => {
                let read = read.context("read REALITY plaintext from pipe")?;
                if read == 0 {
                    if !vision.as_ref().is_some_and(|v| v.read_direct() || v.write_direct()) {
                        send_close_notify(&mut stream, &mut cipher).await.ok();
                    }
                    stream.shutdown().await.ok();
                    return Ok(());
                }
                write_buf.clear();
                let mut total_plain = read;
                let mut eof_after_batch = false;
                // Active KeyUpdate: rekey before the AEAD
                // record limit, with headroom for this batch
                // (up to 4 records) plus the KeyUpdate record
                // itself, which must precede the batch on the
                // wire. Vision DIRECT has no TLS records left
                // to protect and cannot rekey; it is exempt.
                if !vision.as_ref().is_some_and(|v| v.write_direct())
                    && cipher.key_update_due(5)
                {
                    send_key_update(&mut stream, &mut cipher, 0).await?;
                }
                if vision.as_ref().is_some_and(|v| v.write_direct()) {
                    write_buf.extend_from_slice(&buffer[..read]);
                } else {
                    cipher
                        .encrypt_record_into(
                            TLS_CONTENT_TYPE_APPLICATION_DATA,
                            &buffer[..read],
                            &mut write_buf,
                        )
                        .context("encrypt REALITY application record")?;
                    for _ in 0..3 {
                        match try_read_duplex(&mut source, &mut buffer)
                            .context("drain REALITY plaintext pipe")?
                        {
                            Some(0) => {
                                eof_after_batch = true;
                                break;
                            }
                            Some(more) => {
                                cipher
                                    .encrypt_record_into(
                                        TLS_CONTENT_TYPE_APPLICATION_DATA,
                                        &buffer[..more],
                                        &mut write_buf,
                                    )
                                    .context("encrypt REALITY application record")?;
                                total_plain += more;
                            }
                            None => break,
                        }
                    }
                }
                stream
                    .write_all(&write_buf)
                    .await
                    .context("write REALITY application record")?;
                stream.flush().await?;
                progress.pending.fetch_sub(total_plain, Ordering::AcqRel);
                progress.wake();
                if eof_after_batch {
                    if !vision.as_ref().is_some_and(|v| v.read_direct() || v.write_direct()) {
                        send_close_notify(&mut stream, &mut cipher).await.ok();
                    }
                    stream.shutdown().await.ok();
                    return Ok(());
                }
            }
        }
    }
}

fn try_read_duplex(source: &mut DuplexStream, buffer: &mut [u8]) -> std::io::Result<Option<usize>> {
    let waker = std::task::Waker::noop();
    let mut cx = TaskContext::from_waker(waker);
    let mut read_buf = ReadBuf::new(buffer);
    match Pin::new(source).poll_read(&mut cx, &mut read_buf) {
        Poll::Ready(Ok(())) => Ok(Some(read_buf.filled().len())),
        Poll::Ready(Err(err)) => Err(err),
        Poll::Pending => Ok(None),
    }
}

fn handle_post_handshake_message(
    cipher: &mut RecordCipher,
    bytes: &[u8],
    control: &ControlQueue,
) -> Result<usize> {
    ensure!(
        bytes.len() >= 4,
        "truncated REALITY post-handshake message header"
    );
    let message_len = read_u24_at(bytes, 1, "REALITY post-handshake message length")? as usize;
    let total_len = 4 + message_len;
    ensure!(
        bytes.len() >= total_len,
        "truncated REALITY post-handshake message body"
    );
    match bytes[0] {
        TLS_HANDSHAKE_TYPE_NEW_SESSION_TICKET => {}
        TLS_HANDSHAKE_TYPE_KEY_UPDATE => {
            ensure!(message_len == 1, "REALITY KeyUpdate payload must be 1 byte");
            let request_update = bytes[4];
            ensure!(
                request_update <= 1,
                "REALITY KeyUpdate request_update must be 0 or 1"
            );
            cipher
                .update_key()
                .context("update REALITY application traffic key")?;
            if request_update == 1 {
                try_send_control(control, OutboundControl::KeyUpdate);
            }
        }
        other => bail!("unsupported REALITY post-handshake message type {other}"),
    }
    Ok(total_len)
}

async fn send_close_notify(
    stream: &mut tokio::net::tcp::OwnedWriteHalf,
    cipher: &mut RecordCipher,
) -> Result<()> {
    // Even the final alert must not exceed the record limit:
    // rekey first if the close_notify would cross it.
    if cipher.key_update_due(2) {
        send_key_update(stream, cipher, 0).await?;
    }
    let record = cipher
        .encrypt_record(
            TLS_CONTENT_TYPE_ALERT,
            &[TLS_ALERT_WARNING, TLS_ALERT_CLOSE_NOTIFY],
        )
        .context("encrypt REALITY close_notify")?;
    stream
        .write_all(&record)
        .await
        .context("write REALITY close_notify")?;
    stream.flush().await.context("flush REALITY close_notify")
}

async fn send_key_update(
    stream: &mut tokio::net::tcp::OwnedWriteHalf,
    cipher: &mut RecordCipher,
    request_update: u8,
) -> Result<()> {
    let message = build_handshake_message(TLS_HANDSHAKE_TYPE_KEY_UPDATE, &[request_update])
        .context("build REALITY KeyUpdate")?;
    let record = cipher
        .encrypt_record(TLS_CONTENT_TYPE_HANDSHAKE, &message)
        .context("encrypt REALITY KeyUpdate")?;
    stream
        .write_all(&record)
        .await
        .context("write REALITY KeyUpdate")?;
    stream.flush().await.context("flush REALITY KeyUpdate")?;
    cipher.update_key().context("update REALITY send key")
}

async fn read_server_hello(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut handshake = Vec::new();
    let mut expected = None;
    let mut ccs_count = 0usize;
    loop {
        let Some(record) = read_tls_record(stream).await? else {
            bail!("unexpected EOF before REALITY ServerHello");
        };
        match record.content_type {
            TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC => {
                ccs_count += 1;
                ensure!(ccs_count <= 4, "too many REALITY ChangeCipherSpec records");
                ensure!(
                    record.payload == [1],
                    "invalid REALITY ChangeCipherSpec payload before ServerHello"
                );
            }
            TLS_CONTENT_TYPE_HANDSHAKE => {
                ensure!(
                    handshake.len() + record.payload.len() <= 256 * 1024,
                    "REALITY ServerHello exceeds size bound"
                );
                handshake.extend_from_slice(&record.payload);
                if handshake.len() >= 4 && expected.is_none() {
                    ensure!(
                        handshake[0] == 2,
                        "REALITY expected ServerHello handshake message"
                    );
                    expected = Some(
                        4 + read_u24_at(&handshake, 1, "REALITY ServerHello length")? as usize,
                    );
                }
                if let Some(expected) = expected
                    && handshake.len() >= expected
                {
                    ensure!(
                        handshake.len() == expected,
                        "REALITY ServerHello contained trailing plaintext handshake bytes"
                    );
                    return Ok(handshake);
                }
            }
            TLS_CONTENT_TYPE_ALERT => bail!("REALITY peer sent plaintext alert before ServerHello"),
            other => bail!("unexpected REALITY record type {other} before ServerHello"),
        }
    }
}

async fn read_server_handshake_messages(
    stream: &mut TcpStream,
    handshake_reader: &mut RecordCipher,
    suite: CipherSuite,
    auth_key: &[u8; 32],
    offer: &ClientHelloOffer,
    transcript: &mut TranscriptHash,
    server_handshake_secret: &[u8],
) -> Result<()> {
    let mut buffer = Vec::new();
    let mut ccs_count = 0usize;
    let mut encrypted_extensions_seen = false;
    let mut certificate_public_key = None;
    let mut certificate_verified = false;
    loop {
        let Some(mut record) = read_tls_record(stream).await? else {
            bail!("unexpected EOF before REALITY server Finished");
        };
        match record.content_type {
            TLS_CONTENT_TYPE_CHANGE_CIPHER_SPEC => {
                ccs_count += 1;
                ensure!(ccs_count <= 4, "too many REALITY ChangeCipherSpec records");
                ensure!(
                    record.payload == [1],
                    "invalid REALITY ChangeCipherSpec payload"
                );
            }
            TLS_CONTENT_TYPE_ALERT => bail!("REALITY peer sent plaintext alert during handshake"),
            TLS_CONTENT_TYPE_APPLICATION_DATA => {
                let content_type = handshake_reader
                    .decrypt_record_in_place(record.content_type, &mut record.payload)
                    .context("decrypt REALITY server handshake record")?;
                ensure!(
                    content_type == TLS_CONTENT_TYPE_HANDSHAKE,
                    "REALITY expected encrypted handshake record"
                );
                ensure!(
                    buffer.len() + record.payload.len() <= 1024 * 1024,
                    "REALITY server handshake exceeds size bound"
                );
                buffer.extend_from_slice(&record.payload);
                while let Some(message) = take_handshake_message(&mut buffer)? {
                    match message[0] {
                        TLS_HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS => {
                            ensure!(
                                !encrypted_extensions_seen && certificate_public_key.is_none(),
                                "REALITY EncryptedExtensions out of order or duplicate"
                            );
                            encrypted_extensions_seen = true;
                            // Parsed for validation; the negotiated ALPN is not consumed.
                            parse_encrypted_extensions(&message, offer)
                                .context("parse REALITY EncryptedExtensions")?;
                            transcript.update(&message);
                        }
                        TLS_HANDSHAKE_TYPE_CERTIFICATE => {
                            ensure!(
                                encrypted_extensions_seen,
                                "REALITY Certificate arrived before EncryptedExtensions"
                            );
                            ensure!(
                                certificate_public_key.is_none(),
                                "REALITY server sent duplicate Certificate"
                            );
                            let certificate = parse_certificate_message(&message)
                                .context("parse REALITY Certificate")?;
                            let public_key = verify_reality_certificate(&certificate, auth_key)
                                .context("verify REALITY certificate")?;
                            certificate_public_key = Some(public_key);
                            transcript.update(&message);
                        }
                        TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY => {
                            ensure!(
                                !certificate_verified,
                                "REALITY server sent duplicate CertificateVerify"
                            );
                            let public_key = certificate_public_key
                                .context("REALITY CertificateVerify arrived before Certificate")?;
                            verify_certificate_verify(
                                suite.hash_kind(),
                                &public_key,
                                &transcript.finish(),
                                &message,
                            )
                            .context("verify REALITY CertificateVerify")?;
                            certificate_verified = true;
                            transcript.update(&message);
                        }
                        TLS_HANDSHAKE_TYPE_FINISHED => {
                            // The Finished MAC only proves the peer
                            // shares the ECDHE secret; without a
                            // verified REALITY Certificate +
                            // CertificateVerify any MITM that
                            // terminates TLS could impersonate the
                            // server. Require both first.
                            ensure!(
                                encrypted_extensions_seen
                                    && certificate_public_key.is_some()
                                    && certificate_verified,
                                "REALITY server Finished arrived without verified Certificate/CertificateVerify"
                            );
                            verify_finished(
                                suite.hash_kind(),
                                server_handshake_secret,
                                &transcript.finish(),
                                &message,
                            )
                            .context("verify REALITY server Finished")?;
                            transcript.update(&message);
                            // Anything after Finished in the
                            // handshake flight is not a valid
                            // message (NewSessionTicket travels
                            // under application keys); do not
                            // silently drop it (audit9 L2).
                            ensure!(
                                buffer.is_empty(),
                                "REALITY trailing handshake bytes after Finished"
                            );
                            return Ok(());
                        }
                        other => bail!("unexpected REALITY server handshake message type {other}"),
                    }
                }
            }
            other => bail!("unexpected REALITY record type {other} during handshake"),
        }
    }
}

fn take_handshake_message(buffer: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
    if buffer.len() < 4 {
        return Ok(None);
    }
    let message_len = read_u24_at(buffer, 1, "REALITY handshake message length")? as usize;
    ensure!(
        message_len <= 1024 * 1024,
        "REALITY handshake message exceeds size bound"
    );
    let total_len = 4 + message_len;
    if buffer.len() < total_len {
        return Ok(None);
    }
    Ok(Some(buffer.drain(..total_len).collect()))
}

/// The parts of our ClientHello the server's selections must
/// be validated against.
struct ClientHelloOffer {
    session_id: Vec<u8>,
    cipher_suites: Vec<u16>,
    key_share_groups: Vec<u16>,
    alpn_protocols: Vec<Vec<u8>>,
    extension_types: Vec<u16>,
}

fn parse_client_hello_offer(raw: &[u8]) -> Result<ClientHelloOffer> {
    ensure!(raw.len() >= 4 && raw[0] == 1, "invalid ClientHello");
    ensure!(
        read_u24_at(raw, 1, "ClientHello length")? as usize + 4 == raw.len(),
        "ClientHello length mismatch"
    );
    let mut offset = 4 + 2 + 32; // legacy_version + random
    ensure!(offset < raw.len(), "truncated ClientHello session id");
    let session_id_len = raw[offset] as usize;
    offset += 1;
    ensure!(
        offset + session_id_len <= raw.len(),
        "truncated ClientHello session id"
    );
    let session_id = raw[offset..offset + session_id_len].to_vec();
    offset += session_id_len;
    let ciphers_len = read_u16_at(raw, offset, "ClientHello cipher suites length")? as usize;
    offset += 2;
    ensure!(
        ciphers_len.is_multiple_of(2) && offset + ciphers_len <= raw.len(),
        "truncated ClientHello cipher suites"
    );
    let mut cipher_suites = Vec::new();
    for pair in raw[offset..offset + ciphers_len].as_chunks::<2>().0 {
        cipher_suites.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    offset += ciphers_len;
    ensure!(offset < raw.len(), "truncated ClientHello compression");
    let compression_len = raw[offset] as usize;
    offset += 1 + compression_len;
    let extensions_len = read_u16_at(raw, offset, "ClientHello extensions length")? as usize;
    offset += 2;
    let extensions_end = offset + extensions_len;
    ensure!(
        extensions_end == raw.len(),
        "ClientHello extensions length mismatch"
    );
    let mut offer = ClientHelloOffer {
        session_id,
        cipher_suites,
        key_share_groups: Vec::new(),
        alpn_protocols: Vec::new(),
        extension_types: Vec::new(),
    };
    while offset < extensions_end {
        let extension_type = read_u16_at(raw, offset, "ClientHello extension type")?;
        let extension_len = read_u16_at(raw, offset + 2, "ClientHello extension length")? as usize;
        let data_start = offset + 4;
        let data_end = data_start + extension_len;
        ensure!(
            data_end <= extensions_end,
            "truncated ClientHello extension"
        );
        let data = &raw[data_start..data_end];
        offer.extension_types.push(extension_type);
        match extension_type {
            51 => {
                // key_share: list length, then group/length/key.
                let list_len = read_u16_at(data, 0, "ClientHello key_share list length")? as usize;
                ensure!(
                    list_len + 2 == data.len(),
                    "ClientHello key_share length mismatch"
                );
                let mut entry = 2;
                while entry < data.len() {
                    let group = read_u16_at(data, entry, "ClientHello key_share group")?;
                    let key_len =
                        read_u16_at(data, entry + 2, "ClientHello key_share length")? as usize;
                    ensure!(
                        entry + 4 + key_len <= data.len(),
                        "truncated ClientHello key_share entry"
                    );
                    offer.key_share_groups.push(group);
                    entry += 4 + key_len;
                }
            }
            16 => {
                let list_len = read_u16_at(data, 0, "ClientHello ALPN list length")? as usize;
                ensure!(
                    list_len + 2 == data.len(),
                    "ClientHello ALPN length mismatch"
                );
                let mut entry = 2;
                while entry < data.len() {
                    let protocol_len = data[entry] as usize;
                    ensure!(
                        protocol_len > 0 && entry + 1 + protocol_len <= data.len(),
                        "truncated ClientHello ALPN protocol"
                    );
                    offer
                        .alpn_protocols
                        .push(data[entry + 1..entry + 1 + protocol_len].to_vec());
                    entry += 1 + protocol_len;
                }
            }
            _ => {}
        }
        offset = data_end;
    }
    Ok(offer)
}

struct ParsedServerHello {
    cipher_suite: u16,
    x25519_public_key: [u8; 32],
}

fn parse_server_hello(raw: &[u8], offer: &ClientHelloOffer) -> Result<ParsedServerHello> {
    ensure!(raw.len() > 4 + 2 + 32, "truncated REALITY ServerHello");
    ensure!(raw[0] == 2, "REALITY expected ServerHello");
    let declared_len = read_u24_at(raw, 1, "REALITY ServerHello length")? as usize;
    ensure!(
        declared_len + 4 == raw.len(),
        "REALITY ServerHello length mismatch"
    );
    let mut offset = 4;
    ensure!(
        read_u16_at(raw, offset, "REALITY ServerHello legacy_version")? == 0x0303,
        "REALITY ServerHello legacy_version must be TLS 1.2"
    );
    offset += 2;
    ensure!(
        offset + 32 <= raw.len(),
        "truncated REALITY ServerHello random"
    );
    let random = &raw[offset..offset + 32];
    ensure!(
        random
            != [
                0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65,
                0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
                0xc8, 0xa8, 0x33, 0x9c,
            ],
        "REALITY HelloRetryRequest is not supported"
    );
    offset += 32;
    ensure!(
        offset < raw.len(),
        "truncated REALITY ServerHello session id length"
    );
    let session_id_len = raw[offset] as usize;
    offset += 1;
    ensure!(
        offset + session_id_len <= raw.len(),
        "truncated REALITY ServerHello session id"
    );
    // TLS 1.3 legacy_session_id_echo must echo ours exactly;
    // a mismatch means this ServerHello answers a different
    // ClientHello (or a middlebox spliced it).
    ensure!(
        raw[offset..offset + session_id_len] == offer.session_id[..],
        "REALITY ServerHello session id does not echo the ClientHello"
    );
    offset += session_id_len;
    ensure!(
        offset + 3 <= raw.len(),
        "truncated REALITY ServerHello selected cipher"
    );
    let cipher_suite = read_u16_at(raw, offset, "REALITY ServerHello cipher suite")?;
    ensure!(
        offer.cipher_suites.contains(&cipher_suite),
        "REALITY ServerHello cipher suite 0x{cipher_suite:04x} was not offered"
    );
    offset += 2;
    ensure!(
        raw[offset] == 0,
        "REALITY ServerHello compression must be null"
    );
    offset += 1;

    let extensions_len =
        read_u16_at(raw, offset, "REALITY ServerHello extensions length")? as usize;
    offset += 2;
    let extensions_end = offset + extensions_len;
    ensure!(
        extensions_end == raw.len(),
        "REALITY ServerHello extensions length mismatch"
    );
    let mut tls13 = false;
    let mut x25519_public_key = None;
    let mut seen_extensions: Vec<u16> = Vec::new();
    while offset < extensions_end {
        let extension_type = read_u16_at(raw, offset, "REALITY ServerHello extension type")?;
        let extension_len =
            read_u16_at(raw, offset + 2, "REALITY ServerHello extension length")? as usize;
        let data_start = offset + 4;
        let data_end = data_start + extension_len;
        ensure!(
            data_end <= extensions_end,
            "truncated REALITY ServerHello extension"
        );
        // RFC 8446: an extension type must not appear twice.
        // Last-wins parsing let a spliced second key_share or
        // supported_versions override the first.
        ensure!(
            !seen_extensions.contains(&extension_type),
            "REALITY ServerHello has duplicate extension {extension_type}"
        );
        seen_extensions.push(extension_type);
        let data = &raw[data_start..data_end];
        match extension_type {
            43 => {
                ensure!(
                    data == [0x03, 0x04],
                    "REALITY ServerHello must negotiate TLS 1.3"
                );
                tls13 = true;
            }
            51 => {
                ensure!(data.len() >= 4, "truncated REALITY ServerHello key_share");
                let group = read_u16_at(data, 0, "REALITY ServerHello key_share group")?;
                let key_len =
                    read_u16_at(data, 2, "REALITY ServerHello key_share length")? as usize;
                ensure!(
                    4 + key_len == data.len(),
                    "REALITY ServerHello key_share length mismatch"
                );
                ensure!(
                    offer.key_share_groups.contains(&group),
                    "REALITY ServerHello key_share group {group} was not offered"
                );
                ensure!(
                    group == TLS_GROUP_X25519,
                    "REALITY only supports X25519 server key_share for outbound"
                );
                ensure!(
                    key_len == 32,
                    "REALITY X25519 server key_share must be 32 bytes"
                );
                let mut key = [0u8; 32];
                key.copy_from_slice(&data[4..]);
                x25519_public_key = Some(key);
            }
            // Only supported_versions and key_share may appear
            // in a TLS 1.3 ServerHello (pre_shared_key would
            // mean PSK resumption, which we never offered).
            other => bail!("unexpected REALITY ServerHello extension {other}"),
        }
        offset = data_end;
    }
    ensure!(tls13, "REALITY ServerHello missing supported_versions");
    Ok(ParsedServerHello {
        cipher_suite,
        x25519_public_key: x25519_public_key.context("REALITY ServerHello missing key_share")?,
    })
}

fn parse_encrypted_extensions(message: &[u8], offer: &ClientHelloOffer) -> Result<Option<Vec<u8>>> {
    ensure!(
        message.len() >= 6 && message[0] == TLS_HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS,
        "invalid REALITY EncryptedExtensions"
    );
    ensure!(
        read_u24_at(message, 1, "REALITY EncryptedExtensions length")? as usize + 4
            == message.len(),
        "REALITY EncryptedExtensions length mismatch"
    );
    let mut offset = 4;
    let extensions_len = read_u16_at(
        message,
        offset,
        "REALITY EncryptedExtensions extensions length",
    )? as usize;
    offset += 2;
    let extensions_end = offset + extensions_len;
    ensure!(
        extensions_end == message.len(),
        "REALITY EncryptedExtensions extensions length mismatch"
    );
    let mut selected_alpn = None;
    let mut seen_extensions: Vec<u16> = Vec::new();
    while offset < extensions_end {
        let extension_type = read_u16_at(
            message,
            offset,
            "REALITY EncryptedExtensions extension type",
        )?;
        let extension_len = read_u16_at(
            message,
            offset + 2,
            "REALITY EncryptedExtensions extension length",
        )? as usize;
        let data_start = offset + 4;
        let data_end = data_start + extension_len;
        ensure!(
            data_end <= extensions_end,
            "truncated REALITY EncryptedExtensions extension"
        );
        ensure!(
            !seen_extensions.contains(&extension_type),
            "REALITY EncryptedExtensions has duplicate extension {extension_type}"
        );
        seen_extensions.push(extension_type);
        // EncryptedExtensions may only answer extensions the
        // ClientHello actually offered, and only the extension
        // types RFC 8446 permits there: key_share (51),
        // supported_versions (43) and friends belong to
        // ServerHello and must not reappear here (audit9 L-R3).
        ensure!(
            offer.extension_types.contains(&extension_type),
            "REALITY EncryptedExtensions extension {extension_type} was not offered"
        );
        ensure!(
            matches!(extension_type, 0 | 1 | 10 | 14 | 15 | 16 | 19 | 20 | 28),
            "REALITY EncryptedExtensions extension {extension_type} is not permitted there"
        );
        if extension_type == 0 {
            ensure!(
                extension_len == 0,
                "REALITY EncryptedExtensions server_name must be empty"
            );
        }
        if extension_type == 16 {
            let selected = parse_selected_alpn(&message[data_start..data_end])?;
            // The selected ALPN must be one we offered. (No
            // ALPN extension at all stays acceptable: a server
            // with no overlap omits it, and REALITY peers in
            // the wild do; the caller does not consume ALPN.)
            ensure!(
                offer.alpn_protocols.contains(&selected),
                "REALITY selected ALPN was not offered"
            );
            selected_alpn = Some(selected);
        }
        offset = data_end;
    }
    Ok(selected_alpn)
}

fn parse_selected_alpn(bytes: &[u8]) -> Result<Vec<u8>> {
    let list_len = read_u16_at(bytes, 0, "REALITY selected ALPN list length")? as usize;
    ensure!(
        list_len + 2 == bytes.len(),
        "REALITY selected ALPN list length mismatch"
    );
    ensure!(list_len >= 1, "REALITY selected ALPN is empty");
    let protocol_len = bytes[2] as usize;
    ensure!(
        protocol_len + 3 == bytes.len(),
        "REALITY selected ALPN payload length mismatch"
    );
    Ok(bytes[3..].to_vec())
}

fn parse_certificate_message(message: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        message.len() >= 8 && message[0] == TLS_HANDSHAKE_TYPE_CERTIFICATE,
        "invalid REALITY Certificate message"
    );
    ensure!(
        read_u24_at(message, 1, "REALITY Certificate length")? as usize + 4 == message.len(),
        "REALITY Certificate length mismatch"
    );
    let mut offset = 4;
    let request_context_len = message[offset] as usize;
    // Server Certificate request_context is always empty.
    ensure!(
        request_context_len == 0,
        "REALITY Certificate request_context must be empty"
    );
    offset += 1;
    ensure!(
        offset + 3 <= message.len(),
        "truncated REALITY Certificate list length"
    );
    let list_len = read_u24_at(message, offset, "REALITY Certificate list length")? as usize;
    offset += 3;
    let list_end = offset + list_len;
    ensure!(
        list_end == message.len(),
        "REALITY Certificate list length mismatch"
    );
    // Validate every entry's framing, not just the first
    // certificate: trailing garbage after the first entry was
    // previously accepted unseen.
    let mut first_certificate = None;
    while offset < list_end {
        let cert_len = read_u24_at(message, offset, "REALITY Certificate entry length")? as usize;
        offset += 3;
        ensure!(
            cert_len > 0 && offset + cert_len + 2 <= list_end,
            "truncated REALITY Certificate entry"
        );
        if first_certificate.is_none() {
            first_certificate = Some(message[offset..offset + cert_len].to_vec());
        }
        offset += cert_len;
        let extensions_len = read_u16_at(
            message,
            offset,
            "REALITY Certificate entry extensions length",
        )? as usize;
        offset += 2;
        ensure!(
            offset + extensions_len <= list_end,
            "truncated REALITY Certificate entry extensions"
        );
        offset += extensions_len;
    }
    ensure!(
        offset == list_end,
        "REALITY Certificate list has trailing bytes"
    );
    first_certificate.context("REALITY Certificate list is empty")
}

fn verify_reality_certificate(certificate: &[u8], auth_key: &[u8; 32]) -> Result<[u8; 32]> {
    let (public_key, signature) = certificate_public_key_and_signature(certificate)?;
    let mut hmac = <HmacSha512 as Mac>::new_from_slice(auth_key)
        .context("initialize REALITY certificate HMAC")?;
    hmac.update(&public_key);
    let expected = hmac.finalize().into_bytes();
    ensure!(
        crate::protocol::constant_time_eq(&signature, expected.as_slice()),
        "REALITY certificate HMAC signature mismatch"
    );
    Ok(public_key)
}

fn certificate_public_key_and_signature(certificate: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
    let root = read_der_element(certificate, 0)?;
    ensure!(root.tag == 0x30, "REALITY certificate root is not SEQUENCE");
    ensure!(
        root.end == certificate.len(),
        "REALITY certificate has trailing data"
    );
    let tbs = read_der_element(certificate, root.content_start)?;
    ensure!(tbs.tag == 0x30, "REALITY certificate TBS is not SEQUENCE");
    let signature_algorithm = read_der_element(certificate, tbs.end)?;
    ensure!(
        signature_algorithm.tag == 0x30,
        "REALITY certificate signature algorithm is not SEQUENCE"
    );
    let signature = read_der_element(certificate, signature_algorithm.end)?;
    ensure!(
        signature.tag == 0x03,
        "REALITY certificate signature is not BIT STRING"
    );
    ensure!(
        signature.content_end == root.content_end,
        "REALITY certificate signature is not final element"
    );
    ensure!(
        signature.content_end > signature.content_start
            && certificate[signature.content_start] == 0,
        "REALITY certificate signature has unused bits"
    );
    let signature_bytes = certificate[signature.content_start + 1..signature.content_end].to_vec();
    ensure!(
        signature_bytes.len() == 64,
        "REALITY certificate signature must be 64 bytes"
    );

    let spki = certificate_tbs_spki(certificate, &tbs)?;
    let algorithm = read_der_element(certificate, spki.content_start)?;
    ensure!(
        algorithm.tag == 0x30,
        "REALITY certificate SPKI algorithm is not SEQUENCE"
    );
    let oid = read_der_element(certificate, algorithm.content_start)?;
    ensure!(
        oid.tag == 0x06 && certificate[oid.content_start..oid.content_end] == [0x2b, 0x65, 0x70],
        "REALITY certificate public key is not Ed25519"
    );
    let bit_string = read_der_element(certificate, algorithm.end)?;
    ensure!(
        bit_string.tag == 0x03,
        "REALITY certificate public key is not BIT STRING"
    );
    ensure!(
        bit_string.content_end == spki.content_end,
        "REALITY certificate SPKI has trailing data"
    );
    ensure!(
        bit_string.content_end == bit_string.content_start + 33
            && certificate[bit_string.content_start] == 0,
        "REALITY certificate Ed25519 public key length mismatch"
    );
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&certificate[bit_string.content_start + 1..bit_string.content_end]);
    Ok((public_key, signature_bytes))
}

fn certificate_tbs_spki(certificate: &[u8], tbs: &DerElement) -> Result<DerElement> {
    let mut offset = tbs.content_start;
    ensure!(
        offset < tbs.content_end && offset < certificate.len(),
        "REALITY certificate TBS is empty"
    );
    if certificate[offset] == 0xa0 {
        offset = read_der_element(certificate, offset)?.end;
    }
    for _ in 0..5 {
        offset = read_der_element(certificate, offset)?.end;
        ensure!(
            offset <= tbs.content_end,
            "REALITY certificate TBS element crosses TBS boundary"
        );
    }
    let spki = read_der_element(certificate, offset)?;
    ensure!(
        spki.end <= tbs.content_end,
        "REALITY certificate SPKI crosses TBS boundary"
    );
    ensure!(
        spki.tag == 0x30,
        "REALITY certificate subjectPublicKeyInfo is not SEQUENCE"
    );
    Ok(spki)
}

fn verify_certificate_verify(
    hash_kind: HashKind,
    public_key: &[u8; 32],
    transcript_hash: &[u8],
    message: &[u8],
) -> Result<()> {
    ensure!(
        message.len() >= 8 && message[0] == TLS_HANDSHAKE_TYPE_CERTIFICATE_VERIFY,
        "invalid REALITY CertificateVerify"
    );
    ensure!(
        read_u24_at(message, 1, "REALITY CertificateVerify length")? as usize + 4 == message.len(),
        "REALITY CertificateVerify length mismatch"
    );
    let scheme = read_u16_at(message, 4, "REALITY CertificateVerify scheme")?;
    ensure!(
        scheme == TLS_SIGNATURE_SCHEME_ED25519,
        "REALITY CertificateVerify must use Ed25519"
    );
    let signature_len =
        read_u16_at(message, 6, "REALITY CertificateVerify signature length")? as usize;
    ensure!(
        signature_len + 8 == message.len(),
        "REALITY CertificateVerify signature length mismatch"
    );
    let mut signed = vec![0x20; 64];
    signed.extend_from_slice(TLS13_SERVER_CERT_VERIFY_CONTEXT);
    signed.push(0);
    signed.extend_from_slice(transcript_hash);
    let key = VerifyingKey::from_bytes(public_key).context("load REALITY Ed25519 public key")?;
    let signature =
        Signature::try_from(&message[8..]).context("load REALITY CertificateVerify signature")?;
    // verify_strict rejects small-order A and cofactor
    // malleability that plain verify accepts (audit9 L5).
    key.verify_strict(&signed, &signature)
        .context("REALITY CertificateVerify signature mismatch")?;
    let _ = hash_kind;
    Ok(())
}

fn verify_finished(
    hash_kind: HashKind,
    base_key: &[u8],
    transcript_hash: &[u8],
    finished: &[u8],
) -> Result<()> {
    ensure!(
        finished.len() >= 4 && finished[0] == TLS_HANDSHAKE_TYPE_FINISHED,
        "REALITY Finished is malformed"
    );
    let declared_len = read_u24_at(finished, 1, "REALITY Finished length")? as usize;
    ensure!(
        finished.len() == 4 + declared_len,
        "REALITY Finished length mismatch"
    );
    let expected = finished_verify_data(hash_kind, base_key, transcript_hash)?;
    ensure!(
        crate::protocol::constant_time_eq(&finished[4..], &expected),
        "REALITY Finished verify_data mismatch"
    );
    Ok(())
}

fn build_finished(hash_kind: HashKind, base_key: &[u8], transcript_hash: &[u8]) -> Result<Vec<u8>> {
    let verify_data = finished_verify_data(hash_kind, base_key, transcript_hash)?;
    build_handshake_message(TLS_HANDSHAKE_TYPE_FINISHED, &verify_data)
}

fn finished_verify_data(
    hash_kind: HashKind,
    base_key: &[u8],
    transcript_hash: &[u8],
) -> Result<Vec<u8>> {
    let finished_key = hkdf_expand_label(
        hash_kind,
        base_key,
        b"finished",
        &[],
        hash_kind.output_len(),
    )?;
    Ok(hash_kind.hmac(&finished_key, transcript_hash))
}

fn build_handshake_message(handshake_type: u8, body: &[u8]) -> Result<Vec<u8>> {
    let mut message = Vec::with_capacity(4 + body.len());
    message.push(handshake_type);
    message.extend_from_slice(&encode_u24(body.len())?);
    message.extend_from_slice(body);
    Ok(message)
}

async fn read_tls_record<R>(reader: &mut R) -> Result<Option<TlsRecord>>
where
    R: AsyncRead + Unpin,
{
    let mut payload = Vec::new();
    let Some(content_type) = read_tls_record_into(reader, &mut payload).await? else {
        return Ok(None);
    };
    Ok(Some(TlsRecord {
        content_type,
        payload,
    }))
}

async fn read_tls_record_into<R>(reader: &mut R, payload: &mut Vec<u8>) -> Result<Option<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; TLS_RECORD_HEADER_LEN];
    let Some(()) = read_exact_or_eof(reader, &mut header).await? else {
        return Ok(None);
    };
    // legacy_record_version is always 0x0303 in TLS 1.3
    // records (RFC 8446 §5.1); anything else is not a record
    // this peer should be sending.
    ensure!(
        header[1] == 0x03 && header[2] == 0x03,
        "REALITY record version must be 0x0303"
    );
    let payload_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    // TLSCiphertext max is 2^14 + 256; TLSPlaintext max 2^14.
    // A larger claim is rejected before allocating/reading it.
    let max_payload = if header[0] == TLS_CONTENT_TYPE_APPLICATION_DATA {
        TLS_MAX_PLAINTEXT_LEN + 256
    } else {
        TLS_MAX_PLAINTEXT_LEN
    };
    ensure!(
        payload_len <= max_payload,
        "REALITY record payload {payload_len} exceeds TLS limit"
    );
    payload.resize(payload_len, 0);
    reader
        .read_exact(payload)
        .await
        .context("read REALITY TLS record payload")?;
    Ok(Some(header[0]))
}

async fn read_exact_or_eof<R>(reader: &mut R, buffer: &mut [u8]) -> Result<Option<()>>
where
    R: AsyncRead + Unpin,
{
    let mut offset = 0;
    while offset < buffer.len() {
        let read = reader
            .read(&mut buffer[offset..])
            .await
            .context("read REALITY TLS record header")?;
        if read == 0 {
            ensure!(offset == 0, "unexpected EOF in REALITY TLS record header");
            return Ok(None);
        }
        offset += read;
    }
    Ok(Some(()))
}

struct TlsRecord {
    content_type: u8,
    payload: Vec<u8>,
}

struct RecordCipher {
    suite: CipherSuite,
    traffic_secret: Vec<u8>,
    cipher: LessSafeKey,
    iv: [u8; 12],
    sequence: u64,
}

/// Merged outbound control state (audit9 L-01). The old
/// bounded channel coalesced by dropping a KeyUpdate whenever
/// anything was queued, which silently swallowed a
/// KeyUpdateRequest behind a plain KeyUpdate: the peer was
/// never asked to rekey. Here the two kinds merge by strength
/// (request_update=1 wins) and CloseNotify is a separate flag,
/// so nothing load-bearing can be dropped and the state is
/// O(1) under a KeyUpdate flood.
#[derive(Default)]
struct ControlQueue {
    state: Mutex<(Option<u8>, bool)>,
    notify: Notify,
}

impl ControlQueue {
    fn take(&self) -> (Option<u8>, bool) {
        std::mem::take(&mut *self.state.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

fn try_send_control(control: &ControlQueue, command: OutboundControl) {
    {
        let mut state = control.state.lock().unwrap_or_else(|e| e.into_inner());
        match command {
            OutboundControl::KeyUpdate => {
                state.0 = Some(state.0.unwrap_or(0));
            }
            OutboundControl::KeyUpdateRequest => {
                state.0 = Some(1);
            }
            OutboundControl::CloseNotify => {
                state.1 = true;
            }
        }
    }
    control.notify.notify_one();
}

#[derive(Debug, PartialEq, Eq)]
enum OutboundControl {
    /// Answer a peer KeyUpdate(request_update=1): rekey our
    /// send direction, request_update=0.
    KeyUpdate,
    /// Our inbound direction nears its AEAD record limit:
    /// rekey our send direction and ask the peer to rekey
    /// theirs (request_update=1).
    KeyUpdateRequest,
    CloseNotify,
}

impl RecordCipher {
    fn new(suite: CipherSuite, secret: &[u8]) -> Result<Self> {
        let key = hkdf_expand_label(suite.hash_kind(), secret, b"key", &[], suite.key_len())?;
        let iv = hkdf_expand_label(suite.hash_kind(), secret, b"iv", &[], 12)?;
        let mut nonce_iv = [0u8; 12];
        nonce_iv.copy_from_slice(&iv);
        let algorithm = match suite.id {
            0x1301 => &AES_128_GCM,
            0x1302 => &AES_256_GCM,
            0x1303 => &CHACHA20_POLY1305,
            _ => unreachable!(),
        };
        let unbound = UnboundKey::new(algorithm, &key)
            .map_err(|_| anyhow::anyhow!("create REALITY AEAD key"))?;
        Ok(Self {
            suite,
            traffic_secret: secret.to_vec(),
            cipher: LessSafeKey::new(unbound),
            iv: nonce_iv,
            sequence: 0,
        })
    }

    /// True when encrypting `headroom` more records would
    /// reach the suite's AEAD record limit.
    fn key_update_due(&self, headroom: u64) -> bool {
        self.sequence.saturating_add(headroom) >= self.suite.record_limit()
    }

    fn encrypt_record(&mut self, inner_content_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut record =
            Vec::with_capacity(TLS_RECORD_HEADER_LEN + plaintext.len() + 1 + self.suite.tag_len());
        self.encrypt_record_into(inner_content_type, plaintext, &mut record)?;
        Ok(record)
    }

    fn encrypt_record_into(
        &mut self,
        inner_content_type: u8,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        ensure!(
            plaintext.len() <= TLS_MAX_PLAINTEXT_LEN,
            "REALITY plaintext chunk exceeds TLS record limit"
        );
        let inner_len = plaintext.len() + 1;
        let encrypted_len = inner_len + self.suite.tag_len();
        let header = build_encrypted_record_header(encrypted_len)?;
        let nonce = Nonce::assume_unique_for_key(build_nonce(self.iv, self.sequence));
        out.reserve(TLS_RECORD_HEADER_LEN + encrypted_len);
        out.extend_from_slice(&header);
        let body_start = out.len();
        out.extend_from_slice(plaintext);
        out.push(inner_content_type);
        let tag = self
            .cipher
            .seal_in_place_separate_tag(nonce, Aad::from(&header), &mut out[body_start..])
            .map_err(|_| anyhow::anyhow!("seal REALITY TLS record"))?;
        out.extend_from_slice(tag.as_ref());
        self.sequence = self
            .sequence
            .checked_add(1)
            .context("REALITY record sequence overflow")?;
        Ok(())
    }

    fn decrypt_record_in_place(&mut self, record_type: u8, payload: &mut Vec<u8>) -> Result<u8> {
        ensure!(
            record_type == TLS_CONTENT_TYPE_APPLICATION_DATA,
            "REALITY expected encrypted application_data record"
        );
        ensure!(
            payload.len() >= self.suite.tag_len(),
            "REALITY encrypted record is too short"
        );
        let header = build_encrypted_record_header(payload.len())?;
        let nonce = Nonce::assume_unique_for_key(build_nonce(self.iv, self.sequence));
        let plain_len = self
            .cipher
            .open_in_place(nonce, Aad::from(&header), payload)
            .map_err(|_| anyhow::anyhow!("open REALITY TLS record"))?
            .len();
        self.sequence = self
            .sequence
            .checked_add(1)
            .context("REALITY record sequence overflow")?;
        // TLSInnerPlaintext is at most 16384 content bytes plus
        // the content-type byte (padding aside); a larger inner
        // plaintext is a protocol violation even when the
        // ciphertext fit the record bound (audit9 L3).
        ensure!(
            plain_len <= TLS_MAX_PLAINTEXT_LEN + 1,
            "REALITY decrypted record exceeds TLS plaintext bound"
        );
        payload.truncate(plain_len);

        let content_type_offset = payload
            .iter()
            .rposition(|byte| *byte != 0)
            .context("REALITY decrypted record is missing content type")?;
        let content_type = payload[content_type_offset];
        payload.truncate(content_type_offset);
        Ok(content_type)
    }

    fn update_key(&mut self) -> Result<()> {
        let next_secret = hkdf_expand_label(
            self.suite.hash_kind(),
            &self.traffic_secret,
            b"traffic upd",
            &[],
            self.suite.hash_kind().output_len(),
        )?;
        *self = Self::new(self.suite, &next_secret)?;
        Ok(())
    }
}

fn build_encrypted_record_header(payload_len: usize) -> Result<[u8; TLS_RECORD_HEADER_LEN]> {
    ensure!(
        payload_len <= u16::MAX as usize,
        "REALITY encrypted record is too large"
    );
    Ok([
        TLS_CONTENT_TYPE_APPLICATION_DATA,
        0x03,
        0x03,
        ((payload_len >> 8) & 0xff) as u8,
        (payload_len & 0xff) as u8,
    ])
}

fn build_nonce(iv: [u8; 12], sequence: u64) -> [u8; 12] {
    let mut nonce = iv;
    let sequence = sequence.to_be_bytes();
    for (index, byte) in sequence.iter().enumerate() {
        nonce[4 + index] ^= *byte;
    }
    nonce
}

#[derive(Clone, Copy)]
struct CipherSuite {
    id: u16,
}

impl CipherSuite {
    fn from_id(id: u16) -> Result<Self> {
        ensure!(
            matches!(id, 0x1301..=0x1303),
            "unsupported REALITY cipher suite 0x{id:04x}"
        );
        Ok(Self { id })
    }

    fn hash_kind(self) -> HashKind {
        match self.id {
            0x1302 => HashKind::Sha384,
            _ => HashKind::Sha256,
        }
    }

    fn key_len(self) -> usize {
        match self.id {
            0x1301 => 16,
            0x1302 | 0x1303 => 32,
            _ => unreachable!(),
        }
    }

    fn tag_len(self) -> usize {
        16
    }

    /// AEAD confidentiality record limit per traffic key.
    /// AES-GCM: 2^24 records (RFC 8446 Appendix B / NIST
    /// bound; the same value rustls uses). ChaCha20-Poly1305
    /// has no practical bound (rustls: unlimited); 2^32 is a
    /// conservative rekey point that still never fires in
    /// practice before connection churn, and KeyUpdate is
    /// mandatory-to-receive in TLS 1.3.
    fn record_limit(self) -> u64 {
        match self.id {
            0x1303 => 1 << 32,
            _ => 1 << 24,
        }
    }
}

#[derive(Clone, Copy)]
enum HashKind {
    Sha256,
    Sha384,
}

impl HashKind {
    fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    fn empty_hash(self) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest([]).to_vec(),
            Self::Sha384 => Sha384::digest([]).to_vec(),
        }
    }

    fn zero_secret(self) -> Vec<u8> {
        vec![0u8; self.output_len()]
    }

    fn hkdf_extract(self, salt: Option<&[u8]>, ikm: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => hkdf_extract_sha256(salt, ikm),
            Self::Sha384 => hkdf_extract_sha384(salt, ikm),
        }
    }

    fn hkdf_expand(self, prk: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>> {
        match self {
            Self::Sha256 => hkdf_expand_sha256(prk, info, len),
            Self::Sha384 => hkdf_expand_sha384(prk, info, len),
        }
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => hmac_sha256(key, data),
            Self::Sha384 => hmac_sha384(key, data),
        }
    }
}

#[derive(Clone)]
enum TranscriptHash {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl TranscriptHash {
    fn new(kind: HashKind) -> Self {
        match kind {
            HashKind::Sha256 => Self::Sha256(Sha256::new()),
            HashKind::Sha384 => Self::Sha384(Sha384::new()),
        }
    }

    fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha256(hash) => hash.update(bytes),
            Self::Sha384(hash) => hash.update(bytes),
        }
    }

    fn finish(&self) -> Vec<u8> {
        match self {
            Self::Sha256(hash) => hash.clone().finalize().to_vec(),
            Self::Sha384(hash) => hash.clone().finalize().to_vec(),
        }
    }
}

struct Tls13KeySchedule {
    hash_kind: HashKind,
    current_secret: Vec<u8>,
}

impl Tls13KeySchedule {
    fn new(hash_kind: HashKind) -> Self {
        Self {
            hash_kind,
            current_secret: hash_kind.hkdf_extract(None, &hash_kind.zero_secret()),
        }
    }

    fn input_secret(&mut self, secret: &[u8]) {
        let salt = self
            .derive_secret_for_empty_hash(b"derived")
            .expect("derive REALITY empty hash secret");
        self.current_secret = self.hash_kind.hkdf_extract(Some(&salt), secret);
    }

    fn input_empty(&mut self) {
        let salt = self
            .derive_secret_for_empty_hash(b"derived")
            .expect("derive REALITY empty hash secret");
        self.current_secret = self
            .hash_kind
            .hkdf_extract(Some(&salt), &self.hash_kind.zero_secret());
    }

    fn derive_secret(&self, label: &[u8], transcript_hash: &[u8]) -> Result<Vec<u8>> {
        hkdf_expand_label(
            self.hash_kind,
            &self.current_secret,
            label,
            transcript_hash,
            self.hash_kind.output_len(),
        )
    }

    fn derive_secret_for_empty_hash(&self, label: &[u8]) -> Result<Vec<u8>> {
        self.derive_secret(label, &self.hash_kind.empty_hash())
    }
}

fn hkdf_expand_label(
    hash_kind: HashKind,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Vec<u8>> {
    ensure!(len <= u16::MAX as usize, "REALITY HKDF output too large");
    ensure!(
        TLS13_LABEL_PREFIX.len() + label.len() <= u8::MAX as usize,
        "REALITY HKDF label too long"
    );
    ensure!(
        context.len() <= u8::MAX as usize,
        "REALITY HKDF context too long"
    );
    let mut info = Vec::with_capacity(4 + TLS13_LABEL_PREFIX.len() + label.len() + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((TLS13_LABEL_PREFIX.len() + label.len()) as u8);
    info.extend_from_slice(TLS13_LABEL_PREFIX);
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hash_kind.hkdf_expand(secret, &info, len)
}

fn hkdf_extract_sha256(salt: Option<&[u8]>, ikm: &[u8]) -> Vec<u8> {
    let zero_salt = [0u8; 32];
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(salt.unwrap_or(&zero_salt))
        .expect("initialize HKDF extract HMAC-SHA256");
    mac.update(ikm);
    mac.finalize().into_bytes().to_vec()
}

fn hkdf_extract_sha384(salt: Option<&[u8]>, ikm: &[u8]) -> Vec<u8> {
    let zero_salt = [0u8; 48];
    let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(salt.unwrap_or(&zero_salt))
        .expect("initialize HKDF extract HMAC-SHA384");
    mac.update(ikm);
    mac.finalize().into_bytes().to_vec()
}

fn hkdf_expand_sha256(prk: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>> {
    let hash_len = 32;
    let blocks = len.div_ceil(hash_len);
    ensure!(blocks <= 255, "REALITY HKDF output exceeds RFC 5869 limit");
    let mut okm = Vec::with_capacity(blocks * hash_len);
    let mut previous = Vec::new();
    for counter in 1..=blocks {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(prk).expect("initialize HKDF expand HMAC-SHA256");
        mac.update(&previous);
        mac.update(info);
        mac.update(&[counter as u8]);
        previous = mac.finalize().into_bytes().to_vec();
        okm.extend_from_slice(&previous);
    }
    okm.truncate(len);
    Ok(okm)
}

fn hkdf_expand_sha384(prk: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>> {
    let hash_len = 48;
    let blocks = len.div_ceil(hash_len);
    ensure!(blocks <= 255, "REALITY HKDF output exceeds RFC 5869 limit");
    let mut okm = Vec::with_capacity(blocks * hash_len);
    let mut previous = Vec::new();
    for counter in 1..=blocks {
        let mut mac =
            <Hmac<Sha384> as Mac>::new_from_slice(prk).expect("initialize HKDF expand HMAC-SHA384");
        mac.update(&previous);
        mac.update(info);
        mac.update(&[counter as u8]);
        previous = mac.finalize().into_bytes().to_vec();
        okm.extend_from_slice(&previous);
    }
    okm.truncate(len);
    Ok(okm)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("initialize HMAC-SHA256");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hmac_sha384(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key).expect("initialize HMAC-SHA384");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

#[derive(Clone, Copy)]
struct DerElement {
    tag: u8,
    content_start: usize,
    content_end: usize,
    end: usize,
}

fn read_der_element(bytes: &[u8], offset: usize) -> Result<DerElement> {
    ensure!(offset + 2 <= bytes.len(), "truncated DER element");
    let tag = bytes[offset];
    let first_len = bytes[offset + 1];
    let (len, content_start) = if first_len & 0x80 == 0 {
        (first_len as usize, offset + 2)
    } else {
        let len_len = (first_len & 0x7f) as usize;
        ensure!(len_len > 0, "indefinite DER length is not supported");
        ensure!(len_len <= 4, "DER length field is too large");
        ensure!(offset + 2 + len_len <= bytes.len(), "truncated DER length");
        // DER lengths are minimal: long form only for >= 128
        // and never with a leading zero byte (audit9 L4).
        ensure!(bytes[offset + 2] != 0, "non-minimal DER length encoding");
        let mut len = 0usize;
        for &byte in &bytes[offset + 2..offset + 2 + len_len] {
            len = (len << 8) | byte as usize;
        }
        ensure!(len >= 128, "non-minimal DER length encoding");
        (len, offset + 2 + len_len)
    };
    let content_end = content_start + len;
    ensure!(content_end <= bytes.len(), "truncated DER content");
    Ok(DerElement {
        tag,
        content_start,
        content_end,
        end: content_end,
    })
}

fn read_u16_at(bytes: &[u8], offset: usize, label: &str) -> Result<u16> {
    ensure!(offset + 2 <= bytes.len(), "truncated {label}");
    Ok(u16::from_be_bytes([bytes[offset], bytes[offset + 1]]))
}

fn read_u24_at(bytes: &[u8], offset: usize, label: &str) -> Result<u32> {
    ensure!(offset + 3 <= bytes.len(), "truncated {label}");
    Ok(((bytes[offset] as u32) << 16)
        | ((bytes[offset + 1] as u32) << 8)
        | bytes[offset + 2] as u32)
}

fn encode_u24(value: usize) -> Result<[u8; 3]> {
    ensure!(value <= 0x00ff_ffff, "REALITY u24 value is too large");
    Ok([
        ((value >> 16) & 0xff) as u8,
        ((value >> 8) & 0xff) as u8,
        (value & 0xff) as u8,
    ])
}

#[cfg(test)]
mod tests;
