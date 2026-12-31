use super::*;
use std::sync::atomic::AtomicBool;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = tokio::io::split(&mut stream);
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                let _ = writer.shutdown().await;
            });
        }
    });
    addr
}

async fn spawn_mux_server(options: MultiplexServerOptions) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let _ = serve(stream, CoreSession::disabled(), options).await;
            });
        }
    });
    addr
}

fn enabled() -> MultiplexServerOptions {
    MultiplexServerOptions {
        enabled: true,
        ..Default::default()
    }
}

fn stream_request(destination: SocketAddr, udp: bool, packet_addr: bool) -> Vec<u8> {
    let mut flags = 0u16;
    if udp {
        flags |= 1;
    }
    if packet_addr {
        flags |= 2;
    }
    let mut out = flags.to_be_bytes().to_vec();
    out.extend_from_slice(&encode_socks_addr(&ProxyTarget::Ip(destination)).unwrap());
    out
}

#[derive(Debug)]
struct ClientFrame {
    id: u32,
    kind: u8,
    flags: u16,
    payload: Vec<u8>,
}

/// Minimal raw smux/yamux client for tests. Optionally auto-sends
/// flow-control updates as data arrives.
struct RawClient {
    writer: Arc<tokio::sync::Mutex<tokio::io::WriteHalf<TcpStream>>>,
    frames: mpsc::Receiver<ClientFrame>,
    protocol: FrameProtocol,
    version: u8,
    auto_update: Arc<AtomicBool>,
    consumed: Arc<Mutex<HashMap<u32, u64>>>,
    send_allowance: Arc<Mutex<HashMap<u32, i64>>>,
    allowance_notify: Arc<Notify>,
    sent_total: Arc<Mutex<HashMap<u32, i64>>>,
}

impl RawClient {
    async fn connect(addr: SocketAddr, protocol: FrameProtocol, version: u8) -> Self {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let proto_byte = match protocol {
            FrameProtocol::Smux => PROTO_SMUX,
            FrameProtocol::Yamux => PROTO_YAMUX,
        };
        stream.write_all(&[0, proto_byte]).await.unwrap();
        Self::from_stream(stream, protocol, version)
    }

    fn from_stream(stream: TcpStream, protocol: FrameProtocol, version: u8) -> Self {
        let (mut reader, writer) = tokio::io::split(stream);
        let writer = Arc::new(tokio::sync::Mutex::new(writer));
        let (tx, frames) = mpsc::channel::<ClientFrame>(1024);
        let auto_update = Arc::new(AtomicBool::new(true));
        let consumed = Arc::new(Mutex::new(HashMap::new()));
        let reader_writer = writer.clone();
        let reader_auto = auto_update.clone();
        let reader_consumed = consumed.clone();
        let send_allowance: Arc<Mutex<HashMap<u32, i64>>> = Arc::new(Mutex::new(HashMap::new()));
        let allowance_notify = Arc::new(Notify::new());
        let reader_allowance = send_allowance.clone();
        let reader_notify = allowance_notify.clone();
        let sent_total: Arc<Mutex<HashMap<u32, i64>>> = Arc::new(Mutex::new(HashMap::new()));
        let reader_sent = sent_total.clone();
        let reader_ctx = client_ctx(protocol);
        tokio::spawn(async move {
            loop {
                let header = match read_frame_header(&mut reader, protocol).await {
                    Ok(Some(header)) => header,
                    _ => return,
                };
                let payload = if header.length > 0
                    && (protocol == FrameProtocol::Yamux && header.kind == 0
                        || protocol == FrameProtocol::Smux && matches!(header.kind, 2 | 4))
                {
                    match read_payload(&mut reader, header.length as usize, &reader_ctx, None).await
                    {
                        Ok(payload) => payload.to_vec(),
                        Err(_) => return,
                    }
                } else {
                    Vec::new()
                };
                let is_data = match protocol {
                    FrameProtocol::Smux => header.kind == 2,
                    FrameProtocol::Yamux => header.kind == 0,
                };
                if is_data && !payload.is_empty() {
                    let total = {
                        let mut map = reader_consumed.lock().unwrap();
                        let entry = map.entry(header.id).or_insert(0);
                        *entry += payload.len() as u64;
                        *entry
                    };
                    if reader_auto.load(Ordering::Relaxed) {
                        let update = match protocol {
                            FrameProtocol::Smux if version == 2 => {
                                let mut body = Vec::new();
                                body.extend_from_slice(&(total as u32).to_le_bytes());
                                body.extend_from_slice(&(256 * 1024u32).to_le_bytes());
                                Some(encode_smux_frame(2, 4, header.id, &body))
                            }
                            FrameProtocol::Yamux => Some(encode_yamux_header(
                                1,
                                0,
                                header.id,
                                payload.len() as u32,
                                &[],
                            )),
                            _ => None,
                        };
                        if let Some(update) = update {
                            let _ = reader_writer.lock().await.write_all(&update).await;
                        }
                    }
                }
                // Track our send allowance from peer updates.
                match protocol {
                    FrameProtocol::Yamux if header.kind == 1 && header.length > 0 => {
                        *reader_allowance
                            .lock()
                            .unwrap()
                            .entry(header.id)
                            .or_insert(YAMUX_INITIAL_WINDOW) += header.length as i64;
                        reader_notify.notify_waiters();
                    }
                    FrameProtocol::Smux if header.kind == 4 && payload.len() == 8 => {
                        let consumed =
                            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
                                as i64;
                        let window =
                            u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]])
                                as i64;
                        // Allowance is recomputed in send_data from the
                        // stored (consumed + window) ceiling.
                        let sent = reader_sent
                            .lock()
                            .unwrap()
                            .get(&header.id)
                            .copied()
                            .unwrap_or(0);
                        reader_allowance
                            .lock()
                            .unwrap()
                            .insert(header.id, consumed + window - sent);
                        reader_notify.notify_waiters();
                    }
                    _ => {}
                }
                if tx
                    .send(ClientFrame {
                        id: header.id,
                        kind: header.kind,
                        flags: header.flags,
                        payload,
                    })
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        Self {
            writer,
            frames,
            protocol,
            version,
            auto_update,
            consumed,
            send_allowance,
            allowance_notify,
            sent_total,
        }
    }

    async fn send_raw(&self, bytes: &[u8]) {
        self.writer.lock().await.write_all(bytes).await.unwrap();
    }

    async fn open(&self, id: u32) {
        self.send_allowance
            .lock()
            .unwrap()
            .insert(id, YAMUX_INITIAL_WINDOW);
        let frame = match self.protocol {
            FrameProtocol::Smux => encode_smux_frame(self.version, 0, id, &[]),
            FrameProtocol::Yamux => encode_yamux_header(1, 1, id, 0, &[]),
        };
        self.send_raw(&frame).await;
    }

    async fn send_data(&self, id: u32, payload: &[u8]) {
        let mut offset = 0;
        while offset < payload.len() {
            let chunk_len = loop {
                let allowance = self
                    .send_allowance
                    .lock()
                    .unwrap()
                    .get(&id)
                    .copied()
                    .unwrap_or(YAMUX_INITIAL_WINDOW);
                let usable = match (self.protocol, self.version) {
                    (FrameProtocol::Smux, 1) => i64::MAX,
                    _ => allowance,
                };
                if usable > 0 {
                    break (payload.len() - offset)
                        .min(DATA_CHUNK)
                        .min(usable as usize);
                }
                self.allowance_notify.notified().await;
            };
            let chunk = &payload[offset..offset + chunk_len];
            {
                let mut map = self.send_allowance.lock().unwrap();
                let entry = map.entry(id).or_insert(YAMUX_INITIAL_WINDOW);
                *entry -= chunk_len as i64;
                *self.sent_total.lock().unwrap().entry(id).or_insert(0) += chunk_len as i64;
            }
            let frame = match self.protocol {
                FrameProtocol::Smux => encode_smux_frame(self.version, 2, id, chunk),
                FrameProtocol::Yamux => encode_yamux_frame(0, 0, id, chunk),
            };
            self.send_raw(&frame).await;
            offset += chunk_len;
        }
    }

    async fn send_fin(&self, id: u32) {
        let frame = match self.protocol {
            FrameProtocol::Smux => encode_smux_frame(self.version, 1, id, &[]),
            FrameProtocol::Yamux => encode_yamux_frame(0, 4, id, &[]),
        };
        self.send_raw(&frame).await;
    }

    async fn collect(&mut self, id: u32, want: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < want {
            let frame = tokio::time::timeout(Duration::from_secs(15), self.frames.recv())
                .await
                .expect("timed out collecting stream data")
                .expect("client frame channel closed");
            if frame.id != id {
                continue;
            }
            let is_data = match self.protocol {
                FrameProtocol::Smux => frame.kind == 2,
                FrameProtocol::Yamux => frame.kind == 0,
            };
            if is_data {
                out.extend_from_slice(&frame.payload);
            }
        }
        out.truncate(want);
        out
    }
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u32 * 31 + seed as u32) as u8)
        .collect()
}

#[test]
fn frame_codecs_roundtrip() {
    let frame = encode_smux_frame(2, 2, 0x01020304, b"hello");
    assert_eq!(frame[0], 2);
    assert_eq!(frame[1], 2);
    assert_eq!(u16::from_le_bytes([frame[2], frame[3]]), 5);
    assert_eq!(
        u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]),
        0x01020304
    );
    let frame = encode_yamux_frame(0, 1, 7, b"hi");
    assert_eq!(frame[0], 0);
    assert_eq!(u16::from_be_bytes([frame[2], frame[3]]), 1);
    assert_eq!(
        u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]),
        7
    );
    assert_eq!(
        u32::from_be_bytes([frame[8], frame[9], frame[10], frame[11]]),
        2
    );
    assert!(is_mux_destination(&ProxyTarget::Domain(
        "SP.MUX.SING-BOX.ARPA".into(),
        444
    )));
    assert!(!is_mux_destination(&ProxyTarget::Domain(
        "sp.mux.sing-box.arpa".into(),
        443
    )));
}

async fn echo_roundtrip(protocol: FrameProtocol, version: u8, streams: u32, size: usize) {
    let echo = spawn_echo().await;
    let server = spawn_mux_server(enabled()).await;
    let mut client = RawClient::connect(server, protocol, version).await;
    let mut expected = HashMap::new();
    for index in 0..streams {
        let id = index * 2 + 1;
        client.open(id).await;
        let mut payload = stream_request(echo, false, false);
        let data = pattern(size, index as u8);
        payload.extend_from_slice(&data);
        client.send_data(id, &payload).await;
        expected.insert(id, data);
    }
    let mut received: HashMap<u32, Vec<u8>> = HashMap::new();
    let total: usize = expected.values().map(|v| v.len() + 1).sum();
    let mut got = 0usize;
    while got < total {
        let frame = tokio::time::timeout(Duration::from_secs(20), client.frames.recv())
            .await
            .expect("echo timeout")
            .expect("frame channel closed");
        let is_data = match protocol {
            FrameProtocol::Smux => frame.kind == 2,
            FrameProtocol::Yamux => frame.kind == 0,
        };
        if is_data && !frame.payload.is_empty() {
            got += frame.payload.len();
            received
                .entry(frame.id)
                .or_default()
                .extend_from_slice(&frame.payload);
        }
    }
    for (id, data) in expected {
        let stream_data = &received[&id];
        assert_eq!(stream_data[0], 0, "stream {id} status");
        assert_eq!(&stream_data[1..], &data[..], "stream {id} echo mismatch");
    }
}

#[tokio::test]
async fn smux_v1_concurrent_streams() {
    echo_roundtrip(FrameProtocol::Smux, 1, 8, 4096).await;
}

#[tokio::test]
async fn smux_v2_large_transfer() {
    echo_roundtrip(FrameProtocol::Smux, 2, 2, 1024 * 1024).await;
}

#[tokio::test]
async fn yamux_concurrent_streams() {
    echo_roundtrip(FrameProtocol::Yamux, 0, 8, 4096).await;
}

#[tokio::test]
async fn yamux_large_transfer_and_load() {
    echo_roundtrip(FrameProtocol::Yamux, 0, 4, 512 * 1024).await;
    echo_roundtrip(FrameProtocol::Yamux, 0, 128, 64 * 1024).await;
}

#[tokio::test]
async fn smux_v2_flow_control_stall_and_resume() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let banner_addr = listener.local_addr().unwrap();
    let banner = pattern(1024 * 1024, 7);
    let banner_clone = banner.clone();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = stream.write_all(&banner_clone).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let server = spawn_mux_server(enabled()).await;
    let mut client = RawClient::connect(server, FrameProtocol::Smux, 2).await;
    client.auto_update.store(false, Ordering::Relaxed);
    client.open(1).await;
    client
        .send_data(1, &stream_request(banner_addr, false, false))
        .await;
    let mut received = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(800);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(100), client.frames.recv()).await {
            Ok(Some(frame)) if frame.kind == 2 => received.extend_from_slice(&frame.payload),
            _ => {}
        }
    }
    assert!(
        received.len() <= 256 * 1024 + 64 * 1024,
        "server sent {} bytes without window updates",
        received.len()
    );
    assert!(
        received.len() > 100 * 1024,
        "server sent too little: {}",
        received.len()
    );
    client.auto_update.store(true, Ordering::Relaxed);
    let consumed = client
        .consumed
        .lock()
        .unwrap()
        .get(&1)
        .copied()
        .unwrap_or(0);
    let mut body = Vec::new();
    body.extend_from_slice(&(consumed as u32).to_le_bytes());
    body.extend_from_slice(&(256 * 1024u32).to_le_bytes());
    client.send_raw(&encode_smux_frame(2, 4, 1, &body)).await;
    while received.len() < banner.len() + 1 {
        let frame = tokio::time::timeout(Duration::from_secs(15), client.frames.recv())
            .await
            .expect("resume timeout")
            .expect("frame channel closed");
        if frame.kind == 2 {
            received.extend_from_slice(&frame.payload);
        }
    }
    assert_eq!(received[0], 0);
    assert_eq!(&received[1..], &banner[..]);
}

#[tokio::test]
async fn yamux_ping_rst_and_half_close() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let _ = stream.read_to_end(&mut buf).await;
                let _ = stream.write_all(b"reply-after-eof").await;
                let _ = stream.shutdown().await;
            });
        }
    });
    let server = spawn_mux_server(enabled()).await;
    let mut client = RawClient::connect(server, FrameProtocol::Yamux, 0).await;
    client
        .send_raw(&encode_yamux_header(2, 1, 0, 0xdeadbeef, &[]))
        .await;
    let mut saw_pong = false;
    client.open(1).await;
    client
        .send_data(1, &stream_request(addr, false, false))
        .await;
    client.send_raw(&encode_yamux_header(1, 8, 1, 0, &[])).await;
    client.open(3).await;
    let mut payload = stream_request(addr, false, false);
    payload.extend_from_slice(b"hello");
    client.send_data(3, &payload).await;
    client.send_fin(3).await;
    let mut received = Vec::new();
    let mut saw_fin = false;
    while !saw_fin || !saw_pong {
        let frame = tokio::time::timeout(Duration::from_secs(10), client.frames.recv())
            .await
            .expect("timeout")
            .expect("channel closed");
        if frame.kind == 2 && frame.flags & 2 != 0 {
            saw_pong = true;
        }
        if frame.id == 3 && frame.kind == 0 {
            received.extend_from_slice(&frame.payload);
            if frame.flags & 4 != 0 {
                saw_fin = true;
            }
        }
    }
    assert_eq!(received[0], 0);
    assert_eq!(&received[1..], b"reply-after-eof");
}

#[tokio::test]
#[ignore = "sandbox blocks UDP sendto (EPERM); run on a real host"]
async fn udp_streams_packet_and_addr_modes() {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((read, peer)) = udp.recv_from(&mut buf).await else {
                return;
            };
            let _ = udp.send_to(&buf[..read], peer).await;
        }
    });
    let server = spawn_mux_server(enabled()).await;
    let mut client = RawClient::connect(server, FrameProtocol::Smux, 1).await;
    for (id, packet_addr) in [(1u32, false), (3u32, true)] {
        client.open(id).await;
        let mut payload = stream_request(udp_addr, true, packet_addr);
        if packet_addr {
            payload.extend_from_slice(&encode_socks_addr(&ProxyTarget::Ip(udp_addr)).unwrap());
        }
        payload.extend_from_slice(&5u16.to_be_bytes());
        payload.extend_from_slice(b"hello");
        client.send_data(id, &payload).await;
        let addr_len = if packet_addr { 7 } else { 0 };
        let data = client.collect(id, 1 + addr_len + 2 + 5).await;
        assert_eq!(data[0], 0);
        assert_eq!(&data[1 + addr_len + 2..], b"hello");
    }
}

#[tokio::test]
async fn brutal_exchange_and_dial_error_status() {
    let server = spawn_mux_server(enabled()).await;
    let mut client = RawClient::connect(server, FrameProtocol::Yamux, 0).await;
    client.open(1).await;
    let mut payload = 0u16.to_be_bytes().to_vec();
    payload.extend_from_slice(
        &encode_socks_addr(&ProxyTarget::Domain(BRUTAL_EXCHANGE_DOMAIN.into(), 0)).unwrap(),
    );
    payload.extend_from_slice(&1_000_000u64.to_be_bytes());
    client.send_data(1, &payload).await;
    let data = client.collect(1, 4).await;
    assert_eq!(data[0], 0, "stream status ok");
    assert_eq!(data[1], 0, "brutal not ok");
    client.open(3).await;
    let closed: SocketAddr = "127.0.0.1:1".parse().unwrap();
    client
        .send_data(3, &stream_request(closed, false, false))
        .await;
    let data = client.collect(3, 2).await;
    assert_eq!(data[0], 1, "dial error status");
}

#[tokio::test]
async fn padding_roundtrip_and_negotiated() {
    let echo = spawn_echo().await;
    let options = MultiplexServerOptions {
        enabled: true,
        padding: true,
        ..Default::default()
    };
    let server = spawn_mux_server(options).await;
    {
        // Padding is negotiated, not required: a client that
        // does not claim padding is served unpadded even when
        // the server option is on (audit11 M-11).
        let mut stream = TcpStream::connect(server).await.unwrap();
        stream.write_all(&[0, PROTO_SMUX]).await.unwrap();
        stream
            .write_all(&encode_smux_frame(1, 0, 1, &[]))
            .await
            .unwrap();
        let mut payload = stream_request(echo, false, false);
        payload.extend_from_slice(b"plain-hello");
        stream
            .write_all(&encode_smux_frame(1, 2, 1, &payload))
            .await
            .unwrap();
        let mut received = Vec::new();
        let mut header = [0u8; 8];
        while received.len() < 1 + 11 {
            tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut header))
                .await
                .expect("plain response timeout")
                .unwrap();
            let len = u16::from_le_bytes([header[2], header[3]]) as usize;
            let mut body = vec![0u8; len];
            stream.read_exact(&mut body).await.unwrap();
            received.extend_from_slice(&body);
        }
        assert_eq!(received[0], 0);
        assert_eq!(&received[1..], b"plain-hello");
    }
    let mut stream = TcpStream::connect(server).await.unwrap();
    let mut preface = vec![1u8, PROTO_SMUX, 1u8];
    preface.extend_from_slice(&300u16.to_be_bytes());
    preface.resize(preface.len() + 300, 0);
    stream.write_all(&preface).await.unwrap();
    let padded = PaddingStream::new(stream);
    let (mut reader, mut writer) = tokio::io::split(padded);
    writer
        .write_all(&encode_smux_frame(1, 0, 1, &[]))
        .await
        .unwrap();
    let mut payload = stream_request(echo, false, false);
    payload.extend_from_slice(b"padded-hello");
    writer
        .write_all(&encode_smux_frame(1, 2, 1, &payload))
        .await
        .unwrap();
    let mut received = Vec::new();
    let mut header = [0u8; 8];
    while received.len() < 1 + 12 {
        reader.read_exact(&mut header).await.unwrap();
        assert_eq!(header[1], 2);
        let len = u16::from_le_bytes([header[2], header[3]]) as usize;
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).await.unwrap();
        received.extend_from_slice(&body);
    }
    assert_eq!(received[0], 0);
    assert_eq!(&received[1..], b"padded-hello");
}

#[tokio::test]
async fn h2mux_echo() {
    let echo = spawn_echo().await;
    let server = spawn_mux_server(enabled()).await;
    let mut stream = TcpStream::connect(server).await.unwrap();
    stream.write_all(&[0, PROTO_H2MUX]).await.unwrap();
    let (mut send_request, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    // The real sing-mux CONNECT authority is the fixed string
    // "localhost" with no port (captured from sing-box 1.14.11
    // and mihomo 1.19.36 on the wire), not the mux destination.
    // A server that validates the authority against
    // sp.mux.sing-box.arpa:444 answers 400 to every real client
    // stream; this test pins the real wire shape.
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri("localhost")
        .body(())
        .unwrap();
    let (response, mut send_stream) = send_request.send_request(request, false).unwrap();
    let mut payload = stream_request(echo, false, false);
    payload.extend_from_slice(b"h2-hello");
    send_stream.send_data(Bytes::from(payload), false).unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let mut recv = response.into_body();
    let mut received = Vec::new();
    while received.len() < 1 + 8 {
        let chunk = tokio::time::timeout(Duration::from_secs(10), recv.data())
            .await
            .expect("h2 timeout")
            .expect("h2 stream ended")
            .unwrap();
        let len = chunk.len();
        received.extend_from_slice(&chunk);
        let _ = recv.flow_control().release_capacity(len);
    }
    assert_eq!(received[0], 0);
    assert_eq!(&received[1..], b"h2-hello");
}

/// The CONNECT authority carries no meaning in h2mux (the real
/// client sends "localhost"; see h2mux_echo), so the server must
/// not validate it: the mux destination and an arbitrary
/// authority open streams too, while a non-CONNECT method is
/// still a 400. An absent authority never reaches this code:
/// the h2 layer itself resets CONNECT without `:authority`
/// with PROTOCOL_ERROR (audit11 stage1), which is also what a
/// real client would see, so it is not asserted here.
#[tokio::test]
async fn h2mux_connect_authority_is_not_validated() {
    let echo = spawn_echo().await;
    for uri in [
        format!("{MUX_DESTINATION}:{MUX_PORT}"),
        "example.com:8443".to_string(),
    ] {
        let server = spawn_mux_server(enabled()).await;
        let mut stream = TcpStream::connect(server).await.unwrap();
        stream.write_all(&[0, PROTO_H2MUX]).await.unwrap();
        let (mut send_request, connection) = h2::client::handshake(stream).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(&uri)
            .body(())
            .unwrap();
        let (response, mut send_stream) = send_request.send_request(request, false).unwrap();
        let mut payload = stream_request(echo, false, false);
        payload.extend_from_slice(b"h2-hello");
        send_stream.send_data(Bytes::from(payload), false).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(10), response)
            .await
            .expect("h2 response timeout")
            .unwrap();
        assert_eq!(response.status(), http::StatusCode::OK, "uri {uri}");
    }
    // Non-CONNECT is not an h2mux stream.
    let server = spawn_mux_server(enabled()).await;
    let mut stream = TcpStream::connect(server).await.unwrap();
    stream.write_all(&[0, PROTO_H2MUX]).await.unwrap();
    let (mut send_request, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri("http://localhost/")
        .body(())
        .unwrap();
    let (response, _send_stream) = send_request.send_request(request, true).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(10), response)
        .await
        .expect("h2 response timeout")
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn stream_limit_rejects_excess() {
    let server = spawn_mux_server(enabled()).await;
    let mut client = RawClient::connect(server, FrameProtocol::Yamux, 0).await;
    for index in 0..(MAX_STREAMS as u32 + 4) {
        client.open(index * 2 + 1).await;
    }
    let mut resets = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while resets < 4 && tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(2), client.frames.recv()).await {
            Ok(Some(frame)) => {
                if frame.flags & 8 != 0 {
                    resets += 1;
                }
            }
            _ => break,
        }
    }
    assert_eq!(resets, 4, "excess streams were not reset");
}

#[tokio::test]
async fn malformed_frames_close_session() {
    let server = spawn_mux_server(enabled()).await;
    let mut stream = TcpStream::connect(server).await.unwrap();
    stream.write_all(&[0, PROTO_SMUX]).await.unwrap();
    stream
        .write_all(&encode_smux_frame(9, 0, 1, &[]))
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("close timeout")
        .unwrap_or(0);
    assert_eq!(read, 0);
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn spawn_http() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let read = stream.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..read]).to_string();
                let body: Vec<u8> = if request.contains("/big") {
                    pattern(1024 * 1024, 3)
                } else {
                    b"mux-interop-ok".to_vec()
                };
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

async fn curl_via_socks(socks_port: u16, url: &str) -> Vec<u8> {
    let url = url.to_string();
    tokio::task::spawn_blocking(move || curl_via_socks_blocking(socks_port, &url))
        .await
        .unwrap()
}

fn curl_via_socks_blocking(socks_port: u16, url: &str) -> Vec<u8> {
    let output = std::process::Command::new("curl")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("no_proxy")
        .env_remove("NO_PROXY")
        .args([
            "-s",
            "--max-time",
            "20",
            "--socks5-hostname",
            &format!("127.0.0.1:{socks_port}"),
            url,
        ])
        .output()
        .expect("run curl");
    assert!(
        output.status.success(),
        "curl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// Real sing-box client interop. Run with:
/// SING_BOX_BIN=/path/to/sing-box cargo test --lib sing_mux_interop -- --ignored
#[tokio::test]
#[ignore = "requires SING_BOX_BIN"]
async fn sing_mux_interop_sing_box_client() {
    let sing_box = std::env::var("SING_BOX_BIN").expect("SING_BOX_BIN");
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .try_init();
    let http = spawn_http().await;
    let uuid = "a3482e88-686a-4a58-8126-99c9df64b7bf";
    for protocol in ["smux", "yamux", "h2mux"] {
        for padding in [false, true] {
            for carrier in ["vless", "vmess"] {
                if carrier == "vmess" && protocol != "yamux" {
                    continue;
                }
                eprintln!("interop case {carrier}/{protocol}/padding={padding}");
                let server_port = free_port();
                let socks_port = free_port();
                let multiplex = MultiplexServerOptions {
                    enabled: true,
                    padding,
                    ..Default::default()
                };
                let server_task = if carrier == "vless" {
                    tokio::spawn(crate::vless::run_vless_server(
                        crate::vless::VlessServerConfig {
                            allow_private_destinations: true,
                            listen: format!("127.0.0.1:{server_port}").parse().unwrap(),
                            user_id: uuid.to_string(),
                            users: Vec::new(),
                            tls: false,
                            cert_path: Default::default(),
                            key_path: Default::default(),
                            certificates: Vec::new(),
                            key: None,
                            flow: String::new(),
                            reality: None,
                            transport: Default::default(),
                            ech: None,
                            decryption: String::new(),
                            multiplex,
                        },
                    ))
                } else {
                    tokio::spawn(crate::vmess::run_vmess_server(
                        crate::vmess::VmessServerConfig {
                            allow_private_destinations: true,
                            listen: format!("127.0.0.1:{server_port}").parse().unwrap(),
                            user_id: uuid.to_string(),
                            users: Vec::new(),
                            tls: false,
                            cert_path: None,
                            key_path: None,
                            certificates: Vec::new(),
                            key: None,
                            transport: Default::default(),
                            ech: None,
                            multiplex,
                        },
                    ))
                };
                tokio::time::sleep(Duration::from_millis(200)).await;
                let config = serde_json::json!({
                    "log": {"level": "warn"},
                    "inbounds": [{
                        "type": "socks", "listen": "127.0.0.1", "listen_port": socks_port
                    }],
                    "outbounds": [{
                        "type": carrier,
                        "server": "127.0.0.1",
                        "server_port": server_port,
                        "uuid": uuid,
                        "multiplex": {
                            "enabled": true,
                            "protocol": protocol,
                            "max_connections": 1,
                            "padding": padding
                        }
                    }]
                });
                let dir = tempfile::tempdir().unwrap();
                let config_path = dir.path().join("config.json");
                std::fs::write(&config_path, config.to_string()).unwrap();
                let mut child = std::process::Command::new(&sing_box)
                    .env_remove("http_proxy")
                    .env_remove("https_proxy")
                    .env_remove("all_proxy")
                    .env_remove("HTTP_PROXY")
                    .env_remove("HTTPS_PROXY")
                    .env_remove("ALL_PROXY")
                    .env_remove("no_proxy")
                    .env_remove("NO_PROXY")
                    .args(["run", "-c"])
                    .arg(&config_path)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .expect("spawn sing-box");
                // Wait for the SOCKS listener.
                let mut ready = false;
                for _ in 0..50 {
                    if TcpStream::connect(("127.0.0.1", socks_port)).await.is_ok() {
                        ready = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                assert!(ready, "sing-box socks listener never came up");
                let url = format!("http://{http}/");
                let body = curl_via_socks(socks_port, &url).await;
                assert_eq!(
                    body, b"mux-interop-ok",
                    "{carrier}/{protocol}/padding={padding}"
                );
                // Second request reuses the mux session; /big proves
                // flow control under a 1 MiB transfer.
                let big = curl_via_socks(socks_port, &format!("http://{http}/big")).await;
                assert_eq!(big, pattern(1024 * 1024, 3), "{carrier}/{protocol} big");
                let _ = child.kill();
                let _ = child.wait();
                server_task.abort();
            }
        }
    }
}

/// Real mihomo client interop: VLESS/VMess/Trojan carriers, all three
/// mux protocols, padding on/off, plus VLESS ML-KEM encryption layered
/// under smux. Run with:
/// MIHOMO_BIN=/path/to/mihomo cargo test --lib sing_mux_interop_mihomo -- --ignored
#[tokio::test]
#[ignore = "requires MIHOMO_BIN"]
async fn sing_mux_interop_mihomo_client() {
    let mihomo = std::env::var("MIHOMO_BIN").expect("MIHOMO_BIN");
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .try_init();
    crate::tls::init_crypto();
    let http = spawn_http().await;
    let uuid = "a3482e88-686a-4a58-8126-99c9df64b7bf";
    // ML-KEM key pair in panel string shape.
    let (decryption, encryption) = {
        use base64::Engine;
        use ml_kem::kem::KeyExport;
        let mut seed = [0u8; 64];
        getrandom::fill(&mut seed).unwrap();
        let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_seed(seed.into());
        let ek = dk.encapsulation_key().to_bytes();
        (
            format!(
                "mlkem768x25519plus.native.600s.{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(seed)
            ),
            format!(
                "mlkem768x25519plus.native.0rtt.{}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ek.as_slice())
            ),
        )
    };
    // (carrier, protocol, padding, mlkem)
    let mut cases: Vec<(&str, &str, bool, bool)> = Vec::new();
    for protocol in ["smux", "yamux", "h2mux"] {
        for padding in [false, true] {
            cases.push(("vless", protocol, padding, false));
        }
    }
    cases.push(("vmess", "yamux", false, false));
    cases.push(("vmess", "smux", true, false));
    cases.push(("trojan", "yamux", false, false));
    cases.push(("trojan", "smux", true, false));
    cases.push(("trojan", "h2mux", false, false));
    cases.push(("vless", "smux", false, true));
    cases.push(("vless", "yamux", true, true));
    for (carrier, protocol, padding, mlkem) in cases {
        eprintln!("mihomo interop case {carrier}/{protocol}/padding={padding}/mlkem={mlkem}");
        let server_port = free_port();
        let socks_port = free_port();
        let multiplex = MultiplexServerOptions {
            enabled: true,
            padding,
            ..Default::default()
        };
        let temp = tempfile::tempdir().unwrap();
        let server_task = match carrier {
            "vless" => tokio::spawn(crate::vless::run_vless_server(
                crate::vless::VlessServerConfig {
                    allow_private_destinations: true,
                    listen: format!("127.0.0.1:{server_port}").parse().unwrap(),
                    user_id: uuid.to_string(),
                    users: Vec::new(),
                    tls: false,
                    cert_path: Default::default(),
                    key_path: Default::default(),
                    certificates: Vec::new(),
                    key: None,
                    flow: String::new(),
                    reality: None,
                    transport: Default::default(),
                    ech: None,
                    decryption: if mlkem {
                        decryption.clone()
                    } else {
                        String::new()
                    },
                    multiplex,
                },
            )),
            "vmess" => tokio::spawn(crate::vmess::run_vmess_server(
                crate::vmess::VmessServerConfig {
                    allow_private_destinations: true,
                    listen: format!("127.0.0.1:{server_port}").parse().unwrap(),
                    user_id: uuid.to_string(),
                    users: Vec::new(),
                    tls: false,
                    cert_path: None,
                    key_path: None,
                    certificates: Vec::new(),
                    key: None,
                    transport: Default::default(),
                    ech: None,
                    multiplex,
                },
            )),
            _ => {
                let certified =
                    rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
                let cert_path = temp.path().join("trojan.crt");
                let key_path = temp.path().join("trojan.key");
                std::fs::write(&cert_path, certified.cert.pem()).unwrap();
                std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
                tokio::spawn(crate::trojan::run_trojan_server(
                    crate::trojan::TrojanServerConfig {
                        allow_private_destinations: true,
                        listen: format!("127.0.0.1:{server_port}").parse().unwrap(),
                        password: "test-password".to_string(),
                        users: Vec::new(),
                        cert_path,
                        key_path,
                        certificates: Vec::new(),
                        key: None,
                        transport: Default::default(),
                        ech: None,
                        reality: None,
                        fallback: crate::trojan::TrojanServerConfig::default_fallback(),
                        multiplex,
                    },
                ))
            }
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        let smux = format!(
            "smux:\n      enabled: true\n      protocol: {protocol}\n      max-connections: 1\n      padding: {padding}\n"
        );
        let proxy = match carrier {
            "vless" => format!(
                "  - name: node\n    type: vless\n    server: 127.0.0.1\n    port: {server_port}\n    uuid: {uuid}\n    udp: false\n    encryption: \"{}\"\n    {smux}",
                if mlkem { &encryption } else { "" }
            ),
            "vmess" => format!(
                "  - name: node\n    type: vmess\n    server: 127.0.0.1\n    port: {server_port}\n    uuid: {uuid}\n    alterId: 0\n    cipher: auto\n    udp: false\n    {smux}"
            ),
            _ => format!(
                "  - name: node\n    type: trojan\n    server: 127.0.0.1\n    port: {server_port}\n    password: test-password\n    udp: false\n    sni: localhost\n    skip-cert-verify: true\n    {smux}"
            ),
        };
        let config = format!(
            "mixed-port: {socks_port}\nmode: global\nlog-level: warning\nproxies:\n{proxy}proxy-groups:\n  - name: GLOBAL\n    type: select\n    proxies:\n      - node\n"
        );
        let config_path = temp.path().join("config.yaml");
        std::fs::write(&config_path, &config).unwrap();
        let mut child = std::process::Command::new(&mihomo)
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("all_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .env_remove("no_proxy")
            .env_remove("NO_PROXY")
            .args(["-d"])
            .arg(temp.path())
            .args(["-f"])
            .arg(&config_path)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn mihomo");
        let mut ready = false;
        for _ in 0..50 {
            if TcpStream::connect(("127.0.0.1", socks_port)).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            ready,
            "mihomo mixed listener never came up for {carrier}/{protocol}"
        );
        let body = curl_via_socks(socks_port, &format!("http://{http}/")).await;
        assert_eq!(
            body, b"mux-interop-ok",
            "{carrier}/{protocol}/padding={padding}/mlkem={mlkem}"
        );
        let big = curl_via_socks(socks_port, &format!("http://{http}/big")).await;
        assert_eq!(
            big,
            pattern(1024 * 1024, 3),
            "{carrier}/{protocol}/padding={padding}/mlkem={mlkem} big"
        );
        let _ = child.kill();
        let _ = child.wait();
        server_task.abort();
    }
}

#[tokio::test]
async fn mux_client_pool_echo_all_protocols() {
    let echo = spawn_echo().await;
    for (protocol, padding) in [
        (MuxProtocol::Smux, false),
        (MuxProtocol::Smux, true),
        (MuxProtocol::Yamux, false),
        (MuxProtocol::Yamux, true),
        (MuxProtocol::H2mux, false),
        (MuxProtocol::H2mux, true),
    ] {
        let server = spawn_mux_server(MultiplexServerOptions {
            enabled: true,
            padding,
            ..Default::default()
        })
        .await;
        let dialer: MuxDialer = Arc::new(move || {
            Box::pin(async move {
                let stream = TcpStream::connect(server).await?;
                Ok(Box::new(stream) as BoxedTransportStream)
            })
        });
        let pool = MuxClientPool::new(
            MultiplexClientOptions {
                enabled: true,
                protocol,
                max_connections: 2,
                max_streams: 4,
                padding,
                ..Default::default()
            },
            dialer,
        )
        .unwrap();
        // Several concurrent streams over the pool, large enough
        // to exercise flow-control windows.
        let mut tasks = Vec::new();
        for index in 0..6u8 {
            let pool = pool.clone();
            tasks.push(tokio::spawn(async move {
                let stream = pool.open_tcp(&ProxyTarget::Ip(echo)).await.unwrap();
                let payload: Vec<u8> = (0..200_000u32)
                    .map(|i| ((i + u32::from(index)) % 251) as u8)
                    .collect();
                let (mut reader, mut writer) = tokio::io::split(stream);
                let write_payload = payload.clone();
                let write_task = tokio::spawn(async move {
                    writer.write_all(&write_payload).await.unwrap();
                    writer.shutdown().await.unwrap();
                });
                let mut echoed = vec![0u8; payload.len()];
                tokio::time::timeout(Duration::from_secs(15), reader.read_exact(&mut echoed))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(echoed, payload);
                write_task.await.unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    }
}

#[tokio::test]
#[ignore = "sandbox blocks UDP send (EPERM); run on a real host"]
async fn mux_client_udp_echo() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        loop {
            let Ok((read, peer)) = echo.recv_from(&mut buffer).await else {
                return;
            };
            let _ = echo.send_to(&buffer[..read], peer).await;
        }
    });
    let server = spawn_mux_server(enabled()).await;
    let dialer: MuxDialer = Arc::new(move || {
        Box::pin(async move {
            let stream = TcpStream::connect(server).await?;
            Ok(Box::new(stream) as BoxedTransportStream)
        })
    });
    let pool = MuxClientPool::new(
        MultiplexClientOptions {
            enabled: true,
            protocol: MuxProtocol::Smux,
            ..Default::default()
        },
        dialer,
    )
    .unwrap();
    let mut udp = pool.open_udp().await.unwrap();
    udp.send_packet(&ProxyTarget::Ip(echo_addr), b"mux-udp")
        .await
        .unwrap();
    let (source, payload) = tokio::time::timeout(Duration::from_secs(5), udp.recv_packet())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(source, ProxyTarget::Ip(echo_addr));
    assert_eq!(payload, b"mux-udp");
}

fn client_ctx(protocol: FrameProtocol) -> Arc<FrameCtx> {
    let (frame_tx, _frame_rx) = mpsc::channel::<QueuedFrame>(16);
    let (control_tx, _control_rx) = mpsc::channel::<Bytes>(16);
    Arc::new(FrameCtx {
        protocol,
        smux_version: AtomicU8::new(2),
        frame_tx,
        control_tx,
        writer_closed: AtomicBool::new(false),
        writer_closed_notify: Notify::new(),
        streams: Mutex::new(HashMap::new()),
        queued_bytes: AtomicUsize::new(0),
        queued_notify: Notify::new(),
        write_notify_arc: Arc::new(Notify::new()),
        write_waiters: Mutex::new(Vec::new()),
        bill_session: None,
        last_frame_secs: AtomicU64::new(monotonic_secs()),
    })
}

fn client_ctx_with_stream(protocol: FrameProtocol, id: u32) -> Arc<FrameCtx> {
    let ctx = client_ctx(protocol);
    let (data_tx, _data_rx) = mpsc::unbounded_channel();
    ctx.lock_streams().insert(
        id,
        Arc::new(StreamShared {
            id,
            state: Mutex::new(FlowState::new()),
            notify_arc: Arc::new(Notify::new()),
            data_tx,
            ctx: Arc::downgrade(&ctx),
        }),
    );
    ctx
}

/// Client reader mirrors the server: smux FIN/NOP with payload,
/// UPD claiming more consumed than written, and yamux window
/// overflow are protocol violations that end the session
/// (clean disconnect) instead of desynchronising it.
#[tokio::test]
async fn client_reader_rejects_frame_violations() {
    // smux FIN with payload
    let ctx = client_ctx(FrameProtocol::Smux);
    let frame = encode_smux_frame(2, 1, 1, b"x");
    let mut reader = std::io::Cursor::new(frame.to_vec());
    assert!(client_frame_reader_loop(&mut reader, &ctx).await.is_err());
    // smux NOP with payload
    let ctx = client_ctx(FrameProtocol::Smux);
    let frame = encode_smux_frame(2, 3, 0, b"xyz");
    let mut reader = std::io::Cursor::new(frame.to_vec());
    assert!(client_frame_reader_loop(&mut reader, &ctx).await.is_err());
    // smux UPD: consumed (10) > written (0)
    let ctx = client_ctx_with_stream(FrameProtocol::Smux, 1);
    let mut payload = Vec::new();
    payload.extend_from_slice(&10u32.to_le_bytes());
    payload.extend_from_slice(&1024u32.to_le_bytes());
    let frame = encode_smux_frame(2, 4, 1, &payload);
    let mut reader = std::io::Cursor::new(frame.to_vec());
    assert!(client_frame_reader_loop(&mut reader, &ctx).await.is_err());
    // yamux window update overflowing the send window
    let ctx = client_ctx_with_stream(FrameProtocol::Yamux, 1);
    let frame = encode_yamux_header(1, 0, 1, MAX_PEER_WINDOW as u32, &[]);
    let mut reader = std::io::Cursor::new(frame.to_vec());
    assert!(client_frame_reader_loop(&mut reader, &ctx).await.is_err());
    // yamux SYN from the server
    let ctx = client_ctx(FrameProtocol::Yamux);
    let frame = encode_yamux_header(0, 1, 2, 0, &[]);
    let mut reader = std::io::Cursor::new(frame.to_vec());
    assert!(client_frame_reader_loop(&mut reader, &ctx).await.is_err());
    // A clean FIN/NOP sequence ends at EOF without error.
    let ctx = client_ctx_with_stream(FrameProtocol::Smux, 1);
    let mut bytes = encode_smux_frame(2, 3, 0, &[]).to_vec();
    bytes.extend_from_slice(&encode_smux_frame(2, 1, 1, &[]));
    let mut reader = std::io::Cursor::new(bytes);
    assert!(client_frame_reader_loop(&mut reader, &ctx).await.is_ok());
}

#[tokio::test]
async fn try_reserve_slot_is_atomic_under_concurrency() {
    let counter = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..100 {
        let counter = counter.clone();
        tasks.push(tokio::spawn(async move { try_reserve_slot(&counter, 10) }));
    }
    let mut granted = 0;
    for task in tasks {
        if task.await.unwrap() {
            granted += 1;
        }
    }
    assert_eq!(granted, 10);
    assert_eq!(counter.load(Ordering::Relaxed), 10);
}

#[tokio::test]
async fn mux_client_pool_capacity_holds_under_concurrent_opens() {
    // One session, two stream slots: of six concurrent opens,
    // exactly two may complete while their streams are held; the
    // rest must wait for a slot instead of overshooting capacity.
    let echo = spawn_echo().await;
    let server = spawn_mux_server(enabled()).await;
    let dialer: MuxDialer = Arc::new(move || {
        Box::pin(async move {
            let stream = TcpStream::connect(server).await?;
            Ok(Box::new(stream) as BoxedTransportStream)
        })
    });
    let pool = MuxClientPool::new(
        MultiplexClientOptions {
            enabled: true,
            protocol: MuxProtocol::Smux,
            max_connections: 1,
            max_streams: 2,
            ..Default::default()
        },
        dialer,
    )
    .unwrap();
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            pool.open_tcp(&ProxyTarget::Ip(echo)).await
        }));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let finished = tasks.iter().filter(|task| task.is_finished()).count();
    assert_eq!(finished, 2, "capacity overshoot under concurrent opens");
    // Release the two held streams; two more opens may proceed.
    let mut held = Vec::new();
    let mut pending = Vec::new();
    for task in tasks {
        if task.is_finished() {
            held.push(task.await.unwrap().unwrap());
        } else {
            pending.push(task);
        }
    }
    drop(held);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let finished = pending.iter().filter(|task| task.is_finished()).count();
    assert_eq!(finished, 2, "slots must be released on stream drop");
    for task in pending {
        task.abort();
    }
}

/// Stream-id reuse race: a stream finishes, its id is
/// re-registered by a new stream, and only then do the old
/// stream's lagging teardown paths run (FrameStream drop,
/// reset, dead-handler data delivery). None of them may evict
/// the new stream from the table — removal is ptr_eq-only.
#[tokio::test]
async fn stale_stream_teardown_cannot_evict_reused_id() {
    let ctx = client_ctx(FrameProtocol::Yamux);
    let make_shared = |ctx: &Arc<FrameCtx>, id: u32| {
        let (data_tx, data_rx) = mpsc::unbounded_channel();
        (
            Arc::new(StreamShared {
                id,
                state: Mutex::new(FlowState::new()),
                notify_arc: Arc::new(Notify::new()),
                data_tx,
                ctx: Arc::downgrade(ctx),
            }),
            data_rx,
        )
    };
    let (old, old_rx) = make_shared(&ctx, 7);
    ctx.lock_streams().insert(7, old.clone());
    let old_stream = FrameStream {
        shared: old.clone(),
        rx: old_rx,
        current: Bytes::new(),
        current_pos: 0,
        read_eof: false,
        count_guard: None,
    };
    // Id 7 is reused by a new stream before the old teardown runs.
    let (new, _new_rx) = make_shared(&ctx, 7);
    ctx.lock_streams().insert(7, new.clone());
    let current_is_new = |ctx: &Arc<FrameCtx>| {
        ctx.lock_streams()
            .get(&7)
            .is_some_and(|current| Arc::ptr_eq(current, &new))
    };
    assert!(current_is_new(&ctx));
    // Lagging drop of the old FrameStream.
    drop(old_stream);
    assert!(current_is_new(&ctx), "old drop evicted the reused id");
    // Lagging reset of the old stream.
    reset_stream(&ctx, &old).await;
    assert!(current_is_new(&ctx), "old reset evicted the reused id");
    // Data delivery to the old (now receiver-less) stream.
    deliver_data(&ctx, &old, Bytes::from_static(b"late"))
        .await
        .unwrap();
    assert!(
        current_is_new(&ctx),
        "old dead-handler delivery evicted the reused id"
    );
    // Direct stale removal is refused; removing the current
    // stream works exactly once.
    assert!(!ctx.remove_stream_if_current(&old));
    assert!(current_is_new(&ctx));
    assert!(ctx.remove_stream_if_current(&new));
    assert!(ctx.lock_streams().is_empty());
    assert!(!ctx.remove_stream_if_current(&new));
}

#[tokio::test]
async fn h2mux_oversized_header_list_is_rejected() {
    let server = spawn_mux_server(enabled()).await;
    let mut stream = TcpStream::connect(server).await.unwrap();
    stream.write_all(&[0, PROTO_H2MUX]).await.unwrap();
    let (mut send_request, connection) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri("https://localhost")
        .header("x-pad", "a".repeat(H2_MAX_HEADER_LIST_SIZE as usize + 1024))
        .body(())
        .unwrap();
    send_request = send_request.ready().await.unwrap();
    let (response, _send_stream) = send_request.send_request(request, true).unwrap();
    // Over the 1 MiB header-list cap the h2 layer answers 431
    // (or resets the stream), never the 200 that opens a mux
    // stream.
    let outcome = tokio::time::timeout(Duration::from_secs(10), response)
        .await
        .expect("h2mux oversized-header response timeout");
    if let Ok(response) = outcome {
        assert_ne!(
            response.status(),
            http::StatusCode::OK,
            "oversized header list must not open a mux stream"
        )
    }
}

#[test]
fn udp_packet_parse_waits_for_complete_packet() -> Result<()> {
    // Partial input yields None and consumes nothing, so a
    // select-cancelled read cannot lose half a packet.
    let mut packet = vec![0u8, 5];
    packet.extend_from_slice(b"hello");
    packet.extend_from_slice(&[0, 3]);
    packet.extend_from_slice(b"bye");
    assert!(parse_udp_packet(&packet[..4], false)?.is_none());
    let ((destination, payload), consumed) =
        parse_udp_packet(&packet, false)?.expect("complete packet");
    assert!(destination.is_none());
    assert_eq!(payload, b"hello");
    assert_eq!(consumed, 7);
    let ((_, payload), consumed) =
        parse_udp_packet(&packet[consumed..], false)?.expect("second packet");
    assert_eq!(payload, b"bye");
    assert_eq!(consumed, 5);
    Ok(())
}

#[test]
fn batch_undelivered_billed_counts_only_undelivered_payload() {
    // Two data frames (8-byte header + 100 payload each).
    let batch = vec![(108, 100), (108, 100)];
    assert_eq!(batch_undelivered_billed(&batch, 0), 200);
    assert_eq!(batch_undelivered_billed(&batch, 8), 200, "header only");
    assert_eq!(batch_undelivered_billed(&batch, 58), 150);
    assert_eq!(batch_undelivered_billed(&batch, 108), 100);
    assert_eq!(batch_undelivered_billed(&batch, 216), 0);
    // Control frames carry no billed payload.
    let batch = vec![(12, 0), (108, 100)];
    assert_eq!(batch_undelivered_billed(&batch, 12), 100);
    assert_eq!(batch_undelivered_billed(&batch, 62), 58);
}

#[tokio::test]
async fn writer_guard_refunds_queued_billed_frames_on_drop() -> Result<()> {
    let core =
        crate::core::ProxyCore::new(vec![crate::core::CoreUser::password("user", "secret")])?;
    let session = core.authenticate("secret").await?;
    session.record_download(300).await?;
    let (tx, rx) = mpsc::channel::<QueuedFrame>(8);
    tx.send(QueuedFrame {
        bytes: Bytes::from(vec![0u8; 108]),
        billed_payload: 100,
    })
    .await
    .unwrap();
    tx.send(QueuedFrame::unbilled(Bytes::from(vec![0u8; 12])))
        .await
        .unwrap();
    drop(tx);
    let guard = WriterRefundGuard {
        session: Some(session),
        ctx: client_ctx(FrameProtocol::Smux),
        rx,
        batch: vec![(108, 100)],
        batch_written: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    };
    drop(guard);
    let stats = core.snapshot().await;
    assert_eq!(
        stats[0].download_bytes, 100,
        "queued 100 + in-flight 100 refunded, delivered 100 stays"
    );
    Ok(())
}

#[test]
fn batch_undelivered_billed_counts_partial_frame_progress() {
    // Two frames: (len 110, billed 100), (len 60, billed 50).
    let batch = [(110usize, 100usize), (60, 50)];
    assert_eq!(batch_undelivered_billed(&batch, 0), 150);
    // Inside first header: nothing delivered.
    assert_eq!(batch_undelivered_billed(&batch, 5), 150);
    // 40 billed bytes of frame 1 delivered.
    assert_eq!(batch_undelivered_billed(&batch, 50), 110);
    // Frame 1 done, inside frame 2 header.
    assert_eq!(batch_undelivered_billed(&batch, 115), 50);
    // All written.
    assert_eq!(batch_undelivered_billed(&batch, 170), 0);
}

#[tokio::test]
async fn padding_frame_deadline_not_extended_by_drip() {
    // audit13 M-A: progress bytes must not reset the padding
    // frame-completion deadline (1 byte / 29s drip pinned the
    // session forever).
    let (_peer, inner) = tokio::io::duplex(4096);
    let mut padded = PaddingStream::new(inner);
    padded.note_read_progress();
    let deadline = padded
        .read_deadline
        .as_ref()
        .expect("deadline armed")
        .deadline();
    tokio::time::sleep(Duration::from_millis(20)).await;
    padded.note_read_progress();
    padded.note_read_progress();
    assert_eq!(
        padded
            .read_deadline
            .as_ref()
            .expect("deadline still armed")
            .deadline(),
        deadline,
        "drip progress must not extend the frame deadline"
    );
}
