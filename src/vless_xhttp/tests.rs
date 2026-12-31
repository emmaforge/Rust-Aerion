use super::*;
use crate::vless_transport::VlessTransportConfig;
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn chunk_roundtrip() -> Result<()> {
    let mut encoded = Vec::new();
    append_chunk(&mut encoded, b"hello");
    encoded.extend_from_slice(b"0\r\n\r\n");
    let mut reader = ChunkReader::new(encoded.as_slice());
    let decoded = read_chunk(&mut reader).await?.context("chunk")?;
    assert_eq!(decoded, b"hello");
    assert!(read_chunk(&mut reader).await?.is_none());
    Ok(())
}

#[test]
fn chunk_header_matches_hex_framing() {
    for (len, expected) in [
        (0usize, "0\r\n"),
        (5, "5\r\n"),
        (255, "FF\r\n"),
        (32 * 1024, "8000\r\n"),
        (0xdead_beef, "DEADBEEF\r\n"),
    ] {
        let mut header = [0u8; 24];
        let written = chunk_header(len, &mut header);
        assert_eq!(&header[..written], expected.as_bytes(), "len {len}");
    }
}

#[test]
fn request_path_preserves_existing_query() {
    assert_eq!(
        request_path_with_padding("/x?a=b", "x_padding", "XXX"),
        "/x?a=b&x_padding=XXX"
    );
}

#[tokio::test]
async fn backpressure_sends_each_chunk_once() -> Result<()> {
    for role in [XhttpRole::Client, XhttpRole::Server] {
        let (stream, mut peer) = tokio::io::duplex(32);
        let mut stream = XhttpStream::new(stream, role, false, Arc::new(XhttpOptions::default()));
        let payload = (0..65536).map(|i| i as u8).collect::<Vec<_>>();
        let send = async {
            stream.write_all(&payload).await?;
            stream.write_all(b"next-chunk").await?;
            stream.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        };
        let receive = async {
            let mut peer = if matches!(role, XhttpRole::Server) {
                let (_head, leftover) = read_http_head(&mut peer).await?;
                ChunkReader::with_buffer(peer, leftover)
            } else {
                ChunkReader::new(peer)
            };
            assert_eq!(
                read_chunk(&mut peer).await?.context("first chunk")?,
                payload
            );
            assert_eq!(
                read_chunk(&mut peer).await?.context("second chunk")?,
                b"next-chunk"
            );
            assert!(read_chunk(&mut peer).await?.is_none());
            Ok::<(), anyhow::Error>(())
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::try_join!(send, receive)
        })
        .await??;
    }
    Ok(())
}

#[tokio::test]
async fn dropping_idle_transport_releases_the_underlying_stream() -> Result<()> {
    let (stream, mut peer) = tokio::io::duplex(32);
    let stream = XhttpStream::new(
        stream,
        XhttpRole::Server,
        false,
        Arc::new(XhttpOptions::default()),
    );
    tokio::task::yield_now().await;
    drop(stream);
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), peer.read(&mut [0; 1])).await??,
        0
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Loopback session joining with raw HTTP/1.1 legs
// ---------------------------------------------------------------------------

fn padding_header() -> String {
    format!(
        "Referer: http://example.com/xhttp/?x_padding={}\r\n",
        "X".repeat(200)
    )
}

/// Echo handler server on an ephemeral port.
async fn spawn_echo_server(transport: VlessTransportConfig) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                return;
            };
            let transport = transport.clone();
            tokio::spawn(async move {
                let _ = crate::vless_transport::serve_server_transport_from(
                    stream,
                    &transport,
                    Some(peer),
                    |mut stream| async move {
                        let mut buffer = vec![0u8; 65536];
                        loop {
                            match stream.read(&mut buffer).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    stream.write_all(&buffer[..n]).await?;
                                    stream.flush().await?;
                                }
                            }
                        }
                        Ok::<(), anyhow::Error>(())
                    },
                )
                .await;
            });
        }
    });
    port
}

async fn raw_request(port: u16, request: String) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    stream
}

async fn read_head(stream: &mut TcpStream) -> String {
    tokio::time::timeout(Duration::from_secs(5), read_http_head(stream))
        .await
        .unwrap()
        .unwrap()
        .0
}

#[tokio::test]
async fn stream_up_joins_download_and_upload_legs() {
    let transport = VlessTransportConfig::xhttp(
        Some("/xhttp".to_string()),
        Some("example.com".to_string()),
        vec![],
        Some("stream-up".to_string()),
    )
    .unwrap()
    .for_server();
    let port = spawn_echo_server(transport).await;
    let session = "11111111-2222-4333-8444-555555555555";
    let mut download = raw_request(
        port,
        format!(
            "GET /xhttp/{session} HTTP/1.1\r\nHost: example.com\r\n{}Connection: close\r\n\r\n",
            padding_header()
        ),
    )
    .await;
    assert!(read_head(&mut download).await.contains("200"));
    let mut upload = raw_request(
        port,
        format!(
            "POST /xhttp/{session} HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nContent-Type: application/grpc\r\n{}Connection: close\r\n\r\n",
            padding_header()
        ),
    )
    .await;
    assert!(read_head(&mut upload).await.contains("200"));
    let payload = b"stream-up-payload".repeat(100);
    let mut framed = Vec::new();
    append_chunk(&mut framed, &payload);
    upload.write_all(&framed).await.unwrap();
    upload.flush().await.unwrap();
    let mut download = ChunkReader::new(download);
    let echoed = tokio::time::timeout(Duration::from_secs(5), read_chunk(&mut download))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
    // Closing the download leg tears the session down.
    drop(download);
    drop(upload);
}

#[tokio::test]
async fn packet_up_reorders_and_rejects_duplicates() {
    let transport = VlessTransportConfig::xhttp(
        Some("/xhttp".to_string()),
        Some("example.com".to_string()),
        vec![],
        Some("packet-up".to_string()),
    )
    .unwrap()
    .for_server();
    let port = spawn_echo_server(transport).await;
    let session = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let mut download = raw_request(
        port,
        format!(
            "GET /xhttp/{session} HTTP/1.1\r\nHost: example.com\r\n{}Connection: close\r\n\r\n",
            padding_header()
        ),
    )
    .await;
    assert!(read_head(&mut download).await.contains("200"));
    // Send seq 1 before seq 0; echo must arrive in order.
    for (seq, body) in [(1u64, "second"), (0, "first-")] {
        let mut packet = raw_request(
            port,
            format!(
                "POST /xhttp/{session}/{seq} HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n{body}",
                body.len(),
                padding_header()
            ),
        )
        .await;
        assert!(read_head(&mut packet).await.contains("200"), "seq {seq}");
    }
    let mut download = ChunkReader::new(download);
    let mut echoed = Vec::new();
    while echoed.len() < "first-second".len() {
        let chunk = tokio::time::timeout(Duration::from_secs(5), read_chunk(&mut download))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        echoed.extend_from_slice(&chunk);
    }
    assert_eq!(echoed, b"first-second");
    // Duplicate seq (lost ack + retry) is acked idempotently and
    // the session survives for the next packet.
    let mut packet = raw_request(
        port,
        format!(
            "POST /xhttp/{session}/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\n{}Connection: close\r\n\r\nabc",
            padding_header()
        ),
    )
    .await;
    assert!(read_head(&mut packet).await.contains("200"));
    let mut packet = raw_request(
        port,
        format!(
            "POST /xhttp/{session}/2 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n{}Connection: close\r\n\r\nthird",
            padding_header()
        ),
    )
    .await;
    assert!(read_head(&mut packet).await.contains("200"));
    let mut echoed = Vec::new();
    while echoed.len() < "third".len() {
        let chunk = tokio::time::timeout(Duration::from_secs(5), read_chunk(&mut download))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        echoed.extend_from_slice(&chunk);
    }
    assert_eq!(echoed, b"third");
}

// ---------------------------------------------------------------------------
// Pre-auth session bounds: source-IP binding, incomplete pool, rate
// ---------------------------------------------------------------------------

fn options_with_limits(limits: SessionLimits) -> Arc<XhttpOptions> {
    Arc::new(XhttpOptions {
        sessions: Arc::new(SessionTable::with_limits(limits)),
        ..XhttpOptions::default()
    })
}

fn small_limits() -> SessionLimits {
    SessionLimits {
        max_sessions: 16,
        max_incomplete: 4,
        max_incomplete_per_ip: 2,
        max_new_per_ip_per_min: 100,
        max_tombstones: MAX_CLOSED_SESSION_TOMBSTONES,
        max_tombstones_per_ip: MAX_CLOSED_SESSION_TOMBSTONES_PER_IP,
        bind_ip: true,
    }
}

fn peer(ip: &str) -> Option<SocketAddr> {
    Some(format!("{ip}:12345").parse().unwrap())
}

#[tokio::test]
async fn session_bound_to_first_leg_source_ip() {
    let options = options_with_limits(small_limits());
    let (session, handler) = options
        .sessions
        .get_or_create("bound-session", &options, peer("192.0.2.1"))
        .unwrap();
    assert!(handler.is_some());
    // Same source joins; the IPv4-mapped form of it joins too.
    let (joined, handler) = options
        .sessions
        .get_or_create("bound-session", &options, peer("192.0.2.1"))
        .unwrap();
    assert!(handler.is_none());
    assert!(Arc::ptr_eq(&session, &joined));
    assert!(
        options
            .sessions
            .get_or_create("bound-session", &options, peer("[::ffff:192.0.2.1]"))
            .is_ok()
    );
    // A different source is rejected and the session is untouched:
    // known-id injection/preemption from another address fails,
    // and the legitimate owner can still join afterwards.
    let error =
        match options
            .sessions
            .get_or_create("bound-session", &options, peer("198.51.100.9"))
        {
            Ok(_) => panic!("foreign leg must be rejected"),
            Err(error) => error,
        };
    assert_eq!(reject_status(&error), 400);
    assert!(!session.is_closed());
    assert!(
        options
            .sessions
            .get_or_create("bound-session", &options, peer("192.0.2.1"))
            .is_ok()
    );
    session.close();
}

#[tokio::test]
async fn incomplete_pool_caps_per_ip_and_global() {
    let options = options_with_limits(small_limits());
    // Per-IP cap: 2 incomplete from one source, third refused,
    // another source still admitted.
    let (first, _) = options
        .sessions
        .get_or_create("s1", &options, peer("192.0.2.1"))
        .unwrap();
    let (_second, _) = options
        .sessions
        .get_or_create("s2", &options, peer("192.0.2.1"))
        .unwrap();
    let error = match options
        .sessions
        .get_or_create("s3", &options, peer("192.0.2.1"))
    {
        Ok(_) => panic!("per-IP incomplete cap must refuse"),
        Err(error) => error,
    };
    assert_eq!(reject_status(&error), 503);
    let (_third, _) = options
        .sessions
        .get_or_create("s3", &options, peer("192.0.2.2"))
        .unwrap();
    let (_fourth, _) = options
        .sessions
        .get_or_create("s4", &options, peer("192.0.2.3"))
        .unwrap();
    // Global incomplete cap (4) now refuses any new session...
    assert!(
        options
            .sessions
            .get_or_create("s5", &options, peer("192.0.2.4"))
            .is_err()
    );
    // ...until one session becomes established (both legs), which
    // frees its incomplete slot without closing it.
    assert!(first.mark_download_attached().is_some());
    assert!(first.mark_stream_uplink().is_some());
    let (_fifth, _) = options
        .sessions
        .get_or_create("s5", &options, peer("192.0.2.4"))
        .unwrap();
    // Closing an incomplete session also frees its slot.
    _fifth.close();
    assert!(
        options
            .sessions
            .get_or_create("s6", &options, peer("192.0.2.5"))
            .is_ok()
    );
}

#[tokio::test]
async fn new_session_creation_rate_limited_per_ip() {
    let mut limits = small_limits();
    limits.max_new_per_ip_per_min = 2;
    let options = options_with_limits(limits);
    for id in ["r1", "r2"] {
        let (session, _) = options
            .sessions
            .get_or_create(id, &options, peer("192.0.2.1"))
            .unwrap();
        // Closing frees the incomplete slot but not the rate slot:
        // create/close churn is what the rate limit bounds.
        session.close();
    }
    let error = match options
        .sessions
        .get_or_create("r3", &options, peer("192.0.2.1"))
    {
        Ok(_) => panic!("creation rate limit must refuse"),
        Err(error) => error,
    };
    assert_eq!(reject_status(&error), 429);
    // Joining an existing session is not rate limited, and other
    // sources are unaffected.
    assert!(
        options
            .sessions
            .get_or_create("r3", &options, peer("192.0.2.2"))
            .is_ok()
    );
}

#[tokio::test]
async fn incomplete_deadline_runs_from_creation_not_activity() {
    let options = options_with_limits(small_limits());
    let (session, _) = options
        .sessions
        .get_or_create("idle-session", &options, peer("192.0.2.1"))
        .unwrap();
    session.touch();
    assert!(!session.incomplete_expired(Instant::now()));
    // Even with fresh activity, an incomplete session older than
    // the timeout from creation is expired...
    assert!(
        session.incomplete_expired(
            Instant::now() + INCOMPLETE_SESSION_TIMEOUT + Duration::from_secs(1)
        )
    );
    // ...but an established session never expires this way.
    assert!(session.mark_download_attached().is_some());
    assert!(session.mark_stream_uplink().is_some());
    assert!(!session.incomplete_expired(
        Instant::now() + INCOMPLETE_SESSION_TIMEOUT + Duration::from_secs(3600)
    ));
    session.close();
}

/// End to end over HTTP/1.1: a packet post for a known session id
/// from a different source IP (127.0.0.2) is rejected and does not
/// disturb the session; the owner's post still echoes.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn foreign_packet_post_rejected_session_survives() {
    let transport = VlessTransportConfig::xhttp(
        Some("/xhttp".to_string()),
        Some("example.com".to_string()),
        vec![],
        Some("packet-up".to_string()),
    )
    .unwrap()
    .for_server();
    let port = spawn_echo_server(transport).await;
    let session = "cccccccc-dddd-4eee-8fff-000000000000";
    let mut download = raw_request(
        port,
        format!(
            "GET /xhttp/{session} HTTP/1.1\r\nHost: example.com\r\n{}Connection: close\r\n\r\n",
            padding_header()
        ),
    )
    .await;
    assert!(read_head(&mut download).await.contains("200"));

    // Foreign source injects seq 0: rejected with 400.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let mut foreign = socket
        .connect(format!("127.0.0.1:{port}").parse().unwrap())
        .await
        .unwrap();
    foreign
        .write_all(
            format!(
                "POST /xhttp/{session}/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n{}Connection: close\r\n\r\nEVIL",
                padding_header()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    foreign.flush().await.unwrap();
    assert!(read_head(&mut foreign).await.contains("400"));

    // Owner's seq 0 is accepted and echoes; the foreign bytes
    // never entered the stream.
    let mut packet = raw_request(
        port,
        format!(
            "POST /xhttp/{session}/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n{}Connection: close\r\n\r\nGOOD",
            padding_header()
        ),
    )
    .await;
    assert!(read_head(&mut packet).await.contains("200"));
    let mut download = ChunkReader::new(download);
    let echoed = tokio::time::timeout(Duration::from_secs(5), read_chunk(&mut download))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echoed, b"GOOD");
    drop(download);
}

#[tokio::test]
async fn mode_mismatch_and_bad_padding_fail_closed() {
    for (mode, request, expected) in [
        (
            "stream-one",
            format!(
                "GET /xhttp/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee HTTP/1.1\r\nHost: example.com\r\n{}Connection: close\r\n\r\n",
                padding_header()
            ),
            "400",
        ),
        (
            "packet-up",
            format!(
                "POST /xhttp/ HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n{}Connection: close\r\n\r\n",
                padding_header()
            ),
            "400",
        ),
        (
            "stream-up",
            format!(
                "POST /xhttp/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\n{}Connection: close\r\n\r\nabc",
                padding_header()
            ),
            "400",
        ),
        (
            "auto",
            "GET /xhttp/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
                .to_string(),
            "400", // missing padding
        ),
        (
            "auto",
            format!(
                "GET /wrong/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee HTTP/1.1\r\nHost: example.com\r\n{}Connection: close\r\n\r\n",
                padding_header()
            ),
            "404",
        ),
        (
            "auto",
            format!(
                "GET /xhttp/aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee HTTP/1.1\r\nHost: wrong.example\r\n{}Connection: close\r\n\r\n",
                padding_header()
            ),
            "404", // host mismatch
        ),
    ] {
        let transport = VlessTransportConfig::xhttp(
            Some("/xhttp".to_string()),
            Some("example.com".to_string()),
            vec![],
            Some(mode.to_string()),
        )
        .unwrap()
        .for_server();
        let port = spawn_echo_server(transport).await;
        let mut stream = raw_request(port, request).await;
        let head = read_head(&mut stream).await;
        assert!(head.contains(expected), "mode {mode}: {head}");
    }
}

#[test]
fn extra_validation_matrix() {
    // Valid shapes from the panel helpers.
    for extra in [
        serde_json::json!({"noGRPCHeader": true, "scMaxEachPostBytes": 1000000}),
        serde_json::json!({"noSSEHeader": true}),
        serde_json::json!({"noSSEHeader": false, "noGRPCHeader": true}),
        serde_json::json!({"noSSEHeader": null}),
        serde_json::json!({"futureField": {"x": 1}, "xmux": {"future": 1}}),
        serde_json::json!({"xPaddingObfsMode": true, "xPaddingPlacement": "cookie", "xPaddingKey": "pad", "xPaddingBytes": "10-20", "xPaddingMethod": "tokenish"}),
        serde_json::json!({"sessionIDPlacement": "query", "sessionIDKey": "sid", "seqPlacement": "header", "seqKey": "X-Seq"}),
        serde_json::json!({"sessionIDLength": "8-12", "sessionIDTable": "abcXYZ012"}),
        serde_json::json!({"scMinPostsIntervalMs": "30-60", "scMaxBufferedPosts": 5, "scStreamUpServerSecs": "1-2"}),
    ] {
        assert!(
            XhttpOptions::parse("packet-up", Some(&extra)).is_ok(),
            "{extra}"
        );
    }
    for extra in [
        serde_json::json!({"xPaddingPlacement": "referer"}),
        serde_json::json!({"xPaddingMethod": "append"}),
        serde_json::json!({"sessionIDPlacement": "bogus"}),
        serde_json::json!({"uplinkDataPlacement": "query"}),
        serde_json::json!({"headers": {"Host": "evil.example"}}),
        serde_json::json!({"sessionIDTable": "abc"}),
        serde_json::json!({"xPaddingBytes": "bogus"}),
        serde_json::json!({"noGRPCHeader": "yes"}),
        serde_json::json!({"noSSEHeader": "yes"}),
    ] {
        assert!(
            XhttpOptions::parse("packet-up", Some(&extra)).is_err(),
            "{extra}"
        );
    }
    // GET uplink only in packet-up.
    let extra = serde_json::json!({"uplinkHTTPMethod": "GET"});
    assert!(XhttpOptions::parse("stream-up", Some(&extra)).is_err());
    assert!(XhttpOptions::parse("packet-up", Some(&extra)).is_ok());
}

// ---------------------------------------------------------------------------
// Real Xray interop (ignored by default; set XRAY_BIN to an xray binary).
// ---------------------------------------------------------------------------

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn spawn_echo_target() -> u16 {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = echo.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 65536];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buffer[..n]).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                        }
                    }
                }
            });
        }
    });
    port
}

async fn socks_echo(socks_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0, "SOCKS connect failed: {reply:?}");
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut received = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut received))
        .await
        .expect("echo timed out")
        .unwrap();
    received
}

fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Xray client (SOCKS -> VLESS+XHTTP) against the Aerion server.
/// Covers every mode over plain/TLS/Reality, ML-KEM VLESS
/// Encryption combined with each mode, extra placements, and the
/// splithttp alias. TLS/Reality scenarios offer h2 first so the
/// h2 session dispatcher is exercised when negotiated.
#[tokio::test]
#[ignore = "requires XRAY_BIN"]
async fn xray_client_xhttp_interop() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
    let xray = std::env::var("XRAY_BIN").expect("XRAY_BIN");
    let echo_port = spawn_echo_target().await;
    // ML-KEM static-auth X25519 pair (panel shape).
    let mlkem_secret = x25519_dalek::StaticSecret::from([7u8; 32]);
    let mlkem_public = x25519_dalek::PublicKey::from(&mlkem_secret).to_bytes();
    let decryption = format!(
        "mlkem768x25519plus.native.600s.{}",
        b64url(&mlkem_secret.to_bytes())
    );
    let encryption = format!("mlkem768x25519plus.native.0rtt.{}", b64url(&mlkem_public));

    // (label, server mode, client mode, security, mlkem, extra, network)
    type Scenario<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        bool,
        Option<serde_json::Value>,
        &'a str,
    );
    let scenarios: Vec<Scenario<'_>> = vec![
        (
            "plain-stream-one",
            "stream-one",
            "stream-one",
            "none",
            false,
            None,
            "xhttp",
        ),
        (
            "plain-stream-up",
            "stream-up",
            "stream-up",
            "none",
            false,
            None,
            "xhttp",
        ),
        (
            "plain-packet-up",
            "packet-up",
            "packet-up",
            "none",
            false,
            Some(serde_json::json!({"scMaxEachPostBytes": 10000, "scMinPostsIntervalMs": "1-5"})),
            "xhttp",
        ),
        ("plain-auto", "auto", "auto", "none", false, None, "xhttp"),
        ("plain-no-mode", "", "", "none", false, None, "xhttp"),
        (
            "splithttp-alias",
            "auto",
            "packet-up",
            "none",
            false,
            None,
            "splithttp",
        ),
        (
            "tls-stream-one",
            "stream-one",
            "stream-one",
            "tls",
            false,
            None,
            "xhttp",
        ),
        (
            "tls-stream-up",
            "stream-up",
            "stream-up",
            "tls",
            false,
            None,
            "xhttp",
        ),
        (
            "tls-packet-up",
            "packet-up",
            "packet-up",
            "tls",
            false,
            None,
            "xhttp",
        ),
        ("tls-auto", "auto", "auto", "tls", false, None, "xhttp"),
        (
            "reality-stream-one",
            "stream-one",
            "stream-one",
            "reality",
            false,
            None,
            "xhttp",
        ),
        (
            "reality-stream-up",
            "stream-up",
            "stream-up",
            "reality",
            false,
            None,
            "xhttp",
        ),
        (
            "reality-packet-up",
            "packet-up",
            "packet-up",
            "reality",
            false,
            None,
            "xhttp",
        ),
        (
            "reality-auto",
            "auto",
            "auto",
            "reality",
            false,
            None,
            "xhttp",
        ),
        (
            "mlkem-stream-one",
            "stream-one",
            "stream-one",
            "none",
            true,
            None,
            "xhttp",
        ),
        (
            "mlkem-stream-up",
            "stream-up",
            "stream-up",
            "none",
            true,
            None,
            "xhttp",
        ),
        (
            "mlkem-packet-up",
            "packet-up",
            "packet-up",
            "none",
            true,
            None,
            "xhttp",
        ),
        ("mlkem-auto-tls", "auto", "auto", "tls", true, None, "xhttp"),
        (
            "mlkem-packet-reality",
            "packet-up",
            "packet-up",
            "reality",
            true,
            None,
            "xhttp",
        ),
        (
            "extra-session-query-seq-header",
            "packet-up",
            "packet-up",
            "none",
            false,
            Some(
                serde_json::json!({"sessionIDPlacement": "query", "sessionIDKey": "sid", "seqPlacement": "header", "seqKey": "X-Seq"}),
            ),
            "xhttp",
        ),
        (
            "extra-cookie-session-header-data",
            "packet-up",
            "packet-up",
            "none",
            false,
            Some(
                serde_json::json!({"sessionIDPlacement": "cookie", "sessionIDKey": "sidc", "seqPlacement": "cookie", "seqKey": "seqc", "uplinkDataPlacement": "header", "uplinkDataKey": "X-Data", "uplinkChunkSize": 64}),
            ),
            "xhttp",
        ),
        (
            "extra-header-session-cookie-data-get",
            "packet-up",
            "packet-up",
            "none",
            false,
            Some(
                serde_json::json!({"sessionIDPlacement": "header", "sessionIDKey": "X-Sess", "seqPlacement": "query", "seqKey": "seq", "uplinkDataPlacement": "cookie", "uplinkDataKey": "data", "uplinkChunkSize": 64, "uplinkHTTPMethod": "GET"}),
            ),
            "xhttp",
        ),
        (
            "extra-obfs-cookie-padding",
            "stream-up",
            "stream-up",
            "none",
            false,
            Some(
                serde_json::json!({"xPaddingObfsMode": true, "xPaddingPlacement": "cookie", "xPaddingKey": "pad", "xPaddingBytes": "10-20"}),
            ),
            "xhttp",
        ),
        (
            "extra-obfs-header-tokenish",
            "packet-up",
            "packet-up",
            "none",
            false,
            Some(
                serde_json::json!({"xPaddingObfsMode": true, "xPaddingPlacement": "header", "xPaddingHeader": "X-Pad", "xPaddingBytes": "10-20", "xPaddingMethod": "tokenish", "noGRPCHeader": true, "headers": {"X-Custom": "abc"}}),
            ),
            "xhttp",
        ),
        (
            "extra-session-table",
            "packet-up",
            "packet-up",
            "none",
            false,
            Some(serde_json::json!({"sessionIDLength": "8-12", "sessionIDTable": "abcXYZ012"})),
            "xhttp",
        ),
        (
            "extra-xmux-download",
            "stream-up",
            "stream-up",
            "none",
            false,
            Some(serde_json::json!({"xmux": {"maxConcurrency": "4-8", "hKeepAlivePeriod": 5}})),
            "xhttp",
        ),
    ];

    for (label, server_mode, client_mode, security, mlkem, extra, network) in scenarios {
        if let Ok(only) = std::env::var("XHTTP_INTEROP_ONLY")
            && !label.contains(&only)
        {
            continue;
        }
        let server_port = free_port();
        let socks_port = free_port();
        let transport = VlessTransportConfig::xhttp_with_extra(
            Some("/xhttp".to_string()),
            Some("example.com".to_string()),
            vec![],
            Some(server_mode.to_string()),
            extra.as_ref(),
        )
        .unwrap()
        .for_server();
        let mut tls = false;
        let mut certificates = Vec::new();
        let mut key = None;
        let mut reality = None;
        let mut xhttp_settings = serde_json::json!({
            "path": "/xhttp",
            "host": "example.com",
            "mode": client_mode,
        });
        if let Some(extra) = &extra {
            xhttp_settings["extra"] = extra.clone();
        }
        let stream_settings = match security {
            "tls" => {
                let cert =
                    rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
                tls = true;
                let pinned = {
                    use sha2::Digest;
                    hex::encode(sha2::Sha256::digest(cert.cert.der()))
                };
                certificates = vec![cert.cert.pem()];
                key = Some(cert.signing_key.serialize_pem());
                serde_json::json!({
                    "network": network,
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned,
                        "fingerprint": "chrome",
                        "alpn": ["h2", "http/1.1"]
                    },
                    "xhttpSettings": xhttp_settings
                })
            }
            "reality" => {
                let secret = x25519_dalek::StaticSecret::from([9u8; 32]);
                let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
                let short_id = [0xabu8; 8];
                reality = Some(crate::reality::RealityServerConfig {
                    server_name: "www.example.com".to_string(),
                    server_port: 443,
                    server_names: vec!["www.example.com".to_string()],
                    private_key: secret.to_bytes(),
                    short_ids: vec![short_id],
                    alpn_protocols: Vec::new(),
                    max_time_diff_secs: 0,
                    min_client_version: None,
                    max_client_version: None,
                    fallback_limit: Default::default(),
                });
                serde_json::json!({
                    "network": network,
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "www.example.com",
                        "fingerprint": "chrome",
                        "publicKey": b64url(&public),
                        "shortId": hex::encode(short_id)
                    },
                    "xhttpSettings": xhttp_settings
                })
            }
            _ => serde_json::json!({
                "network": network,
                "security": "none",
                "xhttpSettings": xhttp_settings
            }),
        };
        let config = crate::vless::VlessServerConfig {
            allow_private_destinations: true,
            listen: format!("127.0.0.1:{server_port}").parse().unwrap(),
            user_id: "a3482e88-686a-4a58-8126-99c9df64b7bf".to_string(),
            users: Vec::new(),
            tls,
            cert_path: Default::default(),
            key_path: Default::default(),
            certificates,
            key,
            flow: String::new(),
            reality,
            transport,
            ech: None,
            decryption: if mlkem {
                decryption.clone()
            } else {
                String::new()
            },
            multiplex: Default::default(),
        };
        let server_task = tokio::spawn(crate::vless::run_vless_server(config));
        tokio::time::sleep(Duration::from_millis(200)).await;

        let xray_config = serde_json::json!({
            "log": {"loglevel": if std::env::var_os("XHTTP_INTEROP_DEBUG").is_some() { "debug" } else { "warning" }},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": false}
            }],
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1",
                    "port": server_port,
                    "id": "a3482e88-686a-4a58-8126-99c9df64b7bf",
                    "encryption": if mlkem { encryption.clone() } else { "none".to_string() }
                },
                "streamSettings": stream_settings
            }]
        });
        let dir = std::env::temp_dir().join(format!(
            "aerion-xhttp-interop-{}-{label}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("client.json");
        std::fs::write(&config_path, xray_config.to_string()).unwrap();
        let child = ChildGuard(
            std::process::Command::new(&xray)
                .arg("run")
                .arg("-c")
                .arg(&config_path)
                .stdout(if std::env::var_os("XHTTP_INTEROP_DEBUG").is_some() {
                    std::process::Stdio::inherit()
                } else {
                    std::process::Stdio::piped()
                })
                .stderr(std::process::Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        eprintln!("xhttp interop scenario {label}");
        let payload: Vec<u8> = (0..100_000).map(|i| (i % 251) as u8).collect();
        // Two connections: ML-KEM second connection exercises 0-RTT
        // resumption over a fresh XHTTP session.
        for attempt in 0..2 {
            let received = socks_echo(socks_port, echo_port, &payload).await;
            assert_eq!(received, payload, "scenario {label} attempt {attempt}");
        }
        drop(child);
        server_task.abort();
    }
}

/// Aerion XHTTP client (stream-one/stream-up/packet-up) against a
/// real Xray server (validates padding/session shapes against
/// Xray's validation).
#[tokio::test]
#[ignore = "requires XRAY_BIN"]
async fn xray_server_xhttp_stream_one_interop() {
    let xray = std::env::var("XRAY_BIN").expect("XRAY_BIN");
    let echo_port = spawn_echo_target().await;
    for mode in ["stream-one", "stream-up", "packet-up"] {
        let server_port = free_port();
        let xray_config = serde_json::json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": server_port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": "a3482e88-686a-4a58-8126-99c9df64b7bf"}],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "none",
                    "xhttpSettings": {"path": "/xhttp", "host": "example.com", "mode": mode}
                }
            }],
            "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]
        });
        let dir = std::env::temp_dir().join(format!(
            "aerion-xhttp-server-interop-{}-{mode}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("server.json");
        std::fs::write(&config_path, xray_config.to_string()).unwrap();
        let child = ChildGuard(
            std::process::Command::new(&xray)
                .arg("run")
                .arg("-c")
                .arg(&config_path)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        let transport = VlessTransportConfig::xhttp(
            Some("/xhttp".to_string()),
            Some("example.com".to_string()),
            vec![],
            Some(mode.to_string()),
        )
        .unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", server_port))
            .await
            .unwrap();
        let dialer: crate::vless_transport::XhttpDialer = std::sync::Arc::new(move || {
            Box::pin(async move {
                let stream = TcpStream::connect(("127.0.0.1", server_port)).await?;
                Ok(Box::new(stream) as Box<dyn crate::vless_transport::TransportStream>)
            })
        });
        let mut stream = crate::vless_transport::apply_client_transport_with_dialer(
            tcp,
            &transport,
            "example.com",
            Some(dialer),
        )
        .await
        .unwrap();
        let mut request = vec![0u8];
        request.extend_from_slice(
            &crate::protocol::parse_uuid("a3482e88-686a-4a58-8126-99c9df64b7bf").unwrap(),
        );
        request.push(0);
        request.push(1);
        request.extend_from_slice(&echo_port.to_be_bytes());
        request.push(1);
        request.extend_from_slice(&[127, 0, 0, 1]);
        let payload: Vec<u8> = (0..50_000).map(|i| (i % 241) as u8).collect();
        request.extend_from_slice(&payload);
        stream.write_all(&request).await.unwrap();
        stream.flush().await.unwrap();
        let mut header = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(20), stream.read_exact(&mut header))
            .await
            .unwrap_or_else(|_| panic!("response header timed out mode {mode}"))
            .unwrap();
        assert_eq!(header, [0, 0], "mode {mode}");
        let mut received = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(20), stream.read_exact(&mut received))
            .await
            .expect("echo timed out")
            .unwrap();
        assert_eq!(received, payload, "mode {mode}");
        drop(child);
    }
}

#[tokio::test]
async fn split_client_stream_up_and_packet_up_echo() {
    for (mode, extra) in [
        ("stream-up", None),
        ("packet-up", None),
        (
            "packet-up",
            Some(serde_json::json!({
                "uplinkDataPlacement": "header",
                "scMaxEachPostBytes": 4096,
                "sessionIDPlacement": "header",
                "seqPlacement": "query"
            })),
        ),
        (
            "packet-up",
            Some(serde_json::json!({
                "uplinkDataPlacement": "cookie",
                "uplinkHTTPMethod": "GET",
                "scMaxEachPostBytes": 2048,
                "sessionIDPlacement": "cookie",
                "seqPlacement": "header",
                "xPaddingObfsMode": true,
                "xPaddingPlacement": "cookie",
                "xPaddingBytes": "10-20"
            })),
        ),
        (
            "stream-up",
            Some(serde_json::json!({
                "sessionIDPlacement": "query",
                "xPaddingObfsMode": true,
                "xPaddingPlacement": "header",
                "xPaddingBytes": "10-20",
                "scStreamUpServerSecs": "1-1"
            })),
        ),
    ] {
        let server_transport = VlessTransportConfig::xhttp_with_extra(
            Some("/xhttp".to_string()),
            Some("example.com".to_string()),
            vec![],
            Some(mode.to_string()),
            extra.as_ref(),
        )
        .unwrap()
        .for_server();
        let port = spawn_echo_server(server_transport).await;
        let client_transport = VlessTransportConfig::xhttp_with_extra(
            Some("/xhttp".to_string()),
            Some("example.com".to_string()),
            vec![],
            Some(mode.to_string()),
            extra.as_ref(),
        )
        .unwrap();
        let dialer: XhttpDialer = Arc::new(move || {
            Box::pin(async move {
                let stream = TcpStream::connect(("127.0.0.1", port)).await?;
                Ok(Box::new(stream) as BoxedTransportStream)
            })
        });
        let download = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let stream = crate::vless_transport::apply_client_transport_with_dialer(
            download,
            &client_transport,
            "example.com",
            Some(dialer),
        )
        .await
        .unwrap();
        let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let (mut reader, mut writer) = tokio::io::split(stream);
        let write_payload = payload.clone();
        let write_task = tokio::spawn(async move {
            for chunk in write_payload.chunks(7000) {
                writer.write_all(chunk).await.unwrap();
                writer.flush().await.unwrap();
            }
            writer.shutdown().await.unwrap();
        });
        let mut echoed = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(60), reader.read_exact(&mut echoed))
            .await
            .unwrap_or_else(|_| panic!("{mode} extra={extra:?} echo timed out"))
            .unwrap_or_else(|e| panic!("{mode} extra={extra:?} echo read failed: {e}"));
        assert_eq!(echoed, payload, "{mode} extra={extra:?}");
        write_task.await.unwrap();
        // Reassemble to drop both halves (session teardown).
        drop(reader);
    }
}

#[test]
fn short_session_id_rejected_without_table() {
    let options = XhttpOptions::default();
    assert!(options.validate_session_id("a").is_err());
    assert!(options.validate_session_id("0123456789abcde").is_err());
    assert!(options.validate_session_id("0123456789abcdef").is_ok());
    assert!(
        options
            .validate_session_id("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
            .is_ok()
    );
}

#[test]
fn placed_data_gap_or_duplicate_is_an_error() {
    let options = XhttpOptions {
        uplink_data_placement: Placement::Header,
        ..Default::default()
    };
    let request = |headers: Vec<(String, String)>| ParsedRequest {
        method: "POST".to_string(),
        path: "/xhttp".to_string(),
        query: Vec::new(),
        headers,
    };
    // Piece 1 without piece 0: truncated, not a shorter packet.
    let gap = request(vec![("x_data-1".to_string(), "aGVsbG8".to_string())]);
    assert!(decode_placed_data(&gap, &options).is_err());
    // Duplicate piece index is ambiguous.
    let duplicate = request(vec![
        ("x_data-0".to_string(), "aGVs".to_string()),
        ("X_Data-0".to_string(), "bG8".to_string()),
    ]);
    assert!(decode_placed_data(&duplicate, &options).is_err());
    // Contiguous pieces decode.
    let ok = request(vec![
        ("x_data-0".to_string(), "aGVs".to_string()),
        ("x_data-1".to_string(), "bG8".to_string()),
    ]);
    assert_eq!(decode_placed_data(&ok, &options).unwrap(), b"hello");
}

/// A packet whose body is not fully consumed (here: declared
/// length over scMaxEachPostBytes) must close the keep-alive
/// connection instead of letting the leftover body be parsed as
/// the next request head.
#[tokio::test]
async fn packet_body_error_closes_keep_alive_connection() {
    let transport = VlessTransportConfig::xhttp(
        Some("/xhttp".to_string()),
        Some("example.com".to_string()),
        vec![],
        Some("packet-up".to_string()),
    )
    .unwrap()
    .for_server();
    let port = spawn_echo_server(transport).await;
    let session = "dddddddd-eeee-4fff-8aaa-bbbbbbbbbbbb";
    let mut download = raw_request(
        port,
        format!(
            "GET /xhttp/{session} HTTP/1.1\r\nHost: example.com\r\n{}Connection: close\r\n\r\n",
            padding_header()
        ),
    )
    .await;
    assert!(read_head(&mut download).await.contains("200"));
    // Oversized declared body on a keep-alive connection, with a
    // second pipelined request behind it.
    let mut packet = raw_request(
        port,
        format!(
            "POST /xhttp/{session}/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2000000\r\n{}\r\n",
            padding_header()
        ),
    )
    .await;
    // audit31 M31-X5: the rejection first drains the
    // declared body (bounded 8MiB/5s) so the 400 is not
    // RST-swallowed; send it, as a real client mid-write
    // would, instead of racing the drain timeout against
    // the response-head timeout.
    packet.write_all(&vec![b'x'; 2_000_000]).await.unwrap();
    assert!(read_head(&mut packet).await.contains("400"));
    // Connection must be closed now: no second response, EOF.
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), packet.read(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0, "connection must close after unconsumed body");
}

/// Download leg death frees the slot: a replacement download leg
/// can attach and receives subsequent echo data.
#[tokio::test]
async fn download_leg_can_reattach_after_death() {
    let transport = VlessTransportConfig::xhttp(
        Some("/xhttp".to_string()),
        Some("example.com".to_string()),
        vec![],
        Some("packet-up".to_string()),
    )
    .unwrap()
    .for_server();
    let port = spawn_echo_server(transport).await;
    let session = "eeeeeeee-ffff-4aaa-8bbb-cccccccccccc";
    let download_request = format!(
        "GET /xhttp/{session} HTTP/1.1\r\nHost: example.com\r\n{}Connection: close\r\n\r\n",
        padding_header()
    );
    let mut download = raw_request(port, download_request.clone()).await;
    assert!(read_head(&mut download).await.contains("200"));
    drop(download);
    // Give the server a moment to observe the leg death.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut download = raw_request(port, download_request).await;
    assert!(read_head(&mut download).await.contains("200"));
    let mut packet = raw_request(
        port,
        format!(
            "POST /xhttp/{session}/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n{}Connection: close\r\n\r\nhello",
            padding_header()
        ),
    )
    .await;
    assert!(read_head(&mut packet).await.contains("200"));
    let mut download = ChunkReader::new(download);
    let echoed = tokio::time::timeout(Duration::from_secs(5), read_chunk(&mut download))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echoed, b"hello");
}

#[test]
fn percent_decode_path_keeps_plus_and_encoded_slash() {
    // Path semantics: '+' is literal, %2F must not become a
    // segment separator.
    assert_eq!(percent_decode_path("/a+b/c%2Fd"), "/a+b/c%2Fd");
    assert_eq!(percent_decode_path("/a%20b"), "/a b");
    // Query semantics unchanged: '+' is a space, %2F decodes.
    assert_eq!(percent_decode("a+b%2Fc"), "a b/c");
}

#[test]
fn normalize_host_ipv6_forms_do_not_false_match() {
    assert_eq!(normalize_host("[::1]:443"), "::1");
    assert_eq!(normalize_host("[2001:DB8::1]"), "2001:db8::1");
    assert_eq!(normalize_host("::1"), "::1");
    assert_ne!(normalize_host("::1"), normalize_host("::2"));
    assert_ne!(normalize_host("[::1]evil"), normalize_host("::1"));
    assert_eq!(normalize_host("Example.COM.:8443"), "example.com");
    assert_eq!(normalize_host("example.com"), "example.com");
}

#[test]
fn range_u32_rejects_lo_above_hi() {
    let value = serde_json::json!("80-20");
    assert!(range_u32(&value, "scStreamUpServerSecs", 86400).is_err());
    let value = serde_json::json!("20-80");
    assert_eq!(
        range_u32(&value, "scStreamUpServerSecs", 86400).unwrap(),
        (20, 80)
    );
}

#[tokio::test]
async fn audit29_in_order_packet_exempt_from_full_buffer() {
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a29-inorder", &options, peer("192.0.2.1"))
        .unwrap();
    // Fill the buffered-post limit with later seqs.
    for seq in 1..=30u64 {
        accept_packet(&session, seq, vec![b'x'; 8]).await.unwrap();
    }
    // The in-order seq 0 must still be accepted, not deadlock
    // behind the full buffer (audit29 M05).
    tokio::time::timeout(
        Duration::from_secs(2),
        accept_packet(&session, 0, vec![b'y'; 8]),
    )
    .await
    .expect("in-order packet must not wait")
    .unwrap();
    session.close();
}

#[tokio::test]
async fn audit31_waiter_duplicate_waits_and_close_releases() {
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a29-waiter", &options, peer("192.0.2.1"))
        .unwrap();
    for seq in 1..=30u64 {
        accept_packet(&session, seq, vec![b'x'; 8]).await.unwrap();
    }
    // seq 31 exceeds the gap limit: it waits (accounted).
    let waiter_session = session.clone();
    let waiter =
        tokio::spawn(async move { accept_packet(&waiter_session, 31, vec![b'z'; 8]).await });
    for _ in 0..40 {
        if session.state.lock().unwrap().waiting.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    {
        let state = session.state.lock().unwrap();
        assert_eq!(state.waiting.len(), 1, "waiter registered");
        assert_eq!(state.waiting_bytes, 8);
    }
    // audit31 L31-3-1: a duplicate of the waiting seq no
    // longer acks immediately against the first copy (that
    // ack lost both bodies if the first copy was then
    // cancelled); it waits for the original's outcome.
    let duplicate_session = session.clone();
    let mut duplicate =
        tokio::spawn(async move { accept_packet(&duplicate_session, 31, vec![b'z'; 8]).await });
    for _ in 0..40 {
        if session.state.lock().unwrap().duplicate_waiting == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(session.state.lock().unwrap().duplicate_waiting, 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut duplicate)
            .await
            .is_err(),
        "duplicate waiter must not ack before the original resolves"
    );
    session.close();
    let result = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("waiter must wake on close")
        .unwrap();
    assert!(result.is_err());
    let duplicate_result = tokio::time::timeout(Duration::from_secs(2), duplicate)
        .await
        .expect("duplicate waiter must wake on close")
        .unwrap();
    assert!(duplicate_result.is_err());
    let state = session.state.lock().unwrap();
    assert!(state.waiting.is_empty());
    assert_eq!(state.waiting_bytes, 0);
    assert_eq!(state.duplicate_waiting, 0);
    assert_eq!(state.duplicate_waiting_bytes, 0);
}

#[tokio::test]
async fn audit29_http_head_terminator_split_across_reads() {
    let (mut client, mut server) = tokio::io::duplex(64);
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        for part in [&b"GET / HTTP/1.1\r"[..], b"\nHost: x\r", b"\n\r", b"\nBODY"] {
            client.write_all(part).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    let (head, leftover) =
        tokio::time::timeout(Duration::from_secs(2), read_http_head(&mut server))
            .await
            .expect("head read must finish")
            .unwrap();
    assert!(head.contains("GET / HTTP/1.1"));
    assert_eq!(leftover, b"BODY");
}

#[tokio::test]
async fn audit30_waiter_cancel_releases_registry() {
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a30-waiter-cancel", &options, peer("192.0.2.2"))
        .unwrap();
    for seq in 1..=30u64 {
        accept_packet(&session, seq, vec![b'x'; 8]).await.unwrap();
    }
    let waiter_session = session.clone();
    let waiter =
        tokio::spawn(async move { accept_packet(&waiter_session, 31, vec![b'z'; 8]).await });
    for _ in 0..40 {
        if session.state.lock().unwrap().waiting.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(session.state.lock().unwrap().waiting.len(), 1);
    // Leg-task cancellation (h2 teardown) must not leak the
    // registry entry (audit30 M30-3-1).
    waiter.abort();
    let _ = waiter.await;
    {
        let state = session.state.lock().unwrap();
        assert!(state.waiting.is_empty(), "cancelled waiter leaked");
        assert_eq!(state.waiting_bytes, 0);
    }
    // A retry of the same seq registers as a fresh waiter
    // instead of acking against the vanished body.
    let waiter_session = session.clone();
    let retry =
        tokio::spawn(async move { accept_packet(&waiter_session, 31, vec![b'z'; 8]).await });
    for _ in 0..40 {
        if session.state.lock().unwrap().waiting.len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        session.state.lock().unwrap().waiting.len(),
        1,
        "retry must re-register as waiter"
    );
    session.close();
    let _ = tokio::time::timeout(Duration::from_secs(2), retry).await;
}

// ---------------------------------------------------------------------------
// audit31 XHTTP fixes (M31-X1..X5, L31-3-1..3-5, a6 L-2)
// ---------------------------------------------------------------------------

fn budget_bytes_for(ip: &str) -> usize {
    let bucket = ip_bucket(ip.parse().unwrap());
    global_preauth_budget()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .1
        .get(&bucket)
        .copied()
        .unwrap_or(0)
}

async fn wait_for(what: &str, condition: impl Fn() -> bool) {
    for _ in 0..60 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

fn packet_request(headers: Vec<(String, String)>) -> ParsedRequest {
    ParsedRequest {
        method: "POST".to_string(),
        path: "/xhttp/session/0".to_string(),
        query: Vec::new(),
        headers,
    }
}

#[test]
fn audit31_preauth_threshold_exceeds_max_handshake() {
    // M31-X1: worst-case pre-auth consumption (IV + 8
    // relays/hashes + sealed lengths + over-long PFS
    // segment + maximum client padding + one maximum
    // record carrying the VLESS header) plus a full
    // session pipe delivered-but-unconsumed must stay
    // below the threshold, so handshake material alone
    // cannot exit pre-auth accounting.
    let max_preauth_delivered: u64 =
        8944 + 18 + 65535 + 18 + 65535 + 16640 + SESSION_PIPE_CAPACITY as u64;
    assert!(
        PREAUTH_DELIVERED_BYTES > max_preauth_delivered,
        "threshold {PREAUTH_DELIVERED_BYTES} must exceed {max_preauth_delivered}"
    );
}

#[tokio::test]
async fn audit31_stock_reservation_releases_on_threshold_and_age() {
    // M31-X4: stock reservations release when the window
    // passes, driven by the timer call sites
    // (release_expired_preauth_at is what the reaper/pump
    // invoke), not only on new posts.
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a31-stock", &options, peer("198.51.100.31"))
        .unwrap();
    let stock = |session: &Arc<Session>| {
        let reservation = options
            .sessions
            .try_reserve_preauth_partial(session, 1000)
            .unwrap();
        let mut state = session.state.lock().unwrap();
        stock_reservation(&mut state, reservation);
        state.preauth_buffered_bytes = 1000;
        state.preauth_buffered_seqs.insert(9);
    };
    stock(&session);
    assert_eq!(budget_bytes_for("198.51.100.31"), 1000);
    // Below threshold and inside the window: no release.
    session.state.lock().unwrap().delivered_bytes = PREAUTH_DELIVERED_BYTES - 1;
    release_expired_preauth_at(&session, session.created + Duration::from_secs(179));
    assert_eq!(budget_bytes_for("198.51.100.31"), 1000);
    // Age past the window releases even with no new post.
    release_expired_preauth_at(&session, session.created + Duration::from_secs(181));
    assert_eq!(budget_bytes_for("198.51.100.31"), 0);
    assert_eq!(session.state.lock().unwrap().preauth_buffered_bytes, 0);
    // Delivered past the threshold releases too.
    session.state.lock().unwrap().delivered_bytes = PREAUTH_DELIVERED_BYTES;
    stock(&session);
    release_expired_preauth(&session);
    assert_eq!(budget_bytes_for("198.51.100.31"), 0);
    session.close();
}

#[tokio::test]
async fn audit31_body_charge_only_preauth_gap() {
    // M31-X2: in-order, duplicate, waiting-duplicate and
    // post-auth bodies are exempt; pre-auth gap bodies
    // charge.
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a31-chargeable", &options, peer("198.51.100.32"))
        .unwrap();
    assert!(!body_chargeable(&session, 0), "in-order exempt");
    assert!(body_chargeable(&session, 5), "pre-auth gap charges");
    accept_packet(&session, 5, vec![b'x'; 8]).await.unwrap();
    assert!(!body_chargeable(&session, 5), "buffered duplicate exempt");
    assert!(body_chargeable(&session, 6));
    session.state.lock().unwrap().waiting.insert(7, 8);
    assert!(!body_chargeable(&session, 7), "waiting duplicate exempt");
    session.state.lock().unwrap().waiting.remove(&7);
    // Exempt charge takes no reservation and no budget.
    let before = budget_bytes_for("198.51.100.32");
    let mut exempt = BodyCharge::new(&session, 0);
    exempt.add(1024 * 1024, true).unwrap();
    assert!(exempt.finish().is_none());
    assert_eq!(budget_bytes_for("198.51.100.32"), before);
    // Gap charge reserves, and dropping releases.
    let mut gap = BodyCharge::new(&session, 6);
    gap.add(100_000, true).unwrap();
    let reservation = gap.finish().expect("gap reservation");
    assert_eq!(reservation.bytes(), 100_000);
    assert_eq!(budget_bytes_for("198.51.100.32"), before + 100_000);
    drop(reservation);
    assert_eq!(budget_bytes_for("198.51.100.32"), before);
    // Post-auth (delivered past threshold) gap is exempt.
    session.state.lock().unwrap().delivered_bytes = PREAUTH_DELIVERED_BYTES;
    assert!(!body_chargeable(&session, 6), "post-auth exempt");
    session.close();
}

#[tokio::test]
async fn audit31_partial_reserve_not_all_or_nothing() {
    // L31-3-2: a large post no longer needs the per-IP
    // pool completely empty; it charges what is available
    // down to half the wanted charge, and 429s below that.
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a31-partial", &options, peer("198.51.100.33"))
        .unwrap();
    let held = options
        .sessions
        .try_reserve_preauth_partial(&session, 7 * 1024 * 1024)
        .unwrap();
    // 1MiB remains: a 2MiB want charges the available half.
    let partial = options
        .sessions
        .try_reserve_preauth_partial(&session, 2 * 1024 * 1024)
        .expect("half-available charge must succeed");
    assert_eq!(partial.bytes(), 1024 * 1024);
    // Pool now full: nothing available, rejection.
    assert!(
        options
            .sessions
            .try_reserve_preauth_partial(&session, 100)
            .is_none()
    );
    drop(partial);
    drop(held);
    // audit32 L32-3-1: the half floor applies to the
    // actual length. A 16MiB want charges exactly the
    // 8MiB per-IP pool (half) when empty, and fails when
    // even one byte is already reserved (available is
    // below half); a 64MiB want can never half-cover
    // from the per-IP pool and is rejected instead of
    // holding ~60MiB unaccounted.
    let large = options
        .sessions
        .try_reserve_preauth_partial(&session, 16 * 1024 * 1024)
        .expect("16MiB want half-covers from an empty pool");
    assert_eq!(large.bytes(), MAX_PREAUTH_BUFFERED_BYTES_PER_IP);
    drop(large);
    let byte = options
        .sessions
        .try_reserve_preauth_partial(&session, 1)
        .unwrap();
    assert!(
        options
            .sessions
            .try_reserve_preauth_partial(&session, 16 * 1024 * 1024)
            .is_none(),
        "below half of actual length must reject"
    );
    drop(byte);
    assert!(
        options
            .sessions
            .try_reserve_preauth_partial(&session, 64 * 1024 * 1024)
            .is_none(),
        "64MiB pre-auth gap want cannot half-cover"
    );
    assert_eq!(budget_bytes_for("198.51.100.33"), 0);
    session.close();
}

#[tokio::test]
async fn audit31_micro_chunk_batching_and_bucket_merge() {
    // L31-3-4: sub-batch charges accumulate instead of a
    // reservation (and global lock) per micro chunk.
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a31-micro", &options, peer("198.51.100.34"))
        .unwrap();
    let mut charge = BodyCharge::new(&session, 3);
    for _ in 0..1000 {
        charge.add(1, false).unwrap();
    }
    assert_eq!(
        budget_bytes_for("198.51.100.34"),
        0,
        "below batch: no charge yet"
    );
    charge.add(BODY_CHARGE_BATCH, false).unwrap();
    let reservation = charge.finish().expect("batched reservation");
    assert_eq!(reservation.bytes(), 1000 + BODY_CHARGE_BATCH);
    assert_eq!(reservation.parts.len(), 1, "parts coalesce by bucket");
    drop(reservation);
    session.close();

    // L31-3-5: merging reservations from different buckets
    // (global-only before owner adoption, IP bucket after)
    // keeps both parts instead of releasing the total
    // against the first bucket.
    let (session, _handler) = options
        .sessions
        .get_or_create("a31-buckets", &options, None)
        .unwrap();
    let mut merged = options
        .sessions
        .try_reserve_preauth_partial(&session, 100)
        .unwrap();
    *session.owner.lock().unwrap() = Some("198.51.100.35".parse().unwrap());
    let adopted = options
        .sessions
        .try_reserve_preauth_partial(&session, 50)
        .unwrap();
    merged.merge(adopted);
    assert_eq!(merged.bytes(), 150);
    assert_eq!(merged.parts.len(), 2, "buckets kept separate");
    assert_eq!(budget_bytes_for("198.51.100.35"), 50);
    drop(merged);
    assert_eq!(budget_bytes_for("198.51.100.35"), 0);
    session.close();
}

#[tokio::test]
async fn audit31_chunked_declared_charge_and_close_interrupt() {
    // M31-X3: the declared chunk size is charged before
    // the payload arrives, and session close interrupts
    // the incomplete chunk read.
    use tokio::io::AsyncWriteExt as _;
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a31-chunked", &options, peer("198.51.100.36"))
        .unwrap();
    let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);
    // 1MiB chunk declared, only 100 payload bytes sent.
    writer.write_all(b"100000\r\n").await.unwrap();
    writer.write_all(&[b'x'; 100]).await.unwrap();
    writer.flush().await.unwrap();
    let read_session = session.clone();
    let read = tokio::spawn(async move {
        let request = packet_request(vec![(
            "transfer-encoding".to_string(),
            "chunked".to_string(),
        )]);
        read_body_bytes(&mut reader, &request, 2 * 1024 * 1024, &read_session, 4).await
    });
    wait_for("declared chunk charged", || {
        budget_bytes_for("198.51.100.36") >= 1024 * 1024
    })
    .await;
    // Close interrupts the incomplete chunk instead of
    // waiting for the payload/deadline.
    session.close();
    let result = tokio::time::timeout(Duration::from_secs(2), read)
        .await
        .expect("close must interrupt chunk read")
        .unwrap();
    assert!(result.is_err());
    assert_eq!(budget_bytes_for("198.51.100.36"), 0, "charge released");
    drop(writer);
}

#[tokio::test]
async fn audit31_reject_drains_declared_body() {
    // M31-X5: a body-stage 429 drains the declared body
    // before returning, so writing the rejection and
    // closing cannot RST-swallow it.
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a31-drain", &options, peer("198.51.100.37"))
        .unwrap();
    // Leave only 256KiB in the per-IP pool: a 1MiB gap
    // post cannot charge half and is 429-rejected.
    let held = options
        .sessions
        .try_reserve_preauth_partial(&session, MAX_PREAUTH_BUFFERED_BYTES_PER_IP - 256 * 1024)
        .unwrap();
    let mut body = vec![b'x'; 1024 * 1024];
    body.extend_from_slice(b"NEXT");
    let mut reader = std::io::Cursor::new(body);
    let request = packet_request(vec![(
        "content-length".to_string(),
        (1024 * 1024).to_string(),
    )]);
    let error = read_body_bytes(&mut reader, &request, 2 * 1024 * 1024, &session, 4)
        .await
        .expect_err("budget-full gap post must reject");
    assert_eq!(reject_status(&error), 429);
    assert_eq!(
        reader.position(),
        1024 * 1024,
        "declared body drained before rejection"
    );
    // Chunked form drains chunk + terminal chunk too.
    let mut wire = Vec::new();
    wire.extend_from_slice(b"100000\r\n");
    wire.extend_from_slice(&[b'y'; 1024 * 1024]);
    wire.extend_from_slice(b"\r\n0\r\n\r\nNEXT");
    let mut reader = std::io::Cursor::new(wire);
    let request = packet_request(vec![(
        "transfer-encoding".to_string(),
        "chunked".to_string(),
    )]);
    let error = read_body_bytes(&mut reader, &request, 2 * 1024 * 1024, &session, 4)
        .await
        .expect_err("budget-full chunked gap post must reject");
    assert_eq!(reject_status(&error), 429);
    assert!(
        reader.position() >= (1024 * 1024 + 16) as u64,
        "chunked body drained before rejection"
    );
    drop(held);
    session.close();
}

#[tokio::test]
async fn audit31_in_order_and_post_auth_not_blocked_by_full_pool() {
    // M31-X2: with the per-IP pool nearly full of gap
    // reservations, the in-order post still reads and
    // accepts (no seq-0 deadlock), and post-auth gap posts
    // are exempt too.
    let options = options_with_limits(small_limits());
    let (session, handler) = options
        .sessions
        .get_or_create("a31-inorder-pool", &options, peer("198.51.100.38"))
        .unwrap();
    let held = options
        .sessions
        .try_reserve_preauth_partial(&session, MAX_PREAUTH_BUFFERED_BYTES_PER_IP - 256 * 1024)
        .unwrap();
    let request = packet_request(vec![(
        "content-length".to_string(),
        (1024 * 1024).to_string(),
    )]);
    // Gap post: rejected 429 (pool cannot charge half).
    let mut reader = std::io::Cursor::new(vec![b'x'; 1024 * 1024]);
    let error = read_body_bytes(&mut reader, &request, 2 * 1024 * 1024, &session, 5)
        .await
        .expect_err("gap post over full pool must 429");
    assert_eq!(reject_status(&error), 429);
    // In-order seq 0: exempt read, exempt accept.
    let mut reader = std::io::Cursor::new(vec![b'y'; 1024 * 1024]);
    let (data, reservation) = read_body_bytes(&mut reader, &request, 2 * 1024 * 1024, &session, 0)
        .await
        .expect("in-order post must not be budget-rejected");
    assert!(reservation.is_none());
    tokio::time::timeout(
        Duration::from_secs(2),
        accept_packet_reserved(&session, 0, data, reservation),
    )
    .await
    .expect("in-order accept must not wait")
    .unwrap();
    // Post-auth gap post: exempt.
    session.state.lock().unwrap().delivered_bytes = PREAUTH_DELIVERED_BYTES;
    let mut reader = std::io::Cursor::new(vec![b'z'; 1024 * 1024]);
    let (data, reservation) = read_body_bytes(&mut reader, &request, 2 * 1024 * 1024, &session, 5)
        .await
        .expect("post-auth gap post must not be budget-rejected");
    assert!(reservation.is_none());
    accept_packet_reserved(&session, 5, data, reservation)
        .await
        .unwrap();
    drop(held);
    session.close();
    drop(handler);
}

#[tokio::test]
async fn audit31_duplicate_waiter_takes_over_on_cancel() {
    // L31-3-1: if the original waiter is cancelled, the
    // duplicate's held body takes over instead of the seq
    // being lost.
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a31-takeover", &options, peer("198.51.100.39"))
        .unwrap();
    for seq in 1..=30u64 {
        accept_packet(&session, seq, vec![b'x'; 8]).await.unwrap();
    }
    let waiter_session = session.clone();
    let waiter =
        tokio::spawn(async move { accept_packet(&waiter_session, 31, vec![b'z'; 8]).await });
    wait_for("waiter registered", || {
        session.state.lock().unwrap().waiting.len() == 1
    })
    .await;
    let duplicate_session = session.clone();
    let duplicate =
        tokio::spawn(async move { accept_packet(&duplicate_session, 31, vec![b'z'; 8]).await });
    wait_for("duplicate waiting", || {
        session.state.lock().unwrap().duplicate_waiting == 1
    })
    .await;
    // Original leg dies: duplicate takes over as waiter.
    waiter.abort();
    let _ = waiter.await;
    wait_for("duplicate takeover", || {
        let state = session.state.lock().unwrap();
        state.duplicate_waiting == 0 && state.waiting.len() == 1
    })
    .await;
    // Fill the gap: pump drains 0..=30, seq 31 accepts.
    accept_packet(&session, 0, vec![b'y'; 8]).await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), duplicate)
        .await
        .expect("takeover post must accept")
        .unwrap();
    result.unwrap();
    session.close();
}

#[tokio::test]
async fn audit31_waiter_hold_expiry_is_429_not_close() {
    // L31-3-3: waiter hold expiry rejects this post with
    // a retryable 429 and leaves the session alive.
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a31-waiter-expiry", &options, peer("198.51.100.40"))
        .unwrap();
    for seq in 1..=30u64 {
        accept_packet(&session, seq, vec![b'x'; 8]).await.unwrap();
    }
    let mut waiter_reservation = None;
    let mut waiting_guard = None;
    let mut duplicate_guard = None;
    let mut pre_reserved = None;
    let error = accept_packet_inner(
        &session,
        31,
        vec![b'z'; 8],
        tokio::time::Instant::now() + Duration::from_millis(200),
        &mut waiter_reservation,
        &mut waiting_guard,
        &mut duplicate_guard,
        &mut pre_reserved,
    )
    .await
    .expect_err("waiter hold must expire");
    assert_eq!(reject_status(&error), 429);
    assert!(!session.is_closed(), "expiry must not close the session");
    drop(waiting_guard);
    drop(waiter_reservation);
    assert!(session.state.lock().unwrap().waiting.is_empty());
    session.close();
}

#[tokio::test]
async fn audit31_post_auth_waiter_does_not_charge() {
    // M31-X2: a post-auth backpressure waiter is bounded
    // by per-session caps only; it does not charge (or get
    // rejected by) the pre-auth pool.
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a31-postauth-waiter", &options, peer("198.51.100.41"))
        .unwrap();
    for seq in 1..=30u64 {
        accept_packet(&session, seq, vec![b'x'; 8]).await.unwrap();
    }
    session.state.lock().unwrap().delivered_bytes = PREAUTH_DELIVERED_BYTES;
    release_expired_preauth(&session);
    let before = budget_bytes_for("198.51.100.41");
    let waiter_session = session.clone();
    let waiter =
        tokio::spawn(async move { accept_packet(&waiter_session, 31, vec![b'z'; 8]).await });
    wait_for("waiter registered", || {
        session.state.lock().unwrap().waiting.len() == 1
    })
    .await;
    assert_eq!(
        budget_bytes_for("198.51.100.41"),
        before,
        "post-auth waiter must not charge the pre-auth pool"
    );
    session.close();
    let _ = tokio::time::timeout(Duration::from_secs(2), waiter).await;
}

#[test]
fn audit31_body_deadline_scales_with_actual_bytes() {
    // M31-X3/L31-3-5: deadline follows bytes actually
    // declared/read, not the configured cap, and never
    // shrinks.
    let mut deadline = BodyDeadline::new();
    assert_eq!(
        deadline.deadline().duration_since(deadline.start),
        BODY_IDLE_TIMEOUT
    );
    deadline.note(1024 * 1024);
    assert_eq!(
        deadline.deadline().duration_since(deadline.start),
        BODY_IDLE_TIMEOUT + Duration::from_secs(60)
    );
    deadline.note(64 * 1024 * 1024);
    assert_eq!(
        deadline.deadline().duration_since(deadline.start),
        BODY_IDLE_TIMEOUT + Duration::from_secs(480),
        "extra capped"
    );
    deadline.note(1);
    assert_eq!(
        deadline.deadline().duration_since(deadline.start),
        BODY_IDLE_TIMEOUT + Duration::from_secs(480),
        "deadline never shrinks"
    );
}

#[test]
fn audit31_client_retry_classification_and_jitter() {
    // M31-X5/L31-3-3: reset/EOF after writing is retryable
    // (ack may have been lost), other errors are fatal,
    // and backoff is jittered within [base/2, base].
    let reset = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
        .context("write XHTTP packet-up body");
    assert!(post_reset_retryable(&reset));
    let eof = anyhow::anyhow!("read XHTTP HTTP head: unexpected EOF");
    assert!(post_reset_retryable(&eof));
    let denied = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        .context("dial XHTTP packet-up leg");
    assert!(!post_reset_retryable(&denied));
    for _ in 0..100 {
        let delay = jittered_backoff(Duration::from_secs(2));
        assert!(delay >= Duration::from_secs(1) && delay <= Duration::from_secs(2));
    }
}

// ---------------------------------------------------------------------------
// audit32 fixes-B: placed framing, exempt-reader caps,
// partial-accounting top-up, classification flips, tombstone
// ---------------------------------------------------------------------------

#[test]
fn audit32_framing_validation_matrix() {
    // M32-3-1: duplicate/illegal CL and any TE that is
    // not exactly `chunked` are loud rejects, including
    // repeated TE headers (first-header-only reading was
    // the smuggling shape).
    let req = |headers: Vec<(&str, &str)>| {
        packet_request(
            headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    };
    for headers in [
        vec![("content-length", "5"), ("content-length", "5")],
        vec![("content-length", "5"), ("content-length", "6")],
        vec![("content-length", "5, 5")],
        vec![("content-length", "abc")],
        vec![("content-length", "-1")],
        vec![("transfer-encoding", "gzip")],
        vec![("transfer-encoding", "gzip, chunked")],
        vec![("transfer-encoding", "chunked, gzip")],
        vec![
            ("transfer-encoding", "chunked"),
            ("transfer-encoding", "chunked"),
        ],
        vec![
            ("transfer-encoding", "gzip"),
            ("transfer-encoding", "chunked"),
        ],
        vec![
            ("transfer-encoding", "chunked"),
            ("transfer-encoding", "gzip"),
        ],
        vec![("transfer-encoding", "")],
        vec![("transfer-encoding", "chunked"), ("content-length", "5")],
    ] {
        assert!(
            validate_framing(&req(headers.clone())).is_err(),
            "must reject {headers:?}"
        );
    }
    for headers in [
        vec![],
        vec![("content-length", "0")],
        vec![("content-length", "5")],
        vec![("transfer-encoding", "chunked")],
        vec![("transfer-encoding", " Chunked ")],
    ] {
        assert!(
            validate_framing(&req(headers.clone())).is_ok(),
            "must accept {headers:?}"
        );
    }
}

#[tokio::test]
async fn audit32_placed_bad_framing_rejects_and_closes() {
    // M32-3-1: placed-data posts with bad framing get a
    // 400 and body_consumed=false (connection closes),
    // never an ack past an unread body.
    use tokio::io::AsyncWriteExt as _;
    let options = Arc::new(XhttpOptions {
        uplink_data_placement: Placement::Header,
        sessions: Arc::new(SessionTable::with_limits(small_limits())),
        ..Default::default()
    });
    let (session, _handler) = options
        .sessions
        .get_or_create("a32-placed", &options, peer("198.51.100.50"))
        .unwrap();
    let placed = |extra: Vec<(&str, &str)>| {
        let mut headers = vec![("x_data-0".to_string(), "aGVsbG8".to_string())];
        headers.extend(
            extra
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string())),
        );
        packet_request(headers)
    };
    for (headers, body) in [
        (
            vec![("content-length", "5"), ("content-length", "6")],
            &b"hello"[..],
        ),
        (vec![("content-length", "bogus")], &b"hello"[..]),
        (vec![("transfer-encoding", "gzip")], &b"hello"[..]),
        // Legal framing but an actual declared body on a
        // placed post: drained, rejected, closed.
        (vec![("content-length", "5")], &b"hello"[..]),
    ] {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        client.write_all(body).await.unwrap();
        let keep_alive = http1_packet(&mut server, &placed(headers), &options, session.clone(), 0)
            .await
            .unwrap();
        assert!(!keep_alive, "bad/declared body must close the connection");
        let mut response = [0u8; 4096];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&response[..read]).contains("400"),
            "must answer 400"
        );
        assert!(
            session.state.lock().unwrap().buffered.is_empty(),
            "rejected placed post must not be accepted"
        );
    }
    // Legit placed post (CL 0, no body) acks and keeps
    // the connection alive.
    let (mut client, mut server) = tokio::io::duplex(64 * 1024);
    let keep_alive = http1_packet(
        &mut server,
        &placed(vec![("content-length", "0")]),
        &options,
        session.clone(),
        0,
    )
    .await
    .unwrap();
    assert!(keep_alive);
    let mut response = [0u8; 4096];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&response[..read]).contains("200"));
    session.close();
}

#[tokio::test]
async fn audit32_exempt_reader_same_seq_and_caps() {
    // M-1: only the first concurrent reader of a seq is
    // exempt; same-seq duplicates charge the budget.
    // The first in-order reader is never budget-blocked,
    // even with the pool full.
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a32-exempt", &options, peer("198.51.100.51"))
        .unwrap();
    let held = options
        .sessions
        .try_reserve_preauth_partial(&session, MAX_PREAUTH_BUFFERED_BYTES_PER_IP - 256 * 1024)
        .unwrap();
    let mut first = BodyCharge::new(&session, 0);
    first
        .add(1024 * 1024, true)
        .expect("first seq-0 reader exempt despite full pool");
    assert_eq!(
        budget_bytes_for("198.51.100.51"),
        MAX_PREAUTH_BUFFERED_BYTES_PER_IP - 256 * 1024,
        "exempt reader takes no budget"
    );
    let mut second = BodyCharge::new(&session, 0);
    let error = second
        .add(1024 * 1024, true)
        .expect_err("second same-seq reader charges and 429s on a full pool");
    assert_eq!(reject_status(&error), 429);
    drop(second);
    drop(held);
    // With pool room, the duplicate reader charges.
    let mut second = BodyCharge::new(&session, 0);
    second.add(1024 * 1024, true).unwrap();
    assert_eq!(budget_bytes_for("198.51.100.51"), 1024 * 1024);
    // First reader finishing frees the exempt slot.
    drop(first);
    let mut third = BodyCharge::new(&session, 0);
    third.add(1024 * 1024, true).unwrap();
    assert_eq!(
        budget_bytes_for("198.51.100.51"),
        1024 * 1024,
        "third reader exempt after first finished"
    );
    drop(second);
    drop(third);
    assert_eq!(budget_bytes_for("198.51.100.51"), 0);
    assert_eq!(session.state.lock().unwrap().exempt_reader_legs, 0);
    session.close();
}

#[tokio::test]
async fn audit32_exempt_reader_leg_and_byte_caps() {
    // M-1: distinct duplicate seqs are bounded by the
    // per-session exempt leg/byte caps; excess readers
    // charge. The in-order reader bypasses both caps.
    let options = Arc::new(XhttpOptions {
        max_buffered_posts: 128,
        sessions: Arc::new(SessionTable::with_limits(small_limits())),
        ..Default::default()
    });
    let (session, _handler) = options
        .sessions
        .get_or_create("a32-exempt-caps", &options, peer("198.51.100.52"))
        .unwrap();
    for seq in 1..=40u64 {
        accept_packet(&session, seq, vec![b'x'; 8]).await.unwrap();
    }
    // Stock reservations for the 40 buffered gap posts.
    let baseline = budget_bytes_for("198.51.100.52");
    assert_eq!(baseline, 40 * 8);
    // Byte cap: 16 x 1MiB duplicate readers exempt, the
    // 17th charges.
    let mut readers = Vec::new();
    for seq in 1..=16u64 {
        let mut charge = BodyCharge::new(&session, seq);
        charge.add(1024 * 1024, true).unwrap();
        readers.push(charge);
    }
    assert_eq!(
        budget_bytes_for("198.51.100.52"),
        baseline,
        "16MiB exempt, no charge"
    );
    let mut excess = BodyCharge::new(&session, 17);
    excess.add(1024 * 1024, true).unwrap();
    assert_eq!(
        budget_bytes_for("198.51.100.52"),
        baseline + 1024 * 1024,
        "reader past the byte cap charges"
    );
    // In-order seq 0 bypasses the full byte cap.
    let mut in_order = BodyCharge::new(&session, 0);
    in_order.add(1024 * 1024, true).unwrap();
    assert_eq!(
        budget_bytes_for("198.51.100.52"),
        baseline + 1024 * 1024,
        "in-order reader exempt despite full caps"
    );
    drop(excess);
    drop(in_order);
    drop(readers);
    assert_eq!(budget_bytes_for("198.51.100.52"), baseline);
    // Leg cap: 32 small duplicate readers exempt, 33rd
    // charges.
    let mut readers = Vec::new();
    for seq in 1..=32u64 {
        let mut charge = BodyCharge::new(&session, seq);
        charge.add(1024, true).unwrap();
        readers.push(charge);
    }
    assert_eq!(budget_bytes_for("198.51.100.52"), baseline);
    let mut excess = BodyCharge::new(&session, 33);
    excess.add(1024, true).unwrap();
    assert_eq!(
        budget_bytes_for("198.51.100.52"),
        baseline + 1024,
        "reader past the leg cap charges"
    );
    drop(excess);
    drop(readers);
    assert_eq!(session.state.lock().unwrap().exempt_reader_legs, 0);
    assert_eq!(session.state.lock().unwrap().exempt_reader_bytes, 0);
    session.close();
}

#[tokio::test]
async fn audit32_classification_flips_both_ways() {
    // L32-3-2: duplicate-of-waiting exempt -> chargeable
    // when the waiter vanishes (catch-up charge), and
    // charged gap -> exempt releases the reservation at
    // recheck, not only at accept.
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a32-flip", &options, peer("198.51.100.53"))
        .unwrap();
    session.state.lock().unwrap().waiting.insert(7, 8);
    let mut duplicate = BodyCharge::new(&session, 7);
    duplicate.add(100_000, true).unwrap();
    assert_eq!(
        budget_bytes_for("198.51.100.53"),
        0,
        "waiting duplicate exempt"
    );
    session.state.lock().unwrap().waiting.remove(&7);
    duplicate.recheck().unwrap();
    assert_eq!(
        budget_bytes_for("198.51.100.53"),
        100_000,
        "flip to chargeable charges catch-up for bytes already seen"
    );
    drop(duplicate);
    assert_eq!(budget_bytes_for("198.51.100.53"), 0);

    let mut gap = BodyCharge::new(&session, 5);
    gap.add(100_000, true).unwrap();
    assert_eq!(budget_bytes_for("198.51.100.53"), 100_000);
    // Auth resolves mid-read: reservation releases.
    session.state.lock().unwrap().delivered_bytes = PREAUTH_DELIVERED_BYTES;
    gap.recheck().unwrap();
    assert_eq!(
        budget_bytes_for("198.51.100.53"),
        0,
        "flip to post-auth releases the pinned reservation"
    );
    assert!(gap.finish().is_none());
    session.close();
}

#[tokio::test]
async fn audit32_cl_read_rechecks_classification_mid_body() {
    // L32-3-2: a Content-Length gap post charges up
    // front, then releases mid-body once auth resolves,
    // instead of pinning the pool for the whole read.
    use tokio::io::AsyncWriteExt as _;
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a32-cl-recheck", &options, peer("198.51.100.54"))
        .unwrap();
    let (mut writer, mut reader) = tokio::io::duplex(256 * 1024);
    writer.write_all(&vec![b'x'; 50_000]).await.unwrap();
    writer.flush().await.unwrap();
    let read_session = session.clone();
    let read = tokio::spawn(async move {
        let request = packet_request(vec![("content-length".to_string(), "100000".to_string())]);
        read_body_bytes(&mut reader, &request, 2 * 1024 * 1024, &read_session, 4).await
    });
    wait_for("declared CL charged", || {
        budget_bytes_for("198.51.100.54") >= 100_000
    })
    .await;
    session.state.lock().unwrap().delivered_bytes = PREAUTH_DELIVERED_BYTES;
    writer.write_all(&vec![b'x'; 10_000]).await.unwrap();
    writer.flush().await.unwrap();
    wait_for("reservation released mid-body", || {
        budget_bytes_for("198.51.100.54") == 0
    })
    .await;
    writer.write_all(&vec![b'x'; 40_000]).await.unwrap();
    writer.flush().await.unwrap();
    let (data, reservation) = tokio::time::timeout(Duration::from_secs(2), read)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(data.len(), 100_000);
    assert!(reservation.is_none());
    session.close();
}

#[tokio::test]
async fn audit32_accept_tops_up_partial_reservation() {
    // L32-3-1 finish exemption: a body held with only a
    // partial charge (8KiB of 31KiB) is topped up to the
    // half floor at accept, or 429-rejected when the
    // pools cannot cover it -- never buffered/waited
    // under-accounted.
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a32-topup", &options, peer("198.51.100.55"))
        .unwrap();
    let data = vec![b'x'; 31 * 1024];
    // Pool nearly full: top-up cannot half-cover.
    let held = options
        .sessions
        .try_reserve_preauth_partial(&session, MAX_PREAUTH_BUFFERED_BYTES_PER_IP - 16 * 1024)
        .unwrap();
    let partial = options
        .sessions
        .try_reserve_preauth_partial(&session, 8 * 1024)
        .unwrap();
    let error = accept_packet_reserved(&session, 3, data.clone(), Some(partial))
        .await
        .expect_err("under-accounted body must not be held");
    assert_eq!(reject_status(&error), 429);
    assert!(session.state.lock().unwrap().buffered.is_empty());
    assert!(!session.is_closed());
    drop(held);
    // Pool free: top-up succeeds and the stock charge
    // half-covers the actual length.
    let partial = options
        .sessions
        .try_reserve_preauth_partial(&session, 8 * 1024)
        .unwrap();
    accept_packet_reserved(&session, 3, data, Some(partial))
        .await
        .unwrap();
    let state = session.state.lock().unwrap();
    assert!(state.buffered.contains_key(&3));
    assert!(
        state.preauth_reserved_bytes >= (31 * 1024usize).div_ceil(2),
        "stock charge {} must half-cover 31KiB",
        state.preauth_reserved_bytes
    );
    drop(state);
    session.close();
    assert_eq!(budget_bytes_for("198.51.100.55"), 0);
}

#[tokio::test]
async fn audit32_oversize_gap_waiter_rejected_until_exempt() {
    // L32-3-1: a 20MiB pre-auth gap post cannot wait
    // under-accounted (half = 10MiB > per-IP pool); it
    // 429s for retry instead of holding ~16MiB free.
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a32-oversize", &options, peer("198.51.100.56"))
        .unwrap();
    let error = accept_packet(&session, 5, vec![b'x'; 20 * 1024 * 1024])
        .await
        .expect_err("oversize pre-auth gap waiter must reject");
    assert_eq!(reject_status(&error), 429);
    assert!(session.state.lock().unwrap().waiting.is_empty());
    assert!(!session.is_closed(), "429 must not kill the session");
    session.close();
}

#[tokio::test]
async fn audit32_closed_session_id_tombstoned() {
    // L32-3-3: retries crossing a close get a loud 400
    // instead of resurrecting the id as a black-hole
    // session; a fresh id works, and the tombstone
    // expires.
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a32-tombstone", &options, peer("198.51.100.57"))
        .unwrap();
    session.close();
    let error = options
        .sessions
        .get_or_create("a32-tombstone", &options, peer("198.51.100.57"))
        .err()
        .expect("closed id must not resurrect");
    assert_eq!(reject_status(&error), 400);
    let (fresh, _handler) = options
        .sessions
        .get_or_create("a32-fresh", &options, peer("198.51.100.57"))
        .unwrap();
    fresh.close();
    // Expire the tombstone: the id may be reused.
    {
        let mut inner = options.sessions.inner.lock().unwrap();
        options.sessions.insert_tombstone_at_locked(
            &mut inner,
            "a32-tombstone",
            Some(ip_bucket("198.51.100.57".parse().unwrap())),
            Instant::now() - CLOSED_SESSION_TOMBSTONE_TTL - Duration::from_secs(1),
        );
    }
    let (reused, _handler) = options
        .sessions
        .get_or_create("a32-tombstone", &options, peer("198.51.100.57"))
        .expect("expired tombstone allows reuse");
    reused.close();
    // audit33 L33-3-1/L-2: churn cannot evict an
    // unexpired tombstone. Same-owner churn stops at
    // the per-IP bucket cap; the entries recorded
    // first (incl. the reused session's) survive.
    {
        let owner = Some(ip_bucket("198.51.100.57".parse().unwrap()));
        let mut inner = options.sessions.inner.lock().unwrap();
        for index in 0..(MAX_CLOSED_SESSION_TOMBSTONES + 5) {
            options
                .sessions
                .insert_tombstone_locked(&mut inner, &format!("churn-{index}"), owner);
        }
        assert!(inner.tombstones.len() <= MAX_CLOSED_SESSION_TOMBSTONES);
        assert!(
            inner.tombstone_buckets.get(&owner).copied().unwrap_or(0)
                <= MAX_CLOSED_SESSION_TOMBSTONES_PER_IP,
            "per-IP tombstone bucket capped"
        );
        assert!(
            inner.tombstones.contains_key("a32-tombstone"),
            "unexpired tombstone never evicted by churn"
        );
        assert!(
            inner.tombstones.contains_key("churn-0"),
            "oldest unexpired tombstone survives churn"
        );
    }
}

// ---------------------------------------------------------------------------
// audit33 fixes-B: strict head shape, exempt per-IP/global
// budget with seq-0 reserve, tombstone buckets/cap-full
// rejection, download/stream-up misshape leg rejection
// ---------------------------------------------------------------------------

#[test]
fn audit33_head_strict_shape_matrix() {
    // M33-3-1: wire shapes a strict front-end reads
    // differently must never be laundered into framing
    // headers by trimming.
    for head in [
        "GET /xhttp/session HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.0\r\nContent-Length: 5\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.1\r\nX-Test:\tvalue\r\nContent-Length: 005\r\n\r\n",
    ] {
        let request = parse_http1_head(head).expect("legal head must parse");
        validate_framing(&request).expect("legal framing must validate");
    }
    for head in [
        // Space before colon / obs-fold.
        "POST /xhttp/session/0 HTTP/1.1\r\nContent-Length : 5\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\n Transfer-Encoding: chunked\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.1\r\nHost: example.com\r\n\tTransfer-Encoding: chunked\r\n\r\n",
        // Bare LF / stray CR inside the head.
        "POST /xhttp/session/0 HTTP/1.1\r\nTransfer-Encoding: chunked\nFoo: bar\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.1\r\nFoo: bar\rX\r\nContent-Length: 5\r\n\r\n",
        // VT/FF/NUL/DEL glued to names and values.
        "POST /xhttp/session/0 HTTP/1.1\r\nContent-Length\u{b}: 5\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.1\r\nTransfer-Encoding: chunked\u{c}\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.1\r\nContent-Length: 5\u{0}\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.1\r\nFoo: bar\u{7f}\r\n\r\n",
        // CL shapes parse::<usize> used to accept, and
        // Unicode-whitespace-glued framing values.
        "POST /xhttp/session/0 HTTP/1.1\r\nContent-Length: +5\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.1\r\nContent-Length: \u{a0}5\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.1\r\nTransfer-Encoding: chunked\u{a0}\r\n\r\n",
        // Request-line shapes: foreign/missing version,
        // tab separators, doubled spaces, extra tokens.
        "POST /xhttp/session/0 XYZ\r\nContent-Length: 5\r\n\r\n",
        "POST /xhttp/session/0\r\nContent-Length: 5\r\n\r\n",
        "POST\t/xhttp/session/0\tHTTP/1.1\r\nContent-Length: 5\r\n\r\n",
        "POST  /xhttp/session/0 HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.1 extra\r\nContent-Length: 5\r\n\r\n",
        "POST /xhttp/session/0 HTTP/2.0\r\nContent-Length: 5\r\n\r\n",
        // Malformed header lines / early blank line.
        "POST /xhttp/session/0 HTTP/1.1\r\nNoColonHere\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.1\r\n: 5\r\n\r\n",
        "POST /xhttp/session/0 HTTP/1.1\r\n\r\nContent-Length: 5\r\n\r\n",
    ] {
        let rejected =
            parse_http1_head(head).and_then(|request| validate_framing(&request).map(|()| request));
        assert!(rejected.is_err(), "must reject head {head:?}");
    }
    // Parsed-set layer (h2 headers included): +5 and
    // NBSP-glued codings reject there too.
    for headers in [
        vec![("content-length", "+5")],
        vec![("content-length", "5\u{a0}")],
        vec![("transfer-encoding", "chunked\u{a0}")],
        vec![("transfer-encoding", "\u{b}chunked")],
    ] {
        let request = packet_request(
            headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        );
        assert!(
            validate_framing(&request).is_err(),
            "must reject {request:?}"
        );
    }
    // Chunk sizes: hex digits only.
    assert_eq!(parse_chunk_size("a; ext=1").unwrap(), 10);
    assert_eq!(parse_chunk_size(" 5 ").unwrap(), 5);
    for line in ["+5", "5\u{b}", "\u{a0}5", "", "0x10"] {
        assert!(
            parse_chunk_size(line).is_err(),
            "must reject chunk {line:?}"
        );
    }
}

#[tokio::test]
async fn audit33_exempt_budget_multi_session_per_ip_and_seq0_reserve() {
    // M-1 (auditor6): exempt readers across MANY
    // sessions share one per-IP budget, accounted
    // separately from the pre-auth gap pool; duplicate
    // readers stop at the non-seq0 cap and the reserved
    // slice still admits seq 0; past the full cap even
    // seq 0 charges the pre-auth pool instead of
    // reading unaccounted.
    let options = options_with_limits(SessionLimits {
        max_sessions: 64,
        max_incomplete: 64,
        max_incomplete_per_ip: 64,
        max_new_per_ip_per_min: 1000,
        ..small_limits()
    });
    let ip = "198.51.100.60";
    let mut sessions = Vec::new();
    let mut charges = Vec::new();
    // 16 duplicate readers in 16 sessions fill the
    // non-seq0 per-IP exempt cap (16MiB), no pre-auth
    // charge.
    for index in 0..16 {
        let (session, _handler) = options
            .sessions
            .get_or_create(&format!("a33-exempt-{index}"), &options, peer(ip))
            .unwrap();
        session.state.lock().unwrap().waiting.insert(7, 8);
        let mut charge = BodyCharge::new(&session, 7);
        charge.add(1024 * 1024, true).unwrap();
        sessions.push(session);
        charges.push(charge);
    }
    assert_eq!(
        budget_bytes_for(ip),
        0,
        "exempt readers take no pre-auth pool"
    );
    assert_eq!(
        exempt_budget_bytes_for(ip).1,
        MAX_EXEMPT_READER_BYTES_PER_IP_NON_SEQ0
    );
    // The 17th duplicate reader (new session) charges
    // the pre-auth pool.
    let (session, _handler) = options
        .sessions
        .get_or_create("a33-exempt-dup17", &options, peer(ip))
        .unwrap();
    session.state.lock().unwrap().waiting.insert(7, 8);
    let mut dup17 = BodyCharge::new(&session, 7);
    dup17.add(1024 * 1024, true).unwrap();
    sessions.push(session);
    assert_eq!(
        budget_bytes_for(ip),
        1024 * 1024,
        "excess duplicate charges"
    );
    assert_eq!(
        exempt_budget_bytes_for(ip).1,
        MAX_EXEMPT_READER_BYTES_PER_IP_NON_SEQ0
    );
    // Seq 0 still reads exempt from the reserved slice,
    // up to the full per-IP cap.
    for index in 0..8 {
        let (session, _handler) = options
            .sessions
            .get_or_create(&format!("a33-exempt-seq0-{index}"), &options, peer(ip))
            .unwrap();
        let mut charge = BodyCharge::new(&session, 0);
        charge.add(1024 * 1024, true).unwrap();
        sessions.push(session);
        charges.push(charge);
    }
    assert_eq!(
        budget_bytes_for(ip),
        1024 * 1024,
        "seq-0 readers exempt despite full duplicate tier"
    );
    assert_eq!(
        exempt_budget_bytes_for(ip).1,
        MAX_EXEMPT_READER_BYTES_PER_IP
    );
    // Past the full cap, a further seq-0 reader charges
    // the separate pre-auth pool (bounded, retryable),
    // instead of pinning unaccounted memory.
    let (session, _handler) = options
        .sessions
        .get_or_create("a33-exempt-seq0-over", &options, peer(ip))
        .unwrap();
    let mut over = BodyCharge::new(&session, 0);
    over.add(1024 * 1024, true).unwrap();
    sessions.push(session);
    assert_eq!(budget_bytes_for(ip), 2 * 1024 * 1024);
    assert_eq!(
        exempt_budget_bytes_for(ip).1,
        MAX_EXEMPT_READER_BYTES_PER_IP
    );
    // Every reservation releases on drop.
    drop(over);
    drop(dup17);
    drop(charges);
    assert_eq!(budget_bytes_for(ip), 0);
    assert_eq!(exempt_budget_bytes_for(ip).1, 0);
    for session in sessions {
        session.close();
    }
}

#[tokio::test]
async fn audit33_exempt_budget_growth_flips_to_charging() {
    // M-1 growth path: chunked duplicate readers that
    // grow together flip to charging once other
    // sessions' readers fill the per-IP exempt cap.
    let options = options_with_limits(SessionLimits {
        max_sessions: 64,
        max_incomplete: 64,
        max_incomplete_per_ip: 64,
        max_new_per_ip_per_min: 1000,
        ..small_limits()
    });
    let ip = "198.51.100.61";
    let mut sessions = Vec::new();
    let mut charges = Vec::new();
    for index in 0..16 {
        let (session, _handler) = options
            .sessions
            .get_or_create(&format!("a33-grow-{index}"), &options, peer(ip))
            .unwrap();
        session.state.lock().unwrap().waiting.insert(7, 8);
        let mut charge = BodyCharge::new(&session, 7);
        charge.add(1024 * 1024, true).unwrap();
        sessions.push(session);
        charges.push(charge);
    }
    assert_eq!(
        exempt_budget_bytes_for(ip).1,
        MAX_EXEMPT_READER_BYTES_PER_IP_NON_SEQ0
    );
    // Two readers grow past the cap on their own bytes
    // (others still below it); the third sees others
    // filling the cap and flips to a catch-up charge.
    charges[0].add(512 * 1024, true).unwrap();
    charges[1].add(512 * 1024, true).unwrap();
    assert_eq!(budget_bytes_for(ip), 0);
    charges[2].add(512 * 1024, true).unwrap();
    assert_eq!(
        budget_bytes_for(ip),
        1536 * 1024,
        "flipped reader charges its full seen length"
    );
    assert_eq!(
        exempt_budget_bytes_for(ip).1,
        MAX_EXEMPT_READER_BYTES_PER_IP_NON_SEQ0,
        "flip releases the reader's exempt reservation"
    );
    drop(charges);
    assert_eq!(budget_bytes_for(ip), 0);
    assert_eq!(exempt_budget_bytes_for(ip).1, 0);
    for session in sessions {
        session.close();
    }
}

#[tokio::test]
async fn audit33_tombstone_buckets_cap_full_rejects_new() {
    // L33-3-1/L-2: unexpired tombstones are never
    // evicted; a full owner bucket rejects that source's
    // new sessions, a full map rejects everyone's, and
    // existing sessions still join.
    let options = options_with_limits(SessionLimits {
        max_sessions: 16,
        max_incomplete: 16,
        max_incomplete_per_ip: 16,
        max_new_per_ip_per_min: 100,
        max_tombstones: 8,
        max_tombstones_per_ip: 3,
        bind_ip: true,
    });
    let (existing, _handler) = options
        .sessions
        .get_or_create("a33-existing", &options, peer("198.51.100.76"))
        .unwrap();
    let (victim, _handler) = options
        .sessions
        .get_or_create("a33-victim", &options, peer("198.51.100.70"))
        .unwrap();
    victim.close();
    // Churn bucket A (.71) to its cap; the next insert
    // is skipped, the victim's entry survives.
    let bucket_a = Some(ip_bucket("198.51.100.71".parse().unwrap()));
    {
        let mut inner = options.sessions.inner.lock().unwrap();
        for index in 0..3 {
            assert!(options.sessions.insert_tombstone_locked(
                &mut inner,
                &format!("a33-churn-a{index}"),
                bucket_a
            ));
        }
        assert!(
            !options
                .sessions
                .insert_tombstone_locked(&mut inner, "a33-churn-a3", bucket_a),
            "full bucket skips the insert instead of evicting"
        );
        assert!(inner.tombstones.contains_key("a33-victim"));
        assert!(inner.tombstones.contains_key("a33-churn-a0"));
    }
    // New sessions from the churned bucket reject 503;
    // another source is unaffected, and the victim id
    // stays dead.
    let error = options
        .sessions
        .get_or_create("a33-new-a", &options, peer("198.51.100.71"))
        .err()
        .expect("full bucket must reject new sessions");
    assert_eq!(reject_status(&error), 503);
    let error = options
        .sessions
        .get_or_create("a33-victim", &options, peer("198.51.100.70"))
        .err()
        .expect("victim tombstone must survive churn");
    assert_eq!(reject_status(&error), 400);
    let (fresh_b, _handler) = options
        .sessions
        .get_or_create("a33-new-b", &options, peer("198.51.100.72"))
        .expect("other bucket unaffected");
    fresh_b.close();
    // Fill the global map (victim + A3 + B1 + C3 = 8):
    // a fresh source now rejects too, but the existing
    // session still joins.
    let bucket_c = Some(ip_bucket("198.51.100.73".parse().unwrap()));
    {
        let mut inner = options.sessions.inner.lock().unwrap();
        for index in 0..3 {
            assert!(options.sessions.insert_tombstone_locked(
                &mut inner,
                &format!("a33-churn-c{index}"),
                bucket_c
            ));
        }
        assert_eq!(inner.tombstones.len(), 8);
        assert!(
            !options.sessions.insert_tombstone_locked(
                &mut inner,
                "a33-churn-d0",
                Some(ip_bucket("198.51.100.74".parse().unwrap()))
            ),
            "full map skips the insert instead of evicting"
        );
    }
    let error = options
        .sessions
        .get_or_create("a33-new-fresh", &options, peer("198.51.100.75"))
        .err()
        .expect("full tombstone map must reject new sessions");
    assert_eq!(reject_status(&error), 503);
    let (joined, handler) = options
        .sessions
        .get_or_create("a33-existing", &options, peer("198.51.100.76"))
        .expect("existing session joins despite full tombstones");
    assert!(handler.is_none());
    assert!(Arc::ptr_eq(&existing, &joined));
    // Expiry frees capacity: age one churn entry past
    // the TTL and its id (and bucket room) is reusable.
    {
        let mut inner = options.sessions.inner.lock().unwrap();
        options.sessions.insert_tombstone_at_locked(
            &mut inner,
            "a33-churn-a0",
            bucket_a,
            Instant::now() - CLOSED_SESSION_TOMBSTONE_TTL - Duration::from_secs(1),
        );
    }
    let (reused, _handler) = options
        .sessions
        .get_or_create("a33-churn-a0", &options, peer("198.51.100.71"))
        .expect("expired tombstone frees the bucket");
    reused.close();
    existing.close();
}

#[test]
fn audit33_leg_body_shape_matrix() {
    // L33-3-2 shape layer.
    let req = |headers: Vec<(&str, &str)>| {
        packet_request(
            headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        )
    };
    for headers in [vec![], vec![("content-length", "0")]] {
        assert!(validate_download_body_shape(&req(headers)).is_ok());
    }
    for headers in [
        vec![("content-length", "5")],
        vec![("transfer-encoding", "chunked")],
        vec![("transfer-encoding", "gzip")],
    ] {
        assert!(validate_download_body_shape(&req(headers)).is_err());
    }
    assert!(validate_stream_up_body_shape(&req(vec![])).is_err());
    for headers in [
        vec![("content-length", "0")],
        vec![("content-length", "5")],
        vec![("transfer-encoding", "chunked")],
    ] {
        assert!(validate_stream_up_body_shape(&req(headers)).is_ok());
    }
}

#[tokio::test]
async fn audit33_misshaped_legs_reject_without_killing_session() {
    // L33-3-2 leg layer: download with a declared body,
    // download with undeclared data, and stream-up with
    // no body all end the leg only; the session and its
    // leg slots survive for a well-shaped retry.
    use tokio::io::AsyncWriteExt as _;
    let options = options_with_limits(small_limits());
    let (session, _handler) = options
        .sessions
        .get_or_create("a33-legs", &options, peer("198.51.100.80"))
        .unwrap();
    let req = |method: &str, headers: Vec<(&str, &str)>| ParsedRequest {
        method: method.to_string(),
        path: "/xhttp/a33-legs".to_string(),
        query: Vec::new(),
        headers: headers
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    };
    async fn read_response(client: &mut tokio::io::DuplexStream) -> String {
        let mut buffer = [0u8; 4096];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8_lossy(&buffer[..read]).to_string()
    }
    // Download with declared body: 400, slot untouched.
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    http1_download(
        server,
        &req("GET", vec![("content-length", "5")]),
        &options,
        session.clone(),
    )
    .await
    .unwrap();
    assert!(read_response(&mut client).await.contains("400"));
    assert!(!session.is_closed());
    assert!(!session.state.lock().unwrap().download_attached);
    // Download leg receiving undeclared data: leg ends,
    // session survives, slot frees for reattach.
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    client.write_all(b"x").await.unwrap();
    client.flush().await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(2),
        http1_download(server, &req("GET", vec![]), &options, session.clone()),
    )
    .await
    .expect("download leg must end on undeclared data")
    .unwrap();
    assert!(
        !session.is_closed(),
        "undeclared data must not kill the session"
    );
    assert!(!session.state.lock().unwrap().download_attached);
    // Stream-up with no body framing: 400 before the
    // slot is taken, session survives.
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    http1_stream_up(server, &req("POST", vec![]), &options, session.clone())
        .await
        .unwrap();
    assert!(read_response(&mut client).await.contains("400"));
    assert!(!session.is_closed());
    assert!(!session.state.lock().unwrap().stream_uplink_active);
    // Stream-up CL 0 is a legal empty upload leg.
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    http1_stream_up(
        server,
        &req("POST", vec![("content-length", "0")]),
        &options,
        session.clone(),
    )
    .await
    .unwrap();
    assert!(read_response(&mut client).await.contains("200"));
    assert!(!session.is_closed());
    assert!(!session.state.lock().unwrap().stream_uplink_active);
    session.close();
}

#[tokio::test]
async fn audit33_misshaped_leg_then_well_shaped_leg_joins() {
    // L33-3-2 + M33-3-1 end to end over HTTP/1.1: a
    // download GET declaring a body, a stream-up POST
    // with no body, and a space-before-colon head are
    // 400 leg rejections; the same session then joins
    // with well-shaped legs.
    let transport = VlessTransportConfig::xhttp(
        Some("/xhttp".to_string()),
        Some("example.com".to_string()),
        vec![],
        Some("auto".to_string()),
    )
    .unwrap()
    .for_server();
    let port = spawn_echo_server(transport).await;
    let session = "22222222-3333-4444-8555-666666666666";
    let mut bad_download = raw_request(
        port,
        format!(
            "GET /xhttp/{session} HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n{}Connection: close\r\n\r\nhello",
            padding_header()
        ),
    )
    .await;
    assert!(read_head(&mut bad_download).await.contains("400"));
    let mut download = raw_request(
        port,
        format!(
            "GET /xhttp/{session} HTTP/1.1\r\nHost: example.com\r\n{}Connection: close\r\n\r\n",
            padding_header()
        ),
    )
    .await;
    assert!(
        read_head(&mut download).await.contains("200"),
        "well-shaped download joins after misshaped leg"
    );
    let mut bad_upload = raw_request(
        port,
        format!(
            "POST /xhttp/{session} HTTP/1.1\r\nHost: example.com\r\n{}Connection: close\r\n\r\n",
            padding_header()
        ),
    )
    .await;
    assert!(read_head(&mut bad_upload).await.contains("400"));
    let mut bad_head = raw_request(
        port,
        format!(
            "POST /xhttp/{session}/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length : 5\r\n{}Connection: close\r\n\r\nhello",
            padding_header()
        ),
    )
    .await;
    assert!(
        read_head(&mut bad_head).await.contains("400"),
        "space-before-colon head rejects"
    );
    let mut upload = raw_request(
        port,
        format!(
            "POST /xhttp/{session} HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n{}Connection: close\r\n\r\n",
            padding_header()
        ),
    )
    .await;
    assert!(
        read_head(&mut upload).await.contains("200"),
        "well-shaped stream-up joins after misshaped legs"
    );
    drop(download);
    drop(upload);
}
