use super::*;
use crate::vless_transport::VlessTransportConfig;
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn chunk_roundtrip() -> Result<()> {
    let mut encoded = Vec::new();
    append_chunk(&mut encoded, b"hello");
    encoded.extend_from_slice(b"0\r\n\r\n");
    let mut slice = encoded.as_slice();
    let decoded = read_chunk(&mut slice).await?.context("chunk")?;
    assert_eq!(decoded, b"hello");
    assert!(read_chunk(&mut slice).await?.is_none());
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
            if matches!(role, XhttpRole::Server) {
                read_http_head(&mut peer).await?;
            }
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
    // Duplicate seq is fail-closed (400 + session terminated).
    let mut packet = raw_request(
        port,
        format!(
            "POST /xhttp/{session}/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\n{}Connection: close\r\n\r\nabc",
            padding_header()
        ),
    )
    .await;
    assert!(read_head(&mut packet).await.contains("400"));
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
    assert!(!first.mark_download_attached());
    assert!(!first.mark_stream_uplink());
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
    assert!(!session.mark_download_attached());
    assert!(!session.mark_stream_uplink());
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
    let scenarios: Vec<(
        &str,
        &str,
        &str,
        &str,
        bool,
        Option<serde_json::Value>,
        &str,
    )> = vec![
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
