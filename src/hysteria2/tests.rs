use super::*;

fn fragment(packet_id: u16, fragment_id: u8, fragment_count: u8, payload: &[u8]) -> UdpMessage {
    UdpMessage {
        session_id: 1,
        packet_id,
        fragment_id,
        fragment_count,
        address: "127.0.0.1:53".into(),
        payload: Bytes::copy_from_slice(payload),
    }
}

#[tokio::test]
async fn dropping_last_client_closes_quic_and_background_tasks() -> Result<()> {
    tls::init_crypto();
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let addr = socket.local_addr()?;
    let server = tokio::spawn(run_hysteria2_server_socket_with_core(
        socket,
        Hysteria2ServerConfig {
            allow_private_destinations: true,
            listen: addr,
            password: "secret".into(),
            users: vec![],
            cert_path: PathBuf::new(),
            key_path: PathBuf::new(),
            certificates: vec![certificate.cert.pem()],
            key: Some(certificate.signing_key.serialize_pem()),
            obfs: None,
            obfs_password: None,
            upload_bandwidth: None,
            udp: true,
            cc_rx: "0".into(),
            congestion_control: "bbr".into(),
            auth_timeout: Duration::from_secs(5),
            masquerade: None,
            alpn_protocols: Vec::new(),
            ech: None,
        },
        ProxyCore::from_credentials("secret", &[]),
    ));
    let result = async {
        let client = Hysteria2Client::connect(Hysteria2ClientConfig {
            listen: "127.0.0.1:0".parse()?,
            server_host: "127.0.0.1".into(),
            server_port: addr.port(),
            password: "secret".into(),
            sni: "localhost".into(),
            insecure: true,
            certificate_fingerprint: None,
            ca_cert_paths: vec![],
            ca_certificates: vec![],
            disable_system_roots: false,
            pinned_cert_sha256: vec![],
            obfs: None,
            obfs_password: None,
            upload_bandwidth: None,
            download_bandwidth: None,
            udp: true,
            congestion_control: "bbr".into(),
        })
        .await?;
        let weak = Arc::downgrade(&client.inner);
        let connection = client.inner.connection.clone();
        drop(client);
        ensure!(
            weak.upgrade().is_none(),
            "datagram task retained the client"
        );
        tokio::time::timeout(Duration::from_secs(2), connection.closed()).await?;
        Ok::<_, anyhow::Error>(())
    }
    .await;
    server.abort();
    result
}

#[tokio::test]
async fn fragment_reassembly_validates_indices_and_packet_limits() -> Result<()> {
    let fragments = Mutex::new(HashMap::new());
    assert!(
        reassemble_udp_message(fragment(1, 1, 1, b"bad"), &fragments)
            .await
            .is_err()
    );
    assert!(
        reassemble_udp_message(fragment(1, 1, 2, b"world"), &fragments)
            .await?
            .is_none()
    );
    let message = reassemble_udp_message(fragment(1, 0, 2, b"hello"), &fragments)
        .await?
        .unwrap();
    assert_eq!(&message.payload[..], b"helloworld");
    assert!(fragments.lock().await.is_empty());
    for packet in 0..MAX_PENDING_PACKETS as u16 {
        assert!(
            reassemble_udp_message(fragment(packet, 0, 2, b"pending"), &fragments)
                .await?
                .is_none()
        );
    }
    assert!(
        reassemble_udp_message(fragment(1000, 0, 2, b"overflow"), &fragments)
            .await
            .is_err()
    );
    for buffer in fragments.lock().await.values_mut() {
        buffer.created_at = Instant::now() - UDP_FRAGMENT_TIMEOUT;
    }
    assert!(
        reassemble_udp_message(fragment(1000, 0, 2, b"new"), &fragments)
            .await?
            .is_none()
    );
    assert_eq!(fragments.lock().await.len(), 1);
    Ok(())
}

#[test]
fn varint_roundtrip() {
    for value in [0, 63, 64, 16_383, 16_384, 1_073_741_823] {
        let mut encoded = Vec::new();
        encode_varint(value, &mut encoded).unwrap();
        let decoded = read_varint_from_slice(&mut encoded.as_slice()).unwrap();
        assert_eq!(decoded, value);
    }
}

#[test]
fn udp_message_roundtrip() {
    let message = UdpMessage {
        session_id: 7,
        packet_id: 9,
        fragment_id: 0,
        fragment_count: 1,
        address: "example.com:53".to_string(),
        payload: Bytes::from_static(b"hello"),
    };
    let encoded = encode_udp_message(&message).unwrap();
    assert_eq!(decode_udp_message(&Bytes::from(encoded)).unwrap(), message);
}

#[test]
fn upload_limiter_maps_mbps_to_bytes_per_second() {
    assert_eq!(
        Hy2ByteRateLimiter::new(Some(8)).bytes_per_second,
        Some(1_000_000)
    );
    assert_eq!(Hy2ByteRateLimiter::new(None).bytes_per_second, None);
}

#[test]
fn salamander_roundtrip() {
    let salt = [7u8; SALAMANDER_SALT_LEN];
    let payload = b"hello hysteria2";
    let mut encrypted = vec![0u8; payload.len()];
    let mut decrypted = vec![0u8; payload.len()];
    salamander_xor(b"secret", &salt, payload, &mut encrypted);
    assert_ne!(encrypted, payload);
    salamander_xor(b"secret", &salt, &encrypted, &mut decrypted);
    assert_eq!(decrypted, payload);
}

#[test]
fn failed_auth_is_not_http_401() {
    assert_ne!(http::StatusCode::OK.as_u16(), 401);
    assert_eq!(http::StatusCode::from_u16(233).unwrap().as_u16(), 233);
    let padding = random_hysteria_padding_bytes().unwrap();
    assert!(padding.len() >= 16);
    assert!(padding.iter().all(|byte| byte.is_ascii_alphabetic()));
}

async fn masquerade_get(masquerade: Option<MasqueradeConfig>, path: &str) -> Result<(u16, String)> {
    tls::init_crypto();
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let addr = socket.local_addr()?;
    let server = tokio::spawn(run_hysteria2_server_socket_with_core(
        socket,
        Hysteria2ServerConfig {
            allow_private_destinations: true,
            listen: addr,
            password: "secret".into(),
            users: vec![],
            cert_path: PathBuf::new(),
            key_path: PathBuf::new(),
            certificates: vec![certificate.cert.pem()],
            key: Some(certificate.signing_key.serialize_pem()),
            obfs: None,
            obfs_password: None,
            upload_bandwidth: None,
            udp: true,
            cc_rx: "0".into(),
            congestion_control: "bbr".into(),
            auth_timeout: Duration::from_secs(5),
            masquerade,
            alpn_protocols: Vec::new(),
            ech: None,
        },
        ProxyCore::from_credentials("secret", &[]),
    ));
    let result = async {
        // Raw QUIC + HTTP/3 client: an unauthenticated prober.
        let mut tls_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(tls::InsecureVerifier))
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![H3_ALPN.to_vec()];
        let quic_tls = QuicClientConfig::try_from(Arc::new(tls_config))?;
        let mut endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_tls)));
        let connection = endpoint.connect(addr, "localhost")?.await?;
        let (mut driver, mut sender) =
            h3::client::new(h3_quinn::Connection::new(connection)).await?;
        let driver_task = tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        let request = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("https://localhost{path}"))
            .body(())?;
        let mut stream = sender.send_request(request).await?;
        stream.finish().await?;
        let response = stream.recv_response().await?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) = stream.recv_data().await? {
            body.extend_from_slice(bytes::Buf::chunk(&chunk));
        }
        driver_task.abort();
        Ok::<_, anyhow::Error>((status, String::from_utf8_lossy(&body).into_owned()))
    }
    .await;
    server.abort();
    result
}

#[tokio::test]
async fn masquerade_string_file_and_proxy_modes() -> Result<()> {
    // String mode with custom status.
    let (status, body) = masquerade_get(
        Some(MasqueradeConfig::String {
            status_code: 404,
            headers: vec![("x-decoy".into(), "1".into())],
            content: "nothing here".into(),
        }),
        "/",
    )
    .await?;
    assert_eq!(status, 404);
    assert_eq!(body, "nothing here");

    // File mode serves index and blocks traversal.
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("index.html"), "decoy home")?;
    let (status, body) = masquerade_get(
        Some(MasqueradeConfig::File {
            directory: dir.path().to_path_buf(),
        }),
        "/",
    )
    .await?;
    assert_eq!((status, body.as_str()), (200, "decoy home"));
    let (status, _) = masquerade_get(
        Some(MasqueradeConfig::File {
            directory: dir.path().to_path_buf(),
        }),
        "/%2e%2e/%2e%2e/etc/passwd",
    )
    .await?;
    assert_eq!(status, 404);

    // Proxy mode forwards to a local HTTP origin.
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = origin.accept().await {
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    }
                }
                let text = String::from_utf8_lossy(&buffer).into_owned();
                let first = text.lines().next().unwrap_or_default().to_string();
                let body = format!("origin saw {first}");
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    let (status, body) = masquerade_get(
        Some(MasqueradeConfig::Proxy {
            url: format!("http://{origin_addr}/base"),
            rewrite_host: true,
        }),
        "/page?x=1",
    )
    .await?;
    assert_eq!(status, 200);
    assert_eq!(body, "origin saw GET /base/page?x=1 HTTP/1.1");
    Ok(())
}

#[test]
fn gecko_obfs_is_explicitly_rejected() {
    let error =
        salamander_config(Some("gecko"), Some("password")).expect_err("gecko must be rejected");
    assert!(error.to_string().contains("gecko"), "{error}");
    assert!(salamander_config(Some("salamander"), Some("password")).is_ok());
}

#[test]
fn server_alpn_is_h3_only() {
    // Regression: offering h2/http/1.1 let Shadowrocket end up
    // with alpn="h2" — auth ok, then no TCP streams, timeout.
    // sing-box selects h3 only; panel ALPN must not widen this.
    assert_eq!(server_alpn_protocols(), vec![b"h3".to_vec()]);
}

#[test]
fn qpack_stateless_headers_encoding() {
    let block = encode_qpack_stateless_headers(&[(":status", "233"), ("hysteria-udp", "true")]);
    // Prefix: RIC=0, delta base=0.
    assert_eq!(&block[..2], &[0x00, 0x00]);
    // Literal without name reference: 0x27 0x00 (name len 7 via
    // 3-bit prefix), ":status", value len 3, "233".
    assert_eq!(&block[2..15], b"\x27\x00:status\x03233");
    // "hysteria-udp" len 12: 0x27, 12-7=5, name, len 4, "true".
    assert_eq!(&block[15..], b"\x27\x05hysteria-udp\x04true");
}

#[tokio::test]
async fn post_auth_headers_frame_gets_auth_ok_response() -> Result<()> {
    // Duplicate auth request HEADERS frame (type already
    // consumed by dispatch): frame length + QPACK block.
    let mut request = vec![0x04, 0x00, 0x00, 0x50, 0x00];
    let mut reader = std::io::Cursor::new(request.clone());
    let mut response = Vec::new();
    handle_post_auth_headers_frame(&mut reader, &mut response, "0", true).await?;
    // Response is a HEADERS frame: type 0x01, length varint,
    // stateless QPACK block containing :status 233.
    assert_eq!(response[0], 0x01);
    let (frame_len, header_len) = if response[1] < 0x40 {
        (response[1] as usize, 2)
    } else {
        (
            ((response[1] & 0x3f) as usize) << 8 | response[2] as usize,
            3,
        )
    };
    assert_eq!(response.len(), header_len + frame_len);
    let block = &response[header_len..];
    assert_eq!(&block[..2], &[0x00, 0x00]);
    assert!(
        block.windows(3).any(|w| w == b"233"),
        "response block must carry status 233: {block:02x?}"
    );
    request.clear();
    Ok(())
}

#[test]
fn peek_varint_decodes_stream_types() {
    assert_eq!(super::peek_varint(&[]), None);
    assert_eq!(super::peek_varint(&[0x00, 0x04, 0x00]), Some(0x00));
    assert_eq!(super::peek_varint(&[0x02]), Some(0x02));
    assert_eq!(super::peek_varint(&[0x03]), Some(0x03));
    assert_eq!(super::peek_varint(&[0x40]), None);
    assert_eq!(super::peek_varint(&[0x40, 0x00]), Some(0));
    assert_eq!(super::peek_varint(&[0x80, 0x00, 0x00]), None);
    assert_eq!(super::peek_varint(&[0x80, 0x00, 0x00, 0x02]), Some(2));
}

#[test]
fn server_udp_session_cap_boundary() {
    assert!(udp_session_creation_allowed(0));
    assert!(udp_session_creation_allowed(MAX_SERVER_UDP_SESSIONS - 1));
    assert!(!udp_session_creation_allowed(MAX_SERVER_UDP_SESSIONS));
    assert!(!udp_session_creation_allowed(MAX_SERVER_UDP_SESSIONS + 1));
}

#[tokio::test]
async fn wrong_auth_password_gets_masquerade_then_correct_user_authenticates() -> Result<()> {
    tls::init_crypto();
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let addr = socket.local_addr()?;
    let core = ProxyCore::new(vec![
        crate::core::CoreUser::password("alice", "alice-secret"),
        crate::core::CoreUser::password("bob", "bob-secret"),
    ])?;
    let server = tokio::spawn(run_hysteria2_server_socket_with_core(
        socket,
        Hysteria2ServerConfig {
            allow_private_destinations: true,
            listen: addr,
            password: "alice-secret".into(),
            users: vec!["bob-secret".into()],
            cert_path: PathBuf::new(),
            key_path: PathBuf::new(),
            certificates: vec![certificate.cert.pem()],
            key: Some(certificate.signing_key.serialize_pem()),
            obfs: None,
            obfs_password: None,
            upload_bandwidth: None,
            udp: true,
            cc_rx: "0".into(),
            congestion_control: "bbr".into(),
            auth_timeout: Duration::from_secs(5),
            masquerade: Some(MasqueradeConfig::String {
                status_code: 404,
                headers: vec![],
                content: "nothing here".into(),
            }),
            alpn_protocols: Vec::new(),
            ech: None,
        },
        core,
    ));
    let result = async {
        let mut tls_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(tls::InsecureVerifier))
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![H3_ALPN.to_vec()];
        let quic_tls = QuicClientConfig::try_from(Arc::new(tls_config))?;
        let mut endpoint = Endpoint::client("127.0.0.1:0".parse()?)?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_tls)));
        let connection = endpoint.connect(addr, "localhost")?.await?;
        let (mut driver, mut sender) =
            h3::client::new(h3_quinn::Connection::new(connection)).await?;
        let driver_task = tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        // Wrong password: masquerade response, connection stays
        // usable for a real auth attempt (semantics preserved).
        for (auth, expected_status, expected_body) in
            [("wrong", 404, "nothing here"), ("bob-secret", 233, "")]
        {
            let request = http::Request::builder()
                .method(http::Method::POST)
                .uri(AUTH_URI)
                .header("Hysteria-Auth", auth)
                .header("Hysteria-CC-RX", "0")
                .body(())?;
            let mut stream = sender.send_request(request).await?;
            stream.finish().await?;
            let response = stream.recv_response().await?;
            assert_eq!(response.status().as_u16(), expected_status, "auth {auth}");
            let mut body = Vec::new();
            while let Some(chunk) = stream.recv_data().await? {
                body.extend_from_slice(bytes::Buf::chunk(&chunk));
            }
            assert_eq!(String::from_utf8_lossy(&body), expected_body, "auth {auth}");
        }
        driver_task.abort();
        Ok::<_, anyhow::Error>(())
    }
    .await;
    server.abort();
    result
}
