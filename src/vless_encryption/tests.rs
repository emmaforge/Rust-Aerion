use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Builds a matching server/client pair the way the panel does
/// (`mlkem768x25519plus.native.600s.<seed>` / `...0rtt.<ek>`), with
/// mode/rtt/auth variations.
fn key_pair(mode: &str, seconds: &str, rtt: &str, mlkem_auth: bool) -> (String, String) {
    if mlkem_auth {
        let seed = random_bytes::<64>().unwrap();
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
        let ek = dk.encapsulation_key().to_bytes();
        (
            format!("mlkem768x25519plus.{mode}.{seconds}.{}", b64(&seed)),
            format!("mlkem768x25519plus.{mode}.{rtt}.{}", b64(ek.as_slice())),
        )
    } else {
        let secret = X25519Secret::from(random_bytes::<32>().unwrap());
        let public = X25519PublicKey::from(&secret).to_bytes();
        (
            format!(
                "mlkem768x25519plus.{mode}.{seconds}.{}",
                b64(&secret.to_bytes())
            ),
            format!("mlkem768x25519plus.{mode}.{rtt}.{}", b64(&public)),
        )
    }
}

async fn echo_roundtrip(
    server: &Arc<VlessEncryptionServer>,
    client: &Arc<VlessEncryptionClient>,
    payload: &[u8],
) -> Vec<u8> {
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let server = server.clone();
    let payload_len = payload.len();
    let server_task = tokio::spawn(async move {
        let mut stream = server.accept(server_stream, None).await.unwrap();
        let mut buf = vec![0u8; payload_len];
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(&buf).await.unwrap();
        stream.flush().await.unwrap();
        buf
    });
    let mut stream = client.connect(client_stream, None).await.unwrap();
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut received = vec![0u8; payload_len];
    stream.read_exact(&mut received).await.unwrap();
    let echoed = server_task.await.unwrap();
    assert_eq!(echoed, payload);
    received
}

#[test]
fn blake3_derive_matches_crate_for_string_contexts() {
    for context_len in [
        0usize, 1, 16, 63, 64, 65, 1023, 1024, 1025, 2048, 1216, 5000,
    ] {
        let context = "a".repeat(context_len);
        for material_len in [0usize, 32, 64, 96, 1184] {
            let material = vec![0x5au8; material_len];
            assert_eq!(
                blake3_derive::derive_key(context.as_bytes(), &material),
                blake3::derive_key(&context, &material),
                "context_len={context_len} material_len={material_len}"
            );
        }
        assert_eq!(
            blake3_derive::hash_with_flags(context.as_bytes(), 1 << 5),
            blake3::hazmat::hash_derive_key_context(&context),
            "context key mismatch at {context_len}"
        );
    }
    for len in [0usize, 1, 64, 1024, 1025, 2048, 3072, 16645] {
        let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        assert_eq!(
            blake3_derive::hash_with_flags(&input, 0),
            *blake3::hash(&input).as_bytes(),
            "hash mismatch at {len}"
        );
    }
}

#[test]
fn parse_accepts_panel_strings_and_rejects_garbage() {
    let (decryption, encryption) = key_pair("native", "600s", "0rtt", true);
    assert!(VlessEncryptionServer::parse(&decryption).unwrap().is_some());
    assert!(VlessEncryptionClient::parse(&encryption).unwrap().is_some());
    let (decryption, encryption) = key_pair("xorpub", "300-600s", "1rtt", false);
    assert!(VlessEncryptionServer::parse(&decryption).unwrap().is_some());
    assert!(VlessEncryptionClient::parse(&encryption).unwrap().is_some());
    let (decryption, _) = key_pair("random", "600s", "0rtt", true);
    let with_padding = decryption.replacen("600s.", "600s.100-111-1111.75-0-111.50-0-3333.", 1);
    assert!(
        VlessEncryptionServer::parse(&with_padding)
            .unwrap()
            .is_some()
    );

    assert!(VlessEncryptionServer::parse("").unwrap().is_none());
    assert!(VlessEncryptionServer::parse("none").unwrap().is_none());
    for bad in [
        "mlkem768x25519plus.native.600s",
        "mlkem768x25519plus.bogus.600s.AAAA",
        "mlkem768x25519plus.native.0rtt.AAAA",
        "mlkem768x25519plus.native.600s.not!base64",
        "mlkem768x25519plus.native.999999s.AAAA",
        "other.native.600s.AAAA",
    ] {
        assert!(
            VlessEncryptionServer::parse(bad).is_err(),
            "should reject {bad}"
        );
    }
    for bad in [
        "mlkem768x25519plus.native.600s.AAAA",
        "mlkem768x25519plus.native.2rtt.AAAA",
    ] {
        assert!(
            VlessEncryptionClient::parse(bad).is_err(),
            "should reject {bad}"
        );
    }
}

#[tokio::test]
async fn loopback_all_modes_auth_and_aead() {
    for mode in ["native", "xorpub", "random"] {
        for mlkem_auth in [true, false] {
            for kind in [AeadKind::Aes256Gcm, AeadKind::ChaCha20Poly1305] {
                let (decryption, encryption) = key_pair(mode, "600s", "1rtt", mlkem_auth);
                let server = VlessEncryptionServer::parse(&decryption).unwrap().unwrap();
                let client = VlessEncryptionClient::parse_with_aead(&encryption, kind)
                    .unwrap()
                    .unwrap();
                let payload: Vec<u8> = (0..40_000).map(|i| (i % 253) as u8).collect();
                let received = echo_roundtrip(&server, &client, &payload).await;
                assert_eq!(received, payload, "mode={mode} mlkem={mlkem_auth} {kind:?}");
            }
        }
    }
}

#[tokio::test]
async fn loopback_zero_rtt_resumption_and_replay_rejection() {
    let (decryption, encryption) = key_pair("random", "600s", "0rtt", true);
    let server = VlessEncryptionServer::parse(&decryption).unwrap().unwrap();
    let client = VlessEncryptionClient::parse(&encryption).unwrap().unwrap();
    assert_eq!(echo_roundtrip(&server, &client, b"first").await, b"first");
    assert_eq!(echo_roundtrip(&server, &client, b"second").await, b"second");
    assert_eq!(echo_roundtrip(&server, &client, b"third").await, b"third");

    // Capture a resumption hello + first record, deliver it to the real
    // server once (must succeed), then replay verbatim (must reject:
    // same NFS key for the same ticket).
    let (mut intercept_client, intercept_server) = tokio::io::duplex(64 * 1024);
    let client_clone = client.clone();
    let client_task = tokio::spawn(async move {
        let mut stream = client_clone.connect(intercept_server, None).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 4];
        let _ = stream.read_exact(&mut buf).await;
    });
    let mut captured = vec![0u8; 8192];
    let captured_len = intercept_client.read(&mut captured).await.unwrap();
    captured.truncate(captured_len);
    drop(intercept_client);
    let _ = client_task.await;

    let (mut raw_client, raw_server) = tokio::io::duplex(64 * 1024);
    let server_clone = server.clone();
    let first_server = tokio::spawn(async move { server_clone.accept(raw_server, None).await });
    raw_client.write_all(&captured).await.unwrap();
    raw_client.flush().await.unwrap();
    let accepted = first_server.await.unwrap();
    assert!(
        accepted.is_ok(),
        "first use of captured hello: {accepted:?}"
    );
    drop(accepted);
    drop(raw_client);

    let (mut raw_client2, raw_server2) = tokio::io::duplex(64 * 1024);
    let server_clone = server.clone();
    let replay_server = tokio::spawn(async move { server_clone.accept(raw_server2, None).await });
    raw_client2.write_all(&captured).await.unwrap();
    raw_client2.flush().await.unwrap();
    let replayed = replay_server.await.unwrap();
    assert!(replayed.is_err(), "replayed 0-RTT hello must be rejected");
}

#[tokio::test]
async fn wrong_key_and_tamper_fail_closed() {
    let (decryption, _) = key_pair("native", "600s", "1rtt", true);
    let (_, wrong_encryption) = key_pair("native", "600s", "1rtt", true);
    let server = VlessEncryptionServer::parse(&decryption).unwrap().unwrap();
    let client = VlessEncryptionClient::parse(&wrong_encryption)
        .unwrap()
        .unwrap();
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move { server.accept(server_stream, None).await });
    let client_result = client.connect(client_stream, None).await;
    assert!(
        client_result.is_err(),
        "wrong key must fail client handshake"
    );
    assert!(
        server_task.await.unwrap().is_err(),
        "wrong key must fail server handshake"
    );

    // Tamper: flip a bit in the first data record in flight.
    let (decryption, encryption) = key_pair("xorpub", "600s", "1rtt", true);
    let server = VlessEncryptionServer::parse(&decryption).unwrap().unwrap();
    let client = VlessEncryptionClient::parse(&encryption).unwrap().unwrap();
    let (client_raw, relay_client) = tokio::io::duplex(256 * 1024);
    let (relay_server, server_raw) = tokio::io::duplex(256 * 1024);
    let server_task = tokio::spawn(async move {
        let mut stream = server.accept(server_raw, None).await.unwrap();
        let mut buf = [0u8; 5];
        stream.read_exact(&mut buf).await
    });
    // Arm tampering only after the client handshake completes: chunk
    // coalescing in the relay makes length-based record detection flaky,
    // but any uplink chunk after arming is the data record.
    let tamper_armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let relay_armed = tamper_armed.clone();
    let relay = tokio::spawn(async move {
        let (mut client_read, mut client_write) = tokio::io::split(relay_client);
        let (mut server_read, mut server_write) = tokio::io::split(relay_server);
        let uplink = async move {
            let mut buf = vec![0u8; 65536];
            let mut flipped = false;
            loop {
                match client_read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if !flipped && relay_armed.load(std::sync::atomic::Ordering::Acquire) {
                            buf[n - 1] ^= 1;
                            flipped = true;
                        }
                        if server_write.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        let _ = server_write.flush().await;
                    }
                }
            }
        };
        let downlink = async move {
            let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
        };
        tokio::join!(uplink, downlink);
    });
    let mut stream = client.connect(client_raw, None).await.unwrap();
    tamper_armed.store(true, std::sync::atomic::Ordering::Release);
    stream.write_all(b"hello").await.unwrap();
    stream.flush().await.unwrap();
    let result = server_task.await.unwrap();
    assert!(
        result.is_err(),
        "tampered record must be rejected: {result:?}"
    );
    relay.abort();
}

#[tokio::test]
async fn mode_mismatch_fails_closed() {
    // Same key material, different modes on each side: the handshake or
    // first record must fail, never silently downgrade to a common mode.
    for (server_mode, client_mode) in [
        ("native", "xorpub"),
        ("xorpub", "native"),
        ("native", "random"),
        ("random", "native"),
        ("xorpub", "random"),
        ("random", "xorpub"),
    ] {
        let seed = random_bytes::<64>().unwrap();
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
        let ek = dk.encapsulation_key().to_bytes();
        let decryption = format!("mlkem768x25519plus.{server_mode}.600s.{}", b64(&seed));
        let encryption = format!(
            "mlkem768x25519plus.{client_mode}.1rtt.{}",
            b64(ek.as_slice())
        );
        let server = VlessEncryptionServer::parse(&decryption).unwrap().unwrap();
        let client = VlessEncryptionClient::parse(&encryption).unwrap().unwrap();
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut stream = server.accept(server_stream, None).await?;
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await?;
            Ok::<_, anyhow::Error>(buf)
        });
        let client_result = tokio::time::timeout(Duration::from_secs(10), async {
            let mut stream = client.connect(client_stream, None).await?;
            stream.write_all(b"hello").await?;
            stream.flush().await?;
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await?;
            Ok::<_, anyhow::Error>(buf)
        })
        .await;
        let server_result = tokio::time::timeout(Duration::from_secs(10), server_task).await;
        let client_ok = matches!(client_result, Ok(Ok(_)));
        let server_ok = matches!(server_result, Ok(Ok(Ok(_))));
        assert!(
            !(client_ok && server_ok),
            "mode mismatch {server_mode}/{client_mode} must not establish a stream"
        );
    }
}

#[tokio::test]
async fn expired_ticket_forces_rehandshake() {
    let (decryption, encryption) = key_pair("native", "0s", "0rtt", true);
    let server = VlessEncryptionServer::parse(&decryption).unwrap().unwrap();
    let client = VlessEncryptionClient::parse(&encryption).unwrap().unwrap();
    assert_eq!(echo_roundtrip(&server, &client, b"one").await, b"one");
    assert_eq!(echo_roundtrip(&server, &client, b"two").await, b"two");

    // Server restart: cached ticket unknown, resumption rejected, cache
    // invalidated, next connection re-handshakes.
    let (decryption, encryption) = key_pair("native", "600s", "0rtt", false);
    let server = VlessEncryptionServer::parse(&decryption).unwrap().unwrap();
    let client = VlessEncryptionClient::parse(&encryption).unwrap().unwrap();
    assert_eq!(echo_roundtrip(&server, &client, b"one").await, b"one");
    let restarted = VlessEncryptionServer::parse(&decryption).unwrap().unwrap();
    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let restarted_clone = restarted.clone();
    let server_task =
        tokio::spawn(async move { restarted_clone.accept(server_stream, None).await });
    let mut stream = client.connect(client_stream, None).await.unwrap();
    stream.write_all(b"two").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0u8; 3];
    assert!(
        stream.read_exact(&mut buf).await.is_err(),
        "resumption against restarted server must fail"
    );
    assert!(server_task.await.unwrap().is_err());
    assert_eq!(
        echo_roundtrip(&restarted, &client, b"three").await,
        b"three"
    );
}

#[tokio::test]
async fn multi_key_relay_chain() {
    let seed = random_bytes::<64>().unwrap();
    let dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
    let ek = dk.encapsulation_key().to_bytes();
    let secret = X25519Secret::from(random_bytes::<32>().unwrap());
    let public = X25519PublicKey::from(&secret).to_bytes();
    let decryption = format!(
        "mlkem768x25519plus.xorpub.600s.{}.{}",
        b64(&seed),
        b64(&secret.to_bytes())
    );
    let encryption = format!(
        "mlkem768x25519plus.xorpub.0rtt.{}.{}",
        b64(ek.as_slice()),
        b64(&public)
    );
    let server = VlessEncryptionServer::parse(&decryption).unwrap().unwrap();
    let client = VlessEncryptionClient::parse(&encryption).unwrap().unwrap();
    assert_eq!(echo_roundtrip(&server, &client, b"chain").await, b"chain");
    assert_eq!(
        echo_roundtrip(&server, &client, b"chain-0rtt").await,
        b"chain-0rtt"
    );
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

async fn socks_echo(socks_port: u16, target_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
        .await
        .unwrap();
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
    tokio::time::timeout(Duration::from_secs(20), stream.read_exact(&mut received))
        .await
        .expect("echo timed out")
        .unwrap();
    received
}

/// Xray client (SOCKS inbound -> VLESS outbound with `encryption`) against
/// the Aerion VLESS server with `decryption`. Covers the panel shape
/// (native/600s/0rtt) plus xorpub/random, both static auths, and
/// Reality+Vision. Two sequential SOCKS connections exercise 0-RTT
/// resumption on the second.
#[tokio::test]
#[ignore = "requires XRAY_BIN"]
async fn xray_client_interop() {
    let xray = std::env::var("XRAY_BIN").expect("XRAY_BIN");
    // Echo target.
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                        }
                    }
                }
            });
        }
    });

    for (mode, mlkem_auth, scenario) in [
        ("native", true, "raw"),
        ("native", false, "raw"),
        ("xorpub", true, "raw"),
        ("random", true, "raw"),
        ("random", false, "raw"),
        ("native", true, "reality-vision"),
        ("xorpub", false, "reality-vision"),
        ("random", true, "reality-vision"),
        ("native", true, "tls-vision"),
        ("random", true, "tls-vision"),
        ("native", true, "raw-vision"),
        ("native", true, "ws"),
        ("xorpub", true, "xhttp"),
        ("random", true, "raw-padding"),
    ] {
        let (decryption, encryption) = key_pair(mode, "600s", "0rtt", mlkem_auth);
        let (decryption, encryption) = if scenario == "raw-padding" {
            (
                decryption.replace(".600s.", ".600s.100-200-400.100-5-15.50-0-500."),
                encryption.replace(".0rtt.", ".0rtt.100-200-400.100-5-15.50-0-500."),
            )
        } else {
            (decryption, encryption)
        };
        let server_port = free_port();
        let socks_port = free_port();
        let mut reality = None;
        let mut flow = String::new();
        let mut tls = false;
        let mut certificates = Vec::new();
        let mut key = None;
        let mut transport = crate::vless_transport::VlessTransportConfig::tcp();
        let stream_settings = match scenario {
            "reality-vision" => {
                let secret = X25519Secret::from(random_bytes::<32>().unwrap());
                let public = X25519PublicKey::from(&secret).to_bytes();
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
                flow = "xtls-rprx-vision".to_string();
                serde_json::json!({
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "www.example.com",
                        "fingerprint": "chrome",
                        "publicKey": b64(&public),
                        "shortId": hex::encode(short_id)
                    }
                })
            }
            "tls-vision" => {
                let cert =
                    rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
                tls = true;
                let pinned = {
                    use sha2::Digest;
                    hex::encode(sha2::Sha256::digest(cert.cert.der()))
                };
                certificates = vec![cert.cert.pem()];
                key = Some(cert.signing_key.serialize_pem());
                flow = "xtls-rprx-vision".to_string();
                serde_json::json!({
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "localhost",
                        "pinnedPeerCertSha256": pinned,
                        "fingerprint": "chrome"
                    }
                })
            }
            "raw-vision" => {
                flow = "xtls-rprx-vision".to_string();
                serde_json::json!({"network": "tcp", "security": "none"})
            }
            "ws" => {
                transport = crate::vless_transport::VlessTransportConfig::websocket(
                    Some("/ws".to_string()),
                    None,
                    Vec::new(),
                );
                serde_json::json!({
                    "network": "ws",
                    "security": "none",
                    "wsSettings": {"path": "/ws"}
                })
            }
            "xhttp" => {
                transport = crate::vless_transport::VlessTransportConfig::xhttp(
                    Some("/xhttp".to_string()),
                    None,
                    Vec::new(),
                    Some("stream-one".to_string()),
                )
                .unwrap();
                serde_json::json!({
                    "network": "xhttp",
                    "security": "none",
                    "xhttpSettings": {"path": "/xhttp", "mode": "stream-one"}
                })
            }
            _ => serde_json::json!({"network": "tcp", "security": "none"}),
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
            flow: flow.clone(),
            reality,
            transport,
            ech: None,
            decryption,
            multiplex: Default::default(),
        };
        let server_task = tokio::spawn(crate::vless::run_vless_server(config));
        tokio::time::sleep(Duration::from_millis(200)).await;

        let xray_config = serde_json::json!({
            "log": {"loglevel": "warning"},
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
                    "encryption": encryption,
                    "flow": flow
                },
                "streamSettings": stream_settings
            }]
        });
        let dir = std::env::temp_dir().join(format!(
            "aerion-xray-interop-{}-{mode}-{mlkem_auth}-{scenario}",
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
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        eprintln!("interop scenario mode={mode} mlkem={mlkem_auth} scenario={scenario}");
        let payload: Vec<u8> = (0..30_000).map(|i| (i % 251) as u8).collect();
        for attempt in 0..2 {
            let received = socks_echo(socks_port, echo_port, &payload).await;
            assert_eq!(
                received, payload,
                "mode={mode} mlkem={mlkem_auth} scenario={scenario} attempt={attempt}"
            );
        }
        drop(child);
        server_task.abort();
    }
}

/// Aerion client against a real Xray server inbound with `decryption`.
#[tokio::test]
#[ignore = "requires XRAY_BIN"]
async fn xray_server_interop() {
    let xray = std::env::var("XRAY_BIN").expect("XRAY_BIN");
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                        }
                    }
                }
            });
        }
    });

    for (mode, mlkem_auth, kind, padding) in [
        ("native", true, AeadKind::Aes256Gcm, false),
        ("xorpub", false, AeadKind::Aes256Gcm, false),
        ("random", true, AeadKind::Aes256Gcm, false),
        ("native", true, AeadKind::ChaCha20Poly1305, false),
        ("random", false, AeadKind::ChaCha20Poly1305, true),
    ] {
        let (decryption, encryption) = key_pair(mode, "600s", "0rtt", mlkem_auth);
        let (decryption, encryption) = if padding {
            (
                decryption.replace(".600s.", ".600s.100-200-400.100-5-15.50-0-500."),
                encryption.replace(".0rtt.", ".0rtt.100-200-400.100-5-15.50-0-500."),
            )
        } else {
            (decryption, encryption)
        };
        let server_port = free_port();
        let xray_config = serde_json::json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": server_port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": "a3482e88-686a-4a58-8126-99c9df64b7bf"}],
                    "decryption": decryption
                },
                "streamSettings": {"network": "tcp", "security": "none"}
            }],
            "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]
        });
        let dir = std::env::temp_dir().join(format!(
            "aerion-xray-server-interop-{}-{mode}-{mlkem_auth}",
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

        let client = VlessEncryptionClient::parse_with_aead(&encryption, kind)
            .unwrap()
            .unwrap();
        for attempt in 0..2 {
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", server_port))
                .await
                .unwrap();
            let mut stream = client.connect(tcp, None).await.unwrap();
            eprintln!("client handshake ok mode={mode} attempt={attempt}");
            // VLESS request: version, uuid, addons len, cmd TCP, port, atyp, addr.
            let mut request = vec![0u8];
            request.extend_from_slice(
                &crate::protocol::parse_uuid("a3482e88-686a-4a58-8126-99c9df64b7bf").unwrap(),
            );
            request.push(0);
            request.push(1);
            request.extend_from_slice(&echo_port.to_be_bytes());
            request.push(1);
            request.extend_from_slice(&[127, 0, 0, 1]);
            let payload: Vec<u8> = (0..20_000).map(|i| (i % 241) as u8).collect();
            request.extend_from_slice(&payload);
            stream.write_all(&request).await.unwrap();
            stream.flush().await.unwrap();
            let mut response_header = [0u8; 2];
            tokio::time::timeout(
                Duration::from_secs(20),
                stream.read_exact(&mut response_header),
            )
            .await
            .expect("response header timed out")
            .unwrap();
            assert_eq!(response_header, [0, 0]);
            let mut received = vec![0u8; payload.len()];
            tokio::time::timeout(Duration::from_secs(20), stream.read_exact(&mut received))
                .await
                .expect("echo timed out")
                .unwrap();
            assert_eq!(received, payload, "mode={mode} attempt={attempt}");
        }
        drop(child);
    }
}

/// Vision direct copy with a real inner TLS session: after the inner
/// TLS 1.3 handshake, Xray switches to direct copy and the encryption
/// record layer must be bypassed (random mode keeps header masking).
#[tokio::test]
#[ignore = "requires XRAY_BIN"]
async fn xray_client_interop_vision_direct_inner_tls() {
    let xray = std::env::var("XRAY_BIN").expect("XRAY_BIN");
    // Inner TLS echo server.
    let inner_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let inner_cert_der = inner_cert.cert.der().clone();
    let inner_key_der =
        rustls::pki_types::PrivateKeyDer::try_from(inner_cert.signing_key.serialize_der()).unwrap();
    let inner_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![inner_cert_der], inner_key_der)
        .unwrap();
    let inner_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(inner_config));
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (stream, _) = echo.accept().await.unwrap();
            let acceptor = inner_acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = vec![0u8; 65536];
                    loop {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if tls.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                                let _ = tls.flush().await;
                            }
                        }
                    }
                }
            });
        }
    });

    #[derive(Debug)]
    struct NoVerify;
    impl rustls::client::danger::ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    // Direct inner-TLS sanity check (no proxy).
    {
        let client_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", echo_port))
            .await
            .unwrap();
        let mut tls = connector.connect(server_name, tcp).await.unwrap();
        tls.write_all(b"direct-sanity").await.unwrap();
        tls.flush().await.unwrap();
        let mut received = [0u8; 13];
        tls.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"direct-sanity");
    }
    for mode in ["none", "native", "random"] {
        let (decryption, encryption) = if mode == "none" {
            ("none".to_string(), "none".to_string())
        } else {
            key_pair(mode, "600s", "0rtt", true)
        };
        let server_port = free_port();
        let socks_port = free_port();
        let secret = X25519Secret::from(random_bytes::<32>().unwrap());
        let public = X25519PublicKey::from(&secret).to_bytes();
        let short_id = [0xabu8; 8];
        let config = crate::vless::VlessServerConfig {
            allow_private_destinations: true,
            listen: format!("127.0.0.1:{server_port}").parse().unwrap(),
            user_id: "a3482e88-686a-4a58-8126-99c9df64b7bf".to_string(),
            users: Vec::new(),
            tls: false,
            cert_path: Default::default(),
            key_path: Default::default(),
            certificates: Vec::new(),
            key: None,
            flow: "xtls-rprx-vision".to_string(),
            reality: Some(crate::reality::RealityServerConfig {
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
            }),
            transport: Default::default(),
            ech: None,
            decryption,
            multiplex: Default::default(),
        };
        let server_task = tokio::spawn(crate::vless::run_vless_server(config));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let xray_config = serde_json::json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
                "settings": {"udp": false}
            }],
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "address": "127.0.0.1", "port": server_port,
                    "id": "a3482e88-686a-4a58-8126-99c9df64b7bf",
                    "encryption": encryption, "flow": "xtls-rprx-vision"
                },
                "streamSettings": {
                    "network": "tcp", "security": "reality",
                    "realitySettings": {
                        "serverName": "www.example.com", "fingerprint": "chrome",
                        "publicKey": b64(&public), "shortId": hex::encode(short_id)
                    }
                }
            }]
        });
        let dir = std::env::temp_dir().join(format!(
            "aerion-xray-vision-direct-{}-{mode}",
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
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        tokio::time::sleep(Duration::from_millis(500)).await;

        for attempt in 0..2 {
            // SOCKS connect to the inner TLS echo server.
            let mut socks = tokio::net::TcpStream::connect(("127.0.0.1", socks_port))
                .await
                .unwrap();
            socks.write_all(&[5, 1, 0]).await.unwrap();
            let mut greeting = [0u8; 2];
            socks.read_exact(&mut greeting).await.unwrap();
            let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
            request.extend_from_slice(&echo_port.to_be_bytes());
            socks.write_all(&request).await.unwrap();
            let mut reply = [0u8; 10];
            socks.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 0, "SOCKS connect failed mode={mode}");

            let client_config = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify))
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
            let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            let mut tls = tokio::time::timeout(
                Duration::from_secs(20),
                connector.connect(server_name, socks),
            )
            .await
            .expect("inner TLS handshake timed out")
            .unwrap();
            // Several large writes after the handshake exercise direct
            // copy in both directions.
            for round in 0..4 {
                let payload: Vec<u8> = (0..50_000).map(|i| ((i + round * 7) % 251) as u8).collect();
                tls.write_all(&payload).await.unwrap_or_else(|e| {
                    panic!("write mode={mode} attempt={attempt} round={round}: {e}")
                });
                tls.flush().await.unwrap();
                let mut received = vec![0u8; payload.len()];
                tokio::time::timeout(Duration::from_secs(20), tls.read_exact(&mut received))
                    .await
                    .expect("inner TLS echo timed out")
                    .unwrap_or_else(|e| {
                        panic!("echo mode={mode} attempt={attempt} round={round}: {e}")
                    });
                assert_eq!(
                    received, payload,
                    "mode={mode} attempt={attempt} round={round}"
                );
            }
        }
        drop(child);
        server_task.abort();
    }
}

#[test]
fn full_ticket_table_does_not_evict_existing_tickets() -> Result<()> {
    let (server_config, _) = key_pair("native", "600s", "0rtt", false);
    let server = VlessEncryptionServer::parse(&server_config)?.context("server")?;
    let ticket = |index: usize| {
        let mut ticket = [0u8; TICKET_LEN];
        ticket[..8].copy_from_slice(&(index as u64).to_be_bytes());
        ticket
    };
    for index in 0..MAX_SESSIONS {
        server.store_session(ticket(index), vec![1u8; 64], 600);
    }
    // One more (unauthenticated) handshake must not flush the
    // oldest legitimate ticket; it simply gets no stored ticket.
    server.store_session(ticket(MAX_SESSIONS), vec![2u8; 64], 600);
    let sessions = lock_unpoisoned(&server.sessions);
    assert_eq!(sessions.len(), MAX_SESSIONS);
    assert!(sessions.contains_key(&ticket(0)), "oldest ticket evicted");
    assert!(!sessions.contains_key(&ticket(MAX_SESSIONS)));
    Ok(())
}

#[test]
fn handshake_timeout_covers_padding_gaps() {
    // Gaps: 10000 + 5000 max = 15s total, over the 15s server
    // base once both sides' padding is counted.
    let config = PaddingConfig::parse("100-35-100.100-0-10000.100-0-100.100-0-5000").unwrap();
    assert_eq!(config.total_max_gap_ms, 15_000);
    assert_eq!(
        config.handshake_timeout(SERVER_HANDSHAKE_TIMEOUT),
        Duration::from_secs(45)
    );
    let plain = PaddingConfig::parse("").unwrap();
    assert_eq!(
        plain.handshake_timeout(SERVER_HANDSHAKE_TIMEOUT),
        SERVER_HANDSHAKE_TIMEOUT
    );
}

#[tokio::test]
async fn audit31_oversized_client_pfs_sealed_length_rejected() {
    // audit31 M31-X1 root fix: the sealed client PFS segment
    // is exactly CLIENT_PFS_LEN + AEAD tag (1216 + 16 = 1232).
    // The old lower-bound check let a peer seal an over-long
    // PFS plaintext (up to the u16 length cap) and pad the
    // handshake out past pre-auth accounting thresholds.
    assert_eq!(CLIENT_PFS_LEN, 1216);
    assert_eq!(CLIENT_PFS_SEALED_LEN, 1232);

    // X25519-auth native server, so the test can craft a
    // valid NFS hello (IV + ephemeral relay + sealed length)
    // by hand and vary only the sealed PFS length. The
    // segment body is never sent: rejection must happen on
    // the length alone, before the server reads it.
    let server_secret = X25519Secret::from(random_bytes::<32>().unwrap());
    let server_public = X25519PublicKey::from(&server_secret).to_bytes();
    let decryption = format!(
        "mlkem768x25519plus.native.600s.{}",
        b64(&server_secret.to_bytes())
    );
    let server = VlessEncryptionServer::parse(&decryption).unwrap().unwrap();

    for length in [CLIENT_PFS_SEALED_LEN + 1, 65535, CLIENT_PFS_SEALED_LEN - 1] {
        let iv = random_bytes::<IV_LEN>().unwrap();
        let ephemeral = X25519Secret::from(random_bytes::<32>().unwrap());
        let relay = X25519PublicKey::from(&ephemeral).to_bytes();
        let nfs_key = x25519_agree(&ephemeral, &server_public).unwrap();
        let mut nfs_aead = AeadState::new(&iv, &nfs_key, AeadKind::Aes256Gcm);
        let mut hello = Vec::new();
        hello.extend_from_slice(&iv);
        hello.extend_from_slice(&relay);
        hello.extend_from_slice(&seal_length(&mut nfs_aead, length));

        let (mut raw_client, raw_server) = tokio::io::duplex(64 * 1024);
        let server_clone = server.clone();
        let server_task = tokio::spawn(async move { server_clone.accept(raw_server, None).await });
        raw_client.write_all(&hello).await.unwrap();
        raw_client.flush().await.unwrap();
        let error = server_task
            .await
            .unwrap()
            .expect_err("non-1232 sealed PFS length must be rejected");
        assert!(
            error
                .to_string()
                .contains("invalid VLESS encryption client PFS material length"),
            "length {length}: unexpected error {error:#}"
        );
        drop(raw_client);
    }
}
