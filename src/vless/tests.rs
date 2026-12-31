use super::*;

const UUID: &str = "a3482e88-686a-4a58-8126-99c9df64b7bf";

#[tokio::test]
async fn revoked_idle_vision_closes_both_tcp_writers() -> Result<()> {
    let incoming = TcpListener::bind("127.0.0.1:0").await?;
    let local = TcpStream::connect(incoming.local_addr()?).await?;
    let (stream, _) = incoming.accept().await?;
    let outgoing = TcpListener::bind("127.0.0.1:0").await?;
    let remote = TcpStream::connect(outgoing.local_addr()?).await?;
    let (mut target, _) = outgoing.accept().await?;
    let core = ProxyCore::from_credentials("secret", &[]);
    let session = core.authenticate("secret").await?;
    let relay = tokio::spawn(relay_vision_server_counted(
        Some(Box::new(stream) as BoxedVlessStream),
        Box::pin(remote),
        session,
        parse_uuid(UUID)?,
        Arc::new(VisionControl::default()),
        None,
        Vec::new(),
    ));
    core.cancel_all_sessions();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        assert!(relay.await?.is_err());
        let mut local = local;
        assert_eq!(local.read(&mut [0u8; 1]).await?, 0);
        assert_eq!(target.read(&mut [0u8; 1]).await?, 0);
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn request_roundtrip() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 443);
    let mut bytes = Vec::new();
    write_vless_request(&mut bytes, &parse_uuid(UUID)?, CMD_TCP, &target, "").await?;
    let request = read_vless_request(&mut bytes.as_slice()).await?;
    assert_eq!(request.user, parse_uuid(UUID)?);
    assert_eq!(request.command, CMD_TCP);
    assert_eq!(request.target, target);
    Ok(())
}

#[tokio::test]
async fn udp_association_closes_when_idle() -> Result<()> {
    let (client, server) = tokio::io::duplex(4096);
    let core = ProxyCore::from_credentials("secret", &[]);
    let session = core.authenticate("secret").await?;
    let target = ProxyTarget::Ip("127.0.0.1:53".parse()?);
    // Client stays open but never sends a frame: the relay
    // must end on its own instead of pinning the association.
    let relay = relay_vless_udp_with_idle_timeout(
        server,
        target,
        session,
        std::time::Duration::from_millis(50),
    );
    tokio::time::timeout(std::time::Duration::from_secs(2), relay).await??;
    drop(client);
    Ok(())
}

#[test]
fn lookup_vless_user_resolves_each_of_many_users() -> Result<()> {
    let other = "b3482e88-686a-4a58-8126-99c9df64b7bf";
    let core = ProxyCore::new(vec![
        crate::core::CoreUser::password("alice", UUID),
        crate::core::CoreUser::password("bob", other),
    ])?;
    let users = core.uuid_credentials()?;
    assert_eq!(
        lookup_vless_user(&users, &parse_uuid(UUID)?).as_deref(),
        Some(UUID)
    );
    assert_eq!(
        lookup_vless_user(&users, &parse_uuid(other)?).as_deref(),
        Some(other)
    );
    assert!(
        lookup_vless_user(&users, &parse_uuid("c3482e88-686a-4a58-8126-99c9df64b7bf")?).is_none()
    );
    // Rotation removes the old UUID from the snapshot map.
    core.replace_users(vec![crate::core::CoreUser::password("bob", other)])?;
    let users = core.uuid_credentials()?;
    assert!(lookup_vless_user(&users, &parse_uuid(UUID)?).is_none());
    assert_eq!(
        lookup_vless_user(&users, &parse_uuid(other)?).as_deref(),
        Some(other)
    );
    Ok(())
}

/// Pipelined UDP: 20 frames sent back-to-back against a target
/// that answers each after 50ms must complete in roughly one
/// RTT, not 20 (the old strict ping-pong took ~1s here).
#[tokio::test]
#[ignore = "sandbox blocks UDP send (EPERM); run on a real host"]
async fn udp_association_pipelines_frames() -> Result<()> {
    let echo = UdpSocket::bind("127.0.0.1:0").await?;
    let echo_addr = echo.local_addr()?;
    let echo = Arc::new(echo);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65536];
        while let Ok((read, peer)) = echo.recv_from(&mut buffer).await {
            let payload = buffer[..read].to_vec();
            let echo = echo.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                let _ = echo.send_to(&payload, peer).await;
            });
        }
    });
    let (mut client, server) = tokio::io::duplex(65536);
    let core = ProxyCore::from_credentials("secret", &[]);
    let session = core.authenticate("secret").await?;
    let relay = tokio::spawn(relay_vless_udp_with_idle_timeout(
        server,
        ProxyTarget::Ip(echo_addr),
        session,
        std::time::Duration::from_secs(10),
    ));
    let started = std::time::Instant::now();
    for index in 0..20u8 {
        write_vless_udp_frame(&mut client, &[index; 1200]).await?;
    }
    let mut seen = [false; 20];
    for _ in 0..20 {
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            read_vless_udp_frame(&mut client),
        )
        .await??
        .context("response frame")?;
        assert_eq!(response.len(), 1200);
        seen[response[0] as usize] = true;
    }
    assert!(seen.iter().all(|seen| *seen));
    assert!(
        started.elapsed() < std::time::Duration::from_millis(600),
        "pipelined UDP took {:?}; ping-pong would take ~1s",
        started.elapsed()
    );
    relay.abort();
    Ok(())
}

#[test]
fn malformed_addons_length_overflow_is_an_error_not_a_panic() {
    // Field 1, wire type 2, then varint(u64::MAX) as the length:
    // pre-auth input that used to overflow cursor + len.
    let mut addons = vec![0x0a];
    addons.extend_from_slice(&[0xff; 9]);
    addons.push(0x01);
    assert!(decode_flow_addon(&addons).is_err());
    // Length within u64 but beyond the buffer.
    assert!(decode_flow_addon(&[0x0a, 0x7f, b'x']).is_err());
}

/// Vision client uplink billing: a chunk whose write fails is
/// refunded whole (encode happens before charging, so an
/// encode failure likewise never bills); a delivered chunk
/// bills exactly its payload length.
#[tokio::test]
async fn vision_client_uplink_write_failure_refunds() -> Result<()> {
    struct FailingWriter;
    impl AsyncWrite for FailingWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "failing writer",
            )))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    let core = ProxyCore::from_credentials("secret", &[]);
    let session = core.authenticate("secret").await?;
    let user = parse_uuid(UUID)?;
    let mut encoder =
        vless_vision::VisionEncoder::with_control(user, Arc::new(VisionControl::default()));
    let payload = b"vision-uplink-payload";
    let mut failing = FailingWriter;
    assert!(
        write_vision_client_uplink_counted(&mut failing, &mut encoder, &session, payload)
            .await
            .is_err()
    );
    let snapshot = core.snapshot().await;
    assert_eq!(snapshot.len(), 1);
    assert_eq!(
        snapshot[0].upload_bytes, 0,
        "failed Vision uplink chunk must be refunded"
    );
    // Delivered chunk bills exactly the payload length.
    let mut sink = Vec::new();
    write_vision_client_uplink_counted(&mut sink, &mut encoder, &session, payload).await?;
    assert!(!sink.is_empty());
    let snapshot = core.snapshot().await;
    assert_eq!(snapshot[0].upload_bytes, payload.len() as u64);
    Ok(())
}
