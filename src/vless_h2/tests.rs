use super::*;

#[tokio::test]
async fn grpc_frame_roundtrip() -> Result<()> {
    let encoded = encode_grpc_frame(b"hello");
    let decoded = read_grpc_frame(&mut encoded.as_ref())
        .await?
        .context("frame")?;
    assert_eq!(decoded, b"hello");
    Ok(())
}

#[tokio::test]
async fn serves_reused_and_concurrent_h2_streams() -> Result<()> {
    for grpc in [false, true] {
        let (client_io, server_io) = duplex(4096);
        let transport = if grpc {
            VlessTransportConfig::grpc(Some("Echo".into()), None, vec![])
        } else {
            VlessTransportConfig::http2(Some("/echo".into()), None, vec![])
        };
        let config = transport.clone();
        let server = tokio::spawn(async move {
            serve(server_io, &config, |mut stream| async move {
                let mut payload = [0; 5];
                stream.read_exact(&mut payload).await?;
                stream.write_all(&payload).await?;
                stream.shutdown().await?;
                Ok(())
            })
            .await
        });
        let (mut client, connection) = h2::client::handshake(client_io).await?;
        let driver = tokio::spawn(connection);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for _ in 0..2 {
                let mut tasks = tokio::task::JoinSet::new();
                for _ in 0..4 {
                    client = client.ready().await?;
                    let (response, body) = client.send_request(
                        build_client_request("POST", "example.com", &transport, grpc)?,
                        false,
                    )?;
                    let dummy = tokio::spawn(std::future::pending::<()>());
                    let mut stream =
                        stream_from_client_parts(response, body, grpc, dummy.abort_handle());
                    tasks.spawn(async move {
                        stream.write_all(b"hello").await?;
                        let mut payload = [0; 5];
                        stream.read_exact(&mut payload).await?;
                        assert_eq!(&payload, b"hello");
                        Ok::<_, anyhow::Error>(())
                    });
                }
                while let Some(result) = tasks.join_next().await {
                    result??;
                }
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        server.abort();
        driver.abort();
    }
    Ok(())
}

#[tokio::test]
async fn declared_huge_grpc_frame_with_truncated_payload_errors() {
    let mut frame = vec![0u8];
    frame.extend_from_slice(&(16u32 * 1024 * 1024).to_be_bytes());
    frame.extend_from_slice(b"abc");
    assert!(read_grpc_frame(&mut frame.as_slice()).await.is_err());
}

#[tokio::test]
async fn oversized_header_list_is_rejected_before_handler() -> Result<()> {
    let (client_io, server_io) = duplex(64 * 1024);
    let transport = VlessTransportConfig::http2(Some("/echo".into()), None, vec![]);
    let config = transport.clone();
    let handler_called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handler_flag = handler_called.clone();
    let server = tokio::spawn(async move {
        serve(server_io, &config, move |_stream| {
            let handler_flag = handler_flag.clone();
            async move {
                handler_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
        })
        .await
    });
    let (mut client, connection) = h2::client::handshake(client_io).await?;
    let driver = tokio::spawn(connection);
    let request = http::Request::builder()
        .method("POST")
        .uri("https://example.com/echo")
        .header(http::header::HOST, "example.com")
        .header("x-pad", "a".repeat(MAX_HEADER_LIST_SIZE as usize + 1024))
        .body(())?;
    client = client.ready().await?;
    let (response, _body) = client.send_request(request, true)?;
    // Over the 1 MiB header-list cap the h2 layer answers 431
    // (or resets the stream); it must never reach the handler
    // as a normal 200 tunnel.
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), response).await?;
    if let Ok(response) = outcome {
        assert_ne!(
            response.status(),
            http::StatusCode::OK,
            "oversized header list must not be accepted"
        )
    }
    assert!(
        !handler_called.load(std::sync::atomic::Ordering::Relaxed),
        "handler must not run for an oversized header list"
    );
    server.abort();
    driver.abort();
    Ok(())
}
