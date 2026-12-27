use super::*;

#[tokio::test]
async fn websocket_frame_roundtrip() -> Result<()> {
    let frame = build_frame(OPCODE_BINARY, b"hello", true)?;
    let decoded = read_frame(&mut frame.as_slice()).await?.context("frame")?;
    assert_eq!(decoded.opcode, OPCODE_BINARY);
    assert_eq!(decoded.payload, b"hello");
    Ok(())
}

#[tokio::test]
async fn websocket_backpressure_sends_each_frame_once() -> Result<()> {
    for role in [WebSocketRole::Client, WebSocketRole::Server] {
        let (stream, mut peer) = tokio::io::duplex(32);
        let mut stream = WebSocketStream::new(stream, role);
        let payload = (0..65536).map(|i| i as u8).collect::<Vec<_>>();
        let send = async {
            stream.write_all(&payload).await?;
            stream.write_all(b"next-frame").await?;
            stream.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        };
        let receive = async {
            let mut received = Vec::new();
            while received.len() < payload.len() {
                let frame = read_frame(&mut peer).await?.context("data frame")?;
                assert_eq!(frame.opcode, OPCODE_BINARY);
                assert!(!frame.payload.is_empty());
                received.extend(frame.payload);
            }
            assert_eq!(received, payload);
            let second = read_frame(&mut peer).await?.context("second frame")?;
            assert_eq!(second.payload, b"next-frame");
            let close = read_frame(&mut peer).await?.context("close frame")?;
            assert_eq!(close.opcode, OPCODE_CLOSE);
            Ok::<(), anyhow::Error>(())
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::try_join!(send, receive)
        })
        .await??;
    }
    Ok(())
}

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/performance/websocket.rs"
));

#[tokio::test]
async fn oversized_control_frame_is_rejected() {
    // Ping frame declaring a 126-byte payload (over the RFC 6455
    // 125-byte control limit), with no payload following.
    let frame = [0x89u8, 126, 0, 126];
    let error = match read_frame(&mut frame.as_slice()).await {
        Ok(_) => panic!("oversized control frame must fail"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("control frame"));
}

#[tokio::test]
async fn declared_huge_frame_with_truncated_payload_errors() {
    // Binary frame declaring 16 MiB but delivering 3 bytes.
    let mut frame = vec![0x82u8, 127];
    frame.extend_from_slice(&(16u64 * 1024 * 1024).to_be_bytes());
    frame.extend_from_slice(b"abc");
    assert!(read_frame(&mut frame.as_slice()).await.is_err());
}
