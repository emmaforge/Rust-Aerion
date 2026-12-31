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

#[tokio::test]
async fn ping_is_answered_with_pong_and_mask_direction_enforced() -> Result<()> {
    // Server role: client ping (masked) gets a pong echo.
    let (stream, mut peer) = tokio::io::duplex(4096);
    let mut stream = WebSocketStream::new(stream, WebSocketRole::Server);
    peer.write_all(&build_frame(OPCODE_PING, b"hb", true)?)
        .await?;
    let pong = tokio::time::timeout(std::time::Duration::from_secs(2), read_frame(&mut peer))
        .await??
        .context("pong frame")?;
    assert_eq!(pong.opcode, OPCODE_PONG);
    assert_eq!(pong.payload, b"hb");
    // Unmasked client data frame must be rejected (read errors).
    peer.write_all(&build_frame(OPCODE_BINARY, b"x", false)?)
        .await?;
    let mut buffer = [0u8; 8];
    assert!(stream.read(&mut buffer).await.is_err());
    Ok(())
}

/// Slow-client backpressure is byte-budgeted (~4 MiB queued),
/// not 64 frames: writing 8 MiB to a peer that never reads must
/// stall well before all of it is accepted, then complete
/// intact once the peer drains.
#[tokio::test]
async fn websocket_writer_byte_budget_backpressures_slow_peer() -> Result<()> {
    let (stream, mut peer) = tokio::io::duplex(1024);
    let mut stream = WebSocketStream::new(stream, WebSocketRole::Server);
    let chunk = vec![0x5au8; 1024 * 1024];
    let writer = tokio::spawn(async move {
        for _ in 0..8 {
            stream.write_all(&chunk).await?;
        }
        stream.shutdown().await?;
        Ok::<(), std::io::Error>(())
    });
    // Give the writer task ample time to fill every queue it
    // can: with only the old 64-frame queue all 8 MiB would be
    // accepted immediately.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !writer.is_finished(),
        "8 MiB to a non-reading peer must backpressure at the byte budget"
    );
    // Drain: all bytes arrive intact, then close.
    let mut received = 0usize;
    loop {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), read_frame(&mut peer))
            .await??
            .context("frame")?;
        match frame.opcode {
            OPCODE_BINARY => {
                assert!(frame.payload.iter().all(|byte| *byte == 0x5a));
                received += frame.payload.len();
            }
            OPCODE_CLOSE => break,
            other => panic!("unexpected opcode {other}"),
        }
    }
    assert_eq!(received, 8 * 1024 * 1024);
    writer.await??;
    Ok(())
}

#[test]
fn text_utf8_validation_is_incremental_and_bounded() {
    // Split multi-byte sequence across fragments validates and
    // keeps only the incomplete tail.
    let mut tail = Vec::new();
    validate_text_chunk(&mut tail, "héllo".as_bytes()[..2].as_ref(), false).unwrap();
    assert!(tail.len() <= 3);
    validate_text_chunk(&mut tail, "héllo".as_bytes()[2..].as_ref(), true).unwrap();
    assert!(tail.is_empty());
    // Endless valid fragments never accumulate state.
    for _ in 0..1000 {
        validate_text_chunk(&mut tail, &[b'a'; 65536], false).unwrap();
        assert!(tail.is_empty());
    }
    validate_text_chunk(&mut tail, b"", true).unwrap();
    // Invalid byte and truncated final sequence both fail.
    assert!(validate_text_chunk(&mut tail, &[0xff], true).is_err());
    let mut tail = Vec::new();
    assert!(validate_text_chunk(&mut tail, &[0xc3], true).is_err());
}
