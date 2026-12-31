use super::*;

#[tokio::test]
async fn mux_frame_roundtrip() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 443);
    let bytes = encode_frame(
        7,
        STATUS_NEW,
        Some(&FrameTarget {
            network: TargetNetwork::Tcp,
            destination: target.clone(),
        }),
        b"abc",
        false,
    )?;
    let frame = read_frame(&mut bytes.as_slice()).await?.context("frame")?;
    assert_eq!(frame.session_id, 7);
    assert_eq!(frame.status, STATUS_NEW);
    assert_eq!(frame.payload, b"abc");
    assert_eq!(frame.target.expect("target").destination, target);
    Ok(())
}

#[tokio::test]
async fn xudp_session_zero_udp_frame_is_accepted_tcp_is_not() -> Result<()> {
    // XUDP frames carry session id 0 (+ GlobalID tail on NEW).
    let udp_target = FrameTarget {
        network: TargetNetwork::Udp,
        destination: ProxyTarget::Domain("example.com".to_string(), 53),
    };
    let mut bytes = encode_frame(0, STATUS_NEW, Some(&udp_target), b"dns", false)?;
    // Append the 8-byte GlobalID into the metadata tail the way
    // the XUDP encoder does: rebuild metadata length +8.
    let metadata_len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    let payload_at = 2 + metadata_len;
    let new_len = (metadata_len + 8) as u16;
    bytes[0..2].copy_from_slice(&new_len.to_be_bytes());
    for _ in 0..8 {
        bytes.insert(payload_at, 0xAB);
    }
    let frame = read_frame(&mut bytes.as_slice()).await?.context("frame")?;
    assert_eq!(frame.session_id, 0);
    assert_eq!(frame.payload, b"dns");

    let tcp_target = FrameTarget {
        network: TargetNetwork::Tcp,
        destination: ProxyTarget::Domain("example.com".to_string(), 443),
    };
    let bytes = encode_frame(0, STATUS_NEW, Some(&tcp_target), b"abc", false)?;
    assert!(read_frame(&mut bytes.as_slice()).await.is_err());
    Ok(())
}

/// A rate-limited substream must not head-of-line block other
/// substreams: its uplink worker parks in the limiter wait
/// while the frame reader keeps serving the fast substream.
/// (The old serial relay recorded+waited in the reader itself,
/// so the echo below waited for every queued frame's refill.)
#[tokio::test]
async fn slow_substream_does_not_block_fast_substream() -> Result<()> {
    use crate::core::{CoreUser, ProxyCore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Sink target: reads and discards.
    let sink_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let sink_addr = sink_listener.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = sink_listener.accept().await {
            let mut buf = [0u8; 4096];
            while matches!(stream.read(&mut buf).await, Ok(read) if read > 0) {}
        }
    });
    // Echo target.
    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let echo_addr = echo_listener.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        if stream.write_all(&buf[..read]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    // 32 KiB/s upload: 64 KiB burst, then each 16 KiB frame
    // waits ~0.5 s. Twelve frames would park a serial reader
    // for ~4 s before it ever saw the fast substream.
    let mut user = CoreUser::password("u1", "secret");
    user.upload_limit_bps = Some(32 * 1024);
    let core = ProxyCore::new(vec![user])?;
    let session = core.authenticate("secret").await?;

    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let server_task = tokio::spawn(relay_server(server, session));

    let frame = |id: u16, status: u8, target: Option<SocketAddr>, payload: &[u8]| {
        encode_frame(
            id,
            status,
            target
                .map(|addr| FrameTarget {
                    network: TargetNetwork::Tcp,
                    destination: ProxyTarget::Ip(addr),
                })
                .as_ref(),
            payload,
            false,
        )
    };
    client
        .write_all(&frame(1, STATUS_NEW, Some(sink_addr), &[])?)
        .await?;
    for _ in 0..12 {
        client
            .write_all(&frame(1, STATUS_KEEP, None, &vec![7u8; 16 * 1024])?)
            .await?;
    }
    let started = std::time::Instant::now();
    client
        .write_all(&frame(2, STATUS_NEW, Some(echo_addr), b"ping")?)
        .await?;

    let echoed = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let Some(frame) = read_frame(&mut client).await? else {
                bail!("mux stream closed before echo");
            };
            if frame.session_id == 2 && frame.payload == b"ping" {
                return Ok::<(), anyhow::Error>(());
            }
        }
    })
    .await
    .context("fast substream blocked behind rate-limited substream")?;
    echoed?;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "echo took {:?}",
        started.elapsed()
    );
    drop(client);
    server_task.abort();
    Ok(())
}

/// A NEW whose target dial fails ends only that substream
/// (END with has_error); the mux connection and later substreams
/// keep working.
#[tokio::test]
async fn failed_new_ends_only_that_substream() -> Result<()> {
    use crate::core::{CoreUser, ProxyCore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let echo_addr = echo_listener.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = echo_listener.accept().await {
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        if stream.write_all(&buf[..read]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });
    // A port with nothing listening: dial is refused.
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = dead.local_addr()?;
    drop(dead);

    let core = ProxyCore::new(vec![CoreUser::password("u1", "secret")])?;
    let session = core.authenticate("secret").await?;
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(relay_server(server, session));
    let frame = |id: u16, status: u8, target: SocketAddr, payload: &[u8]| {
        encode_frame(
            id,
            status,
            Some(&FrameTarget {
                network: TargetNetwork::Tcp,
                destination: ProxyTarget::Ip(target),
            }),
            payload,
            false,
        )
    };
    client
        .write_all(&frame(1, STATUS_NEW, dead_addr, b"boom")?)
        .await?;
    client
        .write_all(&frame(2, STATUS_NEW, echo_addr, b"ping")?)
        .await?;
    let mut saw_error_end = false;
    let mut saw_echo = false;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !(saw_error_end && saw_echo) {
            let Some(frame) = read_frame(&mut client).await? else {
                bail!("mux stream closed early");
            };
            if frame.session_id == 1 && frame.status == STATUS_END && frame.has_error {
                saw_error_end = true;
            }
            if frame.session_id == 2 && frame.payload == b"ping" {
                saw_echo = true;
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("failed NEW was not isolated")??;
    drop(client);
    server_task.abort();
    Ok(())
}

/// Registration after shutdown must abort immediately: the
/// downlink task is spawned after dialling, and a shutdown
/// landing before it registers used to leave it orphaned.
#[tokio::test]
async fn abort_registered_after_shutdown_aborts_immediately() {
    let (uplink, _rx) = mpsc::channel::<UplinkFrame>(1);
    let entry = SessionEntry {
        generation: 1,
        uplink,
        aborts: Mutex::new(AbortList::default()),
        _stream_permit: crate::admission::try_acquire_stream().expect("stream permit"),
    };
    entry.shutdown().await;
    assert!(entry.is_shutdown());
    let late = tokio::spawn(std::future::pending::<()>());
    entry.add_abort(late.abort_handle());
    let joined = tokio::time::timeout(std::time::Duration::from_secs(2), late)
        .await
        .expect("late-registered task was not aborted");
    assert!(joined.expect_err("task should be cancelled").is_cancelled());
}

/// Downlink EOF sends END and aborts the uplink: frames still
/// queued behind the rate limiter must not be written or
/// billed afterwards.
#[tokio::test]
async fn downlink_eof_aborts_queued_uplink() -> Result<()> {
    use crate::core::{CoreUser, ProxyCore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Target: accept, immediately half-close (downlink EOF),
    // then count everything the uplink still manages to send.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = listener.local_addr()?;
    let (count_tx, mut count_rx) = tokio::sync::mpsc::channel::<usize>(64);
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.shutdown().await;
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        if count_tx.send(read).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    // 16 KiB/s upload with the 64 KiB minimum burst: the first
    // four 16 KiB frames pass, the rest park in the limiter.
    let mut user = CoreUser::password("u1", "secret");
    user.upload_limit_bps = Some(16 * 1024);
    let core = ProxyCore::new(vec![user])?;
    let session = core.authenticate("secret").await?;
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let server_task = tokio::spawn(relay_server(server, session));
    let frame = |status: u8, target: Option<SocketAddr>, payload: &[u8]| {
        encode_frame(
            1,
            status,
            target
                .map(|addr| FrameTarget {
                    network: TargetNetwork::Tcp,
                    destination: ProxyTarget::Ip(addr),
                })
                .as_ref(),
            payload,
            false,
        )
    };
    client
        .write_all(&frame(
            STATUS_NEW,
            Some(target_addr),
            &vec![7u8; 16 * 1024],
        )?)
        .await?;
    for _ in 0..7 {
        client
            .write_all(&frame(STATUS_KEEP, None, &vec![7u8; 16 * 1024])?)
            .await?;
    }
    // Wait for the END that follows downlink EOF.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let Some(frame) = read_frame(&mut client).await? else {
                bail!("mux stream closed before END");
            };
            if frame.session_id == 1 && frame.status == STATUS_END {
                return Ok::<(), anyhow::Error>(());
            }
        }
    })
    .await
    .context("no END after downlink EOF")??;
    // Give the limiter time to refill several frames' worth;
    // without the uplink abort the queued frames would now be
    // written (and billed) one per second.
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    let mut received = 0usize;
    while let Ok(read) = count_rx.try_recv() {
        received += read;
    }
    assert!(
        received <= 64 * 1024,
        "uplink kept sending after END: {received} bytes reached target"
    );
    let snapshots = core.snapshot().await;
    let uploaded: u64 = snapshots.iter().map(|snap| snap.upload_bytes).sum();
    assert!(
        uploaded <= 64 * 1024,
        "uplink kept billing after END: {uploaded} bytes"
    );
    drop(client);
    server_task.abort();
    Ok(())
}
