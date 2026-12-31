use super::*;
use crate::core::{CoreUser, ProxyCore};
use tokio::io::{BufWriter, duplex};
use tokio::time::{Duration, timeout};

#[test]
fn relay_buffer_starts_small_grows_to_max_and_pools() {
    let mut buffer = RelayBuffer::acquire();
    assert_eq!(buffer.0.len(), RELAY_BUFFER_INITIAL);
    buffer.grow_if_full(RELAY_BUFFER_INITIAL - 1);
    assert_eq!(buffer.0.len(), RELAY_BUFFER_INITIAL);
    buffer.grow_if_full(RELAY_BUFFER_INITIAL);
    assert_eq!(buffer.0.len(), RELAY_BUFFER_INITIAL * 2);
    while buffer.0.len() < RELAY_BUFFER_MAX {
        let len = buffer.0.len();
        buffer.grow_if_full(len);
        assert_eq!(buffer.0.len(), (len * 2).min(RELAY_BUFFER_MAX));
    }
    buffer.grow_if_full(RELAY_BUFFER_MAX);
    assert_eq!(buffer.0.len(), RELAY_BUFFER_MAX);
    drop(buffer);
    // Pooled buffer is reused but reset to the initial size.
    let reused = RelayBuffer::acquire();
    assert_eq!(reused.0.len(), RELAY_BUFFER_INITIAL);
}

#[tokio::test]
async fn revocation_closes_idle_relays() -> Result<()> {
    let core = ProxyCore::new(vec![CoreUser::password("user", "secret")])?;
    let session = core.authenticate("secret").await?;
    let (mut client, mut left) = duplex(64);
    let (mut remote, mut right) = duplex(64);
    let task = tokio::spawn(async move {
        relay_bidirectional_counted(&mut left, &mut right, session, "test").await
    });
    core.replace_users(Vec::new())?;
    assert!(timeout(Duration::from_secs(2), task).await??.is_err());
    assert_eq!(client.read(&mut [0u8; 1]).await?, 0);
    assert_eq!(remote.read(&mut [0u8; 1]).await?, 0);
    Ok(())
}

#[tokio::test]
async fn buffered_writers_flush_without_waiting_for_fin() -> Result<()> {
    let (mut client, left) = duplex(64);
    let (mut remote, right) = duplex(64);
    let (lr, lw) = tokio::io::split(left);
    let (rr, rw) = tokio::io::split(right);
    let task = tokio::spawn(relay_split_counted(
        lr,
        BufWriter::new(lw),
        rr,
        BufWriter::new(rw),
        CoreSession::disabled(),
        "test",
    ));
    client.write_all(b"hello").await?;
    let mut bytes = [0; 5];
    timeout(Duration::from_secs(2), remote.read_exact(&mut bytes)).await??;
    assert_eq!(&bytes, b"hello");
    remote.write_all(b"world").await?;
    timeout(Duration::from_secs(2), client.read_exact(&mut bytes)).await??;
    assert_eq!(&bytes, b"world");
    client.shutdown().await?;
    // Half-close: FIN propagates to the remote, the download
    // direction drains until the remote also finishes.
    assert_eq!(remote.read(&mut [0; 1]).await?, 0);
    remote.shutdown().await?;
    timeout(Duration::from_secs(2), task).await???;
    Ok(())
}

#[tokio::test]
async fn exact_full_chunk_flushes_when_next_read_blocks() -> Result<()> {
    // A chunk that exactly fills the relay buffer defers its flush;
    // with no further data the deferred flush must still run
    // instead of leaving the bytes in the buffered writer.
    let (mut client, left) = duplex(RELAY_BUFFER_INITIAL * 2);
    let (mut remote, right) = duplex(RELAY_BUFFER_INITIAL * 2);
    let (lr, lw) = tokio::io::split(left);
    let (rr, rw) = tokio::io::split(right);
    let task = tokio::spawn(relay_split_counted(
        lr,
        BufWriter::with_capacity(RELAY_BUFFER_INITIAL * 2, lw),
        rr,
        BufWriter::with_capacity(RELAY_BUFFER_INITIAL * 2, rw),
        CoreSession::disabled(),
        "exact-full",
    ));
    let payload = vec![7u8; RELAY_BUFFER_INITIAL];
    client.write_all(&payload).await?;
    let mut received = vec![0u8; RELAY_BUFFER_INITIAL];
    timeout(Duration::from_secs(2), remote.read_exact(&mut received)).await??;
    assert_eq!(received, payload);
    client.shutdown().await?;
    remote.shutdown().await?;
    timeout(Duration::from_secs(2), task).await???;
    Ok(())
}

#[tokio::test]
async fn either_fin_half_closes_and_preserves_accounting() -> Result<()> {
    let core = ProxyCore::new(vec![CoreUser::password("user", "secret")])?;
    let session = core.authenticate("secret").await?;
    let (mut client, mut left) = duplex(64);
    let (mut remote, mut right) = duplex(64);
    let task = tokio::spawn(async move {
        relay_bidirectional_counted(&mut left, &mut right, session, "test").await
    });
    client.write_all(b"hello").await?;
    let mut bytes = [0; 5];
    timeout(Duration::from_secs(2), remote.read_exact(&mut bytes)).await??;
    remote.shutdown().await?;
    // Download FIN reaches the client; the relay itself finishes
    // once the client side also ends (drain, not truncation).
    assert_eq!(client.read(&mut [0; 1]).await?, 0);
    client.shutdown().await?;
    timeout(Duration::from_secs(2), task).await???;
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes, 5);
    assert_eq!(stats[0].online_sessions, 0);
    Ok(())
}

#[tokio::test]
async fn simultaneous_backpressure_preserves_both_payloads_and_accounting() -> Result<()> {
    let core = ProxyCore::new(vec![CoreUser::password("user", "secret")])?;
    let session = core.authenticate("secret").await?;
    let (client, left) = duplex(17);
    let (remote, right) = duplex(19);
    let (lr, lw) = tokio::io::split(left);
    let (rr, rw) = tokio::io::split(right);
    let task = tokio::spawn(relay_split_counted(
        lr,
        BufWriter::with_capacity(4096, lw),
        rr,
        BufWriter::with_capacity(4096, rw),
        session,
        "backpressure",
    ));
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut dr, mut dw) = tokio::io::split(remote);
    let upload = (0..131072).map(|i| i as u8).collect::<Vec<_>>();
    let download = (0..65537).map(|i| (i * 7) as u8).collect::<Vec<_>>();
    let mut received_upload = vec![0; upload.len()];
    let mut received_download = vec![0; download.len()];
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(
            cw.write_all(&upload),
            dw.write_all(&download),
            dr.read_exact(&mut received_upload),
            cr.read_exact(&mut received_download),
        )?;
        cw.shutdown().await?;
        dw.shutdown().await?;
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    timeout(Duration::from_secs(2), task).await???;
    assert_eq!(received_upload, upload);
    assert_eq!(received_download, download);
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes, upload.len() as u64);
    assert_eq!(stats[0].download_bytes, download.len() as u64);
    assert_eq!(stats[0].online_sessions, 0);
    Ok(())
}

#[tokio::test]
async fn eof_flushes_the_last_buffered_payload() -> Result<()> {
    let payload = b"last buffered payload";
    let reader = payload.as_slice();
    let mut writer = BufWriter::new(Vec::new());
    let (remote, right_reader) = duplex(16);
    drop(remote);
    relay_split_counted(
        reader,
        tokio::io::sink(),
        right_reader,
        &mut writer,
        CoreSession::disabled(),
        "eof",
    )
    .await?;
    assert_eq!(writer.get_ref(), payload);
    Ok(())
}

#[tokio::test]
async fn rate_limit_wait_flushes_previously_accepted_bytes() -> Result<()> {
    let mut user = CoreUser::password("user", "secret");
    user.upload_limit_bps = Some(2);
    let core = ProxyCore::new(vec![user])?;
    let session = core.authenticate("secret").await?;
    let (mut source, left) = duplex(4);
    let (mut destination, right) = duplex(16);
    let (lr, lw) = tokio::io::split(left);
    let (rr, rw) = tokio::io::split(right);
    let task = tokio::spawn(relay_split_counted(
        lr,
        BufWriter::new(lw),
        rr,
        BufWriter::new(rw),
        session,
        "rate limit",
    ));
    source.write_all(b"abcd").await?;
    tokio::task::yield_now().await;
    source.write_all(b"efgh").await?;
    let mut bytes = [0; 4];
    timeout(Duration::from_secs(3), destination.read_exact(&mut bytes)).await??;
    assert_eq!(&bytes, b"abcd");
    destination.read_exact(&mut bytes).await?;
    assert_eq!(&bytes, b"efgh");
    source.shutdown().await?;
    destination.shutdown().await?;
    timeout(Duration::from_secs(2), task).await???;
    Ok(())
}

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/performance/relay.rs"
));

#[tokio::test]
async fn failed_write_refunds_undelivered_bytes() -> Result<()> {
    // Writer that accepts 3 bytes then errors: only the delivered
    // 3 may stay billed.
    struct FailAfter {
        remaining: usize,
    }
    impl AsyncWrite for FailAfter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if self.remaining == 0 {
                return std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "gone",
                )));
            }
            let n = self.remaining.min(buf.len());
            self.remaining -= n;
            std::task::Poll::Ready(Ok(n))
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

    let core = ProxyCore::new(vec![CoreUser::password("user", "secret")])?;
    let session = core.authenticate("secret").await?;
    let (mut client, left) = duplex(64);
    let (_remote, right) = duplex(64);
    let (lr, lw) = tokio::io::split(left);
    let (rr, _rw) = tokio::io::split(right);
    let task = tokio::spawn(relay_split_counted(
        lr,
        lw,
        rr,
        FailAfter { remaining: 3 },
        session,
        "refund",
    ));
    client.write_all(b"0123456789").await?;
    assert!(timeout(Duration::from_secs(2), task).await??.is_err());
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes, 3, "only delivered bytes billed");
    Ok(())
}

#[tokio::test]
async fn half_close_counts_both_directions_exactly() -> Result<()> {
    let core = ProxyCore::new(vec![CoreUser::password("user", "secret")])?;
    let session = core.authenticate("secret").await?;
    let (mut client, mut left) = duplex(64);
    let (mut remote, mut right) = duplex(64);
    let task = tokio::spawn(async move {
        relay_bidirectional_half_closed_counted(&mut left, &mut right, session, "hc").await
    });
    client.write_all(b"request!").await?;
    client.shutdown().await?;
    let mut bytes = [0; 8];
    timeout(Duration::from_secs(2), remote.read_exact(&mut bytes)).await??;
    assert_eq!(&bytes, b"request!");
    remote.write_all(b"response-body").await?;
    remote.shutdown().await?;
    let mut body = [0; 13];
    timeout(Duration::from_secs(2), client.read_exact(&mut body)).await??;
    assert_eq!(&body, b"response-body");
    timeout(Duration::from_secs(2), task).await???;
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes, 8);
    assert_eq!(stats[0].download_bytes, 13);
    Ok(())
}

#[test]
fn udp_buffer_acquires_requested_size_and_pools() {
    let mut buffer = UdpBuffer::acquire(1500);
    assert_eq!(buffer.len(), 1500);
    buffer[0] = 7;
    drop(buffer);
    let buffer = UdpBuffer::acquire(65535 + 512);
    assert_eq!(buffer.len(), 65535 + 512);
}

#[tokio::test]
async fn cancelled_write_refunds_unwritten_remainder() -> Result<()> {
    // Writer accepts 30 bytes, then pends forever: dropping the
    // write future (sibling direction finished / session
    // cancelled) must refund the 70 unwritten bytes.
    struct PendAfter {
        remaining: usize,
    }
    impl AsyncWrite for PendAfter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if self.remaining == 0 {
                return std::task::Poll::Pending;
            }
            let n = self.remaining.min(buf.len());
            self.remaining -= n;
            std::task::Poll::Ready(Ok(n))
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

    let core = ProxyCore::new(vec![CoreUser::password("user", "secret")])?;
    let session = core.authenticate("secret").await?;
    session.record_upload(100).await?;
    let mut writer = PendAfter { remaining: 30 };
    let buffer = [7u8; 100];
    let write = write_counted(&mut writer, &buffer, &session, true);
    assert!(timeout(Duration::from_millis(100), write).await.is_err());
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes, 30, "only written bytes stay billed");
    Ok(())
}

#[cfg(target_os = "linux")]
mod splice_tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    async fn tcp_pair() -> Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let (client, accepted) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        Ok((client, accepted.0))
    }

    #[tokio::test]
    async fn splice_relay_counts_both_directions_exactly() -> Result<()> {
        let core = ProxyCore::new(vec![CoreUser::password("user", "secret")])?;
        let session = core.authenticate("secret").await?;
        let (mut client, left) = tcp_pair().await?;
        let (mut remote, right) = tcp_pair().await?;
        let task = tokio::spawn(relay_tcp_counted(left, right, session, "splice-test"));
        let upload = vec![0x5au8; 300_000];
        let download = vec![0xa5u8; 200_000];
        let mut got_upload = vec![0u8; upload.len()];
        let mut got_download = vec![0u8; download.len()];
        let (mut cr, mut cw) = tokio::io::split(&mut client);
        let (mut dr, mut dw) = tokio::io::split(&mut remote);
        timeout(Duration::from_secs(5), async {
            tokio::try_join!(
                cw.write_all(&upload),
                dw.write_all(&download),
                dr.read_exact(&mut got_upload),
                cr.read_exact(&mut got_download),
            )?;
            cw.shutdown().await?;
            // Half-close: FIN propagates to the remote, which then
            // closes its side; only then does the relay finish.
            let mut eof = [0u8; 1];
            assert_eq!(dr.read(&mut eof).await?, 0);
            dw.shutdown().await?;
            Ok::<(), anyhow::Error>(())
        })
        .await??;
        timeout(Duration::from_secs(2), task).await???;
        assert_eq!(got_upload, upload);
        assert_eq!(got_download, download);
        let stats = core.snapshot().await;
        assert_eq!(stats[0].upload_bytes, upload.len() as u64);
        assert_eq!(stats[0].download_bytes, download.len() as u64);
        Ok(())
    }

    #[tokio::test]
    async fn splice_quota_rejection_delivers_and_bills_nothing() -> Result<()> {
        let mut user = CoreUser::password("user", "secret");
        user.quota_bytes = Some(10);
        let core = ProxyCore::new(vec![user])?;
        let session = core.authenticate("secret").await?;
        let (mut client, left) = tcp_pair().await?;
        let (mut remote, right) = tcp_pair().await?;
        let task = tokio::spawn(relay_tcp_counted(left, right, session, "splice-quota"));
        client.write_all(&[7u8; 100]).await?;
        assert!(timeout(Duration::from_secs(2), task).await??.is_err());
        let mut buf = [0u8; 100];
        assert_eq!(remote.read(&mut buf).await?, 0);
        let stats = core.snapshot().await;
        assert_eq!(stats[0].upload_bytes, 0);
        Ok(())
    }

    #[tokio::test]
    async fn splice_rate_limited_bytes_still_deliver() -> Result<()> {
        let mut user = CoreUser::password("user", "secret");
        user.upload_limit_bps = Some(4096);
        let core = ProxyCore::new(vec![user])?;
        let session = core.authenticate("secret").await?;
        let (mut client, left) = tcp_pair().await?;
        let (mut remote, right) = tcp_pair().await?;
        let task = tokio::spawn(relay_tcp_counted(left, right, session, "splice-limit"));
        client.write_all(b"abcd").await?;
        let mut bytes = [0; 4];
        timeout(Duration::from_secs(3), remote.read_exact(&mut bytes)).await??;
        assert_eq!(&bytes, b"abcd");
        client.shutdown().await?;
        let mut eof = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(2), remote.read(&mut eof)).await??,
            0
        );
        remote.shutdown().await?;
        timeout(Duration::from_secs(2), task).await???;
        let stats = core.snapshot().await;
        assert_eq!(stats[0].upload_bytes, 4);
        Ok(())
    }
}

#[tokio::test]
async fn generic_relay_drains_response_after_client_fin() -> Result<()> {
    // The M8 regression: generic counted relay used to truncate
    // the download direction the moment the client half-closed.
    let (mut client, mut left) = duplex(64);
    let (mut remote, mut right) = duplex(64);
    let task = tokio::spawn(async move {
        relay_bidirectional_counted(&mut left, &mut right, CoreSession::disabled(), "drain").await
    });
    client.write_all(b"GET / HTTP/1.0\r\n\r\n").await?;
    client.shutdown().await?;
    let mut request = [0; 18];
    timeout(Duration::from_secs(2), remote.read_exact(&mut request)).await??;
    // FIN propagated, but the response still flows back.
    assert_eq!(remote.read(&mut [0; 1]).await?, 0);
    remote.write_all(b"response-after-fin").await?;
    remote.shutdown().await?;
    let mut body = [0; 18];
    timeout(Duration::from_secs(2), client.read_exact(&mut body)).await??;
    assert_eq!(&body, b"response-after-fin");
    timeout(Duration::from_secs(2), task).await???;
    Ok(())
}

#[tokio::test]
async fn drain_gate_bounds_stalled_survivor() -> Result<()> {
    let (gate, _peer_gate) = DrainGate::pair();
    // Before peer EOF the gate is unbounded (fast path returns).
    assert_eq!(gate.gated(async { Ok::<_, anyhow::Error>(1) }).await?, 1);
    // Peer EOF marks this direction's gate (see pump wiring).
    gate.mark_done();
    let stalled = gate.gated_with(Duration::from_millis(50), async {
        tokio::time::sleep(Duration::from_secs(60)).await;
        Ok::<_, anyhow::Error>(2)
    });
    assert!(timeout(Duration::from_secs(2), stalled).await?.is_err());
    // Progress inside the bound still completes.
    let progressing = gate.gated_with(Duration::from_secs(2), async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        Ok::<_, anyhow::Error>(3)
    });
    assert_eq!(progressing.await?, 3);
    Ok(())
}

#[test]
fn half_close_env_parse_matrix() {
    assert!(parse_half_close_env(None));
    assert!(parse_half_close_env(Some("1")));
    assert!(parse_half_close_env(Some("true")));
    assert!(!parse_half_close_env(Some("0")));
    assert!(!parse_half_close_env(Some("false")));
    assert!(!parse_half_close_env(Some("off")));
    // Cached after first read: repeated calls agree.
    assert_eq!(half_close_enabled(), half_close_enabled());
}

#[tokio::test]
async fn eof_flush_is_bounded_by_timeout() -> Result<()> {
    struct PendFlush;
    impl AsyncWrite for PendFlush {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
    let mut writer = PendFlush;
    let result = timeout(
        Duration::from_secs(2),
        flush_eof(&mut writer, "test", "uplink", Duration::from_millis(50)),
    )
    .await?;
    assert!(result.is_err(), "pending EOF flush must time out, not hang");
    // A flush that completes still succeeds.
    let mut writer = BufWriter::new(Vec::new());
    writer.write_all(b"data").await?;
    flush_eof(&mut writer, "test", "uplink", Duration::from_secs(1)).await?;
    assert_eq!(writer.get_ref(), b"data");
    Ok(())
}

#[tokio::test]
async fn gated_write_progress_resets_drain_bound() -> Result<()> {
    // Accepts one byte, then pends ~30ms before accepting the
    // next: 10 bytes take ~270ms total, well over the 100ms
    // drain bound, but every segment progresses inside it.
    struct SlowWriter {
        accepted: usize,
        cooling: bool,
    }
    impl AsyncWrite for SlowWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if self.cooling {
                self.cooling = false;
                let waker = cx.waker().clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    waker.wake();
                });
                return std::task::Poll::Pending;
            }
            self.cooling = true;
            self.accepted += 1;
            std::task::Poll::Ready(Ok(1))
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
    let core = ProxyCore::new(vec![CoreUser::password("user", "secret")])?;
    let session = core.authenticate("secret").await?;
    session.record_upload(10).await?;
    let (gate, _peer_gate) = DrainGate::pair();
    gate.mark_done();
    let mut writer = SlowWriter {
        accepted: 0,
        cooling: false,
    };
    timeout(
        Duration::from_secs(2),
        write_counted_inner(
            &mut writer,
            &[7u8; 10],
            &session,
            true,
            Some((&gate, Duration::from_millis(100))),
        ),
    )
    .await??;
    assert_eq!(writer.accepted, 10);
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes, 10, "all delivered bytes billed");
    Ok(())
}

#[tokio::test]
async fn gated_write_stalled_segment_times_out_and_refunds() -> Result<()> {
    struct PendAfter {
        remaining: usize,
    }
    impl AsyncWrite for PendAfter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if self.remaining == 0 {
                return std::task::Poll::Pending;
            }
            let n = self.remaining.min(buf.len());
            self.remaining -= n;
            std::task::Poll::Ready(Ok(n))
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
    let core = ProxyCore::new(vec![CoreUser::password("user", "secret")])?;
    let session = core.authenticate("secret").await?;
    session.record_upload(10).await?;
    let (gate, _peer_gate) = DrainGate::pair();
    gate.mark_done();
    let mut writer = PendAfter { remaining: 3 };
    let result = timeout(
        Duration::from_secs(2),
        write_counted_inner(
            &mut writer,
            &[7u8; 10],
            &session,
            true,
            Some((&gate, Duration::from_millis(50))),
        ),
    )
    .await?;
    assert!(result.is_err(), "stalled segment must hit the drain bound");
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes, 3, "undelivered remainder refunded");
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn splice_first_finisher_when_half_close_disabled() -> Result<()> {
    use tokio::net::{TcpListener, TcpStream};
    async fn tcp_pair() -> Result<(TcpStream, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let (client, accepted) = tokio::try_join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        )?;
        Ok((client, accepted.0))
    }
    let core = ProxyCore::new(vec![CoreUser::password("user", "secret")])?;
    let session = core.authenticate("secret").await?;
    let (mut client, left) = tcp_pair().await?;
    let (mut remote, right) = tcp_pair().await?;
    let (up_pipe, down_pipe) = super::splice::Pipe::pair().expect("pipe pair");
    let task = tokio::spawn(super::splice::relay(
        left,
        right,
        up_pipe,
        down_pipe,
        session,
        "splice-first-finisher",
        false,
    ));
    client.write_all(b"hello").await?;
    client.shutdown().await?;
    let mut bytes = [0; 5];
    timeout(Duration::from_secs(2), remote.read_exact(&mut bytes)).await??;
    assert_eq!(&bytes, b"hello");
    // First-finisher: the relay ends on the uplink EOF without
    // waiting for the remote to close its side.
    timeout(Duration::from_secs(2), task).await???;
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes, 5);
    Ok(())
}

/// Writer that accepts `budget` bytes total, then errors.
struct FailAfterWriter {
    budget: usize,
}

impl tokio::io::AsyncWrite for FailAfterWriter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.budget == 0 {
            return std::task::Poll::Ready(Err(std::io::Error::other("boom")));
        }
        let n = self.budget.min(buf.len());
        self.budget -= n;
        std::task::Poll::Ready(Ok(n))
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

#[tokio::test]
async fn write_frame_counted_refunds_only_undelivered_billed() -> Result<()> {
    let core = ProxyCore::new(vec![CoreUser::password("u", "p")])?;
    let session = core.authenticate("p").await?;
    // Frame = 4-byte header + 100 billed bytes. Writer takes
    // header + 30 billed, then fails: refund exactly 70.
    let frame = vec![9u8; 104];
    session.record_download(100).await?;
    let mut writer = FailAfterWriter { budget: 34 };
    assert!(
        write_frame_counted(&mut writer, &frame, 100, &session, false)
            .await
            .is_err()
    );
    assert_eq!(core.snapshot().await[0].download_bytes, 30);
    // Failure inside the header refunds the whole billed span.
    session.record_download(100).await?;
    let mut writer = FailAfterWriter { budget: 2 };
    assert!(
        write_frame_counted(&mut writer, &frame, 100, &session, false)
            .await
            .is_err()
    );
    assert_eq!(core.snapshot().await[0].download_bytes, 30);
    // Full write refunds nothing.
    session.record_download(100).await?;
    let mut writer = FailAfterWriter { budget: 104 };
    write_frame_counted(&mut writer, &frame, 100, &session, false).await?;
    assert_eq!(core.snapshot().await[0].download_bytes, 130);
    Ok(())
}
