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
    timeout(Duration::from_secs(2), task).await???;
    assert_eq!(remote.read(&mut [0; 1]).await?, 0);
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
    timeout(Duration::from_secs(2), task).await???;
    Ok(())
}

#[tokio::test]
async fn either_fin_closes_both_writers_and_preserves_accounting() -> Result<()> {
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
    timeout(Duration::from_secs(2), task).await???;
    assert_eq!(client.read(&mut [0; 1]).await?, 0);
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
    let (_remote, right_reader) = duplex(16);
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
