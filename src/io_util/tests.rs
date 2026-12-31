use super::*;
use tokio::io::{AsyncReadExt, duplex};

#[tokio::test]
async fn fragmented_scalar_writes_preserve_header_payload_and_empty_slices() -> io::Result<()> {
    let (mut writer, mut reader) = duplex(3);
    let payload = (0..1025).map(|i| i as u8).collect::<Vec<_>>();
    let send = async {
        let mut buffers = [
            IoSlice::new(b"header"),
            IoSlice::new(b""),
            IoSlice::new(&payload),
            IoSlice::new(b""),
            IoSlice::new(b"tail"),
        ];
        write_all_vectored(&mut writer, &mut buffers).await?;
        writer.shutdown().await
    };
    let receive = async {
        let mut received = Vec::new();
        reader.read_to_end(&mut received).await?;
        Ok::<_, io::Error>(received)
    };
    let (_, received) = tokio::try_join!(send, receive)?;
    assert_eq!(received, [b"header".as_slice(), &payload, b"tail"].concat());
    Ok(())
}

#[tokio::test]
async fn entirely_empty_slices_do_not_write_or_fail() -> io::Result<()> {
    let mut writer = Vec::new();
    write_all_vectored(&mut writer, &mut [IoSlice::new(b""), IoSlice::new(b"")]).await?;
    assert!(writer.is_empty());
    Ok(())
}

#[tokio::test]
async fn closed_destination_propagates_io_error() -> io::Result<()> {
    let (mut writer, reader) = duplex(3);
    drop(reader);
    let error = write_all_vectored(&mut writer, &mut [IoSlice::new(b"frame")])
        .await
        .expect_err("closed destination must fail");
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    Ok(())
}

#[tokio::test]
async fn incremental_read_handles_large_and_truncated_frames() -> io::Result<()> {
    let payload = (0..300_000).map(|i| i as u8).collect::<Vec<_>>();
    let read = read_exact_incremental(&mut payload.as_slice(), payload.len()).await?;
    assert_eq!(read, payload);
    // Declared length far beyond the bytes actually sent: error,
    // not a giant pre-allocation followed by a hang.
    let error = read_exact_incremental(&mut b"short".as_slice(), 16 * 1024 * 1024)
        .await
        .expect_err("truncated frame must fail");
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(
        read_exact_incremental(&mut b"".as_slice(), 0)
            .await?
            .is_empty()
    );
    Ok(())
}

#[test]
fn drop_counter_logs_first_and_every_1024th() {
    let counter = DropCounter::new();
    assert_eq!(counter.record(), Some(1));
    for _ in 0..1022 {
        assert_eq!(counter.record(), None);
    }
    assert_eq!(counter.record(), Some(1024));
    assert_eq!(counter.record(), None);
}

#[test]
fn queued_byte_budget_reserves_and_releases() {
    let queued = AtomicUsize::new(0);
    assert!(try_reserve_queued_bytes(&queued, 60, 100));
    assert!(!try_reserve_queued_bytes(&queued, 41, 100));
    assert_eq!(queued.load(Ordering::Relaxed), 60);
    assert!(try_reserve_queued_bytes(&queued, 40, 100));
    release_queued_bytes(&queued, 60);
    assert_eq!(queued.load(Ordering::Relaxed), 40);
    // A single packet larger than the whole budget never fits.
    assert!(!try_reserve_queued_bytes(&queued, 101, 100));
}

#[test]
fn dual_budget_reservation_rolls_back_and_releases_exactly_once() {
    let session = Arc::new(AtomicUsize::new(0));
    let global = Arc::new(AtomicUsize::new(0));
    // Session budget refuses: global must not be charged.
    assert!(QueuedBytesReservation::try_new(&session, 10, &global, 100, 11).is_none());
    assert_eq!(session.load(Ordering::Relaxed), 0);
    assert_eq!(global.load(Ordering::Relaxed), 0);
    // Global budget refuses: the session reservation rolls back.
    let held = QueuedBytesReservation::try_new(&session, 100, &global, 15, 10).unwrap();
    assert!(QueuedBytesReservation::try_new(&session, 100, &global, 15, 6).is_none());
    assert_eq!(session.load(Ordering::Relaxed), 10);
    assert_eq!(global.load(Ordering::Relaxed), 10);
    // Explicit release (worker dequeue) frees both, once.
    held.release();
    assert_eq!(session.load(Ordering::Relaxed), 0);
    assert_eq!(global.load(Ordering::Relaxed), 0);
    // Drop without release (try_send failure handing the packet
    // back, or a dead worker's queue being dropped) also frees
    // both, once.
    let dropped = QueuedBytesReservation::try_new(&session, 100, &global, 100, 7).unwrap();
    drop(dropped);
    assert_eq!(session.load(Ordering::Relaxed), 0);
    assert_eq!(global.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn shared_budget_drop_is_never_enqueued_or_billed() {
    // Two sessions share one global budget: once it is full the
    // next packet is refused before enqueue, so it never reaches
    // the worker's send path where billing happens, and neither
    // budget leaks.
    let global = Arc::new(AtomicUsize::new(0));
    let session_a = Arc::new(AtomicUsize::new(0));
    let session_b = Arc::new(AtomicUsize::new(0));
    let (tx, mut rx) = mpsc::channel::<QueuedBytesReservation>(8);
    let first = QueuedBytesReservation::try_new(&session_a, 100, &global, 10, 10).unwrap();
    tx.try_send(first).unwrap();
    assert!(QueuedBytesReservation::try_new(&session_b, 100, &global, 10, 1).is_none());
    assert_eq!(session_b.load(Ordering::Relaxed), 0);
    assert_eq!(global.load(Ordering::Relaxed), 10);
    // Dequeue + release returns the shared budget for session B.
    rx.recv().await.unwrap().release();
    assert_eq!(global.load(Ordering::Relaxed), 0);
    let _held = QueuedBytesReservation::try_new(&session_b, 100, &global, 10, 10).unwrap();
    assert_eq!(global.load(Ordering::Relaxed), 10);
}

#[tokio::test]
async fn restartable_queue_worker_panic_restarts_on_next_sender() {
    use std::sync::atomic::AtomicBool;
    let spawns = Arc::new(AtomicUsize::new(0));
    let delivered = Arc::new(StdMutex::new(Vec::new()));
    let session = Arc::new(AtomicUsize::new(0));
    let global = Arc::new(AtomicUsize::new(0));
    // Packet = (value, reservation); the first worker panics on
    // value 0 after dequeue, with value 1 still queued behind it.
    let queue = {
        let spawns = spawns.clone();
        let delivered = delivered.clone();
        let panic_once = Arc::new(AtomicBool::new(true));
        RestartableQueue::new(
            8,
            move |mut rx: mpsc::Receiver<(u32, QueuedBytesReservation)>| {
                spawns.fetch_add(1, Ordering::Relaxed);
                let delivered = delivered.clone();
                let panic_once = panic_once.clone();
                tokio::spawn(async move {
                    while let Some((value, reservation)) = rx.recv().await {
                        reservation.release();
                        if value == 0 && panic_once.swap(false, Ordering::Relaxed) {
                            panic!("injected uplink worker panic");
                        }
                        delivered.lock().unwrap().push(value);
                    }
                })
            },
        )
    };
    let reserve = |len| QueuedBytesReservation::try_new(&session, 100, &global, 100, len).unwrap();
    queue.sender().try_send((0, reserve(3))).unwrap();
    queue.sender().try_send((1, reserve(4))).unwrap();
    // Wait for the panic to finish the worker; the queued packet
    // 1 is dropped with the dead channel and its reservation
    // must release both budgets instead of leaking.
    for _ in 0..100 {
        if session.load(Ordering::Relaxed) == 0 && global.load(Ordering::Relaxed) == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(session.load(Ordering::Relaxed), 0);
    assert_eq!(global.load(Ordering::Relaxed), 0);
    assert!(delivered.lock().unwrap().is_empty());
    // Next packet restarts the worker exactly once and flows.
    queue.sender().try_send((2, reserve(5))).unwrap();
    for _ in 0..100 {
        if delivered.lock().unwrap().contains(&2) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(*delivered.lock().unwrap(), vec![2]);
    assert_eq!(spawns.load(Ordering::Relaxed), 2);
    assert_eq!(session.load(Ordering::Relaxed), 0);
    assert_eq!(global.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restartable_queue_concurrent_sender_restarts_only_once() {
    use std::sync::atomic::AtomicBool;
    let spawns = Arc::new(AtomicUsize::new(0));
    let queue = Arc::new({
        let spawns = spawns.clone();
        let panic_once = Arc::new(AtomicBool::new(true));
        RestartableQueue::new(8, move |mut rx: mpsc::Receiver<u32>| {
            spawns.fetch_add(1, Ordering::Relaxed);
            let panic_once = panic_once.clone();
            tokio::spawn(async move {
                if panic_once.swap(false, Ordering::Relaxed) {
                    panic!("injected uplink worker panic");
                }
                while rx.recv().await.is_some() {}
            })
        })
    });
    // Let the first worker panic and finish (sender() would
    // restart it, so peek at the handle instead).
    for _ in 0..200 {
        if queue.worker_is_finished() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(queue.worker_is_finished());
    // sender() may spawn the replacement worker, so callers run
    // on runtime threads (as the packet handlers do in prod).
    let barrier = Arc::new(tokio::sync::Barrier::new(16));
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let queue = queue.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            queue.sender()
        }));
    }
    let mut senders = Vec::new();
    for task in tasks {
        senders.push(task.await.unwrap());
    }
    assert_eq!(spawns.load(Ordering::Relaxed), 2);
    // All callers got the same live channel.
    for sender in &senders {
        assert!(sender.same_channel(&senders[0]));
    }
}

#[test]
fn capped_regular_file_read_enforces_cap_and_type() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.txt");
    std::fs::write(&path, b"hello").unwrap();
    assert_eq!(read_regular_file_capped(&path, 5).unwrap(), b"hello");
    assert_eq!(
        read_regular_file_to_string_capped(&path, 5).unwrap(),
        "hello"
    );
    // Over the cap: explicit error, not a truncated read.
    let error = read_regular_file_capped(&path, 4).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    // A directory is not a regular file.
    let error = read_regular_file_capped(dir.path(), 1024).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    // Invalid UTF-8 in the string variant.
    std::fs::write(&path, [0xff, 0xfe]).unwrap();
    assert_eq!(
        read_regular_file_to_string_capped(&path, 1024)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
}

// libc is only a dependency on Linux/iOS; the FIFO behaviour
// itself is covered by the same metadata check on every Unix.
#[cfg(any(target_os = "linux", target_os = "ios"))]
#[test]
fn capped_regular_file_read_rejects_fifo_without_hanging() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("pipe");
    let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: c_path is a valid NUL-terminated path in a tempdir.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    // Opening a FIFO would block until a writer appears; the
    // metadata-first check must reject it immediately. If this
    // regresses the test hangs rather than failing, which is
    // exactly the startup hang being guarded against.
    let error = read_regular_file_capped(&fifo, 1024).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    // A symlink to a regular file stays readable (cert layouts).
    let target = dir.path().join("real.txt");
    std::fs::write(&target, b"linked").unwrap();
    let link = dir.path().join("link.txt");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(read_regular_file_capped(&link, 1024).unwrap(), b"linked");
}

#[test]
fn queued_bytes_release_saturates_and_reserve_never_exceeds_cap() {
    let queued = AtomicUsize::new(0);
    assert!(try_reserve_queued_bytes(&queued, 60, 100));
    assert!(!try_reserve_queued_bytes(&queued, 41, 100));
    assert_eq!(queued.load(Ordering::Relaxed), 60);
    // Double release saturates at zero instead of wrapping.
    release_queued_bytes(&queued, 60);
    release_queued_bytes(&queued, 60);
    assert_eq!(queued.load(Ordering::Relaxed), 0);
    assert!(try_reserve_queued_bytes(&queued, 100, 100));
}

#[tokio::test]
async fn restartable_queue_zero_capacity_does_not_panic() {
    let queue = RestartableQueue::new(0, |mut receiver: mpsc::Receiver<u8>| {
        tokio::spawn(async move { while receiver.recv().await.is_some() {} })
    });
    queue.sender().try_send(1).expect("queue accepts packet");
}

#[test]
fn random_below_stays_in_bounds() {
    for bound in [1u64, 2, 3, 16, 1000] {
        for _ in 0..64 {
            assert!(random_below(bound).expect("random") < bound);
        }
    }
    assert!(random_below(0).is_err());
}

#[test]
fn audit18_env_bool_spellings() {
    for (raw, want) in [
        ("1", Some(true)),
        ("TRUE", Some(true)),
        (" yes ", Some(true)),
        ("on", Some(true)),
        ("0", Some(false)),
        ("False", Some(false)),
        ("no", Some(false)),
        ("off", Some(false)),
        ("maybe", None),
        ("", None),
    ] {
        assert_eq!(parse_env_bool(raw), want, "{raw:?}");
    }
}
