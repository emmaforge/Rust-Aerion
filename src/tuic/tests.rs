use super::*;

#[test]
fn server_alpn_is_h3_only() {
    // Same regression as Hysteria2: h2/http/1.1 on the server
    // list lets clients land on alpn="h2" and stall.
    assert_eq!(server_alpn_protocols(), vec![b"h3".to_vec()]);
}

#[test]
fn packet_fragments_roundtrip() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 53);
    let payload = (0u8..90).collect::<Vec<_>>();
    let frames = encode_packet_fragments(7, 42, &target, &payload, 48)?;
    assert!(frames.len() > 1);

    let mut fragments = HashMap::new();
    let mut complete = None;
    for (frame, fragment_payload) in frames {
        assert!(fragment_payload <= payload.len());
        let packet = parse_packet_command(&Bytes::from(frame))?;
        if packet.frag_id > 0 {
            assert!(packet.target.is_none());
        }
        complete = push_fragment(&mut fragments, packet)?;
    }

    let packet = complete.context("fragmented packet did not complete")?;
    assert_eq!(packet.assoc_id, 7);
    assert_eq!(packet.target, target);
    assert_eq!(&packet.payload[..], &payload[..]);
    assert!(fragments.is_empty());
    Ok(())
}

#[test]
fn packet_parser_rejects_non_first_fragment_address() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 53);
    let frame = encode_packet_command(7, 42, 2, 1, Some(&target), b"payload")?;
    let error = parse_packet_command(&Bytes::from(frame))
        .expect_err("non-first fragment must use none addr");
    assert!(error.to_string().contains("non-first packet fragment"));
    Ok(())
}

#[test]
fn fragment_buffer_rejects_duplicate_fragment() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 53);
    let frame = encode_packet_command(7, 42, 2, 0, Some(&target), b"payload")?;
    let packet = parse_packet_command(&Bytes::from(frame))?;
    let mut fragments = HashMap::new();
    assert!(push_fragment(&mut fragments, packet.clone())?.is_none());
    let error = push_fragment(&mut fragments, packet).expect_err("duplicate fragment must fail");
    assert!(error.to_string().contains("duplicate UDP fragment"));
    Ok(())
}

#[test]
fn heartbeat_zero_disables_interval() {
    assert!(heartbeat_interval(0).is_none());
    assert_eq!(heartbeat_interval(10), Some(Duration::from_secs(10)));
}

#[test]
fn fragment_map_is_capped() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 53);
    let mut fragments = HashMap::new();
    for packet_id in 0..=MAX_PENDING_PACKETS as u16 {
        let frame = encode_packet_command(7, packet_id, 2, 0, Some(&target), b"p")?;
        let packet = parse_packet_command(&Bytes::from(frame))?;
        if packet_id < MAX_PENDING_PACKETS as u16 {
            assert!(push_fragment(&mut fragments, packet)?.is_none());
        } else {
            let error =
                push_fragment(&mut fragments, packet).expect_err("fragment map must be capped");
            assert!(error.to_string().contains("fragment map exceeded"));
        }
    }
    Ok(())
}

#[test]
fn server_udp_session_cap_boundary() {
    assert!(udp_session_creation_allowed(0, MAX_SERVER_UDP_SESSIONS));
    assert!(udp_session_creation_allowed(
        MAX_SERVER_UDP_SESSIONS - 1,
        MAX_SERVER_UDP_SESSIONS
    ));
    assert!(!udp_session_creation_allowed(
        MAX_SERVER_UDP_SESSIONS,
        MAX_SERVER_UDP_SESSIONS
    ));
    assert!(!udp_session_creation_allowed(
        MAX_SERVER_UDP_SESSIONS + 1,
        MAX_SERVER_UDP_SESSIONS
    ));
}

#[tokio::test]
async fn auth_wait_times_out_until_session_is_set() -> Result<()> {
    // The connection auth deadline relies on wait_session
    // staying pending pre-auth and resolving once authenticated.
    let auth = TuicAuthState::new();
    assert!(
        tokio::time::timeout(Duration::from_millis(50), auth.wait_session())
            .await
            .is_err(),
        "unauthenticated wait must not resolve"
    );
    let core = ProxyCore::from_credentials("secret", &[]);
    auth.set_session(core.authenticate("secret").await?).await;
    tokio::time::timeout(Duration::from_secs(2), auth.wait_session()).await??;
    Ok(())
}

#[tokio::test]
async fn idle_udp_sessions_are_reaped_and_fresh_ones_kept() {
    fn session(last_seen: Instant) -> Arc<ServerUdpSession> {
        let (outbound, _rx) = mpsc::channel(1);
        Arc::new(ServerUdpSession {
            mode: Arc::new(StdMutex::new(TuicUdpRelayMode::Native)),
            last_seen: Arc::new(StdMutex::new(last_seen)),
            drops: crate::io_util::DropCounter::new(),
            outbound,
            response_handle: StdMutex::new(tokio::spawn(async {})),
            send_handle: StdMutex::new(tokio::spawn(async {})),
        })
    }
    let sessions: ServerUdpSessions = Arc::new(Mutex::new(HashMap::new()));
    {
        let mut guard = sessions.lock().await;
        guard.insert(
            1,
            session(Instant::now() - UDP_SESSION_IDLE_TIMEOUT - Duration::from_secs(1)),
        );
        guard.insert(2, session(Instant::now()));
    }
    let fragments: SharedFragments = Arc::new(Mutex::new(HashMap::new()));
    cleanup_server_udp_state(&sessions, &fragments).await;
    let guard = sessions.lock().await;
    assert!(!guard.contains_key(&1), "idle session must be reaped");
    assert!(guard.contains_key(&2), "fresh session must be kept");
}

#[tokio::test]
async fn udp_session_with_finished_task_is_dead() {
    fn session(response: JoinHandle<()>) -> Arc<ServerUdpSession> {
        let (outbound, _rx) = mpsc::channel(1);
        Arc::new(ServerUdpSession {
            mode: Arc::new(StdMutex::new(TuicUdpRelayMode::Native)),
            last_seen: Arc::new(StdMutex::new(Instant::now())),
            drops: crate::io_util::DropCounter::new(),
            outbound,
            response_handle: StdMutex::new(response),
            send_handle: StdMutex::new(tokio::spawn(std::future::pending())),
        })
    }
    let alive = session(tokio::spawn(std::future::pending()));
    assert!(!alive.is_dead());
    let dead = session(tokio::spawn(async {}));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        dead.is_dead(),
        "finished response task must mark session dead"
    );
}

struct DummySession {
    dead: bool,
    drops: Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for DummySession {
    fn drop(&mut self) {
        self.drops
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_same_assoc_creates_one_session_loser_dropped() {
    let sessions: Arc<Mutex<HashMap<u16, Arc<DummySession>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    // Barrier inside create forces both creators past phase 1
    // (check under lock) into phase 2 (unlocked create) together.
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let sessions = sessions.clone();
        let drops = drops.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            get_or_create_session(
                &sessions,
                7,
                1024,
                |s: &DummySession| s.dead,
                || async {
                    barrier.wait().await;
                    Ok(Arc::new(DummySession { dead: false, drops }))
                },
            )
            .await
            .unwrap()
            .unwrap()
        }));
    }
    let first = tasks.remove(0).await.unwrap();
    let second = tasks.remove(0).await.unwrap();
    assert!(Arc::ptr_eq(&first, &second), "both callers get the winner");
    assert_eq!(sessions.lock().await.len(), 1);
    // The loser's session was dropped at insert (in prod that
    // aborts its response/send tasks via Drop).
    assert_eq!(drops.load(std::sync::atomic::Ordering::Relaxed), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_creators_cannot_overshoot_cap() {
    let sessions: Arc<Mutex<HashMap<u16, Arc<DummySession>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let mut tasks = Vec::new();
    // Cap 1, two different assoc ids racing: exactly one wins.
    for assoc_id in [1u16, 2] {
        let sessions = sessions.clone();
        let drops = drops.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            get_or_create_session(
                &sessions,
                assoc_id,
                1,
                |s: &DummySession| s.dead,
                || async {
                    barrier.wait().await;
                    Ok(Arc::new(DummySession { dead: false, drops }))
                },
            )
            .await
            .unwrap()
        }));
    }
    let mut results = Vec::new();
    for task in tasks {
        results.push(task.await.unwrap());
    }
    assert_eq!(results.iter().filter(|r| r.is_some()).count(), 1);
    assert_eq!(results.iter().filter(|r| r.is_none()).count(), 1);
    assert_eq!(sessions.lock().await.len(), 1);
    assert_eq!(drops.load(std::sync::atomic::Ordering::Relaxed), 1);
    // At cap, a fresh assoc is refused without creating.
    let refused = get_or_create_session(
        &sessions,
        3,
        1,
        |s: &DummySession| s.dead,
        || async { panic!("create must not run at cap") },
    )
    .await
    .unwrap();
    assert!(refused.is_none());
}

#[tokio::test]
async fn second_authentication_does_not_switch_session() {
    let auth = TuicAuthState::new();
    assert!(auth.set_session(CoreSession::disabled()).await);
    // First authentication wins; the second is dropped.
    assert!(!auth.set_session(CoreSession::disabled()).await);
    assert!(auth.wait_session().await.is_ok());
    auth.clear().await;
    auth.set_error("closed".to_string()).await;
    assert!(auth.wait_session().await.is_err());
}

#[tokio::test]
async fn wait_session_wakes_on_set() {
    // Regression: the waiter must be registered before the state
    // check, or a set between check and await is lost.
    let auth = Arc::new(TuicAuthState::new());
    let waiter = {
        let auth = auth.clone();
        tokio::spawn(async move { auth.wait_session().await })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(auth.set_session(CoreSession::disabled()).await);
    let joined = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("waiter must wake")
        .expect("waiter task");
    assert!(joined.is_ok());
}

#[test]
fn duplicate_first_fragment_cannot_rewrite_target() -> Result<()> {
    let mut fragments = HashMap::new();
    let first = TuicPacketCommand {
        assoc_id: 1,
        packet_id: 2,
        frag_total: 2,
        frag_id: 0,
        target: Some(ProxyTarget::Domain("example.com".into(), 53)),
        payload: Bytes::from_static(b"aa"),
    };
    assert!(push_fragment(&mut fragments, first)?.is_none());
    let rewrite = TuicPacketCommand {
        assoc_id: 1,
        packet_id: 2,
        frag_total: 2,
        frag_id: 0,
        target: Some(ProxyTarget::Domain("other.example".into(), 53)),
        payload: Bytes::from_static(b"aa"),
    };
    assert!(push_fragment(&mut fragments, rewrite).is_err());
    Ok(())
}

#[test]
fn parse_tuic_user_keeps_password_verbatim() {
    let user = parse_tuic_user(" 550e8400-e29b-41d4-a716-446655440000 : pass word ")
        .expect("parse tuic user");
    assert_eq!(user.uuid, "550e8400-e29b-41d4-a716-446655440000");
    assert_eq!(user.password, " pass word ");
}
