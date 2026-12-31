use super::*;
use crate::core::{CoreUser, ProxyCore};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/performance/mieru_auth.rs"
));

#[test]
fn authentication_hint_is_prioritized_but_optional_fallback_still_checks_aead() -> Result<()> {
    let users = (0..3000)
        .map(|i| MieruUserSecret {
            username: format!("user-{i}"),
            password: String::new(),
            hashed_password: crypto::hash_mieru_password(b"secret", format!("user-{i}").as_bytes()),
        })
        .collect::<Vec<_>>();
    let selected = &users[2999];
    let key = crypto::current_mieru_key(&selected.hashed_password)?;
    let mut cipher = MieruCipher::new(key, false, selected.username.clone(), None);
    let nonce = cipher.encrypt(b"nonce hint")?;
    let candidates = wire::authentication_candidates(&users, &nonce[..NONCE_LEN], false);
    // A hint match narrows trial decryption to hinted users even
    // when hints are not mandatory (no 3000-user amplification).
    assert_eq!(candidates.len(), 1);
    assert!(std::ptr::eq(candidates[0], selected));
    assert_eq!(
        wire::authentication_candidates(&users, &nonce[..NONCE_LEN], true).len(),
        1
    );
    let mut cipher = MieruCipher::new(key, false, "legacy-hint".into(), None);
    let packet = encode_mieru_packet_segment(
        &mut cipher,
        MieruSegment {
            metadata: MieruMetadata::DataAck(MieruDataAckMetadata {
                protocol: DATA_CLIENT_TO_SERVER,
                session_id: 1,
                seq: 1,
                un_ack_seq: 0,
                window_size: 32,
                fragment: 0,
                prefix_len: 0,
                payload_len: 0,
                suffix_len: 0,
            }),
            payload: b"payload".to_vec(),
        },
        1400,
        None,
    )?;
    let replay = MieruReplayCache::new();
    let (segment, user, _) =
        decode_mieru_packet_segment_for_server(&packet, &users, false, None, &replay)?;
    assert_eq!(user.username, selected.username);
    assert_eq!(segment.payload, b"payload");
    assert!(decode_mieru_packet_segment_for_server(&packet, &users, true, None, &replay).is_err());
    let mut corrupted = packet;
    corrupted[NONCE_LEN] ^= 1;
    assert!(
        decode_mieru_packet_segment_for_server(&corrupted, &users, false, None, &replay).is_err()
    );
    Ok(())
}

#[tokio::test]
async fn silent_tcp_peer_is_closed_before_authentication() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut peer = TcpStream::connect(listener.local_addr()?).await?;
    let (stream, addr) = listener.accept().await?;
    let task = tokio::spawn(handle_mieru_underlay_server(
        stream,
        Arc::from([]),
        ProxyCore::empty(),
        1400,
        false,
        None,
        addr,
        Arc::new(MieruReplayCache::new()),
    ));
    let error = tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT + Duration::from_secs(3),
        task,
    )
    .await??
    .unwrap_err();
    assert!(error.to_string().contains("Mieru authentication timed out"));
    let mut byte = [0];
    assert_eq!(peer.read(&mut byte).await?, 0);
    Ok(())
}

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/performance/mieru_stream.rs"
));

#[test]
fn metadata_roundtrip() -> Result<()> {
    let metadata = MieruMetadata::DataAck(MieruDataAckMetadata {
        protocol: DATA_CLIENT_TO_SERVER,
        session_id: 7,
        seq: 11,
        un_ack_seq: 3,
        window_size: 16,
        fragment: 0,
        prefix_len: 2,
        payload_len: 5,
        suffix_len: 4,
    });
    let parsed = MieruMetadata::parse(&metadata.marshal()?)?;
    match parsed {
        MieruMetadata::DataAck(parsed) => {
            assert_eq!(parsed.protocol, DATA_CLIENT_TO_SERVER);
            assert_eq!(parsed.session_id, 7);
            assert_eq!(parsed.seq, 11);
            assert_eq!(parsed.un_ack_seq, 3);
            assert_eq!(parsed.window_size, 16);
            assert_eq!(parsed.prefix_len, 2);
            assert_eq!(parsed.payload_len, 5);
            assert_eq!(parsed.suffix_len, 4);
        }
        _ => panic!("unexpected metadata type"),
    }
    Ok(())
}

#[test]
fn parses_traffic_pattern_base64_protobuf() -> Result<()> {
    let bytes = vec![
        0x08, 0x07, 0x10, 0x01, 0x1a, 0x04, 0x08, 0x01, 0x10, 0x0a, 0x22, 0x08, 0x08, 0x02, 0x10,
        0x01, 0x18, 0x05, 0x20, 0x0a,
    ];
    let encoded = BASE64_STANDARD.encode(bytes);
    let pattern =
        MieruTrafficPattern::parse_pair(Some(&encoded), None)?.context("traffic pattern parsed")?;
    let fragment = pattern.tcp_fragment.context("tcp fragment")?;
    assert!(fragment.enable);
    assert_eq!(fragment.max_sleep_ms, 10);
    let nonce = pattern.nonce.context("nonce pattern")?;
    assert_eq!(nonce.kind, MieruNonceType::PrintableSubset);
    assert!(nonce.apply_to_all_udp_packet);
    assert_eq!(nonce.min_len, 5);
    assert_eq!(nonce.max_len, 10);
    Ok(())
}

#[test]
fn heartbeat_jitter_stays_in_original_window() -> Result<()> {
    for _ in 0..32 {
        let ms = jittered_heartbeat_interval_ms()?;
        assert!(
            (4000..=6000).contains(&ms),
            "heartbeat interval {ms} ms is outside 5s ± 1s"
        );
    }
    Ok(())
}

#[test]
fn packet_sender_honors_peer_window_and_rejects_stale_or_future_acks() {
    let mut flow = PacketSendWindow::default();
    let mut unacked = BTreeMap::new();
    flow.ack(0, 2, 0, &mut unacked);
    assert!(flow.can_send(1, 1));
    assert!(!flow.can_send(2, 2));
    flow.ack(1, 0, 2, &mut unacked);
    assert!(!flow.can_send(2, 1));
    flow.ack(0, 100, 2, &mut unacked);
    assert_eq!(flow.peer_window, 0);
    flow.ack(3, 100, 2, &mut unacked);
    assert_eq!(flow.peer_ack, 1);
    flow.ack(1, 8, 2, &mut unacked);
    assert!(flow.can_send(2, 1));
}

#[test]
fn packet_loss_recovery_retransmits_partial_ack_without_repeated_window_cuts() {
    let mut flow = PacketSendWindow::default();
    let mut unacked = (0..5)
        .map(|seq| {
            (
                seq,
                OutstandingSegment {
                    segment: MieruSegment {
                        metadata: MieruMetadata::Session(MieruSessionMetadata {
                            protocol: OPEN_SESSION_REQUEST,
                            session_id: 1,
                            seq,
                            status_code: STATUS_OK,
                            payload_len: 0,
                            suffix_len: 0,
                        }),
                        payload: Vec::new(),
                    },
                    attempts: 1,
                    sent: Instant::now(),
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    for _ in 0..3 {
        flow.ack(0, 32, 5, &mut unacked);
    }
    assert!(flow.fast_retransmit);
    flow.on_retransmit(5, false);
    let recovery_window = flow.congestion.window();
    unacked.get_mut(&0).unwrap().attempts += 1;
    for _ in 0..4 {
        flow.ack(0, 32, 5, &mut unacked);
    }
    assert!(
        !flow.fast_retransmit,
        "do not repeatedly retransmit the same hole"
    );
    flow.ack(2, 32, 5, &mut unacked);
    assert!(
        flow.fast_retransmit,
        "partial ACK exposes the next hole immediately"
    );
    flow.on_retransmit(5, false);
    assert_eq!(flow.congestion.window(), recovery_window);
    flow.ack(5, 32, 5, &mut unacked);
    assert!(unacked.is_empty());
    assert!(flow.recovery_until.is_none());
}

#[test]
fn cumulative_packet_ack_removes_only_the_prefix_across_sequence_wraparound() {
    let mut flow = PacketSendWindow {
        peer_ack: u32::MAX - 1,
        ..Default::default()
    };
    let mut unacked = [u32::MAX - 1, u32::MAX, 0, 1]
        .into_iter()
        .map(|seq| {
            (
                seq,
                OutstandingSegment {
                    segment: MieruSegment {
                        metadata: MieruMetadata::Session(MieruSessionMetadata {
                            protocol: OPEN_SESSION_REQUEST,
                            session_id: 1,
                            seq,
                            status_code: STATUS_OK,
                            payload_len: 0,
                            suffix_len: 0,
                        }),
                        payload: Vec::new(),
                    },
                    attempts: 1,
                    sent: Instant::now(),
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    flow.ack(1, 32, 2, &mut unacked);
    assert_eq!(unacked.keys().copied().collect::<Vec<_>>(), vec![1]);
    assert_eq!(flow.peer_ack, 1);
}

#[test]
fn packet_rto_retains_a_margin_above_a_stable_rtt() {
    let mut flow = PacketSendWindow {
        srtt: Some(0.1),
        rtt_var: 0.0,
        ..Default::default()
    };
    let mut unacked = BTreeMap::new();
    unacked.insert(
        0,
        OutstandingSegment {
            segment: MieruSegment {
                metadata: MieruMetadata::Session(MieruSessionMetadata {
                    protocol: OPEN_SESSION_REQUEST,
                    session_id: 1,
                    seq: 0,
                    status_code: STATUS_OK,
                    payload_len: 0,
                    suffix_len: 0,
                }),
                payload: Vec::new(),
            },
            attempts: 1,
            sent: Instant::now() - Duration::from_millis(100),
        },
    );
    flow.ack(1, ACK_WINDOW_SIZE, 1, &mut unacked);
    assert!(flow.rto >= flow.rtt() + Duration::from_millis(10));
}

#[tokio::test]
async fn packet_output_flushes_the_latest_delayed_ack_before_closing() -> Result<()> {
    let receiver = UdpSocket::bind("127.0.0.1:0").await?;
    let sender = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let key = [7; KEY_LEN];
    let writer = Arc::new(Mutex::new(MieruAnyWriter::Packet(MieruPacketWriter::new(
        sender,
        Some(receiver.local_addr()?),
        Vec::new(),
        MieruCipher::new(key, false, "ack-test".into(), None),
        1400,
        None,
    ))));
    let (commands, output) = mpsc::channel(SESSION_OUTBOUND_QUEUE);
    let receive_flow = ReceiveFlow::new(1400);
    for un_ack_seq in 1..=3 {
        receive_flow.un_ack_seq.store(un_ack_seq, Ordering::Relaxed);
        commands.try_send(SessionCommand::SendAck {
            protocol: ACK_SERVER_TO_CLIENT,
            immediate: false,
        })?;
    }
    commands.try_send(SessionCommand::Close)?;
    let task = tokio::spawn(run_mieru_session_output(
        1,
        false,
        false,
        writer,
        output,
        true,
        1400,
        receive_flow,
        Arc::new(Mutex::new(HashMap::new())),
        None,
        None,
        next_entry_id(),
        Arc::new(AtomicU64::new(unix_secs_now())),
    ));
    let mut cipher = MieruCipher::new(key, false, "ack-test".into(), None);
    let mut buffer = [0; 1500];
    let mut last_ack = None;
    loop {
        let (read, _) =
            tokio::time::timeout(Duration::from_secs(1), receiver.recv_from(&mut buffer)).await??;
        let segment = decode_mieru_packet_segment(&mut cipher, &buffer[..read])?;
        if segment.metadata.protocol() == CLOSE_SESSION_REQUEST {
            break;
        }
        assert_eq!(segment.metadata.protocol(), ACK_SERVER_TO_CLIENT);
        last_ack = segment.metadata.un_ack_seq();
    }
    assert_eq!(last_ack, Some(3));
    tokio::time::timeout(Duration::from_secs(1), task).await??;
    Ok(())
}

#[tokio::test]
async fn cached_packet_cipher_preserves_authentication_hint_rotation_and_replay_checks()
-> Result<()> {
    let user = MieruUser::password("user", "secret").into_secret();
    let key = current_mieru_key(&user.hashed_password)?;
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    configure_mieru_packet_socket(&socket)?;
    let cipher = MieruCipher::new(key, false, user.username.clone(), None);
    let peer = MieruPacketPeer {
        writer: Arc::new(Mutex::new(MieruAnyWriter::Packet(MieruPacketWriter::new(
            socket,
            Some("127.0.0.1:1234".parse()?),
            Vec::new(),
            cipher.clone(),
            1400,
            None,
        )))),
        cipher,
        user,
        key_epoch: 7,
        last_rx: Instant::now(),
    };
    let segment = MieruSegment {
        metadata: MieruMetadata::Session(MieruSessionMetadata {
            protocol: OPEN_SESSION_REQUEST,
            session_id: 1,
            seq: 0,
            status_code: STATUS_OK,
            payload_len: 4,
            suffix_len: 0,
        }),
        payload: b"ping".to_vec(),
    };
    let mut send = peer.cipher.clone();
    let packet = encode_mieru_packet_segment(&mut send, segment.clone(), 1400, None)?;
    let replay = MieruReplayCache::new();
    assert!(peer.decode(&packet, 8, true, &replay).is_err());
    let mut corrupted = packet.clone();
    corrupted[NONCE_LEN + 1] ^= 1;
    assert!(peer.decode(&corrupted, 7, true, &replay).is_err());
    let mut wrong_hint = MieruCipher::new(key, false, "another-user".to_string(), None);
    let wrong_hint_packet = encode_mieru_packet_segment(&mut wrong_hint, segment, 1400, None)?;
    assert!(peer.decode(&wrong_hint_packet, 7, true, &replay).is_err());
    assert_eq!(peer.decode(&packet, 7, true, &replay)?.payload, b"ping");
    assert!(
        peer.decode(&packet, 7, true, &replay).is_err(),
        "cached OPEN must still reject replay"
    );
    Ok(())
}

#[tokio::test]
async fn packet_receive_window_drops_future_packets_and_recovers_without_closing() -> Result<()> {
    let (inbound, mut received) = mpsc::channel(SESSION_INBOUND_QUEUE);
    let (outbound, mut commands) = mpsc::channel(SESSION_OUTBOUND_QUEUE);
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let entry = MieruSessionEntry {
        id: next_entry_id(),
        last_active: Arc::new(AtomicU64::new(unix_secs_now())),
        inbound,
        outbound,
        ordered: true,
        recv: Arc::new(Mutex::new(MieruReceiveState::default())),
        flow: ReceiveFlow::new(1400),
        writer: Arc::new(Mutex::new(MieruAnyWriter::Packet(MieruPacketWriter::new(
            socket,
            Some("127.0.0.1:1234".parse()?),
            Vec::new(),
            MieruCipher::new([0; KEY_LEN], false, "user".to_string(), None),
            1400,
            None,
        )))),
        owner: None,
        staging: None,
    };
    let initial_window = entry.flow.window.load(Ordering::Relaxed);
    let sessions = Arc::new(Mutex::new(HashMap::from([(1, entry.clone())])));
    let segment = |seq| MieruSegment {
        metadata: MieruMetadata::DataAck(MieruDataAckMetadata {
            protocol: DATA_CLIENT_TO_SERVER,
            session_id: 1,
            seq,
            un_ack_seq: 0,
            window_size: ACK_WINDOW_SIZE,
            fragment: 0,
            prefix_len: 0,
            payload_len: 4,
            suffix_len: 0,
        }),
        payload: seq.to_be_bytes().to_vec(),
    };
    for seq in 1..=(MAX_PENDING_SEGMENTS as u32 + 2) {
        route_session_segment(&sessions, segment(seq), Some(ACK_SERVER_TO_CLIENT)).await?;
    }
    assert_eq!(
        entry.recv.lock().await.pending.len(),
        MAX_PENDING_SEGMENTS - 1
    );
    assert_eq!(entry.flow.window.load(Ordering::Relaxed), 1);
    route_session_segment(&sessions, segment(0), Some(ACK_SERVER_TO_CLIENT)).await?;
    for seq in 0..MAX_PENDING_SEGMENTS as u32 {
        assert_eq!(
            received.recv().await.context("ordered payload")?.payload,
            seq.to_be_bytes()
        );
    }
    assert!(entry.recv.lock().await.pending.is_empty());
    assert_eq!(
        entry.flow.un_ack_seq.load(Ordering::Relaxed),
        MAX_PENDING_SEGMENTS as u32
    );
    assert_eq!(entry.flow.refresh().1, initial_window);
    // A packet dropped outside the earlier window can now be retransmitted.
    route_session_segment(
        &sessions,
        segment(MAX_PENDING_SEGMENTS as u32),
        Some(ACK_SERVER_TO_CLIENT),
    )
    .await?;
    assert_eq!(
        received.recv().await.context("retried payload")?.payload,
        (MAX_PENDING_SEGMENTS as u32).to_be_bytes()
    );
    let mut last_ack = None;
    while let Ok(command) = commands.try_recv() {
        last_ack = Some(command);
    }
    assert!(matches!(
        last_ack,
        Some(SessionCommand::SendAck {
            protocol: ACK_SERVER_TO_CLIENT,
            ..
        })
    ));
    let mut session = MieruSession::new(received, entry.outbound.clone())
        .with_receive_flow(&entry, ACK_SERVER_TO_CLIENT);
    let full = entry
        .flow
        .reserve_stream(vec![0x42; SESSION_RECEIVE_BYTES - RECEIVE_ITEM_OVERHEAD])
        .await
        .context("reserve receive budget")?;
    entry
        .inbound
        .try_send(full)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let next = entry.flow.un_ack_seq.load(Ordering::Relaxed);
    route_session_segment(&sessions, segment(next), Some(ACK_SERVER_TO_CLIENT)).await?;
    assert_eq!(
        entry.flow.un_ack_seq.load(Ordering::Relaxed),
        next,
        "unretained payload must not be acknowledged"
    );
    assert_eq!(entry.flow.window.load(Ordering::Relaxed), 0);
    while commands.try_recv().is_ok() {}
    let mut payload = vec![0; SESSION_RECEIVE_BYTES - RECEIVE_ITEM_OVERHEAD];
    session.read_exact(&mut payload).await?;
    assert!(payload.iter().all(|b| *b == 0x42));
    assert!(matches!(
        commands.recv().await,
        Some(SessionCommand::SendAck {
            protocol: ACK_SERVER_TO_CLIENT,
            ..
        })
    ));
    assert!(entry.flow.window.load(Ordering::Relaxed) > 0);
    assert_eq!(entry.flow.un_ack_seq.load(Ordering::Relaxed), next);
    route_session_segment(&sessions, segment(next), Some(ACK_SERVER_TO_CLIENT)).await?;
    let mut retry = [0; 4];
    session.read_exact(&mut retry).await?;
    assert_eq!(retry, next.to_be_bytes());
    Ok(())
}

#[tokio::test]
async fn receive_budget_bounds_tcp_and_keeps_room_for_missing_udp_head() -> Result<()> {
    let flow = ReceiveFlow::new(1400);
    let full = flow
        .reserve_stream(vec![0; SESSION_RECEIVE_BYTES - RECEIVE_ITEM_OVERHEAD])
        .await
        .context("receive budget")?;
    assert!(
        tokio::time::timeout(Duration::from_millis(20), flow.reserve_stream(vec![0]))
            .await
            .is_err()
    );
    assert!(flow.reserve_packet(vec![0], false).is_none());
    drop(full);
    let headroom = u16::MAX as usize + AEAD_OVERHEAD + RECEIVE_ITEM_OVERHEAD;
    let tail = flow
        .reserve_packet(
            vec![0; SESSION_RECEIVE_BYTES - headroom - RECEIVE_ITEM_OVERHEAD],
            true,
        )
        .context("reorder budget")?;
    assert!(flow.reserve_packet(vec![0], true).is_none());
    let head = flow
        .reserve_packet(vec![0; headroom - RECEIVE_ITEM_OVERHEAD], false)
        .context("missing head must fit")?;
    assert_eq!(flow.budget.available_permits(), 0);
    drop((head, tail));
    assert_eq!(flow.budget.available_permits(), SESSION_RECEIVE_BYTES);
    let tiny = flow
        .reserve_packet(vec![0], false)
        .context("small packet")?;
    assert_eq!(
        SESSION_RECEIVE_BYTES - flow.budget.available_permits(),
        1 + RECEIVE_ITEM_OVERHEAD
    );
    drop(tiny);
    Ok(())
}

#[tokio::test]
async fn session_write_applies_backpressure_without_blocking_control() -> Result<()> {
    let (_, inbound) = mpsc::channel(SESSION_INBOUND_QUEUE);
    let (outbound, mut commands) = mpsc::channel(SESSION_OUTBOUND_QUEUE);
    let mut session = MieruSession::new(inbound, outbound.clone());
    for _ in 0..8 {
        session.write_all(&vec![0; MAX_PDU]).await?;
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(20), session.write_all(b"blocked"))
            .await
            .is_err()
    );
    outbound.try_send(SessionCommand::SendAck {
        protocol: ACK_CLIENT_TO_SERVER,
        immediate: false,
    })?;
    drop(commands.recv().await);
    tokio::time::timeout(Duration::from_secs(1), session.write_all(b"released")).await??;
    Ok(())
}

#[tokio::test]
async fn idle_tcp_underlay_closes_after_last_session() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    let server_task = tokio::spawn(run_mieru_server_listener_with_core(
        listener,
        MieruServerConfig {
            allow_private_destinations: true,
            listen: server_addr,
            username: "default".to_string(),
            password: "test-password".to_string(),
            users: Vec::new(),
            mtu: 1500,
            user_hint_mandatory: false,
            traffic_pattern: None,
            transport: MieruTransport::Tcp,
        },
        ProxyCore::new(vec![CoreUser::password("default", "test-password")])?,
    ));
    let underlay = connect_mieru_underlay(&MieruClientConfig {
        listen: "127.0.0.1:0".parse()?,
        server_host: "127.0.0.1".to_string(),
        server_port: server_addr.port(),
        username: "default".to_string(),
        password: "test-password".to_string(),
        hashed_password: None,
        mtu: 1500,
        udp: true,
        traffic_pattern: None,
        transport: MieruTransport::Tcp,
    })
    .await?;
    let closed = TcpListener::bind("127.0.0.1:0").await?;
    let closed_addr = closed.local_addr()?;
    drop(closed);
    let port = closed_addr.port().to_be_bytes();
    let mut session = underlay.open_session(1500).await?;
    session
        .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port[0], port[1]])
        .await?;
    drop(session);
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        if !underlay.is_alive().await {
            server_task.abort();
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    server_task.abort();
    bail!("Mieru TCP underlay stayed alive after last session");
}

#[tokio::test]
async fn udp_session_segments_are_bound_to_the_authenticated_owner() -> Result<()> {
    // Regression: sessions were routed by 32-bit ID alone, so any
    // authenticated user could inject into, ACK-manipulate, close, or
    // (via writer rebinding) redirect another user's UDP session.
    let alice = MieruUser::password("alice", "alice-password").into_secret();
    let bob = MieruUser::password("bob", "bob-password").into_secret();
    // Same username, different credential: still not the owner.
    let impostor = MieruUser::password("alice", "other-password").into_secret();
    let core = ProxyCore::new(vec![
        CoreUser::password("alice", "alice-password"),
        CoreUser::password("bob", "bob-password"),
    ])?;
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    // No destination: any attempted response fails deterministically, so a
    // cross-user close returning Ok proves no response was even attempted.
    let writer = Arc::new(Mutex::new(MieruAnyWriter::Packet(MieruPacketWriter::new(
        socket,
        None,
        Vec::new(),
        MieruCipher::new([3; KEY_LEN], false, "alice".to_string(), None),
        1400,
        None,
    ))));
    let (inbound, mut received) = mpsc::channel(SESSION_INBOUND_QUEUE);
    let (outbound, mut commands) = mpsc::channel(SESSION_OUTBOUND_QUEUE);
    let entry = MieruSessionEntry {
        id: next_entry_id(),
        last_active: Arc::new(AtomicU64::new(unix_secs_now())),
        inbound,
        outbound,
        ordered: true,
        recv: Arc::new(Mutex::new(MieruReceiveState::default())),
        flow: ReceiveFlow::new(1400),
        writer: writer.clone(),
        owner: Some(alice.owner_key()),
        staging: None,
    };
    let sessions = Arc::new(Mutex::new(HashMap::from([(42, entry)])));
    let peer: SocketAddr = "127.0.0.1:40000".parse()?;
    let session_segment = |protocol, payload: &[u8]| MieruSegment {
        metadata: MieruMetadata::Session(MieruSessionMetadata {
            protocol,
            session_id: 42,
            seq: 0,
            status_code: STATUS_OK,
            payload_len: payload.len() as u16,
            suffix_len: 0,
        }),
        payload: payload.to_vec(),
    };
    let data_segment = |protocol, payload: &[u8]| MieruSegment {
        metadata: MieruMetadata::DataAck(MieruDataAckMetadata {
            protocol,
            session_id: 42,
            seq: 0,
            un_ack_seq: 999,
            window_size: 0,
            fragment: 0,
            prefix_len: 0,
            payload_len: payload.len() as u16,
            suffix_len: 0,
        }),
        payload: payload.to_vec(),
    };
    // Redirect gate: only the owner may obtain (and rebind) the writer.
    assert!(owned_session_writer(&sessions, 42, &bob).await.is_none());
    assert!(
        owned_session_writer(&sessions, 42, &impostor)
            .await
            .is_none()
    );
    assert!(Arc::ptr_eq(
        &owned_session_writer(&sessions, 42, &alice)
            .await
            .context("owner writer")?,
        &writer
    ));
    for attacker in [&bob, &impostor] {
        for segment in [
            data_segment(DATA_CLIENT_TO_SERVER, b"evil"),
            data_segment(ACK_CLIENT_TO_SERVER, b""),
            session_segment(OPEN_SESSION_REQUEST, b"evil"),
            session_segment(CLOSE_SESSION_REQUEST, b""),
            session_segment(CLOSE_SESSION_RESPONSE, b""),
        ] {
            handle_server_segment(
                segment,
                writer.clone(),
                sessions.clone(),
                core.clone(),
                attacker.clone(),
                1400,
                true,
                peer,
                None,
                None,
            )
            .await?;
        }
    }
    assert!(received.try_recv().is_err(), "cross-user payload injected");
    assert!(commands.try_recv().is_err(), "cross-user ACK/close acted");
    assert!(
        sessions.lock().await.contains_key(&42),
        "cross-user close removed the session"
    );
    // The owner still works: data is delivered and close removes + replies.
    handle_server_segment(
        data_segment(DATA_CLIENT_TO_SERVER, b"good"),
        writer.clone(),
        sessions.clone(),
        core.clone(),
        alice.clone(),
        1400,
        true,
        peer,
        None,
        None,
    )
    .await?;
    assert_eq!(
        received.recv().await.context("owner payload")?.payload,
        b"good"
    );
    // Owner close attempts a response (fails here: writer has no
    // destination), unlike the silently dropped cross-user close above.
    let error = handle_server_segment(
        session_segment(CLOSE_SESSION_REQUEST, b""),
        writer.clone(),
        sessions.clone(),
        core.clone(),
        alice.clone(),
        1400,
        true,
        peer,
        None,
        None,
    )
    .await
    .expect_err("owner close must attempt a response");
    assert!(error.to_string().contains("no destination"), "{error:#}");
    handle_server_segment(
        session_segment(CLOSE_SESSION_RESPONSE, b""),
        writer.clone(),
        sessions.clone(),
        core.clone(),
        alice.clone(),
        1400,
        true,
        peer,
        None,
        None,
    )
    .await?;
    assert!(!sessions.lock().await.contains_key(&42));
    // A stale close from another owner must not evict a successor session.
    let (inbound, _received) = mpsc::channel(SESSION_INBOUND_QUEUE);
    let (outbound, _commands) = mpsc::channel(SESSION_OUTBOUND_QUEUE);
    sessions.lock().await.insert(
        42,
        MieruSessionEntry {
            id: next_entry_id(),
            last_active: Arc::new(AtomicU64::new(unix_secs_now())),
            inbound,
            outbound,
            ordered: true,
            recv: Arc::new(Mutex::new(MieruReceiveState::default())),
            flow: ReceiveFlow::new(1400),
            writer,
            owner: Some(alice.owner_key()),
            staging: None,
        },
    );
    close_owned_mieru_session_entry(&sessions, 42, Some(&bob.owner_key()), None).await;
    assert!(sessions.lock().await.contains_key(&42));
    close_owned_mieru_session_entry(&sessions, 42, Some(&alice.owner_key()), None).await;
    assert!(!sessions.lock().await.contains_key(&42));
    Ok(())
}

#[test]
fn ack_commands_drop_when_outbound_queue_deep_but_close_still_fits() {
    let (tx, rx) = mpsc::channel::<SessionCommand>(SESSION_OUTBOUND_QUEUE);
    for _ in 0..1000 {
        try_send_ack_command(
            &tx,
            SessionCommand::PeerAck {
                un_ack_seq: 1,
                window_size: 1,
            },
        );
    }
    // Acks stop at the depth cap instead of filling the queue,
    // leaving room for Data (semaphore-capped at 8) and Close.
    assert_eq!(rx.len(), SESSION_OUTBOUND_ACK_DEPTH);
    assert!(tx.try_send(SessionCommand::Close).is_ok());
    assert_eq!(rx.len(), SESSION_OUTBOUND_ACK_DEPTH + 1);
}

#[tokio::test]
async fn session_write_backpressures_on_full_outbound_queue() {
    use std::task::{Context as TaskContext, Poll};
    let (_inbound_tx, inbound_rx) = mpsc::channel(SESSION_INBOUND_QUEUE);
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<SessionCommand>(1);
    // Fill the single slot so the next Data write must wait.
    outbound_tx.try_send(SessionCommand::Close).unwrap();
    let mut session = MieruSession::new(inbound_rx, outbound_tx);
    let waker = std::task::Waker::noop();
    let mut cx = TaskContext::from_waker(waker);
    assert!(matches!(
        std::pin::Pin::new(&mut session).poll_write(&mut cx, b"hello"),
        Poll::Pending
    ));
    // Drain the filler; the same write now completes and the
    // Data command is queued, not dropped or errored.
    assert!(matches!(
        outbound_rx.recv().await,
        Some(SessionCommand::Close)
    ));
    // The reservation future was registered with the noop waker;
    // poll again to let it observe the freed slot.
    let mut written = None;
    for _ in 0..10 {
        if let Poll::Ready(result) = std::pin::Pin::new(&mut session).poll_write(&mut cx, b"hello")
        {
            written = Some(result.unwrap());
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(written, Some(5));
    assert!(matches!(
        outbound_rx.recv().await,
        Some(SessionCommand::Data(payload, _)) if payload == b"hello"
    ));
}

#[test]
fn mieru_session_table_cap_boundary() {
    assert!(!mieru_session_table_full(0));
    assert!(!mieru_session_table_full(MAX_MIERU_SESSIONS - 1));
    assert!(mieru_session_table_full(MAX_MIERU_SESSIONS));
    assert!(mieru_session_table_full(MAX_MIERU_SESSIONS + 1));
}

#[test]
fn session_inbound_queue_depth_covers_byte_budget_items() {
    // Every queued payload holds >= RECEIVE_ITEM_OVERHEAD permit
    // bytes, so the byte budget caps items at
    // SESSION_RECEIVE_BYTES / RECEIVE_ITEM_OVERHEAD; the channel
    // depth must exceed that or it becomes the binding limit.
    const _: () = assert!(
        SESSION_INBOUND_QUEUE > SESSION_RECEIVE_BYTES / RECEIVE_ITEM_OVERHEAD,
        "inbound depth must exceed byte-budget item cap"
    );
}

#[test]
fn parse_mieru_user_keeps_credential_verbatim() {
    let user = parse_mieru_user(" user : pass ").expect("parse mieru user");
    assert_eq!(user.username, " user ");
    assert_eq!(user.password, " pass ");
}
