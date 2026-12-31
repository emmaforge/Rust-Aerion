use super::*;
use quinn::crypto::rustls::QuicClientConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_echo() -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    Ok(addr)
}

fn server_config(addr: SocketAddr, obfs: Option<String>) -> Result<HysteriaServerConfig> {
    crate::tls::init_crypto();
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    Ok(HysteriaServerConfig {
        allow_private_destinations: true,
        listen: addr,
        password: "user-a".into(),
        users: vec!["user-b".into()],
        cert_path: PathBuf::new(),
        key_path: PathBuf::new(),
        certificates: vec![certificate.cert.pem()],
        key: Some(certificate.signing_key.serialize_pem()),
        obfs_password: obfs,
        upload_bandwidth: Some(100),
        download_bandwidth: Some(200),
        udp: true,
        auth_timeout: Duration::from_secs(5),
    })
}

async fn spawn_server(obfs: Option<String>) -> Result<(SocketAddr, ProxyCore)> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let addr = socket.local_addr()?;
    socket.set_nonblocking(true)?;
    let core = ProxyCore::new(vec![
        crate::core::CoreUser::password("user-a", "user-a"),
        crate::core::CoreUser::password("user-b", "user-b"),
    ])?;
    tokio::spawn(run_hysteria_server_socket_with_core(
        socket,
        server_config(addr, obfs)?,
        core.clone(),
    ));
    Ok((addr, core))
}

async fn connect_client(addr: SocketAddr, obfs: Option<&str>) -> Result<quinn::Connection> {
    crate::tls::init_crypto();
    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(crate::tls::InsecureVerifier))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"hysteria".to_vec()];
    let quic_tls = QuicClientConfig::try_from(Arc::new(tls))?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(8 * 1024 * 1024));
    client_config.transport_config(Arc::new(transport));
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    socket.set_nonblocking(true)?;
    let mut endpoint = match obfs {
        Some(password) => {
            let socket = XplusUdpSocket::new(socket, password.as_bytes().to_vec())?;
            Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                Arc::new(socket),
                Arc::new(quinn::TokioRuntime),
            )?
        }
        None => Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )?,
    };
    endpoint.set_default_client_config(client_config);
    // Leak the endpoint: dropping it would close the connection.
    let endpoint = Box::leak(Box::new(endpoint));
    Ok(endpoint.connect(addr, "localhost")?.await?)
}

async fn client_hello(connection: &quinn::Connection, auth: &str) -> Result<(bool, u64, u64)> {
    let (mut send, mut recv) = connection.open_bi().await?;
    let mut hello = vec![PROTOCOL_VERSION];
    hello.extend_from_slice(&(50u64 * 125_000).to_be_bytes()); // send 50 Mbps
    hello.extend_from_slice(&(80u64 * 125_000).to_be_bytes()); // recv 80 Mbps
    hello.extend_from_slice(&(auth.len() as u16).to_be_bytes());
    hello.extend_from_slice(auth.as_bytes());
    send.write_all(&hello).await?;
    let mut head = [0u8; 19];
    recv.read_exact(&mut head)
        .await
        .context("read server hello head")?;
    let msg_len = usize::from(u16::from_be_bytes([head[17], head[18]]));
    let mut msg = vec![0u8; msg_len];
    recv.read_exact(&mut msg)
        .await
        .context("read server hello message")?;
    Ok((
        head[0] == 1,
        u64::from_be_bytes(head[1..9].try_into().unwrap()),
        u64::from_be_bytes(head[9..17].try_into().unwrap()),
    ))
}

async fn tcp_request(
    connection: &quinn::Connection,
    target: SocketAddr,
) -> Result<(quinn::SendStream, quinn::RecvStream)> {
    let (mut send, mut recv) = connection.open_bi().await?;
    let host = target.ip().to_string();
    let mut request = vec![REQUEST_TCP];
    request.extend_from_slice(&(host.len() as u16).to_be_bytes());
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&target.port().to_be_bytes());
    send.write_all(&request).await?;
    let mut head = [0u8; 7];
    recv.read_exact(&mut head).await?;
    ensure!(head[0] == 1, "TCP request rejected");
    let msg_len = usize::from(u16::from_be_bytes([head[5], head[6]]));
    let mut msg = vec![0u8; msg_len];
    recv.read_exact(&mut msg).await?;
    Ok((send, recv))
}

#[tokio::test]
async fn hysteria_v1_auth_tcp_billing_cutoff() -> Result<()> {
    let echo = spawn_echo().await?;
    let (addr, core) = spawn_server(None).await?;

    // Bad auth: server hello still sent, OK=0.
    let bad = connect_client(addr, None).await?;
    let (ok, _, _) = client_hello(&bad, "wrong").await?;
    assert!(!ok);
    bad.close(VarInt::from_u32(0), b"done");

    let connection = connect_client(addr, None).await?;
    let (ok, send_bps, recv_bps) = client_hello(&connection, "user-a").await?;
    assert!(ok);
    // Server send = min(down 200Mbps, client recv 80Mbps);
    // server recv = min(up 100Mbps, client send 50Mbps).
    assert_eq!(send_bps, 80 * 125_000);
    assert_eq!(recv_bps, 50 * 125_000);

    let (mut send, mut recv) = tcp_request(&connection, echo).await?;
    send.write_all(b"hello hy1").await?;
    let mut echoed = [0u8; 9];
    recv.read_exact(&mut echoed).await?;
    assert_eq!(&echoed, b"hello hy1");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let snapshot = core.snapshot().await;
    let a = snapshot
        .iter()
        .find(|s| s.user_id == "user-a")
        .expect("snapshot");
    assert_eq!(a.upload_bytes, 9);
    assert_eq!(a.download_bytes, 9);

    // Cutoff closes the whole QUIC connection.
    core.replace_users(vec![crate::core::CoreUser::password("user-b", "user-b")])?;
    let closed = tokio::time::timeout(Duration::from_secs(5), connection.closed()).await;
    assert!(closed.is_ok(), "removed user's connection must be cut");
    Ok(())
}

#[tokio::test]
async fn hysteria_v1_udp_session_and_xplus() -> Result<()> {
    let echo = UdpSocket::bind("127.0.0.1:0").await?;
    let echo_addr = echo.local_addr()?;
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((read, from)) = echo.recv_from(&mut buffer).await {
            let _ = echo.send_to(&buffer[..read], from).await;
        }
    });
    let (addr, core) = spawn_server(Some("obfs-secret".into())).await?;
    let connection = connect_client(addr, Some("obfs-secret")).await?;
    let (ok, _, _) = client_hello(&connection, "user-b").await?;
    assert!(ok);

    // Open a UDP session.
    let (mut send, mut recv) = connection.open_bi().await?;
    let host = echo_addr.ip().to_string();
    let mut request = vec![REQUEST_UDP];
    request.extend_from_slice(&(host.len() as u16).to_be_bytes());
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&echo_addr.port().to_be_bytes());
    send.write_all(&request).await?;
    let mut head = [0u8; 7];
    recv.read_exact(&mut head).await?;
    assert_eq!(head[0], 1);
    let session_id = u32::from_be_bytes(head[1..5].try_into().unwrap());
    assert_ne!(session_id, 0);

    let message = UdpMessage {
        session_id,
        host: host.clone(),
        port: echo_addr.port(),
        msg_id: 1,
        frag_id: 0,
        frag_count: 1,
        payload: b"ping-hy1".to_vec(),
    };
    connection.send_datagram(Bytes::from(encode_udp_message(&message)?))?;
    let datagram = tokio::time::timeout(Duration::from_secs(5), connection.read_datagram())
        .await
        .context("UDP response timed out")??;
    let response = decode_udp_message(&datagram)?;
    assert_eq!(response.session_id, session_id);
    assert_eq!(response.payload, b"ping-hy1");
    assert_eq!(response.port, echo_addr.port());

    tokio::time::sleep(Duration::from_millis(50)).await;
    let snapshot = core.snapshot().await;
    let b = snapshot
        .iter()
        .find(|s| s.user_id == "user-b")
        .expect("snapshot");
    assert_eq!(b.upload_bytes, 8);
    assert_eq!(b.download_bytes, 8);
    Ok(())
}

#[test]
fn udp_message_round_trip_and_fragmentation() -> Result<()> {
    let payload = vec![7u8; 5000];
    let messages = encode_udp_messages(9, 3, "example.com".into(), 53, &payload, Some(1200))?;
    assert!(messages.len() > 1);
    for message in &messages {
        let decoded = decode_udp_message(&encode_udp_message(message)?)?;
        assert_eq!(&decoded, message);
    }
    assert!(decode_udp_message(&[0u8; 4]).is_err());
    Ok(())
}

#[test]
fn xplus_xor_round_trip() {
    let salt = [3u8; XPLUS_SALT_LEN];
    let plain = b"quic packet bytes here";
    let mut cipher = vec![0u8; plain.len()];
    xplus_xor(b"key", &salt, plain, &mut cipher);
    assert_ne!(&cipher, plain);
    let mut back = vec![0u8; plain.len()];
    xplus_xor(b"key", &salt, &cipher, &mut back);
    assert_eq!(&back, plain);
}

#[tokio::test]
async fn hysteria_v1_auth_follows_credential_rotation() -> Result<()> {
    let (addr, core) = spawn_server(None).await?;
    // Both configured users authenticate; a wrong one does not.
    for (auth, expected) in [("user-a", true), ("user-b", true), ("wrong", false)] {
        let connection = connect_client(addr, None).await?;
        let (ok, _, _) = client_hello(&connection, auth).await?;
        assert_eq!(ok, expected, "auth {auth}");
        connection.close(VarInt::from_u32(0), b"done");
    }
    // After rotation only the new credential authenticates.
    core.replace_users(vec![crate::core::CoreUser::password("user-c", "user-c")])?;
    for (auth, expected) in [("user-a", false), ("user-c", true)] {
        let connection = connect_client(addr, None).await?;
        let (ok, _, _) = client_hello(&connection, auth).await?;
        assert_eq!(ok, expected, "auth {auth} after rotation");
        connection.close(VarInt::from_u32(0), b"done");
    }
    Ok(())
}

fn dummy_udp_session(
    dead: bool,
    healed_at: Option<Instant>,
) -> (Arc<UdpSession>, mpsc::Receiver<(ProxyTarget, Vec<u8>)>) {
    let (outbound, outbound_rx) = mpsc::channel(UDP_OUTBOUND_QUEUE);
    let handle = |dead: bool| {
        if dead {
            tokio::spawn(async {})
        } else {
            tokio::spawn(std::future::pending())
        }
    };
    (
        Arc::new(UdpSession {
            last_seen: Arc::new(StdMutex::new(Instant::now())),
            drops: crate::io_util::DropCounter::new(),
            outbound,
            response_handle: StdMutex::new(handle(dead)),
            send_handle: StdMutex::new(handle(false)),
            healed_at,
            control_open: std::sync::atomic::AtomicBool::new(true),
        }),
        outbound_rx,
    )
}

#[tokio::test]
async fn udp_session_is_dead_when_a_task_finished() {
    let (alive, _rx) = dummy_udp_session(false, None);
    assert!(!alive.is_dead());
    let (dead, _rx) = dummy_udp_session(true, None);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(dead.is_dead(), "finished response task marks session dead");
}

#[tokio::test]
async fn dead_udp_session_heals_in_place_and_enqueues() {
    let sessions: UdpSessions = Arc::new(Mutex::new(HashMap::new()));
    let (dead, _dead_rx) = dummy_udp_session(true, None);
    tokio::time::sleep(Duration::from_millis(50)).await;
    sessions.lock().await.insert(7, dead.clone());
    let healed_rx = Arc::new(StdMutex::new(None));
    let healed = {
        let healed_rx = healed_rx.clone();
        get_or_heal_udp_session(&sessions, 7, || async move {
            let (session, rx) = dummy_udp_session(false, Some(Instant::now()));
            *healed_rx.lock().unwrap() = Some(rx);
            Ok(session)
        })
        .await
        .expect("dead session must heal")
    };
    assert!(!Arc::ptr_eq(&healed, &dead));
    assert!(Arc::ptr_eq(sessions.lock().await.get(&7).unwrap(), &healed));
    // The datagram that triggered the heal can enqueue on it.
    healed
        .outbound
        .try_send((
            ProxyTarget::Ip("127.0.0.1:53".parse().unwrap()),
            b"ping".to_vec(),
        ))
        .unwrap();
    // A live session is returned as-is, create not called.
    let again = get_or_heal_udp_session(&sessions, 7, || async {
        panic!("create must not run for a live session")
    })
    .await
    .unwrap();
    assert!(Arc::ptr_eq(&again, &healed));
}

#[tokio::test]
async fn closed_udp_session_id_is_not_revived() {
    let sessions: UdpSessions = Arc::new(Mutex::new(HashMap::new()));
    // Unknown id: miss drops, create never runs.
    assert!(
        get_or_heal_udp_session(&sessions, 9, || async {
            panic!("create must not run for a missing session")
        })
        .await
        .is_none()
    );
    // Entry removed while the heal binds (stream closed): the
    // healed session must not be installed.
    let (dead, _rx) = dummy_udp_session(true, None);
    tokio::time::sleep(Duration::from_millis(50)).await;
    sessions.lock().await.insert(9, dead);
    let removing = sessions.clone();
    let result = get_or_heal_udp_session(&sessions, 9, || async move {
        removing.lock().await.remove(&9);
        Ok(dummy_udp_session(false, Some(Instant::now())).0)
    })
    .await;
    assert!(result.is_none());
    assert!(sessions.lock().await.is_empty());
}

#[tokio::test]
async fn udp_session_heal_is_rate_limited() {
    let sessions: UdpSessions = Arc::new(Mutex::new(HashMap::new()));
    // Died immediately after a heal: no second heal within 1s.
    let (dead, _rx) = dummy_udp_session(true, Some(Instant::now()));
    tokio::time::sleep(Duration::from_millis(50)).await;
    sessions.lock().await.insert(3, dead.clone());
    assert!(
        get_or_heal_udp_session(&sessions, 3, || async {
            panic!("create must not run inside the heal interval")
        })
        .await
        .is_none()
    );
    assert!(Arc::ptr_eq(sessions.lock().await.get(&3).unwrap(), &dead));
    // Once the interval has passed, healing resumes.
    let (dead, _rx) = dummy_udp_session(
        true,
        Some(Instant::now() - UDP_SESSION_HEAL_INTERVAL - Duration::from_millis(1)),
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    sessions.lock().await.insert(3, dead);
    assert!(
        get_or_heal_udp_session(&sessions, 3, || async {
            Ok(dummy_udp_session(false, Some(Instant::now())).0)
        })
        .await
        .is_some()
    );
}

#[test]
fn udp_message_rejects_trailing_bytes_and_zero_port() -> Result<()> {
    let message = UdpMessage {
        session_id: 1,
        host: "example.com".into(),
        port: 53,
        msg_id: 2,
        frag_id: 0,
        frag_count: 1,
        payload: b"abc".to_vec(),
    };
    let encoded = encode_udp_message(&message)?;
    assert_eq!(decode_udp_message(&encoded)?.payload, b"abc".to_vec());
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(decode_udp_message(&trailing).is_err());
    let zero_port = UdpMessage { port: 0, ..message };
    assert!(decode_udp_message(&encode_udp_message(&zero_port)?).is_err());
    Ok(())
}
