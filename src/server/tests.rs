use super::*;

fn test_acceptor() -> Result<ServerTlsAcceptor> {
    tls::init_crypto();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    tls::build_server_tls_acceptor(&ServerTlsMaterial {
        cert_path: None,
        key_path: None,
        certificates: vec![cert.cert.pem()],
        key: Some(cert.signing_key.serialize_pem()),
        label: "authentication deadline test".into(),
        alpn_protocols: Vec::new(),
        early_data: false,
        ech: None,
    })
}

async fn idle_handshake(is_tls: bool) -> Result<()> {
    let acceptor = test_acceptor()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let peer = TcpStream::connect(listener.local_addr()?).await?;
    let (stream, addr) = listener.accept().await?;
    let core = ProxyCore::from_credentials("secret", &[]);
    let padding = PaddingScheme::from_lines(PaddingScheme::default_lines())?;
    let task = tokio::spawn(handle_client(
        stream,
        acceptor,
        padding,
        core,
        5,
        MAX_SESSION_STREAMS,
        addr,
    ));
    let mut peer: Box<dyn crate::vless_transport::TransportStream> = if is_tls {
        Box::new(
            tokio_rustls::TlsConnector::from(tls::client_config(true))
                .connect(rustls::pki_types::ServerName::try_from("localhost")?, peer)
                .await?,
        )
    } else {
        Box::new(peer)
    };
    let error = tokio::time::timeout(
        crate::io_util::HANDSHAKE_TIMEOUT + Duration::from_secs(3),
        task,
    )
    .await??
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("AnyTLS authentication timed out")
    );
    let mut byte = [0];
    // A TLS connection may signal unexpected EOF instead of a close_notify.
    let read = tokio::time::timeout(Duration::from_secs(1), peer.read(&mut byte)).await?;
    assert!(read.is_err() || read? == 0);
    Ok(())
}

#[tokio::test]
async fn silent_tls_handshake_has_a_deadline() -> Result<()> {
    idle_handshake(false).await
}

#[tokio::test]
async fn silent_authentication_preface_has_a_deadline() -> Result<()> {
    idle_handshake(true).await
}

#[tokio::test]
async fn queued_dial_does_not_block_mux_parser_and_fin_cancels_it() -> Result<()> {
    let acceptor = test_acceptor()?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let peer = TcpStream::connect(listener.local_addr()?).await?;
    let (stream, _) = listener.accept().await?;
    let connector = tokio_rustls::TlsConnector::from(tls::client_config(true));
    let (stream, peer) = tokio::join!(
        acceptor.accept(stream),
        connector.connect(rustls::pki_types::ServerName::try_from("localhost")?, peer)
    );
    let stream = stream?;
    let mut peer = peer?;
    let (_reader, writer) = split(EarlyDataTlsStream::new(stream, Vec::new()));
    let connection_abort = Arc::new(TaskAbort::new());
    let writer = spawn_anytls_writer(writer, connection_abort.clone());
    let core = ProxyCore::from_credentials("secret", &[]);
    let session = core.authenticate("secret").await?;
    // Dial and uplink are separate budgets in production (pending
    // dial count vs queued-uplink bytes); holding the only dial
    // permit queues the first stream's dial without touching the
    // byte budget its initial payload is charged against.
    let dial_budget = Arc::new(Semaphore::new(1));
    let uplink_budget = Arc::new(Semaphore::new(MAX_QUEUED_UPLINK_PER_CONNECTION));
    let held = dial_budget.clone().acquire_owned().await?;
    let target = TcpListener::bind("127.0.0.1:0").await?;
    let mut payload = encode_target(&ProxyTarget::Ip(target.local_addr()?))?;
    payload.extend_from_slice(b"hello");
    let (_, control) = tokio::time::timeout(
        Duration::from_secs(1),
        open_stream(
            Frame {
                cmd: CMD_PSH,
                stream_id: 1,
                payload: payload.clone(),
            },
            writer.clone(),
            session.clone(),
            connection_abort.clone(),
            dial_budget.clone(),
            uplink_budget.clone(),
            Arc::new(crate::admission::try_acquire_stream().expect("stream budget")),
        ),
    )
    .await??;
    tokio::task::yield_now().await;
    drop(control);
    drop(held);
    let (_, control) = open_stream(
        Frame {
            cmd: CMD_PSH,
            stream_id: 2,
            payload,
        },
        writer,
        session,
        connection_abort.clone(),
        dial_budget.clone(),
        uplink_budget,
        Arc::new(crate::admission::try_acquire_stream().expect("stream budget")),
    )
    .await?;
    let (mut remote, _) = tokio::time::timeout(Duration::from_secs(1), target.accept()).await??;
    let frame = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut peer)).await??;
    assert_eq!((frame.cmd, frame.stream_id), (CMD_SYNACK, 2));
    let mut hello = [0; 5];
    remote.read_exact(&mut hello).await?;
    assert_eq!(&hello, b"hello");
    remote.write_all(b"reply").await?;
    let frame = tokio::time::timeout(Duration::from_secs(1), read_frame(&mut peer)).await??;
    assert_eq!((frame.cmd, frame.stream_id), (CMD_PSH, 2));
    assert_eq!(frame.payload, b"reply");
    drop(control);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), remote.read(&mut hello)).await??,
        0
    );
    connection_abort.trigger();
    Ok(())
}

#[tokio::test]
async fn expire_pending_reaps_stale_syn_and_uot() {
    let (tx, mut rx) = mpsc::channel::<OutFrame>(16);
    let writer = AnyTlsWriter::new(tx, Arc::new(Semaphore::new(1024)));
    let old = std::time::Instant::now() - PENDING_SYN_TIMEOUT - Duration::from_secs(1);
    let permit = || Arc::new(crate::admission::try_acquire_stream().expect("stream permit"));
    let mut pending = HashMap::from([
        (1, (old, permit())),
        (2, (std::time::Instant::now(), permit())),
    ]);
    let mut pending_uot = HashMap::from([(
        3,
        (
            ProxyTarget::Domain("example.com".into(), 53),
            vec![1, 2],
            old,
            permit(),
        ),
    )]);
    expire_pending(
        &mut pending,
        &mut pending_uot,
        &writer,
        &mut std::collections::VecDeque::new(),
    );
    assert!(!pending.contains_key(&1), "stale SYN reaped");
    assert!(pending.contains_key(&2), "fresh SYN kept");
    assert!(pending_uot.is_empty(), "stale pending UOT reaped");
    let mut finned = Vec::new();
    while let Ok(frame) = rx.try_recv() {
        assert_eq!(frame.cmd, CMD_FIN);
        finned.push(frame.stream_id);
    }
    finned.sort_unstable();
    assert_eq!(finned, vec![1, 3]);
}
