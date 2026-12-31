use super::*;
use crate::server::{ServerConfig, run_server_listener};
use tokio::time::timeout;

#[tokio::test]
async fn reused_sessions_reclaim_streams_and_cancelled_open_cannot_be_reused() -> Result<()> {
    tls::init_crypto();
    let temp = tempfile::tempdir()?;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert_path = temp.path().join("server.crt");
    let key_path = temp.path().join("server.key");
    std::fs::write(&cert_path, cert.cert.pem())?;
    std::fs::write(&key_path, cert.signing_key.serialize_pem())?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(run_server_listener(
        listener,
        ServerConfig {
            allow_private_destinations: true,
            listen: addr,
            password: "secret".into(),
            users: vec![],
            cert_path,
            key_path,
            certificates: vec![],
            key: None,
            padding_scheme: PaddingScheme::default_lines(),
            heartbeat_interval_secs: 1,
            ech: None,
            multiplex: Default::default(),
        },
    ));
    let target = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = target.local_addr()?;
    let target_task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = target.accept() => {
                    let (mut stream, _) = accepted?;
                    connections.spawn(async move {
                        let mut bytes = Vec::new();
                        stream.read_to_end(&mut bytes).await
                    });
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), std::io::Error>(())
    });
    let config = ClientConfig {
        listen: addr,
        server_host: "127.0.0.1".into(),
        server_port: addr.port(),
        password: "secret".into(),
        sni: "localhost".into(),
        insecure: true,
        client_fingerprint: None,
        ca_cert_paths: vec![],
        ca_certificates: vec![],
        disable_system_roots: false,
        pinned_cert_sha256: vec![],
        padding_scheme: PaddingScheme::default_lines(),
        heartbeat_interval_secs: 1,
        udp: true,
        multiplex: Default::default(),
    };
    let result = timeout(Duration::from_secs(10), async {
        let padding = PaddingScheme::from_lines(config.padding_scheme.clone())?;
        let shared = Arc::new(Mutex::new(super::SharedPaddingState::new(padding.clone())));
        let session = ClientSession::connect(
            &config,
            tls::client_config(true),
            padding.clone(),
            shared.clone(),
        )
        .await?;
        for _ in 0..32 {
            let mut stream = session
                .open_stream(ProxyTarget::Ip(target_addr), vec![])
                .await?;
            stream.registration.finish().await;
            drop(stream);
            assert!(session.streams.lock().unwrap().is_empty());
            assert!(session.is_alive());
        }
        session.next_stream_id.store(u32::MAX - 1, Ordering::SeqCst);
        let mut stream = session
            .open_stream(ProxyTarget::Ip(target_addr), vec![])
            .await?;
        assert_eq!(stream.stream_id, u32::MAX - 1);
        stream.registration.finish().await;
        drop(stream);
        assert!(
            session
                .open_stream(ProxyTarget::Ip(target_addr), vec![])
                .await
                .is_err()
        );
        assert_eq!(session.next_stream_id.load(Ordering::SeqCst), u32::MAX);
        assert!(!session.is_alive());

        let session =
            ClientSession::connect(&config, tls::client_config(true), padding, shared).await?;
        let writer = session.writer.lock().await;
        assert!(
            timeout(
                Duration::from_millis(20),
                session.open_stream(ProxyTarget::Ip(target_addr), vec![])
            )
            .await
            .is_err()
        );
        assert!(session.streams.lock().unwrap().is_empty());
        assert!(!session.is_alive());
        drop(writer);
        session.close("test completed").await;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("AnyTLS stream lifecycle test timed out")
    .and_then(|result| result);
    server.abort();
    target_task.abort();
    result
}

// ---------------------------------------------------------------------
// AnyTLS native multiplexing (panel multiplex switch)
// ---------------------------------------------------------------------

use crate::core::ProxyCore as TestCore;
use crate::server::run_server_listener_with_core;

struct MuxHarness {
    socks_addr: SocketAddr,
    echo_addr: SocketAddr,
    core: TestCore,
    tasks: Vec<tokio::task::JoinHandle<Result<()>>>,
}

impl Drop for MuxHarness {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn spawn_echo_target() -> Result<(SocketAddr, tokio::task::JoinHandle<Result<()>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await?;
            tokio::spawn(async move {
                let mut buffer = [0u8; 16 * 1024];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    });
    Ok((addr, task))
}

async fn spawn_mux_harness(
    client_multiplex: AnyTlsMultiplexOptions,
    server_multiplex: AnyTlsMultiplexOptions,
) -> Result<MuxHarness> {
    tls::init_crypto();
    let temp = tempfile::tempdir()?;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert_path = temp.path().join("server.crt");
    let key_path = temp.path().join("server.key");
    std::fs::write(&cert_path, cert.cert.pem())?;
    std::fs::write(&key_path, cert.signing_key.serialize_pem())?;
    // Keep cert files alive for the harness lifetime by leaking
    // the tempdir (test process, tiny).
    std::mem::forget(temp);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_addr = listener.local_addr()?;
    let core = TestCore::from_credentials("secret", &[]);
    let server = tokio::spawn(run_server_listener_with_core(
        listener,
        ServerConfig {
            allow_private_destinations: true,
            listen: server_addr,
            password: "secret".into(),
            users: vec![],
            cert_path,
            key_path,
            certificates: vec![],
            key: None,
            padding_scheme: PaddingScheme::default_lines(),
            heartbeat_interval_secs: 1,
            ech: None,
            multiplex: server_multiplex,
        },
        core.clone(),
    ));
    let (echo_addr, echo_task) = spawn_echo_target().await?;
    let socks_listener = TcpListener::bind("127.0.0.1:0").await?;
    let socks_addr = socks_listener.local_addr()?;
    let client = tokio::spawn(run_client_listener(
        socks_listener,
        ClientConfig {
            listen: socks_addr,
            server_host: "127.0.0.1".into(),
            server_port: server_addr.port(),
            password: "secret".into(),
            sni: "localhost".into(),
            insecure: true,
            client_fingerprint: None,
            ca_cert_paths: vec![],
            ca_certificates: vec![],
            disable_system_roots: false,
            pinned_cert_sha256: vec![],
            padding_scheme: PaddingScheme::default_lines(),
            heartbeat_interval_secs: 1,
            udp: true,
            multiplex: client_multiplex,
        },
        None,
    ));
    Ok(MuxHarness {
        socks_addr,
        echo_addr,
        core,
        tasks: vec![server, echo_task, client],
    })
}

/// SOCKS5 CONNECT through the harness client; returns the
/// stream and the reply code.
async fn socks_connect(socks_addr: SocketAddr, target: SocketAddr) -> Result<(TcpStream, u8)> {
    let mut stream = TcpStream::connect(socks_addr).await?;
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    ensure!(greeting == [0x05, 0x00], "socks greeting {greeting:?}");
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    match target.ip() {
        IpAddr::V4(ip) => request.extend_from_slice(&ip.octets()),
        IpAddr::V6(_) => bail!("test helper is IPv4 only"),
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await?;
    Ok((stream, reply[1]))
}

async fn echo_roundtrip(stream: &mut TcpStream, payload: &[u8]) -> Result<()> {
    stream.write_all(payload).await?;
    let mut received = vec![0u8; payload.len()];
    timeout(Duration::from_secs(10), stream.read_exact(&mut received)).await??;
    ensure!(received == payload, "echo mismatch");
    Ok(())
}

fn mux_options(max_connections: u32, max_streams: u32) -> AnyTlsMultiplexOptions {
    AnyTlsMultiplexOptions {
        enabled: true,
        max_connections,
        max_streams,
    }
}

#[tokio::test]
async fn multiplex_packs_concurrent_sessions_on_one_tls_and_bills_exactly() -> Result<()> {
    let harness = spawn_mux_harness(mux_options(0, 0), mux_options(0, 0)).await?;
    let mut streams = Vec::new();
    let mut total = 0u64;
    for index in 0..4u8 {
        let (mut stream, code) = socks_connect(harness.socks_addr, harness.echo_addr).await?;
        assert_eq!(code, 0, "socks connect {index}");
        let payload = vec![b'a' + index; 4096 + index as usize * 977];
        total += payload.len() as u64;
        echo_roundtrip(&mut stream, &payload).await?;
        streams.push(stream);
    }
    // All four sessions share one TLS connection = one core
    // session server-side (device/connection counting sees one
    // session, one IP).
    let snapshot = harness.core.snapshot().await;
    assert_eq!(snapshot.len(), 1);
    assert_eq!(
        snapshot[0].online_sessions, 1,
        "multiplex must share one TLS"
    );
    assert_eq!(snapshot[0].online_ips, 1);
    // Billing is per-stream exact despite sharing: upload and
    // download each equal the payload bytes, nothing for
    // framing/padding/heartbeats.
    assert_eq!(snapshot[0].upload_bytes, total);
    assert_eq!(snapshot[0].download_bytes, total);
    drop(streams);
    Ok(())
}

#[tokio::test]
async fn multiplex_off_keeps_exclusive_sessions() -> Result<()> {
    let harness = spawn_mux_harness(Default::default(), Default::default()).await?;
    let mut streams = Vec::new();
    for _ in 0..3 {
        let (mut stream, code) = socks_connect(harness.socks_addr, harness.echo_addr).await?;
        assert_eq!(code, 0);
        echo_roundtrip(&mut stream, b"exclusive").await?;
        streams.push(stream);
    }
    let snapshot = harness.core.snapshot().await;
    assert_eq!(
        snapshot[0].online_sessions, 3,
        "exclusive mode: one TLS per in-flight session"
    );
    drop(streams);
    Ok(())
}

#[tokio::test]
async fn multiplex_single_stream_failure_does_not_kill_others() -> Result<()> {
    let harness = spawn_mux_harness(mux_options(1, 0), mux_options(0, 0)).await?;
    let (mut first, code) = socks_connect(harness.socks_addr, harness.echo_addr).await?;
    assert_eq!(code, 0);
    echo_roundtrip(&mut first, b"first").await?;
    // Dial failure on a second stream of the same TLS.
    let dead = TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = dead.local_addr()?;
    drop(dead);
    let (_failed, code) = socks_connect(harness.socks_addr, dead_addr).await?;
    assert_ne!(code, 0, "dial to closed port must fail that stream");
    // The shared connection and the first stream survive.
    echo_roundtrip(&mut first, b"still alive").await?;
    let (mut third, code) = socks_connect(harness.socks_addr, harness.echo_addr).await?;
    assert_eq!(code, 0);
    echo_roundtrip(&mut third, b"third").await?;
    // Abruptly dropping one stream leaves the other working.
    drop(first);
    echo_roundtrip(&mut third, b"after drop").await?;
    let snapshot = harness.core.snapshot().await;
    assert_eq!(snapshot[0].online_sessions, 1);
    Ok(())
}

#[tokio::test]
async fn multiplex_half_close_drains_delayed_response() -> Result<()> {
    let harness = spawn_mux_harness(mux_options(1, 0), mux_options(0, 0)).await?;
    // Target that only answers after seeing EOF (half-close).
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = listener.local_addr()?;
    let target = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        stream.write_all(b"delayed:").await?;
        stream.write_all(&request).await?;
        stream.shutdown().await?;
        Ok::<(), anyhow::Error>(())
    });
    let (mut stream, code) = socks_connect(harness.socks_addr, target_addr).await?;
    assert_eq!(code, 0);
    // A second stream on the same TLS stays usable throughout.
    let (mut other, code) = socks_connect(harness.socks_addr, harness.echo_addr).await?;
    assert_eq!(code, 0);
    stream.write_all(b"ping").await?;
    stream.shutdown().await?;
    echo_roundtrip(&mut other, b"concurrent").await?;
    let mut response = Vec::new();
    timeout(Duration::from_secs(10), stream.read_to_end(&mut response)).await??;
    assert_eq!(response, b"delayed:ping");
    target.await??;
    Ok(())
}

#[tokio::test]
async fn multiplex_pool_caps_wait_for_a_free_slot() -> Result<()> {
    let harness = spawn_mux_harness(mux_options(1, 2), mux_options(0, 0)).await?;
    let (mut first, code) = socks_connect(harness.socks_addr, harness.echo_addr).await?;
    assert_eq!(code, 0);
    let (mut second, code) = socks_connect(harness.socks_addr, harness.echo_addr).await?;
    assert_eq!(code, 0);
    echo_roundtrip(&mut first, b"one").await?;
    echo_roundtrip(&mut second, b"two").await?;
    // Third acquire must wait: pool is 1 connection x 2 streams.
    let socks_addr = harness.socks_addr;
    let echo_addr = harness.echo_addr;
    let third = tokio::spawn(async move { socks_connect(socks_addr, echo_addr).await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!third.is_finished(), "third stream must wait for a slot");
    drop(first);
    let (mut third_stream, code) = timeout(Duration::from_secs(10), third).await???;
    assert_eq!(code, 0);
    echo_roundtrip(&mut third_stream, b"three").await?;
    echo_roundtrip(&mut second, b"two again").await?;
    Ok(())
}

#[tokio::test]
async fn multiplex_server_cap_refuses_extra_stream_only() -> Result<()> {
    // Server caps 2 streams per TLS; client would pack more.
    let harness = spawn_mux_harness(mux_options(1, 64), mux_options(0, 2)).await?;
    let (mut first, code) = socks_connect(harness.socks_addr, harness.echo_addr).await?;
    assert_eq!(code, 0);
    let (mut second, code) = socks_connect(harness.socks_addr, harness.echo_addr).await?;
    assert_eq!(code, 0);
    let (_third, code) = socks_connect(harness.socks_addr, harness.echo_addr).await?;
    assert_ne!(code, 0, "server cap must refuse the third stream");
    echo_roundtrip(&mut first, b"first survives").await?;
    echo_roundtrip(&mut second, b"second survives").await?;
    Ok(())
}

#[tokio::test]
async fn multiplex_slow_consumer_does_not_block_other_streams() -> Result<()> {
    let harness = spawn_mux_harness(mux_options(1, 0), mux_options(0, 0)).await?;
    // Flood target: writes 1 MiB then echoes.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let flood_addr = listener.local_addr()?;
    let flood = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let chunk = vec![0x5au8; 64 * 1024];
        for _ in 0..16 {
            stream.write_all(&chunk).await?;
        }
        let mut buffer = [0u8; 1024];
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => stream.write_all(&buffer[..read]).await?,
            }
        }
        Ok::<(), anyhow::Error>(())
    });
    let (mut slow, code) = socks_connect(harness.socks_addr, flood_addr).await?;
    assert_eq!(code, 0);
    // Do not read `slow` yet; another stream on the same TLS
    // must still round-trip (bounded queues, no head-of-line
    // block of the frame loop).
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (mut other, code) = socks_connect(harness.socks_addr, harness.echo_addr).await?;
    assert_eq!(code, 0);
    echo_roundtrip(&mut other, b"unblocked").await?;
    // Now drain the flood: either all 1 MiB arrives intact or
    // the stream was truncated with an error — never a hang
    // and never silent short data presented as clean EOF
    // before the full amount without an error. (Local socket
    // buffers usually absorb 1 MiB, so intact is expected.)
    let mut received = 0usize;
    let mut buffer = vec![0u8; 64 * 1024];
    let drain = timeout(Duration::from_secs(15), async {
        while received < 1024 * 1024 {
            let read = slow.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            ensure!(buffer[..read].iter().all(|b| *b == 0x5a), "flood corrupted");
            received += read;
        }
        Ok::<(), anyhow::Error>(())
    })
    .await;
    match drain {
        Ok(Ok(())) => assert_eq!(received, 1024 * 1024, "flood truncated silently"),
        Ok(Err(error)) => {
            // Explicit truncation error is the bounded outcome.
            tracing::info!("slow stream truncated explicitly: {error:?}");
        }
        Err(_) => bail!("slow stream drain hung"),
    }
    flood.abort();
    Ok(())
}

#[tokio::test]
async fn multiplex_uot_shares_connection_with_tcp() -> Result<()> {
    // UDP is blackholed in the build sandbox; the staging run
    // exercises this for real. Skip only on bind permission.
    let udp_echo = match UdpSocket::bind("127.0.0.1:0").await {
        Ok(socket) => socket,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!("skipping UOT multiplex test: UDP bind not permitted here");
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    // The sandbox blackholes UDP at send/recv even when bind
    // succeeds; probe a loopback round-trip and skip only on
    // permission failure (staging runs this for real).
    {
        let probe = UdpSocket::bind("127.0.0.1:0").await?;
        let probe_addr = probe.local_addr()?;
        let roundtrip = async {
            probe.send_to(b"probe", probe_addr).await?;
            let mut buffer = [0u8; 16];
            timeout(Duration::from_secs(2), probe.recv_from(&mut buffer))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "udp probe timed out")
                })?
        }
        .await;
        match roundtrip {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                eprintln!("skipping UOT multiplex test: UDP not permitted here");
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
    }
    let udp_echo_addr = udp_echo.local_addr()?;
    let udp_task = tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        loop {
            let (read, from) = udp_echo.recv_from(&mut buffer).await?;
            udp_echo.send_to(&buffer[..read], from).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    });
    let harness = spawn_mux_harness(mux_options(1, 0), mux_options(0, 0)).await?;
    // TCP stream held open on the shared TLS.
    let (mut tcp, code) = socks_connect(harness.socks_addr, harness.echo_addr).await?;
    assert_eq!(code, 0);
    echo_roundtrip(&mut tcp, b"tcp stream").await?;
    // SOCKS UDP ASSOCIATE on the same connection.
    let mut control = TcpStream::connect(harness.socks_addr).await?;
    control.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting = [0u8; 2];
    control.read_exact(&mut greeting).await?;
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut reply = [0u8; 10];
    control.read_exact(&mut reply).await?;
    assert_eq!(reply[1], 0, "udp associate reply");
    let relay_addr = SocketAddr::from((
        [reply[4], reply[5], reply[6], reply[7]],
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    let client_udp = UdpSocket::bind("127.0.0.1:0").await?;
    let mut packet = vec![0, 0, 0, 0x01];
    match udp_echo_addr.ip() {
        IpAddr::V4(ip) => packet.extend_from_slice(&ip.octets()),
        IpAddr::V6(_) => bail!("IPv4 only"),
    }
    packet.extend_from_slice(&udp_echo_addr.port().to_be_bytes());
    packet.extend_from_slice(b"uot-ping");
    client_udp.send_to(&packet, relay_addr).await?;
    let mut buffer = [0u8; 2048];
    let (read, _) = timeout(Duration::from_secs(10), client_udp.recv_from(&mut buffer)).await??;
    ensure!(
        buffer[..read].ends_with(b"uot-ping"),
        "UOT echo mismatch: {:?}",
        &buffer[..read]
    );
    echo_roundtrip(&mut tcp, b"tcp still works").await?;
    let snapshot = harness.core.snapshot().await;
    assert_eq!(snapshot[0].online_sessions, 1, "UOT + TCP share one TLS");
    udp_task.abort();
    Ok(())
}
