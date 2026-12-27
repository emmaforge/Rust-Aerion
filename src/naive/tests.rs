use super::*;

#[test]
fn accepts_naive_quic_congestion_controls() -> Result<()> {
    for value in ["", "bbr", "cubic", "reno", "newreno", "new_reno"] {
        naive_quic_transport_config(value)
            .with_context(|| format!("accept Naive QUIC congestion control {value:?}"))?;
    }
    let error = naive_quic_transport_config("bbr2").expect_err("bbr2 is not wired in quinn");
    assert!(
        error
            .to_string()
            .contains("unsupported Naive quic_congestion_control bbr2")
    );
    Ok(())
}

#[test]
fn padding_header_lengths_match_naiveproxy_ranges() {
    for _ in 0..32 {
        let request = naive_padding_header().unwrap();
        assert!(request.len() >= 16 && request.len() < 32);
        let response = naive_response_padding_header().unwrap();
        assert!(response.len() >= 30 && response.len() < 62);
    }
}

fn naive_server_config(username: &str, password: &str, users: Vec<String>) -> NaiveServerConfig {
    NaiveServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        username: username.to_string(),
        password: password.to_string(),
        users,
        cert_path: PathBuf::new(),
        key_path: PathBuf::new(),
        certificates: Vec::new(),
        key: None,
        udp_over_tcp: false,
        tcp: true,
        quic: false,
        quic_congestion_control: default_naive_quic_congestion_control(),
    }
}

#[test]
fn naive_server_refuses_empty_credentials() {
    // Regression: empty credentials made every CONNECT skip auth, turning
    // a standalone Naive server into an unauthenticated open proxy.
    for config in [
        naive_server_config("", "", Vec::new()),
        naive_server_config(
            "  ",
            " ",
            vec![String::new(), ":".to_string(), " : ".to_string()],
        ),
    ] {
        assert!(naive_credentials(&config.username, &config.password, &config.users).is_empty());
        // Rejected before TLS material is even looked at.
        let error = NaiveServerRuntime::from_config(&config, ProxyCore::empty())
            .err()
            .expect("empty credentials must be refused");
        assert!(
            error.to_string().contains("no configured credentials"),
            "unexpected error: {error:#}"
        );
    }
    // A configured credential passes the gate (and then fails on the
    // deliberately missing TLS material instead).
    let config = naive_server_config("user", "password", Vec::new());
    let error = NaiveServerRuntime::from_config(&config, ProxyCore::empty())
        .err()
        .expect("missing TLS material must fail");
    assert!(
        !error.to_string().contains("no configured credentials"),
        "credential gate wrongly rejected a configured user: {error:#}"
    );
    // Auth check itself is fail-closed for an empty credential list,
    // including a header carrying the empty ":" credential.
    assert!(naive_auth_credential(None, &[]).is_none());
    assert!(naive_auth_credential(Some("Basic Og=="), &[]).is_none());
    assert!(naive_auth_credential(None, &["user:password".to_string()]).is_none());
}

#[tokio::test]
async fn standalone_naive_server_with_empty_credentials_does_not_start() {
    let error = run_naive_server(naive_server_config("", "", Vec::new()))
        .await
        .expect_err("standalone server must not start without credentials");
    assert!(
        error.to_string().contains("no configured credentials"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn uot_destination_memory_evicts_oldest_and_refreshes() {
    let destinations = StdMutex::new(VecDeque::new());
    let target =
        |port: u16| ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    for port in 0..(MAX_NAIVE_UOT_DESTINATIONS as u16 + 2) {
        remember_uot_destination(&destinations, target(port));
    }
    {
        let known = destinations.lock().unwrap();
        assert_eq!(known.len(), MAX_NAIVE_UOT_DESTINATIONS);
        assert_eq!(known.front(), Some(&target(2)));
    }
    // Re-contacting a destination refreshes it instead of
    // duplicating it, so active flows are not evicted.
    remember_uot_destination(&destinations, target(2));
    remember_uot_destination(&destinations, target(60000));
    let known = destinations.lock().unwrap();
    assert_eq!(known.len(), MAX_NAIVE_UOT_DESTINATIONS);
    assert!(known.contains(&target(2)));
    assert!(!known.contains(&target(3)));
}

#[tokio::test]
async fn uot_association_shares_socket_and_drains_after_eof() -> Result<()> {
    // Some sandboxes block UDP sendto with EPERM (the bench
    // harness documents this); the association cannot be
    // exercised there, so skip instead of failing. CI and
    // staging hosts allow loopback UDP and run the full test.
    {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let peer = std::net::UdpSocket::bind("127.0.0.1:0")?;
        if peer.send_to(b"probe", probe.local_addr()?).is_err() {
            eprintln!("skipping UOT association test: UDP loopback unavailable");
            return Ok(());
        }
    }
    // UDP echo that records the source address of every packet.
    let echo = UdpSocket::bind("127.0.0.1:0").await?;
    let echo_addr = echo.local_addr()?;
    let (seen_tx, mut seen_rx) = mpsc::channel::<SocketAddr>(256);
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((read, peer)) = echo.recv_from(&mut buffer).await {
            let _ = seen_tx.try_send(peer);
            let _ = echo.send_to(&buffer[..read], peer).await;
        }
    });

    let request = legacy_uot_request();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    let mut association = NaiveUotAssociation::start_with_drain(
        &request,
        tx,
        None,
        Duration::from_millis(200),
        Duration::from_secs(2),
    )
    .await?;

    // More packets than the old 64-outstanding per-packet cap:
    // none may be dropped while replies are in flight.
    let destination = ProxyTarget::Ip(echo_addr);
    for seq in 0..100u32 {
        association.enqueue(destination.clone(), seq.to_be_bytes().to_vec());
    }
    let mut received = Vec::new();
    while received.len() < 100 {
        let packet = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .context("timed out waiting for UOT replies")?
            .context("UOT downlink closed early")?;
        let (source, payload) = uot::decode_associate_packet(&packet)?;
        assert_eq!(source, destination);
        received.push(u32::from_be_bytes(payload.try_into().expect("4-byte seq")));
    }
    received.sort_unstable();
    assert_eq!(received, (0..100).collect::<Vec<_>>());

    // Every packet left from the same source port (one shared
    // socket), not a fresh ephemeral port per packet.
    let mut sources = Vec::new();
    while let Ok(peer) = seen_rx.try_recv() {
        sources.push(peer);
    }
    assert_eq!(sources.len(), 100);
    assert!(sources.iter().all(|peer| *peer == sources[0]));

    // A reply arriving after client half-close (finish) is
    // still delivered during the drain grace.
    association.enqueue(destination.clone(), 999u32.to_be_bytes().to_vec());
    association.finish().await;
    let packet = rx.recv().await.context("reply after EOF was discarded")?;
    let (_source, payload) = uot::decode_associate_packet(&packet)?;
    assert_eq!(payload, 999u32.to_be_bytes());
    echo_task.abort();
    Ok(())
}
