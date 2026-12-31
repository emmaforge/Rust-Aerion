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
        allow_private_destinations: true,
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
    let empty = NaiveCredentialIndex::new(Vec::new());
    assert!(naive_auth_credential(None, &empty).is_none());
    assert!(naive_auth_credential(Some("Basic Og=="), &empty).is_none());
    let index = NaiveCredentialIndex::new(vec!["user:password".to_string()]);
    assert!(naive_auth_credential(None, &index).is_none());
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
    let destinations = StdMutex::new(UotDestinations::default());
    let target =
        |port: u16| ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    for port in 0..(MAX_NAIVE_UOT_DESTINATIONS as u16 + 2) {
        remember_uot_destination(&destinations, target(port));
    }
    {
        let known = destinations.lock().unwrap();
        assert_eq!(known.map.len(), MAX_NAIVE_UOT_DESTINATIONS);
        assert!(!known.map.contains_key(&target(0)));
        assert!(known.map.contains_key(&target(2)));
    }
    // Re-contacting a destination refreshes it instead of
    // duplicating it, so active flows are not evicted.
    remember_uot_destination(&destinations, target(2));
    remember_uot_destination(&destinations, target(60000));
    let known = destinations.lock().unwrap();
    assert_eq!(known.map.len(), MAX_NAIVE_UOT_DESTINATIONS);
    assert!(known.map.contains_key(&target(2)));
    assert!(!known.map.contains_key(&target(3)));
}

#[test]
fn uot_mapped_destination_reply_is_accepted() {
    // audit31 M-3: the destination was contacted in mapped
    // IPv6 form, the reply source is reported as IPv4 (or the
    // reverse, from a proxy exit). Both sides canonicalize,
    // so the exact check hits either way.
    let destinations = StdMutex::new(UotDestinations::default());
    remember_uot_destination(
        &destinations,
        ProxyTarget::Ip("[::ffff:8.8.8.8]:53".parse().unwrap()),
    );
    let reply = ProxyTarget::Ip("8.8.8.8:53".parse().unwrap());
    assert!(uot_reply_accepted(&destinations, &reply, |_| false));
    // A different host or port is still uncontacted.
    let other = ProxyTarget::Ip("8.8.4.4:53".parse().unwrap());
    assert!(!uot_reply_accepted(&destinations, &other, |_| false));
    let other_port = ProxyTarget::Ip("8.8.8.8:54".parse().unwrap());
    assert!(!uot_reply_accepted(&destinations, &other_port, |_| false));

    // Reverse spelling, plus the Shadowrocket form.
    let destinations = StdMutex::new(UotDestinations::default());
    remember_uot_destination(&destinations, reply.clone());
    let mapped_reply = ProxyTarget::Ip("[::ffff:8.8.8.8]:53".parse().unwrap());
    assert!(uot_reply_accepted(&destinations, &mapped_reply, |_| false));
    let shadowrocket_reply = ProxyTarget::Ip("[::ffff:0:8.8.8.8]:53".parse().unwrap());
    assert!(uot_reply_accepted(
        &destinations,
        &shadowrocket_reply,
        |_| false
    ));
    // Remembering the mapped spelling of a known destination
    // refreshes the same entry instead of duplicating it.
    remember_uot_destination(&destinations, mapped_reply);
    assert_eq!(destinations.lock().unwrap().map.len(), 1);
}

#[test]
fn uot_mixed_ip_and_domain_destinations() {
    // audit30 M30-6-3 + audit31 M-3 regression: an IP and a
    // domain destination on the same port. The exact IP reply
    // accepts even though the domain check would reject it
    // (the domain resolved elsewhere), a non-exact IP reply
    // accepts only through the same-port domain, and an
    // unrelated source rejects.
    let destinations = StdMutex::new(UotDestinations::default());
    remember_uot_destination(
        &destinations,
        ProxyTarget::Ip("[::ffff:1.2.3.4]:53".parse().unwrap()),
    );
    remember_uot_destination(&destinations, ProxyTarget::Domain("example.com".into(), 53));

    let exact_reply = ProxyTarget::Ip("1.2.3.4:53".parse().unwrap());
    assert!(uot_reply_accepted(&destinations, &exact_reply, |_| false));

    let domain_reply = ProxyTarget::Ip("5.6.7.8:53".parse().unwrap());
    assert!(uot_reply_accepted(&destinations, &domain_reply, |target| {
        matches!(target, ProxyTarget::Domain(host, 53) if host == "example.com")
    }));
    assert!(!uot_reply_accepted(&destinations, &domain_reply, |_| false));

    // Same host, wrong port: the domain snapshot is port-scoped.
    let wrong_port = ProxyTarget::Ip("5.6.7.8:54".parse().unwrap());
    assert!(!uot_reply_accepted(&destinations, &wrong_port, |_| true));

    // Domain-form reply source (proxy exit) matches the
    // remembered domain exactly.
    let domain_source = ProxyTarget::Domain("example.com".into(), 53);
    assert!(uot_reply_accepted(&destinations, &domain_source, |_| false));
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

#[test]
fn auth_index_accepts_scheme_case_and_unpadded_token() {
    let index = NaiveCredentialIndex::new(vec!["user:password".to_string()]);
    let token = base64_standard(b"user:password");
    assert_eq!(
        naive_auth_credential(Some(&format!("Basic {token}")), &index).as_deref(),
        Some("user:password")
    );
    assert_eq!(
        naive_auth_credential(
            Some(&format!("basic {}", token.trim_end_matches('='))),
            &index
        )
        .as_deref(),
        Some("user:password")
    );
    assert!(naive_auth_credential(Some("Basic dXNlcjp3cm9uZw=="), &index).is_none());
    assert!(naive_auth_credential(Some(&format!("Bearer {token}")), &index).is_none());
}

#[test]
fn authority_rejects_empty_host_zero_port_and_userinfo() {
    assert!(parse_authority("example.com:443").is_ok());
    assert!(parse_authority("[::1]:443").is_ok());
    assert!(parse_authority(":443").is_err());
    assert!(parse_authority("example.com:0").is_err());
    // UOT magic authority is defined with port 0.
    assert!(parse_authority("sp.v2.udp-over-tcp.arpa:0").is_ok());
    assert!(parse_authority("sp.udp-over-tcp.arpa:0").is_ok());
    assert!(parse_authority("user@example.com:443").is_err());
    assert!(parse_authority("/example.com:443").is_err());
    assert!(parse_authority("example.com").is_err());
}

#[tokio::test]
async fn zero_length_padding_chunk_is_not_eof() -> Result<()> {
    // First padded chunk has data_size 0 with 4 padding bytes,
    // second carries "hi". The reader must skip the empty chunk
    // instead of reporting EOF.
    let wire: Vec<u8> = vec![
        0, 0, 4, 9, 9, 9, 9, // empty chunk + padding
        0, 2, 0, b'h', b'i', // "hi", no padding
    ];
    let mut reader = std::io::Cursor::new(wire);
    let mut pending = Vec::new();
    let mut state = NaiveReadState::default();
    let mut buffer = [0u8; 16];
    let read = read_naive_h1_data(&mut reader, &mut pending, &mut state, &mut buffer).await?;
    assert_eq!(&buffer[..read], b"hi");
    Ok(())
}

#[tokio::test]
async fn uot_association_mapped_and_mixed_destinations_reply() -> Result<()> {
    // audit31 M-3 end to end: the client contacts the echo
    // server in mapped IPv6 form while a same-port domain
    // destination is also in flight (mixed destinations). The
    // reply source is the IPv4 echo address and must be
    // delivered, not filtered as uncontacted.
    {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let peer = std::net::UdpSocket::bind("127.0.0.1:0")?;
        if peer.send_to(b"probe", probe.local_addr()?).is_err() {
            eprintln!("skipping UOT mapped test: UDP loopback unavailable");
            return Ok(());
        }
    }
    let echo = UdpSocket::bind("127.0.0.1:0").await?;
    let echo_addr = echo.local_addr()?;
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((read, peer)) = echo.recv_from(&mut buffer).await {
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

    // Same-port domain destination first (mixed table); its
    // own reply, if localhost resolves to the echo address,
    // is not what this test waits for.
    association.enqueue(
        ProxyTarget::Domain("localhost".into(), echo_addr.port()),
        b"domain".to_vec(),
    );
    let mapped = ProxyTarget::Ip(
        format!("[::ffff:127.0.0.1]:{}", echo_addr.port())
            .parse()
            .unwrap(),
    );
    association.enqueue(mapped, b"mapped".to_vec());

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let packet = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .context("timed out waiting for mapped UOT reply")?
            .context("UOT downlink closed early")?;
        let (source, payload) = uot::decode_associate_packet(&packet)?;
        if payload == b"mapped" {
            assert_eq!(source, ProxyTarget::Ip(echo_addr));
            break;
        }
    }
    association.finish().await;
    echo_task.abort();
    Ok(())
}

#[test]
fn uot_domain_destination_reply_spelling_variants() {
    // audit32 L-1: a domain destination contacted with a
    // trailing dot and/or uppercase (ASCII or non-ASCII),
    // routed via a proxy exit, gets a domain-form reply
    // source in the exit's spelling (no trailing dot,
    // lowercase). Remember and the reply check canonicalize
    // both sides, so the exact check hits without falling
    // through to the domain snapshot — and the reverse
    // spelling pair hits too.
    let destinations = StdMutex::new(UotDestinations::default());
    remember_uot_destination(
        &destinations,
        ProxyTarget::Domain("EXAMPLE.com.".into(), 53),
    );
    remember_uot_destination(
        &destinations,
        ProxyTarget::Domain("Ä.example.com.".into(), 53),
    );
    for source in [
        "example.com",
        "Example.COM.",
        "ä.example.com",
        "Ä.EXAMPLE.COM",
    ] {
        assert!(
            uot_reply_accepted(
                &destinations,
                &ProxyTarget::Domain(source.into(), 53),
                |_| false
            ),
            "{source}"
        );
    }
    // Spelling variants refresh the same entries, not new
    // ones that evict real destinations sooner.
    remember_uot_destination(&destinations, ProxyTarget::Domain("example.com".into(), 53));
    remember_uot_destination(
        &destinations,
        ProxyTarget::Domain("ä.example.com".into(), 53),
    );
    assert_eq!(destinations.lock().unwrap().map.len(), 2);

    // A different host or port is still uncontacted.
    assert!(!uot_reply_accepted(
        &destinations,
        &ProxyTarget::Domain("other.example.com".into(), 53),
        |_| false
    ));
    assert!(!uot_reply_accepted(
        &destinations,
        &ProxyTarget::Domain("example.com".into(), 54),
        |_| false
    ));

    // A non-exact IP reply still reaches the domain check.
    // audit33 L-1: the snapshot carries the exact contacted
    // spellings (here including `ä.example.com` as contacted
    // above), so each spelling's own decision decides alone
    // in the socket — covered in server_routing tests.
    let ip_reply = ProxyTarget::Ip("5.6.7.8:53".parse().unwrap());
    assert!(uot_reply_accepted(&destinations, &ip_reply, |target| {
        matches!(target, ProxyTarget::Domain(host, 53) if host == "ä.example.com")
    }));
}

#[test]
fn uot_snapshot_preserves_exact_spellings() {
    // audit33 L-1: `Ä…` and `ä…` share one canonical entry
    // for the exact reply check, but the snapshot handed to
    // the socket's decision check must carry both exact
    // client spellings — routing folds ASCII only, so the
    // two can hold different decisions, and a canonical-only
    // snapshot merged them. The canonical form itself was
    // never contacted and must not appear.
    let destinations = StdMutex::new(UotDestinations::default());
    remember_uot_destination(
        &destinations,
        ProxyTarget::Domain("Ä.EXAMPLE.com.".into(), 53),
    );
    remember_uot_destination(
        &destinations,
        ProxyTarget::Domain("ä.example.COM".into(), 53),
    );
    assert_eq!(destinations.lock().unwrap().map.len(), 1);

    let seen = StdMutex::new(Vec::new());
    let ip_reply = ProxyTarget::Ip("5.6.7.8:53".parse().unwrap());
    assert!(!uot_reply_accepted(&destinations, &ip_reply, |target| {
        seen.lock().unwrap().push(target.clone());
        false
    }));
    let mut seen = seen.into_inner().unwrap();
    seen.sort_by_key(|target| format!("{target:?}"));
    assert_eq!(
        seen,
        vec![
            ProxyTarget::Domain("Ä.EXAMPLE.com.".into(), 53),
            ProxyTarget::Domain("ä.example.COM".into(), 53),
        ]
    );

    // Re-contacting a known spelling refreshes without
    // duplicating it in the snapshot.
    remember_uot_destination(
        &destinations,
        ProxyTarget::Domain("Ä.EXAMPLE.com.".into(), 53),
    );
    let count = StdMutex::new(0usize);
    assert!(!uot_reply_accepted(&destinations, &ip_reply, |_| {
        *count.lock().unwrap() += 1;
        false
    }));
    assert_eq!(*count.lock().unwrap(), 2);
}

#[test]
fn uot_spellings_per_destination_are_capped() {
    // audit33 L-1 bound: spraying case/dot variants of one
    // name keeps only the newest spellings, so the snapshot
    // (and the table) cannot grow without limit.
    let destinations = StdMutex::new(UotDestinations::default());
    let variants = [
        "example.com",
        "EXAMPLE.COM",
        "Example.com",
        "eXample.com",
        "exAmple.com",
        "exaMple.com",
        "examPle.com",
        "exampLe.com",
        "examplE.com",
        "example.COM.",
    ];
    assert!(variants.len() > MAX_NAIVE_UOT_SPELLINGS_PER_DESTINATION);
    for variant in variants {
        remember_uot_destination(&destinations, ProxyTarget::Domain(variant.into(), 53));
    }
    assert_eq!(destinations.lock().unwrap().map.len(), 1);

    let seen = StdMutex::new(Vec::new());
    let ip_reply = ProxyTarget::Ip("5.6.7.8:53".parse().unwrap());
    assert!(!uot_reply_accepted(&destinations, &ip_reply, |target| {
        seen.lock().unwrap().push(target.clone());
        false
    }));
    let seen = seen.into_inner().unwrap();
    assert_eq!(seen.len(), MAX_NAIVE_UOT_SPELLINGS_PER_DESTINATION);
    // Oldest spellings dropped first; the newest is kept.
    assert!(!seen.contains(&ProxyTarget::Domain("example.com".into(), 53)));
    assert!(seen.contains(&ProxyTarget::Domain("example.COM.".into(), 53)));
}
