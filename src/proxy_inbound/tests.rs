use super::*;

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

async fn spawn_socks(users: Vec<String>) -> Result<(SocketAddr, ProxyCore)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let core = core_from_credentials("", &users, false)?;
    let config = SocksServerConfig {
        allow_private_destinations: true,
        listen: addr,
        password: String::new(),
        users,
        user_pairs: vec![],
        tcp: true,
        udp: true,
        allow_no_auth: false,
    };
    tokio::spawn(run_socks_server_listener_with_core(
        listener,
        config,
        core.clone(),
    ));
    Ok((addr, core))
}

async fn socks_connect(
    server: SocketAddr,
    username: &str,
    password: &str,
    target: SocketAddr,
) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(server).await?;
    stream.write_all(&[0x05, 0x01, 0x02]).await?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    ensure!(reply == [0x05, 0x02], "unexpected method reply {reply:?}");
    let mut auth = vec![0x01, username.len() as u8];
    auth.extend_from_slice(username.as_bytes());
    auth.push(password.len() as u8);
    auth.extend_from_slice(password.as_bytes());
    stream.write_all(&auth).await?;
    stream.read_exact(&mut reply).await?;
    ensure!(reply == [0x01, 0x00], "auth rejected {reply:?}");
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    let IpAddr::V4(ip) = target.ip() else {
        bail!("test target must be IPv4")
    };
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await?;
    ensure!(head[1] == 0x00, "connect rejected code {}", head[1]);
    Ok(stream)
}

#[tokio::test]
async fn socks_server_auth_billing_and_cutoff() -> Result<()> {
    let echo = spawn_echo().await?;
    let (server, core) = spawn_socks(vec!["user-a".into(), "user-b".into()]).await?;

    // Wrong pair (valid password under another name) is rejected.
    let mut bad = TcpStream::connect(server).await?;
    bad.write_all(&[0x05, 0x01, 0x02]).await?;
    let mut reply = [0u8; 2];
    bad.read_exact(&mut reply).await?;
    bad.write_all(b"\x01\x06user-b\x06user-a").await?;
    bad.read_exact(&mut reply).await?;
    assert_eq!(reply, [0x01, 0x01], "mismatched pair must be rejected");

    // No-auth offer is refused when users are configured.
    let mut noauth = TcpStream::connect(server).await?;
    noauth.write_all(&[0x05, 0x01, 0x00]).await?;
    noauth.read_exact(&mut reply).await?;
    assert_eq!(reply, [0x05, 0xff]);

    let mut stream = socks_connect(server, "user-a", "user-a", echo).await?;
    stream.write_all(b"hello socks").await?;
    let mut echoed = [0u8; 11];
    stream.read_exact(&mut echoed).await?;
    assert_eq!(&echoed, b"hello socks");

    // Billing: user-a charged both directions, user-b untouched.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let snapshot = core.snapshot().await;
    let a = snapshot
        .iter()
        .find(|s| s.user_id == "user-a")
        .expect("user-a snapshot");
    assert_eq!(a.upload_bytes, 11);
    assert_eq!(a.download_bytes, 11);

    // Cutoff: removing user-a kills the live session.
    core.replace_users(vec![crate::core::CoreUser::password("user-b", "user-b")])?;
    let mut buffer = [0u8; 1];
    let read = timeout(Duration::from_secs(5), stream.read(&mut buffer)).await??;
    assert_eq!(read, 0, "removed user's session must be cut");
    Ok(())
}

#[tokio::test]
async fn socks_server_udp_associate_bills_and_relays() -> Result<()> {
    // UDP echo target.
    let echo = UdpSocket::bind("127.0.0.1:0").await?;
    let echo_addr = echo.local_addr()?;
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((read, from)) = echo.recv_from(&mut buffer).await {
            let _ = echo.send_to(&buffer[..read], from).await;
        }
    });
    let (server, core) = spawn_socks(vec!["user-a".into()]).await?;
    let mut control = TcpStream::connect(server).await?;
    control.write_all(&[0x05, 0x01, 0x02]).await?;
    let mut reply = [0u8; 2];
    control.read_exact(&mut reply).await?;
    control.write_all(b"\x01\x06user-a\x06user-a").await?;
    control.read_exact(&mut reply).await?;
    assert_eq!(reply, [0x01, 0x00]);
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut head = [0u8; 10];
    control.read_exact(&mut head).await?;
    assert_eq!(head[1], 0x00);
    let bind = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(head[4], head[5], head[6], head[7])),
        u16::from_be_bytes([head[8], head[9]]),
    );
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let packet = uot::encode_socks_udp_packet(&ProxyTarget::Ip(echo_addr), b"ping-udp")?;
    udp.send_to(&packet, bind).await?;
    let mut buffer = [0u8; 2048];
    let (read, _) = timeout(Duration::from_secs(5), udp.recv_from(&mut buffer)).await??;
    let (source, payload) = uot::parse_socks_udp_packet(&buffer[..read])?;
    assert_eq!(payload, b"ping-udp");
    assert_eq!(source, ProxyTarget::Ip(echo_addr));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let snapshot = core.snapshot().await;
    let a = snapshot
        .iter()
        .find(|s| s.user_id == "user-a")
        .expect("snapshot");
    assert_eq!(a.upload_bytes, 8);
    assert_eq!(a.download_bytes, 8);
    Ok(())
}

async fn spawn_http(users: Vec<String>) -> Result<(SocketAddr, ProxyCore)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let core = core_from_credentials("", &users, false)?;
    let config = HttpServerConfig {
        allow_private_destinations: true,
        listen: addr,
        password: String::new(),
        users,
        user_pairs: vec![],
        allow_no_auth: false,
        tls: false,
        cert_path: PathBuf::new(),
        key_path: PathBuf::new(),
        certificates: vec![],
        key: None,
    };
    tokio::spawn(run_http_server_listener_with_core(
        listener,
        config,
        core.clone(),
    ));
    Ok((addr, core))
}

fn basic(user: &str, pass: &str) -> String {
    BASE64_STANDARD.encode(format!("{user}:{pass}"))
}

#[tokio::test]
async fn http_server_connect_auth_billing_and_407() -> Result<()> {
    let echo = spawn_echo().await?;
    let (server, core) = spawn_http(vec!["user-a".into()]).await?;

    // Unauthenticated CONNECT gets 407 and no dial.
    let mut stream = TcpStream::connect(server).await?;
    stream
        .write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes())
        .await?;
    let mut response = [0u8; 1024];
    let read = stream.read(&mut response).await?;
    assert!(
        String::from_utf8_lossy(&response[..read]).starts_with("HTTP/1.1 407"),
        "expected 407, got {}",
        String::from_utf8_lossy(&response[..read])
    );

    // Authenticated CONNECT tunnels and bills.
    let mut stream = TcpStream::connect(server).await?;
    stream
        .write_all(
            format!(
                "CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\nProxy-Authorization: Basic {}\r\n\r\n",
                basic("user-a", "user-a")
            )
            .as_bytes(),
        )
        .await?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    stream.write_all(b"via http").await?;
    let mut echoed = [0u8; 8];
    stream.read_exact(&mut echoed).await?;
    assert_eq!(&echoed, b"via http");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let snapshot = core.snapshot().await;
    let a = snapshot
        .iter()
        .find(|s| s.user_id == "user-a")
        .expect("snapshot");
    assert_eq!(a.upload_bytes, 8);
    assert_eq!(a.download_bytes, 8);
    Ok(())
}

#[tokio::test]
async fn http_server_absolute_form_forwarding() -> Result<()> {
    // Tiny HTTP origin that records the request line.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    }
                }
                let text = String::from_utf8_lossy(&buffer).into_owned();
                let first = text.lines().next().unwrap_or_default().to_string();
                let leaked = text.to_ascii_lowercase().contains("proxy-authorization");
                let body = format!("{first}|leaked={leaked}");
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    let (server, _core) = spawn_http(vec!["user-a".into()]).await?;
    let mut stream = TcpStream::connect(server).await?;
    stream
        .write_all(
            format!(
                "GET http://{origin}/path?q=1 HTTP/1.1\r\nHost: {origin}\r\nProxy-Authorization: Basic {}\r\n\r\n",
                basic("user-a", "user-a")
            )
            .as_bytes(),
        )
        .await?;
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await??;
    let text = String::from_utf8_lossy(&response);
    assert!(
        text.contains("GET /path?q=1 HTTP/1.1"),
        "origin-form rewrite: {text}"
    );
    assert!(
        text.contains("leaked=false"),
        "proxy auth must be stripped: {text}"
    );
    Ok(())
}

#[test]
fn proxy_inbound_requires_credentials_unless_explicit_no_auth() {
    assert!(core_from_credentials("", &[], false).is_err());
    assert!(core_from_credentials("", &[], true).is_ok());
    assert!(core_from_credentials("", &["".to_string()], false).is_err());
}

#[test]
fn parse_authority_and_absolute_form() -> Result<()> {
    assert_eq!(
        parse_authority("example.com:443")?,
        ProxyTarget::Domain("example.com".into(), 443)
    );
    assert!(parse_authority("example.com").is_err());
    assert!(parse_authority("example.com:0").is_err());
    let (target, path) = parse_absolute_form("http://example.com/a?b=c")?;
    assert_eq!(target, ProxyTarget::Domain("example.com".into(), 80));
    assert_eq!(path, "/a?b=c");
    assert!(parse_absolute_form("https://example.com/").is_err());
    assert!(parse_absolute_form("/relative").is_err());
    Ok(())
}

#[test]
fn effective_pairs_rejects_ambiguous_passwords() {
    assert!(
        effective_pairs(
            "",
            &[],
            &[("a".into(), "x".into()), ("b".into(), "x".into())]
        )
        .is_err()
    );
    assert!(
        effective_pairs(
            "",
            &[],
            &[("a".into(), "x".into()), ("a".into(), "y".into())]
        )
        .is_err()
    );
    assert_eq!(
        effective_pairs("uuid-a", &["uuid-b".into()], &[]).unwrap(),
        vec![
            ("uuid-a".to_string(), "uuid-a".to_string()),
            ("uuid-b".to_string(), "uuid-b".to_string())
        ]
    );
}

#[tokio::test]
async fn socks_server_arbitrary_user_password_pair() -> Result<()> {
    let echo = spawn_echo().await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let pairs = vec![("alice".to_string(), "s3cret".to_string())];
    let core = core_from_pairs(&pairs, false)?;
    let config = SocksServerConfig {
        allow_private_destinations: true,
        listen: addr,
        password: String::new(),
        users: vec![],
        user_pairs: pairs,
        tcp: true,
        udp: false,
        allow_no_auth: false,
    };
    tokio::spawn(run_socks_server_listener_with_core(
        listener,
        config,
        core.clone(),
    ));
    let mut stream = socks_connect(addr, "alice", "s3cret", echo).await?;
    stream.write_all(b"pair").await?;
    let mut echoed = [0u8; 4];
    stream.read_exact(&mut echoed).await?;
    assert_eq!(&echoed, b"pair");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let snapshot = core.snapshot().await;
    let billed = snapshot
        .iter()
        .find(|s| s.upload_bytes == 4)
        .expect("pair user billed");
    assert_eq!(billed.download_bytes, 4);
    Ok(())
}

/// M5 regression: after a domain-target packet, a forged UDP
/// reply from an uncontacted source must be dropped (not
/// forwarded, not billed). The old `domain_flow` flag accepted
/// every direct reply for the rest of the association once any
/// domain target had been seen.
#[tokio::test]
async fn socks_udp_domain_flow_does_not_accept_forged_replies() -> Result<()> {
    // UDP echo target that also reports the association's
    // outbound ephemeral address (what an injector would need).
    let echo = UdpSocket::bind("127.0.0.1:0").await?;
    let echo_addr = echo.local_addr()?;
    // "localhost" may resolve ::1 first (staging does); echo on
    // both families at the same port like the Sudoku test.
    let echo_v6 = UdpSocket::bind(("::1", echo_addr.port())).await.ok();
    let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel::<SocketAddr>(4);
    for echo in std::iter::once(echo).chain(echo_v6) {
        let peer_tx = peer_tx.clone();
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while let Ok((read, from)) = echo.recv_from(&mut buffer).await {
                let _ = peer_tx.try_send(from);
                let _ = echo.send_to(&buffer[..read], from).await;
            }
        });
    }
    let (server, core) = spawn_socks(vec!["user-a".into()]).await?;
    let mut control = TcpStream::connect(server).await?;
    control.write_all(&[0x05, 0x01, 0x02]).await?;
    let mut reply = [0u8; 2];
    control.read_exact(&mut reply).await?;
    control.write_all(b"\x01\x06user-a\x06user-a").await?;
    control.read_exact(&mut reply).await?;
    assert_eq!(reply, [0x01, 0x00]);
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut head = [0u8; 10];
    control.read_exact(&mut head).await?;
    assert_eq!(head[1], 0x00);
    let bind = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(head[4], head[5], head[6], head[7])),
        u16::from_be_bytes([head[8], head[9]]),
    );
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    // Domain target (resolves to the echo on loopback).
    let packet = uot::encode_socks_udp_packet(
        &ProxyTarget::Domain("localhost".into(), echo_addr.port()),
        b"ping-udp",
    )?;
    udp.send_to(&packet, bind).await?;
    let mut buffer = [0u8; 2048];
    let (read, _) = timeout(Duration::from_secs(5), udp.recv_from(&mut buffer)).await??;
    let (_source, payload) = uot::parse_socks_udp_packet(&buffer[..read])?;
    assert_eq!(payload, b"ping-udp");
    let outbound_peer = timeout(Duration::from_secs(5), peer_rx.recv())
        .await?
        .expect("echo saw the outbound packet");

    // Forged reply from an uncontacted source straight to the
    // association's outbound port.
    // Attacker socket must match the outbound peer's family
    // (dual-stack outbound to ::1 reports a v6 peer; a v4
    // attacker socket cannot even address it).
    let attacker = match outbound_peer {
        SocketAddr::V4(_) => UdpSocket::bind("127.0.0.1:0").await?,
        SocketAddr::V6(_) => UdpSocket::bind("[::1]:0").await?,
    };
    attacker.send_to(b"forged!!", outbound_peer).await?;
    // The client must receive nothing for it.
    let forged = timeout(Duration::from_millis(500), udp.recv_from(&mut buffer)).await;
    assert!(forged.is_err(), "forged reply must not be forwarded");

    // And it must not be billed: only the real echo counts.
    let snapshot = core.snapshot().await;
    let a = snapshot
        .iter()
        .find(|s| s.user_id == "user-a")
        .expect("snapshot");
    assert_eq!(a.upload_bytes, 8);
    assert_eq!(a.download_bytes, 8);
    Ok(())
}

#[test]
fn allow_no_auth_conflicts_fail_loud() {
    // Both credential shapes at once: previously user_pairs
    // silently won and password/users were ignored.
    assert!(effective_pairs("pw", &[], &[("u".into(), "p".into())]).is_err());
    assert!(effective_pairs("", &["x".into()], &[("u".into(), "p".into())]).is_err());
    // allow_no_auth with credentials must refuse to start.
    let core = ProxyCore::from_credentials("", &[]);
    let pairs = vec![("u".to_string(), "p".to_string())];
    assert!(validate_no_auth_conflict(true, &pairs, &core).is_err());
    assert!(validate_no_auth_conflict(true, &[], &core).is_ok());
    assert!(validate_no_auth_conflict(false, &pairs, &core).is_ok());
}

#[tokio::test]
async fn no_auth_socks_http_cannot_reach_private_destinations() -> Result<()> {
    // audit13 M-C: the disabled (no-auth) session used to
    // carry no router, so private-destination blocking was
    // bypassed entirely on the open-proxy shape.
    let echo = spawn_echo().await?;

    // SOCKS, no users, private destinations blocked.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let socks_addr = listener.local_addr()?;
    let core = core_from_credentials("", &[], true)?;
    let config = SocksServerConfig {
        allow_private_destinations: false,
        listen: socks_addr,
        password: String::new(),
        users: vec![],
        user_pairs: vec![],
        tcp: true,
        udp: true,
        allow_no_auth: true,
    };
    tokio::spawn(run_socks_server_listener_with_core(listener, config, core));
    let mut stream = TcpStream::connect(socks_addr).await?;
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    assert_eq!(reply, [0x05, 0x00]);
    let mut request = vec![0x05, 0x01, 0x00, 0x01];
    let IpAddr::V4(ip) = echo.ip() else {
        bail!("v4")
    };
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&echo.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut head = [0u8; 10];
    stream.read_exact(&mut head).await?;
    assert_ne!(
        head[1], 0x00,
        "no-auth SOCKS CONNECT to loopback must be refused"
    );

    // HTTP, no users, private destinations blocked.
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let http_addr = listener.local_addr()?;
    let core = core_from_credentials("", &[], true)?;
    let config = HttpServerConfig {
        allow_private_destinations: false,
        listen: http_addr,
        password: String::new(),
        users: vec![],
        user_pairs: vec![],
        allow_no_auth: true,
        tls: false,
        cert_path: std::path::PathBuf::new(),
        key_path: std::path::PathBuf::new(),
        certificates: vec![],
        key: None,
    };
    tokio::spawn(run_http_server_listener_with_core(listener, config, core));
    let mut stream = TcpStream::connect(http_addr).await?;
    stream
        .write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes())
        .await?;
    let mut response = [0u8; 64];
    let read = timeout(Duration::from_secs(5), stream.read(&mut response)).await??;
    let text = String::from_utf8_lossy(&response[..read]);
    assert!(
        !text.contains("200"),
        "no-auth HTTP CONNECT to loopback must be refused, got: {text}"
    );
    Ok(())
}
