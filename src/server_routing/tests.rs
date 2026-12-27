use super::*;
use crate::routing::DomainMatcher;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn table_with(rules: Vec<RouteRule>) -> RouteTable {
    RouteTable {
        rules,
        ..RouteTable::default()
    }
}

fn domain_block(suffix: &str) -> RouteRule {
    let mut rule = RouteRule::new(RouteDecision::Block);
    rule.domains.push(DomainMatcher::suffix(suffix));
    rule
}

#[test]
fn private_block_covers_xbnode_cidrs() {
    let router = ServerRouter::new(table_with(vec![private_block_rule()]), BTreeMap::new());
    for target in [
        "10.0.0.1:80",
        "100.64.0.1:80",
        "127.0.0.1:80",
        "169.254.1.1:80",
        "172.16.0.1:80",
        "192.0.0.1:80",
        "192.168.1.1:80",
        "198.18.0.1:80",
        "[fc00::1]:80",
        "[fe80::1]:80",
        "[::1]:80",
        // Non-unicast / unspecified ranges: 0.0.0.0 connects to
        // localhost on Linux, so 0/8 was a loopback bypass.
        "0.0.0.0:80",
        "0.1.2.3:80",
        "224.0.0.1:80",
        "239.255.255.255:80",
        "255.255.255.255:80",
        "[::]:80",
        "[ff02::1]:80",
        // IPv4-mapped and Shadowrocket (`::ffff:0:a.b.c.d`) forms
        // of blocked addresses must not bypass the IPv4 CIDRs.
        "[::ffff:0.0.0.0]:80",
        "[::ffff:127.0.0.1]:80",
        "[::ffff:0:0.0.0.0]:80",
        "[::ffff:0:127.0.0.1]:80",
        "[::ffff:0:224.0.0.1]:80",
    ] {
        let target = ProxyTarget::Ip(target.parse().unwrap());
        assert_eq!(
            router
                .decide(&target, RouteNetwork::Tcp, &RouteContext::default())
                .unwrap(),
            RouteDecision::Block,
            "{target:?} must be blocked"
        );
    }
    for target in [
        "8.8.8.8:53",
        "1.1.1.1:443",
        "223.255.255.1:443",
        "[2606:4700:4700::1111]:53",
    ] {
        let target = ProxyTarget::Ip(target.parse().unwrap());
        assert_eq!(
            router
                .decide(&target, RouteNetwork::Tcp, &RouteContext::default())
                .unwrap(),
            RouteDecision::Direct,
            "{target:?} must pass"
        );
    }
}

/// The `private_block` flag alone (no block rule in the table, or
/// the rule ordered after a direct/proxy rule) must still stop
/// IP-literal targets in the block ranges, on TCP and UDP, and
/// the DNS-rebinding resolved-address check must cover the
/// unspecified/multicast ranges too.
#[tokio::test]
async fn private_block_flag_alone_blocks_ip_targets() {
    let router = ServerRouter::new(table_with(vec![]), BTreeMap::new()).with_private_block(true);
    for target in [
        "0.0.0.0:80",
        "0.9.9.9:80",
        "224.0.0.1:53",
        "[::]:80",
        "[ff02::1]:53",
        "[::ffff:0:127.0.0.1]:80",
    ] {
        let addr: SocketAddr = target.parse().unwrap();
        assert!(router.resolved_ip_blocked(addr), "{target} resolved");
        let target = ProxyTarget::Ip(addr);
        assert_eq!(
            router.check_udp(&target, None, b"payload").unwrap(),
            UdpDecision::Block,
            "{target:?} udp"
        );
        let error = match router.dial_tcp_no_sniff(&target, None).await {
            Ok(_) => panic!("{target:?} dial must be blocked"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}").contains("private"),
            "{target:?}: {error:#}"
        );
    }
    assert!(!router.resolved_ip_blocked("8.8.8.8:53".parse().unwrap()));
}

#[test]
fn block_toggles_build_expected_rules() {
    let sets = BlockRuleSets::default();
    // All off: no rules at all.
    assert!(
        block_rules(&BlockToggles::default(), &sets)
            .unwrap()
            .is_empty()
    );
    // Category rule without data file: omitted, not an error.
    let toggles = BlockToggles {
        ads: true,
        ..BlockToggles::default()
    };
    assert!(block_rules(&toggles, &sets).unwrap().is_empty());

    let toggles = BlockToggles {
        bt_proto: true,
        smtp: true,
        abuse: true,
        ..BlockToggles::default()
    };
    let rules = block_rules(&toggles, &sets).unwrap();
    assert_eq!(rules.len(), 3);
    let router = ServerRouter::new(table_with(rules), BTreeMap::new());
    // SMTP 25 blocked on TCP and UDP, 587 allowed.
    for network in [RouteNetwork::Tcp, RouteNetwork::Udp] {
        let target = ProxyTarget::Domain("mail.example.com".into(), 25);
        assert_eq!(
            router
                .decide(&target, network, &RouteContext::default())
                .unwrap(),
            RouteDecision::Block
        );
        let target = ProxyTarget::Domain("mail.example.com".into(), 587);
        assert_eq!(
            router
                .decide(&target, network, &RouteContext::default())
                .unwrap(),
            RouteDecision::Direct
        );
    }
    // Abuse suffix + regex.
    for domain in [
        "cdn.xunlei.com",
        "sandai.net",
        "www.laomoe.com",
        "flows.pages.dev",
    ] {
        let target = ProxyTarget::Domain(domain.into(), 443);
        assert_eq!(
            router
                .decide(&target, RouteNetwork::Tcp, &RouteContext::default())
                .unwrap(),
            RouteDecision::Block,
            "{domain}"
        );
    }
    // BT only matches with sniffed protocol.
    let target = ProxyTarget::Ip("203.0.113.9:6881".parse().unwrap());
    assert_eq!(
        router
            .decide(&target, RouteNetwork::Tcp, &RouteContext::default())
            .unwrap(),
        RouteDecision::Direct
    );
    let context = RouteContext {
        sniffed_protocol: Some("bittorrent".into()),
        ..RouteContext::default()
    };
    assert_eq!(
        router.decide(&target, RouteNetwork::Tcp, &context).unwrap(),
        RouteDecision::Block
    );
}

#[tokio::test]
async fn dial_tcp_blocks_and_allows_loopback() {
    // Echo server on loopback; private block OFF in this table so
    // the allowed path can dial it, domain block rule for the rest.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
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
    });

    let router = ServerRouter::new(
        table_with(vec![domain_block("blocked.example")]),
        BTreeMap::new(),
    );
    // Allowed: direct dial + echo round-trip.
    let (mut client, _peer) = tokio::io::duplex(4096);
    let target = ProxyTarget::Ip(addr);
    let mut remote = router
        .dial_tcp(&target, None, &mut client, None)
        .await
        .expect("allowed dial");
    remote.write_all(b"ping").await.unwrap();
    let mut buffer = [0u8; 4];
    remote.read_exact(&mut buffer).await.unwrap();
    assert_eq!(&buffer, b"ping");

    // Blocked by domain rule.
    let (mut client, _peer) = tokio::io::duplex(4096);
    let target = ProxyTarget::Domain("www.blocked.example".into(), 443);
    let error = match router.dial_tcp(&target, None, &mut client, None).await {
        Ok(_) => panic!("blocked dial must fail"),
        Err(error) => error,
    };
    assert!(format!("{error:#}").contains("blocks"), "{error:#}");
}

#[tokio::test]
async fn dial_tcp_sniffs_bittorrent_and_sni() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer).await;
            });
        }
    });

    let toggles = BlockToggles {
        bt_proto: true,
        ..BlockToggles::default()
    };
    let mut rules = block_rules(&toggles, &BlockRuleSets::default()).unwrap();
    rules.push(domain_block("ads.example"));
    let router = ServerRouter::new(table_with(rules), BTreeMap::new())
        .with_sniff_timeout(Duration::from_millis(500));

    // BT handshake to a bare IP is blocked after sniffing.
    let (mut client, mut peer) = tokio::io::duplex(4096);
    peer.write_all(b"\x13BitTorrent protocol").await.unwrap();
    peer.write_all(&[0u8; 48]).await.unwrap();
    let target = ProxyTarget::Ip(addr);
    assert!(
        router
            .dial_tcp(&target, None, &mut client, None)
            .await
            .is_err(),
        "BT handshake must be blocked"
    );

    // Plain payload passes and is forwarded.
    let (mut client, mut peer) = tokio::io::duplex(4096);
    peer.write_all(b"hello destination").await.unwrap();
    let target = ProxyTarget::Ip(addr);
    let remote = router
        .dial_tcp(&target, None, &mut client, None)
        .await
        .expect("plain payload dial");
    drop(remote);
}

#[test]
fn udp_check_sniffs_bittorrent_and_blocks_smtp() {
    let toggles = BlockToggles {
        bt_proto: true,
        smtp: true,
        ..BlockToggles::default()
    };
    let rules = block_rules(&toggles, &BlockRuleSets::default()).unwrap();
    let router = ServerRouter::new(table_with(rules), BTreeMap::new());
    let target = ProxyTarget::Ip("203.0.113.9:6881".parse().unwrap());
    let mut utp = vec![0x01, 0];
    utp.extend_from_slice(&[0u8; 18]);
    assert_eq!(
        router.check_udp(&target, None, &utp).unwrap(),
        UdpDecision::Block
    );
    assert_eq!(
        router
            .check_udp(&target, None, b"plain udp payload")
            .unwrap(),
        UdpDecision::Direct
    );
    let smtp = ProxyTarget::Domain("mail.example.com".into(), 25);
    assert_eq!(
        router.check_udp(&smtp, None, b"EHLO").unwrap(),
        UdpDecision::Block
    );
}

#[test]
fn validate_outbounds_catches_unknown_tag() {
    let mut rule = RouteRule::new(RouteDecision::Proxy("warp".into()));
    rule.domains.push(DomainMatcher::suffix("example.com"));
    let table = table_with(vec![rule]);
    assert!(validate_outbounds(&table, &BTreeMap::new()).is_err());
    let mut outbounds = BTreeMap::new();
    outbounds.insert("warp".to_string(), "127.0.0.1:1080".parse().unwrap());
    assert!(validate_outbounds(&table, &outbounds).is_ok());
}

/// Fake loopback SOCKS5 outbound client: UDP ASSOCIATE echo that
/// returns each packet with its target as the source, like a real
/// outbound client relaying to an echoing destination.
async fn fake_socks_udp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut control, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                if control.read_exact(&mut greeting).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; greeting[1] as usize];
                if control.read_exact(&mut methods).await.is_err() {
                    return;
                }
                let mut head = [0u8; 4];
                if control.read_exact(&mut head).await.is_err() || head[1] != 0x03 {
                    return;
                }
                // Consume the requested bind address.
                let addr_len = match head[3] {
                    1 => 4,
                    4 => 16,
                    3 => {
                        let mut len = [0u8; 1];
                        if control.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        len[0] as usize
                    }
                    _ => return,
                };
                let mut rest = vec![0u8; addr_len + 2];
                if control.read_exact(&mut rest).await.is_err() {
                    return;
                }
                let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let bind = udp.local_addr().unwrap();
                let mut reply = vec![5, 0, 5, 0, 0, 1];
                match bind.ip() {
                    std::net::IpAddr::V4(ip) => reply.extend_from_slice(&ip.octets()),
                    _ => unreachable!(),
                }
                reply.extend_from_slice(&bind.port().to_be_bytes());
                if control.write_all(&reply).await.is_err() {
                    return;
                }
                let echo = tokio::spawn(async move {
                    let mut buffer = vec![0u8; u16::MAX as usize + 512];
                    while let Ok((read, peer)) = udp.recv_from(&mut buffer).await {
                        if let Ok((target, payload)) =
                            crate::uot::parse_socks_udp_packet(&buffer[..read])
                        {
                            let packet =
                                crate::uot::encode_socks_udp_packet(&target, payload).unwrap();
                            let _ = udp.send_to(&packet, peer).await;
                        }
                    }
                });
                let mut byte = [0u8; 1];
                let _ = control.read(&mut byte).await;
                echo.abort();
            });
        }
    });
    addr
}

#[tokio::test]
#[ignore = "sandbox blocks UDP send (EPERM); run on a real host"]
async fn routed_udp_relays_proxy_and_bills_once() {
    let upstream = fake_socks_udp_echo().await;
    // Direct echo target.
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 65536];
        while let Ok((read, peer)) = echo.recv_from(&mut buffer).await {
            let _ = echo.send_to(&buffer[..read], peer).await;
        }
    });

    let mut proxy_rule = RouteRule::new(RouteDecision::Proxy("warp".into()));
    proxy_rule
        .domains
        .push(DomainMatcher::suffix("example.com"));
    let table = table_with(vec![domain_block("blocked.example"), proxy_rule]);
    let mut outbounds = BTreeMap::new();
    outbounds.insert("warp".to_string(), upstream);
    let router = Arc::new(ServerRouter::new(table, outbounds));

    let core =
        crate::core::ProxyCore::new(vec![crate::core::CoreUser::password("u", "p")]).unwrap();
    core.set_server_router(Some(router));
    let session = core.open_session("u").await.unwrap();

    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();

    // Proxy-routed: domain preserved to the outbound, reply merged.
    let target = ProxyTarget::Domain("dns.example.com".into(), 53);
    assert!(
        socket
            .send_routed_counted(&session, &target, b"query!")
            .await
            .unwrap()
    );
    let (source, payload) = tokio::time::timeout(Duration::from_secs(5), socket.recv())
        .await
        .expect("proxy reply timeout")
        .unwrap();
    assert_eq!(source, target);
    assert_eq!(payload, b"query!");

    // Blocked: dropped, not billed.
    let blocked = ProxyTarget::Domain("x.blocked.example".into(), 53);
    assert!(
        !socket
            .send_routed_counted(&session, &blocked, b"nope")
            .await
            .unwrap()
    );

    // Direct: straight to the echo socket.
    let direct = ProxyTarget::Ip(echo_addr);
    assert!(
        socket
            .send_routed_counted(&session, &direct, b"direct!")
            .await
            .unwrap()
    );
    let (source, payload) = tokio::time::timeout(Duration::from_secs(5), socket.recv())
        .await
        .expect("direct reply timeout")
        .unwrap();
    assert_eq!(source, direct);
    assert_eq!(payload, b"direct!");

    let snapshot = core.snapshot().await;
    assert_eq!(snapshot.len(), 1);
    // 6 (proxy) + 7 (direct); the blocked packet is not billed.
    assert_eq!(snapshot[0].upload_bytes, 13);
}

/// Quota gate on the sniffed prefix: charge happens before the
/// write, so a quota-exhausted session's peeked bytes are never
/// delivered to the destination.
#[tokio::test]
async fn dial_tcp_quota_exhausted_sends_no_sniffed_prefix() {
    use crate::core::{CoreUser, ProxyCore};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buffer = [0u8; 4096];
            let read = stream.read(&mut buffer).await.unwrap_or(0);
            let _ = tx.send(buffer[..read].to_vec()).await;
        }
    });
    // A protocol rule forces sniffing for IP targets.
    let mut rule = RouteRule::new(RouteDecision::Block);
    rule.protocols.push("bittorrent".to_string());
    let router = ServerRouter::new(table_with(vec![rule]), BTreeMap::new())
        .with_sniff_timeout(Duration::from_millis(500));

    let mut user = CoreUser::password("u1", "secret");
    user.quota_bytes = Some(4);
    let core = ProxyCore::new(vec![user]).unwrap();
    let session = core.authenticate("secret").await.unwrap();
    session.record_upload(4).await.unwrap(); // quota exhausted

    let (mut client, mut peer) = tokio::io::duplex(4096);
    peer.write_all(b"hello destination").await.unwrap();
    let target = ProxyTarget::Ip(addr);
    let result = router
        .dial_tcp(&target, None, &mut client, Some(&session))
        .await;
    assert!(result.is_err(), "quota-exhausted dial must fail");
    // The destination connection was opened but must receive
    // nothing (empty read on close, or no read at all).
    match tokio::time::timeout(Duration::from_millis(300), rx.recv()).await {
        Ok(Some(bytes)) => assert!(bytes.is_empty(), "prefix leaked: {bytes:?}"),
        Ok(None) | Err(_) => {}
    }
}

#[tokio::test]
async fn insert_pump_prunes_finished_handles() {
    let pumps: StdMutex<Vec<tokio::task::JoinHandle<()>>> = StdMutex::new(Vec::new());
    for _ in 0..3 {
        insert_pump(&pumps, tokio::spawn(async {}));
    }
    // Let the spawned tasks finish, then insert one more.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let live = tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    insert_pump(&pumps, live);
    let pumps = pumps.lock().unwrap();
    assert_eq!(pumps.len(), 1, "finished pumps must be pruned on insert");
    pumps[0].abort();
}

#[tokio::test]
async fn invalid_domain_rejected_before_tcp_and_udp_decision() {
    // Even a block rule that would match the suffix must not be
    // consulted first: validation errors on both transports.
    let router = ServerRouter::new(table_with(vec![domain_block("example")]), BTreeMap::new());
    let target = ProxyTarget::Domain("bad..example".to_string(), 443);
    let tcp = router
        .decide(&target, RouteNetwork::Tcp, &RouteContext::default())
        .expect_err("TCP decide must validate first");
    assert!(format!("{tcp:#}").contains("empty label"), "{tcp:#}");
    assert!(router.check_udp(&target, None, b"payload").is_err());
    match router.dial_tcp_no_sniff(&target, None).await {
        Ok(_) => panic!("invalid domain must not dial"),
        Err(error) => assert!(format!("{error:#}").contains("empty label"), "{error:#}"),
    }
}
