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
    // uTP ST_DATA v1 with a nonzero connection_id (0 would read
    // as a WireGuard initiation and must not sniff as BT).
    let mut utp = vec![0x01, 0, 0x12, 0x34];
    utp.extend_from_slice(&[0u8; 16]);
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
    if let Ok(Some(bytes)) = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await {
        assert!(bytes.is_empty(), "prefix leaked: {bytes:?}")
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

/// BT sniffing must not disable the decision cache, and caching
/// must not change semantics: a BT packet keys to Block, a plain
/// packet to the same target keys to Direct, and a later BT
/// packet is still blocked (served from its own cache entry).
#[tokio::test]
async fn bt_sniff_decisions_cache_by_sniff_result() {
    let toggles = BlockToggles {
        bt_proto: true,
        ..BlockToggles::default()
    };
    let rules = block_rules(&toggles, &BlockRuleSets::default()).unwrap();
    let router = Arc::new(ServerRouter::new(table_with(rules), BTreeMap::new()));
    let core =
        crate::core::ProxyCore::new(vec![crate::core::CoreUser::password("u", "p")]).unwrap();
    core.set_server_router(Some(router.clone()));
    let session = core.open_session("u").await.unwrap();
    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
    let target = ProxyTarget::Ip("203.0.113.9:6881".parse().unwrap());
    // uTP ST_DATA v1 with a nonzero connection_id (0 would read
    // as a WireGuard initiation and must not sniff as BT).
    let mut utp = vec![0x01, 0, 0x12, 0x34];
    utp.extend_from_slice(&[0u8; 16]);

    // BT first: blocked, not billed.
    assert!(
        !socket
            .send_routed_counted(&session, &target, &utp)
            .await
            .unwrap()
    );
    // Plain packet to the same target: direct decision (the
    // send itself may fail in the sandbox; the decision is what
    // is under test, and it is cached before sending).
    let _ = socket
        .send_routed_counted(&session, &target, b"plain udp payload")
        .await;
    // BT again after the plain packet: still blocked.
    assert!(
        !socket
            .send_routed_counted(&session, &target, &utp)
            .await
            .unwrap()
    );

    let mut cache = socket.decision_cache.lock().unwrap();
    assert_eq!(cache.len(), 2, "one entry per sniff result");
    let sniffed_bt = router.sniff_udp_payload(&target, &utp);
    let sniffed_plain = router.sniff_udp_payload(&target, b"plain udp payload");
    assert_eq!(sniffed_bt.protocol, Some("bittorrent"));
    assert_eq!(sniffed_plain.protocol, None);
    let router_option = Some(router);
    assert!(matches!(
        cached_prepared(
            &mut cache,
            &router_option,
            &target,
            session.source(),
            &sniffed_bt
        ),
        Some(Prepared::Blocked)
    ));
    assert!(matches!(
        cached_prepared(
            &mut cache,
            &router_option,
            &target,
            session.source(),
            &sniffed_plain
        ),
        Some(Prepared::Direct { .. })
    ));
}

/// M2: replies are only accepted from contacted destinations.
/// A forged source (right IP wrong port, wrong IP, or a domain
/// form on the direct socket) is rejected; the exact contacted
/// address passes. This is the shared guard behind
/// Hy2/TUIC/Hy1/Mieru/Flux/Trojan UDP, which all receive
/// through `recv`/`recv_tagged`.
#[tokio::test]
async fn udp_reply_source_must_be_contacted() {
    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
    let target = ProxyTarget::Ip("203.0.113.9:53".parse().unwrap());
    let allowed: Arc<[SocketAddr]> = Arc::from(["203.0.113.9:53".parse().unwrap()]);
    socket.remember_contacted(
        &target,
        &Prepared::Direct {
            addr: "203.0.113.9:53".parse().unwrap(),
            allowed,
        },
    );
    assert!(socket.reply_source_allowed(&target, false));
    // Same IP, different port: forged.
    assert!(
        !socket.reply_source_allowed(&ProxyTarget::Ip("203.0.113.9:5353".parse().unwrap()), false)
    );
    // Different IP, same port: forged.
    assert!(
        !socket.reply_source_allowed(&ProxyTarget::Ip("198.51.100.7:53".parse().unwrap()), false)
    );
    // Domain form never arrives on the direct socket.
    assert!(
        !socket.reply_source_allowed(&ProxyTarget::Domain("dns.example.com".into(), 53), false)
    );
    // Nothing contacted via proxy yet: proxy replies rejected.
    assert!(!socket.reply_source_allowed(&target, true));
}

/// M2/M5: a domain target's whole resolution set is authorized
/// (anycast siblings included), not just the chosen address —
/// and nothing outside the set is.
#[tokio::test]
async fn udp_domain_reply_source_uses_resolution_set() {
    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
    let target = ProxyTarget::Domain("dns.example.com".into(), 53);
    let allowed: Arc<[SocketAddr]> = Arc::from([
        "203.0.113.9:53".parse().unwrap(),
        "203.0.113.10:53".parse().unwrap(),
        "[2001:db8::9]:53".parse().unwrap(),
    ]);
    socket.remember_contacted(
        &target,
        &Prepared::Direct {
            addr: "203.0.113.9:53".parse().unwrap(),
            allowed,
        },
    );
    for source in ["203.0.113.9:53", "203.0.113.10:53", "[2001:db8::9]:53"] {
        assert!(
            socket.reply_source_allowed(&ProxyTarget::Ip(source.parse().unwrap()), false),
            "{source} is in the resolution set"
        );
    }
    assert!(
        !socket.reply_source_allowed(&ProxyTarget::Ip("203.0.113.11:53".parse().unwrap()), false)
    );
    // The fixed-target check agrees, via the decision cache.
    socket.decision_cache.lock().unwrap().push(CachedDecision {
        router: None,
        target: target.clone(),
        source: None,
        sniffed_protocol: None,
        sniffed_domain: None,
        prepared: Prepared::Direct {
            addr: "203.0.113.9:53".parse().unwrap(),
            allowed: Arc::from([
                "203.0.113.9:53".parse().unwrap(),
                "203.0.113.10:53".parse().unwrap(),
            ]),
        },
        at: std::time::Instant::now(),
        created_at: std::time::Instant::now(),
    });
    assert!(socket.source_matches_expected_tagged(
        &target,
        &ProxyTarget::Ip("203.0.113.10:53".parse().unwrap()),
        false,
        None
    ));
    assert!(!socket.source_matches_expected_tagged(
        &target,
        &ProxyTarget::Ip("203.0.113.11:53".parse().unwrap()),
        false,
        None
    ));
}

/// M2 (proxy leg): proxy replies must name a contacted target;
/// an IP-form reply to a contacted domain is accepted only on
/// the contacted port.
#[tokio::test]
async fn udp_proxy_reply_source_must_be_contacted() {
    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
    // A relay handle is only a marker here; remember_contacted
    // records the target, not the relay.
    let upstream = fake_socks_udp_echo().await;
    let relay = Arc::new(UdpProxyRelay::connect(upstream).await.unwrap());
    let domain = ProxyTarget::Domain("dns.example.com".into(), 53);
    socket.remember_contacted(&domain, &Prepared::Proxy(relay.clone()));
    let ip_target = ProxyTarget::Ip("203.0.113.9:1234".parse().unwrap());
    socket.remember_contacted(&ip_target, &Prepared::Proxy(relay));

    // Exact domain (case-insensitive) and exact IP pass.
    assert!(socket.reply_source_allowed(&ProxyTarget::Domain("DNS.example.com".into(), 53), true));
    assert!(socket.reply_source_allowed(&ip_target, true));
    // IP-form reply to the contacted domain: port must match.
    assert!(
        socket.reply_source_allowed(&ProxyTarget::Ip("198.51.100.7:53".parse().unwrap()), true)
    );
    assert!(
        !socket.reply_source_allowed(&ProxyTarget::Ip("198.51.100.7:5353".parse().unwrap()), true)
    );
    // Uncontacted domain / IP are rejected.
    assert!(
        !socket.reply_source_allowed(&ProxyTarget::Domain("other.example.com".into(), 53), true)
    );
    assert!(
        !socket.reply_source_allowed(&ProxyTarget::Ip("203.0.113.9:9999".parse().unwrap()), true)
    );
    // Proxy-contacted targets do not authorize direct replies.
    assert!(!socket.reply_source_allowed(&ip_target, false));
}

/// Contacted entries expire: after the TTL of silence a source
/// is no longer authorized (no permanent allow-list).
#[tokio::test]
async fn udp_reply_source_expires() {
    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
    let target = ProxyTarget::Ip("203.0.113.9:53".parse().unwrap());
    socket.remember_contacted(
        &target,
        &Prepared::Direct {
            addr: "203.0.113.9:53".parse().unwrap(),
            allowed: Arc::from(["203.0.113.9:53".parse().unwrap()]),
        },
    );
    assert!(socket.reply_source_allowed(&target, false));
    // Backdate the entry past the TTL.
    {
        let mut contacted = socket.contacted.lock().unwrap();
        for at in contacted.direct.values_mut() {
            *at = std::time::Instant::now() - UDP_REPLY_SOURCE_TTL - Duration::from_secs(1);
        }
    }
    assert!(!socket.reply_source_allowed(&target, false));
}

/// Decision-cache absolute expiry: a hot flow refreshes idle
/// recency on every hit, but past the absolute cap the entry
/// must miss so the next packet re-decides/re-resolves instead
/// of pinning a stale direct address forever.
#[test]
fn decision_cache_has_absolute_expiry() {
    let target = ProxyTarget::Ip("203.0.113.9:53".parse().unwrap());
    let sniffed = SniffResult::default();
    let entry = |age: Duration| CachedDecision {
        router: None,
        target: target.clone(),
        source: None,
        sniffed_protocol: None,
        sniffed_domain: None,
        prepared: Prepared::Direct {
            addr: "203.0.113.9:53".parse().unwrap(),
            allowed: Arc::from(["203.0.113.9:53".parse().unwrap()]),
        },
        // Just hit: idle-fresh however old the entry is.
        at: std::time::Instant::now(),
        created_at: std::time::Instant::now() - age,
    };
    let mut cache = vec![entry(UDP_DECISION_CACHE_MAX_AGE + Duration::from_secs(1))];
    assert!(
        cached_prepared(&mut cache, &None, &target, None, &sniffed).is_none(),
        "past the absolute cap a hot entry must miss"
    );
    let mut cache = vec![entry(Duration::from_secs(1))];
    assert!(cached_prepared(&mut cache, &None, &target, None, &sniffed).is_some());
    // The hit refreshed recency but not the creation time.
    assert!(cache[0].created_at.elapsed() >= Duration::from_secs(1));
}

/// `is_private_ip` (sing-box `ip_is_private` rule semantics)
/// and the SSRF private block are different predicates on
/// purpose; pin the split so neither is "aligned" by accident.
/// See the comment on `private_block_rule`.
#[test]
fn private_block_and_is_private_ip_semantics_differ_on_purpose() {
    use crate::routing::is_private_ip;
    let router = ServerRouter::new(table_with(vec![]), BTreeMap::new()).with_private_block(true);
    // Both: RFC1918 / loopback / link-local / ULA.
    for ip in [
        "10.0.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "fc00::1",
        "fe80::1",
    ] {
        let ip: std::net::IpAddr = ip.parse().unwrap();
        assert!(is_private_ip(ip), "{ip} is_private_ip");
        assert!(
            router.resolved_ip_blocked(SocketAddr::new(ip, 53)),
            "{ip} private-blocked"
        );
    }
    // Block-only: CGNAT, benchmarking, IETF special-purpose,
    // 0/8, multicast, documentation TEST-NETs. `ip_is_private`
    // rules must NOT match these (operator-rule semantics),
    // destinations must NOT be reachable (SSRF guard).
    for ip in [
        "100.64.0.1",
        "198.18.0.1",
        "192.0.0.1",
        "0.0.0.1",
        "224.0.0.1",
        "ff02::1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
    ] {
        let ip: std::net::IpAddr = ip.parse().unwrap();
        assert!(!is_private_ip(ip), "{ip} not ip_is_private");
        assert!(
            router.resolved_ip_blocked(SocketAddr::new(ip, 53)),
            "{ip} private-blocked"
        );
    }
    // Neither: public addresses.
    for ip in ["8.8.8.8", "1.1.1.1"] {
        let ip: std::net::IpAddr = ip.parse().unwrap();
        assert!(!is_private_ip(ip), "{ip} not ip_is_private");
        assert!(
            !router.resolved_ip_blocked(SocketAddr::new(ip, 53)),
            "{ip} not private-blocked"
        );
    }
}

#[tokio::test]
async fn direct_dial_races_past_refused_candidate() {
    // First candidate refuses instantly, second is a live
    // listener: the staggered race must still connect (the old
    // serial loop also did, but only after the first attempt's
    // full timeout when the first address blackholes instead).
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let live = listener.local_addr().expect("addr");
    let refused: SocketAddr = "127.0.0.1:1".parse().expect("addr");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let stream = dial_direct_addrs(&[refused, live], deadline)
        .await
        .expect("second candidate connects");
    assert_eq!(stream.peer_addr().expect("peer"), live);
}

#[tokio::test]
async fn direct_dial_total_deadline_bounds_all_candidates() {
    // Deadline shorter than the stagger to the second candidate:
    // the dial must fail at the deadline instead of waiting for
    // every candidate in turn.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let live = listener.local_addr().expect("addr");
    let refused: SocketAddr = "127.0.0.1:1".parse().expect("addr");
    let started = tokio::time::Instant::now();
    let deadline = started + Duration::from_millis(50);
    let result = dial_direct_addrs(&[refused, live], deadline).await;
    assert!(result.is_err(), "deadline must cut the dial");
    assert!(
        started.elapsed() < Duration::from_millis(240),
        "dial returned after {:?}, past its total deadline",
        started.elapsed()
    );
}

/// M15: the resolve cache is keyed case-insensitively and an
/// entry only serves the router incarnation (and private-block
/// state) that produced its allowed set.
#[test]
fn resolve_cache_key_and_router_identity() {
    assert_eq!(
        resolve_cache_key("Example.COM", 53),
        resolve_cache_key("example.com", 53)
    );
    let open_router = Arc::new(ServerRouter::new(table_with(vec![]), BTreeMap::new()));
    let blocking_router =
        Arc::new(ServerRouter::new(table_with(vec![]), BTreeMap::new()).with_private_block(true));
    let entry = ResolveCacheEntry {
        addr: "203.0.113.9:53".parse().unwrap(),
        allowed: Arc::from(["203.0.113.9:53".parse::<SocketAddr>().unwrap()]),
        at: std::time::Instant::now(),
        router: Some(Arc::downgrade(&open_router)),
        private_block: false,
    };
    assert!(resolve_cache_matches(&entry, Some(&open_router)));
    // Hot swap to a private-blocking router: old allowed set
    // must not be served.
    assert!(!resolve_cache_matches(&entry, Some(&blocking_router)));
    // A different router incarnation with the same flag also
    // re-resolves rather than inheriting the set.
    let other_open = Arc::new(ServerRouter::new(table_with(vec![]), BTreeMap::new()));
    assert!(!resolve_cache_matches(&entry, Some(&other_open)));
    assert!(!resolve_cache_matches(&entry, None));
}

/// M15 integration: resolving under a no-block router, then
/// hot-swapping to a private-blocking router, must not serve
/// the cached private allowed set for the same name (any case).
#[tokio::test]
async fn resolve_cache_not_served_after_private_block_hot_swap() {
    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
    let open_router = Arc::new(ServerRouter::new(table_with(vec![]), BTreeMap::new()));
    let target = ProxyTarget::Domain("LOCALHOST".into(), 53);
    let (_addr, allowed) = socket
        .resolve_direct(&target, Some(&open_router))
        .await
        .expect("resolve localhost without block");
    assert!(!allowed.is_empty(), "localhost resolves to a private set");

    let blocking_router =
        Arc::new(ServerRouter::new(table_with(vec![]), BTreeMap::new()).with_private_block(true));
    let (_addr, allowed) = socket
        .resolve_direct(&target, Some(&blocking_router))
        .await
        .expect("resolve localhost with block");
    assert!(
        allowed.is_empty(),
        "private-block hot swap must re-filter, not serve the cached allowed set"
    );
}

/// Connected-socket trap: a prepared destination that is not
/// the connected peer is refused before billing, never sent to
/// the peer under the prepared target's name.
#[tokio::test]
async fn connected_udp_socket_mismatched_destination_refused_unbilled() {
    let core =
        crate::core::ProxyCore::new(vec![crate::core::CoreUser::password("u", "p")]).unwrap();
    let session = core.open_session("u").await.unwrap();
    let direct = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    direct.connect("127.0.0.1:9").await.unwrap();
    let socket = RoutedUdpSocket::new(Arc::new(direct));
    let prepared = Prepared::Direct {
        addr: "203.0.113.9:53".parse().unwrap(),
        allowed: Arc::from(["203.0.113.9:53".parse::<SocketAddr>().unwrap()]),
    };
    let target = ProxyTarget::Ip("203.0.113.9:53".parse().unwrap());
    let result = socket
        .send_prepared(&session, &target, b"nope", prepared, || {})
        .await;
    assert!(result.is_err(), "mismatched connected peer must refuse");
    let snapshot = core.snapshot().await;
    assert_eq!(snapshot[0].upload_bytes, 0, "refused packet is not billed");
}

#[tokio::test]
async fn udp_upload_refund_guard_refunds_unless_disarmed() {
    // M14: charged-then-cancelled/errored UDP sends refund;
    // a successful (disarmed) send stays billed exactly once.
    let core =
        crate::core::ProxyCore::new(vec![crate::core::CoreUser::password("u", "p")]).unwrap();
    let session = core.open_session("u").await.unwrap();

    session.record_upload(64).await.unwrap();
    drop(UploadRefundGuard::new(&session, 64));
    assert_eq!(core.snapshot().await[0].upload_bytes, 0, "drop refunds");

    session.record_upload(32).await.unwrap();
    let mut guard = UploadRefundGuard::new(&session, 32);
    guard.disarm();
    drop(guard);
    assert_eq!(
        core.snapshot().await[0].upload_bytes,
        32,
        "disarmed stays billed"
    );
}

#[tokio::test]
async fn udp_send_error_refunds_charged_packet() {
    let core =
        crate::core::ProxyCore::new(vec![crate::core::CoreUser::password("u", "p")]).unwrap();
    let session = core.open_session("u").await.unwrap();
    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
    // An oversized datagram fails the send after charging
    // on every platform (EMSGSIZE / WSAEMSGSIZE), and the
    // guard must refund it. (Port 0 does not fail on
    // Windows: the send is accepted, CI audit34.)
    let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let prepared = Prepared::Direct {
        addr,
        allowed: Arc::from([addr]),
    };
    let payload = vec![0u8; 70_000];
    let result = socket
        .send_prepared(&session, &ProxyTarget::Ip(addr), &payload, prepared, || {})
        .await;
    assert!(result.is_err(), "oversized send must fail: {result:?}");
    assert_eq!(
        core.snapshot().await[0].upload_bytes,
        0,
        "failed send not billed"
    );
}

#[test]
fn udp_addr_fallback_rotates_after_unanswered_window() {
    let candidates: Arc<[SocketAddr]> = Arc::from([
        "192.0.2.1:53".parse::<SocketAddr>().unwrap(),
        "192.0.2.2:53".parse::<SocketAddr>().unwrap(),
        "192.0.2.3:53".parse::<SocketAddr>().unwrap(),
    ]);
    let t0 = std::time::Instant::now();
    let mut state = UdpAddrFallback::new(candidates.clone(), t0);
    // First packet: first candidate.
    assert_eq!(state.pick(&candidates, t0), 0);
    state.on_send_success(0, t0);
    // Still inside the reply window: no rotation.
    assert_eq!(state.pick(&candidates, t0 + Duration::from_secs(1)), 0);
    // Unanswered past the window: rotate to the next address.
    let t1 = t0 + UDP_FALLBACK_REPLY_WINDOW + Duration::from_millis(1);
    assert_eq!(state.pick(&candidates, t1), 1);
    state.on_send_success(1, t1);
    // A reply stops rotation; the working candidate sticks.
    state.on_reply();
    let t2 = t1 + UDP_FALLBACK_REPLY_WINDOW + Duration::from_secs(5);
    assert_eq!(state.pick(&candidates, t2), 1);
    // A fresh resolution set resets to its first address.
    let fresh: Arc<[SocketAddr]> = Arc::from([
        "198.51.100.1:53".parse::<SocketAddr>().unwrap(),
        "198.51.100.2:53".parse::<SocketAddr>().unwrap(),
    ]);
    assert_eq!(state.pick(&fresh, t2), 0);
}

#[tokio::test]
async fn udp_send_fallback_tries_next_address_on_send_error() -> Result<()> {
    // Receiver on IPv4 loopback; the first candidate is IPv6,
    // which a v4 socket cannot send to — the packet must fall
    // back to the second candidate instead of failing.
    let receiver = UdpSocket::bind("127.0.0.1:0").await?;
    let receiver_addr = receiver.local_addr()?;
    let direct = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let socket = RoutedUdpSocket::new(direct);
    let allowed: Arc<[SocketAddr]> = Arc::from([
        SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            receiver_addr.port(),
        ),
        receiver_addr,
    ]);
    let target = ProxyTarget::Domain("example.invalid".to_string(), receiver_addr.port());
    socket
        .send_direct_fallback(&target, b"ping", allowed[0], &allowed)
        .await?;
    let mut buffer = [0u8; 16];
    let (read, _from) =
        tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buffer)).await??;
    assert_eq!(&buffer[..read], b"ping");
    Ok(())
}

#[test]
fn standalone_private_block_attaches_unless_allowed() {
    use crate::core::ProxyCore;
    let core = ProxyCore::empty();
    attach_standalone_private_block(&core, false);
    let router = core.server_router().expect("private block router");
    for target in [
        "127.0.0.1:80",
        "10.0.0.1:80",
        "169.254.169.254:80",
        "[::1]:80",
    ] {
        let target = ProxyTarget::Ip(target.parse().unwrap());
        assert_eq!(
            router
                .decide(&target, RouteNetwork::Tcp, &RouteContext::default())
                .unwrap(),
            RouteDecision::Block,
            "{target:?} must be blocked standalone"
        );
    }
    let public = ProxyTarget::Ip("8.8.8.8:80".parse().unwrap());
    assert_eq!(
        router
            .decide(&public, RouteNetwork::Tcp, &RouteContext::default())
            .unwrap(),
        RouteDecision::Direct
    );
    let allowed = ProxyCore::empty();
    attach_standalone_private_block(&allowed, true);
    assert!(allowed.server_router().is_none());
}

/// audit31 L-5: the contact hook is how a handler records a
/// destination in its own reply-source allow-list. It must
/// fire only once routing and billing have allowed the packet
/// (immediately before the send, so fast replies are not
/// filtered) and never for a blocked packet, which reveals no
/// ephemeral port and must not authorize a reply source. Both
/// the fresh-decision and decision-cache paths are covered.
#[tokio::test]
async fn contact_hook_fires_only_for_allowed_udp() {
    let router = ServerRouter::new(
        table_with(vec![domain_block("blocked.example")]),
        BTreeMap::new(),
    );
    let core =
        crate::core::ProxyCore::new(vec![crate::core::CoreUser::password("u", "p")]).unwrap();
    core.set_server_router(Some(Arc::new(router)));
    let session = core.open_session("u").await.unwrap();
    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();

    let calls = Arc::new(StdMutex::new(0usize));
    let hook = |calls: &Arc<StdMutex<usize>>| {
        let calls = calls.clone();
        move || *calls.lock().unwrap() += 1
    };

    // Blocked, fresh decision and then from the decision
    // cache: dropped, hook never fires.
    let blocked = ProxyTarget::Domain("x.blocked.example".into(), 53);
    for _ in 0..2 {
        assert!(
            !socket
                .send_routed_counted_with_contact_hook(&session, &blocked, b"nope", hook(&calls))
                .await
                .unwrap()
        );
        assert_eq!(*calls.lock().unwrap(), 0);
    }

    // Allowed direct: hook fires before the send, on the
    // fresh decision and again on the cached one (each packet
    // refreshes the handler's allow-list recency). The send
    // itself may fail in sandboxes that block UDP sendto; the
    // hook has already fired by then, which is the semantics
    // under test.
    let direct = ProxyTarget::Ip("127.0.0.1:9".parse().unwrap());
    for expected in 1..=2 {
        let _ = socket
            .send_routed_counted_with_contact_hook(&session, &direct, b"ping", hook(&calls))
            .await;
        assert_eq!(*calls.lock().unwrap(), expected);
    }
}

/// audit32 L-1: proxy domain-form replies must not be
/// dropped when the contacted destination was spelled with
/// a trailing dot and/or uppercase (ASCII or non-ASCII) and
/// the exit reports the no-trailing-dot lowercase form (or
/// the reverse). Remember and reply check share the
/// canonical domain key; the fixed-target check and the
/// decision/resolve lookups behind an IP-form reply accept
/// the canonical destination against records made under the
/// client's spelling.
#[tokio::test]
async fn udp_proxy_domain_reply_spelling_variants() {
    // Key-level: every spelling of one name is one key, in
    // both the contacted set and the resolution cache.
    assert_eq!(
        contacted_target_key(&ProxyTarget::Domain("EXAMPLE.com.".into(), 53)),
        contacted_target_key(&ProxyTarget::Domain("example.com".into(), 53))
    );
    assert_eq!(
        contacted_target_key(&ProxyTarget::Domain("Ä.example.com.".into(), 53)),
        contacted_target_key(&ProxyTarget::Domain("ä.example.com".into(), 53))
    );
    assert_eq!(
        resolve_cache_key("Ä.EXAMPLE.com.", 53),
        resolve_cache_key("ä.example.com", 53)
    );
    assert_ne!(
        contacted_target_key(&ProxyTarget::Domain("example.com.".into(), 53)),
        contacted_target_key(&ProxyTarget::Domain("example.com".into(), 54))
    );

    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
    let upstream = fake_socks_udp_echo().await;
    let relay = Arc::new(UdpProxyRelay::connect(upstream).await.unwrap());
    socket.remember_contacted(
        &ProxyTarget::Domain("Dns.Example.COM.".into(), 53),
        &Prepared::Proxy(relay.clone()),
    );
    socket.remember_contacted(
        &ProxyTarget::Domain("Ä.example.com.".into(), 53),
        &Prepared::Proxy(relay.clone()),
    );
    for source in [
        "dns.example.com",
        "DNS.EXAMPLE.COM.",
        "ä.example.com",
        "Ä.EXAMPLE.COM",
    ] {
        assert!(
            socket.reply_source_allowed(&ProxyTarget::Domain(source.into(), 53), true),
            "{source}"
        );
    }
    // Uncontacted host / wrong port still rejected, and the
    // proxy-contacted domains authorize no direct reply.
    assert!(
        !socket.reply_source_allowed(&ProxyTarget::Domain("other.example.com".into(), 53), true)
    );
    assert!(!socket.reply_source_allowed(&ProxyTarget::Domain("dns.example.com".into(), 54), true));
    assert!(
        !socket.reply_source_allowed(&ProxyTarget::Domain("dns.example.com".into(), 53), false)
    );

    // Fixed-target domain-form check, both spelling orders.
    assert!(socket.source_matches_expected_tagged(
        &ProxyTarget::Domain("EXAMPLE.com.".into(), 53),
        &ProxyTarget::Domain("example.com".into(), 53),
        true,
        None
    ));
    assert!(socket.source_matches_expected_tagged(
        &ProxyTarget::Domain("ä.example.com".into(), 53),
        &ProxyTarget::Domain("Ä.example.com.".into(), 53),
        true,
        None
    ));
    assert!(!socket.source_matches_expected_tagged(
        &ProxyTarget::Domain("example.com.".into(), 53),
        &ProxyTarget::Domain("other.example.com".into(), 53),
        true,
        None
    ));

    // IP-form proxy reply against the canonical destination
    // (Naive's contacted-table form) when the proxy decision
    // was recorded under the client's spelling.
    socket.decision_cache.lock().unwrap().push(CachedDecision {
        router: None,
        target: ProxyTarget::Domain("Proxy.Example.COM.".into(), 53),
        source: None,
        sniffed_protocol: None,
        sniffed_domain: None,
        prepared: Prepared::Proxy(relay),
        at: std::time::Instant::now(),
        created_at: std::time::Instant::now(),
    });
    assert!(socket.source_matches_expected(
        &ProxyTarget::Domain("proxy.example.com".into(), 53),
        &ProxyTarget::Ip("198.51.100.7:53".parse().unwrap()),
        None
    ));
    assert!(!socket.source_matches_expected(
        &ProxyTarget::Domain("proxy.example.com".into(), 53),
        &ProxyTarget::Ip("198.51.100.7:5353".parse().unwrap()),
        None
    ));

    // Direct IP-form reply against the canonical destination
    // when the direct decision (and, separately, only the
    // resolution cache) was recorded under the client's
    // trailing-dot / non-ASCII-uppercase spelling.
    socket.decision_cache.lock().unwrap().push(CachedDecision {
        router: None,
        target: ProxyTarget::Domain("Ä.Direct.Example.".into(), 53),
        source: None,
        sniffed_protocol: None,
        sniffed_domain: None,
        prepared: Prepared::Direct {
            addr: "203.0.113.9:53".parse().unwrap(),
            allowed: Arc::from(["203.0.113.9:53".parse().unwrap()]),
        },
        at: std::time::Instant::now(),
        created_at: std::time::Instant::now(),
    });
    let canonical_direct = ProxyTarget::Domain("ä.direct.example".into(), 53);
    assert!(socket.source_matches_expected_tagged(
        &canonical_direct,
        &ProxyTarget::Ip("203.0.113.9:53".parse().unwrap()),
        false,
        None
    ));
    assert!(!socket.source_matches_expected_tagged(
        &canonical_direct,
        &ProxyTarget::Ip("203.0.113.10:53".parse().unwrap()),
        false,
        None
    ));

    socket.resolve_cache.lock().unwrap().insert(
        resolve_cache_key("Cached.Example.COM.", 53),
        ResolveCacheEntry {
            addr: "203.0.113.20:53".parse().unwrap(),
            allowed: Arc::from(["203.0.113.20:53".parse().unwrap()]),
            at: std::time::Instant::now(),
            router: None,
            private_block: false,
        },
    );
    assert!(socket.source_matches_expected_tagged(
        &ProxyTarget::Domain("cached.example.com".into(), 53),
        &ProxyTarget::Ip("203.0.113.20:53".parse().unwrap()),
        false,
        None
    ));
    assert!(!socket.source_matches_expected_tagged(
        &ProxyTarget::Domain("cached.example.com".into(), 53),
        &ProxyTarget::Ip("203.0.113.21:53".parse().unwrap()),
        false,
        None
    ));
}

/// audit33 L-1: two spellings of one canonical name holding
/// different decisions (`Ä…` direct, `ä…` proxy — routing
/// folds ASCII only) must not merge through the canonical
/// fallback. Checked in canonical form, the disagreement
/// fails closed in either cache order: no first-entry win,
/// no resolve-cache borrow of the direct spelling's set, and
/// no any-proxy port-only acceptance. Each exact spelling
/// still decides alone.
#[tokio::test]
async fn udp_canonical_decision_disagreement_fails_closed() {
    let push_decision = |socket: &RoutedUdpSocket, target: ProxyTarget, prepared: Prepared| {
        socket.decision_cache.lock().unwrap().push(CachedDecision {
            router: None,
            target,
            source: None,
            sniffed_protocol: None,
            sniffed_domain: None,
            prepared,
            at: std::time::Instant::now(),
            created_at: std::time::Instant::now(),
        });
    };
    let direct = || Prepared::Direct {
        addr: "203.0.113.9:53".parse().unwrap(),
        allowed: Arc::from(["203.0.113.9:53".parse().unwrap()]),
    };
    // Neither spelling is the canonical form, so a canonical
    // check cannot accidentally take the exact path.
    let direct_spelling = ProxyTarget::Domain("Ä.EXAMPLE.com.".into(), 53);
    let proxy_spelling = ProxyTarget::Domain("ä.example.COM".into(), 53);
    let canonical = ProxyTarget::Domain("ä.example.com".into(), 53);
    let reply = ProxyTarget::Ip("203.0.113.9:53".parse().unwrap());

    for reverse in [false, true] {
        let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
        let upstream = fake_socks_udp_echo().await;
        let relay = Arc::new(UdpProxyRelay::connect(upstream).await.unwrap());
        let decisions = [
            (direct_spelling.clone(), direct()),
            (proxy_spelling.clone(), Prepared::Proxy(relay)),
        ];
        let decisions: Vec<_> = if reverse {
            decisions.into_iter().rev().collect()
        } else {
            decisions.into_iter().collect()
        };
        for (target, prepared) in decisions {
            push_decision(&socket, target, prepared);
        }
        // The direct spelling's resolution set is also in the
        // resolve cache under the canonical key: the old code
        // fell through to it whenever the first canonical
        // decision was not Direct.
        socket.resolve_cache.lock().unwrap().insert(
            resolve_cache_key("ä.example.com", 53),
            ResolveCacheEntry {
                addr: "203.0.113.9:53".parse().unwrap(),
                allowed: Arc::from(["203.0.113.9:53".parse().unwrap()]),
                at: std::time::Instant::now(),
                router: None,
                private_block: false,
            },
        );

        assert!(
            !socket.source_matches_expected_tagged(&canonical, &reply, false, None),
            "canonical disagreement must fail closed (reverse={reverse})"
        );
        assert!(
            !socket.source_matches_expected(&canonical, &reply, None),
            "any-proxy must not make the canonical check port-only (reverse={reverse})"
        );
        // Exact spellings decide alone, in both directions.
        assert!(socket.source_matches_expected_tagged(&direct_spelling, &reply, false, None));
        assert!(
            !socket.source_matches_expected_tagged(&proxy_spelling, &reply, false, None),
            "exact Proxy verdict must not borrow the resolve-cache set"
        );
        assert!(socket.source_matches_expected(
            &proxy_spelling,
            &ProxyTarget::Ip("198.51.100.7:53".parse().unwrap()),
            None
        ));
    }

    // Direct + Blocked canonical disagreement, and two
    // Direct spellings whose resolution sets differ, also
    // fail closed; two Direct spellings that agree still
    // authorize through the canonical form.
    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
    push_decision(&socket, direct_spelling.clone(), direct());
    push_decision(&socket, proxy_spelling.clone(), Prepared::Blocked);
    assert!(!socket.source_matches_expected_tagged(&canonical, &reply, false, None));

    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
    push_decision(&socket, direct_spelling.clone(), direct());
    push_decision(
        &socket,
        proxy_spelling.clone(),
        Prepared::Direct {
            addr: "203.0.113.10:53".parse().unwrap(),
            allowed: Arc::from(["203.0.113.10:53".parse().unwrap()]),
        },
    );
    assert!(!socket.source_matches_expected_tagged(&canonical, &reply, false, None));

    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
    push_decision(&socket, direct_spelling, direct());
    push_decision(&socket, proxy_spelling, direct());
    assert!(socket.source_matches_expected_tagged(&canonical, &reply, false, None));
}

/// audit33 L-1: the resolve-cache reply fallback (and the
/// decision verdict itself) must validate router identity
/// and private-block state, like `resolve_direct` does on
/// the send side. A pre-swap entry must not keep
/// authorizing replies after the private block turns on.
#[tokio::test]
async fn udp_reply_fallback_checks_router_identity() {
    let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
    let open_router = Arc::new(ServerRouter::new(table_with(vec![]), BTreeMap::new()));
    let blocking_router =
        Arc::new(ServerRouter::new(table_with(vec![]), BTreeMap::new()).with_private_block(true));
    let other_open = Arc::new(ServerRouter::new(table_with(vec![]), BTreeMap::new()));

    // Resolve-cache-only authorization, recorded under the
    // open router.
    socket.resolve_cache.lock().unwrap().insert(
        resolve_cache_key("cached.example.com", 53),
        ResolveCacheEntry {
            addr: "203.0.113.20:53".parse().unwrap(),
            allowed: Arc::from(["203.0.113.20:53".parse().unwrap()]),
            at: std::time::Instant::now(),
            router: Some(Arc::downgrade(&open_router)),
            private_block: false,
        },
    );
    let cached = ProxyTarget::Domain("cached.example.com".into(), 53);
    let reply = ProxyTarget::Ip("203.0.113.20:53".parse().unwrap());
    assert!(socket.source_matches_expected_tagged(&cached, &reply, false, Some(&open_router)));
    assert!(!socket.source_matches_expected_tagged(&cached, &reply, false, Some(&blocking_router)));
    assert!(!socket.source_matches_expected_tagged(&cached, &reply, false, Some(&other_open)));
    assert!(!socket.source_matches_expected_tagged(&cached, &reply, false, None));

    // Private-block flag mismatch against the same router
    // incarnation also refuses the entry.
    socket
        .resolve_cache
        .lock()
        .unwrap()
        .get_mut(&resolve_cache_key("cached.example.com", 53))
        .unwrap()
        .private_block = true;
    assert!(!socket.source_matches_expected_tagged(&cached, &reply, false, Some(&open_router)));

    // A Direct decision recorded under the open router (with
    // its resolve entry) authorizes only while that router
    // is current.
    socket.decision_cache.lock().unwrap().push(CachedDecision {
        router: Some(open_router.clone()),
        target: ProxyTarget::Domain("decided.example.com".into(), 53),
        source: None,
        sniffed_protocol: None,
        sniffed_domain: None,
        prepared: Prepared::Direct {
            addr: "203.0.113.30:53".parse().unwrap(),
            allowed: Arc::from(["203.0.113.30:53".parse().unwrap()]),
        },
        at: std::time::Instant::now(),
        created_at: std::time::Instant::now(),
    });
    socket.resolve_cache.lock().unwrap().insert(
        resolve_cache_key("decided.example.com", 53),
        ResolveCacheEntry {
            addr: "203.0.113.30:53".parse().unwrap(),
            allowed: Arc::from(["203.0.113.30:53".parse().unwrap()]),
            at: std::time::Instant::now(),
            router: Some(Arc::downgrade(&open_router)),
            private_block: false,
        },
    );
    let decided = ProxyTarget::Domain("decided.example.com".into(), 53);
    let reply = ProxyTarget::Ip("203.0.113.30:53".parse().unwrap());
    assert!(socket.source_matches_expected_tagged(&decided, &reply, false, Some(&open_router)));
    assert!(!socket.source_matches_expected_tagged(
        &decided,
        &reply,
        false,
        Some(&blocking_router)
    ));
    assert!(!socket.source_matches_expected_tagged(&decided, &reply, false, None));
}

/// audit33 L-1 (exact side): decisions for one exact
/// spelling that differ by sniff/source context union
/// deterministically — cache order must not pick the
/// verdict for packets actually sent to that spelling.
#[tokio::test]
async fn udp_exact_decision_union_is_order_independent() {
    for reverse in [false, true] {
        let socket = RoutedUdpSocket::bind_dual_stack().await.unwrap();
        let target = ProxyTarget::Domain("mixed.example.com".into(), 53);
        let decisions = [
            Prepared::Blocked,
            Prepared::Direct {
                addr: "203.0.113.40:53".parse().unwrap(),
                allowed: Arc::from(["203.0.113.40:53".parse().unwrap()]),
            },
        ];
        let decisions: Vec<_> = if reverse {
            decisions.into_iter().rev().collect()
        } else {
            decisions.into_iter().collect()
        };
        for prepared in decisions {
            socket.decision_cache.lock().unwrap().push(CachedDecision {
                router: None,
                target: target.clone(),
                source: None,
                sniffed_protocol: None,
                sniffed_domain: None,
                prepared,
                at: std::time::Instant::now(),
                created_at: std::time::Instant::now(),
            });
        }
        assert!(
            socket.source_matches_expected_tagged(
                &target,
                &ProxyTarget::Ip("203.0.113.40:53".parse().unwrap()),
                false,
                None
            ),
            "exact Direct must authorize in either cache order (reverse={reverse})"
        );
        assert!(!socket.source_matches_expected_tagged(
            &target,
            &ProxyTarget::Ip("203.0.113.41:53".parse().unwrap()),
            false,
            None
        ));
    }
}
