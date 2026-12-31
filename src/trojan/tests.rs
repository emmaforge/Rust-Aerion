use super::*;

#[tokio::test]
async fn udp_packet_roundtrip() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 443);
    let encoded = encode_trojan_udp_packet(&target, b"abc")?;
    let decoded = read_trojan_udp_packet(&mut encoded.as_slice())
        .await?
        .expect("packet");
    assert_eq!(decoded.target, target);
    assert_eq!(decoded.payload, b"abc");
    Ok(())
}

#[test]
fn password_hash_uses_raw_bytes_and_accepts_hex_case() {
    let core = ProxyCore::from_credentials(" secret", &[]);
    let lower = crate::protocol::trojan_auth_hex(" secret");
    let mut upper = lower;
    for byte in &mut upper {
        *byte = byte.to_ascii_uppercase();
    }
    assert_eq!(
        lookup_trojan_credential(&core, &lower).as_deref(),
        Some(" secret")
    );
    assert_eq!(
        lookup_trojan_credential(&core, &upper).as_deref(),
        Some(" secret")
    );
    assert!(lookup_trojan_credential(&core, &crate::protocol::trojan_auth_hex("secret")).is_none());
}

#[test]
fn default_fallback_is_localhost_http() {
    assert_eq!(
        TrojanServerConfig::default_fallback(),
        "127.0.0.1:80".parse().unwrap()
    );
}

#[tokio::test]
async fn valid_hash_with_invalid_request_must_not_fall_back() {
    let core = ProxyCore::from_credentials("secret", &[]);
    let hash = crate::protocol::trojan_auth_hex("secret");
    // Valid hash, then an unsupported command byte.
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&hash);
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(&[0x7f, ATYP_IPV4, 127, 0, 0, 1, 0, 80]);
    bytes.extend_from_slice(b"\r\n");
    match read_authenticated_trojan_request(&mut bytes.as_slice(), &core).await {
        TrojanHandshake::AuthenticatedInvalid(_) => {}
        _ => panic!("valid hash + invalid request must be AuthenticatedInvalid"),
    }
    // Valid hash, then EOF before the request completes.
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&hash);
    bytes.extend_from_slice(b"\r\n\x01");
    match read_authenticated_trojan_request(&mut bytes.as_slice(), &core).await {
        TrojanHandshake::AuthenticatedInvalid(_) => {}
        _ => panic!("valid hash + truncated request must be AuthenticatedInvalid"),
    }
    // Unknown hash: unauthenticated, fallback is safe.
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&crate::protocol::trojan_auth_hex("wrong"));
    bytes.extend_from_slice(b"\r\n");
    match read_authenticated_trojan_request(&mut bytes.as_slice(), &core).await {
        TrojanHandshake::Unauthenticated(_) => {}
        _ => panic!("unknown hash must be Unauthenticated"),
    }
    // Valid hash + well-formed CONNECT.
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&hash);
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(&[CMD_CONNECT, ATYP_IPV4, 127, 0, 0, 1, 0, 80]);
    bytes.extend_from_slice(b"\r\n");
    match read_authenticated_trojan_request(&mut bytes.as_slice(), &core).await {
        TrojanHandshake::Authenticated(credential, TrojanRequest::Connect(_)) => {
            assert_eq!(&*credential, "secret");
        }
        _ => panic!("valid hash + CONNECT must authenticate"),
    }
}

#[test]
fn lookup_trojan_credential_resolves_many_users_and_rotation() {
    let core = ProxyCore::new(vec![
        crate::core::CoreUser::password("alice", "alice-secret"),
        crate::core::CoreUser::password("bob", "bob-secret"),
    ])
    .unwrap();
    assert_eq!(
        lookup_trojan_credential(&core, &crate::protocol::trojan_auth_hex("alice-secret"))
            .as_deref(),
        Some("alice-secret")
    );
    assert_eq!(
        lookup_trojan_credential(&core, &crate::protocol::trojan_auth_hex("bob-secret")).as_deref(),
        Some("bob-secret")
    );
    assert!(lookup_trojan_credential(&core, &crate::protocol::trojan_auth_hex("wrong")).is_none());
    core.replace_users(vec![crate::core::CoreUser::password(
        "alice",
        "alice-rotated",
    )])
    .unwrap();
    assert!(
        lookup_trojan_credential(&core, &crate::protocol::trojan_auth_hex("alice-secret"))
            .is_none()
    );
    assert_eq!(
        lookup_trojan_credential(&core, &crate::protocol::trojan_auth_hex("alice-rotated"))
            .as_deref(),
        Some("alice-rotated")
    );
}

/// M9: one packet's send failure (invalid target, rejected in
/// the routing decision) drops that packet, not the
/// association; the next packet still relays, and the
/// association then closes on idle.
#[tokio::test]
async fn udp_single_packet_error_then_idle_close() -> Result<()> {
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // UDP echo target.
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let echo_addr = echo.local_addr()?;
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((read, from)) = echo.recv_from(&mut buffer).await {
            let _ = echo.send_to(&buffer[..read], from).await;
        }
    });
    let router = Arc::new(crate::server_routing::ServerRouter::new(
        crate::routing::RouteTable::default(),
        BTreeMap::new(),
    ));
    let core = ProxyCore::new(vec![crate::core::CoreUser::password("u", "p")])?;
    core.set_server_router(Some(router));
    let session = core.open_session("u").await?;

    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let relay = tokio::spawn(relay_trojan_udp_with_idle_timeout(
        server,
        session,
        std::time::Duration::from_millis(400),
    ));

    // Bad packet first: invalid domain, send fails, dropped.
    // Hand-built: encode now refuses invalid domains, but a
    // hostile peer can still put one on the wire.
    let mut bad = vec![ATYP_DOMAIN, 12];
    bad.extend_from_slice(b"bad..example");
    bad.extend_from_slice(&53u16.to_be_bytes());
    bad.extend_from_slice(&4u16.to_be_bytes());
    bad.extend_from_slice(b"\r\nnope");
    client.write_all(&bad).await?;
    // Then a good packet to the echo: must still relay.
    let good = encode_trojan_udp_packet(&ProxyTarget::Ip(echo_addr), b"ping")?;
    client.write_all(&good).await?;
    let packet = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        read_trojan_udp_packet(&mut client),
    )
    .await
    .map_err(|_| anyhow::anyhow!("echo reply timed out"))??
    .expect("reply packet");
    assert_eq!(packet.payload, b"ping");
    assert_eq!(packet.target, ProxyTarget::Ip(echo_addr));

    // Silence now: the association closes on idle (Ok), it does
    // not pin forever.
    let result = tokio::time::timeout(std::time::Duration::from_secs(5), relay)
        .await
        .map_err(|_| anyhow::anyhow!("idle association did not close"))?
        .expect("relay task panicked");
    result?;
    // Client stream is closed by the relay ending.
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut byte))
        .await
        .map_err(|_| anyhow::anyhow!("client stream not closed after idle"))??;
    assert_eq!(read, 0);
    Ok(())
}

#[tokio::test]
async fn udp_associate_placeholder_and_connect_port_zero() -> Result<()> {
    // Standard placeholder 0.0.0.0:0 must parse as associate.
    let mut bytes = vec![CMD_UDP_ASSOCIATE, ATYP_IPV4, 0, 0, 0, 0, 0, 0];
    bytes.extend_from_slice(b"\r\n");
    assert!(matches!(
        read_trojan_request(&mut bytes.as_slice()).await?,
        TrojanRequest::UdpAssociate
    ));
    // CONNECT to port 0 stays rejected.
    let mut bytes = vec![CMD_CONNECT, ATYP_IPV4, 127, 0, 0, 1, 0, 0];
    bytes.extend_from_slice(b"\r\n");
    assert!(read_trojan_request(&mut bytes.as_slice()).await.is_err());
    Ok(())
}
