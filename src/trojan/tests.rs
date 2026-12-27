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
