use super::*;

const UUID: &str = "a3482e88-686a-4a58-8126-99c9df64b7bf";

#[test]
fn auth_id_roundtrip() -> Result<()> {
    let uuid = parse_uuid(UUID)?;
    let key = vmess_cmd_key(&uuid);
    let auth_id = create_auth_id(&key, 1_700_000_000)?;
    let auth_key = kdf16(&key, AUTH_ID_ENCRYPTION_KEY_SALT, &[]);
    assert_eq!(decode_auth_id_with_key(&auth_key, &auth_id)?, 1_700_000_000);
    Ok(())
}

#[tokio::test]
async fn request_header_roundtrip() -> Result<()> {
    let uuid = parse_uuid(UUID)?;
    let target = ProxyTarget::Domain("example.com".to_string(), 443);
    let mut bytes = Vec::new();
    let keys = write_vmess_request(
        &mut bytes,
        &uuid,
        CMD_TCP,
        &target,
        SecurityType::None,
        RequestOptions::new(0),
    )
    .await?;
    let users = vmess_users(UUID, &[])?;
    let (request, _, _claim) = read_vmess_request(&mut bytes.as_slice(), &users).await?;
    assert_eq!(request.command, CMD_TCP);
    assert_eq!(request.target, target);
    assert_eq!(request.security, SecurityType::None);
    assert_eq!(request.options.bits(), 0);
    let response = encode_vmess_response_header(&keys)?;
    read_vmess_response_header(&mut response.as_slice(), &keys).await?;
    Ok(())
}

#[tokio::test]
async fn mux_request_omits_address() -> Result<()> {
    let uuid = parse_uuid(UUID)?;
    let mut bytes = Vec::new();
    write_vmess_request(
        &mut bytes,
        &uuid,
        CMD_MUX,
        &vless_xudp::mux_target(),
        SecurityType::Aes128Gcm,
        RequestOptions::new(0x01),
    )
    .await?;
    let users = vmess_users(UUID, &[])?;
    let (request, _, _claim) = read_vmess_request(&mut bytes.as_slice(), &users).await?;
    assert_eq!(request.command, CMD_MUX);
    assert!(vless_xudp::is_mux_target(&request.target));
    Ok(())
}

#[test]
fn auth_id_replay_is_rejected() -> Result<()> {
    let filter = VmessReplayFilter::new();
    let auth_id = [9u8; 16];
    filter.check_auth_id(auth_id)?;
    let error = filter
        .check_auth_id(auth_id)
        .expect_err("duplicate AuthID must fail");
    assert!(error.to_string().contains("AuthID replay"));
    Ok(())
}

#[test]
fn replay_ttls_outlive_auth_timestamp_window() -> Result<()> {
    // An AuthID first seen at timestamp-window stays replayable
    // until timestamp+window; both replay caches must retain
    // entries past that whole span.
    let span = Duration::from_secs((2 * AUTH_TIMESTAMP_WINDOW_SECS + 2) as u64);
    assert!(AUTH_ID_REPLAY_TTL > span);
    assert!(SESSION_HISTORY_TTL > span);
    let filter = VmessReplayFilter::new();
    filter.check_session([1u8; 16], [2u8; 16], [3u8; 16])?;
    let error = filter
        .check_session([1u8; 16], [2u8; 16], [3u8; 16])
        .expect_err("duplicate session must fail");
    assert!(error.to_string().contains("session replay"));
    Ok(())
}

#[test]
fn replay_partitions_are_per_user() -> Result<()> {
    // One user filling their partition must not evict or block
    // another user's AuthIDs.
    let filter = VmessReplayFilter::with_user_count(4096);
    let user_a = [1u8; 16];
    let user_b = [2u8; 16];
    // 4096 users -> 16 slots each. Fill user A's partition.
    for index in 0..16u8 {
        let mut auth_id = [0u8; 16];
        auth_id[0] = index;
        filter.check_auth_id_for(user_a, auth_id)?;
    }
    assert!(filter.check_auth_id_for(user_a, [200u8; 16]).is_err());
    filter.check_auth_id_for(user_b, [9u8; 16])?;
    // Replay within the same partition is still rejected.
    assert!(filter.check_auth_id_for(user_b, [9u8; 16]).is_err());
    Ok(())
}

/// Replay entries are consumed only when claimed, which the
/// handler does after core authentication: a handshake refused
/// for quota/device-limit (parsed, never claimed) can be
/// presented again and claimed, while a second claim of the
/// same handshake is a replay.
#[tokio::test]
async fn replay_claim_is_not_consumed_before_authentication() -> Result<()> {
    let uuid = parse_uuid(UUID)?;
    let target = ProxyTarget::Domain("example.com".to_string(), 443);
    let mut bytes = Vec::new();
    write_vmess_request(
        &mut bytes,
        &uuid,
        CMD_TCP,
        &target,
        SecurityType::None,
        RequestOptions::new(0),
    )
    .await?;
    let users = vmess_users(UUID, &[])?;
    let replay = VmessReplayFilter::new();

    // First presentation: parsed, then core authentication
    // refuses (quota/device) — the claim is dropped unclaimed.
    let (_request, _credential, _claim) = read_vmess_request(&mut bytes.as_slice(), &users).await?;

    // Retry of the identical handshake: parses and claims fine.
    let (_request, _credential, claim) = read_vmess_request(&mut bytes.as_slice(), &users).await?;
    claim.claim(&replay)?;

    // A third presentation is a genuine replay.
    let (_request, _credential, claim) = read_vmess_request(&mut bytes.as_slice(), &users).await?;
    let error = claim
        .claim(&replay)
        .expect_err("second claim of one handshake must be a replay");
    assert!(
        error.to_string().contains("replay"),
        "unexpected error: {error}"
    );
    Ok(())
}

/// Idle reaping: activity touches defer expiry; silence past
/// the timeout expires.
#[tokio::test]
async fn udp_activity_idle_expires_after_silence() {
    let activity = UdpActivity::new();
    // Touching keeps it alive past one timeout span.
    let toucher = activity.clone();
    let touch_task = tokio::spawn(async move {
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            toucher.touch();
        }
    });
    let expired = tokio::time::timeout(
        Duration::from_millis(150),
        activity.idle_expired(Duration::from_millis(100)),
    )
    .await;
    assert!(expired.is_err(), "touched activity must not expire");
    touch_task.await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(2),
        activity.idle_expired(Duration::from_millis(100)),
    )
    .await
    .expect("silent activity must expire");
}

/// One packet's send failure (unresolvable/invalid target)
/// drops that packet; the association socket keeps working for
/// the next packet.
#[tokio::test]
async fn vmess_udp_single_packet_error_does_not_kill_association() -> Result<()> {
    use std::collections::BTreeMap;
    // Echo target.
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let echo_addr = echo.local_addr()?;
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((read, from)) = echo.recv_from(&mut buffer).await {
            let _ = echo.send_to(&buffer[..read], from).await;
        }
    });
    // Router attached so the invalid domain fails in the
    // routing decision deterministically (no DNS involved).
    let router = Arc::new(crate::server_routing::ServerRouter::new(
        crate::routing::RouteTable::default(),
        BTreeMap::new(),
    ));
    let core = ProxyCore::new(vec![crate::core::CoreUser::password("u", "p")])?;
    core.set_server_router(Some(router));
    let session = core.open_session("u").await?;
    let socket = crate::server_routing::RoutedUdpSocket::bind_dual_stack().await?;

    let bad = ProxyTarget::Domain("bad..example".into(), 53);
    send_vmess_udp_packet(&socket, &session, &bad, b"nope").await?;

    let good = ProxyTarget::Ip(echo_addr);
    send_vmess_udp_packet(&socket, &session, &good, b"ping").await?;
    let (source, payload) = tokio::time::timeout(Duration::from_secs(5), socket.recv())
        .await
        .map_err(|_| anyhow::anyhow!("echo reply timed out"))??;
    assert_eq!(source, good);
    assert_eq!(payload, b"ping");
    Ok(())
}

#[tokio::test]
async fn client_handshake_times_out_on_blackhole_server() {
    // Server accepts and reads the request but never sends the
    // response header: the handshake must fail on the deadline,
    // not pin the client task forever.
    let (mut client, mut server) = tokio::io::duplex(8192);
    let drain = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let _ = server.read(&mut buf).await;
        std::future::pending::<()>().await;
    });
    let user = [7u8; 16];
    let target = ProxyTarget::Domain("example.com".to_string(), 443);
    let result = vmess_client_handshake_with_timeout(
        &mut client,
        &user,
        CMD_TCP,
        &target,
        SecurityType::Aes128Gcm,
        vmess_request_options(CMD_TCP, SecurityType::Aes128Gcm),
        std::time::Duration::from_millis(100),
    )
    .await;
    drain.abort();
    let error = match result {
        Ok(_) => panic!("blackhole handshake must time out"),
        Err(error) => error,
    };
    assert!(
        format!("{error:#}").contains("timed out"),
        "unexpected error: {error:#}"
    );
}
