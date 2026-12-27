use super::*;

const UUID: &str = "a3482e88-686a-4a58-8126-99c9df64b7bf";

#[tokio::test]
async fn revoked_idle_vision_closes_both_tcp_writers() -> Result<()> {
    let incoming = TcpListener::bind("127.0.0.1:0").await?;
    let local = TcpStream::connect(incoming.local_addr()?).await?;
    let (stream, _) = incoming.accept().await?;
    let outgoing = TcpListener::bind("127.0.0.1:0").await?;
    let remote = TcpStream::connect(outgoing.local_addr()?).await?;
    let (mut target, _) = outgoing.accept().await?;
    let core = ProxyCore::from_credentials("secret", &[]);
    let session = core.authenticate("secret").await?;
    let relay = tokio::spawn(relay_vision_server_counted(
        stream,
        Box::pin(remote),
        session,
        parse_uuid(UUID)?,
        Arc::new(VisionControl::default()),
    ));
    core.cancel_all_sessions();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        assert!(relay.await?.is_err());
        let mut local = local;
        assert_eq!(local.read(&mut [0u8; 1]).await?, 0);
        assert_eq!(target.read(&mut [0u8; 1]).await?, 0);
        Ok::<(), anyhow::Error>(())
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn request_roundtrip() -> Result<()> {
    let target = ProxyTarget::Domain("example.com".to_string(), 443);
    let mut bytes = Vec::new();
    write_vless_request(&mut bytes, &parse_uuid(UUID)?, CMD_TCP, &target, "").await?;
    let request = read_vless_request(&mut bytes.as_slice()).await?;
    assert_eq!(request.user, parse_uuid(UUID)?);
    assert_eq!(request.command, CMD_TCP);
    assert_eq!(request.target, target);
    Ok(())
}

#[tokio::test]
async fn udp_association_closes_when_idle() -> Result<()> {
    let (client, server) = tokio::io::duplex(4096);
    let core = ProxyCore::from_credentials("secret", &[]);
    let session = core.authenticate("secret").await?;
    let target = ProxyTarget::Ip("127.0.0.1:53".parse()?);
    // Client stays open but never sends a frame: the relay
    // must end on its own instead of pinning the association.
    let relay = relay_vless_udp_with_idle_timeout(
        server,
        target,
        session,
        std::time::Duration::from_millis(50),
    );
    tokio::time::timeout(std::time::Duration::from_secs(2), relay).await??;
    drop(client);
    Ok(())
}

#[test]
fn lookup_vless_user_resolves_each_of_many_users() -> Result<()> {
    let other = "b3482e88-686a-4a58-8126-99c9df64b7bf";
    let core = ProxyCore::new(vec![
        crate::core::CoreUser::password("alice", UUID),
        crate::core::CoreUser::password("bob", other),
    ])?;
    let users = core.uuid_credentials()?;
    assert_eq!(
        lookup_vless_user(&users, &parse_uuid(UUID)?).as_deref(),
        Some(UUID)
    );
    assert_eq!(
        lookup_vless_user(&users, &parse_uuid(other)?).as_deref(),
        Some(other)
    );
    assert!(
        lookup_vless_user(&users, &parse_uuid("c3482e88-686a-4a58-8126-99c9df64b7bf")?).is_none()
    );
    // Rotation removes the old UUID from the snapshot map.
    core.replace_users(vec![crate::core::CoreUser::password("bob", other)])?;
    let users = core.uuid_credentials()?;
    assert!(lookup_vless_user(&users, &parse_uuid(UUID)?).is_none());
    assert_eq!(
        lookup_vless_user(&users, &parse_uuid(other)?).as_deref(),
        Some(other)
    );
    Ok(())
}
