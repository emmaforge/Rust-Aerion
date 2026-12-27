use super::*;

#[tokio::test]
async fn password_hash_index_tracks_credential_replacement_and_revocation() -> Result<()> {
    let core = ProxyCore::new(vec![CoreUser::password("alice", "old-secret")])?;
    let peer = "127.0.0.1:1234".parse()?;
    let old_hash = crate::protocol::password_hash("old-secret");
    let old = core
        .authenticate_password_hash_from(&old_hash, peer)
        .await?;
    core.replace_users(vec![CoreUser::password("alice", "new-secret")])?;
    assert!(old.is_cancelled());
    assert!(
        core.authenticate_password_hash_from(&old_hash, peer)
            .await
            .is_err()
    );
    let new_hash = crate::protocol::password_hash("new-secret");
    let new = core
        .authenticate_password_hash_from(&new_hash, peer)
        .await?;
    core.replace_users(Vec::new())?;
    assert!(new.is_cancelled());
    assert!(
        core.authenticate_password_hash_from(&new_hash, peer)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn records_per_user_traffic() -> Result<()> {
    let core = ProxyCore::new(vec![CoreUser::password("u1", "secret")])?;
    let session = core.authenticate("secret").await?;
    session.record_upload(10).await?;
    session.record_download(20).await?;
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes, 10);
    assert_eq!(stats[0].download_bytes, 20);
    assert_eq!(stats[0].online_sessions, 1);
    assert_eq!(stats[0].online_ips, 0);
    drop(session);
    assert_eq!(core.snapshot().await[0].online_sessions, 0);
    Ok(())
}

#[tokio::test]
async fn emits_session_and_traffic_events() -> Result<()> {
    let core = ProxyCore::new(vec![CoreUser::password("u1", "secret")])?;
    let mut events = core.subscribe_events();
    let session = core
        .authenticate_from("secret", "1.2.3.4:1234".parse()?)
        .await?;
    let session_id = session.session_id();
    assert_eq!(
        events.recv().await,
        Some(CoreEvent::SessionOpened {
            user_id: "u1".to_string(),
            session_id,
            source_ip: Some("1.2.3.4".to_string()),
        })
    );

    session.record_upload(7).await?;
    assert_eq!(
        events.recv().await,
        Some(CoreEvent::TrafficRecorded {
            user_id: "u1".to_string(),
            session_id,
            direction: TrafficDirection::Upload,
            bytes: 7,
            upload_bytes: 7,
            download_bytes: 0,
        })
    );

    drop(session);
    assert_eq!(
        events.recv().await,
        Some(CoreEvent::SessionClosed {
            user_id: "u1".to_string(),
            session_id,
            source_ip: Some("1.2.3.4".to_string()),
        })
    );
    Ok(())
}

#[tokio::test]
async fn quota_rejects_over_limit() -> Result<()> {
    let mut user = CoreUser::password("u1", "secret");
    user.quota_bytes = Some(4);
    let core = ProxyCore::new(vec![user])?;
    let session = core.authenticate("secret").await?;
    session.record_upload(4).await?;
    assert!(session.record_download(1).await.is_err());
    Ok(())
}

#[tokio::test]
async fn concurrent_directions_cannot_overrun_quota_after_rate_wait() -> Result<()> {
    let mut user = CoreUser::password("u1", "secret");
    user.quota_bytes = Some(100);
    user.upload_limit_bps = Some(1000);
    user.download_limit_bps = Some(1000);
    let core = ProxyCore::new(vec![user])?;
    let session = core.authenticate("secret").await?;
    let results = tokio::join!(
        session.record_upload(100),
        session.record_download(100),
        session.record_upload(100)
    );
    assert_eq!(
        [results.0, results.1, results.2]
            .iter()
            .filter(|result| result.is_ok())
            .count(),
        1
    );
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes + stats[0].download_bytes, 100);
    assert_eq!(stats[0].quota_remaining_bytes, Some(0));
    Ok(())
}

#[tokio::test]
async fn online_limit_rejects_extra_sessions() -> Result<()> {
    let mut user = CoreUser::password("u1", "secret");
    user.max_online_sessions = Some(1);
    let core = ProxyCore::new(vec![user])?;
    let session = core.authenticate("secret").await?;
    assert!(core.authenticate("secret").await.is_err());
    drop(session);
    let session = core.authenticate("secret").await?;
    assert_eq!(session.user_id(), "u1");
    Ok(())
}

#[tokio::test]
async fn online_ip_limit_counts_unique_sources() -> Result<()> {
    let mut user = CoreUser::password("u1", "secret");
    user.max_online_ips = Some(1);
    let core = ProxyCore::new(vec![user])?;
    let first = core
        .authenticate_from("secret", "1.1.1.1:1000".parse()?)
        .await?;
    let second = core
        .authenticate_from("secret", "1.1.1.1:2000".parse()?)
        .await?;
    assert!(
        core.authenticate_from("secret", "2.2.2.2:1000".parse()?)
            .await
            .is_err()
    );
    let stats = core.snapshot().await;
    assert_eq!(stats[0].online_sessions, 2);
    assert_eq!(stats[0].online_ips, 1);
    drop(first);
    drop(second);
    let third = core
        .authenticate_from("secret", "2.2.2.2:1000".parse()?)
        .await?;
    assert_eq!(third.user_id(), "u1");
    Ok(())
}

#[tokio::test]
async fn replace_users_preserves_traffic_and_cancels_rotated_sessions() -> Result<()> {
    let core = ProxyCore::new(vec![CoreUser::password("u1", "old-secret")])?;
    let session = core.authenticate("old-secret").await?;
    session.record_upload(10).await?;
    core.replace_users(vec![CoreUser::password("u1", "new-secret")])?;
    assert!(session.is_cancelled());
    assert!(session.record_upload(1).await.is_err());
    assert!(core.authenticate("old-secret").await.is_err());
    let new_session = core.authenticate("new-secret").await?;
    assert_eq!(new_session.user_id(), "u1");
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes, 10);
    Ok(())
}

#[tokio::test]
async fn supports_multiple_credentials_for_one_user() -> Result<()> {
    let core = ProxyCore::new(vec![
        CoreUser::password("u1", "secret-a"),
        CoreUser::password("u1", "secret-b"),
    ])?;
    assert_eq!(core.authenticate("secret-a").await?.user_id(), "u1");
    assert_eq!(core.authenticate("secret-b").await?.user_id(), "u1");
    Ok(())
}

#[tokio::test]
async fn replace_users_preserves_sessions_for_unchanged_multiple_credentials() -> Result<()> {
    let core = ProxyCore::new(vec![
        CoreUser::password("u1", "secret-a"),
        CoreUser::password("u1", "secret-b"),
    ])?;
    let session = core.authenticate("secret-a").await?;
    session.record_upload(10).await?;
    core.replace_users(vec![
        CoreUser::password("u1", "secret-a"),
        CoreUser::password("u1", "secret-b"),
    ])?;
    assert!(!session.is_cancelled());
    session.record_upload(1).await?;
    assert_eq!(core.authenticate("secret-b").await?.user_id(), "u1");
    assert_eq!(core.snapshot().await[0].upload_bytes, 11);
    Ok(())
}

#[tokio::test]
async fn shared_speed_limit_bucket_covers_both_directions_with_burst() -> Result<()> {
    // 64 KiB/s shared: burst floor is 64 KiB, admitted instantly
    // across directions combined; the next bytes wait for refill.
    let mut user = CoreUser::password("u1", "secret");
    user.speed_limit_bps = Some(64 * 1024);
    let core = ProxyCore::new(vec![user])?;
    let session = core.authenticate("secret").await?;
    let started = std::time::Instant::now();
    session.record_upload(32 * 1024).await?;
    session.record_download(32 * 1024).await?;
    assert!(
        started.elapsed() < std::time::Duration::from_millis(200),
        "burst must be instant, took {:?}",
        started.elapsed()
    );
    // Bucket empty: another 32 KiB in either direction waits ~0.5s.
    let started = std::time::Instant::now();
    session.record_download(32 * 1024).await?;
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(350),
        "shared bucket must throttle combined directions, took {:?}",
        started.elapsed()
    );
    Ok(())
}

#[tokio::test]
async fn cancelling_speed_limit_retires_bucket_for_live_sessions() -> Result<()> {
    let mut user = CoreUser::password("u1", "secret");
    user.speed_limit_bps = Some(64 * 1024);
    let core = ProxyCore::new(vec![user])?;
    let session = core.authenticate("secret").await?;
    session.record_upload(64 * 1024).await?; // drain burst
    // Panel cancels the limit; the live session must stop being
    // throttled immediately (bucket retired in place).
    core.replace_users(vec![CoreUser::password("u1", "secret")])?;
    let started = std::time::Instant::now();
    session.record_upload(1024 * 1024).await?;
    session.record_download(1024 * 1024).await?;
    assert!(
        started.elapsed() < std::time::Duration::from_millis(200),
        "cancelled limit still throttling live session: {:?}",
        started.elapsed()
    );
    Ok(())
}

#[tokio::test]
async fn ipv6_device_limit_collapses_to_slash64() -> Result<()> {
    let mut user = CoreUser::password("u1", "secret");
    user.max_online_ips = Some(1);
    let core = ProxyCore::new(vec![user])?;
    let first = core
        .authenticate_from("secret", "[2001:db8:1:2::1]:1000".parse()?)
        .await?;
    // Same /64, rotated privacy address: same device.
    let second = core
        .authenticate_from("secret", "[2001:db8:1:2:ffff::9]:1000".parse()?)
        .await?;
    // Different /64: a second v6 device, over the limit.
    assert!(
        core.authenticate_from("secret", "[2001:db8:1:3::1]:1000".parse()?)
            .await
            .is_err()
    );
    let stats = core.snapshot().await;
    assert_eq!(stats[0].online_ips, 1);
    assert_eq!(stats[0].online_ip_list, vec!["2001:db8:1:2::".to_string()]);
    drop(first);
    drop(second);
    Ok(())
}

#[tokio::test]
async fn dual_stack_device_counts_once_at_limit_one() -> Result<()> {
    let mut user = CoreUser::password("u1", "secret");
    user.max_online_ips = Some(1);
    let core = ProxyCore::new(vec![user])?;
    let v4 = core
        .authenticate_from("secret", "198.51.100.7:1000".parse()?)
        .await?;
    // Same device's IPv6 side: admitted, still one device.
    let v6 = core
        .authenticate_from("secret", "[2001:db8:1:2::1]:1000".parse()?)
        .await?;
    // A second device on either stack exceeds the limit.
    assert!(
        core.authenticate_from("secret", "198.51.100.8:1000".parse()?)
            .await
            .is_err()
    );
    assert!(
        core.authenticate_from("secret", "[2001:db8:3:4::1]:1000".parse()?)
            .await
            .is_err()
    );
    drop(v4);
    drop(v6);
    Ok(())
}

#[test]
fn normalize_device_ip_forms() {
    assert_eq!(normalize_device_ip_str("1.2.3.4"), "1.2.3.4");
    assert_eq!(normalize_device_ip_str("::ffff:1.2.3.4"), "1.2.3.4");
    assert_eq!(normalize_device_ip_str("2001:db8::dead:beef"), "2001:db8::");
    assert_eq!(normalize_device_ip_str(" not-an-ip "), "not-an-ip");
}

#[tokio::test]
async fn global_devices_merge_stale_and_clear() -> Result<()> {
    let mut user = CoreUser::password("u1", "secret");
    user.max_online_ips = Some(2);
    let core = ProxyCore::new(vec![user])?;
    // One dual-stack device already online on other nodes (v6
    // reported as a full address by an older node: normalized /64).
    core.update_global_devices(HashMap::from([(
        "u1".to_string(),
        vec!["9.9.9.9".to_string(), "2001:db8:5:5::1234".to_string()],
    )]));
    // Known globally: admitted.
    let known = core
        .authenticate_from("secret", "9.9.9.9:1000".parse()?)
        .await?;
    let known_v6 = core
        .authenticate_from("secret", "[2001:db8:5:5::9999]:1000".parse()?)
        .await?;
    // Dual-stack pairing: {9.9.9.9, 2001:db8:5:5::} is ONE device,
    // so a second v4 device fits limit=2 (paired count 2)...
    let second = core
        .authenticate_from("secret", "9.9.9.99:1000".parse()?)
        .await?;
    // ...but a third v4 device exceeds it (paired count 3).
    assert!(
        core.authenticate_from("secret", "9.9.9.100:1000".parse()?)
            .await
            .is_err()
    );
    drop(second);
    drop(known);
    drop(known_v6);
    // Stale global state (>60s): local-only counting admits it.
    core.update_global_devices_at(
        HashMap::from([(
            "u1".to_string(),
            vec!["9.9.9.9".to_string(), "8.8.8.8".to_string()],
        )]),
        std::time::Instant::now() - std::time::Duration::from_secs(61),
    );
    let local_only = core
        .authenticate_from("secret", "9.9.9.99:1000".parse()?)
        .await?;
    drop(local_only);
    // Fresh again, then cleared on WS disconnect: local-only.
    core.update_global_devices(HashMap::from([(
        "u1".to_string(),
        vec!["9.9.9.9".to_string(), "8.8.8.8".to_string()],
    )]));
    core.clear_global_devices();
    let after_clear = core
        .authenticate_from("secret", "9.9.9.99:1000".parse()?)
        .await?;
    drop(after_clear);
    Ok(())
}

#[tokio::test]
async fn removal_revokes_sessions_and_rejects_new_auth() -> Result<()> {
    let core = ProxyCore::new(vec![
        CoreUser::password("alice", "alice-secret"),
        CoreUser::password("bob", "bob-secret"),
    ])?;
    let alice = core.authenticate("alice-secret").await?;
    let bob = core.authenticate("bob-secret").await?;
    // Panel removes alice (quota exhausted / expired / banned).
    core.replace_users(vec![CoreUser::password("bob", "bob-secret")])?;
    assert!(
        alice.is_cancelled(),
        "removed user's session must be cancelled"
    );
    assert!(!bob.is_cancelled(), "retained user must be untouched");
    assert!(core.authenticate("alice-secret").await.is_err());
    // Re-adding alice later works with a fresh state.
    core.replace_users(vec![
        CoreUser::password("alice", "alice-secret"),
        CoreUser::password("bob", "bob-secret"),
    ])?;
    let alice2 = core.authenticate("alice-secret").await?;
    assert!(!alice2.is_cancelled());
    Ok(())
}

#[tokio::test]
async fn revoke_users_is_fail_closed_and_selective() -> Result<()> {
    let core = ProxyCore::new(vec![
        CoreUser::password("alice", "alice-secret"),
        CoreUser::password("bob", "bob-secret"),
    ])?;
    let alice = core.authenticate("alice-secret").await?;
    let bob = core.authenticate("bob-secret").await?;
    assert_eq!(core.revoke_users(&["alice".to_string()]), 1);
    assert_eq!(core.revoke_users(&["alice".to_string()]), 0);
    assert!(alice.is_cancelled());
    assert!(!bob.is_cancelled());
    assert!(core.authenticate("alice-secret").await.is_err());
    assert!(
        core.validate_password_hash(&crate::protocol::password_hash("alice-secret"))
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn quota_reach_cancels_idle_sessions_and_rejects_new_auth() -> Result<()> {
    let mut user = CoreUser::password("u1", "secret");
    user.quota_bytes = Some(10);
    let core = ProxyCore::new(vec![user])?;
    let active = core.authenticate("secret").await?;
    let idle = core.authenticate("secret").await?;
    active.record_upload(10).await?;
    assert!(
        active.is_cancelled(),
        "quota reach cancels the recording session"
    );
    assert!(idle.is_cancelled(), "quota reach cancels idle sessions too");
    assert!(
        core.authenticate("secret").await.is_err(),
        "exhausted quota rejects new sessions"
    );
    // Raising the quota re-admits the user.
    let mut user = CoreUser::password("u1", "secret");
    user.quota_bytes = Some(100);
    core.replace_users(vec![user])?;
    let session = core.authenticate("secret").await?;
    session.record_upload(5).await?;
    Ok(())
}

#[tokio::test]
async fn retired_user_final_counters_reported_once() -> Result<()> {
    let core = ProxyCore::new(vec![CoreUser::password("alice", "alice-secret")])?;
    let session = core.authenticate("alice-secret").await?;
    session.record_upload(100).await?;
    session.record_download(50).await?;
    let before = core.snapshot().await;
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].upload_bytes, 100);
    // A chunk recorded while removal is being applied must still
    // appear in the retired final total.
    session.record_upload(32).await?;
    core.replace_users(Vec::new())?;
    let retired = core.take_traffic_snapshot().await;
    assert_eq!(retired.len(), 1, "removed user reported once as retired");
    assert_eq!(retired[0].user_id, "alice");
    assert_eq!(retired[0].upload_bytes, 132);
    assert_eq!(retired[0].download_bytes, 50);
    assert_eq!(retired[0].online_sessions, 0);
    let after = core.take_traffic_snapshot().await;
    assert!(after.is_empty(), "retired state drained after one snapshot");
    Ok(())
}

#[tokio::test]
async fn refund_after_flush_never_lowers_reported_counter() -> Result<()> {
    // The flush consumer diffs cumulative counters and reads a
    // decrease as a reset, re-billing the whole current value.
    // A write-failure refund landing after a flush must clamp at
    // the reported watermark instead of lowering the counter.
    let core = ProxyCore::new(vec![CoreUser::password("alice", "alice-secret")])?;
    let session = core.authenticate("alice-secret").await?;
    session.record_upload(1_000_000).await?;
    // Refund before any flush un-bills exactly.
    session.record_upload(32).await?;
    session.unrecord_upload(32);
    let flushed = core.take_traffic_snapshot().await;
    assert_eq!(flushed[0].upload_bytes, 1_000_000);
    // Chunk recorded, flushed, then its write fails: the refund
    // must not move the counter below the reported 1_000_032.
    session.record_upload(32).await?;
    let flushed = core.take_traffic_snapshot().await;
    assert_eq!(flushed[0].upload_bytes, 1_000_032);
    session.unrecord_upload(32);
    let after = core.take_traffic_snapshot().await;
    assert_eq!(
        after[0].upload_bytes, 1_000_032,
        "counter must never decrease across flushes"
    );
    // A non-flush snapshot must not block a later refund.
    session.record_download(64).await?;
    let _ = core.snapshot().await;
    session.unrecord_download(64);
    let after = core.take_traffic_snapshot().await;
    assert_eq!(after[0].download_bytes, 0);
    Ok(())
}

#[tokio::test]
async fn rotation_cancels_only_old_credential_sessions() -> Result<()> {
    let core = ProxyCore::new(vec![
        CoreUser::password("u1", "old-secret"),
        CoreUser::password("u1", "second-secret"),
    ])?;
    let old = core.authenticate("old-secret").await?;
    let second = core.authenticate("second-secret").await?;
    // Rotate one of two credentials: only its sessions die.
    core.replace_users(vec![
        CoreUser::password("u1", "new-secret"),
        CoreUser::password("u1", "second-secret"),
    ])?;
    assert!(old.is_cancelled());
    assert!(!second.is_cancelled());
    assert!(core.authenticate("old-secret").await.is_err());
    let new = core.authenticate("new-secret").await?;
    assert!(!new.is_cancelled());
    Ok(())
}

#[tokio::test]
async fn quota_hot_update_add_lower_and_remove() -> Result<()> {
    // Unlimited -> quota -> lowered quota -> removed, all on the
    // live session: the atomic quota mirror must track each
    // replacement (a stale mirror would keep charging under the
    // old quota or reject after removal).
    let core = ProxyCore::new(vec![CoreUser::password("u1", "secret")])?;
    let session = core.authenticate("secret").await?;
    session.record_upload(50).await?;

    let mut user = CoreUser::password("u1", "secret");
    user.quota_bytes = Some(60);
    core.replace_users(vec![user])?;
    session.record_upload(10).await?;
    assert!(session.record_upload(1).await.is_err());

    // Removing the quota re-admits the same session immediately.
    core.replace_users(vec![CoreUser::password("u1", "secret")])?;
    let session = core.authenticate("secret").await?;
    session.record_upload(1_000).await?;
    let stats = core.snapshot().await;
    assert_eq!(stats[0].upload_bytes, 1_060);
    assert_eq!(stats[0].quota_bytes, None);
    Ok(())
}

#[tokio::test]
async fn registration_after_rotation_rejects_old_credential() -> Result<()> {
    // Simulates the race where authentication resolved the old
    // credential through the core index, the rotation then
    // completed (including its stale-session sweep), and only
    // afterwards does the session register. Registration must
    // revalidate against the state's current credential set.
    let core = ProxyCore::new(vec![CoreUser::password("alice", "old-secret")])?;
    core.replace_users(vec![CoreUser::password("alice", "new-secret")])?;
    let state = core
        .inner
        .users
        .read()
        .expect("core users lock poisoned")
        .get("alice")
        .cloned()
        .expect("alice state");
    assert!(
        state
            .open_session(9_001, None, Some(Arc::from("old-secret")))
            .is_err(),
        "rotated-out credential must not register a session"
    );
    assert!(
        state
            .open_session(9_002, None, Some(Arc::from("new-secret")))
            .is_ok(),
        "current credential must still register"
    );
    Ok(())
}

#[tokio::test]
async fn slow_event_subscriber_is_bounded_and_evicted_others_unaffected() -> Result<()> {
    let core = ProxyCore::new(vec![CoreUser::password("u1", "secret")])?;
    let mut slow = core.subscribe_events();
    let mut fast = core.subscribe_events();
    // Each replace_users emits one UsersReplaced event. The fast
    // subscriber drains as it goes; the slow one never reads.
    let total = super::events::CORE_EVENT_QUEUE + 76;
    let mut fast_seen = 0usize;
    for _ in 0..total {
        core.replace_users(vec![CoreUser::password("u1", "secret")])?;
        while fast.try_recv().is_ok() {
            fast_seen += 1;
        }
    }
    assert_eq!(fast_seen, total, "keeping-up subscriber loses nothing");
    assert_eq!(core.evicted_event_subscribers(), 1);
    // The slow subscriber holds exactly one bounded queue, then
    // sees the channel close (fail-visible: resync + resubscribe)
    // instead of silently missing the overflow events.
    let mut slow_seen = 0usize;
    while slow.recv().await.is_some() {
        slow_seen += 1;
    }
    assert_eq!(slow_seen, super::events::CORE_EVENT_QUEUE);
    // The fast subscriber is still attached afterwards.
    core.replace_users(vec![CoreUser::password("u1", "secret")])?;
    assert!(matches!(
        fast.recv().await,
        Some(CoreEvent::UsersReplaced { .. })
    ));
    assert_eq!(core.evicted_event_subscribers(), 1);
    Ok(())
}

#[tokio::test]
async fn password_hash_and_derived_maps_cover_many_users_and_rotation() -> Result<()> {
    let uuid_a = "a3482e88-686a-4a58-8126-99c9df64b7bf";
    let uuid_b = "b3482e88-686a-4a58-8126-99c9df64b7bf";
    let core = ProxyCore::new(vec![
        CoreUser::password("alice", uuid_a),
        CoreUser::password("bob", uuid_b),
        CoreUser::password("carol", "carol-secret"),
    ])?;
    let peer = "127.0.0.1:1234".parse()?;
    for (id, credential) in [
        ("alice", uuid_a),
        ("bob", uuid_b),
        ("carol", "carol-secret"),
    ] {
        let session = core
            .authenticate_password_hash_from(&crate::protocol::password_hash(credential), peer)
            .await?;
        assert_eq!(session.user_id(), id);
        assert!(
            core.validate_password_hash(&crate::protocol::password_hash(credential))
                .is_ok()
        );
    }
    assert!(
        core.authenticate_password_hash_from(&crate::protocol::password_hash("wrong"), peer)
            .await
            .is_err()
    );
    assert!(
        core.validate_password_hash(&crate::protocol::password_hash("wrong"))
            .is_err()
    );
    // Derived maps resolve each credential and only those.
    let uuids = core.uuid_credentials();
    assert!(
        uuids.is_err(),
        "non-UUID credential keeps VLESS failing closed"
    );
    let trojan = core.trojan_credentials();
    assert_eq!(
        trojan
            .get(&crate::protocol::trojan_auth_hex(uuid_a))
            .map(|c| &**c),
        Some(uuid_a)
    );
    assert!(
        trojan
            .get(&crate::protocol::trojan_auth_hex("wrong"))
            .is_none()
    );
    // Rotation: old credential stops resolving everywhere, new one works.
    core.replace_users(vec![
        CoreUser::password("alice", uuid_a),
        CoreUser::password("bob", uuid_b),
    ])?;
    assert!(
        core.validate_password_hash(&crate::protocol::password_hash("carol-secret"))
            .is_err()
    );
    assert!(
        core.trojan_credentials()
            .get(&crate::protocol::trojan_auth_hex("carol-secret"))
            .is_none()
    );
    let uuids = core.uuid_credentials()?;
    assert_eq!(
        uuids
            .get(&crate::protocol::parse_uuid(uuid_b)?)
            .map(|c| &**c),
        Some(uuid_b)
    );
    assert!(
        uuids
            .get(&crate::protocol::parse_uuid(
                "c3482e88-686a-4a58-8126-99c9df64b7bf"
            )?)
            .is_none()
    );
    Ok(())
}
