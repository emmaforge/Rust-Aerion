use super::*;
use serde_json::json;

fn key_b64(byte: u8) -> String {
    BASE64.encode([byte; 32])
}

#[test]
fn parses_panel_singbox_and_xray_shapes() {
    let listen: SocketAddr = "127.0.0.1:1080".parse().unwrap();
    // Panel structured (settings wrapper, secret_key, endpoint).
    let config = WireGuardClientConfig::from_json(
        &json!({
            "tag": "warp", "protocol": "wireguard",
            "settings": {
                "secret_key": key_b64(1),
                "local_address": ["172.16.0.2/32"],
                "peers": [{
                    "public_key": key_b64(2),
                    "endpoint": "162.159.195.1:2408",
                    "allowed_ips": ["0.0.0.0/0"],
                    "reserved": [1, 2, 3]
                }],
                "mtu": 1280
            }
        }),
        listen,
    )
    .unwrap();
    assert_eq!(config.peers.len(), 1);
    assert_eq!(config.peers[0].endpoint_host, "162.159.195.1");
    assert_eq!(config.peers[0].endpoint_port, 2408);
    assert_eq!(config.peers[0].reserved, [1, 2, 3]);
    assert_eq!(
        config.local_addresses,
        vec![IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2))]
    );

    // Sing-box endpoint shape.
    let config = WireGuardClientConfig::from_json(
        &json!({
            "type": "wireguard", "tag": "wg",
            "local_address": ["10.0.0.2/32", "fd00::2/128"],
            "private_key": key_b64(3),
            "peers": [{
                "address": "vpn.example.com", "port": 51820,
                "public_key": key_b64(4),
                "pre_shared_key": key_b64(5),
                "allowed_ips": ["10.0.0.0/8"],
                "persistent_keepalive_interval": 25
            }]
        }),
        listen,
    )
    .unwrap();
    assert_eq!(config.peers[0].endpoint_host, "vpn.example.com");
    assert!(config.peers[0].preshared_key.is_some());
    assert_eq!(
        config.peers[0].persistent_keepalive,
        Some(Duration::from_secs(25))
    );

    // Flat sing-box outbound.
    let config = WireGuardClientConfig::from_json(
        &json!({
            "type": "wireguard", "tag": "wg",
            "server": "1.2.3.4", "server_port": 51820,
            "local_address": ["10.0.0.2/32"],
            "private_key": key_b64(6),
            "peer_public_key": key_b64(7)
        }),
        listen,
    )
    .unwrap();
    assert_eq!(config.peers[0].endpoint_port, 51820);

    // Xray settings shape.
    let config = WireGuardClientConfig::from_json(
        &json!({
            "protocol": "wireguard", "tag": "wg",
            "settings": {
                "secretKey": key_b64(8),
                "address": ["10.0.0.2/32"],
                "peers": [{
                    "publicKey": key_b64(9),
                    "endpoint": "vpn.example.com:51820",
                    "allowedIPs": ["0.0.0.0/0", "::/0"],
                    "keepAlive": 15
                }],
                "mtu": 1420,
                "reserved": [9, 8, 7]
            }
        }),
        listen,
    )
    .unwrap();
    assert_eq!(config.mtu, 1420);
    assert_eq!(config.peers[0].reserved, [9, 8, 7]);

    // Unknown field and missing local address fail loudly.
    assert!(
        WireGuardClientConfig::from_json(&json!({"private_key": key_b64(1), "bogus": 1}), listen)
            .is_err()
    );
    assert!(
        WireGuardClientConfig::from_json(
            &json!({
                "private_key": key_b64(1),
                "peers": [{"address": "1.2.3.4", "public_key": key_b64(2)}]
            }),
            listen
        )
        .is_err()
    );
}

#[test]
fn replay_window_rejects_duplicates_and_old() {
    let mut window = ReplayWindow::new();
    assert!(window.check_and_mark(0));
    assert!(!window.check_and_mark(0));
    assert!(window.check_and_mark(10));
    assert!(window.check_and_mark(5));
    assert!(!window.check_and_mark(5));
    assert!(window.check_and_mark(3000));
    assert!(!window.check_and_mark(10));
    assert!(window.check_and_mark(2999));
}

/// Minimal WireGuard responder for handshake/transport verification
/// (mirrors the spec's responder side independently of the client
/// code paths above).
struct Responder {
    static_secret: StaticSecret,
    session: Option<Session>,
    peer_static_public: Option<[u8; 32]>,
}

impl Responder {
    fn handle_initiation(
        &mut self,
        msg: &[u8],
        preshared: Option<[u8; 32]>,
        local_index: u32,
    ) -> Result<Vec<u8>> {
        ensure!(msg.len() == INITIATION_LEN);
        let static_public = PublicKey::from(&self.static_secret);
        let mac1_key = hash2(LABEL_MAC1, static_public.as_bytes());
        ensure!(mac(&mac1_key, &msg[..116]) == msg[116..132], "mac1");
        let remote_index = u32::from_le_bytes(msg[4..8].try_into().unwrap());
        let (mut chaining_key, mut hash_value) =
            initial_chaining_and_hash(static_public.as_bytes());
        let ephemeral_public_bytes: [u8; 32] = msg[8..40].try_into().unwrap();
        let ephemeral_public = PublicKey::from(ephemeral_public_bytes);
        hash_value = hash2(&hash_value, &ephemeral_public_bytes);
        let shared = self.static_secret.diffie_hellman(&ephemeral_public);
        let outputs = kdf(&chaining_key, shared.as_bytes(), 2);
        chaining_key = outputs[0];
        let peer_static = aead_open(&outputs[1], 0, &msg[40..88], &hash_value)?;
        hash_value = hash2(&hash_value, &msg[40..88]);
        let peer_static_bytes: [u8; 32] = peer_static.try_into().unwrap();
        self.peer_static_public = Some(peer_static_bytes);
        let peer_static_public = PublicKey::from(peer_static_bytes);
        let shared = self.static_secret.diffie_hellman(&peer_static_public);
        let outputs = kdf(&chaining_key, shared.as_bytes(), 2);
        chaining_key = outputs[0];
        let _timestamp = aead_open(&outputs[1], 0, &msg[88..116], &hash_value)?;
        hash_value = hash2(&hash_value, &msg[88..116]);

        let ephemeral_secret = StaticSecret::from(random_bytes::<32>());
        let ephemeral_public2 = PublicKey::from(&ephemeral_secret);
        hash_value = hash2(&hash_value, ephemeral_public2.as_bytes());
        let shared = ephemeral_secret.diffie_hellman(&ephemeral_public);
        chaining_key = kdf(&chaining_key, shared.as_bytes(), 1)[0];
        let shared = ephemeral_secret.diffie_hellman(&peer_static_public);
        chaining_key = kdf(&chaining_key, shared.as_bytes(), 1)[0];
        let outputs = kdf(&chaining_key, &preshared.unwrap_or([0u8; 32]), 3);
        chaining_key = outputs[0];
        hash_value = hash2(&hash_value, &outputs[1]);
        let encrypted_empty = aead_seal(&outputs[2], 0, &[], &hash_value);

        let keys = kdf(&chaining_key, &[], 2);
        self.session = Some(Session {
            // Responder swaps sending/receiving.
            sending_key: keys[1],
            receiving_key: keys[0],
            remote_index,
            local_index,
            created: Instant::now(),
            send_counter: std::sync::atomic::AtomicU64::new(0),
            replay: StdMutex::new(ReplayWindow::new()),
            last_received: StdMutex::new(Instant::now()),
        });

        let mut response = vec![0u8; RESPONSE_LEN];
        response[0] = MSG_RESPONSE as u8;
        response[4..8].copy_from_slice(&local_index.to_le_bytes());
        response[8..12].copy_from_slice(&remote_index.to_le_bytes());
        response[12..44].copy_from_slice(ephemeral_public2.as_bytes());
        response[44..60].copy_from_slice(&encrypted_empty);
        let mac1_key = hash2(LABEL_MAC1, &peer_static_bytes);
        let mac1 = mac(&mac1_key, &response[..60]);
        response[60..76].copy_from_slice(&mac1);
        Ok(response)
    }
}

#[test]
fn handshake_and_transport_round_trip() {
    let client_secret = StaticSecret::from([11u8; 32]);
    let server_secret = StaticSecret::from([22u8; 32]);
    let server_public = PublicKey::from(&server_secret);
    let peer = WireGuardPeer {
        public_key: *server_public.as_bytes(),
        preshared_key: Some([33u8; 32]),
        endpoint_host: "127.0.0.1".into(),
        endpoint_port: 51820,
        allowed_ips: vec![IpCidr::parse("0.0.0.0/0").unwrap()],
        persistent_keepalive: None,
        reserved: [1, 2, 3],
    };
    let (initiation, pending) = create_initiation(&client_secret, &peer, 42, None);
    assert_eq!(&initiation[1..4], &[1, 2, 3]);
    let mut responder = Responder {
        static_secret: server_secret,
        session: None,
        peer_static_public: None,
    };
    let response = responder
        .handle_initiation(&initiation, peer.preshared_key, 77)
        .unwrap();
    let client_session = consume_response(&client_secret, &peer, &pending, &response).unwrap();
    let server_session = responder.session.unwrap();
    assert_eq!(client_session.remote_index, 77);
    assert_eq!(server_session.remote_index, 42);
    // Client -> server transport.
    let ciphertext = aead_seal(&client_session.sending_key, 0, b"hello wireguard!!!", &[]);
    let plaintext = aead_open(&server_session.receiving_key, 0, &ciphertext, &[]).unwrap();
    assert_eq!(plaintext, b"hello wireguard!!!");
    // Server -> client transport.
    let ciphertext = aead_seal(&server_session.sending_key, 0, b"reply packet......", &[]);
    let plaintext = aead_open(&client_session.receiving_key, 0, &ciphertext, &[]).unwrap();
    assert_eq!(plaintext, b"reply packet......");
    // Wrong preshared key must fail the handshake.
    let (initiation, _pending) = create_initiation(&client_secret, &peer, 43, None);
    let mut responder2 = Responder {
        static_secret: StaticSecret::from([22u8; 32]),
        session: None,
        peer_static_public: None,
    };
    let response = responder2
        .handle_initiation(&initiation, Some([99u8; 32]), 78)
        .unwrap();
    assert!(consume_response(&client_secret, &peer, &_pending, &response).is_err());
}

#[test]
fn endpoint_cache_expires_for_dns_but_not_ip_literal() {
    let learned = Instant::now();
    assert!(endpoint_cache_fresh(learned, false, learned));
    assert!(endpoint_cache_fresh(
        learned,
        false,
        learned + ENDPOINT_DNS_TTL - Duration::from_secs(1)
    ));
    assert!(!endpoint_cache_fresh(
        learned,
        false,
        learned + ENDPOINT_DNS_TTL
    ));
    assert!(endpoint_cache_fresh(
        learned,
        true,
        learned + Duration::from_secs(86400)
    ));
}

#[test]
fn audit20_explicit_empty_allowed_ips_rejected_both_spellings() {
    let listen: SocketAddr = "127.0.0.1:1080".parse().unwrap();
    for key in ["allowed_ips", "allowedIPs"] {
        let mut peer = json!({
            "public_key": key_b64(2),
            "endpoint": "162.159.195.1:2408"
        });
        peer[key] = json!([]);
        let result = WireGuardClientConfig::from_json(
            &json!({
                "settings": {
                    "secret_key": key_b64(1),
                    "local_address": ["172.16.0.2/32"],
                    "peers": [peer]
                }
            }),
            listen,
        );
        assert!(result.is_err(), "{key}: [] must not become full tunnel");
    }
    // Placeholder reserved inherits the top-level value.
    let config = WireGuardClientConfig::from_json(
        &json!({
            "settings": {
                "secret_key": key_b64(1),
                "local_address": ["172.16.0.2/32"],
                "reserved": [7, 8, 9],
                "peers": [{
                    "public_key": key_b64(2),
                    "endpoint": "162.159.195.1:2408",
                    "allowed_ips": ["0.0.0.0/0"],
                    "reserved": []
                }]
            }
        }),
        listen,
    )
    .unwrap();
    assert_eq!(config.peers[0].reserved, [7, 8, 9]);
}

#[test]
fn audit21_placeholder_container_allowed_ips_rejected() {
    let listen: SocketAddr = "127.0.0.1:1080".parse().unwrap();
    for key in ["allowed_ips", "allowedIPs"] {
        for placeholder in [json!([null]), json!([""]), json!({"a": null})] {
            let mut peer = json!({
                "public_key": key_b64(2),
                "endpoint": "162.159.195.1:2408"
            });
            peer[key] = placeholder.clone();
            let result = WireGuardClientConfig::from_json(
                &json!({
                    "settings": {
                        "secret_key": key_b64(1),
                        "local_address": ["172.16.0.2/32"],
                        "peers": [peer]
                    }
                }),
                listen,
            );
            assert!(
                result.is_err(),
                "{key}: {placeholder} must not become full tunnel"
            );
        }
    }
    // Placeholder twin beside a real value is fine.
    let config = WireGuardClientConfig::from_json(
        &json!({
            "settings": {
                "secret_key": key_b64(1),
                "local_address": ["172.16.0.2/32"],
                "peers": [{
                    "public_key": key_b64(2),
                    "endpoint": "162.159.195.1:2408",
                    "allowed_ips": [null],
                    "allowedIPs": ["10.0.0.0/8"]
                }]
            }
        }),
        listen,
    )
    .unwrap();
    assert_eq!(config.peers[0].allowed_ips.len(), 1);
}
