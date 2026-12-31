use super::*;

#[test]
fn encrypts_and_decrypts_tls13_application_record() -> Result<()> {
    let suite = CipherSuite::from_id(0x1301)?;
    let secret = vec![0x11; 32];
    let mut writer = RecordCipher::new(suite, &secret)?;
    let mut reader = RecordCipher::new(suite, &secret)?;
    let record = writer.encrypt_record(TLS_CONTENT_TYPE_APPLICATION_DATA, b"hello")?;
    let mut payload = record[TLS_RECORD_HEADER_LEN..].to_vec();
    let content_type = reader.decrypt_record_in_place(record[0], &mut payload)?;
    assert_eq!(content_type, TLS_CONTENT_TYPE_APPLICATION_DATA);
    assert_eq!(payload, b"hello");
    Ok(())
}

#[test]
fn tls13_key_schedule_uses_hash_len_zero_secret_for_empty_input() {
    let schedule = Tls13KeySchedule::new(HashKind::Sha256);
    assert_eq!(
        schedule.current_secret,
        HashKind::Sha256.hkdf_extract(None, &vec![0u8; HashKind::Sha256.output_len()])
    );
    assert_ne!(
        schedule.current_secret,
        HashKind::Sha256.hkdf_extract(None, &[])
    );
}

#[test]
fn control_queue_coalesces_key_updates_and_keeps_close_notify() {
    let control = ControlQueue::default();
    // A KeyUpdate flood merges into one pending rekey.
    for _ in 0..1000 {
        try_send_control(&control, OutboundControl::KeyUpdate);
    }
    // A KeyUpdateRequest behind a plain KeyUpdate must not be
    // swallowed (audit9 L-01): it upgrades the pending rekey.
    try_send_control(&control, OutboundControl::KeyUpdateRequest);
    try_send_control(&control, OutboundControl::KeyUpdate);
    try_send_control(&control, OutboundControl::CloseNotify);
    assert_eq!(control.take(), (Some(1), true));
    assert_eq!(control.take(), (None, false));
    // Once drained, a new KeyUpdate queues again.
    try_send_control(&control, OutboundControl::KeyUpdate);
    assert_eq!(control.take(), (Some(0), false));
}

fn test_offer() -> ClientHelloOffer {
    ClientHelloOffer {
        session_id: vec![0xaa; 32],
        cipher_suites: vec![0x1301, 0x1302, 0x1303],
        key_share_groups: vec![0x11ec, TLS_GROUP_X25519],
        alpn_protocols: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        extension_types: vec![0, 10, 16, 43, 51],
    }
}

fn server_hello(session_id: &[u8], cipher: u16, extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x42; 32]);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&cipher.to_be_bytes());
    body.push(0);
    let mut ext = Vec::new();
    for (kind, data) in extensions {
        ext.extend_from_slice(&kind.to_be_bytes());
        ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ext.extend_from_slice(data);
    }
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut message = vec![2];
    message.extend_from_slice(&encode_u24(body.len()).unwrap());
    message.extend_from_slice(&body);
    message
}

fn key_share_ext(group: u16) -> Vec<u8> {
    let mut data = group.to_be_bytes().to_vec();
    data.extend_from_slice(&32u16.to_be_bytes());
    data.extend_from_slice(&[0x07; 32]);
    data
}

#[test]
fn server_hello_validated_against_offer() {
    let offer = test_offer();
    let good = server_hello(
        &offer.session_id,
        0x1301,
        &[
            (43, vec![0x03, 0x04]),
            (51, key_share_ext(TLS_GROUP_X25519)),
        ],
    );
    assert!(parse_server_hello(&good, &offer).is_ok());

    // Session-id echo mismatch.
    let bad = server_hello(
        &[0xbb; 32],
        0x1301,
        &[
            (43, vec![0x03, 0x04]),
            (51, key_share_ext(TLS_GROUP_X25519)),
        ],
    );
    assert!(parse_server_hello(&bad, &offer).is_err());

    // Cipher not offered.
    let bad = server_hello(
        &offer.session_id,
        0x1304,
        &[
            (43, vec![0x03, 0x04]),
            (51, key_share_ext(TLS_GROUP_X25519)),
        ],
    );
    assert!(parse_server_hello(&bad, &offer).is_err());

    // Duplicate extension (second key_share must not win).
    let bad = server_hello(
        &offer.session_id,
        0x1301,
        &[
            (43, vec![0x03, 0x04]),
            (51, key_share_ext(TLS_GROUP_X25519)),
            (51, key_share_ext(TLS_GROUP_X25519)),
        ],
    );
    assert!(parse_server_hello(&bad, &offer).is_err());

    // Unoffered key_share group.
    let bad = server_hello(
        &offer.session_id,
        0x1301,
        &[(43, vec![0x03, 0x04]), (51, key_share_ext(0x001d + 1))],
    );
    assert!(parse_server_hello(&bad, &offer).is_err());

    // Unexpected extension type.
    let bad = server_hello(
        &offer.session_id,
        0x1301,
        &[
            (43, vec![0x03, 0x04]),
            (51, key_share_ext(TLS_GROUP_X25519)),
            (41, vec![0, 0]),
        ],
    );
    assert!(parse_server_hello(&bad, &offer).is_err());
}

fn encrypted_extensions(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut ext = Vec::new();
    for (kind, data) in extensions {
        ext.extend_from_slice(&kind.to_be_bytes());
        ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ext.extend_from_slice(data);
    }
    let mut body = (ext.len() as u16).to_be_bytes().to_vec();
    body.extend_from_slice(&ext);
    let mut message = vec![TLS_HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS];
    message.extend_from_slice(&encode_u24(body.len()).unwrap());
    message.extend_from_slice(&body);
    message
}

fn alpn_ext(protocol: &[u8]) -> Vec<u8> {
    let mut data = ((protocol.len() + 1) as u16).to_be_bytes().to_vec();
    data.push(protocol.len() as u8);
    data.extend_from_slice(protocol);
    data
}

#[test]
fn encrypted_extensions_validated_against_offer() {
    let offer = test_offer();
    let good = encrypted_extensions(&[(16, alpn_ext(b"h2"))]);
    assert_eq!(
        parse_encrypted_extensions(&good, &offer).unwrap(),
        Some(b"h2".to_vec())
    );
    // No ALPN selected stays acceptable.
    let none = encrypted_extensions(&[]);
    assert_eq!(parse_encrypted_extensions(&none, &offer).unwrap(), None);
    // ALPN not offered.
    let bad = encrypted_extensions(&[(16, alpn_ext(b"h3"))]);
    assert!(parse_encrypted_extensions(&bad, &offer).is_err());
    // Duplicate extension.
    let bad = encrypted_extensions(&[(16, alpn_ext(b"h2")), (16, alpn_ext(b"http/1.1"))]);
    assert!(parse_encrypted_extensions(&bad, &offer).is_err());
    // Extension not offered in the ClientHello.
    let bad = encrypted_extensions(&[(57, vec![1, 2, 3])]);
    assert!(parse_encrypted_extensions(&bad, &offer).is_err());
}

#[test]
fn key_update_due_at_record_limit() {
    let suite = CipherSuite::from_id(0x1301).unwrap();
    let secret = vec![0x11; 32];
    let mut cipher = RecordCipher::new(suite, &secret).unwrap();
    assert!(!cipher.key_update_due(5));
    cipher.sequence = suite.record_limit() - 5;
    assert!(cipher.key_update_due(5));
    assert!(!cipher.key_update_due(4));
    // ChaCha limit is far higher.
    let chacha = CipherSuite::from_id(0x1303).unwrap();
    assert!(chacha.record_limit() > suite.record_limit());
}

#[tokio::test]
async fn active_key_update_rekeys_both_sides() -> Result<()> {
    // Writer sends KeyUpdate(request_update=1) at the limit;
    // reader decrypts it under the old key, updates, and then
    // decrypts application data under the new key.
    let suite = CipherSuite::from_id(0x1301)?;
    let secret = vec![0x22; 32];
    let mut writer = RecordCipher::new(suite, &secret)?;
    let mut reader = RecordCipher::new(suite, &secret)?;
    writer.sequence = suite.record_limit() - 1;
    reader.sequence = suite.record_limit() - 1;
    assert!(writer.key_update_due(1));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let client = TcpStream::connect(addr).await?;
    let (server, _) = listener.accept().await?;
    let (mut server_read, _server_write) = server.into_split();
    let (_client_read, mut client_write) = client.into_split();

    send_key_update(&mut client_write, &mut writer, 1).await?;
    assert_eq!(writer.sequence, 0, "writer rekeyed after KeyUpdate");

    let mut payload = Vec::new();
    let content_type = read_tls_record_into(&mut server_read, &mut payload)
        .await?
        .expect("KeyUpdate record");
    let inner = reader.decrypt_record_in_place(content_type, &mut payload)?;
    assert_eq!(inner, TLS_CONTENT_TYPE_HANDSHAKE);
    assert_eq!(payload[0], TLS_HANDSHAKE_TYPE_KEY_UPDATE);
    assert_eq!(payload[4], 1, "request_update=1");
    reader.update_key()?;

    let record = writer.encrypt_record(TLS_CONTENT_TYPE_APPLICATION_DATA, b"after-rekey")?;
    let mut payload = record[TLS_RECORD_HEADER_LEN..].to_vec();
    let inner = reader.decrypt_record_in_place(record[0], &mut payload)?;
    assert_eq!(inner, TLS_CONTENT_TYPE_APPLICATION_DATA);
    assert_eq!(payload, b"after-rekey");
    Ok(())
}

#[tokio::test]
async fn record_header_version_and_length_validated() {
    // Wrong legacy_record_version.
    let bad_version: &[u8] = &[23, 0x03, 0x01, 0, 0];
    let mut payload = Vec::new();
    assert!(
        read_tls_record_into(&mut &bad_version[..], &mut payload)
            .await
            .is_err()
    );
    // Oversized plaintext record claim.
    let oversized: &[u8] = &[22, 0x03, 0x03, 0x40, 0x01];
    assert!(
        read_tls_record_into(&mut &oversized[..], &mut payload)
            .await
            .is_err()
    );
    // Oversized ciphertext record claim (> 2^14 + 256).
    let oversized: &[u8] = &[23, 0x03, 0x03, 0x41, 0x01];
    assert!(
        read_tls_record_into(&mut &oversized[..], &mut payload)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn post_handshake_ccs_flood_is_capped() -> Result<()> {
    let suite = CipherSuite::from_id(0x1301)?;
    let secret = vec![0x33; 32];
    let cipher = RecordCipher::new(suite, &secret)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut client = TcpStream::connect(addr).await?;
    let (server, _) = listener.accept().await?;
    let (server_read, _server_write) = server.into_split();
    let (sink, _reader) = duplex(1024);
    let control_tx = Arc::new(ControlQueue::default());
    let (_permit_tx, permit_rx) = channel(1);
    let pump = tokio::spawn(pump_inbound(
        server_read,
        sink,
        cipher,
        control_tx,
        None,
        permit_rx,
    ));
    // Five CCS records: the fifth exceeds the cap of four.
    for _ in 0..5 {
        client.write_all(&[20, 0x03, 0x03, 0, 1, 1]).await?;
    }
    client.flush().await?;
    let result = tokio::time::timeout(std::time::Duration::from_secs(5), pump)
        .await
        .expect("pump must end on CCS flood")?;
    assert!(result.is_err(), "CCS flood must error, got {result:?}");
    Ok(())
}
