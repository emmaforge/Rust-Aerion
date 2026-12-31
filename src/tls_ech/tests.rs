use super::*;

#[test]
fn parses_xray_ech_key_record() -> Result<()> {
    let private_key = vec![0x11; 32];
    let config = vec![0x22; 48];
    let mut raw = Vec::new();
    raw.extend_from_slice(&(private_key.len() as u16).to_be_bytes());
    raw.extend_from_slice(&private_key);
    raw.extend_from_slice(&(config.len() as u16).to_be_bytes());
    raw.extend_from_slice(&config);
    let entries = parse_xray_ech_keys(&raw)?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].private_key, private_key);
    assert_eq!(entries[0].config, config);
    Ok(())
}

#[test]
fn rejects_empty_ech_keys() {
    assert!(parse_xray_ech_keys(&[]).is_err());
}

#[test]
fn rejects_truncated_ech_private_key_without_panicking() {
    let error = parse_xray_ech_keys(&[0xff, 0xff, 0, 0]).unwrap_err();
    assert!(error.to_string().contains("truncated ECH server key"));
}

#[test]
fn ensure_server_ech_available_without_config() -> Result<()> {
    ensure_server_ech_available(&None)?;
    ensure_server_ech_available(&Some(TlsEchServerKeys::default()))?;
    Ok(())
}

#[test]
fn decode_inline_base64_ech_keys() -> Result<()> {
    let private_key = vec![0x11; 32];
    let config = vec![0x22; 48];
    let mut raw = Vec::new();
    raw.extend_from_slice(&(private_key.len() as u16).to_be_bytes());
    raw.extend_from_slice(&private_key);
    raw.extend_from_slice(&(config.len() as u16).to_be_bytes());
    raw.extend_from_slice(&config);
    let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
    let decoded = decode_ech_keys_text(&encoded)?;
    assert_eq!(decoded, raw);
    Ok(())
}

#[cfg(feature = "server-ech")]
#[test]
fn ensure_server_ech_available_loads_inline_keys() -> Result<()> {
    let private_key = vec![0x11; 32];
    let config = vec![0x22; 48];
    let mut raw = Vec::new();
    raw.extend_from_slice(&(private_key.len() as u16).to_be_bytes());
    raw.extend_from_slice(&private_key);
    raw.extend_from_slice(&(config.len() as u16).to_be_bytes());
    raw.extend_from_slice(&config);
    let inline = base64::engine::general_purpose::STANDARD.encode(&raw);
    let ech = Some(tls_ech_from_inline(inline));
    ensure_server_ech_available(&ech)?;
    Ok(())
}

#[test]
fn load_entries_rejects_oversize_and_non_regular_key_files() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let big = temp.path().join("ech.keys");
    std::fs::write(&big, vec![0u8; MAX_ECH_KEYS_LEN + 1])?;
    assert!(tls_ech_from_path(&big).load_entries().is_err());
    // Directory path: refused by the regular-file check (a FIFO
    // takes the same path and cannot hang startup).
    assert!(tls_ech_from_path(temp.path()).load_entries().is_err());
    // A valid record still loads from disk.
    let mut raw = Vec::new();
    raw.extend_from_slice(&32u16.to_be_bytes());
    raw.extend_from_slice(&[0x11; 32]);
    raw.extend_from_slice(&48u16.to_be_bytes());
    raw.extend_from_slice(&[0x22; 48]);
    let ok = temp.path().join("ok.keys");
    std::fs::write(&ok, &raw)?;
    assert_eq!(tls_ech_from_path(&ok).load_entries()?.len(), 1);
    Ok(())
}

#[test]
fn rejects_zero_length_key_or_config_entries() {
    // key_len=0, config_len=1
    assert!(parse_xray_ech_keys(&[0, 0, 0, 1, 0x22]).is_err());
    // key_len=1, config_len=0
    assert!(parse_xray_ech_keys(&[0, 1, 0x11, 0, 0]).is_err());
}

#[test]
fn singbox_ech_value_rejects_non_bool_enabled_and_non_string_keys() {
    let value = serde_json::json!({"enabled": "false", "key": "abc"});
    assert!(tls_ech_from_singbox_value(&value).is_err());
    let value = serde_json::json!({"enabled": true, "key": ["abc", 42]});
    assert!(tls_ech_from_singbox_value(&value).is_err());
    let value = serde_json::json!({"enabled": true, "key": "abc", "key_path": "k.pem"});
    assert!(tls_ech_from_singbox_value(&value).is_err());
    let value = serde_json::json!({"enabled": false, "key": "abc"});
    assert!(tls_ech_from_singbox_value(&value).unwrap().is_none());
}

#[test]
fn compat_reference_treats_short_bare_word_as_path() {
    let keys = tls_ech_from_compat_reference("keys");
    assert_eq!(keys.path.as_deref(), Some(std::path::Path::new("keys")));
    assert!(keys.inline.is_none());
}

#[test]
fn ech_debug_redacts_private_key_material() {
    let entry = EchServerKeyEntry {
        private_key: b"super-secret".to_vec(),
        config: vec![1, 2, 3],
    };
    assert!(!format!("{entry:?}").contains("super-secret"));
    let keys = tls_ech_from_inline("super-secret-inline");
    assert!(!format!("{keys:?}").contains("super-secret-inline"));
}

#[cfg(feature = "server-ech")]
#[test]
fn boring_acceptor_installs_full_certificate_chain() -> Result<()> {
    // Leaf + intermediate inline: previously each inline cert
    // overwrote the previous one and only one survived.
    let leaf = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let intermediate = rcgen::generate_simple_self_signed(vec!["intermediate".to_string()])?;
    let ech = tls_ech_from_inline("unused-in-this-test");
    let acceptor = boring_backend::build_boring_acceptor(
        None,
        None,
        &[leaf.cert.pem(), intermediate.cert.pem()],
        Some(&leaf.signing_key.serialize_pem()),
        "test",
        &[],
        &None,
    )?;
    drop(acceptor);
    drop(ech);
    // Path + inline together is refused, as on the rustls path.
    assert!(
        boring_backend::build_boring_acceptor(
            Some(std::path::Path::new("cert.pem")),
            None,
            &[leaf.cert.pem()],
            Some(&leaf.signing_key.serialize_pem()),
            "test",
            &[],
            &None,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn ech_config_kem_parses_x25519_and_rejects_garbage() {
    // version fe0d, length, config_id 0, kem 0020, pk_len 32.
    let mut config = vec![0xfe, 0x0d, 0, 58, 0, 0x00, 0x20, 0, 32];
    config.extend_from_slice(&[7u8; 32]);
    assert_eq!(ech_config_kem(&config).unwrap(), (0x0020, 32));
    config[6] = 0x10;
    assert_eq!(ech_config_kem(&config).unwrap().0, 0x0010);
    assert!(ech_config_kem(&[0xfe, 0x0d]).is_err());
    let mut bad_version = config.clone();
    bad_version[0] = 0x00;
    assert!(ech_config_kem(&bad_version).is_err());
    // Public key length overrunning the config is rejected.
    let truncated = &config[..20];
    assert!(ech_config_kem(truncated).is_err());
}
