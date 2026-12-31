use super::*;

#[test]
fn parses_client_example() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.client.example.toml");
    assert!(matches!(
        load_config(&path).expect("client config"),
        FileConfig::Aerion(config) if config.clients.len() == 12 && config.servers.is_empty()
    ));
}

#[test]
fn parses_server_example() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.server.example.toml");
    assert!(matches!(
        load_config(&path).expect("server config"),
        FileConfig::Aerion(config) if config.clients.is_empty() && config.servers.len() == 9
    ));
}

#[test]
fn parses_mihomo_yaml() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.mihomo.example.yaml");
    assert!(matches!(
        load_config(&path).expect("mihomo config"),
        FileConfig::Mihomo(config) if config.proxies.len() == 13
    ));
}

#[test]
fn parses_xray_json() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.xray.example.json");
    assert!(matches!(
        load_config(&path).expect("xray config"),
        FileConfig::Xray(config) if config.outbounds.len() == 11
    ));
}

#[test]
fn parses_singbox_json() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.singbox.example.json");
    assert!(matches!(
        load_config(&path).expect("sing-box config"),
        FileConfig::SingBox(config) if config.outbounds.len() == 13
    ));
}

#[test]
fn detects_json_proxy_format_from_inbounds() -> Result<()> {
    let sing_box = load_jsonc_value(
        r#"{ "inbounds": [{ "type": "naive", "listen": "127.0.0.1", "listen_port": 443 }] }"#,
    )?;
    assert!(matches!(
        detect_json_proxy_format(&sing_box)?,
        JsonProxyFormat::SingBox
    ));

    let xray = load_jsonc_value(
        r#"{ "inbounds": [{ "protocol": "vless", "listen": "127.0.0.1", "port": 443 }] }"#,
    )?;
    assert!(matches!(
        detect_json_proxy_format(&xray)?,
        JsonProxyFormat::Xray
    ));
    Ok(())
}

#[test]
fn compat_examples_convert_all_profiles() -> Result<()> {
    let listen = "127.0.0.1:1080".parse()?;

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.mihomo.example.yaml");
    let FileConfig::Mihomo(config) = load_config(&path)? else {
        bail!("expected mihomo config")
    };
    for proxy in &config.proxies {
        proxy
            .to_client_config(listen)
            .with_context(|| format!("convert mihomo proxy {}", proxy.name()))?;
    }

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.xray.example.json");
    let FileConfig::Xray(config) = load_config(&path)? else {
        bail!("expected xray config")
    };
    for outbound in &config.outbounds {
        outbound
            .to_client_config(listen)
            .with_context(|| format!("convert xray outbound {}", outbound.name()))?;
    }

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.singbox.example.json");
    let FileConfig::SingBox(config) = load_config(&path)? else {
        bail!("expected sing-box config")
    };
    for outbound in &config.outbounds {
        outbound
            .to_client_config(listen)
            .with_context(|| format!("convert sing-box outbound {}", outbound.name()))?;
    }

    Ok(())
}

#[test]
fn strips_json_comments_without_touching_strings() -> Result<()> {
    let value = load_jsonc_value(r#"{ "url": "https://example.com/a//b", /* c */ "n": 1 }"#)?;
    assert_eq!(value["url"], "https://example.com/a//b");
    assert_eq!(value["n"], 1);
    Ok(())
}

#[test]
fn load_config_rejects_oversize_and_non_regular_files() {
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("big.toml");
    std::fs::write(&big, vec![b'#'; MAX_CONFIG_FILE_LEN + 1]).unwrap();
    let error = load_config(&big).unwrap_err();
    assert!(
        format!("{error:#}").contains("over the"),
        "config cap error: {error:#}"
    );
    // Directory path refused without opening (FIFO same check).
    assert!(load_config(dir.path()).is_err());
    assert!(load_mihomo_config(dir.path()).is_err());
}

#[test]
fn native_toml_rejects_unknown_fields() {
    // A typo'd security field must fail loudly instead of
    // silently disabling the feature it named.
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in [
        (
            "typo-ech.toml",
            "[[servers]]\nprotocol = \"vless\"\nlisten = \"127.0.0.1:443\"\npassword = \"x\"\nech_server_key = \"abc\"\n",
        ),
        (
            "typo-users.toml",
            "[[servers]]\nprotocol = \"anytls\"\nlisten = \"127.0.0.1:443\"\npassword = \"x\"\nuserz = [\"a\"]\n",
        ),
        (
            "typo-top.toml",
            "modee = \"server\"\n[server]\nprotocol = \"anytls\"\nlisten = \"127.0.0.1:443\"\npassword = \"x\"\n",
        ),
        (
            "typo-client.toml",
            "[[clients]]\nprotocol = \"anytls\"\nlisten = \"127.0.0.1:1080\"\nserver = \"example.com:443\"\npassword = \"x\"\ninsecur = true\n",
        ),
    ] {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        let error = load_config(&path).unwrap_err();
        assert!(
            format!("{error:#}").contains("unknown field"),
            "{name}: {error:#}"
        );
    }
}

#[test]
fn native_toml_parse_error_does_not_echo_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("broken.toml");
    std::fs::write(
        &path,
        "[[servers]]\nprotocol = \"anytls\"\nlisten = \"127.0.0.1:443\"\npassword = \"super-secret-value\n",
    )
    .unwrap();
    let error = load_config(&path).unwrap_err();
    assert!(
        !format!("{error:#}").contains("super-secret-value"),
        "parse error leaked the password line: {error:#}"
    );
}

#[test]
fn native_toml_rejects_absurd_numeric_fields() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("numeric.toml");
    std::fs::write(
        &path,
        "[[servers]]\nprotocol = \"anytls\"\nlisten = \"127.0.0.1:443\"\npassword = \"x\"\nheartbeat_interval_secs = 0\n",
    )
    .unwrap();
    assert!(load_config(&path).is_err());
    std::fs::write(
        &path,
        "[[servers]]\nprotocol = \"mieru\"\nlisten = \"127.0.0.1:443\"\npassword = \"x\"\nmtu = 100000000\n",
    )
    .unwrap();
    assert!(load_config(&path).is_err());
}

#[test]
fn jsonc_block_comment_does_not_splice_tokens_and_trailing_commas_parse() -> Result<()> {
    assert!(load_jsonc_value("{ \"a\": tru/**/e }").is_err());
    let value = load_jsonc_value("{ \"a\": [1, 2,], }")?;
    assert_eq!(value["a"][1], 2);
    Ok(())
}

#[test]
fn config_debug_redacts_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("debug.toml");
    std::fs::write(
        &path,
        "[[servers]]\nprotocol = \"anytls\"\nlisten = \"127.0.0.1:443\"\npassword = \"super-secret-value\"\nusers = [\"another-secret\"]\n",
    )
    .unwrap();
    let FileConfig::Aerion(config) = load_config(&path).unwrap() else {
        panic!("expected Aerion config");
    };
    let debug = format!("{:?}", config.servers[0]);
    assert!(!debug.contains("super-secret-value"), "{debug}");
    assert!(!debug.contains("another-secret"), "{debug}");
}

#[test]
fn audit18_duplicate_json_key_rejected() {
    let error = load_jsonc_value(r#"{"a": 1, "a": 2}"#).unwrap_err();
    assert!(error.to_string().contains("duplicate"), "{error}");
    // Escaped spelling of the same key also collides.
    assert!(load_jsonc_value("{\"a\": 1, \"\\u0061\": 2}").is_err());
    // Same key in sibling objects is fine; JSONC still works.
    assert!(load_jsonc_value(r#"{"a": {"x": 1}, "b": {"x": 2},}"#).is_ok());
}

#[test]
fn audit18_format_detect_ignores_placeholder() {
    let value: Value =
        serde_json::from_str(r#"{"outbounds": [{"type": null, "protocol": "vless"}]}"#).unwrap();
    assert!(matches!(
        detect_json_proxy_format(&value).unwrap(),
        JsonProxyFormat::Xray
    ));
}

#[test]
fn audit19_yaml_duplicate_and_merge_keys_rejected() {
    assert!(ensure_yaml_no_duplicate_keys("a: 1\na: 2\n").is_err());
    assert!(ensure_yaml_no_duplicate_keys("a: 1\nb:\n  a: 2\n").is_ok());
    // audit31 M31-C5: merge keys expand (explicit wins,
    // sequence order first-wins), scalar merge values and
    // explicit duplicates still fail loud.
    let value = parse_yaml_budgeted(
        "base: &b {x: 1, y: 2}\nfoo:\n  <<: *b\n  y: 3\nbar: {<<: [{x: 9}, {x: 8, z: 7}]}\n",
    )
    .unwrap();
    assert_eq!(value["foo"]["x"].as_i64(), Some(1));
    assert_eq!(value["foo"]["y"].as_i64(), Some(3));
    assert_eq!(value["bar"]["x"].as_i64(), Some(9));
    assert_eq!(value["bar"]["z"].as_i64(), Some(7));
    assert!(parse_yaml_budgeted("foo: {<<: 1}\n").is_err());
    // audit32 M7: nested merge (anchor-of-anchor) expands;
    // explicitly disabled mapping drops a garbage merge
    // value instead of rejecting the whole document.
    let nested = parse_yaml_budgeted("foo: {<<: {<<: {x: 1}, y: 2}, z: 3}\n").unwrap();
    assert_eq!(nested["foo"]["x"].as_i64(), Some(1));
    assert_eq!(nested["foo"]["y"].as_i64(), Some(2));
    assert_eq!(nested["foo"]["z"].as_i64(), Some(3));
    assert!(nested["foo"].get("<<").is_none());
    let disabled = parse_yaml_budgeted(
        "proxies:\n  - type: flux\n    channels:\n      - {enabled: false, <<: 5}\n      - {disabled: true, <<: [5]}\n",
    )
    .unwrap();
    assert_eq!(
        disabled["proxies"][0]["channels"][0]["enabled"].as_bool(),
        Some(false)
    );
    assert!(parse_yaml_budgeted("foo: {<<: [1]}\n").is_err());
    assert!(parse_yaml_budgeted("base: &b {x: 1}\nfoo: {<<: *b, x: 2, x: 3}\n").is_err());
    // Block scalar content / plain scalar ending in | not keys.
    assert!(ensure_yaml_no_duplicate_keys("key: | # comment\n  <<: text\nother: 1\n").is_ok());
    assert!(ensure_yaml_no_duplicate_keys("key: foo |\nnext: 1\n").is_ok());
    // Ordinary YAML syntax errors defer to the real parser.
    assert!(ensure_yaml_no_duplicate_keys("a: [1,\n").is_ok());
}

#[test]
fn audit21_cleaning_array_empty_and_free_form() {
    let mut value: Value = serde_json::json!({
        "proxies": [null, {"name": "a", "password": ""}],
        "tls": {},
        "headers": {"X-Empty": null, "X-Val": "v"},
        "cipher": "",
        "users": [null]
    });
    clean_json_placeholders(&mut value);
    assert_eq!(value["proxies"].as_array().unwrap().len(), 1);
    assert!(value["proxies"][0].get("password").is_none());
    assert!(
        value.get("tls").is_some(),
        "empty mapping kept (tls:{{}} enables TLS)"
    );
    assert!(
        value["headers"].get("X-Empty").is_some(),
        "free-form null kept"
    );
    assert!(value.get("cipher").is_none(), "empty string = absent");
    // audit22 L06: explicit users container survives so the
    // downstream layer fails loud instead of opening the inbound.
    assert_eq!(value["users"].as_array().unwrap().len(), 1);
}

#[test]
fn audit22_route_condition_and_free_form_survive_cleaning() {
    // M2: written-but-empty route condition must reach the guard.
    let mut value: Value = serde_json::json!({
        "route": {"rules": [
            {"domain": [], "outbound": "direct"},
            {"domain_suffix": [""], "outbound": "direct"},
            {"network": "", "outbound": "block"},
            {"outbound": "direct"}
        ]},
        "outbounds": [{}],
        "headers": {"enabled": "yes"}
    });
    clean_json_placeholders(&mut value);
    let rules = value["route"]["rules"].as_array().unwrap();
    assert!(rules[0].get("domain").is_some());
    assert_eq!(rules[1]["domain_suffix"].as_array().unwrap().len(), 1);
    assert!(rules[2].get("network").is_some());
    assert_eq!(rules[3].as_object().unwrap().len(), 1);
    assert_eq!(
        value["outbounds"].as_array().unwrap().len(),
        1,
        "{{}} entry kept"
    );
    // YAML free-form bool-name header keeps literal string.
    let mut yaml: serde_yaml::Value = serde_yaml::from_str(
        "headers: {enabled: 'yes', udp: 'on'}\nproxies: [{name: a, headers: {insecure: 'yes'}}]\n",
    )
    .unwrap();
    clean_yaml_placeholders(&mut yaml);
    assert_eq!(yaml["headers"]["enabled"].as_str(), Some("yes"));
    assert_eq!(
        yaml["proxies"][0]["headers"]["insecure"].as_str(),
        Some("yes")
    );
    // L09: duplicate pre-check itself is budgeted now.
    let mut text = String::from("base: &b\n");
    for i in 0..200 {
        text.push_str(&format!("  k{i}: v{i}\n"));
    }
    text.push_str("items:\n");
    for _ in 0..2000 {
        text.push_str("  - *b\n");
    }
    assert!(ensure_yaml_no_duplicate_keys(&text).is_err());
}

#[test]
fn audit21_yaml_alias_amplification_budgeted() {
    // Anchor a large subtree, alias it many times: expansion
    // must hit the node budget, not allocate unboundedly.
    let mut text = String::from("base: &b\n");
    for i in 0..200 {
        text.push_str(&format!("  k{i}: v{i}\n"));
    }
    text.push_str("items:\n");
    for _ in 0..2000 {
        text.push_str("  - *b\n");
    }
    assert!(parse_yaml_budgeted(&text).is_err());
    assert!(parse_yaml_budgeted("a: 1\nb: [x, y]\n").is_ok());
}

#[test]
fn audit23_catchall_shapes_survive_cleaning() {
    // M2: action-only, logical sub-rule, inline rule-set
    // sub-rule, balancerTag-only and rule_set placeholders
    // must reach the catch-all guard, not be cleaned away.
    let mut value: Value = serde_json::json!({
        "route": {"rules": [
            {"domain": [], "action": "reject"},
            {"type": "logical", "mode": "and", "outbound": "direct",
             "rules": [{"domain": []}]},
            {"outbound": "direct",
             "rules": [{"domain_suffix": [""]}]},
            {"domain": [], "balancerTag": "bal"},
            {"rule_set": [], "outbound": "direct"},
            {"rule_set": [""], "outbound": "direct"},
            {"outbound": "direct"}
        ]}
    });
    clean_json_placeholders(&mut value);
    let rules = value["route"]["rules"].as_array().unwrap();
    assert!(rules[0].get("domain").is_some(), "action-only");
    assert!(rules[1]["rules"][0].get("domain").is_some(), "logical sub");
    assert!(
        rules[2]["rules"][0].get("domain_suffix").is_some(),
        "inline sub"
    );
    assert!(rules[3].get("domain").is_some(), "balancerTag-only");
    assert!(rules[4].get("rule_set").is_some(), "rule_set []");
    assert!(rules[5].get("rule_set").is_some(), "rule_set [\"\"]");
    assert_eq!(rules[6].as_object().unwrap().len(), 1, "true unconditional");
}

#[test]
fn audit23_long_duplicate_key_literal_vs_escape() {
    // L07: >256-char key, literal vs \u spelling must collide.
    let key = "k".repeat(300);
    let escaped = format!("\\u{:04x}{}", 'k' as u32, "k".repeat(299));
    let text = format!("{{\"{key}\":1,\"{escaped}\":2}}");
    assert!(find_duplicate_json_key(&text).is_some());
    assert!(load_jsonc_value(&text).is_err());
}
