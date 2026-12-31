//! Tests for the singbox configuration-compatibility module.

use std::fs;

use super::*;
use crate::protocol::ProxyTarget;

#[test]
fn parses_singbox_inbound_string_ports() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    { "type": "mixed", "listen": "127.0.0.1", "listen_port": "7890" }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    assert_eq!(config.inbounds[0].listen_port, Some(7890));
    assert_eq!(
        config.local_socks_listen()?,
        Some("127.0.0.1:7890".parse()?)
    );
    Ok(())
}

#[test]
fn local_socks_without_listen_defaults_loopback() -> Result<()> {
    // R1: no listen -> 127.0.0.1; explicit 0.0.0.0 unchanged.
    let config: SingBoxConfig =
        serde_json::from_str(r#"{"inbounds":[{"type":"socks","listen_port":7890}]}"#)?;
    assert_eq!(
        config.local_socks_listen()?,
        Some("127.0.0.1:7890".parse()?)
    );
    let config: SingBoxConfig = serde_json::from_str(
        r#"{"inbounds":[{"type":"mixed","listen":"0.0.0.0","listen_port":7890}]}"#,
    )?;
    assert_eq!(config.local_socks_listen()?, Some("0.0.0.0:7890".parse()?));
    Ok(())
}

#[test]
fn rejects_singbox_unsupported_local_socks_inbound_fields() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "mixed",
      "listen": "127.0.0.1",
      "listen_port": 7890,
      "sniff": true
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .local_socks_listen()
        .expect_err("local mixed inbound sniffing must not be ignored");
    assert!(error.to_string().contains("sniff"));

    let json = r#"
{
  "inbounds": [
    {
      "type": "http",
      "tag": "http-in",
      "listen": "127.0.0.1",
      "listen_port": 8080
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .local_socks_listen()
        .expect_err("local HTTP inbound must not be ignored");
    assert!(error.to_string().contains("local SOCKS/mixed/TUN listener"));
    assert!(error.to_string().contains("http"));
    Ok(())
}

#[test]
fn rejects_singbox_unsupported_top_level_options() -> Result<()> {
    let json = r#"
{
  "log": { "level": "debug" },
  "outbounds": [
    { "type": "direct", "tag": "direct" }
  ],
  "route": {
    "rules": [
      { "domain_suffix": "example.com", "outbound": "direct" }
    ]
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("unsupported sing-box top-level options must not be ignored");
    assert!(error.to_string().contains("sing-box config"));
    assert!(error.to_string().contains("log"));
    Ok(())
}

#[test]
fn compiles_singbox_route_rules() -> Result<()> {
    let json = r#"
{
  "route": {
    "rules": [
      { "domain_suffix": ["example.com"], "outbound": "direct" },
      { "domain_keyword": "video", "outbound": "proxy-a" },
      { "ip_cidr": ["10.0.0.0/8"], "port": [53], "network": "udp", "outbound": "direct" }
    ],
    "final": "proxy-b"
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let routes = config.route_table()?;
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("api.example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Direct
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("video.test".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Proxy("proxy-a".to_string())
    );
    assert_eq!(
        routes.decide(&ProxyTarget::Ip("10.1.2.3:53".parse()?), RouteNetwork::Udp),
        RouteDecision::Direct
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("unmatched.test".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Proxy("proxy-b".to_string())
    );
    Ok(())
}

#[test]
fn singbox_route_default_uses_first_outbound() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    { "type": "vless", "tag": "proxy-a" }
  ],
  "route": {
    "rules": [
      { "domain_suffix": ["example.com"], "outbound": "direct" }
    ]
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let routes = config.route_table()?;
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("api.example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Direct
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("unmatched.test".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Proxy("proxy-a".to_string())
    );

    let json = r#"
{
  "outbounds": [
    { "type": "vless" }
  ],
  "route": {
    "rules": []
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("tagless default proxy outbound cannot be spawned");
    assert!(error.to_string().contains("requires a tag"));
    Ok(())
}

#[test]
fn rejects_singbox_route_top_level_runtime_options() -> Result<()> {
    let json = r#"
{
  "route": {
    "auto_detect_interface": true,
    "rules": []
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("platform interface detection must not be ignored");
    assert!(error.to_string().contains("auto_detect_interface"));

    let json = r#"
{
  "route": {
    "default_domain_resolver": "local",
    "rules": []
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("default resolver must not be ignored");
    assert!(error.to_string().contains("default_domain_resolver"));

    let json = r#"
{
  "route": {
    "dhcp_lease_files": ["/var/lib/misc/dnsmasq.leases"],
    "rules": []
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("DHCP lease lookup must not be ignored");
    assert!(error.to_string().contains("dhcp_lease_files"));

    let json = r#"
{
  "route": {
    "default_http_client": "rule-set-fetcher",
    "rules": []
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("remote rule-set HTTP client must not be ignored");
    assert!(error.to_string().contains("default_http_client"));

    let json = r#"
{
  "route": {
    "unknown_route_option": true,
    "rules": []
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("unknown route options must not be ignored");
    assert!(error.to_string().contains("unsupported fields"));
    Ok(())
}

#[test]
fn rejects_singbox_icmp_route_network() -> Result<()> {
    let json = r#"
{
  "route": {
    "rules": [
      { "network": "icmp", "outbound": "direct" }
    ]
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("ICMP route rules require ICMP routing support");
    assert!(error.to_string().contains("network icmp"));
    Ok(())
}

#[test]
fn compiles_singbox_route_actions() -> Result<()> {
    let json = r#"
{
  "route": {
    "rules": [
      { "domain_suffix": ["example.com"], "action": "route", "outbound": "direct" },
      { "domain_suffix": ["blocked.test"], "action": "reject" }
    ],
    "final": "proxy-b"
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let routes = config.route_table()?;
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("api.example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Direct
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("www.blocked.test".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Block
    );
    Ok(())
}

#[test]
fn compiles_singbox_logical_or_route_rules() -> Result<()> {
    let json = r#"
{
  "route": {
    "rules": [
      {
        "type": "logical",
        "mode": "or",
        "action": "route",
        "outbound": "direct",
        "rules": [
          { "domain_suffix": ["example.com"] },
          { "ip_cidr": ["10.0.0.0/8"] }
        ]
      }
    ],
    "final": "proxy-b"
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let routes = config.route_table()?;
    assert_eq!(routes.rules.len(), 2);
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("api.example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Direct
    );
    assert_eq!(
        routes.decide(&ProxyTarget::Ip("10.1.2.3:443".parse()?), RouteNetwork::Tcp),
        RouteDecision::Direct
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("unmatched.test".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Proxy("proxy-b".to_string())
    );
    Ok(())
}

#[test]
fn compiles_singbox_logical_and_route_rules() -> Result<()> {
    let json = r#"
{
  "route": {
    "rules": [
      {
        "type": "logical",
        "mode": "and",
        "outbound": "direct",
        "rules": [
          { "domain_suffix": ["example.com"] },
          { "port": [443] },
          { "network": "tcp" }
        ]
      }
    ],
    "final": "proxy-b"
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let routes = config.route_table()?;
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("api.example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Direct
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("api.example.com".to_string(), 80),
            RouteNetwork::Tcp
        ),
        RouteDecision::Proxy("proxy-b".to_string())
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("api.example.com".to_string(), 443),
            RouteNetwork::Udp
        ),
        RouteDecision::Proxy("proxy-b".to_string())
    );
    Ok(())
}

#[test]
fn compiles_singbox_inline_route_rule_set() -> Result<()> {
    let json = r#"
{
  "route": {
    "rule_set": [
      {
        "type": "inline",
        "tag": "static-set",
        "rules": [
          { "domain_suffix": ["example.com"] },
          {
            "type": "logical",
            "mode": "or",
            "rules": [
              { "ip_cidr": ["10.0.0.0/8"] },
              { "domain_keyword": "video" }
            ]
          }
        ]
      }
    ],
    "rules": [
      { "rule_set": ["static-set"], "action": "route", "outbound": "direct" }
    ],
    "final": "proxy-b"
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let routes = config.route_table()?;
    assert_eq!(routes.rules.len(), 3);
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("api.example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Direct
    );
    assert_eq!(
        routes.decide(&ProxyTarget::Ip("10.1.2.3:443".parse()?), RouteNetwork::Tcp),
        RouteDecision::Direct
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("video.test".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Direct
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("unmatched.test".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Proxy("proxy-b".to_string())
    );
    Ok(())
}

#[test]
fn rejects_singbox_geo_route_rules_without_data() -> Result<()> {
    let json = r#"
{
  "route": {
    "rules": [
      { "geosite": ["category-ads-all"], "outbound": "block" }
    ]
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("geosite needs explicit route-set data");
    assert!(error.to_string().contains("geosite rule-set data"));

    let json = r#"
{
  "route": {
    "rules": [
      { "geoip": ["cn"], "outbound": "direct" }
    ]
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("geoip needs explicit route-set data");
    assert!(error.to_string().contains("geoip rule-set data"));
    Ok(())
}

#[test]
fn rejects_singbox_metadata_route_matchers() -> Result<()> {
    let json = r#"
{
  "route": {
    "final": "direct",
    "rules": [
      { "source_ip_cidr": ["10.0.0.0/8"], "outbound": "direct" }
    ]
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let routes = config.route_table()?;
    assert_eq!(routes.rules[0].source_cidrs.len(), 1);

    let json = r#"
{
  "route": {
    "final": "direct",
    "rules": [
      { "process_name": ["curl"], "outbound": "direct" }
    ]
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("process route matcher requires metadata");
    assert!(error.to_string().contains("process metadata"));

    let json = r#"
{
  "route": {
    "final": "direct",
    "rules": [
      { "inbound": ["mixed-in"], "outbound": "direct" }
    ]
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("inbound route matcher requires metadata");
    assert!(error.to_string().contains("inbound tag metadata"));
    Ok(())
}

#[test]
fn compiles_singbox_local_source_route_rule_set() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::write(
        dir.path().join("geo.json"),
        r#"
{
  "version": 3,
  "rules": [
    { "domain_suffix": ["example.com"] },
    {
      "type": "logical",
      "mode": "or",
      "rules": [
        { "ip_cidr": ["10.0.0.0/8"] },
        { "domain_keyword": "video" }
      ]
    }
  ]
}
"#,
    )?;
    let json = r#"
{
  "route": {
    "rule_set": [
      {
        "type": "local",
        "tag": "geo",
        "format": "source",
        "path": "geo.json"
      }
    ],
    "rules": [
      { "rule_set": ["geo"], "action": "route", "outbound": "direct" }
    ],
    "final": "proxy-b"
  }
}
"#;
    let mut config: SingBoxConfig = serde_json::from_str(json)?;
    config.source_dir = Some(dir.path().to_path_buf());
    let routes = config.route_table()?;
    assert_eq!(routes.rules.len(), 3);
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("api.example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Direct
    );
    assert_eq!(
        routes.decide(&ProxyTarget::Ip("10.1.2.3:443".parse()?), RouteNetwork::Tcp),
        RouteDecision::Direct
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("video.test".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Direct
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("unmatched.test".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Proxy("proxy-b".to_string())
    );
    Ok(())
}

#[test]
fn compiles_singbox_binary_route_rule_set() -> Result<()> {
    let dir = tempfile::tempdir()?;
    fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/srs/testdata/geosite-category-ads-all.srs"
        ),
        dir.path().join("geo.srs"),
    )?;
    let json = r#"
{
  "route": {
    "rule_set": [
      { "type": "local", "tag": "geo", "path": "geo.srs" }
    ],
    "rules": [
      { "rule_set": ["geo"], "outbound": "block" },
      { "protocol": ["bittorrent"], "source_port": [1000], "invert": false, "outbound": "block" },
      { "domain_suffix": ["example.com"], "invert": true, "outbound": "direct" }
    ],
    "final": "proxy-b"
  }
}
"#;
    let mut config: SingBoxConfig = serde_json::from_str(json)?;
    config.source_dir = Some(dir.path().to_path_buf());
    let routes = config.route_table()?;
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("www.pangle.cn".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Block
    );
    assert_eq!(routes.rules[1].protocols, vec!["bittorrent".to_string()]);
    assert_eq!(routes.rules[1].source_ports.len(), 1);
    assert!(routes.rules[2].invert);
    // Garbage binary data fails loudly, never silently empty.
    fs::write(dir.path().join("geo.srs"), b"not an srs file")?;
    assert!(config.route_table().is_err());
    Ok(())
}

#[test]
fn rejects_singbox_remote_route_rule_set() -> Result<()> {
    let json = r#"
{
  "route": {
    "rule_set": [
      {
        "type": "remote",
        "tag": "geo",
        "format": "source",
        "url": "https://rules.example.test/geo.json"
      }
    ],
    "rules": [
      { "rule_set": ["geo"], "outbound": "direct" }
    ]
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("remote rule-set loading must fail explicitly");
    assert!(error.to_string().contains("requires downloading"));
    Ok(())
}

#[test]
fn compiles_singbox_tun_inbound() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "interface_name": "tun0",
      "mtu": 9000,
      "auto_route": true,
      "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
      "route_exclude_address": ["10.0.0.0/8"]
    }
  ],
  "outbounds": [
    {
      "type": "shadowsocks",
      "tag": "proxy-a",
      "server": "example.com",
      "server_port": 8388,
      "method": "aes-128-gcm",
      "password": "secret"
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    assert!(config.tun_enabled());
    let tun = config
        .tun_config("127.0.0.1:7890".parse()?)?
        .context("tun config")?;
    assert_eq!(tun.proxy_url, "socks5://127.0.0.1:7890");
    assert_eq!(tun.tun_name.as_deref(), Some("tun0"));
    assert_eq!(tun.mtu, 9000);
    assert_eq!(tun.bypass, vec!["10.0.0.0/8"]);
    assert!(tun.ipv6);
    Ok(())
}

#[test]
fn converts_naive_inbound_to_server_config() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "naive",
      "tag": "naive-h3",
      "listen": "127.0.0.1",
      "listen_port": 8443,
      "network": "udp",
      "users": [
        { "username": "user", "password": "pass" },
        { "username": "alice", "password": "alice-pass" }
      ],
      "tls": {
        "enabled": true,
        "certificate_path": "server.crt",
        "key_path": "server.key",
        "alpn": ["h3"]
      },
      "quic_congestion_control": "reno"
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Naive(naive) = config.inbounds[0].to_server_config()? else {
        bail!("expected Naive")
    };
    assert_eq!(naive.listen, "127.0.0.1:8443".parse()?);
    assert_eq!(naive.username, "user");
    assert_eq!(naive.password, "pass");
    assert_eq!(naive.users, vec!["alice:alice-pass".to_string()]);
    assert_eq!(naive.cert_path, PathBuf::from("server.crt"));
    assert_eq!(naive.key_path, PathBuf::from("server.key"));
    assert!(!naive.tcp);
    assert!(naive.quic);
    assert_eq!(naive.quic_congestion_control, "reno");
    Ok(())
}

#[test]
fn converts_vless_reality_inbound_to_server_config() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-reality",
      "listen": "127.0.0.1",
      "listen_port": 8443,
      "users": [
        { "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf" }
      ],
      "tls": {
        "enabled": true,
        "alpn": ["h2"],
        "reality": {
          "enabled": true,
          "handshake": {
            "server": "www.example.com",
            "server_port": 443
          },
          "private_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
          "short_id": ["a1b2"]
        }
      },
      "transport": {
        "type": "grpc",
        "service_name": "TunService"
      }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Vless(vless) = config.inbounds[0].to_server_config()? else {
        bail!("expected VLESS")
    };
    let reality = vless.reality.context("REALITY config")?;
    assert_eq!(vless.listen, "127.0.0.1:8443".parse()?);
    assert!(!vless.tls);
    assert_eq!(vless.user_id, "a3482e88-686a-4a58-8126-99c9df64b7bf");
    assert_eq!(reality.server_name, "www.example.com");
    assert_eq!(reality.server_port, 443);
    assert_eq!(reality.short_ids[0], [0xa1, 0xb2, 0, 0, 0, 0, 0, 0]);
    assert_eq!(reality.alpn_protocols, vec![b"h2".to_vec()]);
    assert_eq!(vless.transport.kind, VlessTransportKind::Grpc);
    assert_eq!(vless.transport.path, "/TunService/Tun");
    Ok(())
}

#[test]
fn converts_vless_tls_inbound_to_server_config() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-tls",
      "listen": "127.0.0.1",
      "listen_port": 9443,
      "users": [
        { "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf" },
        { "uuid": "433722e1-0f8c-4724-9089-d5bc6d0c51ef" }
      ],
      "tls": {
        "enabled": true,
        "certificate_path": "server.crt",
        "key_path": "server.key"
      },
      "transport": {
        "type": "ws",
        "path": "/ws",
        "headers": { "Host": "front.example.com" }
      }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Vless(vless) = config.inbounds[0].to_server_config()? else {
        bail!("expected VLESS")
    };
    assert_eq!(vless.listen, "127.0.0.1:9443".parse()?);
    assert!(vless.tls);
    assert_eq!(vless.cert_path, PathBuf::from("server.crt"));
    assert_eq!(vless.key_path, PathBuf::from("server.key"));
    assert_eq!(vless.user_id, "a3482e88-686a-4a58-8126-99c9df64b7bf");
    assert_eq!(
        vless.users,
        vec!["433722e1-0f8c-4724-9089-d5bc6d0c51ef".to_string()]
    );
    // No flow: Vision is raw-TCP-only and would reject over WS.
    assert_eq!(vless.flow, "");
    assert_eq!(vless.transport.kind, VlessTransportKind::WebSocket);
    assert_eq!(vless.transport.path, "/ws");
    assert_eq!(vless.transport.host, Some("front.example.com".to_string()));
    Ok(())
}

#[test]
fn converts_vless_inline_tls_inbound_to_server_config() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-inline-tls",
      "listen": "127.0.0.1",
      "listen_port": 9443,
      "users": [
        { "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf" }
      ],
      "tls": {
        "enabled": true,
        "certificate": ["cert-line-1", "cert-line-2"],
        "key": ["key-line-1", "key-line-2"]
      }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Vless(vless) = config.inbounds[0].to_server_config()? else {
        bail!("expected VLESS")
    };
    assert_eq!(vless.cert_path, PathBuf::new());
    assert_eq!(vless.key_path, PathBuf::new());
    assert_eq!(vless.certificates, vec!["cert-line-1\ncert-line-2"]);
    assert_eq!(vless.key.as_deref(), Some("key-line-1\nkey-line-2"));
    Ok(())
}

#[test]
fn converts_anytls_inbound_to_server_config() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "anytls",
      "tag": "anytls",
      "listen": "127.0.0.1",
      "listen_port": 8444,
      "users": [
        { "password": "primary-pass" },
        { "password": "alice-pass" }
      ],
      "tls": {
        "enabled": true,
        "certificate_path": "server.crt",
        "key_path": "server.key"
      },
      "padding_scheme": ["stop=8"]
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::AnyTls(anytls) = config.inbounds[0].to_server_config()? else {
        bail!("expected AnyTLS")
    };
    assert_eq!(anytls.listen, "127.0.0.1:8444".parse()?);
    assert_eq!(anytls.password, "primary-pass");
    assert_eq!(anytls.users, vec!["alice-pass".to_string()]);
    assert_eq!(anytls.cert_path, PathBuf::from("server.crt"));
    assert_eq!(anytls.key_path, PathBuf::from("server.key"));
    assert_eq!(anytls.padding_scheme, vec!["stop=8".to_string()]);
    Ok(())
}

#[test]
fn converts_mieru_inbound_to_server_config() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "mieru",
      "tag": "mieru",
      "listen": "127.0.0.1",
      "listen_port": 8964,
      "users": [
        { "username": "default", "password": "primary-pass" },
        { "username": "alice", "password": "alice-pass" }
      ],
      "transport": "udp",
      "mtu": 1400,
      "user_hint_mandatory": true
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Mieru(mieru) = config.inbounds[0].to_server_config()? else {
        bail!("expected Mieru")
    };
    assert_eq!(mieru.listen, "127.0.0.1:8964".parse()?);
    assert_eq!(mieru.username, "default");
    assert_eq!(mieru.password, "primary-pass");
    assert_eq!(mieru.users.len(), 1);
    assert_eq!(mieru.mtu, 1400);
    assert!(mieru.user_hint_mandatory);
    assert_eq!(mieru.transport, MieruTransport::Udp);
    Ok(())
}

#[test]
fn converts_hysteria2_inbound_to_server_config() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "hysteria2",
      "tag": "hy2",
      "listen": "127.0.0.1",
      "listen_port": 8445,
      "users": [
        { "password": "primary-pass" },
        { "password": "alice-pass" }
      ],
      "tls": {
        "enabled": true,
        "certificate_path": "server.crt",
        "key_path": "server.key",
        "alpn": ["h3"]
      },
      "obfs": {
        "type": "salamander",
        "password": "obfs-pass"
      },
      "up_mbps": 5,
      "down_mbps": 10
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Hysteria2(hy2) = config.inbounds[0].to_server_config()? else {
        bail!("expected Hysteria2")
    };
    assert_eq!(hy2.listen, "127.0.0.1:8445".parse()?);
    assert_eq!(hy2.password, "primary-pass");
    assert_eq!(hy2.users, vec!["alice-pass".to_string()]);
    assert_eq!(hy2.cert_path, PathBuf::from("server.crt"));
    assert_eq!(hy2.key_path, PathBuf::from("server.key"));
    assert_eq!(hy2.obfs, Some("salamander".to_string()));
    assert_eq!(hy2.obfs_password, Some("obfs-pass".to_string()));
    assert_eq!(hy2.upload_bandwidth, Some(5));
    assert_eq!(hy2.cc_rx, "1250000");
    assert!(hy2.udp);
    Ok(())
}

#[test]
fn converts_tuic_inbound_to_server_config() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "tuic",
      "tag": "tuic",
      "listen": "127.0.0.1",
      "listen_port": 9445,
      "users": [
        { "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf", "password": "primary-pass" },
        { "uuid": "433722e1-0f8c-4724-9089-d5bc6d0c51ef", "password": "alice-pass" }
      ],
      "tls": {
        "enabled": true,
        "certificate_path": "server.crt",
        "key_path": "server.key",
        "alpn": ["h3"]
      },
      "congestion_control": "bbr",
      "heartbeat": "15s"
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Tuic(tuic) = config.inbounds[0].to_server_config()? else {
        bail!("expected TUIC")
    };
    assert_eq!(tuic.listen, "127.0.0.1:9445".parse()?);
    assert_eq!(tuic.uuid, "a3482e88-686a-4a58-8126-99c9df64b7bf");
    assert_eq!(tuic.password, "primary-pass");
    assert_eq!(
        tuic.users,
        vec!["433722e1-0f8c-4724-9089-d5bc6d0c51ef:alice-pass".to_string()]
    );
    assert_eq!(tuic.cert_path, PathBuf::from("server.crt"));
    assert_eq!(tuic.key_path, PathBuf::from("server.key"));
    assert_eq!(tuic.congestion_control, "bbr");
    assert_eq!(tuic.alpn_protocols, vec!["h3".to_string()]);
    assert_eq!(tuic.heartbeat_interval_secs, 15);
    Ok(())
}

#[test]
fn converts_shadowsocks_inbound_to_server_config() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "shadowsocks",
      "tag": "ss-udp",
      "listen": "127.0.0.1",
      "listen_port": 8388,
      "network": "udp",
      "method": "aes-128-gcm",
      "password": "primary-pass",
      "users": [
        { "name": "alice", "password": "alice-pass" }
      ]
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Shadowsocks(shadowsocks) = config.inbounds[0].to_server_config()?
    else {
        bail!("expected Shadowsocks")
    };
    assert_eq!(shadowsocks.listen, "127.0.0.1:8388".parse()?);
    assert_eq!(shadowsocks.method, "aes-128-gcm");
    assert_eq!(shadowsocks.password, "primary-pass");
    assert_eq!(shadowsocks.users, vec!["alice:alice-pass".to_string()]);
    assert!(!shadowsocks.tcp);
    assert!(shadowsocks.udp);
    Ok(())
}

#[test]
fn converts_trojan_inbound_to_server_config() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "trojan",
      "tag": "trojan-ws",
      "listen": "127.0.0.1",
      "listen_port": 9443,
      "users": [
        { "password": "primary-pass" },
        { "password": "alice-pass" }
      ],
      "tls": {
        "enabled": true,
        "certificate_path": ["server.crt"],
        "key_path": "server.key",
        "ech": { "key_path": "trojan-ech.keys" }
      },
      "transport": {
        "type": "ws",
        "path": "/trojan"
      }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Trojan(trojan) = config.inbounds[0].to_server_config()? else {
        bail!("expected Trojan")
    };
    assert_eq!(trojan.listen, "127.0.0.1:9443".parse()?);
    assert_eq!(trojan.password, "primary-pass");
    assert_eq!(trojan.users, vec!["alice-pass".to_string()]);
    assert_eq!(trojan.cert_path, PathBuf::from("server.crt"));
    assert_eq!(trojan.key_path, PathBuf::from("server.key"));
    assert_eq!(trojan.transport.kind, VlessTransportKind::WebSocket);
    assert_eq!(trojan.transport.path, "/trojan");
    assert!(trojan.ech.is_some());
    Ok(())
}

#[test]
fn converts_vmess_tls_inbound_to_server_config() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "vmess",
      "tag": "vmess-h2",
      "listen": "127.0.0.1",
      "listen_port": 9444,
      "users": [
        { "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf", "alterId": 0 },
        { "uuid": "433722e1-0f8c-4724-9089-d5bc6d0c51ef" }
      ],
      "tls": {
        "enabled": true,
        "certificate_path": "server.crt",
        "key_path": "server.key",
        "alpn": ["h2"],
        "ech": { "key_path": "vmess-ech.keys" }
      },
      "transport": {
        "type": "http",
        "path": "/vmess"
      }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Vmess(vmess) = config.inbounds[0].to_server_config()? else {
        bail!("expected VMess")
    };
    assert_eq!(vmess.listen, "127.0.0.1:9444".parse()?);
    assert!(vmess.tls);
    assert_eq!(vmess.cert_path, Some(PathBuf::from("server.crt")));
    assert_eq!(vmess.key_path, Some(PathBuf::from("server.key")));
    assert_eq!(vmess.user_id, "a3482e88-686a-4a58-8126-99c9df64b7bf");
    assert_eq!(
        vmess.users,
        vec!["433722e1-0f8c-4724-9089-d5bc6d0c51ef".to_string()]
    );
    assert_eq!(vmess.transport.kind, VlessTransportKind::Http2);
    assert_eq!(vmess.transport.path, "/vmess");
    assert!(vmess.ech.is_some());
    Ok(())
}

#[test]
fn parses_shadowsocks_udp_over_tcp_outbound() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "shadowsocks",
      "tag": "ss-uot",
      "server": "example.com",
      "server_port": 8388,
      "method": "aes-128-gcm",
      "password": "secret",
      "network": "tcp",
      "udp_over_tcp": { "enabled": true, "version": 2 }
    },
    {
      "type": "shadowsocks",
      "tag": "ss-no-uot",
      "server": "example.com",
      "server_port": 8388,
      "method": "aes-128-gcm",
      "password": "secret",
      "network": "tcp",
      "udp_over_tcp": { "enabled": false, "version": 1 }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Shadowsocks(shadowsocks) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected Shadowsocks")
    };
    assert!(shadowsocks.udp);
    assert!(shadowsocks.udp_over_tcp);
    let SingBoxClientConfig::Shadowsocks(disabled) =
        config.outbounds[1].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected Shadowsocks")
    };
    assert!(!disabled.udp);
    assert!(!disabled.udp_over_tcp);
    Ok(())
}

#[test]
fn parses_vless_reality_outbound() -> Result<()> {
    let json = r#"
{
  "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 7890 }],
  "outbounds": [{
    "type": "vless",
    "tag": "proxy",
    "server": "example.com",
    "server_port": 443,
    "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
    "flow": "xtls-rprx-vision",
    "packet_encoding": "xudp",
    "tls": {
      "enabled": true,
      "server_name": "www.example.com",
      "utls": { "enabled": true, "fingerprint": "chrome" },
      "reality": {
        "enabled": true,
        "public_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "short_id": "a1b2"
      }
    }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    assert_eq!(
        config.local_socks_listen()?,
        Some("127.0.0.1:7890".parse()?)
    );
    let SingBoxClientConfig::Vless(vless) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected VLESS")
    };
    assert_eq!(vless.sni, "www.example.com");
    assert_eq!(vless.client_fingerprint, Some(UtlsFingerprint::Chrome));
    assert!(vless.reality.is_some());
    Ok(())
}

#[test]
fn parses_vless_raw_outbound() -> Result<()> {
    let json = r#"
{
  "outbounds": [{
    "type": "vless",
    "tag": "vless-raw",
    "server": "example.com",
    "server_port": 80,
    "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
    "tls": { "enabled": false }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Vless(vless) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected VLESS")
    };
    assert!(!vless.tls);
    assert!(vless.reality.is_none());
    assert_eq!(vless.server_port, 80);
    Ok(())
}

#[test]
fn converts_anytls_multiplex_to_native_options() -> Result<()> {
    // Panel multiplex switch on AnyTLS maps to native frame
    // multiplexing on both outbound (client pool) and inbound
    // (per-connection stream cap).
    let json = r#"
{
  "inbounds": [{
    "type": "anytls", "tag": "in", "listen": "127.0.0.1", "listen_port": 8444,
    "users": [{ "password": "pass" }],
    "tls": { "enabled": true, "certificate_path": "server.crt", "key_path": "server.key" },
    "multiplex": { "enabled": true, "protocol": "yamux", "max_streams": 32 }
  }],
  "outbounds": [{
    "type": "anytls", "tag": "out", "server": "example.com", "server_port": 443,
    "password": "pass",
    "tls": { "enabled": true },
    "multiplex": { "enabled": true, "protocol": "yamux", "max_connections": 2, "max_streams": 16 }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::AnyTls(server) = config.inbounds[0].to_server_config()? else {
        bail!("expected AnyTLS inbound")
    };
    assert!(server.multiplex.enabled);
    assert_eq!(server.multiplex.max_streams, 32);
    let SingBoxClientConfig::AnyTls(client) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected AnyTLS outbound")
    };
    assert!(client.multiplex.enabled);
    assert_eq!(client.multiplex.max_connections, 2);
    assert_eq!(client.multiplex.max_streams, 16);
    Ok(())
}

#[test]
fn converts_sing_box_multiplex() -> Result<()> {
    let json = r#"
{
  "outbounds": [{
    "type": "vless",
    "tag": "muxed",
    "server": "example.com",
    "server_port": 443,
    "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
    "tls": { "enabled": true },
    "multiplex": { "enabled": true }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let client = config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?;
    let SingBoxClientConfig::Vless(vless) = client else {
        bail!("expected VLESS");
    };
    assert!(vless.multiplex.enabled);
    Ok(())
}

#[test]
fn parses_vless_websocket_transport() -> Result<()> {
    let json = r#"
{
  "outbounds": [{
    "type": "vless",
    "tag": "vless-ws",
    "server": "example.com",
    "server_port": 443,
    "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
    "tls": { "enabled": true },
    "transport": {
      "type": "ws",
      "path": "/vless",
      "headers": { "Host": "edge.example.com" }
    }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Vless(vless) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected VLESS")
    };
    assert_eq!(
        vless.transport.kind,
        crate::vless_transport::VlessTransportKind::WebSocket
    );
    assert_eq!(vless.transport.path, "/vless");
    assert_eq!(
        vless.transport.request_host("example.com"),
        "edge.example.com"
    );
    Ok(())
}

#[test]
fn parses_trojan_websocket_transport() -> Result<()> {
    let json = r#"
{
  "outbounds": [{
    "type": "trojan",
    "tag": "trojan-ws",
    "server": "example.com",
    "server_port": 443,
    "password": "secret",
    "tls": { "enabled": true },
    "transport": {
      "type": "ws",
      "path": "/trojan",
      "headers": { "Host": "edge.example.com" }
    }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Trojan(trojan) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected Trojan")
    };
    assert_eq!(trojan.transport.kind, VlessTransportKind::WebSocket);
    assert_eq!(trojan.transport.path, "/trojan");
    assert_eq!(
        trojan.transport.request_host("example.com"),
        "edge.example.com"
    );
    Ok(())
}

#[test]
fn parses_vmess_websocket_transport() -> Result<()> {
    let json = r#"
{
  "outbounds": [{
    "type": "vmess",
    "tag": "vmess-ws",
    "server": "example.com",
    "server_port": 80,
    "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
    "alter_id": 0,
    "packet_encoding": "packetaddr",
    "transport": {
      "type": "ws",
      "path": "/vmess",
      "headers": { "Host": "edge.example.com" }
    }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Vmess(vmess) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected VMess")
    };
    assert!(!vmess.tls);
    assert_eq!(
        vmess.transport.kind,
        crate::vless_transport::VlessTransportKind::WebSocket
    );
    assert_eq!(vmess.transport.path, "/vmess");
    assert_eq!(vmess.packet_encoding, "packetaddr");
    assert_eq!(
        vmess.transport.request_host("example.com"),
        "edge.example.com"
    );
    Ok(())
}

#[test]
fn parses_vmess_xudp_packet_encoding() -> Result<()> {
    let json = r#"
{
  "outbounds": [{
    "type": "vmess",
    "tag": "vmess-xudp",
    "server": "example.com",
    "server_port": 80,
    "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
    "alter_id": 0,
    "packet_encoding": "xudp"
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Vmess(vmess) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected VMess")
    };
    assert_eq!(vmess.packet_encoding, "xudp");
    Ok(())
}

#[test]
fn parses_vless_http2_transport() -> Result<()> {
    let json = r#"
{
  "outbounds": [{
    "type": "vless",
    "tag": "vless-h2",
    "server": "example.com",
    "server_port": 443,
    "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
    "tls": { "enabled": true, "alpn": "h2" },
    "transport": {
      "type": "http2",
      "path": "/h2",
      "host": "edge.example.com"
    }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Vless(vless) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected VLESS")
    };
    assert_eq!(vless.transport.kind, VlessTransportKind::Http2);
    assert_eq!(vless.transport.path, "/h2");
    assert_eq!(
        vless.transport.request_host("example.com"),
        "edge.example.com"
    );
    Ok(())
}

#[test]
fn parses_vless_grpc_transport() -> Result<()> {
    let json = r#"
{
  "outbounds": [{
    "type": "vless",
    "tag": "vless-grpc",
    "server": "example.com",
    "server_port": 443,
    "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
    "tls": { "enabled": true, "alpn": "h2" },
    "transport": {
      "type": "grpc",
      "service_name": "TunService",
      "headers": { "Host": "edge.example.com" }
    }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Vless(vless) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected VLESS")
    };
    assert_eq!(vless.transport.kind, VlessTransportKind::Grpc);
    assert_eq!(vless.transport.path, "/TunService/Tun");
    assert_eq!(
        vless.transport.request_host("example.com"),
        "edge.example.com"
    );
    Ok(())
}

#[test]
fn parses_vless_xhttp_transport() -> Result<()> {
    let json = r#"
{
  "outbounds": [{
    "type": "vless",
    "tag": "vless-xhttp",
    "server": "example.com",
    "server_port": 443,
    "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
    "tls": { "enabled": true, "alpn": "http/1.1" },
    "transport": {
      "type": "xhttp",
      "path": "/xhttp",
      "host": "edge.example.com",
      "mode": "stream-one"
    }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Vless(vless) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected VLESS")
    };
    assert_eq!(vless.transport.kind, VlessTransportKind::Xhttp);
    assert_eq!(vless.transport.path, "/xhttp");
    assert_eq!(
        vless.transport.request_host("example.com"),
        "edge.example.com"
    );
    assert_eq!(vless.transport.mode, "stream-one");
    Ok(())
}

#[test]
fn parses_hysteria2_udp_network() -> Result<()> {
    let json = r#"
{
  "outbounds": [{
    "type": "hysteria2",
    "tag": "hy2-udp",
    "server": "example.com",
    "server_port": 443,
    "password": "secret",
    "network": "udp",
    "up_mbps": 10,
    "down_mbps": 80,
    "tls": {
      "enabled": true,
      "server_name": "hy2.example.com",
      "insecure": true,
      "disable_system_root": true,
      "alpn": ["h3"],
      "certificate_path": ["ca.pem", "backup-ca.pem"],
      "certificate": ["hy2-inline-ca"]
    },
    "obfs": {
      "type": "salamander",
      "password": "obfs-pass"
    }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Hysteria2(hysteria2) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected Hysteria2")
    };
    assert_eq!(hysteria2.server_host, "example.com");
    assert_eq!(hysteria2.server_port, 443);
    assert_eq!(hysteria2.password, "secret");
    assert_eq!(hysteria2.sni, "hy2.example.com");
    assert!(hysteria2.insecure);
    assert!(hysteria2.disable_system_roots);
    assert_eq!(
        hysteria2.ca_cert_paths,
        vec![PathBuf::from("ca.pem"), PathBuf::from("backup-ca.pem")]
    );
    assert_eq!(hysteria2.ca_certificates, vec!["hy2-inline-ca"]);
    assert!(hysteria2.udp);
    assert_eq!(hysteria2.obfs.as_deref(), Some("salamander"));
    assert_eq!(hysteria2.obfs_password.as_deref(), Some("obfs-pass"));
    assert_eq!(hysteria2.upload_bandwidth, Some(10));
    assert_eq!(hysteria2.download_bandwidth, Some(80));
    Ok(())
}

#[test]
fn parses_client_custom_tls_roots() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "vless",
      "tag": "vless-tls",
      "server": "vless.example.com",
      "server_port": 443,
      "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
      "tls": {
        "enabled": true,
        "certificate_path": ["vless-ca.pem"],
        "certificate": ["vless-inline-ca"]
      }
    },
    {
      "type": "vmess",
      "tag": "vmess-tls",
      "server": "vmess.example.com",
      "server_port": 443,
      "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
      "alter_id": 0,
      "tls": {
        "enabled": true,
        "certificate_path": "vmess-ca.pem",
        "certificate": "vmess-inline-ca"
      }
    },
    {
      "type": "trojan",
      "tag": "trojan-tls",
      "server": "trojan.example.com",
      "server_port": 443,
      "password": "secret",
      "tls": {
        "enabled": true,
        "certificate_path": "trojan-ca.pem",
        "certificate": "trojan-inline-ca"
      }
    },
    {
      "type": "anytls",
      "tag": "anytls",
      "server": "anytls.example.com",
      "server_port": 443,
      "password": "secret",
      "tls": {
        "enabled": true,
        "certificate_path": "anytls-ca.pem",
        "disable_system_root": true,
        "certificate": ["anytls-inline-ca"],
        "utls": {
          "enabled": true,
          "fingerprint": "chrome"
        }
      }
    },
    {
      "type": "tuic",
      "tag": "tuic-v5",
      "server": "tuic.example.com",
      "server_port": 443,
      "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
      "password": "secret",
      "tls": {
        "enabled": true,
        "certificate_path": "tuic-ca.pem",
        "certificate": "tuic-inline-ca"
      }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Vless(vless) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected VLESS")
    };
    assert_eq!(vless.ca_cert_paths, vec![PathBuf::from("vless-ca.pem")]);
    assert_eq!(vless.ca_certificates, vec!["vless-inline-ca"]);

    let SingBoxClientConfig::Vmess(vmess) =
        config.outbounds[1].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected VMess")
    };
    assert_eq!(vmess.ca_cert_paths, vec![PathBuf::from("vmess-ca.pem")]);
    assert_eq!(vmess.ca_certificates, vec!["vmess-inline-ca"]);

    let SingBoxClientConfig::Trojan(trojan) =
        config.outbounds[2].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected Trojan")
    };
    assert_eq!(trojan.ca_cert_paths, vec![PathBuf::from("trojan-ca.pem")]);
    assert_eq!(trojan.ca_certificates, vec!["trojan-inline-ca"]);

    let SingBoxClientConfig::AnyTls(anytls) =
        config.outbounds[3].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected AnyTLS")
    };
    assert_eq!(anytls.ca_cert_paths, vec![PathBuf::from("anytls-ca.pem")]);
    assert_eq!(anytls.ca_certificates, vec!["anytls-inline-ca"]);
    assert!(anytls.disable_system_roots);
    assert_eq!(anytls.client_fingerprint, Some(UtlsFingerprint::Chrome));

    let SingBoxClientConfig::Tuic(tuic) =
        config.outbounds[4].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected TUIC")
    };
    assert_eq!(tuic.ca_cert_paths, vec![PathBuf::from("tuic-ca.pem")]);
    assert_eq!(tuic.ca_certificates, vec!["tuic-inline-ca"]);
    Ok(())
}

#[test]
fn rejects_singbox_unsupported_tls_options() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "vless",
      "tag": "vless-min-version",
      "server": "vless.example.com",
      "server_port": 443,
      "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
      "tls": {
        "enabled": true,
        "min_version": "1.3"
      }
    },
    {
      "type": "naive",
      "tag": "naive-disable-sni",
      "server": "naive.example.com",
      "server_port": 443,
      "tls": {
        "enabled": true,
        "disable_sni": true
      }
    },
    {
      "type": "http",
      "tag": "http-utls-extra",
      "server": "proxy.example.com",
      "server_port": 443,
      "tls": {
        "enabled": true,
        "utls": {
          "enabled": true,
          "fingerprint": "chrome",
          "randomized": true
        }
      }
    }
  ],
  "inbounds": [
    {
      "type": "trojan",
      "tag": "trojan-mtls",
      "listen_port": 8443,
      "users": [{ "password": "secret" }],
      "tls": {
        "enabled": true,
        "client_authentication": "require"
      }
    },
    {
      "type": "anytls",
      "tag": "anytls-unknown-tls",
      "listen_port": 8444,
      "users": [{ "password": "secret" }],
      "tls": {
        "enabled": true,
        "unexpected_tls_field": true
      }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let version_error = config.outbounds[0]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("TLS min_version must not be ignored");
    assert!(version_error.to_string().contains("tls.min_version"));

    let disable_sni_error = config.outbounds[1]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("TLS disable_sni must not be ignored");
    assert!(disable_sni_error.to_string().contains("tls.disable_sni"));

    let utls_error = config.outbounds[2]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("unknown uTLS fields must not be ignored");
    assert!(utls_error.to_string().contains("tls.utls"));

    let mtls_error = config.inbounds[0]
        .to_server_config()
        .err()
        .context("TLS client_authentication must not be ignored")?;
    assert!(mtls_error.to_string().contains("tls.client_authentication"));

    let unknown_error = config.inbounds[1]
        .to_server_config()
        .err()
        .context("unknown TLS fields must not be ignored")?;
    assert!(unknown_error.to_string().contains("unsupported fields"));
    Ok(())
}

#[test]
fn rejects_singbox_unsupported_profile_fields() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "vless",
      "tag": "vless-dialer",
      "server": "vless.example.com",
      "server_port": 443,
      "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
      "tls": { "enabled": true },
      "dialer_proxy": "bootstrap"
    },
    {
      "type": "vless",
      "tag": "vless-ws-early",
      "server": "vless.example.com",
      "server_port": 443,
      "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
      "tls": { "enabled": true },
      "transport": {
        "type": "ws",
        "path": "/vless",
        "max_early_data": 2048
      }
    },
    {
      "type": "shadowsocks",
      "tag": "ss-mux-fields",
      "server": "ss.example.com",
      "server_port": 8388,
      "method": "aes-128-gcm",
      "password": "secret",
      "multiplex": {
        "enabled": false,
        "protocol": "smux"
      }
    }
  ],
  "inbounds": [
    {
      "type": "trojan",
      "tag": "trojan-sniff",
      "listen_port": 8443,
      "users": [{ "password": "secret" }],
      "tls": { "enabled": true, "certificate_path": "server.crt", "key_path": "server.key" },
      "sniff": true
    },
    {
      "type": "hysteria2",
      "tag": "hy2-obfs-extra",
      "listen_port": 8444,
      "password": "secret",
      "tls": { "enabled": true, "certificate_path": "server.crt", "key_path": "server.key" },
      "obfs": {
        "type": "salamander",
        "password": "obfs-pass",
        "padding": true
      }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let dialer_error = config.outbounds[0]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("unsupported outbound fields must not be ignored");
    assert!(dialer_error.to_string().contains("dialer_proxy"));

    let transport_error = config.outbounds[1]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("unsupported transport fields must not be ignored");
    assert!(transport_error.to_string().contains("transport"));
    assert!(transport_error.to_string().contains("max_early_data"));

    let multiplex_error = config.outbounds[2]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("disabled multiplex settings must not be ignored");
    assert!(multiplex_error.to_string().contains("multiplex"));

    let inbound_error = config.inbounds[0]
        .to_server_config()
        .err()
        .context("unsupported inbound fields must not be ignored")?;
    assert!(inbound_error.to_string().contains("sniff"));

    let obfs_error = config.inbounds[1]
        .to_server_config()
        .err()
        .context("unsupported obfs fields must not be ignored")?;
    assert!(obfs_error.to_string().contains("obfs"));
    assert!(obfs_error.to_string().contains("padding"));
    Ok(())
}

#[test]
fn rejects_hysteria2_port_hopping() -> Result<()> {
    let json = r#"
{
  "outbounds": [{
    "type": "hysteria2",
    "tag": "hy2-hop",
    "server": "example.com",
    "server_ports": [443, 8443],
    "hop_interval": "30s",
    "password": "secret",
    "tls": { "enabled": true }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config.outbounds[0]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("port hopping must be explicit");
    assert!(error.to_string().contains("port hopping"));
    Ok(())
}

#[test]
fn parses_hysteria2_upload_bandwidth() -> Result<()> {
    let json = r#"
{
  "outbounds": [{
    "type": "hysteria2",
    "tag": "hy2-up",
    "server": "example.com",
    "server_port": 443,
    "password": "secret",
    "up_mbps": 10,
    "tls": { "enabled": true }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Hysteria2(hysteria2) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected Hysteria2")
    };
    assert_eq!(hysteria2.upload_bandwidth, Some(10));
    Ok(())
}

#[test]
fn parses_naive_and_tuic_outbounds() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "naive",
      "tag": "naive-h3",
      "server": "naive.example.com",
      "server_port": 443,
      "username": "user",
      "password": "pass",
      "quic": true,
      "quic_congestion_control": "reno",
      "udp_over_tcp": { "enabled": true, "version": 2 },
      "tls": {
        "enabled": true,
        "server_name": "front.example.com",
        "certificate_path": ["ca.pem", "backup-ca.pem"],
        "certificate": "naive-inline-ca"
      }
    },
    {
      "type": "tuic",
      "tag": "tuic-v5",
      "server": "tuic.example.com",
      "server_port": 443,
      "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
      "password": "secret",
      "network": "tcp",
      "udp_relay_mode": "quic",
      "congestion_control": "bbr",
      "heartbeat": "15s",
      "tls": {
        "enabled": true,
        "server_name": "front.example.com",
        "alpn": ["h3"],
        "certificate": ["tuic-inline-ca"]
      }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Naive(naive) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected Naive")
    };
    assert_eq!(naive.server_host, "naive.example.com");
    assert_eq!(naive.sni, "front.example.com");
    assert!(!naive.insecure);
    assert_eq!(
        naive.ca_cert_paths,
        vec![PathBuf::from("ca.pem"), PathBuf::from("backup-ca.pem")]
    );
    assert_eq!(naive.ca_certificates, vec!["naive-inline-ca"]);
    assert!(naive.quic);
    assert!(naive.udp_over_tcp);
    assert_eq!(naive.quic_congestion_control, "reno");

    let SingBoxClientConfig::Tuic(tuic) =
        config.outbounds[1].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected TUIC")
    };
    assert_eq!(tuic.server_host, "tuic.example.com");
    assert_eq!(tuic.sni, "front.example.com");
    assert!(!tuic.udp);
    assert_eq!(tuic.udp_relay_mode, "quic");
    assert_eq!(tuic.congestion_control, "bbr");
    assert_eq!(tuic.alpn_protocols, vec!["h3".to_string()]);
    assert_eq!(tuic.heartbeat_interval_secs, 15);
    assert_eq!(tuic.ca_certificates, vec!["tuic-inline-ca"]);
    Ok(())
}

#[test]
fn rejects_unmapped_naive_options() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "naive",
      "tag": "naive-uot-v1",
      "server": "naive.example.com",
      "server_port": 443,
      "udp_over_tcp": { "enabled": true, "version": 1 },
      "tls": { "enabled": true }
    },
    {
      "type": "naive",
      "tag": "naive-concurrency",
      "server": "naive.example.com",
      "server_port": 443,
      "insecure_concurrency": 2,
      "tls": { "enabled": true }
    },
    {
      "type": "naive",
      "tag": "naive-ech",
      "server": "naive.example.com",
      "server_port": 443,
      "tls": {
        "enabled": true,
        "ech": { "enabled": true }
      }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let uot_error = config.outbounds[0]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("UOT v1 must be explicit");
    assert!(uot_error.to_string().contains("version 2"));

    let concurrency_error = config.outbounds[1]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("insecure_concurrency must be explicit");
    assert!(
        concurrency_error
            .to_string()
            .contains("insecure_concurrency")
    );

    let ech_error = config.outbounds[2]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("ECH must be explicit");
    assert!(ech_error.to_string().contains("ECH"));
    Ok(())
}

#[test]
fn rejects_unmapped_tuic_options() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "tuic",
      "tag": "tuic-0rtt",
      "server": "tuic.example.com",
      "server_port": 443,
      "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
      "password": "secret",
      "zero_rtt_handshake": true,
      "tls": { "enabled": true }
    },
    {
      "type": "tuic",
      "tag": "tuic-uos",
      "server": "tuic.example.com",
      "server_port": 443,
      "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
      "password": "secret",
      "udp_over_stream": true,
      "tls": { "enabled": true }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let zero_rtt_error = config.outbounds[0]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("0-RTT must be explicit");
    assert!(zero_rtt_error.to_string().contains("zero_rtt"));
    let udp_over_stream_error = config.outbounds[1]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("udp_over_stream must be explicit");
    assert!(
        udp_over_stream_error
            .to_string()
            .contains("udp_over_stream")
    );
    Ok(())
}

#[test]
fn converts_http_outbound_to_client_config() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "http",
      "tag": "http-proxy",
      "server": "proxy.example.com",
      "server_port": 8443,
      "username": "user",
      "password": "pass",
      "headers": {
        "X-Test": "value"
      },
      "tls": {
        "enabled": true,
        "server_name": "front.example.com",
        "insecure": true,
        "alpn": "http/1.1",
        "utls": { "enabled": true, "fingerprint": "chrome" }
      }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::HttpProxy(http) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected HTTP proxy")
    };
    assert_eq!(http.server_host, "proxy.example.com");
    assert_eq!(http.server_port, 8443);
    assert_eq!(http.username, "user");
    assert_eq!(http.password, "pass");
    assert!(http.tls);
    assert_eq!(http.sni, "front.example.com");
    assert!(http.insecure);
    assert_eq!(http.client_fingerprint, Some(UtlsFingerprint::Chrome));
    assert_eq!(
        http.extra_headers,
        vec![("X-Test".to_string(), "value".to_string())]
    );
    Ok(())
}

#[test]
fn converts_socks_outbound_to_client_config() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "socks",
      "tag": "socks-proxy",
      "server": "proxy.example.com",
      "server_port": 1080,
      "username": "user",
      "password": "pass",
      "network": "tcp+udp"
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::SocksProxy(socks) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected SOCKS proxy")
    };
    assert_eq!(socks.server_host, "proxy.example.com");
    assert_eq!(socks.server_port, 1080);
    assert_eq!(socks.username, "user");
    assert_eq!(socks.password, "pass");
    assert!(socks.udp);
    Ok(())
}

#[test]
fn converts_builtin_route_outbounds_to_client_config() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    { "type": "direct", "tag": "direct-out" },
    { "type": "block", "tag": "block-out" }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxClientConfig::Route(direct) =
        config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected direct route client")
    };
    assert_eq!(direct.default, RouteDecision::Direct);
    let SingBoxClientConfig::Route(block) =
        config.outbounds[1].to_client_config("127.0.0.1:1081".parse()?)?
    else {
        bail!("expected block route client")
    };
    assert_eq!(block.default, RouteDecision::Block);
    Ok(())
}

#[test]
fn resolves_selector_outbound_default() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "selector",
      "tag": "select",
      "outbounds": ["direct-out", "block-out"],
      "default": "block-out"
    },
    { "type": "direct", "tag": "direct-out" },
    { "type": "block", "tag": "block-out" }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    assert_eq!(config.resolved_outbound("select")?.name(), "block-out");
    let SingBoxClientConfig::Route(block) = config
        .resolved_outbound_profile("select")?
        .to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected selected block route client")
    };
    assert_eq!(block.default, RouteDecision::Block);
    Ok(())
}

#[test]
fn resolves_selector_first_outbound_without_default() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "selector",
      "tag": "select",
      "outbounds": ["direct-out", "block-out"]
    },
    { "type": "direct", "tag": "direct-out" },
    { "type": "block", "tag": "block-out" }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    assert_eq!(config.resolved_outbound("select")?.name(), "direct-out");
    Ok(())
}

#[test]
fn rejects_selector_cycle() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "selector",
      "tag": "a",
      "outbounds": ["b"],
      "default": "b"
    },
    {
      "type": "selector",
      "tag": "b",
      "outbounds": ["a"],
      "default": "a"
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .resolved_outbound("a")
        .expect_err("selector cycles must fail");
    assert!(error.to_string().contains("cycle"));
    Ok(())
}

#[test]
fn resolves_single_urltest_policy_outbound() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "urltest",
      "tag": "auto",
      "outbounds": ["direct-out"]
    },
    { "type": "direct", "tag": "direct-out" }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    assert_eq!(config.resolved_outbound("auto")?.name(), "direct-out");
    let SingBoxClientConfig::Route(route) = config
        .resolved_outbound_profile("auto")?
        .to_client_config("127.0.0.1:1080".parse()?)?
    else {
        bail!("expected static urltest direct route client")
    };
    assert_eq!(route.default, RouteDecision::Direct);
    Ok(())
}

#[test]
fn rejects_selector_runtime_policy_fields() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "selector",
      "tag": "select",
      "outbounds": ["direct-out"],
      "interrupt_exist_connections": true
    },
    { "type": "direct", "tag": "direct-out" }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .resolved_outbound("select")
        .expect_err("selector runtime policy must not be ignored");
    assert!(error.to_string().contains("interrupt_exist_connections"));
    Ok(())
}

#[test]
fn rejects_urltest_runtime_policy_fields() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "urltest",
      "tag": "auto",
      "outbounds": ["direct-out"],
      "url": "https://www.gstatic.com/generate_204",
      "interval": "3m"
    },
    { "type": "direct", "tag": "direct-out" }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .resolved_outbound("auto")
        .expect_err("urltest runtime policy must not be ignored");
    assert!(error.to_string().contains("active latency testing"));
    assert!(error.to_string().contains("url"));
    Ok(())
}

#[test]
fn rejects_urltest_policy_outbound() -> Result<()> {
    let json = r#"
{
  "outbounds": [
    {
      "type": "urltest",
      "tag": "auto",
      "outbounds": ["direct-out", "block-out"]
    },
    { "type": "direct", "tag": "direct-out" },
    { "type": "block", "tag": "block-out" }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .resolved_outbound("auto")
        .expect_err("urltest requires active latency selection");
    assert!(error.to_string().contains("single-outbound"));
    Ok(())
}

#[test]
fn converts_sing_box_inbound_multiplex_to_server_options() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-mux",
      "listen": "127.0.0.1",
      "listen_port": 8443,
      "users": [{ "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf" }],
      "multiplex": {
        "enabled": true,
        "protocol": "yamux",
        "max_connections": 4,
        "min_streams": 4,
        "max_streams": 32,
        "padding": true
      }
    },
    {
      "type": "vmess",
      "tag": "vmess-mux",
      "listen": "127.0.0.1",
      "listen_port": 8444,
      "users": [{ "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf" }],
      "multiplex": { "enabled": true, "protocol": "smux" }
    },
    {
      "type": "trojan",
      "tag": "trojan-mux",
      "listen": "127.0.0.1",
      "listen_port": 8445,
      "users": [{ "password": "secret" }],
      "tls": { "enabled": true, "certificate_path": "server.crt", "key_path": "server.key" },
      "multiplex": { "enabled": true, "protocol": "h2mux", "padding": true }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Vless(vless) = config.inbounds[0].to_server_config()? else {
        bail!("expected VLESS")
    };
    assert!(vless.multiplex.enabled);
    assert!(vless.multiplex.padding);
    let SingBoxServerConfig::Vmess(vmess) = config.inbounds[1].to_server_config()? else {
        bail!("expected VMess")
    };
    assert!(vmess.multiplex.enabled);
    assert!(!vmess.multiplex.padding);
    let SingBoxServerConfig::Trojan(trojan) = config.inbounds[2].to_server_config()? else {
        bail!("expected Trojan")
    };
    assert!(trojan.multiplex.enabled);
    assert!(trojan.multiplex.padding);
    Ok(())
}

#[test]
fn rejects_sing_box_inbound_multiplex_brutal_and_bad_fields() -> Result<()> {
    for multiplex in [
        r#"{ "enabled": true, "brutal": { "enabled": true, "up_mbps": 100, "down_mbps": 100 } }"#,
        r#"{ "enabled": true, "protocol": "bogus" }"#,
        r#"{ "enabled": true, "max_streams": -1 }"#,
        r#"{ "enabled": true, "unknown_field": 1 }"#,
        r#"{ "enabled": false, "padding": true }"#,
    ] {
        let json = format!(
            r#"{{
              "inbounds": [{{
                "type": "vless",
                "tag": "vless-mux-bad",
                "listen": "127.0.0.1",
                "listen_port": 8443,
                "users": [{{ "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf" }}],
                "multiplex": {multiplex}
              }}]
            }}"#
        );
        let config: SingBoxConfig = serde_json::from_str(&json)?;
        let error = config.inbounds[0]
            .to_server_config()
            .err()
            .context("bad multiplex must be rejected")?;
        assert!(
            error.to_string().contains("multiplex"),
            "unexpected error: {error}"
        );
    }
    // Shadowsocks inbound multiplex stays a loud reject.
    let json = r#"
{
  "inbounds": [{
    "type": "shadowsocks",
    "tag": "ss-mux",
    "listen": "127.0.0.1",
    "listen_port": 8388,
    "method": "aes-128-gcm",
    "password": "secret",
    "multiplex": { "enabled": true, "protocol": "smux" }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config.inbounds[0]
        .to_server_config()
        .err()
        .context("SS multiplex must be rejected")?;
    assert!(error.to_string().contains("multiplex"));
    Ok(())
}

#[test]
fn converts_trojan_reality_inbound_with_max_time_difference() -> Result<()> {
    let json = r#"
{
  "inbounds": [{
    "type": "trojan",
    "tag": "trojan-reality",
    "listen": "127.0.0.1",
    "listen_port": 9447,
    "users": [{ "password": "primary-pass" }],
    "tls": {
      "enabled": true,
      "server_name": "front.example.com",
      "reality": {
        "enabled": true,
        "handshake": { "server": "www.example.com", "server_port": 443 },
        "private_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "short_id": ["a1b2"],
        "max_time_difference": "1m"
      }
    }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Trojan(trojan) = config.inbounds[0].to_server_config()? else {
        bail!("expected Trojan")
    };
    let reality = trojan.reality.context("REALITY config")?;
    assert_eq!(reality.server_name, "www.example.com");
    assert_eq!(reality.server_names, vec!["front.example.com".to_string()]);
    assert_eq!(reality.max_time_diff_secs, 60);
    assert!(trojan.ech.is_none());
    Ok(())
}

#[test]
fn hysteria2_and_tuic_ech_wired_not_silent_drop() -> Result<()> {
    for (kind, users) in [
        ("hysteria2", r#"[{ "password": "secret" }]"#),
        (
            "tuic",
            r#"[{ "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf", "password": "secret" }]"#,
        ),
    ] {
        let json = format!(
            r#"{{
  "inbounds": [{{
    "type": "{kind}",
    "tag": "in",
    "listen": "127.0.0.1",
    "listen_port": 9448,
    "users": {users},
    "tls": {{
      "enabled": true,
      "certificate_path": "server.crt",
      "key_path": "server.key",
      "ech": {{ "enabled": true, "key_path": "ech.keys" }}
    }}
  }}]
}}"#
        );
        let config: SingBoxConfig = serde_json::from_str(&json)?;
        config.inbounds[0]
            .to_server_config()
            .with_context(|| format!("{kind} ECH must be wired, not dropped"))?;
    }
    Ok(())
}

#[test]
fn vision_with_xhttp_rejects_at_config_conversion() -> Result<()> {
    let json = r#"
{
  "outbounds": [{
    "type": "vless",
    "tag": "proxy",
    "server": "example.com",
    "server_port": 443,
    "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
    "flow": "xtls-rprx-vision",
    "tls": {
      "enabled": true,
      "server_name": "www.example.com",
      "reality": {
        "enabled": true,
        "public_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "short_id": "a1b2"
      }
    },
    "transport": { "type": "xhttp", "path": "/xhttp", "mode": "stream-one" }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config.outbounds[0]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("Vision+XHTTP must reject");
    assert!(format!("{error:#}").contains("Vision"), "{error:#}");
    Ok(())
}

#[test]
fn converts_hysteria_socks_http_inbounds_to_server_configs() -> Result<()> {
    let json = r#"
{
  "inbounds": [
    {
      "type": "hysteria",
      "tag": "hy1",
      "listen": "127.0.0.1",
      "listen_port": 8446,
      "users": [
        { "name": "uuid-a", "auth_str": "uuid-a" },
        { "name": "uuid-b", "auth": "dXVpZC1i" }
      ],
      "up_mbps": 100,
      "down_mbps": 200,
      "obfs": "obfs-secret",
      "tls": {
        "enabled": true,
        "certificate_path": "server.crt",
        "key_path": "server.key",
        "alpn": ["h3"]
      }
    },
    {
      "type": "socks",
      "tag": "socks-in",
      "listen": "127.0.0.1",
      "listen_port": 1080,
      "users": [{ "username": "uuid-a", "password": "uuid-a" }]
    },
    {
      "type": "http",
      "tag": "http-in",
      "listen": "127.0.0.1",
      "listen_port": 8080,
      "users": [{ "username": "uuid-a", "password": "uuid-a" }]
    },
    {
      "type": "hysteria2",
      "tag": "hy2-masq",
      "listen": "127.0.0.1",
      "listen_port": 8447,
      "users": [{ "password": "primary-pass" }],
      "masquerade": { "type": "proxy", "url": "https://example.com" },
      "tls": {
        "enabled": true,
        "certificate_path": "server.crt",
        "key_path": "server.key",
        "alpn": ["h3"]
      }
    }
  ]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Hysteria(hy1) = config.inbounds[0].to_server_config()? else {
        bail!("expected Hysteria")
    };
    assert_eq!(hy1.password, "uuid-a");
    assert_eq!(hy1.users, vec!["uuid-b".to_string()]);
    assert_eq!(hy1.obfs_password, Some("obfs-secret".to_string()));
    assert_eq!(hy1.upload_bandwidth, Some(100));
    assert_eq!(hy1.download_bandwidth, Some(200));

    let SingBoxServerConfig::Socks(socks) = config.inbounds[1].to_server_config()? else {
        bail!("expected Socks")
    };
    assert_eq!(
        socks.user_pairs,
        vec![("uuid-a".to_string(), "uuid-a".to_string())]
    );
    assert!(!socks.allow_no_auth);
    assert!(socks.udp);

    let SingBoxServerConfig::Http(http) = config.inbounds[2].to_server_config()? else {
        bail!("expected Http")
    };
    assert_eq!(
        http.user_pairs,
        vec![("uuid-a".to_string(), "uuid-a".to_string())]
    );
    assert!(!http.tls);

    let SingBoxServerConfig::Hysteria2(hy2) = config.inbounds[3].to_server_config()? else {
        bail!("expected Hysteria2")
    };
    assert!(matches!(
        hy2.masquerade,
        Some(crate::hysteria2::MasqueradeConfig::Proxy { .. })
    ));
    Ok(())
}

#[test]
fn reality_max_time_difference_parses_compound_durations() -> Result<()> {
    let parse = |value: Value| parse_reality_max_time_difference(Some(&value), "test");
    assert_eq!(parse(serde_json::json!("1m30s"))?, 90);
    assert_eq!(parse(serde_json::json!("1h"))?, 3600);
    assert_eq!(parse(serde_json::json!("500ms"))?, 1);
    assert_eq!(parse(serde_json::json!("90"))?, 90);
    assert_eq!(parse(serde_json::json!(45))?, 45);
    assert!(parse(serde_json::json!("1x")).is_err());
    assert!(parse(serde_json::json!("-5s")).is_err());
    Ok(())
}

#[test]
fn rejects_naive_inbound_mtls_and_unknown_user_fields() -> Result<()> {
    // 高-1: Naive must run the same TLS unsupported-field checks
    // as every other inbound; client_authentication used to be
    // silently dropped.
    let json = r#"
{
  "inbounds": [{
    "type": "naive",
    "tag": "naive-mtls",
    "listen": "127.0.0.1",
    "listen_port": 8443,
    "users": [{ "username": "user", "password": "pass" }],
    "tls": {
      "enabled": true,
      "certificate_path": "server.crt",
      "key_path": "server.key",
      "client_authentication": "require-and-verify"
    }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config.inbounds[0]
        .to_server_config()
        .expect_err("Naive mTLS must not be silently dropped");
    assert!(
        error.to_string().contains("client_authentication"),
        "{error}"
    );

    // 中-3: unknown fields inside users[] are explicit errors.
    let json = r#"
{
  "inbounds": [{
    "type": "vless",
    "tag": "vless-in",
    "listen": "127.0.0.1",
    "listen_port": 8443,
    "users": [{ "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf", "speed_limit": 10 }]
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config.inbounds[0]
        .to_server_config()
        .expect_err("unknown user field must be explicit");
    assert!(error.to_string().contains("speed_limit"), "{error}");
    Ok(())
}

#[test]
fn merges_top_level_and_user_credentials() -> Result<()> {
    // 中-4: top-level password plus users[] keeps both sources.
    let json = r#"
{
  "inbounds": [{
    "type": "hysteria2",
    "tag": "hy2",
    "listen": "127.0.0.1",
    "listen_port": 8445,
    "password": "top-pass",
    "users": [{ "password": "alice-pass" }],
    "tls": {
      "enabled": true,
      "certificate_path": "server.crt",
      "key_path": "server.key",
      "alpn": ["h3"]
    }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let SingBoxServerConfig::Hysteria2(hy2) = config.inbounds[0].to_server_config()? else {
        bail!("expected Hysteria2")
    };
    let mut credentials = vec![hy2.password.clone()];
    credentials.extend(hy2.users.iter().cloned());
    credentials.sort();
    assert_eq!(credentials, vec!["alice-pass", "top-pass"]);
    assert_eq!(hy2.alpn_protocols, vec!["h3".to_string()]);
    Ok(())
}

#[test]
fn rejects_tuic_quic_udp_relay_mode_and_empty_credentials() -> Result<()> {
    let json = r#"
{
  "inbounds": [{
    "type": "tuic",
    "tag": "tuic",
    "listen": "127.0.0.1",
    "listen_port": 9445,
    "users": [{ "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf", "password": "pass" }],
    "tls": {
      "enabled": true,
      "certificate_path": "server.crt",
      "key_path": "server.key",
      "alpn": ["h3"]
    },
    "udp_relay_mode": "quic"
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config.inbounds[0]
        .to_server_config()
        .expect_err("TUIC quic relay mode must be explicit");
    assert!(error.to_string().contains("udp_relay_mode"), "{error}");

    let json = r#"
{
  "inbounds": [{
    "type": "trojan",
    "tag": "trojan-in",
    "listen": "127.0.0.1",
    "listen_port": 8443,
    "users": [{ "password": "" }],
    "tls": {
      "enabled": true,
      "certificate_path": "server.crt",
      "key_path": "server.key"
    }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    assert!(config.inbounds[0].to_server_config().is_err());
    Ok(())
}

#[test]
fn route_without_final_or_outbounds_is_explicit() -> Result<()> {
    // 中-2: zero outbounds must not silently default to Direct.
    let json = r#"{ "route": { "rules": [] } }"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config
        .route_table()
        .expect_err("zero outbounds must not default to Direct");
    assert!(error.to_string().contains("route.final"), "{error}");

    let json = r#"{ "route": { "final": "direct", "rules": [] } }"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    assert_eq!(config.route_table()?.default, RouteDecision::Direct);
    Ok(())
}

#[test]
fn domain_regex_keeps_commas_and_listen_port_zero_is_rejected() -> Result<()> {
    let json = r#"
{
  "route": {
    "final": "direct",
    "rules": [{ "domain_regex": ["^a{1,3}\\.example\\.com$"], "outbound": "block" }]
  }
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let routes = config.route_table()?;
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("aa.example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Block
    );

    // 低-1: listen_port 0 / garbage is an explicit parse error.
    let json = r#"
{ "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 0 }] }
"#;
    assert!(serde_json::from_str::<SingBoxConfig>(json).is_err());
    let json = r#"
{ "inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": "abc" }] }
"#;
    assert!(serde_json::from_str::<SingBoxConfig>(json).is_err());
    Ok(())
}

#[test]
fn rejects_reality_insecure_and_irrelevant_transport_fields() -> Result<()> {
    // 中-10: REALITY plus insecure is explicit, not passed down.
    let json = r#"
{
  "outbounds": [{
    "type": "vless",
    "tag": "vless-reality",
    "server": "example.com",
    "server_port": 443,
    "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf",
    "tls": {
      "enabled": true,
      "server_name": "www.example.com",
      "insecure": true,
      "reality": {
        "enabled": true,
        "public_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "short_id": "a1b2"
      }
    }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config.outbounds[0]
        .to_client_config("127.0.0.1:1080".parse()?)
        .expect_err("REALITY insecure must be explicit");
    assert!(error.to_string().contains("REALITY"), "{error}");

    // 中-1: transport fields for another kind are explicit.
    let json = r#"
{
  "inbounds": [{
    "type": "vless",
    "tag": "vless-in",
    "listen": "127.0.0.1",
    "listen_port": 8443,
    "users": [{ "uuid": "a3482e88-686a-4a58-8126-99c9df64b7bf" }],
    "transport": { "type": "ws", "path": "/ws", "service_name": "grpc-svc" }
  }]
}
"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let error = config.inbounds[0]
        .to_server_config()
        .expect_err("ws transport with service_name must be explicit");
    assert!(error.to_string().contains("service_name"), "{error}");
    Ok(())
}

#[test]
fn singbox_network_is_tcp_udp_selection_not_transport() -> Result<()> {
    // audit13 M-F: network:"ws" used to be accepted as the
    // transport kind; network:"udp" failed the whole config;
    // transport+network:"udp" silently kept UDP+TCP.
    let listen = "127.0.0.1:1080".parse()?;
    let base = |network: &str, transport: &str| -> String {
        format!(
            r#"{{"outbounds":[{{"type":"vless","tag":"v","server":"example.com","server_port":443,"uuid":"a3482e88-686a-4a58-8126-99c9df64b7bf","network":{network}{transport}}}]}}"#
        )
    };
    // network tcp: UDP off, transport raw.
    let config: SingBoxConfig = serde_json::from_str(&base(r#""tcp""#, ""))?;
    let SingBoxClientConfig::Vless(vless) = config.outbounds[0].to_client_config(listen)? else {
        bail!("expected VLESS")
    };
    assert!(!vless.udp);
    // Omitted network: dual.
    let config: SingBoxConfig = serde_json::from_str(
        r#"{"outbounds":[{"type":"vless","tag":"v","server":"example.com","server_port":443,"uuid":"a3482e88-686a-4a58-8126-99c9df64b7bf"}]}"#,
    )?;
    let SingBoxClientConfig::Vless(vless) = config.outbounds[0].to_client_config(listen)? else {
        bail!("expected VLESS")
    };
    assert!(vless.udp);
    // Transport kind comes from transport.type only.
    let config: SingBoxConfig = serde_json::from_str(&base(
        r#""tcp""#,
        r#","transport":{"type":"ws","path":"/ws"}"#,
    ))?;
    let SingBoxClientConfig::Vless(vless) = config.outbounds[0].to_client_config(listen)? else {
        bail!("expected VLESS")
    };
    assert_eq!(vless.transport.kind, VlessTransportKind::WebSocket);
    assert!(!vless.udp);
    // Illegal / transport-shaped / udp-only values fail loudly.
    for network in [r#""ws""#, r#""grpc""#, r#""udp""#, r#""foo""#] {
        let config: SingBoxConfig = serde_json::from_str(&base(network, ""))?;
        assert!(
            config.outbounds[0].to_client_config(listen).is_err(),
            "network {network} must be rejected"
        );
    }
    // AnyTLS network tcp now parses (was: unknown field) and
    // disables UDP; SS illegal network fails.
    let config: SingBoxConfig = serde_json::from_str(
        r#"{"outbounds":[{"type":"anytls","tag":"a","server":"example.com","server_port":443,"password":"secret","network":"tcp","tls":{"enabled":true}}]}"#,
    )?;
    let SingBoxClientConfig::AnyTls(anytls) = config.outbounds[0].to_client_config(listen)? else {
        bail!("expected AnyTLS")
    };
    assert!(!anytls.udp);
    let config: SingBoxConfig = serde_json::from_str(
        r#"{"outbounds":[{"type":"shadowsocks","tag":"s","server":"example.com","server_port":8388,"method":"aes-128-gcm","password":"secret","network":"foo"}]}"#,
    )?;
    assert!(config.outbounds[0].to_client_config(listen).is_err());
    Ok(())
}

#[test]
fn singbox_unknown_placeholder_fields_are_absent() -> Result<()> {
    // audit13 L-10: null/empty unknown fields are placeholders
    // on every surface; false/0 are data and still fail.
    let listen = "127.0.0.1:1080".parse()?;
    let config: SingBoxConfig = serde_json::from_str(
        r#"{"outbounds":[{"type":"vless","tag":"v","server":"example.com","server_port":443,"uuid":"a3482e88-686a-4a58-8126-99c9df64b7bf","detour":null,"bind_interface":"","connect_timeout":{}}]}"#,
    )?;
    assert!(config.outbounds[0].to_client_config(listen).is_ok());
    let config: SingBoxConfig = serde_json::from_str(
        r#"{"outbounds":[{"type":"vless","tag":"v","server":"example.com","server_port":443,"uuid":"a3482e88-686a-4a58-8126-99c9df64b7bf","routing_mark":0}]}"#,
    )?;
    assert!(config.outbounds[0].to_client_config(listen).is_err());
    Ok(())
}

#[test]
fn naive_outbound_network_matrix_audit14() -> Result<()> {
    // M-E: network:"udp" must select QUIC, tcp selects h2,
    // both-spellings and quic+tcp contradictions fail loud,
    // whitespace-padded quic still selects QUIC.
    let build = |extra: &str| -> Result<bool> {
        let json = format!(
            r#"{{"outbounds":[{{"type":"naive","tag":"n","server":"naive.example.com","server_port":443,"username":"u","password":"p","tls":{{"enabled":true}}{extra}}}]}}"#
        );
        let config: SingBoxConfig = serde_json::from_str(&json)?;
        let SingBoxClientConfig::Naive(naive) =
            config.outbounds[0].to_client_config("127.0.0.1:1080".parse()?)?
        else {
            bail!("expected Naive")
        };
        Ok(naive.quic)
    };
    assert!(build(r#","network":"udp""#)?);
    assert!(build(r#","network":" quic ""#)?);
    assert!(!build(r#","network":"tcp""#)?);
    assert!(build(r#","network":"both""#).is_err());
    assert!(build(r#","network":"tcp+udp""#).is_err());
    assert!(build(r#","network":"tcp","quic":true"#).is_err());
    Ok(())
}

#[test]
fn audit17_builtin_tag_shadowed_by_proxy_outbound() -> Result<()> {
    // audit17 M4: a proxy outbound literally tagged "direct"
    // must win over the builtin meaning in rules and final.
    let json = r#"{
      "outbounds": [
        { "type": "vless", "tag": "direct" },
        { "type": "vless", "tag": "block" }
      ],
      "route": {
        "rules": [
          { "domain_suffix": ["example.com"], "outbound": "direct" },
          { "domain_suffix": ["ads.example"], "outbound": "block" }
        ],
        "final": "direct"
      }
    }"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let routes = config.route_table()?;
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("api.example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Proxy("direct".to_string())
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("x.ads.example".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Proxy("block".to_string())
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("unmatched.test".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Proxy("direct".to_string())
    );
    Ok(())
}

#[test]
fn audit24_metadata_placeholder_rules_are_not_catch_all() {
    // M1: metadata condition keys written as placeholders must
    // not silently become unconditional (catch-all) rules.
    for key in [
        "network_is_expensive",
        "network_is_constrained",
        "interface_address",
        "network_interface_address",
        "default_interface_address",
        "preferred_by",
        "source_mac_address",
        "source_hostname",
    ] {
        let json = format!(
            r#"{{"route":{{"rules":[{{"{key}":"","outbound":"direct"}}],"final":"direct"}}}}"#
        );
        let parsed: std::result::Result<SingBoxConfig, _> = serde_json::from_str(&json);
        let rejected = match parsed {
            Ok(config) => config.route_table().is_err(),
            Err(_) => true,
        };
        assert!(rejected, "{key} placeholder rule must be rejected");
    }
    // Bool condition placeholder is a loud error, not absent.
    let json = r#"{"route":{"rules":[{"ip_is_private":"","outbound":"direct"}],"final":"direct"}}"#;
    assert!(serde_json::from_str::<SingBoxConfig>(json).is_err());
    // Logical parent placeholder must not widen to children.
    let json = r#"{"route":{"rules":[{"type":"logical","mode":"and","ip_is_private":"","rules":[{"domain_suffix":["example.com"]}],"outbound":"direct"}],"final":"direct"}}"#;
    let rejected = match serde_json::from_str::<SingBoxConfig>(json) {
        Ok(config) => config.route_table().is_err(),
        Err(_) => true,
    };
    assert!(rejected, "logical parent placeholder must be rejected");
    // Unconditional logical child is rejected.
    let json = r#"{"route":{"rules":[{"type":"logical","mode":"or","rules":[{}],"outbound":"direct"}],"final":"direct"}}"#;
    let config: SingBoxConfig = serde_json::from_str(json).expect("parse");
    assert!(config.route_table().is_err());
}

#[test]
fn audit24_explicit_empty_users_and_bad_alpn_rejected() {
    // M4: users: [] is explicit, not absent.
    let json = r#"{"inbounds":[{"type":"anytls","tag":"in","listen":"127.0.0.1","listen_port":8444,"users":[],"tls":{"enabled":true,"certificate_path":"server.crt","key_path":"server.key"}}]}"#;
    let config: SingBoxConfig = serde_json::from_str(json).expect("parse");
    assert!(config.inbounds[0].to_server_config().is_err());
    // AnyTLS inbound ALPN other than h2 is rejected.
    let json = r#"{"inbounds":[{"type":"anytls","tag":"in","listen":"127.0.0.1","listen_port":8444,"users":[{"password":"pass"}],"tls":{"enabled":true,"certificate_path":"server.crt","key_path":"server.key","alpn":["http/1.1"]}}]}"#;
    let config: SingBoxConfig = serde_json::from_str(json).expect("parse");
    assert!(config.inbounds[0].to_server_config().is_err());
}

#[test]
fn audit28_invert_inline_multi_branch_loud_and_logical_and_rule_set() -> Result<()> {
    // invert + inline set with 2 branches cannot be one flat
    // rule; expanding would negate each branch (near catch-all).
    let json = r#"{"route":{"rule_set":[{"type":"inline","tag":"s","rules":[{"domain_suffix":["a.example"]},{"domain_suffix":["b.example"]}]}],"rules":[{"rule_set":["s"],"invert":true,"outbound":"block"}],"final":"direct"}}"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    assert!(config.route_table().is_err());
    // logical AND child with a single-branch inline rule_set
    // compiles (audit28 M05).
    let json = r#"{"route":{"rule_set":[{"type":"inline","tag":"s","rules":[{"domain_suffix":["example.com"]}]}],"rules":[{"type":"logical","mode":"and","rules":[{"rule_set":["s"]},{"port":[443]}],"outbound":"block"}],"final":"direct"}}"#;
    let config: SingBoxConfig = serde_json::from_str(json)?;
    let routes = config.route_table()?;
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("www.example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Block
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("www.example.com".to_string(), 80),
            RouteNetwork::Tcp
        ),
        RouteDecision::Direct
    );
    Ok(())
}

#[test]
fn audit29_mixed_binary_inline_rule_set_is_or() -> Result<()> {
    // audit29 M04: rule_set ["bin","inl"] is OR; the old
    // compile ANDed the binary group into every inline
    // branch, so only targets in both sets matched.
    let dir = tempfile::tempdir()?;
    fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/srs/testdata/geosite-category-ads-all.srs"
        ),
        dir.path().join("geo.srs"),
    )?;
    let json = r#"{"route":{"rule_set":[{"type":"local","tag":"bin","path":"geo.srs"},{"type":"inline","tag":"inl","rules":[{"domain_suffix":["example.com"]}]}],"rules":[{"rule_set":["bin","inl"],"outbound":"block"}],"final":"direct"}}"#;
    let mut config: SingBoxConfig = serde_json::from_str(json)?;
    config.source_dir = Some(dir.path().to_path_buf());
    let routes = config.route_table()?;
    // Only in the binary set.
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("www.pangle.cn".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Block
    );
    // Only in the inline set.
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("www.example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Block
    );
    assert_eq!(
        routes.decide(
            &ProxyTarget::Domain("www.other.org".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Direct
    );
    // Invert over the mixed OR cannot be expressed flat.
    let json = r#"{"route":{"rule_set":[{"type":"local","tag":"bin","path":"geo.srs"},{"type":"inline","tag":"inl","rules":[{"domain_suffix":["example.com"]}]}],"rules":[{"rule_set":["bin","inl"],"invert":true,"outbound":"block"}],"final":"direct"}}"#;
    let mut config: SingBoxConfig = serde_json::from_str(json)?;
    config.source_dir = Some(dir.path().to_path_buf());
    assert!(config.route_table().is_err());
    Ok(())
}
