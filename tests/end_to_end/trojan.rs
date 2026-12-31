use super::helpers::*;
use aerion::vless_transport::VlessTransportConfig;
use aerion::{
    TrojanClientConfig, TrojanServerConfig, run_trojan_client_listener, run_trojan_server,
};

#[tokio::test]
async fn socks_client_reaches_tcp_target_through_trojan_server() -> Result<()> {
    tls::init_crypto();

    let echo_listener = TcpListener::bind("127.0.0.1:0").await?;
    let echo_addr = echo_listener.local_addr()?;
    let echo_task = tokio::spawn(async move {
        let (mut stream, _) = echo_listener.accept().await?;
        let mut buffer = [0u8; 64];
        let read = stream.read(&mut buffer).await?;
        stream.write_all(&buffer[..read]).await?;
        Ok::<(), std::io::Error>(())
    });

    let temp = tempfile::tempdir()?;
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_path = temp.path().join("trojan.crt");
    let key_path = temp.path().join("trojan.key");
    std::fs::write(&cert_path, certified.cert.pem())?;
    std::fs::write(&key_path, certified.signing_key.serialize_pem())?;

    let server_addr = unused_tcp_addr()?;
    let server_task = tokio::spawn(run_trojan_server(TrojanServerConfig {
        allow_private_destinations: true,
        listen: server_addr,
        password: "unused-password".to_string(),
        users: vec!["test-password".to_string()],
        cert_path,
        key_path,
        certificates: Vec::new(),
        key: None,
        transport: VlessTransportConfig::tcp(),
        ech: None,
        reality: None,
        fallback: TrojanServerConfig::default_fallback(),
        multiplex: Default::default(),
    }));

    let client_listener = TcpListener::bind("127.0.0.1:0").await?;
    let client_addr = client_listener.local_addr()?;
    let client_task = tokio::spawn(run_trojan_client_listener(
        client_listener,
        TrojanClientConfig {
            listen: client_addr,
            server_host: "127.0.0.1".to_string(),
            server_port: server_addr.port(),
            password: "test-password".to_string(),
            sni: "localhost".to_string(),
            insecure: true,
            ca_cert_paths: Vec::new(),
            ca_certificates: Vec::new(),
            disable_system_roots: false,
            pinned_cert_sha256: Vec::new(),
            udp: true,
            client_fingerprint: None,
            reality: None,
            transport: VlessTransportConfig::tcp(),
            multiplex: Default::default(),
            mux_pool: None,
        },
        None,
    ));

    let result = timeout(
        Duration::from_secs(5),
        socks_echo(client_addr, echo_addr, b"hello trojan"),
    )
    .await
    .context("Trojan TCP end-to-end test timed out")
    .and_then(|inner| inner);

    client_task.abort();
    server_task.abort();
    if result.is_ok() {
        echo_task.await??;
    } else {
        echo_task.abort();
    }
    result
}

#[tokio::test]
async fn socks_client_reaches_tcp_target_through_trojan_websocket_server() -> Result<()> {
    tls::init_crypto();

    let echo_listener = TcpListener::bind("127.0.0.1:0").await?;
    let echo_addr = echo_listener.local_addr()?;
    let echo_task = tokio::spawn(async move {
        let (mut stream, _) = echo_listener.accept().await?;
        let mut buffer = [0u8; 64];
        let read = stream.read(&mut buffer).await?;
        stream.write_all(&buffer[..read]).await?;
        Ok::<(), std::io::Error>(())
    });

    let temp = tempfile::tempdir()?;
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_path = temp.path().join("trojan-ws.crt");
    let key_path = temp.path().join("trojan-ws.key");
    std::fs::write(&cert_path, certified.cert.pem())?;
    std::fs::write(&key_path, certified.signing_key.serialize_pem())?;
    let transport = VlessTransportConfig::websocket(Some("/trojan".to_string()), None, Vec::new());

    let server_addr = unused_tcp_addr()?;
    let server_task = tokio::spawn(run_trojan_server(TrojanServerConfig {
        allow_private_destinations: true,
        listen: server_addr,
        password: "unused-password".to_string(),
        users: vec!["test-password".to_string()],
        cert_path,
        key_path,
        certificates: Vec::new(),
        key: None,
        transport: transport.clone(),
        ech: None,
        reality: None,
        fallback: TrojanServerConfig::default_fallback(),
        multiplex: Default::default(),
    }));

    let client_listener = TcpListener::bind("127.0.0.1:0").await?;
    let client_addr = client_listener.local_addr()?;
    let client_task = tokio::spawn(run_trojan_client_listener(
        client_listener,
        TrojanClientConfig {
            listen: client_addr,
            server_host: "127.0.0.1".to_string(),
            server_port: server_addr.port(),
            password: "test-password".to_string(),
            sni: "localhost".to_string(),
            insecure: true,
            ca_cert_paths: Vec::new(),
            ca_certificates: Vec::new(),
            disable_system_roots: false,
            pinned_cert_sha256: Vec::new(),
            udp: true,
            client_fingerprint: None,
            reality: None,
            transport,
            multiplex: Default::default(),
            mux_pool: None,
        },
        None,
    ));

    let result = timeout(
        Duration::from_secs(5),
        socks_echo(client_addr, echo_addr, b"hello trojan ws"),
    )
    .await
    .context("Trojan WebSocket TCP end-to-end test timed out")
    .and_then(|inner| inner);

    client_task.abort();
    server_task.abort();
    if result.is_ok() {
        echo_task.await??;
    } else {
        echo_task.abort();
    }
    result
}

#[tokio::test]
async fn socks_client_reaches_tcp_target_through_trojan_reality() -> Result<()> {
    use aerion::{RealityClientConfig, RealityServerConfig};
    use x25519_dalek::{PublicKey, StaticSecret};
    tls::init_crypto();

    let echo_listener = TcpListener::bind("127.0.0.1:0").await?;
    let echo_addr = echo_listener.local_addr()?;
    let echo_task = tokio::spawn(async move {
        let (mut stream, _) = echo_listener.accept().await?;
        let mut buffer = [0u8; 64];
        let read = stream.read(&mut buffer).await?;
        stream.write_all(&buffer[..read]).await?;
        Ok::<(), std::io::Error>(())
    });

    // REALITY dest: unauthenticated probes land here.
    let dest_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dest_addr = dest_listener.local_addr()?;
    let dest_task = tokio::spawn(async move {
        let (mut stream, _) = dest_listener.accept().await?;
        let mut buffer = [0u8; 1024];
        let read = stream.read(&mut buffer).await?;
        assert!(
            String::from_utf8_lossy(&buffer[..read]).starts_with("GET / HTTP/1.1"),
            "fallback must receive the probe verbatim"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await?;
        Ok::<(), std::io::Error>(())
    });

    let server_private = StaticSecret::from([42u8; 32]);
    let server_public = PublicKey::from(&server_private).to_bytes();
    let short_id = [0xa1, 0xb2, 0, 0, 0, 0, 0, 0];

    let server_addr = unused_tcp_addr()?;
    let server_task = tokio::spawn(run_trojan_server(TrojanServerConfig {
        allow_private_destinations: true,
        listen: server_addr,
        password: "test-password".to_string(),
        users: Vec::new(),
        cert_path: Default::default(),
        key_path: Default::default(),
        certificates: Vec::new(),
        key: None,
        transport: VlessTransportConfig::tcp(),
        ech: None,
        reality: Some(RealityServerConfig {
            server_name: "127.0.0.1".to_string(),
            server_port: dest_addr.port(),
            server_names: vec!["localhost".to_string()],
            private_key: server_private.to_bytes(),
            short_ids: vec![short_id],
            alpn_protocols: Vec::new(),
            max_time_diff_secs: 60,
            min_client_version: None,
            max_client_version: None,
            fallback_limit: Default::default(),
        }),
        fallback: TrojanServerConfig::default_fallback(),
        multiplex: Default::default(),
    }));

    // Unauthenticated probe is proxied to the REALITY dest.
    let probe = timeout(Duration::from_secs(5), async {
        // The server task binds asynchronously; retry briefly.
        let mut stream = loop {
            match TcpStream::connect(server_addr).await {
                Ok(stream) => break stream,
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        };
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await?;
        Ok::<_, anyhow::Error>(response)
    })
    .await
    .context("Trojan REALITY fallback probe timed out")??;
    assert!(
        String::from_utf8_lossy(&probe).contains("200 OK"),
        "probe response: {}",
        String::from_utf8_lossy(&probe)
    );
    dest_task.await??;

    let client_listener = TcpListener::bind("127.0.0.1:0").await?;
    let client_addr = client_listener.local_addr()?;
    let client_task = tokio::spawn(run_trojan_client_listener(
        client_listener,
        TrojanClientConfig {
            listen: client_addr,
            server_host: "127.0.0.1".to_string(),
            server_port: server_addr.port(),
            password: "test-password".to_string(),
            sni: "localhost".to_string(),
            insecure: false,
            ca_cert_paths: Vec::new(),
            ca_certificates: Vec::new(),
            disable_system_roots: false,
            pinned_cert_sha256: Vec::new(),
            udp: true,
            client_fingerprint: None,
            reality: Some(RealityClientConfig {
                public_key: server_public,
                short_id,
            }),
            transport: VlessTransportConfig::tcp(),
            multiplex: Default::default(),
            mux_pool: None,
        },
        None,
    ));

    let result = timeout(
        Duration::from_secs(5),
        socks_echo(client_addr, echo_addr, b"hello trojan reality"),
    )
    .await
    .context("Trojan REALITY TCP end-to-end test timed out")
    .and_then(|inner| inner);

    client_task.abort();
    server_task.abort();
    if result.is_ok() {
        echo_task.await??;
    } else {
        echo_task.abort();
    }
    result
}

#[tokio::test]
async fn socks_client_reaches_tcp_target_through_trojan_http_header() -> Result<()> {
    tls::init_crypto();

    let echo_listener = TcpListener::bind("127.0.0.1:0").await?;
    let echo_addr = echo_listener.local_addr()?;
    let echo_task = tokio::spawn(async move {
        let (mut stream, _) = echo_listener.accept().await?;
        let mut buffer = [0u8; 64];
        let read = stream.read(&mut buffer).await?;
        stream.write_all(&buffer[..read]).await?;
        Ok::<(), std::io::Error>(())
    });

    let temp = tempfile::tempdir()?;
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_path = temp.path().join("trojan-header.crt");
    let key_path = temp.path().join("trojan-header.key");
    std::fs::write(&cert_path, certified.cert.pem())?;
    std::fs::write(&key_path, certified.signing_key.serialize_pem())?;

    let header = aerion::TcpHttpHeaderOptions::parse_xray_header(&serde_json::json!({
        "type": "http",
        "request": {
            "path": ["/"],
            "method": "GET",
            "headers": {},
            "version": "1.1"
        },
        "response": { "reason": "OK", "status": "200", "version": "1.1" }
    }))?
    .context("header options")?;
    let transport = VlessTransportConfig::tcp_http_header(header)?;

    let server_addr = unused_tcp_addr()?;
    let server_task = tokio::spawn(run_trojan_server(TrojanServerConfig {
        allow_private_destinations: true,
        listen: server_addr,
        password: "test-password".to_string(),
        users: Vec::new(),
        cert_path,
        key_path,
        certificates: Vec::new(),
        key: None,
        transport: transport.clone(),
        ech: None,
        reality: None,
        fallback: TrojanServerConfig::default_fallback(),
        multiplex: Default::default(),
    }));

    let client_listener = TcpListener::bind("127.0.0.1:0").await?;
    let client_addr = client_listener.local_addr()?;
    let client_task = tokio::spawn(run_trojan_client_listener(
        client_listener,
        TrojanClientConfig {
            listen: client_addr,
            server_host: "127.0.0.1".to_string(),
            server_port: server_addr.port(),
            password: "test-password".to_string(),
            sni: "localhost".to_string(),
            insecure: true,
            ca_cert_paths: Vec::new(),
            ca_certificates: Vec::new(),
            disable_system_roots: false,
            pinned_cert_sha256: Vec::new(),
            udp: true,
            client_fingerprint: None,
            reality: None,
            transport,
            multiplex: Default::default(),
            mux_pool: None,
        },
        None,
    ));

    let result = timeout(
        Duration::from_secs(5),
        socks_echo(client_addr, echo_addr, b"hello trojan header"),
    )
    .await
    .context("Trojan HTTP header TCP end-to-end test timed out")
    .and_then(|inner| inner);

    client_task.abort();
    server_task.abort();
    if result.is_ok() {
        echo_task.await??;
    } else {
        echo_task.abort();
    }
    result
}
