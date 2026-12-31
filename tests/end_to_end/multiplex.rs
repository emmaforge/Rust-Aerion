//! End-to-end sing-mux multiplex over each carrying protocol the
//! panel offers it on (VLESS / VMess / Trojan), for each mux
//! protocol (smux / yamux / h2mux), with and without padding.
//! Real traffic: concurrent SOCKS streams carrying 128 KiB each
//! through one multiplexed carrying connection pool.

use super::helpers::*;
use aerion::sing_mux::{MultiplexClientOptions, MultiplexServerOptions, MuxProtocol};
use aerion::vless_transport::VlessTransportConfig;
use aerion::{
    TrojanClientConfig, TrojanServerConfig, VlessClientConfig, VlessServerConfig,
    VmessClientConfig, VmessServerConfig, run_trojan_client_listener, run_trojan_server,
    run_vless_client_listener, run_vless_server, run_vmess_client_listener, run_vmess_server,
};

const USER_ID: &str = "a3482e88-686a-4a58-8126-99c9df64b7bf";

async fn spawn_echo_server() -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
                let _ = writer.shutdown().await;
            });
        }
    });
    Ok(addr)
}

/// Drive `streams` concurrent SOCKS connections, each echoing
/// `size` patterned bytes, through the client listener.
async fn concurrent_socks_echo(
    client_addr: SocketAddr,
    echo_addr: SocketAddr,
    streams: u8,
    size: usize,
) -> Result<()> {
    let mut tasks = Vec::new();
    for index in 0..streams {
        tasks.push(tokio::spawn(async move {
            let payload: Vec<u8> = (0..size as u32)
                .map(|i| ((i + u32::from(index) * 37) % 251) as u8)
                .collect();
            // The carrying server may still be binding; retry the
            // SOCKS handshake briefly instead of racing it.
            let mut last_error = None;
            for _ in 0..50 {
                match socks_echo_once(client_addr, echo_addr, &payload).await {
                    Ok(()) => return Ok::<(), anyhow::Error>(()),
                    Err(error) => {
                        last_error = Some(error);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
            Err(last_error.expect("at least one attempt"))
        }));
    }
    for task in tasks {
        task.await??;
    }
    Ok(())
}

async fn socks_echo_once(
    client_addr: SocketAddr,
    echo_addr: SocketAddr,
    payload: &[u8],
) -> Result<()> {
    let mut socks = TcpStream::connect(client_addr).await?;
    socks.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting = [0u8; 2];
    socks.read_exact(&mut greeting).await?;
    anyhow::ensure!(greeting == [0x05, 0x00], "unexpected SOCKS greeting");
    write_socks_connect(&mut socks, echo_addr).await?;
    let mut reply = [0u8; 10];
    socks.read_exact(&mut reply).await?;
    anyhow::ensure!(reply[1] == 0x00, "SOCKS connect failed: {reply:?}");
    let (mut reader, mut writer) = socks.into_split();
    let write_payload = payload.to_vec();
    // Do not half-close before the echo is read: keep the write
    // side open until the echo returns so the test does not rely
    // on half-close drain behaviour of the client relay.
    let write_task = tokio::spawn(async move {
        writer.write_all(&write_payload).await?;
        std::future::pending::<std::io::Result<()>>().await
    });
    let mut echoed = vec![0u8; payload.len()];
    reader.read_exact(&mut echoed).await?;
    anyhow::ensure!(echoed == payload, "echo payload mismatch");
    write_task.abort();
    Ok(())
}

fn server_options(padding: bool) -> MultiplexServerOptions {
    MultiplexServerOptions {
        enabled: true,
        padding,
        ..Default::default()
    }
}

fn client_options(protocol: MuxProtocol, padding: bool) -> MultiplexClientOptions {
    MultiplexClientOptions {
        enabled: true,
        protocol,
        max_connections: 2,
        max_streams: 4,
        padding,
        ..Default::default()
    }
}

const MATRIX: [(MuxProtocol, bool); 4] = [
    (MuxProtocol::Smux, false),
    (MuxProtocol::Yamux, false),
    (MuxProtocol::H2mux, false),
    (MuxProtocol::Yamux, true),
];

#[tokio::test]
async fn multiplex_over_vless_all_protocols() -> Result<()> {
    tls::init_crypto();
    let echo_addr = spawn_echo_server().await?;
    for (protocol, padding) in MATRIX {
        let server_addr = unused_tcp_addr()?;
        let server_task = tokio::spawn(run_vless_server(VlessServerConfig {
            allow_private_destinations: true,
            listen: server_addr,
            user_id: USER_ID.to_string(),
            users: Vec::new(),
            tls: false,
            cert_path: Default::default(),
            key_path: Default::default(),
            certificates: Vec::new(),
            key: None,
            flow: String::new(),
            reality: None,
            transport: VlessTransportConfig::tcp(),
            ech: None,
            decryption: String::new(),
            multiplex: server_options(padding),
        }));
        let client_listener = TcpListener::bind("127.0.0.1:0").await?;
        let client_addr = client_listener.local_addr()?;
        let client_task = tokio::spawn(run_vless_client_listener(
            client_listener,
            VlessClientConfig {
                listen: client_addr,
                server_host: "127.0.0.1".to_string(),
                server_port: server_addr.port(),
                user_id: USER_ID.to_string(),
                tls: false,
                sni: String::new(),
                insecure: false,
                ca_cert_paths: Vec::new(),
                ca_certificates: Vec::new(),
                disable_system_roots: false,
                pinned_cert_sha256: Vec::new(),
                flow: String::new(),
                packet_encoding: "packet".to_string(),
                mux: false,
                udp: true,
                client_fingerprint: None,
                reality: None,
                transport: VlessTransportConfig::tcp(),
                encryption: None,
                multiplex: client_options(protocol, padding),
                mux_pool: None,
            },
            None,
        ));
        let result = timeout(
            Duration::from_secs(30),
            concurrent_socks_echo(client_addr, echo_addr, 4, 128 * 1024),
        )
        .await
        .with_context(|| format!("VLESS multiplex {protocol:?} padding={padding} timed out"))
        .and_then(|inner| inner);
        client_task.abort();
        server_task.abort();
        result?;
    }
    Ok(())
}

#[tokio::test]
async fn multiplex_over_vmess_all_protocols() -> Result<()> {
    tls::init_crypto();
    let echo_addr = spawn_echo_server().await?;
    for (protocol, padding) in MATRIX {
        let server_addr = unused_tcp_addr()?;
        let server_task = tokio::spawn(run_vmess_server(VmessServerConfig {
            allow_private_destinations: true,
            listen: server_addr,
            user_id: USER_ID.to_string(),
            users: Vec::new(),
            tls: false,
            cert_path: None,
            key_path: None,
            certificates: Vec::new(),
            key: None,
            transport: VlessTransportConfig::tcp(),
            ech: None,
            multiplex: server_options(padding),
        }));
        let client_listener = TcpListener::bind("127.0.0.1:0").await?;
        let client_addr = client_listener.local_addr()?;
        let client_task = tokio::spawn(run_vmess_client_listener(
            client_listener,
            VmessClientConfig {
                listen: client_addr,
                server_host: "127.0.0.1".to_string(),
                server_port: server_addr.port(),
                user_id: USER_ID.to_string(),
                security: "aes-128-gcm".to_string(),
                packet_encoding: String::new(),
                udp: true,
                tls: false,
                sni: String::new(),
                insecure: false,
                ca_cert_paths: Vec::new(),
                ca_certificates: Vec::new(),
                disable_system_roots: false,
                pinned_cert_sha256: Vec::new(),
                client_fingerprint: None,
                transport: VlessTransportConfig::tcp(),
                multiplex: client_options(protocol, padding),
                mux_pool: None,
            },
        ));
        let result = timeout(
            Duration::from_secs(30),
            concurrent_socks_echo(client_addr, echo_addr, 4, 128 * 1024),
        )
        .await
        .with_context(|| format!("VMess multiplex {protocol:?} padding={padding} timed out"))
        .and_then(|inner| inner);
        client_task.abort();
        server_task.abort();
        result?;
    }
    Ok(())
}

#[tokio::test]
async fn multiplex_over_trojan_all_protocols() -> Result<()> {
    tls::init_crypto();
    let echo_addr = spawn_echo_server().await?;
    let temp = tempfile::tempdir()?;
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_path = temp.path().join("trojan-mux.crt");
    let key_path = temp.path().join("trojan-mux.key");
    std::fs::write(&cert_path, certified.cert.pem())?;
    std::fs::write(&key_path, certified.signing_key.serialize_pem())?;
    for (protocol, padding) in MATRIX {
        let server_addr = unused_tcp_addr()?;
        let server_task = tokio::spawn(run_trojan_server(TrojanServerConfig {
            allow_private_destinations: true,
            listen: server_addr,
            password: "test-password".to_string(),
            users: Vec::new(),
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
            certificates: Vec::new(),
            key: None,
            transport: VlessTransportConfig::tcp(),
            ech: None,
            reality: None,
            fallback: TrojanServerConfig::default_fallback(),
            multiplex: server_options(padding),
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
                multiplex: client_options(protocol, padding),
                mux_pool: None,
            },
            None,
        ));
        let result = timeout(
            Duration::from_secs(30),
            concurrent_socks_echo(client_addr, echo_addr, 4, 128 * 1024),
        )
        .await
        .with_context(|| format!("Trojan multiplex {protocol:?} padding={padding} timed out"))
        .and_then(|inner| inner);
        client_task.abort();
        server_task.abort();
        result?;
    }
    Ok(())
}
