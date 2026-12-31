//! Traffic-exhaustion cutoff: when the panel removes a user
//! (quota exhausted / expired / banned), the removal reaches the
//! core as `replace_users` without that user. Existing
//! authenticated connections must be terminated promptly and new
//! connections with the removed credential rejected, while other
//! users keep working.

use super::helpers::*;
use aerion::core::{CoreUser, ProxyCore};
use aerion::vless_transport::VlessTransportConfig;
use aerion::{VlessServerConfig, run_vless_server_with_core};
use std::path::PathBuf;
use std::time::Instant;

const ALICE: &str = "a3482e88-686a-4a58-8126-99c9df64b7bf";
const BOB: &str = "b3482e88-686a-4a58-8126-99c9df64b7bf";

fn uuid_bytes(text: &str) -> [u8; 16] {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("uuid hex");
    }
    out
}

async fn spawn_echo() -> Result<(SocketAddr, tokio::task::JoinHandle<Result<()>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await?;
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
        #[allow(unreachable_code)]
        Ok(())
    });
    Ok((addr, task))
}

async fn spawn_server(
    core: ProxyCore,
) -> Result<(SocketAddr, tokio::task::JoinHandle<Result<()>>)> {
    let addr = unused_tcp_addr()?;
    let task = tokio::spawn(run_vless_server_with_core(
        VlessServerConfig {
            allow_private_destinations: true,
            listen: addr,
            user_id: ALICE.to_string(),
            users: vec![BOB.to_string()],
            tls: false,
            cert_path: PathBuf::new(),
            key_path: PathBuf::new(),
            certificates: Vec::new(),
            key: None,
            flow: String::new(),
            reality: None,
            transport: VlessTransportConfig::tcp(),
            ech: None,
            decryption: String::new(),
            multiplex: Default::default(),
        },
        core,
    ));
    // Wait until the listener accepts.
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return Ok((addr, task));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    anyhow::bail!("VLESS server did not start listening")
}

/// Open a raw VLESS TCP connection to `target`; returns the stream
/// after the response header, or an error if the server rejects it.
async fn vless_connect(server: SocketAddr, user: &str, target: SocketAddr) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(server).await?;
    let SocketAddr::V4(target) = target else {
        anyhow::bail!("target must be IPv4");
    };
    let mut request = vec![0u8]; // version
    request.extend_from_slice(&uuid_bytes(user));
    request.push(0); // addons length
    request.push(1); // CMD_TCP
    request.extend_from_slice(&target.port().to_be_bytes());
    request.push(1); // ATYP IPv4
    request.extend_from_slice(&target.ip().octets());
    stream.write_all(&request).await?;
    let mut header = [0u8; 2];
    timeout(Duration::from_secs(2), stream.read_exact(&mut header))
        .await
        .context("VLESS response header timed out")??;
    anyhow::ensure!(header == [0, 0], "bad VLESS response header {header:?}");
    Ok(stream)
}

#[tokio::test]
async fn removed_user_existing_connection_cut_and_new_rejected() -> Result<()> {
    let (echo_addr, echo_task) = spawn_echo().await?;
    let core = ProxyCore::new(vec![
        CoreUser::password("1", ALICE),
        CoreUser::password("2", BOB),
    ])?;
    let (server_addr, server_task) = spawn_server(core.clone()).await?;

    // Alice establishes a connection and exchanges traffic.
    let mut alice = vless_connect(server_addr, ALICE, echo_addr).await?;
    alice.write_all(b"hello").await?;
    let mut buf = [0u8; 5];
    timeout(Duration::from_secs(2), alice.read_exact(&mut buf)).await??;
    assert_eq!(&buf, b"hello");

    // Bob too, to prove retained users are untouched.
    let mut bob = vless_connect(server_addr, BOB, echo_addr).await?;
    bob.write_all(b"world").await?;
    timeout(Duration::from_secs(2), bob.read_exact(&mut buf)).await??;
    assert_eq!(&buf, b"world");

    // Panel removes alice (quota exhausted): the same call the
    // panel-sync path makes. Her idle-but-open connection must be
    // terminated promptly even though no traffic is flowing.
    let started = Instant::now();
    core.replace_users(vec![CoreUser::password("2", BOB)])?;
    let mut byte = [0u8; 1];
    let read = timeout(Duration::from_secs(2), alice.read(&mut byte))
        .await
        .context("removed user's connection was not terminated within 2s")?;
    let latency = started.elapsed();
    match read {
        Ok(0) => {}
        Ok(n) => anyhow::bail!("removed user received {n} more bytes after cutoff"),
        Err(_) => {} // reset is also a termination
    }
    eprintln!("cutoff latency (replace_users -> connection closed): {latency:?}");
    assert!(
        latency < Duration::from_secs(1),
        "cutoff too slow: {latency:?}"
    );

    // New connections with alice's credential are rejected.
    assert!(
        vless_connect(server_addr, ALICE, echo_addr).await.is_err(),
        "removed user must not open new connections"
    );

    // Bob's existing connection still works and he can reconnect.
    bob.write_all(b"again").await?;
    timeout(Duration::from_secs(2), bob.read_exact(&mut buf)).await??;
    assert_eq!(&buf, b"again");
    let mut bob2 = vless_connect(server_addr, BOB, echo_addr).await?;
    bob2.write_all(b"twice").await?;
    timeout(Duration::from_secs(2), bob2.read_exact(&mut buf)).await??;
    assert_eq!(&buf, b"twice");

    server_task.abort();
    echo_task.abort();
    Ok(())
}

/// Idle VLESS UDP association must also die on removal, not linger
/// until the next packet. Ignored where UDP loopback is blocked
/// (sandbox sendto EPERM); run explicitly on a real host.
#[tokio::test]
#[ignore = "needs UDP loopback sendto; run with --ignored on a real host"]
async fn removed_user_idle_udp_association_cut() -> Result<()> {
    let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let udp_addr = udp_echo.local_addr()?;
    let echo_task = tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        loop {
            let (read, peer) = udp_echo.recv_from(&mut buffer).await?;
            udp_echo.send_to(&buffer[..read], peer).await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    });
    let core = ProxyCore::new(vec![CoreUser::password("1", ALICE)])?;
    let (server_addr, server_task) = spawn_server(core.clone()).await?;

    // Raw VLESS CMD_UDP to the echo target.
    let mut stream = TcpStream::connect(server_addr).await?;
    let SocketAddr::V4(target) = udp_addr else {
        anyhow::bail!("target must be IPv4");
    };
    let mut request = vec![0u8];
    request.extend_from_slice(&uuid_bytes(ALICE));
    request.push(0);
    request.push(2); // CMD_UDP
    request.extend_from_slice(&target.port().to_be_bytes());
    request.push(1);
    request.extend_from_slice(&target.ip().octets());
    stream.write_all(&request).await?;
    let mut header = [0u8; 2];
    timeout(Duration::from_secs(2), stream.read_exact(&mut header)).await??;
    assert_eq!(header, [0, 0]);
    // One UDP roundtrip: u16be length + payload each way.
    stream.write_all(&[0, 4]).await?;
    stream.write_all(b"ping").await?;
    let mut len = [0u8; 2];
    timeout(Duration::from_secs(2), stream.read_exact(&mut len)).await??;
    let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
    timeout(Duration::from_secs(2), stream.read_exact(&mut payload)).await??;
    assert_eq!(&payload, b"ping");

    // Remove the user while the association is idle: the stream
    // must close without waiting for another packet.
    let started = Instant::now();
    core.replace_users(Vec::new())?;
    let mut byte = [0u8; 1];
    let read = timeout(Duration::from_secs(2), stream.read(&mut byte))
        .await
        .context("idle UDP association was not terminated within 2s")?;
    eprintln!("UDP cutoff latency: {:?}", started.elapsed());
    match read {
        Ok(0) | Err(_) => {}
        Ok(n) => anyhow::bail!("removed user received {n} more bytes after cutoff"),
    }

    server_task.abort();
    echo_task.abort();
    Ok(())
}
