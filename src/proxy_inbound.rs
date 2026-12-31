//! SOCKS5 and HTTP proxy *server* inbounds (panel protocols `socks`
//! and `http`, as xbnode builds them for sing-box/xray: one user per
//! panel user with username == password == user UUID).
//!
//! Authentication therefore checks the username/password pair for
//! equality and then authenticates the credential against the
//! [`ProxyCore`], so panel user removal (quota/expire/ban) cuts live
//! sessions through the normal core cancellation path and traffic is
//! billed through the counted relay, exactly like every other
//! protocol server here. Routing goes through
//! [`crate::server_routing`] (sniffing included for TCP, UDP gates
//! for SOCKS UDP ASSOCIATE).

use crate::core::{CoreSession, ProxyCore};
use crate::listener;
use crate::protocol::{ProxyTarget, constant_time_eq, target_name};
use crate::relay::{relay_bidirectional_half_closed_counted, relay_tcp_counted};
use crate::{socks, tls, uot};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEAD_LEN: usize = 16 * 1024;
const SOCKS_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct SocksServerConfig {
    pub listen: SocketAddr,
    /// Standalone servers block private/reserved destinations
    /// (SSRF guard) unless this is set. Ignored when an embedder
    /// installs its own router on the core (NodeRS path).
    pub allow_private_destinations: bool,
    /// Primary credential (username == password). Empty only when
    /// `users` carries every credential or `allow_no_auth` is set.
    pub password: String,
    pub users: Vec<String>,
    /// Explicit username/password pairs (sing-box shape) when they
    /// differ; empty means derive (credential, credential) pairs
    /// from `password` + `users` (panel UUID shape).
    pub user_pairs: Vec<(String, String)>,
    pub tcp: bool,
    pub udp: bool,
    /// Explicitly run an open (unauthenticated) SOCKS server, as a
    /// sing-box socks inbound with no users does. Never inferred
    /// from an empty user list alone: an accidentally empty panel
    /// user set must fail closed, not become an open proxy.
    pub allow_no_auth: bool,
}
impl std::fmt::Debug for SocksServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SocksServerConfig").finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct HttpServerConfig {
    pub listen: SocketAddr,
    /// Standalone servers block private/reserved destinations
    /// (SSRF guard) unless this is set. Ignored when an embedder
    /// installs its own router on the core (NodeRS path).
    pub allow_private_destinations: bool,
    pub password: String,
    pub users: Vec<String>,
    /// See `SocksServerConfig::user_pairs`.
    pub user_pairs: Vec<(String, String)>,
    pub allow_no_auth: bool,
    /// xbnode `http` nodes may enable TLS (HTTPS proxy).
    pub tls: bool,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub certificates: Vec<String>,
    pub key: Option<String>,
}
impl std::fmt::Debug for HttpServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("HttpServerConfig").finish_non_exhaustive()
    }
}

/// Effective (username, password) pairs for a config. Billing
/// credential is the password; duplicate passwords across pairs
/// would make attribution ambiguous, so they are rejected.
fn effective_pairs(
    password: &str,
    users: &[String],
    user_pairs: &[(String, String)],
) -> Result<Vec<(String, String)>> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    if !user_pairs.is_empty() {
        // Fail loud instead of silently ignoring the other
        // credential shape: an operator who set both expects
        // both to work, and the ignored set would be a surprise
        // auth failure (or, with allow_no_auth, an open proxy).
        ensure!(
            password.is_empty() && users.is_empty(),
            "proxy inbound sets both user_pairs and password/users; configure only one credential shape"
        );
        for (username, pair_password) in user_pairs {
            ensure!(
                !username.is_empty() && !pair_password.is_empty(),
                "proxy inbound user pair must not be empty"
            );
            ensure!(
                !pairs.iter().any(|(_, existing)| existing == pair_password),
                "proxy inbound users share a password; billing attribution would be ambiguous"
            );
            ensure!(
                !pairs.iter().any(|(existing, _)| existing == username),
                "proxy inbound duplicate username"
            );
            pairs.push((username.clone(), pair_password.clone()));
        }
        return Ok(pairs);
    }
    if !password.is_empty() {
        pairs.push((password.to_string(), password.to_string()));
    }
    for user in users {
        ensure!(
            !user.is_empty(),
            "proxy inbound user credential must not be empty"
        );
        if !pairs.iter().any(|(_, existing)| existing == user) {
            pairs.push((user.clone(), user.clone()));
        }
    }
    Ok(pairs)
}

#[cfg(test)]
fn core_from_credentials(
    password: &str,
    users: &[String],
    allow_no_auth: bool,
) -> Result<ProxyCore> {
    core_from_pairs(&effective_pairs(password, users, &[])?, allow_no_auth)
}

fn core_from_pairs(pairs: &[(String, String)], allow_no_auth: bool) -> Result<ProxyCore> {
    ensure!(
        allow_no_auth || !pairs.is_empty(),
        "proxy inbound requires at least one user credential (or explicit allow_no_auth)"
    );
    // User id is the username (panel: the UUID), never "default":
    // standalone billing must attribute to the real user.
    ProxyCore::new(
        pairs
            .iter()
            .map(|(username, password)| {
                crate::core::CoreUser::password(username.clone(), password.clone())
            })
            .collect(),
    )
}

/// Authenticate a username/password pair against the configured
/// pairs (panel shape username == password == UUID is the derived
/// special case). A mismatched pair is rejected even when the
/// password alone names a valid user, so one user's credential
/// cannot be presented under another name.
async fn authenticate_pair(
    core: &ProxyCore,
    pairs: &[(String, String)],
    allow_no_auth: bool,
    username: &str,
    password: &str,
    peer: SocketAddr,
) -> Result<CoreSession> {
    if allow_no_auth && core.known_credentials().is_empty() {
        return Ok(CoreSession::disabled_with_core(core));
    }
    // Panel with_core shape: config pairs empty but the core
    // carries credentials; derive (credential, credential).
    let derived;
    let pairs = if pairs.is_empty() && !core.known_credentials().is_empty() {
        derived = core
            .known_credentials()
            .iter()
            .map(|credential| (credential.clone(), credential.clone()))
            .collect::<Vec<_>>();
        &derived
    } else {
        pairs
    };
    // Constant-time over every pair, both compares always
    // evaluated: no early exit revealing which pair matched.
    let mut matched = false;
    for (expected_user, expected_password) in pairs {
        let user_ok = constant_time_eq(username.as_bytes(), expected_user.as_bytes());
        let password_ok = constant_time_eq(password.as_bytes(), expected_password.as_bytes());
        matched |= user_ok & password_ok;
    }
    ensure!(matched, "proxy inbound username/password pair mismatch");
    core.authenticate_from(password, peer).await
}

fn auth_required(core: &ProxyCore, allow_no_auth: bool) -> bool {
    !(allow_no_auth && core.known_credentials().is_empty())
}

/// allow_no_auth combined with configured credentials is a
/// misconfiguration, not a mode: previously pairs were ignored
/// and (with an empty core) the inbound silently became an
/// open proxy. Refuse to start.
fn validate_no_auth_conflict(
    allow_no_auth: bool,
    pairs: &[(String, String)],
    core: &ProxyCore,
) -> Result<()> {
    ensure!(
        !allow_no_auth || (pairs.is_empty() && core.known_credentials().is_empty()),
        "proxy inbound allow_no_auth conflicts with configured credentials; remove allow_no_auth or the credentials"
    );
    Ok(())
}

// ---------------------------------------------------------------- SOCKS

pub async fn run_socks_server(config: SocksServerConfig) -> Result<()> {
    let pairs = effective_pairs(&config.password, &config.users, &config.user_pairs)?;
    let core = core_from_pairs(&pairs, config.allow_no_auth)?;
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_socks_server_with_core(config, core).await
}

pub async fn run_socks_server_with_core(config: SocksServerConfig, core: ProxyCore) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind SOCKS server listener on {}", config.listen))?;
    run_socks_server_listener_with_core(listener, config, core).await
}

pub async fn run_socks_server_listener_with_core(
    listener: TcpListener,
    config: SocksServerConfig,
    core: ProxyCore,
) -> Result<()> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    let pairs = Arc::new(effective_pairs(
        &config.password,
        &config.users,
        &config.user_pairs,
    )?);
    ensure!(
        config.tcp || config.udp,
        "SOCKS server must enable TCP CONNECT or UDP ASSOCIATE"
    );
    validate_no_auth_conflict(config.allow_no_auth, &pairs, &core)?;
    if !auth_required(&core, config.allow_no_auth) {
        tracing::warn!(
            "SOCKS server on {} runs without authentication",
            config.listen
        );
    }
    tracing::info!(
        "SOCKS server listening on socks5://{}",
        listener.local_addr()?
    );
    loop {
        let (stream, peer) = match listener::accept_client(&listener).await {
            Ok(v) => v,
            Err(listener::AcceptError::Cancelled) => return Ok(()),
            Err(listener::AcceptError::Io(error)) => {
                return Err(error).context("accept SOCKS server client");
            }
        };
        let Some(admission) = crate::admission::try_admit(peer) else {
            continue;
        };
        let config = config.clone();
        let core = core.clone();
        let pairs = pairs.clone();
        tokio::spawn(async move {
            let _admission = admission;
            if let Err(error) = handle_socks_server_client(stream, config, core, peer, pairs).await
            {
                crate::gated_warn!("SOCKS server client {peer} failed: {error:?}");
            }
        });
    }
}

async fn handle_socks_server_client(
    mut stream: TcpStream,
    config: SocksServerConfig,
    core: ProxyCore,
    peer: SocketAddr,
    pairs: Arc<Vec<(String, String)>>,
) -> Result<()> {
    let session = timeout(
        HANDSHAKE_TIMEOUT,
        socks_server_handshake(&mut stream, &config, &core, peer, &pairs),
    )
    .await
    .context("SOCKS server handshake timed out")??;
    let (command, target) = timeout(HANDSHAKE_TIMEOUT, read_socks_server_request(&mut stream))
        .await
        .context("SOCKS server request timed out")??;
    match command {
        SocksCommand::Connect => {
            if !config.tcp {
                let _ = socks::write_reply(&mut stream, socks::REPLY_COMMAND_NOT_SUPPORTED).await;
                bail!("SOCKS server CONNECT is disabled by config (network=udp)");
            }
            let remote = match crate::server_routing::dial_tcp_routed(
                &session,
                &target,
                &mut stream,
            )
            .await
            {
                Ok(remote) => remote,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut stream, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            socks::write_reply(&mut stream, socks::REPLY_SUCCEEDED).await?;
            tracing::debug!("SOCKS server proxying {}", target_name(&target));
            // Half-close draining relay: a client FIN must not
            // truncate the response still in flight. Bare-TCP
            // remotes take the splice relay, which now drains
            // the sibling direction on EOF the same way;
            // wrapped remotes use the generic half-close relay.
            match crate::server_routing::into_tcp_stream(remote) {
                Ok(remote) => relay_tcp_counted(stream, remote, session, "SOCKS server").await,
                Err(mut remote) => {
                    relay_bidirectional_half_closed_counted(
                        &mut stream,
                        &mut remote,
                        session,
                        "SOCKS server",
                    )
                    .await
                }
            }
        }
        SocksCommand::UdpAssociate => {
            if !config.udp {
                let _ = socks::write_reply(&mut stream, socks::REPLY_COMMAND_NOT_SUPPORTED).await;
                bail!("SOCKS server UDP associate is disabled by config");
            }
            handle_socks_udp_associate(stream, session, peer).await
        }
    }
}

enum SocksCommand {
    Connect,
    UdpAssociate,
}

async fn socks_server_handshake(
    stream: &mut TcpStream,
    config: &SocksServerConfig,
    core: &ProxyCore,
    peer: SocketAddr,
    pairs: &[(String, String)],
) -> Result<CoreSession> {
    let mut header = [0u8; 2];
    stream
        .read_exact(&mut header)
        .await
        .context("read SOCKS greeting")?;
    ensure!(header[0] == 0x05, "only SOCKS5 is supported");
    ensure!(header[1] > 0, "SOCKS greeting offers no auth methods");
    let mut methods = vec![0u8; header[1] as usize];
    stream
        .read_exact(&mut methods)
        .await
        .context("read SOCKS methods")?;
    let required = auth_required(core, config.allow_no_auth);
    if required {
        if !methods.contains(&0x02) {
            let _ = stream.write_all(&[0x05, 0xff]).await;
            bail!("SOCKS client did not offer username/password authentication");
        }
        stream
            .write_all(&[0x05, 0x02])
            .await
            .context("write SOCKS method response")?;
    } else if methods.contains(&0x00) {
        stream
            .write_all(&[0x05, 0x00])
            .await
            .context("write SOCKS method response")?;
        return Ok(CoreSession::disabled_with_core(core));
    } else if methods.contains(&0x02) {
        // No-auth server, client insists on user/pass: accept and
        // ignore the presented pair (sing-box no-user behaviour).
        stream
            .write_all(&[0x05, 0x02])
            .await
            .context("write SOCKS method response")?;
    } else {
        let _ = stream.write_all(&[0x05, 0xff]).await;
        bail!("SOCKS client offered no acceptable auth method");
    }
    // RFC 1929 username/password subnegotiation.
    let mut version = [0u8; 1];
    stream
        .read_exact(&mut version)
        .await
        .context("read SOCKS auth version")?;
    ensure!(
        version[0] == 0x01,
        "unsupported SOCKS auth subnegotiation version {}",
        version[0]
    );
    let username = read_len_prefixed(stream, "SOCKS username").await?;
    let password = read_len_prefixed(stream, "SOCKS password").await?;
    let username = String::from_utf8(username).context("decode SOCKS username")?;
    let password = String::from_utf8(password).context("decode SOCKS password")?;
    match authenticate_pair(
        core,
        pairs,
        config.allow_no_auth,
        &username,
        &password,
        peer,
    )
    .await
    {
        Ok(session) => {
            stream
                .write_all(&[0x01, 0x00])
                .await
                .context("write SOCKS auth success")?;
            Ok(session)
        }
        Err(error) => {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            Err(error).context("SOCKS authentication failed")
        }
    }
}

async fn read_len_prefixed(stream: &mut TcpStream, label: &str) -> Result<Vec<u8>> {
    let mut len = [0u8; 1];
    stream
        .read_exact(&mut len)
        .await
        .with_context(|| format!("read {label} length"))?;
    let mut value = vec![0u8; len[0] as usize];
    stream
        .read_exact(&mut value)
        .await
        .with_context(|| format!("read {label}"))?;
    Ok(value)
}

async fn read_socks_server_request(stream: &mut TcpStream) -> Result<(SocksCommand, ProxyTarget)> {
    let mut request = [0u8; 4];
    stream
        .read_exact(&mut request)
        .await
        .context("read SOCKS request")?;
    ensure!(request[0] == 0x05, "invalid SOCKS version");
    ensure!(request[2] == 0x00, "invalid SOCKS reserved byte");
    let command = match request[1] {
        0x01 => SocksCommand::Connect,
        0x03 => SocksCommand::UdpAssociate,
        other => {
            let _ = socks::write_reply(stream, socks::REPLY_COMMAND_NOT_SUPPORTED).await;
            bail!("unsupported SOCKS command: {other}");
        }
    };
    let target = match request[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream
                .read_exact(&mut ip)
                .await
                .context("read SOCKS IPv4 target")?;
            let port = read_port(stream).await?;
            ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        0x03 => {
            let host = read_len_prefixed(stream, "SOCKS domain target").await?;
            ensure!(!host.is_empty(), "SOCKS domain target is empty");
            let port = read_port(stream).await?;
            ProxyTarget::Domain(
                String::from_utf8(host).context("decode SOCKS domain target")?,
                port,
            )
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream
                .read_exact(&mut ip)
                .await
                .context("read SOCKS IPv6 target")?;
            let port = read_port(stream).await?;
            ProxyTarget::Ip(SocketAddr::new(IpAddr::V6(ip.into()), port))
        }
        other => {
            let _ = socks::write_reply(stream, socks::REPLY_ADDRESS_TYPE_NOT_SUPPORTED).await;
            bail!("unsupported SOCKS address type: {other}");
        }
    };
    Ok((command, target))
}

async fn read_port(stream: &mut TcpStream) -> Result<u16> {
    let mut port = [0u8; 2];
    stream
        .read_exact(&mut port)
        .await
        .context("read SOCKS target port")?;
    Ok(u16::from_be_bytes(port))
}

async fn handle_socks_udp_associate(
    mut control: TcpStream,
    session: CoreSession,
    peer: SocketAddr,
) -> Result<()> {
    // The accepted control stream's local address is the interface
    // the client actually reached; binding the UDP association
    // there makes the reply address reachable for remote clients
    // (replying 127.0.0.1 would send them to themselves).
    let bind_ip = match control.local_addr()?.ip() {
        ip if ip.is_unspecified() => match peer.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        },
        ip => ip,
    };
    let udp = Arc::new(
        UdpSocket::bind(SocketAddr::new(bind_ip, 0))
            .await
            .with_context(|| format!("bind SOCKS UDP associate socket on {bind_ip}:0"))?,
    );
    // Outbound NAT socket (dual-stack where available), honoring
    // the node router per packet including proxy outbounds.
    let outbound = Arc::new(
        crate::server_routing::RoutedUdpSocket::bind_dual_stack()
            .await
            .context("bind SOCKS UDP outbound socket")?,
    );
    socks::write_reply_with_bind(&mut control, socks::REPLY_SUCCEEDED, udp.local_addr()?).await?;

    let client_addr = Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));
    // Downlink source filtering lives in RoutedUdpSocket: it
    // records every destination actually sent to (for domain
    // targets, the full resolution set; for proxy-routed
    // targets, the forwarded target) and drops replies from
    // anywhere else before they reach this loop, so they are
    // neither forwarded nor billed. The old per-association
    // allow-list here could not represent domain targets and
    // degraded to "accept everything once any domain flow was
    // seen, forever" — that bypass is gone.
    // Monotonic: a wall-clock step must not kill (or immortalize)
    // the association.
    let last_activity = Arc::new(Mutex::new(Instant::now()));
    let uplink = {
        let udp = udp.clone();
        let outbound = outbound.clone();
        let client_addr = client_addr.clone();
        let session = session.clone();
        let last_activity = last_activity.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let (read, from) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive SOCKS UDP packet")?;
                // Only the authenticated control peer may use the
                // association; the first datagram locks its address.
                if !crate::protocol::udp_peer_allowed(Some(peer.ip()), from.ip()) {
                    continue;
                }
                let (target, payload) = match uot::parse_socks_udp_packet(&buffer[..read]) {
                    Ok(parsed) => parsed,
                    Err(error) => {
                        tracing::debug!(?error, "discard invalid SOCKS UDP packet");
                        continue;
                    }
                };
                {
                    let mut locked = client_addr.lock().await;
                    match *locked {
                        None => *locked = Some(from),
                        Some(addr) if addr != from => continue,
                        _ => {}
                    }
                }
                *last_activity.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                if let Err(error) = outbound
                    .send_routed_counted(&session, &target, payload)
                    .await
                {
                    tracing::debug!(?error, target = %target_name(&target), "send SOCKS UDP payload failed");
                }
            }
        }
    };
    let downlink = {
        let udp = udp.clone();
        let outbound = outbound.clone();
        let client_addr = client_addr.clone();
        let session = session.clone();
        let last_activity = last_activity.clone();
        async move {
            loop {
                // Already source-filtered by RoutedUdpSocket
                // (see above); via_proxy is informational here.
                let (source, payload, _via_proxy) = outbound
                    .recv_tagged()
                    .await
                    .context("receive SOCKS UDP response")?;
                let Some(client) = *client_addr.lock().await else {
                    continue;
                };
                let source = match source {
                    ProxyTarget::Ip(addr) => {
                        ProxyTarget::Ip(crate::protocol::canonicalize_socket_addr(addr))
                    }
                    domain => domain,
                };
                *last_activity.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                let packet = uot::encode_socks_udp_packet(&source, &payload)?;
                session.record_download(payload.len()).await?;
                if let Err(error) = udp.send_to(&packet, client).await {
                    session.unrecord_download(payload.len());
                    return Err(error).context("send SOCKS UDP response");
                }
            }
        }
    };
    let control_closed = async {
        let mut buffer = [0u8; 1];
        loop {
            match control.read(&mut buffer).await {
                Ok(0) => return Ok::<(), anyhow::Error>(()),
                Ok(_) => continue,
                Err(error) => return Err(error).context("read SOCKS UDP control connection"),
            }
        }
    };
    // Idle only when BOTH directions are quiet: per-direction
    // receive timeouts killed associations with one-way traffic.
    let idle_expired = async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            if last_activity
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .elapsed()
                > SOCKS_UDP_IDLE_TIMEOUT
            {
                return Ok::<(), anyhow::Error>(());
            }
        }
    };
    tokio::select! {
        _ = session.cancelled() => bail!("core session cancelled"),
        result = uplink => result,
        result = downlink => result,
        result = control_closed => result,
        result = idle_expired => result,
    }
}

// ----------------------------------------------------------------- HTTP

pub async fn run_http_server(config: HttpServerConfig) -> Result<()> {
    let pairs = effective_pairs(&config.password, &config.users, &config.user_pairs)?;
    let core = core_from_pairs(&pairs, config.allow_no_auth)?;
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_http_server_with_core(config, core).await
}

pub async fn run_http_server_with_core(config: HttpServerConfig, core: ProxyCore) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind HTTP proxy server listener on {}", config.listen))?;
    run_http_server_listener_with_core(listener, config, core).await
}

pub async fn run_http_server_listener_with_core(
    listener: TcpListener,
    config: HttpServerConfig,
    core: ProxyCore,
) -> Result<()> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    let acceptor = if config.tls {
        let (certs, key) = tls::server_identity(
            tls::present_path(&config.cert_path),
            tls::present_path(&config.key_path),
            &config.certificates,
            config.key.as_deref(),
            "HTTP proxy server TLS",
        )?;
        let mut tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("build HTTP proxy TLS server config")?;
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Some(TlsAcceptor::from(Arc::new(tls_config)))
    } else {
        None
    };
    let pairs = Arc::new(effective_pairs(
        &config.password,
        &config.users,
        &config.user_pairs,
    )?);
    validate_no_auth_conflict(config.allow_no_auth, &pairs, &core)?;
    if !auth_required(&core, config.allow_no_auth) {
        tracing::warn!(
            "HTTP proxy server on {} runs without authentication",
            config.listen
        );
    }
    tracing::info!(
        "HTTP proxy server listening on {}://{}",
        if config.tls { "https" } else { "http" },
        listener.local_addr()?
    );
    loop {
        let (stream, peer) = match listener::accept_client(&listener).await {
            Ok(v) => v,
            Err(listener::AcceptError::Cancelled) => return Ok(()),
            Err(listener::AcceptError::Io(error)) => {
                return Err(error).context("accept HTTP proxy client");
            }
        };
        let Some(admission) = crate::admission::try_admit(peer) else {
            continue;
        };
        let config = config.clone();
        let core = core.clone();
        let acceptor = acceptor.clone();
        let pairs = pairs.clone();
        tokio::spawn(async move {
            let _admission = admission;
            let result = match acceptor {
                Some(acceptor) => match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(stream)) => {
                        handle_http_server_client(stream, config, core, peer, pairs).await
                    }
                    Ok(Err(error)) => Err(error).context("HTTP proxy TLS handshake"),
                    Err(_) => Err(anyhow::anyhow!("HTTP proxy TLS handshake timed out")),
                },
                None => handle_http_server_client(stream, config, core, peer, pairs).await,
            };
            if let Err(error) = result {
                crate::gated_warn!("HTTP proxy client {peer} failed: {error:?}");
            }
        });
    }
}

struct HttpRequestHead {
    method: String,
    target: String,
    version: String,
    headers: Vec<(String, String)>,
    pending: Vec<u8>,
}

impl HttpRequestHead {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

async fn handle_http_server_client<S>(
    mut stream: S,
    config: HttpServerConfig,
    core: ProxyCore,
    peer: SocketAddr,
    pairs: Arc<Vec<(String, String)>>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let head = match timeout(HANDSHAKE_TIMEOUT, read_http_head(&mut stream)).await {
        Ok(Ok(head)) => head,
        Ok(Err(error)) => {
            let _ = write_http_status(&mut stream, 400, "Bad Request", &[]).await;
            return Err(error);
        }
        Err(_) => bail!("HTTP proxy request head timed out"),
    };
    // Authentication first: never dial for unauthenticated clients.
    let session = match http_authenticate(&head, &config, &core, peer, &pairs).await {
        Ok(session) => session,
        Err(error) => {
            let _ = write_http_status(
                &mut stream,
                407,
                "Proxy Authentication Required",
                &[("Proxy-Authenticate", "Basic realm=\"aerion\"")],
            )
            .await;
            return Err(error);
        }
    };
    if head.method.eq_ignore_ascii_case("CONNECT") {
        let target = match parse_authority(&head.target) {
            Ok(target) => target,
            Err(error) => {
                let _ = write_http_status(&mut stream, 400, "Bad Request", &[]).await;
                return Err(error);
            }
        };
        let mut remote =
            match crate::server_routing::dial_tcp_routed_prefix(&session, &target, &head.pending)
                .await
            {
                Ok(remote) => remote,
                Err(error) => {
                    let code = socks::reply_code_for_proxy_error(&error);
                    let (http_code, reason, proxy_err) = socks::http_status_for_reply_code(code);
                    let _ = write_http_status(
                        &mut stream,
                        http_code,
                        reason,
                        &[("Proxy-Status", &format!("aerion; error={proxy_err}"))],
                    )
                    .await;
                    return Err(error);
                }
            };
        write_http_status(&mut stream, 200, "Connection Established", &[]).await?;
        tracing::debug!("HTTP proxy CONNECT {}", target_name(&target));
        // Bytes already read past the head are tunnel payload: relay
        // them through the counted path by chaining them in front of
        // the client stream.
        let (reader, writer) = tokio::io::split(stream);
        let reader = std::io::Cursor::new(head.pending).chain(reader);
        let (remote_reader, remote_writer) = tokio::io::split(&mut remote);
        return relay_split_half_closed(reader, writer, remote_reader, remote_writer, session)
            .await;
    }
    // Plain HTTP forwarding: absolute-form target required.
    let (target, origin_form) = match parse_absolute_form(&head.target) {
        Ok(parsed) => parsed,
        Err(error) => {
            let _ = write_http_status(&mut stream, 400, "Bad Request", &[]).await;
            return Err(error);
        }
    };
    let mut remote =
        match crate::server_routing::dial_tcp_routed_prefix(&session, &target, &head.pending).await
        {
            Ok(remote) => remote,
            Err(error) => {
                let code = socks::reply_code_for_proxy_error(&error);
                let (http_code, reason, proxy_err) = socks::http_status_for_reply_code(code);
                let _ = write_http_status(
                    &mut stream,
                    http_code,
                    reason,
                    &[("Proxy-Status", &format!("aerion; error={proxy_err}"))],
                )
                .await;
                return Err(error);
            }
        };
    // Rewrite to origin-form, strip proxy headers, force close so a
    // single request/response exchange delimits the relay (no
    // cross-target keep-alive reuse through one dial).
    let mut forwarded = format!("{} {} {}\r\n", head.method, origin_form, head.version);
    // Strip hop-by-hop headers, including any header named by
    // the Connection header's token list. Transfer-Encoding is
    // kept deliberately: the chunked body is relayed raw, and
    // stripping it would corrupt framing; single-request +
    // Connection: close bounds smuggling.
    let connection_tokens: Vec<String> = head
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| {
            value
                .split(',')
                .map(|token| token.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .collect();
    let mut has_host = false;
    for (name, value) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "connection"
            || lower == "keep-alive"
            || lower.starts_with("proxy-")
            || connection_tokens.contains(&lower)
        {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        forwarded.push_str(&format!("{name}: {value}\r\n"));
    }
    if !has_host {
        forwarded.push_str(&format!("Host: {}\r\n", target_name(&target)));
    }
    forwarded.push_str("Connection: close\r\n\r\n");
    session.record_upload(forwarded.len()).await?;
    if let Err(error) = remote.write_all(forwarded.as_bytes()).await {
        session.unrecord_upload(forwarded.len());
        return Err(error).context("write forwarded HTTP request head");
    }
    tracing::debug!("HTTP proxy {} {}", head.method, target_name(&target));
    let (reader, writer) = tokio::io::split(stream);
    let reader = std::io::Cursor::new(head.pending).chain(reader);
    let (remote_reader, remote_writer) = tokio::io::split(&mut remote);
    // Half-close draining: the client may FIN after its request
    // while the response is still in flight.
    relay_split_half_closed(reader, writer, remote_reader, remote_writer, session).await
}

async fn relay_split_half_closed<LR, LW, RR, RW>(
    left_reader: LR,
    left_writer: LW,
    right_reader: RR,
    right_writer: RW,
    session: CoreSession,
) -> Result<()>
where
    LR: AsyncRead + Unpin,
    LW: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    RW: AsyncWrite + Unpin,
{
    // Reuse the counted half-close relay via a joined duplex pair is
    // overkill; relay.rs exposes the split form only internally, so
    // join halves back through tokio::io::join.
    let mut left = tokio::io::join(left_reader, left_writer);
    let mut right = tokio::io::join(right_reader, right_writer);
    relay_bidirectional_half_closed_counted(&mut left, &mut right, session, "HTTP proxy").await
}

async fn http_authenticate(
    head: &HttpRequestHead,
    config: &HttpServerConfig,
    core: &ProxyCore,
    peer: SocketAddr,
    pairs: &[(String, String)],
) -> Result<CoreSession> {
    if !auth_required(core, config.allow_no_auth) {
        return Ok(CoreSession::disabled_with_core(core));
    }
    let header = head
        .header("proxy-authorization")
        .context("HTTP proxy request is missing Proxy-Authorization")?;
    let header = header.trim();
    let encoded = header
        .get(..6)
        .filter(|scheme| scheme.eq_ignore_ascii_case("basic "))
        .map(|_| &header[6..])
        .context("HTTP proxy authorization must use Basic")?;
    let decoded = BASE64_STANDARD
        .decode(encoded.trim())
        .context("decode HTTP proxy Basic credentials")?;
    let decoded = String::from_utf8(decoded).context("decode HTTP proxy credentials as UTF-8")?;
    let (username, password) = decoded
        .split_once(':')
        .context("HTTP proxy credentials must be username:password")?;
    authenticate_pair(core, pairs, config.allow_no_auth, username, password, peer).await
}

async fn read_http_head<S>(stream: &mut S) -> Result<HttpRequestHead>
where
    S: AsyncRead + Unpin,
{
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
        ensure!(
            buffer.len() <= MAX_HTTP_HEAD_LEN,
            "HTTP proxy request head is too large"
        );
        let read = stream
            .read(&mut chunk)
            .await
            .context("read HTTP proxy request head")?;
        ensure!(read > 0, "HTTP proxy client closed before request head");
        buffer.extend_from_slice(&chunk[..read]);
    };
    ensure!(
        head_end <= MAX_HTTP_HEAD_LEN,
        "HTTP proxy request head is too large"
    );
    let pending = buffer.split_off(head_end + 4);
    let text =
        std::str::from_utf8(&buffer[..head_end]).context("decode HTTP proxy request head")?;
    let mut lines = text.lines();
    let request_line = lines.next().context("HTTP proxy request line is missing")?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .context("HTTP proxy method is missing")?
        .to_string();
    let target = parts
        .next()
        .context("HTTP proxy target is missing")?
        .to_string();
    let version = parts
        .next()
        .context("HTTP proxy version is missing")?
        .to_string();
    ensure!(
        parts.next().is_none(),
        "HTTP proxy request line has trailing fields"
    );
    ensure!(
        method.bytes().all(|b| b.is_ascii_graphic() && b != b':'),
        "invalid HTTP proxy method"
    );
    ensure!(
        target.bytes().all(|b| b.is_ascii_graphic()),
        "invalid HTTP proxy target"
    );
    ensure!(
        matches!(version.as_str(), "HTTP/1.0" | "HTTP/1.1"),
        "unsupported HTTP proxy version {version}"
    );
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .with_context(|| format!("invalid HTTP proxy header line: {line}"))?;
        let name = name.trim();
        // RFC 9110 token; graphic-but-separator names (a(b, a@b)
        // are parsed differently by origins.
        ensure!(
            !name.is_empty()
                && name.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(
                            b,
                            b'!' | b'#'
                                | b'$'
                                | b'%'
                                | b'&'
                                | b'\''
                                | b'*'
                                | b'+'
                                | b'-'
                                | b'.'
                                | b'^'
                                | b'_'
                                | b'`'
                                | b'|'
                                | b'~'
                        )
                }),
            "invalid HTTP proxy header name"
        );
        // Control bytes (tab excepted) would survive into the
        // forwarded head and inject/split headers at the origin.
        ensure!(
            value
                .bytes()
                .all(|b| b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0x80),
            "invalid HTTP proxy header value"
        );
        // Singleton headers: duplicates are smuggling shapes
        // (which copy auth/routing honours is undefined).
        if matches!(
            name.to_ascii_lowercase().as_str(),
            "host" | "proxy-authorization" | "content-length"
        ) && headers
            .iter()
            .any(|(existing, _): &(String, String)| existing.eq_ignore_ascii_case(name))
        {
            bail!("duplicate HTTP proxy {name} header");
        }
        headers.push((name.to_string(), value.trim().to_string()));
    }
    Ok(HttpRequestHead {
        method,
        target,
        version,
        headers,
        pending,
    })
}

fn parse_authority(authority: &str) -> Result<ProxyTarget> {
    let authority = authority.trim();
    ensure!(!authority.is_empty(), "CONNECT authority is empty");
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .with_context(|| format!("invalid bracketed CONNECT authority {authority}"))?;
        let port = tail
            .strip_prefix(':')
            .with_context(|| format!("CONNECT authority is missing port: {authority}"))?;
        (host, port)
    } else {
        let (host, port) = authority
            .rsplit_once(':')
            .with_context(|| format!("CONNECT authority must be host:port: {authority}"))?;
        ensure!(
            !host.contains(':'),
            "IPv6 CONNECT authority must use [addr]:port form: {authority}"
        );
        (host, port)
    };
    ensure!(!host.trim().is_empty(), "CONNECT authority host is empty");
    ensure!(
        !authority.contains('@'),
        "CONNECT authority must not contain userinfo"
    );
    let port = port
        .parse::<u16>()
        .with_context(|| format!("parse CONNECT authority port: {authority}"))?;
    ensure!(port != 0, "CONNECT authority port must not be 0");
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ProxyTarget::Ip(SocketAddr::new(ip, port)));
    }
    let target = ProxyTarget::Domain(host.to_string(), port);
    target.validate()?;
    Ok(target)
}

/// Parse `http://host[:port][/path?query]` into dial target +
/// origin-form. https absolute-form is rejected: TLS targets must
/// use CONNECT (as with sing-box/xray HTTP inbounds).
fn parse_absolute_form(target: &str) -> Result<(ProxyTarget, String)> {
    let rest = target.strip_prefix("http://").with_context(|| {
        format!("HTTP proxy target must be absolute-form http:// or CONNECT: {target}")
    })?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    ensure!(
        !authority.contains('@'),
        "HTTP proxy target userinfo is not supported"
    );
    let target = if authority.contains(':') || authority.starts_with('[') {
        parse_authority(authority)?
    } else {
        ensure!(!authority.is_empty(), "HTTP proxy target host is empty");
        match authority.parse::<IpAddr>() {
            Ok(ip) => ProxyTarget::Ip(SocketAddr::new(ip, 80)),
            Err(_) => ProxyTarget::Domain(authority.to_string(), 80),
        }
    };
    target.validate()?;
    // Fragments are client-side only; never forward one.
    let path = path.split('#').next().unwrap_or("/");
    Ok((target, path.to_string()))
}

async fn write_http_status<S>(
    stream: &mut S,
    code: u16,
    reason: &str,
    headers: &[(&str, &str)],
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut response = format!("HTTP/1.1 {code} {reason}\r\n");
    for (name, value) in headers {
        response.push_str(&format!("{name}: {value}\r\n"));
    }
    response.push_str("Content-Length: 0\r\n\r\n");
    stream
        .write_all(response.as_bytes())
        .await
        .context("write HTTP proxy response")
}

#[cfg(test)]
mod tests;
