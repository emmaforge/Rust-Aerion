use aerion::config::{
    AerionFileConfig, ClientFileConfig, FileConfig, ServerFileConfig,
    default_heartbeat_interval_secs, load_config,
};
use aerion::http_connect::{
    HttpConnectInboundConfig, HttpProxyClientConfig, run_http_connect_listener,
    run_http_proxy_client, run_http_proxy_client_listener,
};
use aerion::hysteria::HysteriaServerConfig;
use aerion::hysteria2::{Hysteria2ClientConfig, Hysteria2ServerConfig};
use aerion::mieru::{
    MieruClientConfig, MieruServerConfig, MieruTrafficPattern, MieruTransport, parse_mieru_user,
};
use aerion::naive::{NaiveClientConfig, NaiveServerConfig};
use aerion::padding::PaddingScheme;
use aerion::proxy_inbound::{HttpServerConfig, SocksServerConfig};
use aerion::tuic::{TuicClientConfig, TuicServerConfig, parse_tuic_user};
use aerion::tun::{
    DEFAULT_TUN_MTU, TunCancellationToken, TunConfig, TunDnsStrategy, TunVerbosity, run_tun,
};
use aerion::vless_transport::VlessTransportConfig;
use aerion::{
    ClientConfig, MihomoClientConfig, RealityClientConfig, RealityServerConfig, RouteClientConfig,
    RouteDecision, RouteProxyConfig, RouteTable, ServerConfig, ShadowsocksClientConfig,
    ShadowsocksServerConfig, SingBoxClientConfig, SingBoxConfig, SingBoxOutbound,
    SingBoxServerConfig, SocksProxyClientConfig, TrojanClientConfig, TrojanServerConfig,
    VlessClientConfig, VlessServerConfig, VmessClientConfig, VmessServerConfig, XrayClientConfig,
    XrayOutbound, XrayServerConfig, run_client, run_client_listener, run_http_server,
    run_hysteria_server, run_hysteria2_client, run_hysteria2_client_listener, run_hysteria2_server,
    run_mieru_client, run_mieru_client_listener, run_mieru_server, run_naive_client,
    run_naive_client_listener, run_naive_server, run_route_client, run_route_client_listener,
    run_route_proxy, run_server, run_shadowsocks_client, run_shadowsocks_client_listener,
    run_shadowsocks_server, run_socks_proxy_client, run_socks_proxy_client_listener,
    run_socks_server, run_trojan_client, run_trojan_client_listener, run_trojan_server,
    run_tuic_client, run_tuic_client_listener, run_tuic_server, run_vless_client,
    run_vless_client_listener, run_vless_server, run_vmess_client, run_vmess_client_listener,
    run_vmess_server, tls,
};
use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "aerion")]
#[command(about = "Pure Rust proxy core with client and server modes")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Run {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        listen: Option<SocketAddr>,
    },
    Tun {
        #[arg(long)]
        proxy: String,
        #[arg(long)]
        tun: Option<String>,
        #[arg(long = "tun-fd")]
        tun_fd: Option<i32>,
        #[arg(long = "close-fd-on-drop", conflicts_with = "no_close_fd_on_drop")]
        close_fd_on_drop: bool,
        #[arg(long = "no-close-fd-on-drop")]
        no_close_fd_on_drop: bool,
        #[arg(long, conflicts_with = "no_setup")]
        setup: bool,
        #[arg(long = "no-setup")]
        no_setup: bool,
        #[arg(long, default_value_t = DEFAULT_TUN_MTU)]
        mtu: u16,
        #[arg(long, default_value = "direct")]
        dns: TunDnsStrategy,
        #[arg(long = "dns-addr", default_value = "8.8.8.8")]
        dns_addr: IpAddr,
        #[arg(long = "virtual-dns-pool", default_value = "198.18.0.0/15")]
        virtual_dns_pool: String,
        #[arg(long = "bypass")]
        bypass: Vec<String>,
        #[arg(long, conflicts_with = "no_ipv6")]
        ipv6: bool,
        #[arg(long = "no-ipv6")]
        no_ipv6: bool,
        #[arg(long, default_value = "info")]
        verbosity: TunVerbosity,
        #[arg(long = "tcp-timeout", default_value_t = 600)]
        tcp_timeout_secs: u64,
        #[arg(long = "udp-timeout", default_value_t = 10)]
        udp_timeout_secs: u64,
        #[arg(long = "max-sessions", default_value_t = 200)]
        max_sessions: usize,
        #[arg(
            long = "exit-on-fatal-error",
            conflicts_with = "no_exit_on_fatal_error"
        )]
        exit_on_fatal_error: bool,
        #[arg(long = "no-exit-on-fatal-error")]
        no_exit_on_fatal_error: bool,
        #[arg(long = "packet-information", conflicts_with = "no_packet_information")]
        packet_information: bool,
        #[arg(long = "no-packet-information")]
        no_packet_information: bool,
    },
    HttpConnect {
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
        #[arg(long = "upstream-socks")]
        upstream_socks: SocketAddr,
    },
    Client {
        #[arg(long, default_value = "127.0.0.1:1080")]
        listen: SocketAddr,
        #[arg(long)]
        server: String,
        #[arg(
            long,
            help = "password (visible in process list; prefer a config file)"
        )]
        password: String,
        #[arg(long)]
        sni: Option<String>,
        #[arg(long)]
        insecure: bool,
        #[arg(long = "padding-line")]
        padding_scheme: Vec<String>,
        #[arg(long, default_value_t = default_heartbeat_interval_secs(), value_parser = parse_heartbeat_secs)]
        heartbeat_interval_secs: u64,
    },
    Server {
        #[arg(long, default_value = "0.0.0.0:8443")]
        listen: SocketAddr,
        #[arg(
            long,
            help = "password (visible in process list; prefer a config file)"
        )]
        password: String,
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "user")]
        users: Vec<String>,
        #[arg(long = "padding-line")]
        padding_scheme: Vec<String>,
        #[arg(long, default_value_t = default_heartbeat_interval_secs(), value_parser = parse_heartbeat_secs)]
        heartbeat_interval_secs: u64,
        #[arg(
            long = "allow-private-destinations",
            help = "allow clients to reach private/reserved destinations (default: blocked)"
        )]
        allow_private_destinations: bool,
    },
    Hysteria2Client {
        #[arg(long, default_value = "127.0.0.1:1080")]
        listen: SocketAddr,
        #[arg(long)]
        server: String,
        #[arg(
            long,
            help = "password (visible in process list; prefer a config file)"
        )]
        password: String,
        #[arg(long)]
        sni: Option<String>,
        #[arg(long)]
        insecure: bool,
        #[arg(long = "certificate-fingerprint")]
        certificate_fingerprint: Option<String>,
        #[arg(long = "ca-cert")]
        ca_cert_paths: Vec<PathBuf>,
        #[arg(long)]
        obfs: Option<String>,
        #[arg(long = "obfs-password")]
        obfs_password: Option<String>,
        #[arg(long = "upload-bandwidth")]
        upload_bandwidth: Option<u64>,
        #[arg(long = "download-bandwidth")]
        download_bandwidth: Option<u64>,
        #[arg(long, default_value_t = true, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
        udp: bool,
        #[arg(long = "congestion-control", default_value = "bbr")]
        congestion_control: String,
    },
    Hysteria2Server {
        #[arg(long, default_value = "0.0.0.0:8443")]
        listen: SocketAddr,
        #[arg(
            long,
            help = "password (visible in process list; prefer a config file)"
        )]
        password: String,
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "user")]
        users: Vec<String>,
        #[arg(long)]
        obfs: Option<String>,
        #[arg(long = "obfs-password")]
        obfs_password: Option<String>,
        #[arg(long = "upload-bandwidth")]
        upload_bandwidth: Option<u64>,
        #[arg(long, default_value_t = true, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
        udp: bool,
        #[arg(long, default_value = "0")]
        cc_rx: String,
        #[arg(long = "congestion-control", default_value = "bbr")]
        congestion_control: String,
        #[arg(long = "auth-timeout", default_value_t = 10, value_parser = parse_auth_timeout_secs)]
        auth_timeout: u64,
        #[arg(
            long = "allow-private-destinations",
            help = "allow clients to reach private/reserved destinations (default: blocked)"
        )]
        allow_private_destinations: bool,
    },
    MieruClient {
        #[arg(long, default_value = "127.0.0.1:1080")]
        listen: SocketAddr,
        #[arg(long)]
        server: String,
        #[arg(long, default_value = "default")]
        username: String,
        #[arg(
            long,
            help = "password (visible in process list; prefer a config file)"
        )]
        password: String,
        #[arg(long, default_value_t = 1400, value_parser = parse_mtu)]
        mtu: usize,
        #[arg(long, default_value = "tcp")]
        transport: String,
    },
    MieruServer {
        #[arg(long, default_value = "0.0.0.0:8964")]
        listen: SocketAddr,
        #[arg(long, default_value = "default")]
        username: String,
        #[arg(
            long,
            help = "password (visible in process list; prefer a config file)"
        )]
        password: String,
        #[arg(long = "user")]
        users: Vec<String>,
        #[arg(long, default_value_t = 1400, value_parser = parse_mtu)]
        mtu: usize,
        #[arg(long = "user-hint-mandatory")]
        user_hint_mandatory: bool,
        #[arg(long, default_value = "tcp")]
        transport: String,
        #[arg(
            long = "allow-private-destinations",
            help = "allow clients to reach private/reserved destinations (default: blocked)"
        )]
        allow_private_destinations: bool,
    },
    TuicClient {
        #[arg(long, default_value = "127.0.0.1:1080")]
        listen: SocketAddr,
        #[arg(long)]
        server: String,
        #[arg(long)]
        uuid: String,
        #[arg(
            long,
            help = "password (visible in process list; prefer a config file)"
        )]
        password: String,
        #[arg(long)]
        sni: Option<String>,
        #[arg(long)]
        insecure: bool,
        #[arg(long, default_value_t = true, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
        udp: bool,
        #[arg(long = "udp-relay-mode", default_value = "native")]
        udp_relay_mode: String,
        #[arg(long = "congestion-control", default_value = "cubic")]
        congestion_control: String,
        #[arg(long = "alpn")]
        alpn_protocols: Vec<String>,
        #[arg(long, default_value_t = default_heartbeat_interval_secs(), value_parser = parse_heartbeat_secs)]
        heartbeat_interval_secs: u64,
    },
    TuicServer {
        #[arg(long, default_value = "0.0.0.0:443")]
        listen: SocketAddr,
        #[arg(long)]
        uuid: String,
        #[arg(
            long,
            help = "password (visible in process list; prefer a config file)"
        )]
        password: String,
        #[arg(long = "user")]
        users: Vec<String>,
        #[arg(long)]
        cert: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value_t = true, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
        udp: bool,
        #[arg(long = "congestion-control", default_value = "cubic")]
        congestion_control: String,
        #[arg(long = "alpn")]
        alpn_protocols: Vec<String>,
        #[arg(long, default_value_t = default_heartbeat_interval_secs(), value_parser = parse_heartbeat_secs)]
        heartbeat_interval_secs: u64,
        #[arg(
            long = "allow-private-destinations",
            help = "allow clients to reach private/reserved destinations (default: blocked)"
        )]
        allow_private_destinations: bool,
    },
}

fn parse_heartbeat_secs(value: &str) -> std::result::Result<u64, String> {
    let parsed: u64 = value
        .parse()
        .map_err(|_| format!("invalid heartbeat: {value}"))?;
    // Same range the AnyTLS client/server validate (1..=3600);
    // the CLI used to accept up to 7 days and then fail later.
    if (1..=3600).contains(&parsed) {
        Ok(parsed)
    } else {
        Err("heartbeat must be between 1 and 3600 seconds".to_string())
    }
}

fn parse_auth_timeout_secs(value: &str) -> std::result::Result<u64, String> {
    let parsed: u64 = value
        .parse()
        .map_err(|_| format!("invalid auth timeout: {value}"))?;
    if (1..=24 * 3600).contains(&parsed) {
        Ok(parsed)
    } else {
        Err(format!(
            "auth timeout must be between 1 and {} seconds",
            24 * 3600
        ))
    }
}

fn parse_mtu(value: &str) -> std::result::Result<usize, String> {
    let parsed: usize = value.parse().map_err(|_| format!("invalid mtu: {value}"))?;
    // Mieru clamps to 128..=32768; reject here instead of
    // silently running a different MTU than asked.
    if (128..=32768).contains(&parsed) {
        Ok(parsed)
    } else {
        Err("mtu must be between 128 and 32768".to_string())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tls::init_crypto();
    let env_filter = match EnvFilter::try_from_default_env() {
        Ok(filter) => filter,
        Err(error) => {
            // An unset RUST_LOG is normal; a set-but-invalid one
            // must not silently turn into `aerion=info` (the
            // operator asked for e.g. `error` and would get
            // *more* logging, with no hint why).
            if std::env::var_os("RUST_LOG").is_some() {
                eprintln!("warning: ignoring invalid RUST_LOG ({error}); using aerion=info");
            }
            "aerion=info".into()
        }
    };
    tracing_subscriber::fmt().with_env_filter(env_filter).init();

    let command = Cli::parse().command;
    tokio::select! {
        result = run_command(command) => result,
        _ = shutdown_signal() => {
            tracing::info!("shutdown signal received; stopping");
            Ok(())
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(term) => term,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn run_command(command: Command) -> Result<()> {
    match command {
        Command::Run {
            config,
            profile,
            listen,
        } => run_file_config(load_config(&config)?, profile.as_deref(), listen).await,
        Command::Tun {
            proxy,
            tun,
            tun_fd,
            close_fd_on_drop,
            no_close_fd_on_drop,
            setup,
            no_setup,
            mtu,
            dns,
            dns_addr,
            virtual_dns_pool,
            bypass,
            ipv6,
            no_ipv6,
            verbosity,
            tcp_timeout_secs,
            udp_timeout_secs,
            max_sessions,
            exit_on_fatal_error,
            no_exit_on_fatal_error,
            packet_information,
            no_packet_information,
        } => {
            let mut config = TunConfig::new(proxy);
            config.tun_name = tun;
            config.tun_fd = tun_fd;
            config.close_fd_on_drop = close_fd_on_drop && !no_close_fd_on_drop;
            if setup {
                config.setup = true;
            }
            if no_setup {
                config.setup = false;
            }
            config.mtu = mtu;
            if packet_information {
                config.packet_information = true;
            }
            if no_packet_information {
                config.packet_information = false;
            }
            config.dns = dns;
            config.dns_addr = dns_addr;
            config.virtual_dns_pool = virtual_dns_pool;
            config.bypass = bypass;
            config.ipv6 = ipv6 && !no_ipv6;
            config.verbosity = verbosity;
            config.tcp_timeout_secs = tcp_timeout_secs;
            config.udp_timeout_secs = udp_timeout_secs;
            config.max_sessions = max_sessions;
            config.exit_on_fatal_error = exit_on_fatal_error && !no_exit_on_fatal_error;
            run_tun(config, TunCancellationToken::new())
                .await
                .map(|_| ())
        }
        Command::HttpConnect {
            listen,
            upstream_socks,
        } => {
            let listener = TcpListener::bind(listen)
                .await
                .with_context(|| format!("bind HTTP CONNECT inbound on {listen}"))?;
            run_http_connect_listener(listener, HttpConnectInboundConfig { upstream_socks }).await
        }
        Command::Client {
            listen,
            server,
            password,
            sni,
            insecure,
            padding_scheme,
            heartbeat_interval_secs,
        } => {
            let (server_host, server_port) = parse_host_port(&server)?;
            let sni = sni.unwrap_or_else(|| server_host.clone());
            run_client(ClientConfig {
                listen,
                server_host,
                server_port,
                password,
                sni,
                insecure,
                client_fingerprint: None,
                ca_cert_paths: Vec::new(),
                ca_certificates: Vec::new(),
                disable_system_roots: false,
                pinned_cert_sha256: Vec::new(),
                padding_scheme: if padding_scheme.is_empty() {
                    PaddingScheme::default_lines()
                } else {
                    padding_scheme
                },
                heartbeat_interval_secs,
                udp: true,
                multiplex: Default::default(),
            })
            .await
        }
        Command::Server {
            listen,
            password,
            cert,
            key,
            users,
            padding_scheme,
            heartbeat_interval_secs,
            allow_private_destinations,
        } => {
            run_server(ServerConfig {
                allow_private_destinations,
                listen,
                password,
                users,
                cert_path: cert,
                key_path: key,
                certificates: Vec::new(),
                key: None,
                padding_scheme: if padding_scheme.is_empty() {
                    PaddingScheme::default_lines()
                } else {
                    padding_scheme
                },
                heartbeat_interval_secs,
                ech: None,
                multiplex: Default::default(),
            })
            .await
        }
        Command::Hysteria2Client {
            listen,
            server,
            password,
            sni,
            insecure,
            certificate_fingerprint,
            ca_cert_paths,
            obfs,
            obfs_password,
            upload_bandwidth,
            download_bandwidth,
            udp,
            congestion_control,
        } => {
            let (server_host, server_port) = parse_host_port(&server)?;
            let sni = sni.unwrap_or_else(|| server_host.clone());
            run_hysteria2_client(Hysteria2ClientConfig {
                listen,
                server_host,
                server_port,
                password,
                sni,
                insecure,
                certificate_fingerprint,
                ca_cert_paths,
                ca_certificates: Vec::new(),
                disable_system_roots: false,
                pinned_cert_sha256: Vec::new(),
                obfs,
                obfs_password,
                upload_bandwidth,
                download_bandwidth,
                udp,
                congestion_control,
            })
            .await
        }
        Command::Hysteria2Server {
            listen,
            password,
            cert,
            key,
            users,
            obfs,
            obfs_password,
            upload_bandwidth,
            udp,
            cc_rx,
            congestion_control,
            auth_timeout,
            allow_private_destinations,
        } => {
            run_hysteria2_server(Hysteria2ServerConfig {
                allow_private_destinations,
                listen,
                password,
                users,
                cert_path: cert,
                key_path: key,
                certificates: Vec::new(),
                key: None,
                obfs,
                obfs_password,
                upload_bandwidth,
                udp,
                cc_rx,
                congestion_control,
                auth_timeout: std::time::Duration::from_secs(auth_timeout),
                masquerade: None,
                alpn_protocols: Vec::new(),
                ech: None,
            })
            .await
        }
        Command::MieruClient {
            listen,
            server,
            username,
            password,
            mtu,
            transport,
        } => {
            let (server_host, server_port) = parse_host_port(&server)?;
            run_mieru_client(MieruClientConfig {
                listen,
                server_host,
                server_port,
                username,
                password,
                hashed_password: None,
                mtu,
                udp: true,
                transport: MieruTransport::parse(&transport)?,
                traffic_pattern: None,
            })
            .await
        }
        Command::MieruServer {
            listen,
            username,
            password,
            users,
            mtu,
            user_hint_mandatory,
            transport,
            allow_private_destinations,
        } => {
            let users = users
                .iter()
                .map(|user| parse_mieru_user(user))
                .collect::<Result<Vec<_>>>()?;
            run_mieru_server(MieruServerConfig {
                allow_private_destinations,
                listen,
                username,
                password,
                users,
                mtu,
                user_hint_mandatory,
                transport: MieruTransport::parse(&transport)?,
                traffic_pattern: None,
            })
            .await
        }
        Command::TuicClient {
            listen,
            server,
            uuid,
            password,
            sni,
            insecure,
            udp,
            udp_relay_mode,
            congestion_control,
            alpn_protocols,
            heartbeat_interval_secs,
        } => {
            let (server_host, server_port) = parse_host_port(&server)?;
            let sni = sni.unwrap_or_else(|| server_host.clone());
            run_tuic_client(TuicClientConfig {
                listen,
                server_host,
                server_port,
                uuid,
                password,
                sni,
                insecure,
                ca_cert_paths: Vec::new(),
                ca_certificates: Vec::new(),
                disable_system_roots: false,
                pinned_cert_sha256: Vec::new(),
                udp,
                udp_relay_mode,
                congestion_control,
                alpn_protocols,
                heartbeat_interval_secs,
            })
            .await
        }
        Command::TuicServer {
            listen,
            uuid,
            password,
            users,
            cert,
            key,
            udp,
            congestion_control,
            alpn_protocols,
            heartbeat_interval_secs,
            allow_private_destinations,
        } => {
            let users = users
                .iter()
                .map(|user| {
                    parse_tuic_user(user).map(|user| format!("{}:{}", user.uuid, user.password))
                })
                .collect::<Result<Vec<_>>>()?;
            run_tuic_server(TuicServerConfig {
                allow_private_destinations,
                listen,
                uuid,
                password,
                users,
                cert_path: cert,
                key_path: key,
                certificates: Vec::new(),
                key: None,
                udp,
                congestion_control,
                alpn_protocols,
                heartbeat_interval_secs,
                ech: None,
            })
            .await
        }
    }
}

enum RunnableClientConfig {
    AnyTls(ClientConfig),
    HttpProxy(HttpProxyClientConfig),
    Hysteria2(Hysteria2ClientConfig),
    Mieru(MieruClientConfig),
    Sudoku(aerion::SudokuClientConfig),
    Flux(aerion::FluxClientConfig),
    Naive(NaiveClientConfig),
    Route(RouteClientConfig),
    Shadowsocks(ShadowsocksClientConfig),
    SocksProxy(SocksProxyClientConfig),
    Trojan(TrojanClientConfig),
    Tuic(TuicClientConfig),
    Vless(VlessClientConfig),
    Vmess(VmessClientConfig),
}

impl From<MihomoClientConfig> for RunnableClientConfig {
    fn from(config: MihomoClientConfig) -> Self {
        match config {
            MihomoClientConfig::AnyTls(config) => Self::AnyTls(config),
            MihomoClientConfig::HttpProxy(config) => Self::HttpProxy(config),
            MihomoClientConfig::Hysteria2(config) => Self::Hysteria2(config),
            MihomoClientConfig::Mieru(config) => Self::Mieru(config),
            MihomoClientConfig::Sudoku(config) => Self::Sudoku(config),
            MihomoClientConfig::Flux(config) => Self::Flux(config),
            MihomoClientConfig::Naive(config) => Self::Naive(config),
            MihomoClientConfig::Route(config) => Self::Route(config),
            MihomoClientConfig::Shadowsocks(config) => Self::Shadowsocks(config),
            MihomoClientConfig::SocksProxy(config) => Self::SocksProxy(config),
            MihomoClientConfig::Trojan(config) => Self::Trojan(config),
            MihomoClientConfig::Tuic(config) => Self::Tuic(config),
            MihomoClientConfig::Vless(config) => Self::Vless(config),
            MihomoClientConfig::Vmess(config) => Self::Vmess(config),
        }
    }
}

impl From<SingBoxClientConfig> for RunnableClientConfig {
    fn from(config: SingBoxClientConfig) -> Self {
        match config {
            SingBoxClientConfig::AnyTls(config) => Self::AnyTls(config),
            SingBoxClientConfig::HttpProxy(config) => Self::HttpProxy(config),
            SingBoxClientConfig::Hysteria2(config) => Self::Hysteria2(config),
            SingBoxClientConfig::Mieru(config) => Self::Mieru(config),
            SingBoxClientConfig::Naive(config) => Self::Naive(config),
            SingBoxClientConfig::Route(config) => Self::Route(config),
            SingBoxClientConfig::Shadowsocks(config) => Self::Shadowsocks(config),
            SingBoxClientConfig::SocksProxy(config) => Self::SocksProxy(config),
            SingBoxClientConfig::Trojan(config) => Self::Trojan(config),
            SingBoxClientConfig::Tuic(config) => Self::Tuic(config),
            SingBoxClientConfig::Vless(config) => Self::Vless(config),
            SingBoxClientConfig::Vmess(config) => Self::Vmess(config),
        }
    }
}

impl From<XrayClientConfig> for RunnableClientConfig {
    fn from(config: XrayClientConfig) -> Self {
        match config {
            XrayClientConfig::AnyTls(config) => Self::AnyTls(config),
            XrayClientConfig::HttpProxy(config) => Self::HttpProxy(config),
            XrayClientConfig::Hysteria2(config) => Self::Hysteria2(config),
            XrayClientConfig::Mieru(config) => Self::Mieru(config),
            XrayClientConfig::Route(config) => Self::Route(config),
            XrayClientConfig::Shadowsocks(config) => Self::Shadowsocks(config),
            XrayClientConfig::SocksProxy(config) => Self::SocksProxy(config),
            XrayClientConfig::Trojan(config) => Self::Trojan(config),
            XrayClientConfig::Vless(config) => Self::Vless(config),
            XrayClientConfig::Vmess(config) => Self::Vmess(config),
        }
    }
}

async fn run_file_config(
    config: FileConfig,
    profile: Option<&str>,
    listen: Option<SocketAddr>,
) -> Result<()> {
    match config {
        FileConfig::Client { client } => run_native_client(client, listen).await,
        FileConfig::Server { server } => run_native_server(server, listen).await,
        FileConfig::Aerion(config) => run_aerion_config(config, profile, listen).await,
        FileConfig::Mihomo(config) => {
            config.reject_unsupported_top_level_fields()?;
            if profile.is_none() && !config.rules.is_empty() {
                return run_mihomo_route_config(config, listen).await;
            }
            if config.tun_enabled() {
                let listen = listen
                    .or(config.local_socks_listen()?)
                    .unwrap_or("127.0.0.1:0".parse()?);
                let listener = bind_client_listener("mihomo", listen).await?;
                let listen = listener.local_addr()?;
                let client_config = select_mihomo_client_config(&config, profile, listen)?;
                let tun = config
                    .tun_config(listen)?
                    .context("mihomo TUN is enabled but no TUN config was produced")?;
                return run_client_config_with_tun(listener, client_config.into(), tun).await;
            }
            let listen = listen
                .or(config.local_socks_listen()?)
                .context("mihomo config has no mixed-port/socks-port/port; pass --listen")?;
            run_client_config(select_mihomo_client_config(&config, profile, listen)?.into()).await
        }
        FileConfig::Xray(config) => {
            config.reject_unsupported_top_level_fields()?;
            if !config.outbounds.is_empty() {
                for inbound in &config.inbounds {
                    if !matches!(
                        inbound.protocol.to_ascii_lowercase().as_str(),
                        "socks" | "tun" | "dokodemo-door"
                    ) {
                        tracing::warn!(
                            inbound = %inbound.name(),
                            protocol = %inbound.protocol,
                            "xray inbound is not listened on in client mode (outbounds present)"
                        );
                    }
                }
            }
            if config.outbounds.is_empty() {
                let inbound = select_xray_inbound(&config.inbounds, profile)?;
                return run_xray_server_config(inbound.to_server_config()?).await;
            }
            if profile.is_none() && !config.routing.rules.is_empty() {
                return run_xray_route_config(config, listen).await;
            }
            if config.tun_enabled() {
                let listen = listen
                    .or(config.local_socks_listen()?)
                    .unwrap_or("127.0.0.1:0".parse()?);
                let listener = bind_client_listener("xray", listen).await?;
                let listen = listener.local_addr()?;
                let outbound = select_xray_outbound(&config.outbounds, profile)?;
                let tun = config
                    .tun_config(listen)?
                    .context("xray TUN inbound was found but no TUN config was produced")?;
                return run_client_config_with_tun(
                    listener,
                    outbound.to_client_config(listen)?.into(),
                    tun,
                )
                .await;
            }
            let listen = listen
                .or(config.local_socks_listen()?)
                .context("xray config has no socks inbound; pass --listen")?;
            let outbound = select_xray_outbound(&config.outbounds, profile)?;
            run_client_config(outbound.to_client_config(listen)?.into()).await
        }
        FileConfig::SingBox(config) => {
            config.reject_unsupported_top_level_fields()?;
            if !config.outbounds.is_empty() {
                for inbound in &config.inbounds {
                    if !matches!(
                        inbound.kind.to_ascii_lowercase().as_str(),
                        "socks" | "mixed" | "tun"
                    ) {
                        tracing::warn!(
                            inbound = %inbound.name(),
                            kind = %inbound.kind,
                            "sing-box inbound is not listened on in client mode (outbounds present)"
                        );
                    }
                }
            }
            if config.outbounds.is_empty() {
                let inbound = select_singbox_inbound(&config.inbounds, profile)?;
                return run_singbox_server_config(inbound.to_server_config()?).await;
            }
            if profile.is_none()
                && config
                    .route
                    .as_ref()
                    .map(|route| !route.rules.is_empty() || route.final_outbound.is_some())
                    .unwrap_or(false)
            {
                return run_singbox_route_config(config, listen).await;
            }
            if config.tun_enabled() {
                let listen = listen
                    .or(config.local_socks_listen()?)
                    .unwrap_or("127.0.0.1:0".parse()?);
                let listener = bind_client_listener("sing-box", listen).await?;
                let listen = listener.local_addr()?;
                let outbound = select_singbox_outbound(&config, profile)?;
                let tun = config
                    .tun_config(listen)?
                    .context("sing-box TUN inbound was found but no TUN config was produced")?;
                return run_client_config_with_tun(
                    listener,
                    outbound.to_client_config(listen)?.into(),
                    tun,
                )
                .await;
            }
            let listen = listen
                .or(config.local_socks_listen()?)
                .context("sing-box config has no mixed/socks inbound; pass --listen")?;
            let outbound = select_singbox_outbound(&config, profile)?;
            run_client_config(outbound.to_client_config(listen)?.into()).await
        }
    }
}

async fn run_mihomo_route_config(
    config: aerion::MihomoConfig,
    listen: Option<SocketAddr>,
) -> Result<()> {
    let routes = config.route_table()?;
    let listen = listen
        .or(config.local_socks_listen()?)
        .or_else(|| config.tun_enabled().then(ephemeral_loopback))
        .context("mihomo route config has no mixed-port/socks-port/port; pass --listen")?;
    let router_listener = bind_client_listener("mihomo route", listen).await?;
    let router_listen = router_listener.local_addr()?;
    let (outbound_tx, outbound_rx) = mpsc::channel(8);
    let mut upstreams = BTreeMap::new();
    for tag in route_proxy_tags(&routes) {
        let listener = bind_client_listener(
            &format!("mihomo route outbound {tag}"),
            ephemeral_loopback(),
        )
        .await?;
        let upstream = listener.local_addr()?;
        let runnable = config
            .resolved_proxy_config(&tag, upstream)
            .with_context(|| format!("resolve mihomo route outbound {tag}"))?
            .into();
        spawn_route_outbound(tag.clone(), listener, runnable, outbound_tx.clone());
        upstreams.insert(tag, upstream);
    }
    let tun = if config.tun_enabled() {
        Some(
            config
                .tun_config(router_listen)?
                .context("mihomo TUN is enabled but no TUN config was produced")?,
        )
    } else {
        None
    };
    run_route_stack(
        router_listener,
        RouteProxyConfig {
            routes,
            upstreams,
            private_block: false,
        },
        tun,
        outbound_rx,
    )
    .await
}

async fn run_singbox_route_config(
    config: aerion::SingBoxConfig,
    listen: Option<SocketAddr>,
) -> Result<()> {
    let routes = config.route_table()?;
    let listen = listen
        .or(config.local_socks_listen()?)
        .or_else(|| config.tun_enabled().then(ephemeral_loopback))
        .context("sing-box route config has no mixed/socks inbound; pass --listen")?;
    let router_listener = bind_client_listener("sing-box route", listen).await?;
    let router_listen = router_listener.local_addr()?;
    let (outbound_tx, outbound_rx) = mpsc::channel(8);
    let mut upstreams = BTreeMap::new();
    for tag in route_proxy_tags(&routes) {
        let listener = bind_client_listener(
            &format!("sing-box route outbound {tag}"),
            ephemeral_loopback(),
        )
        .await?;
        let upstream = listener.local_addr()?;
        let outbound = config
            .resolved_outbound(&tag)
            .with_context(|| format!("resolve sing-box route outbound {tag}"))?;
        let runnable = outbound.to_client_config(upstream)?.into();
        spawn_route_outbound(tag.clone(), listener, runnable, outbound_tx.clone());
        upstreams.insert(tag, upstream);
    }
    let tun = if config.tun_enabled() {
        Some(
            config
                .tun_config(router_listen)?
                .context("sing-box TUN inbound was found but no TUN config was produced")?,
        )
    } else {
        None
    };
    run_route_stack(
        router_listener,
        RouteProxyConfig {
            routes,
            upstreams,
            private_block: false,
        },
        tun,
        outbound_rx,
    )
    .await
}

async fn run_xray_route_config(
    config: aerion::XrayConfig,
    listen: Option<SocketAddr>,
) -> Result<()> {
    let routes = config.route_table()?;
    let listen = listen
        .or(config.local_socks_listen()?)
        .or_else(|| config.tun_enabled().then(ephemeral_loopback))
        .context("xray route config has no socks/tun inbound; pass --listen")?;
    let router_listener = bind_client_listener("xray route", listen).await?;
    let router_listen = router_listener.local_addr()?;
    let (outbound_tx, outbound_rx) = mpsc::channel(8);
    let mut upstreams = BTreeMap::new();
    for tag in route_proxy_tags(&routes) {
        let listener =
            bind_client_listener(&format!("xray route outbound {tag}"), ephemeral_loopback())
                .await?;
        let upstream = listener.local_addr()?;
        let outbound = config
            .outbound(&tag)
            .with_context(|| format!("xray route outbound {tag} was not found"))?;
        let runnable = outbound.to_client_config(upstream)?.into();
        spawn_route_outbound(tag.clone(), listener, runnable, outbound_tx.clone());
        upstreams.insert(tag, upstream);
    }
    let tun = if config.tun_enabled() {
        Some(
            config
                .tun_config(router_listen)?
                .context("xray TUN inbound was found but no TUN config was produced")?,
        )
    } else {
        None
    };
    run_route_stack(
        router_listener,
        RouteProxyConfig {
            routes,
            upstreams,
            private_block: false,
        },
        tun,
        outbound_rx,
    )
    .await
}

async fn run_aerion_config(
    config: AerionFileConfig,
    profile: Option<&str>,
    listen: Option<SocketAddr>,
) -> Result<()> {
    if let Some(profile) = profile {
        let mut clients: Vec<ClientFileConfig> = config
            .clients
            .into_iter()
            .filter(|client| native_client_name(client) == profile)
            .collect();
        let mut servers: Vec<ServerFileConfig> = config
            .servers
            .into_iter()
            .filter(|server| native_server_name(server) == profile)
            .collect();
        ensure!(
            clients.len() + servers.len() <= 1,
            "Aerion TOML profile {profile} is defined {} times; rename the duplicates",
            clients.len() + servers.len()
        );
        if let Some(client) = clients.pop() {
            return run_native_client(client, listen).await;
        }
        if let Some(server) = servers.pop() {
            return run_native_server(server, listen).await;
        }
        bail!("Aerion TOML profile {profile} was not found");
    }

    match (config.clients.len(), config.servers.len()) {
        (1, 0) => run_native_client(config.clients.into_iter().next().unwrap(), listen).await,
        (0, 1) => run_native_server(config.servers.into_iter().next().unwrap(), listen).await,
        _ => bail!(
            "Aerion TOML config has multiple profiles [{}]; pass --profile",
            native_profile_names(&config)
        ),
    }
}

async fn run_native_client(mut client: ClientFileConfig, listen: Option<SocketAddr>) -> Result<()> {
    if let Some(listen) = listen {
        client.listen = listen;
    }
    validate_native_client_fields(&client)?;
    ensure!(
        client.reality_public_key.is_none()
            || is_vless(&client.protocol)
            || is_trojan(&client.protocol),
        "{} client sets REALITY public key; Aerion wires REALITY on VLESS and Trojan clients only",
        client.protocol
    );
    ensure!(
        client.http_header.is_none()
            || is_vless(&client.protocol)
            || is_vmess(&client.protocol)
            || is_trojan(&client.protocol),
        "{} client sets http_header camouflage; Aerion wires it on VLESS, VMess, and Trojan clients only",
        client.protocol
    );
    ensure!(
        client.reality_public_key.is_some()
            || client
                .reality_short_id
                .as_deref()
                .is_none_or(|value| value.trim().is_empty()),
        "{} client sets reality_short_id without reality_public_key",
        client.protocol
    );
    let (server_host, server_port) = parse_host_port(&client.server)?;
    let sni = client.sni.unwrap_or_else(|| server_host.clone());
    if is_hysteria2(&client.protocol) {
        return run_hysteria2_client(Hysteria2ClientConfig {
            listen: client.listen,
            server_host,
            server_port,
            password: client.password,
            sni,
            insecure: client.insecure,
            certificate_fingerprint: client.certificate_fingerprint,
            ca_cert_paths: client.ca_cert_paths,
            ca_certificates: client.ca_certificates,
            disable_system_roots: client.disable_system_roots,
            pinned_cert_sha256: client.pinned_cert_sha256,
            obfs: client.obfs,
            obfs_password: client.obfs_password,
            upload_bandwidth: client.upload_bandwidth,
            download_bandwidth: client.download_bandwidth,
            udp: client.udp,
            congestion_control: client.congestion_control,
        })
        .await;
    }
    if is_mieru(&client.protocol) {
        return run_mieru_client(MieruClientConfig {
            listen: client.listen,
            server_host,
            server_port,
            username: client.username,
            password: client.password,
            hashed_password: None,
            mtu: client.mtu,
            udp: client.udp,
            transport: MieruTransport::parse(&client.transport)?,
            traffic_pattern: MieruTrafficPattern::parse_pair(
                client.traffic_pattern.as_deref(),
                client.nonce_pattern.as_deref(),
            )?,
        })
        .await;
    }
    if is_tuic(&client.protocol) {
        return run_tuic_client(TuicClientConfig {
            listen: client.listen,
            server_host,
            server_port,
            uuid: client.username,
            password: client.password,
            sni,
            insecure: client.insecure,
            ca_cert_paths: client.ca_cert_paths,
            ca_certificates: client.ca_certificates,
            disable_system_roots: client.disable_system_roots,
            pinned_cert_sha256: client.pinned_cert_sha256,
            udp: client.udp,
            udp_relay_mode: client.udp_relay_mode,
            congestion_control: client.congestion_control,
            alpn_protocols: client.alpn_protocols,
            heartbeat_interval_secs: client.heartbeat_interval_secs,
        })
        .await;
    }
    if is_naive(&client.protocol) {
        return run_naive_client(NaiveClientConfig {
            listen: client.listen,
            server_host,
            server_port,
            username: client.username,
            password: client.password,
            sni,
            insecure: client.insecure,
            ca_cert_paths: client.ca_cert_paths,
            ca_certificates: client.ca_certificates,
            disable_system_roots: client.disable_system_roots,
            pinned_cert_sha256: client.pinned_cert_sha256,
            extra_headers: client.headers.into_iter().collect(),
            udp: client.udp,
            udp_over_tcp: client.udp_over_tcp,
            quic: client.transport.eq_ignore_ascii_case("quic")
                || client.protocol.eq_ignore_ascii_case("naive+quic"),
            quic_congestion_control: client.quic_congestion_control,
        })
        .await;
    }
    if is_shadowsocks(&client.protocol) {
        return run_shadowsocks_client(ShadowsocksClientConfig {
            listen: client.listen,
            server_host,
            server_port,
            method: client
                .security
                .context("Shadowsocks client requires cipher")?,
            password: client.password,
            udp: client.udp,
            udp_over_tcp: client.udp_over_tcp,
            multiplex: Default::default(),
            mux_pool: None,
        })
        .await;
    }
    if is_http_proxy(&client.protocol) {
        let tls = client.tls.unwrap_or_else(|| {
            client.protocol.eq_ignore_ascii_case("https")
                || client.protocol.eq_ignore_ascii_case("https-proxy")
                || client.protocol.eq_ignore_ascii_case("http+tls")
        });
        ensure!(
            tls || (!client.insecure
                && client.ca_cert_paths.is_empty()
                && client.ca_certificates.is_empty()
                && !client.disable_system_roots
                && client.pinned_cert_sha256.is_empty()
                && client.client_fingerprint.is_none()),
            "HTTP proxy client sets TLS-only options while TLS is disabled"
        );
        return run_http_proxy_client(HttpProxyClientConfig {
            listen: client.listen,
            server_host,
            server_port,
            username: client.username,
            password: client.password,
            tls,
            sni,
            insecure: client.insecure,
            ca_cert_paths: client.ca_cert_paths,
            ca_certificates: client.ca_certificates,
            disable_system_roots: client.disable_system_roots,
            pinned_cert_sha256: client.pinned_cert_sha256,
            client_fingerprint: client.client_fingerprint,
            extra_headers: client.headers.into_iter().collect(),
        })
        .await;
    }
    if is_socks_proxy(&client.protocol) {
        ensure!(
            !client.tls.unwrap_or(false)
                && !client.insecure
                && client.ca_cert_paths.is_empty()
                && client.ca_certificates.is_empty()
                && !client.disable_system_roots
                && client.pinned_cert_sha256.is_empty()
                && client.client_fingerprint.is_none()
                && client.alpn_protocols.is_empty(),
            "SOCKS proxy client sets TLS-only options"
        );
        ensure!(
            client.headers.is_empty(),
            "SOCKS proxy client sets HTTP headers; SOCKS does not use headers"
        );
        return run_socks_proxy_client(SocksProxyClientConfig {
            listen: client.listen,
            server_host,
            server_port,
            username: client.username,
            password: client.password,
            udp: client.udp,
        })
        .await;
    }
    if is_trojan(&client.protocol) {
        let reality = client
            .reality_public_key
            .as_deref()
            .map(|public_key| {
                RealityClientConfig::from_strings(
                    public_key,
                    client.reality_short_id.as_deref().unwrap_or_default(),
                )
            })
            .transpose()?;
        return run_trojan_client(TrojanClientConfig {
            listen: client.listen,
            server_host,
            server_port,
            password: client.password,
            sni,
            insecure: client.insecure,
            ca_cert_paths: client.ca_cert_paths,
            ca_certificates: client.ca_certificates,
            disable_system_roots: client.disable_system_roots,
            pinned_cert_sha256: client.pinned_cert_sha256,
            udp: client.udp,
            client_fingerprint: client.client_fingerprint,
            reality,
            transport: native_vless_transport(
                client.network.as_deref(),
                client.path,
                client.host,
                client.headers,
                client.http_header.as_ref(),
            )?,
            multiplex: Default::default(),
            mux_pool: None,
        })
        .await;
    }
    if is_vless(&client.protocol) {
        let user_id = native_user_id(client.user_id, &client.username, "VLESS client")?;
        let reality = client
            .reality_public_key
            .as_deref()
            .map(|public_key| {
                RealityClientConfig::from_strings(
                    public_key,
                    client.reality_short_id.as_deref().unwrap_or_default(),
                )
            })
            .transpose()?;
        let tls = reality.is_none() && client.tls.unwrap_or(true);
        return run_vless_client(VlessClientConfig {
            listen: client.listen,
            server_host,
            server_port,
            user_id,
            tls,
            sni,
            insecure: client.insecure,
            ca_cert_paths: client.ca_cert_paths,
            ca_certificates: client.ca_certificates,
            disable_system_roots: client.disable_system_roots,
            pinned_cert_sha256: client.pinned_cert_sha256,
            flow: client.flow,
            packet_encoding: client.packet_encoding,
            mux: client.mux,
            udp: client.udp,
            client_fingerprint: client.client_fingerprint,
            reality,
            transport: native_vless_transport(
                client.network.as_deref(),
                client.path,
                client.host,
                client.headers,
                client.http_header.as_ref(),
            )?,
            encryption: None,
            multiplex: Default::default(),
            mux_pool: None,
        })
        .await;
    }
    if is_vmess(&client.protocol) {
        return run_vmess_client(VmessClientConfig {
            listen: client.listen,
            server_host,
            server_port,
            user_id: native_user_id(client.user_id, &client.username, "VMess client")?,
            security: client.security.unwrap_or_else(|| "auto".to_string()),
            packet_encoding: client.packet_encoding,
            udp: client.udp,
            tls: client.tls.unwrap_or(false),
            sni,
            insecure: client.insecure,
            ca_cert_paths: client.ca_cert_paths,
            ca_certificates: client.ca_certificates,
            disable_system_roots: client.disable_system_roots,
            pinned_cert_sha256: client.pinned_cert_sha256,
            client_fingerprint: client.client_fingerprint,
            transport: native_vless_transport(
                client.network.as_deref(),
                client.path,
                client.host,
                client.headers,
                client.http_header.as_ref(),
            )?,
            multiplex: Default::default(),
            mux_pool: None,
        })
        .await;
    }
    ensure_supported_protocol(&client.protocol)?;
    run_client(ClientConfig {
        listen: client.listen,
        server_host,
        server_port,
        password: client.password,
        sni,
        insecure: client.insecure,
        client_fingerprint: client.client_fingerprint,
        ca_cert_paths: client.ca_cert_paths,
        ca_certificates: client.ca_certificates,
        disable_system_roots: client.disable_system_roots,
        pinned_cert_sha256: client.pinned_cert_sha256,
        padding_scheme: client.padding_scheme,
        heartbeat_interval_secs: client.heartbeat_interval_secs,
        udp: client.udp,
        multiplex: aerion::AnyTlsMultiplexOptions {
            enabled: client.multiplex || client.mux,
            max_connections: client.multiplex_max_connections,
            max_streams: client.multiplex_max_streams,
        },
    })
    .await
}

async fn run_native_server(mut server: ServerFileConfig, listen: Option<SocketAddr>) -> Result<()> {
    if let Some(listen) = listen {
        server.listen = listen;
    }
    validate_native_server_fields(&server)?;
    ensure!(
        server.reality_private_key.is_none()
            || is_vless(&server.protocol)
            || is_trojan(&server.protocol),
        "{} server sets REALITY private key; Aerion wires REALITY on VLESS and Trojan servers only",
        server.protocol
    );
    ensure!(
        server.http_header.is_none()
            || is_vless(&server.protocol)
            || is_vmess(&server.protocol)
            || is_trojan(&server.protocol),
        "{} server sets http_header camouflage; Aerion wires it on VLESS, VMess, and Trojan servers only",
        server.protocol
    );
    // ECH server keys are wired for AnyTLS/VLESS/VMess/Trojan
    // (TCP TLS via BoringSSL) and Hysteria2/TUIC (QUIC TLS via
    // BoringSSL). Other protocols have no ECH path: reject
    // instead of silently dropping the keys.
    ensure!(
        server.reality_private_key.is_some()
            || (server
                .reality_server_name
                .as_deref()
                .is_none_or(|value| value.trim().is_empty())
                && server.reality_server_port.is_none()
                && server.reality_server_names.is_empty()
                && server.reality_short_ids.is_empty()
                && server.reality_max_time_diff_secs == 0
                && server.reality_min_client_version.is_none()
                && server.reality_max_client_version.is_none()),
        "{} server sets REALITY fields without reality_private_key",
        server.protocol
    );
    ensure!(
        server
            .ech_server_keys
            .as_deref()
            .is_none_or(|value| value.trim().is_empty())
            || is_vless(&server.protocol)
            || is_vmess(&server.protocol)
            || is_trojan(&server.protocol)
            || server.protocol.eq_ignore_ascii_case("anytls")
            || server.protocol.eq_ignore_ascii_case("any-tls")
            || is_hysteria2(&server.protocol)
            || is_tuic(&server.protocol),
        "{} server sets ech_server_keys; Aerion does not expose ECH for this protocol",
        server.protocol
    );
    if is_hysteria2(&server.protocol) {
        let (cert_path, key_path) = native_tls_paths(&server, "Hysteria2")?;
        let ech = native_ech_server_keys(&server);
        return run_hysteria2_server(Hysteria2ServerConfig {
            allow_private_destinations: server.allow_private_destinations,
            listen: server.listen,
            password: server.password,
            users: server.users,
            cert_path,
            key_path,
            certificates: server.certificates,
            key: server.key_pem,
            obfs: server.obfs,
            obfs_password: server.obfs_password,
            upload_bandwidth: server.upload_bandwidth,
            udp: server.udp,
            cc_rx: server.cc_rx,
            congestion_control: server.congestion_control,
            auth_timeout: std::time::Duration::from_secs(server.auth_timeout),
            masquerade: match &server.masquerade {
                Some(value) => {
                    aerion::parse_masquerade_value(value).context("parse Hysteria2 masquerade")?
                }
                None => None,
            },
            alpn_protocols: server.alpn_protocols,
            ech,
        })
        .await;
    }
    if is_hysteria(&server.protocol) {
        let (cert_path, key_path) = native_tls_paths(&server, "Hysteria")?;
        return run_hysteria_server(HysteriaServerConfig {
            allow_private_destinations: server.allow_private_destinations,
            listen: server.listen,
            password: server.password,
            users: server.users,
            cert_path,
            key_path,
            certificates: server.certificates,
            key: server.key_pem,
            // sing-box v1 shape: obfs field carries the xplus
            // password itself; accept obfs_password as an alias.
            obfs_password: server.obfs_password.or(server.obfs),
            upload_bandwidth: server.upload_bandwidth,
            download_bandwidth: server.download_bandwidth,
            udp: server.udp,
            auth_timeout: std::time::Duration::from_secs(server.auth_timeout),
        })
        .await;
    }
    if is_socks_proxy(&server.protocol) {
        return run_socks_server(SocksServerConfig {
            allow_private_destinations: server.allow_private_destinations,
            listen: server.listen,
            password: String::new(),
            users: Vec::new(),
            user_pairs: native_proxy_user_pairs(&server.username, &server.password, &server.users),
            tcp: true,
            udp: server.udp,
            allow_no_auth: false,
        })
        .await;
    }
    if is_http_proxy(&server.protocol) {
        let tls = server.tls.unwrap_or_else(|| {
            server.protocol.eq_ignore_ascii_case("https")
                || server.protocol.eq_ignore_ascii_case("https-proxy")
                || server.protocol.eq_ignore_ascii_case("http+tls")
        });
        let (cert_path, key_path) = if tls {
            native_tls_paths(&server, "HTTP proxy")?
        } else {
            (PathBuf::new(), PathBuf::new())
        };
        return run_http_server(HttpServerConfig {
            allow_private_destinations: server.allow_private_destinations,
            listen: server.listen,
            password: String::new(),
            users: Vec::new(),
            user_pairs: native_proxy_user_pairs(&server.username, &server.password, &server.users),
            allow_no_auth: false,
            tls,
            cert_path,
            key_path,
            certificates: server.certificates,
            key: server.key_pem,
        })
        .await;
    }
    if is_mieru(&server.protocol) {
        let users = server
            .users
            .iter()
            .map(|user| parse_mieru_user(user))
            .collect::<Result<Vec<_>>>()?;
        return run_mieru_server(MieruServerConfig {
            allow_private_destinations: server.allow_private_destinations,
            listen: server.listen,
            username: server.username,
            password: server.password,
            users,
            mtu: server.mtu,
            user_hint_mandatory: server.user_hint_mandatory,
            transport: MieruTransport::parse(&server.transport)?,
            traffic_pattern: MieruTrafficPattern::parse_pair(
                server.traffic_pattern.as_deref(),
                server.nonce_pattern.as_deref(),
            )?,
        })
        .await;
    }
    if is_tuic(&server.protocol) {
        let (cert_path, key_path) = native_tls_paths(&server, "TUIC")?;
        let ech = native_ech_server_keys(&server);
        let users = server
            .users
            .iter()
            .map(|user| {
                parse_tuic_user(user).map(|user| format!("{}:{}", user.uuid, user.password))
            })
            .collect::<Result<Vec<_>>>()?;
        return run_tuic_server(TuicServerConfig {
            allow_private_destinations: server.allow_private_destinations,
            listen: server.listen,
            uuid: server.username,
            password: server.password,
            users,
            cert_path,
            key_path,
            certificates: server.certificates,
            key: server.key_pem,
            udp: server.udp,
            congestion_control: server.congestion_control,
            alpn_protocols: server.alpn_protocols,
            heartbeat_interval_secs: server.heartbeat_interval_secs,
            ech,
        })
        .await;
    }
    if is_shadowsocks(&server.protocol) {
        return run_shadowsocks_server(ShadowsocksServerConfig {
            allow_private_destinations: server.allow_private_destinations,
            listen: server.listen,
            method: server
                .security
                .context("Shadowsocks server requires cipher")?,
            password: server.password,
            users: server.users,
            tcp: true,
            udp: server.udp,
            udp_over_tcp: server.udp_over_tcp,
        })
        .await;
    }
    if is_naive(&server.protocol) {
        let (cert_path, key_path) = native_tls_paths(&server, "Naive")?;
        return run_naive_server(NaiveServerConfig {
            allow_private_destinations: server.allow_private_destinations,
            listen: server.listen,
            username: server.username,
            password: server.password,
            users: server.users,
            cert_path,
            key_path,
            certificates: server.certificates,
            key: server.key_pem,
            udp_over_tcp: server.udp_over_tcp,
            tcp: true,
            quic: server.transport.eq_ignore_ascii_case("quic")
                || server.protocol.eq_ignore_ascii_case("naive+quic"),
            quic_congestion_control: server.quic_congestion_control,
        })
        .await;
    }
    if is_trojan(&server.protocol) {
        let transport = native_vless_transport(
            server.network.as_deref(),
            server.path.clone(),
            server.host.clone(),
            server.headers.clone(),
            server.http_header.as_ref(),
        )?;
        let reality = native_reality_server_config(&server, &transport, "Trojan")?;
        let ech = native_ech_server_keys(&server);
        let (cert_path, key_path, certificates, key) = if reality.is_some() {
            (PathBuf::new(), PathBuf::new(), Vec::new(), None)
        } else {
            let (cert_path, key_path) = native_tls_paths(&server, "Trojan")?;
            (cert_path, key_path, server.certificates, server.key_pem)
        };
        return run_trojan_server(TrojanServerConfig {
            allow_private_destinations: server.allow_private_destinations,
            listen: server.listen,
            password: server.password,
            users: server.users,
            cert_path,
            key_path,
            certificates,
            key,
            transport,
            ech,
            reality,
            fallback: TrojanServerConfig::default_fallback(),
            multiplex: Default::default(),
        })
        .await;
    }
    if is_vless(&server.protocol) {
        let ech = native_ech_server_keys(&server);
        let tls = server.reality_private_key.is_none() && server.tls.unwrap_or(true);
        let (cert_path, key_path) = if !tls {
            (PathBuf::new(), PathBuf::new())
        } else {
            native_tls_paths(&server, "VLESS")?
        };
        let transport = native_vless_transport(
            server.network.as_deref(),
            server.path.clone(),
            server.host.clone(),
            server.headers.clone(),
            server.http_header.as_ref(),
        )?;
        let reality = native_reality_server_config(&server, &transport, "VLESS")?;
        let certificates = if tls { server.certificates } else { Vec::new() };
        let key = if tls { server.key_pem } else { None };
        return run_vless_server(VlessServerConfig {
            allow_private_destinations: server.allow_private_destinations,
            listen: server.listen,
            user_id: native_user_id(server.user_id, &server.username, "VLESS server")?,
            users: server.users,
            tls,
            cert_path,
            key_path,
            certificates,
            key,
            flow: server.flow,
            reality,
            transport,
            ech,
            decryption: String::new(),
            multiplex: Default::default(),
        })
        .await;
    }
    if is_vmess(&server.protocol) {
        let ech = native_ech_server_keys(&server);
        let tls = server.tls.unwrap_or_else(|| {
            server.cert.is_some()
                || server.key.is_some()
                || !server.certificates.is_empty()
                || server.key_pem.is_some()
        });
        let (cert_path, key_path, certificates, key) = if tls {
            let (cert_path, key_path) = native_tls_paths(&server, "VMess TLS")?;
            (
                Some(cert_path),
                Some(key_path),
                server.certificates,
                server.key_pem,
            )
        } else {
            (None, None, Vec::new(), None)
        };
        return run_vmess_server(VmessServerConfig {
            allow_private_destinations: server.allow_private_destinations,
            listen: server.listen,
            user_id: native_user_id(server.user_id, &server.username, "VMess server")?,
            users: server.users,
            tls,
            cert_path,
            key_path,
            certificates,
            key,
            transport: native_vless_transport(
                server.network.as_deref(),
                server.path,
                server.host,
                server.headers,
                server.http_header.as_ref(),
            )?,
            ech: if tls {
                ech
            } else {
                ensure!(
                    ech.is_none(),
                    "VMess server sets ech_server_keys while TLS is disabled"
                );
                None
            },
            multiplex: Default::default(),
        })
        .await;
    }
    ensure_supported_protocol(&server.protocol)?;
    let (cert_path, key_path) = native_tls_paths(&server, "AnyTLS")?;
    let ech = native_ech_server_keys(&server);
    run_server(ServerConfig {
        allow_private_destinations: server.allow_private_destinations,
        listen: server.listen,
        password: server.password,
        users: server.users,
        cert_path,
        key_path,
        certificates: server.certificates,
        key: server.key_pem,
        padding_scheme: server.padding_scheme,
        heartbeat_interval_secs: server.heartbeat_interval_secs,
        ech,
        multiplex: aerion::AnyTlsMultiplexOptions {
            enabled: server.multiplex,
            max_connections: 0,
            max_streams: server.multiplex_max_streams,
        },
    })
    .await
}

fn native_tls_paths(server: &ServerFileConfig, protocol: &str) -> Result<(PathBuf, PathBuf)> {
    let cert_path = match &server.cert {
        Some(path) => path.clone(),
        None => {
            ensure!(
                !server.certificates.is_empty(),
                "server cert or certificate is required for {protocol}"
            );
            PathBuf::new()
        }
    };
    let key_path = match &server.key {
        Some(path) => path.clone(),
        None => {
            ensure!(
                server.key_pem.is_some(),
                "server key or key_pem is required for {protocol}"
            );
            PathBuf::new()
        }
    };
    Ok((cert_path, key_path))
}

fn native_ech_server_keys(server: &ServerFileConfig) -> Option<aerion::TlsEchServerKeys> {
    server
        .ech_server_keys
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(aerion::tls_ech::tls_ech_from_compat_reference)
}

async fn run_client_config(config: RunnableClientConfig) -> Result<()> {
    match config {
        RunnableClientConfig::AnyTls(config) => run_client(config).await,
        RunnableClientConfig::HttpProxy(config) => run_http_proxy_client(config).await,
        RunnableClientConfig::Hysteria2(config) => run_hysteria2_client(config).await,
        RunnableClientConfig::Mieru(config) => run_mieru_client(config).await,
        RunnableClientConfig::Sudoku(config) => aerion::run_sudoku_client(config).await,
        RunnableClientConfig::Flux(config) => aerion::run_flux_client(config).await,
        RunnableClientConfig::Naive(config) => run_naive_client(config).await,
        RunnableClientConfig::Route(config) => run_route_client(config).await,
        RunnableClientConfig::Shadowsocks(config) => run_shadowsocks_client(config).await,
        RunnableClientConfig::SocksProxy(config) => run_socks_proxy_client(config).await,
        RunnableClientConfig::Trojan(config) => run_trojan_client(config).await,
        RunnableClientConfig::Tuic(config) => run_tuic_client(config).await,
        RunnableClientConfig::Vless(config) => run_vless_client(config).await,
        RunnableClientConfig::Vmess(config) => run_vmess_client(config).await,
    }
}

async fn bind_client_listener(format: &str, listen: SocketAddr) -> Result<TcpListener> {
    TcpListener::bind(listen)
        .await
        .with_context(|| format!("bind {format} local SOCKS listener on {listen}"))
}

async fn run_client_config_with_listener(
    listener: TcpListener,
    config: RunnableClientConfig,
) -> Result<()> {
    match config {
        RunnableClientConfig::AnyTls(config) => run_client_listener(listener, config, None).await,
        RunnableClientConfig::HttpProxy(config) => {
            run_http_proxy_client_listener(listener, config).await
        }
        RunnableClientConfig::Hysteria2(config) => {
            run_hysteria2_client_listener(listener, config).await
        }
        RunnableClientConfig::Mieru(config) => run_mieru_client_listener(listener, config).await,
        RunnableClientConfig::Sudoku(config) => {
            aerion::run_sudoku_client_listener(listener, config).await
        }
        RunnableClientConfig::Flux(config) => {
            aerion::run_flux_client_listener(listener, config).await
        }
        RunnableClientConfig::Naive(config) => run_naive_client_listener(listener, config).await,
        RunnableClientConfig::Route(config) => run_route_client_listener(listener, config).await,
        RunnableClientConfig::Shadowsocks(config) => {
            run_shadowsocks_client_listener(listener, config).await
        }
        RunnableClientConfig::SocksProxy(config) => {
            run_socks_proxy_client_listener(listener, config).await
        }
        RunnableClientConfig::Trojan(config) => {
            run_trojan_client_listener(listener, config, None).await
        }
        RunnableClientConfig::Tuic(config) => run_tuic_client_listener(listener, config).await,
        RunnableClientConfig::Vless(config) => {
            run_vless_client_listener(listener, config, None).await
        }
        RunnableClientConfig::Vmess(config) => run_vmess_client_listener(listener, config).await,
    }
}

async fn run_client_config_with_tun(
    listener: TcpListener,
    config: RunnableClientConfig,
    tun: TunConfig,
) -> Result<()> {
    let shutdown = TunCancellationToken::new();
    tokio::select! {
        result = run_client_config_with_listener(listener, config) => {
            shutdown.cancel();
            result
        }
        result = run_tun(tun, shutdown.clone()) => result.map(|_| ()),
    }
}

fn route_proxy_tags(routes: &RouteTable) -> Vec<String> {
    let mut tags = BTreeSet::new();
    for rule in &routes.rules {
        if let RouteDecision::Proxy(tag) = &rule.action {
            tags.insert(tag.clone());
        }
    }
    if let RouteDecision::Proxy(tag) = &routes.default {
        tags.insert(tag.clone());
    }
    tags.into_iter().collect()
}

fn spawn_route_outbound(
    tag: String,
    listener: TcpListener,
    config: RunnableClientConfig,
    exit_tx: mpsc::Sender<(String, std::result::Result<(), String>)>,
) {
    tokio::spawn(async move {
        let result = run_client_config_with_listener(listener, config)
            .await
            .map_err(|error| format!("{error:?}"));
        let _ = exit_tx.send((tag, result)).await;
    });
}

async fn run_route_stack(
    listener: TcpListener,
    config: RouteProxyConfig,
    tun: Option<TunConfig>,
    mut outbound_rx: mpsc::Receiver<(String, std::result::Result<(), String>)>,
) -> Result<()> {
    if let Some(tun) = tun {
        let shutdown = TunCancellationToken::new();
        return tokio::select! {
            result = run_route_proxy(listener, config) => {
                shutdown.cancel();
                result
            }
            result = run_tun(tun, shutdown.clone()) => result.map(|_| ()),
            ended = outbound_rx.recv() => {
                shutdown.cancel();
                route_outbound_result(ended)
            }
        };
    }
    tokio::select! {
        result = run_route_proxy(listener, config) => result,
        ended = outbound_rx.recv() => route_outbound_result(ended),
    }
}

fn route_outbound_result(ended: Option<(String, std::result::Result<(), String>)>) -> Result<()> {
    let (tag, result) = ended.context("route outbound task channel closed")?;
    match result {
        Ok(()) => bail!("route outbound {tag} exited"),
        Err(error) => bail!("route outbound {tag} failed: {error}"),
    }
}

fn ephemeral_loopback() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0)
}

async fn run_singbox_server_config(config: SingBoxServerConfig) -> Result<()> {
    match config {
        SingBoxServerConfig::AnyTls(config) => run_server(config).await,
        SingBoxServerConfig::Hysteria(config) => run_hysteria_server(config).await,
        SingBoxServerConfig::Hysteria2(config) => run_hysteria2_server(config).await,
        SingBoxServerConfig::Http(config) => run_http_server(config).await,
        SingBoxServerConfig::Socks(config) => run_socks_server(config).await,
        SingBoxServerConfig::Mieru(config) => run_mieru_server(config).await,
        SingBoxServerConfig::Naive(config) => run_naive_server(config).await,
        SingBoxServerConfig::Shadowsocks(config) => run_shadowsocks_server(config).await,
        SingBoxServerConfig::Trojan(config) => run_trojan_server(config).await,
        SingBoxServerConfig::Tuic(config) => run_tuic_server(config).await,
        SingBoxServerConfig::Vless(config) => run_vless_server(config).await,
        SingBoxServerConfig::Vmess(config) => run_vmess_server(config).await,
    }
}

async fn run_xray_server_config(config: XrayServerConfig) -> Result<()> {
    match config {
        XrayServerConfig::AnyTls(config) => run_server(config).await,
        XrayServerConfig::Shadowsocks(config) => run_shadowsocks_server(config).await,
        XrayServerConfig::Hysteria2(config) => run_hysteria2_server(config).await,
        XrayServerConfig::Mieru(config) => run_mieru_server(config).await,
        XrayServerConfig::Trojan(config) => run_trojan_server(config).await,
        XrayServerConfig::Vless(config) => run_vless_server(config).await,
        XrayServerConfig::Vmess(config) => run_vmess_server(config).await,
    }
}

fn select_mihomo_client_config(
    config: &aerion::MihomoConfig,
    profile: Option<&str>,
    listen: SocketAddr,
) -> Result<MihomoClientConfig> {
    if let Some(profile) = profile {
        return config.resolved_proxy_config(profile, listen);
    }
    let profiles = config.profile_names();
    match profiles.as_slice() {
        [profile] => config.resolved_proxy_config(profile, listen),
        [] => bail!("mihomo config has no proxies or proxy-groups"),
        _ => bail!(
            "mihomo config has multiple profiles [{}]; pass --profile",
            profiles.join(", ")
        ),
    }
}

fn select_xray_outbound<'a>(
    outbounds: &'a [XrayOutbound],
    profile: Option<&str>,
) -> Result<&'a XrayOutbound> {
    if let Some(profile) = profile {
        let mut matches = outbounds
            .iter()
            .filter(|outbound| outbound.name() == profile);
        let first = matches
            .next()
            .with_context(|| format!("xray outbound {profile} was not found"))?;
        ensure!(
            matches.next().is_none(),
            "xray outbound profile {profile} is defined more than once"
        );
        return Ok(first);
    }
    match outbounds {
        [outbound] => Ok(outbound),
        [] => bail!("xray config has no outbounds"),
        _ => bail!(
            "xray config has multiple outbounds [{}]; pass --profile",
            outbounds
                .iter()
                .map(XrayOutbound::name)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn select_xray_inbound<'a>(
    inbounds: &'a [aerion::config_compat::xray::XrayInbound],
    profile: Option<&str>,
) -> Result<&'a aerion::config_compat::xray::XrayInbound> {
    if let Some(profile) = profile {
        let mut matches = inbounds.iter().filter(|inbound| inbound.name() == profile);
        let first = matches
            .next()
            .with_context(|| format!("xray config has no inbound profile {profile}"))?;
        ensure!(
            matches.next().is_none(),
            "xray inbound profile {profile} is defined more than once"
        );
        if inbounds.len() > 1 {
            tracing::warn!(
                profile,
                total = inbounds.len(),
                "running only the selected xray inbound; other inbounds are not listened on"
            );
        }
        return Ok(first);
    }
    match inbounds {
        [] => bail!("xray server config has no inbounds"),
        [inbound] => Ok(inbound),
        _ => bail!(
            "xray config has multiple inbound profiles [{}]; pass --profile",
            inbounds
                .iter()
                .map(|inbound| inbound.name())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn select_singbox_outbound<'a>(
    config: &'a SingBoxConfig,
    profile: Option<&str>,
) -> Result<&'a SingBoxOutbound> {
    if let Some(profile) = profile {
        return config.resolved_outbound_profile(profile);
    }
    match config.outbounds.as_slice() {
        [outbound] => config.resolved_outbound_profile(outbound.name()),
        [] => bail!("sing-box config has no outbounds"),
        _ => bail!(
            "sing-box config has multiple outbounds [{}]; pass --profile",
            config
                .outbounds
                .iter()
                .map(SingBoxOutbound::name)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn select_singbox_inbound<'a>(
    inbounds: &'a [aerion::config_compat::singbox::SingBoxInbound],
    profile: Option<&str>,
) -> Result<&'a aerion::config_compat::singbox::SingBoxInbound> {
    if let Some(profile) = profile {
        let mut matches = inbounds.iter().filter(|inbound| inbound.name() == profile);
        let first = matches
            .next()
            .with_context(|| format!("sing-box config has no inbound profile {profile}"))?;
        ensure!(
            matches.next().is_none(),
            "sing-box inbound profile {profile} is defined more than once"
        );
        if inbounds.len() > 1 {
            tracing::warn!(
                profile,
                total = inbounds.len(),
                "running only the selected sing-box inbound; other inbounds are not listened on"
            );
        }
        return Ok(first);
    }
    match inbounds {
        [] => bail!("sing-box server config has no inbounds"),
        [inbound] => Ok(inbound),
        _ => bail!(
            "sing-box config has multiple inbound profiles [{}]; pass --profile",
            inbounds
                .iter()
                .map(|inbound| inbound.name())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn native_client_name(client: &ClientFileConfig) -> &str {
    client.name.as_deref().unwrap_or(&client.protocol)
}

fn native_server_name(server: &ServerFileConfig) -> &str {
    server.name.as_deref().unwrap_or(&server.protocol)
}

fn native_profile_names(config: &AerionFileConfig) -> String {
    config
        .clients
        .iter()
        .map(native_client_name)
        .chain(config.servers.iter().map(native_server_name))
        .collect::<Vec<_>>()
        .join(", ")
}

fn parse_host_port(value: &str) -> Result<(String, u16)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .with_context(|| format!("invalid bracketed server address: {value}"))?;
        let port = tail
            .strip_prefix(':')
            .with_context(|| format!("server port is missing: {value}"))?
            .parse::<u16>()
            .with_context(|| format!("parse server port: {value}"))?;
        ensure!(!host.trim().is_empty(), "server host is empty: {value}");
        ensure!(port != 0, "server port must not be 0: {value}");
        return Ok((host.to_string(), port));
    }
    let (host, port) = value
        .rsplit_once(':')
        .with_context(|| format!("server address must be host:port: {value}"))?;
    if host.contains(':') {
        bail!("IPv6 server address must use [addr]:port form: {value}");
    }
    let port = port
        .parse::<u16>()
        .with_context(|| format!("parse server port: {value}"))?;
    ensure!(!host.trim().is_empty(), "server host is empty: {value}");
    ensure!(port != 0, "server port must not be 0: {value}");
    Ok((host.to_string(), port))
}

/// Native SOCKS/HTTP server credentials: primary `username` +
/// `password` (username defaults to the password, panel UUID
/// shape) plus `users` entries as `username:password` or a bare
/// UUID (username == password).
fn native_proxy_user_pairs(
    username: &str,
    password: &str,
    users: &[String],
) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    if !password.is_empty() {
        // "default" is the config-wide username default (Mieru),
        // not an operator-chosen proxy username.
        let username = if username.is_empty() || username == "default" {
            password
        } else {
            username
        };
        pairs.push((username.to_string(), password.to_string()));
    }
    for user in users {
        match user.split_once(':') {
            Some((name, pass)) if !name.is_empty() && !pass.is_empty() => {
                pairs.push((name.to_string(), pass.to_string()))
            }
            // Empty entries and `name:` / `:pass` fragments are
            // dropped, not turned into ("", "")-style credentials.
            Some(_) => {}
            None if !user.is_empty() => pairs.push((user.clone(), user.clone())),
            None => {}
        }
    }
    pairs
}

fn is_anytls(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("anytls") || protocol.eq_ignore_ascii_case("any-tls")
}

fn is_hysteria2(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("hysteria2") || protocol.eq_ignore_ascii_case("hy2")
}

fn is_hysteria(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("hysteria") || protocol.eq_ignore_ascii_case("hy1")
}

fn is_mieru(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("mieru") || protocol.eq_ignore_ascii_case("mierus")
}

fn is_tuic(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("tuic")
}

fn is_naive(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("naive")
        || protocol.eq_ignore_ascii_case("naive+https")
        || protocol.eq_ignore_ascii_case("naive+quic")
}

fn is_shadowsocks(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("shadowsocks") || protocol.eq_ignore_ascii_case("ss")
}

fn is_socks_proxy(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("socks")
        || protocol.eq_ignore_ascii_case("socks5")
        || protocol.eq_ignore_ascii_case("socks5h")
}

fn is_http_proxy(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("http")
        || protocol.eq_ignore_ascii_case("https")
        || protocol.eq_ignore_ascii_case("http-proxy")
        || protocol.eq_ignore_ascii_case("https-proxy")
        || protocol.eq_ignore_ascii_case("http+tls")
}

fn is_trojan(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("trojan")
}

fn is_vless(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("vless")
}

fn is_vmess(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("vmess")
}

fn native_user_id(user_id: Option<String>, username: &str, label: &str) -> Result<String> {
    user_id
        .or_else(|| {
            let username = username.trim();
            (!username.is_empty() && username != "default").then(|| username.to_string())
        })
        .with_context(|| format!("{label} requires uuid/user_id"))
}

fn native_vless_transport(
    network: Option<&str>,
    path: Option<String>,
    host: Option<String>,
    headers: BTreeMap<String, String>,
    http_header: Option<&serde_json::Value>,
) -> Result<VlessTransportConfig> {
    if let Some(http_header) = http_header {
        // `type: "none"` / empty object means no camouflage:
        // fall through to the plain transport selection.
        if let Some(options) = aerion::TcpHttpHeaderOptions::parse_xray_header(http_header)? {
            let network = network.unwrap_or("tcp").trim();
            ensure!(
                network.is_empty()
                    || network.eq_ignore_ascii_case("tcp")
                    || network.eq_ignore_ascii_case("raw"),
                "http_header camouflage requires network = \"tcp\", got {network}"
            );
            ensure!(
                path.is_none() && host.is_none() && headers.is_empty(),
                "http_header camouflage carries its own path/host/headers; do not also set path, host, or headers"
            );
            return VlessTransportConfig::tcp_http_header(options);
        }
    }
    VlessTransportConfig::from_network(
        network.unwrap_or("tcp"),
        path,
        host,
        headers.into_iter().collect(),
    )
}

fn native_reality_server_config(
    server: &ServerFileConfig,
    transport: &VlessTransportConfig,
    protocol: &str,
) -> Result<Option<RealityServerConfig>> {
    let Some(private_key) = server.reality_private_key.as_deref() else {
        ensure!(
            server.reality_max_time_diff_secs == 0
                && server.reality_min_client_version.is_none()
                && server.reality_max_client_version.is_none(),
            "{protocol} server sets REALITY limits without reality_private_key"
        );
        return Ok(None);
    };
    let mut config = RealityServerConfig::from_strings(
        server
            .reality_server_name
            .clone()
            .with_context(|| format!("{protocol} REALITY server requires reality_server_name"))?,
        server.reality_server_port.unwrap_or(443),
        server.reality_server_names.clone(),
        private_key,
        &server.reality_short_ids,
        transport.alpn_protocols(),
    )?;
    config.max_time_diff_secs = server.reality_max_time_diff_secs;
    config.min_client_version = server
        .reality_min_client_version
        .as_deref()
        .map(aerion::parse_reality_client_version)
        .transpose()?
        .flatten();
    config.max_client_version = server
        .reality_max_client_version
        .as_deref()
        .map(aerion::parse_reality_client_version)
        .transpose()?
        .flatten();
    config.validate()?;
    Ok(Some(config))
}

/// Reject native-config fields that the selected protocol does
/// not use. Previously they were silently discarded, so e.g.
/// `protocol = "socks"` with `tls = true` and a cert/key started
/// a plaintext SOCKS server, and `tls = false` on Trojan/AnyTLS
/// (always TLS) was ignored. Fields with defaults are only
/// checked when they differ from the default, since an explicit
/// default value is indistinguishable from an omitted one.
fn validate_native_server_fields(server: &ServerFileConfig) -> Result<()> {
    let protocol = server.protocol.as_str();
    let anytls = is_anytls(protocol);
    let hy2 = is_hysteria2(protocol);
    let hy1 = is_hysteria(protocol);
    let tuic = is_tuic(protocol);
    let naive = is_naive(protocol);
    let trojan = is_trojan(protocol);
    let vless = is_vless(protocol);
    let vmess = is_vmess(protocol);
    let socks = is_socks_proxy(protocol);
    let http = is_http_proxy(protocol);
    let ss = is_shadowsocks(protocol);
    let mieru = is_mieru(protocol);
    let always_tls = anytls || hy2 || hy1 || tuic || naive || trojan;
    let no_tls = socks || ss || mieru;
    let has_cert_material = server.cert.is_some()
        || server.key.is_some()
        || !server.certificates.is_empty()
        || server.key_pem.is_some();
    let reject = |field: &str| -> Result<()> {
        bail!(
            "{protocol} server does not use {field}; remove it (it would otherwise be silently ignored)"
        )
    };
    if server.tls == Some(false) && always_tls {
        bail!("{protocol} server is always TLS; tls = false cannot be honoured");
    }
    if server.tls == Some(true) && no_tls {
        bail!("{protocol} server has no TLS mode; tls = true cannot be honoured");
    }
    if has_cert_material && no_tls {
        return reject("cert/key");
    }
    if server.tls == Some(false) && has_cert_material && (vless || vmess || http) {
        bail!("{protocol} server sets cert/key while tls = false; remove one of them");
    }
    if server.reality_private_key.is_some() && has_cert_material {
        bail!(
            "{protocol} server sets both REALITY and cert/key; REALITY replaces the TLS identity, remove the cert/key"
        );
    }
    if server.reality_private_key.is_some() && server.tls == Some(true) {
        bail!("{protocol} server sets both REALITY and tls = true; remove one of them");
    }
    let ech_set = server
        .ech_server_keys
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty());
    if ech_set && server.tls == Some(false) {
        bail!("{protocol} server sets ech_server_keys while tls = false");
    }
    if ech_set && server.reality_private_key.is_some() {
        bail!("{protocol} server sets both ech_server_keys and REALITY; they cannot be combined");
    }
    if !server.alpn_protocols.is_empty() && !(hy2 || tuic) {
        return reject("alpn");
    }
    if server.masquerade.is_some() && !hy2 {
        return reject("masquerade");
    }
    if (server.obfs.is_some() || server.obfs_password.is_some()) && !(hy2 || hy1) {
        return reject("obfs/obfs_password");
    }
    if !server.flow.is_empty() && !vless {
        return reject("flow");
    }
    if (server.network.is_some()
        || server.path.is_some()
        || server.host.is_some()
        || !server.headers.is_empty())
        && !(trojan || vless || vmess)
    {
        return reject("network/path/host/headers");
    }
    if server.security.is_some() && !(ss || vmess) {
        return reject("security/cipher");
    }
    if server.user_id.is_some() && !(vless || vmess) {
        return reject("user_id");
    }
    if server.mtu != 0 && !mieru {
        return reject("mtu");
    }
    if (server.user_hint_mandatory
        || server.traffic_pattern.is_some()
        || server.nonce_pattern.is_some())
        && !mieru
    {
        return reject("user_hint_mandatory/traffic_pattern/nonce_pattern");
    }
    if !server.transport.eq_ignore_ascii_case("tcp") && !(mieru || naive) {
        return reject("transport");
    }
    if server.udp_over_tcp && !(ss || naive) {
        return reject("udp_over_tcp");
    }
    if server.upload_bandwidth.is_some() && !(hy2 || hy1) {
        return reject("upload_bandwidth");
    }
    if server.download_bandwidth.is_some() && !hy1 {
        return reject("download_bandwidth");
    }
    if server.cc_rx != "0" && !hy2 {
        return reject("cc_rx");
    }
    if server.congestion_control != "bbr" && !(hy2 || tuic) {
        return reject("congestion_control");
    }
    if server.auth_timeout != 10 && !(hy2 || hy1) {
        return reject("auth_timeout");
    }
    if server.quic_congestion_control != "bbr" && !naive {
        return reject("quic_congestion_control");
    }
    if server.udp_relay_mode != "native" {
        return reject("udp_relay_mode (client-side only)");
    }
    if server.heartbeat_interval_secs != default_heartbeat_interval_secs() && !(anytls || tuic) {
        return reject("heartbeat_interval_secs");
    }
    if server.padding_scheme != PaddingScheme::default_lines() && !anytls {
        return reject("padding_scheme");
    }
    if (server.multiplex || server.multiplex_max_streams != 0) && !anytls {
        return reject("multiplex/multiplex_max_streams");
    }
    Ok(())
}

fn validate_native_client_fields(client: &ClientFileConfig) -> Result<()> {
    let protocol = client.protocol.as_str();
    let anytls = is_anytls(protocol);
    let hy2 = is_hysteria2(protocol);
    let tuic = is_tuic(protocol);
    let naive = is_naive(protocol);
    let trojan = is_trojan(protocol);
    let vless = is_vless(protocol);
    let vmess = is_vmess(protocol);
    let socks = is_socks_proxy(protocol);
    let http = is_http_proxy(protocol);
    let ss = is_shadowsocks(protocol);
    let mieru = is_mieru(protocol);
    let always_tls = anytls || hy2 || tuic || naive || trojan;
    let no_tls = socks || ss || mieru;
    let tls_options_set = client.insecure
        || client.sni.is_some()
        || !client.ca_cert_paths.is_empty()
        || !client.ca_certificates.is_empty()
        || client.disable_system_roots
        || !client.pinned_cert_sha256.is_empty()
        || client.client_fingerprint.is_some()
        || client.certificate_fingerprint.is_some();
    let reject = |field: &str| -> Result<()> {
        bail!(
            "{protocol} client does not use {field}; remove it (it would otherwise be silently ignored)"
        )
    };
    if client.tls == Some(false) && always_tls {
        bail!("{protocol} client is always TLS; tls = false cannot be honoured");
    }
    if client.tls == Some(true) && no_tls {
        bail!("{protocol} client has no TLS mode; tls = true cannot be honoured");
    }
    if tls_options_set && no_tls {
        return reject("TLS options (insecure/sni/ca/pin/fingerprint)");
    }
    if client.tls == Some(false) && tls_options_set && (vless || vmess || http) {
        bail!("{protocol} client sets TLS options while tls = false; remove one of them");
    }
    if client.reality_public_key.is_some() && client.tls == Some(true) {
        bail!("{protocol} client sets both REALITY and tls = true; remove one of them");
    }
    if !client.alpn_protocols.is_empty() && !tuic {
        return reject("alpn");
    }
    if (client.network.is_some() || client.path.is_some() || client.host.is_some())
        && !(trojan || vless || vmess)
    {
        return reject("network/path/host");
    }
    if !client.headers.is_empty() && !(trojan || vless || vmess || naive || http) {
        return reject("headers");
    }
    if !client.flow.is_empty() && !vless {
        return reject("flow");
    }
    if !client.packet_encoding.is_empty() && !(vless || vmess) {
        return reject("packet_encoding");
    }
    if client.mux && !(vless || anytls) {
        return reject("mux");
    }
    if (client.multiplex
        || client.multiplex_max_connections != 0
        || client.multiplex_max_streams != 0)
        && !anytls
    {
        return reject("multiplex/multiplex_max_connections/multiplex_max_streams");
    }
    if (client.obfs.is_some() || client.obfs_password.is_some()) && !hy2 {
        return reject("obfs/obfs_password");
    }
    if (client.upload_bandwidth.is_some() || client.download_bandwidth.is_some()) && !hy2 {
        return reject("upload/download_bandwidth");
    }
    if client.certificate_fingerprint.is_some() && !hy2 {
        return reject("certificate_fingerprint");
    }
    if client.security.is_some() && !(ss || vmess) {
        return reject("security/cipher");
    }
    if client.user_id.is_some() && !(vless || vmess) {
        return reject("user_id");
    }
    if client.mtu != 0 && !mieru {
        return reject("mtu");
    }
    if (client.traffic_pattern.is_some() || client.nonce_pattern.is_some()) && !mieru {
        return reject("traffic_pattern/nonce_pattern");
    }
    if !client.transport.eq_ignore_ascii_case("tcp") && !(mieru || naive) {
        return reject("transport");
    }
    if client.udp_over_tcp && !(ss || naive) {
        return reject("udp_over_tcp");
    }
    if client.congestion_control != "bbr" && !(hy2 || tuic) {
        return reject("congestion_control");
    }
    if client.quic_congestion_control != "bbr" && !naive {
        return reject("quic_congestion_control");
    }
    if client.udp_relay_mode != "native" && !tuic {
        return reject("udp_relay_mode");
    }
    if client.heartbeat_interval_secs != default_heartbeat_interval_secs() && !(anytls || tuic) {
        return reject("heartbeat_interval_secs");
    }
    if client.padding_scheme != PaddingScheme::default_lines() && !anytls {
        return reject("padding_scheme");
    }
    Ok(())
}

/// Native file-config protocols handled by the generic
/// client/server dispatch below. Protocols with dedicated
/// dispatch earlier (flux/sudoku/socks/http/...) never reach
/// here; this list is that dispatch's subset, not the whole
/// supported set — keep it in sync when adding a generic
/// protocol, or it will be rejected here despite dispatch.
fn ensure_supported_protocol(protocol: &str) -> Result<()> {
    const SUPPORTED: &[&str] = &[
        "anytls",
        "any-tls",
        "hysteria2",
        "mieru",
        "naive",
        "shadowsocks",
        "trojan",
        "tuic",
        "vless",
        "vmess",
    ];
    if SUPPORTED.iter().any(|s| s.eq_ignore_ascii_case(protocol)) {
        Ok(())
    } else {
        bail!("unsupported protocol: {protocol}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_config(json: serde_json::Value) -> ClientFileConfig {
        serde_json::from_value(json).expect("client config")
    }

    fn server_config(json: serde_json::Value) -> ServerFileConfig {
        serde_json::from_value(json).expect("server config")
    }

    #[test]
    fn native_server_rejects_tls_fields_on_plaintext_protocols() {
        let server = server_config(serde_json::json!({
            "protocol": "socks",
            "listen": "127.0.0.1:1080",
            "password": "x",
            "tls": true,
            "cert": "cert.pem",
            "key": "key.pem"
        }));
        assert!(validate_native_server_fields(&server).is_err());
        let server = server_config(serde_json::json!({
            "protocol": "trojan",
            "listen": "127.0.0.1:443",
            "password": "x",
            "tls": false
        }));
        assert!(validate_native_server_fields(&server).is_err());
        let server = server_config(serde_json::json!({
            "protocol": "vless",
            "listen": "127.0.0.1:443",
            "password": "x",
            "tls": false,
            "ech_server_keys": "abc"
        }));
        assert!(validate_native_server_fields(&server).is_err());
        // Ordinary configs still pass.
        let server = server_config(serde_json::json!({
            "protocol": "hysteria2",
            "listen": "127.0.0.1:443",
            "password": "x",
            "cert": "cert.pem",
            "key": "key.pem",
            "alpn": ["h3"]
        }));
        assert!(validate_native_server_fields(&server).is_ok());
    }

    #[test]
    fn native_client_rejects_irrelevant_fields() {
        let client = client_config(serde_json::json!({
            "protocol": "shadowsocks",
            "listen": "127.0.0.1:1080",
            "server": "example.com:8388",
            "password": "x",
            "security": "aes-256-gcm",
            "insecure": true
        }));
        assert!(validate_native_client_fields(&client).is_err());
        let client = client_config(serde_json::json!({
            "protocol": "anytls",
            "listen": "127.0.0.1:1080",
            "server": "example.com:443",
            "password": "x",
            "alpn": ["h2"]
        }));
        assert!(validate_native_client_fields(&client).is_err());
    }

    #[test]
    fn parse_host_port_rejects_empty_host_and_zero_port() {
        assert!(parse_host_port(":443").is_err());
        assert!(parse_host_port("example.com:0").is_err());
        assert!(parse_host_port("[::1]:0").is_err());
        assert_eq!(
            parse_host_port("example.com:443").unwrap(),
            ("example.com".to_string(), 443)
        );
    }

    #[test]
    fn proxy_user_pairs_skip_malformed_entries() {
        let pairs = native_proxy_user_pairs(
            "default",
            "main-pass",
            &[
                "".to_string(),
                ":x".to_string(),
                "alice:".to_string(),
                "bob:bob-pass".to_string(),
                "uuid-1".to_string(),
            ],
        );
        assert_eq!(
            pairs,
            vec![
                ("main-pass".to_string(), "main-pass".to_string()),
                ("bob".to_string(), "bob-pass".to_string()),
                ("uuid-1".to_string(), "uuid-1".to_string()),
            ]
        );
    }
}
