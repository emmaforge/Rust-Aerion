use anyhow::{Context, Result, ensure};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use tokio::task::JoinHandle;
use tproxy_config::IpCidr;
use tun2proxy::{ArgProxy, Args};

pub use tun2proxy::{
    ArgDns as TunDnsStrategy, ArgVerbosity as TunVerbosity,
    CancellationToken as TunCancellationToken,
};

// tun2proxy's DEFAULT_MTU is 65535 on Windows (Wintun
// MAX_IP_PACKET_SIZE) and 1500 elsewhere; the runtime
// range validated below is 576..=9000, so the default
// must clamp into it or TunConfig::new is unusable on
// Windows (CI windows Test failure, audit34).
pub const DEFAULT_TUN_MTU: u16 = if tun2proxy::DEFAULT_MTU > 9000 {
    9000
} else {
    tun2proxy::DEFAULT_MTU
};

#[derive(Clone)]
pub struct TunConfig {
    pub proxy_url: String,
    pub tun_name: Option<String>,
    /// Pre-opened TUN fd (iOS PacketFlow / Android VpnService).
    /// Ownership: with `close_fd_on_drop = false` the caller
    /// keeps ownership and must keep the fd open for the whole
    /// runtime; with `true` the runtime closes it on exit and
    /// the caller must not use or close it afterwards.
    pub tun_fd: Option<i32>,
    pub close_fd_on_drop: bool,
    pub setup: bool,
    pub mtu: u16,
    pub packet_information: bool,
    pub dns: TunDnsStrategy,
    pub dns_addr: IpAddr,
    pub virtual_dns_pool: String,
    pub bypass: Vec<String>,
    pub ipv6: bool,
    pub verbosity: TunVerbosity,
    pub tcp_timeout_secs: u64,
    pub udp_timeout_secs: u64,
    pub max_sessions: usize,
    pub exit_on_fatal_error: bool,
}

impl std::fmt::Debug for TunConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // proxy_url may carry credentials; never print them.
        let without_query = self.proxy_url.split(['?', '#']).next().unwrap_or_default();
        let redacted = match without_query.split_once("://") {
            Some((scheme, rest)) => {
                // Path segments can carry credentials too
                // (socks5://host/token): keep scheme+authority.
                let authority = rest.split('/').next().unwrap_or_default();
                match authority.rsplit_once('@') {
                    Some((_, host)) => format!("{scheme}://***@{host}"),
                    None => format!("{scheme}://{authority}"),
                }
            }
            None => "***".to_string(),
        };
        f.debug_struct("TunConfig")
            .field("proxy_url", &redacted)
            .field("tun_name", &self.tun_name)
            .field("tun_fd", &self.tun_fd)
            .field("mtu", &self.mtu)
            .field("ipv6", &self.ipv6)
            .field("max_sessions", &self.max_sessions)
            .finish_non_exhaustive()
    }
}

pub struct TunRuntime {
    shutdown: TunCancellationToken,
    task: Option<JoinHandle<Result<usize>>>,
}

impl TunConfig {
    pub fn new(proxy_url: impl Into<String>) -> Self {
        Self {
            proxy_url: proxy_url.into(),
            tun_name: None,
            tun_fd: None,
            close_fd_on_drop: false,
            setup: cfg!(not(target_os = "linux")),
            mtu: DEFAULT_TUN_MTU,
            packet_information: cfg!(any(target_os = "macos", target_os = "ios")),
            dns: TunDnsStrategy::Direct,
            dns_addr: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            virtual_dns_pool: "198.18.0.0/15".to_string(),
            bypass: Vec::new(),
            ipv6: false,
            verbosity: TunVerbosity::Info,
            tcp_timeout_secs: 600,
            udp_timeout_secs: 10,
            max_sessions: 200,
            exit_on_fatal_error: false,
        }
    }

    pub fn ios_packet_flow_socket_fd(
        proxy_url: impl Into<String>,
        tun_fd: i32,
        close_fd_on_drop: bool,
    ) -> Self {
        let mut config = Self::new(proxy_url);
        config.tun_fd = Some(tun_fd);
        config.close_fd_on_drop = close_fd_on_drop;
        config.packet_information = true;
        config.setup = false;
        config
    }

    fn to_tun2proxy_args(&self) -> Result<Args> {
        ensure!(
            !(self.tun_name.is_some() && self.tun_fd.is_some()),
            "TUN interface name and TUN file descriptor are mutually exclusive"
        );
        ensure!(
            (576..=9000).contains(&self.mtu),
            "TUN mtu {} is outside 576-9000",
            self.mtu
        );
        if let Some(tun_fd) = self.tun_fd {
            ensure!(tun_fd >= 0, "TUN file descriptor must not be negative");
        }
        ensure!(
            self.tcp_timeout_secs > 0 && self.tcp_timeout_secs <= 86400,
            "TUN tcp timeout is outside 1-86400 seconds"
        );
        ensure!(
            self.udp_timeout_secs > 0 && self.udp_timeout_secs <= 86400,
            "TUN udp timeout is outside 1-86400 seconds"
        );
        ensure!(
            (1..=100_000).contains(&self.max_sessions),
            "TUN max_sessions is outside 1-100000"
        );
        // Scheme/host guardrails before tun2proxy parses: only
        // proxy schemes, never a bare host or file path.
        let (scheme, rest) = self
            .proxy_url
            .split_once("://")
            .context("TUN proxy URL must look like socks5://host:port")?;
        ensure!(
            matches!(
                scheme.to_ascii_lowercase().as_str(),
                "socks5" | "socks5h" | "socks" | "http" | "https"
            ),
            "TUN proxy URL scheme {scheme:?} is not supported"
        );
        ensure!(
            !rest.trim().is_empty() && !rest.contains(char::is_whitespace),
            "TUN proxy URL has an empty or whitespace host"
        );
        if let Some(name) = &self.tun_name {
            ensure!(
                !name.is_empty()
                    && name.len() <= 15
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
                "TUN interface name {name:?} is invalid"
            );
        }
        ensure!(
            !self.dns_addr.is_unspecified() && !self.dns_addr.is_multicast(),
            "TUN dns_addr must be a unicast address"
        );
        let proxy = ArgProxy::try_from(self.proxy_url.as_str())
            .map_err(|error| anyhow::anyhow!("parse TUN proxy URL: {error}"))?;
        let mut args = Args::default();
        args.proxy(proxy)
            .dns(self.dns)
            .dns_addr(self.dns_addr)
            .ipv6_enabled(self.ipv6)
            .setup(self.setup)
            .verbosity(self.verbosity);
        if let Some(tun_name) = &self.tun_name {
            args.tun(tun_name.clone());
        }

        #[cfg(unix)]
        if let Some(tun_fd) = self.tun_fd {
            args.tun_fd(Some(tun_fd))
                .close_fd_on_drop(self.close_fd_on_drop);
        }
        #[cfg(not(unix))]
        ensure!(
            self.tun_fd.is_none(),
            "TUN file descriptors are only supported on Unix targets"
        );

        args.virtual_dns_pool = IpCidr::from_str(&self.virtual_dns_pool)
            .with_context(|| format!("parse TUN virtual DNS pool {}", self.virtual_dns_pool))?;
        // Virtual DNS answers must come from a non-public pool;
        // a public pool would shadow real addresses.
        {
            let network = args.virtual_dns_pool.first_address();
            let private = match network {
                IpAddr::V4(v4) => {
                    v4.is_private()
                        || v4.is_loopback()
                        || (v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
                        || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
                }
                IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
            };
            ensure!(
                private,
                "TUN virtual DNS pool {} is a public range",
                self.virtual_dns_pool
            );
        }
        for bypass in &self.bypass {
            args.bypass(
                IpCidr::from_str(bypass)
                    .with_context(|| format!("parse TUN bypass route {bypass}"))?,
            );
        }
        args.tcp_timeout = self.tcp_timeout_secs;
        args.udp_timeout = self.udp_timeout_secs;
        args.max_sessions = self.max_sessions;
        args.exit_on_fatal_error = self.exit_on_fatal_error;
        Ok(args)
    }
}

impl TunRuntime {
    pub fn shutdown_token(&self) -> TunCancellationToken {
        self.shutdown.clone()
    }

    pub async fn wait(mut self) -> Result<usize> {
        let task = self.task.take().context("TUN runtime task already taken")?;
        task.await.context("join TUN runtime task")?
    }

    pub async fn stop(mut self) -> Result<usize> {
        self.shutdown.cancel();
        // Bounded stop: a wedged tun2proxy task must not hang
        // shutdown (iOS stopTunnel has a hard deadline).
        let mut task = self.task.take().context("TUN runtime task already taken")?;
        match tokio::time::timeout(std::time::Duration::from_secs(10), &mut task).await {
            Ok(joined) => joined.context("join TUN runtime task")?,
            Err(_) => {
                task.abort();
                anyhow::bail!("TUN runtime did not stop within 10s; aborted")
            }
        }
    }
}

impl Drop for TunRuntime {
    fn drop(&mut self) {
        // Dropping the runtime must not detach a live TUN task
        // that keeps capturing traffic with no owner.
        self.shutdown.cancel();
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

pub fn socks_proxy_url(addr: SocketAddr) -> String {
    format!("socks5://{addr}")
}

pub async fn run_tun(config: TunConfig, shutdown: TunCancellationToken) -> Result<usize> {
    let args = config.to_tun2proxy_args()?;
    tun2proxy::general_run_async(args, config.mtu, config.packet_information, shutdown)
        .await
        .context("run TUN proxy")
}

/// Spawn the TUN runtime. Arguments are fully validated before
/// spawning; tun2proxy exposes no readiness signal, so a
/// successful return means "validated and started", not
/// "interface up" — watch the task via `wait`/`stop` for
/// early failure.
pub fn spawn_tun(config: TunConfig) -> Result<TunRuntime> {
    let args = config.to_tun2proxy_args()?;
    let mtu = config.mtu;
    let packet_information = config.packet_information;
    let shutdown = TunCancellationToken::new();
    let task_shutdown = shutdown.clone();
    let task = tokio::spawn(async move {
        tun2proxy::general_run_async(args, mtu, packet_information, task_shutdown)
            .await
            .context("run TUN proxy")
    });
    Ok(TunRuntime {
        shutdown,
        task: Some(task),
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod validation_tests {
    use super::*;

    #[test]
    fn debug_redacts_proxy_credentials() {
        let config = TunConfig::new("socks5://user:secret@127.0.0.1:1080");
        let debug = format!("{config:?}");
        assert!(!debug.contains("secret"));
        assert!(debug.contains("127.0.0.1:1080"));
    }

    #[test]
    fn default_mtu_is_inside_runtime_range() {
        // Windows tun2proxy DEFAULT_MTU is 65535; the
        // clamped default must pass our own validation.
        assert!((576..=9000).contains(&DEFAULT_TUN_MTU));
        let config = TunConfig::new("socks5://127.0.0.1:1080");
        assert_eq!(config.mtu, DEFAULT_TUN_MTU);
    }

    #[test]
    fn invalid_values_are_rejected() {
        let mut config = TunConfig::new("socks5://127.0.0.1:1080");
        config.mtu = 100;
        assert!(config.to_tun2proxy_args().is_err());
        let mut config = TunConfig::new("socks5://127.0.0.1:1080");
        config.max_sessions = 0;
        assert!(config.to_tun2proxy_args().is_err());
        let mut config = TunConfig::new("socks5://127.0.0.1:1080");
        config.tun_fd = Some(-1);
        assert!(config.to_tun2proxy_args().is_err());
    }
}
