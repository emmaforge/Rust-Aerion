use crate::protocol::{ProxyTarget, target_name};
use anyhow::{Context, Result};
#[cfg(any(windows, not(target_os = "linux")))]
use anyhow::{bail, ensure};
use socket2::{Domain, Protocol, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::task::JoinSet;

#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd};

const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(15);
const UDP_BUF_SIZES: [usize; 3] = [8 * 1024 * 1024, 4 * 1024 * 1024, 2 * 1024 * 1024];
const FALLBACK_DNS_SERVERS: [SocketAddr; 6] = [
    SocketAddr::V4(std::net::SocketAddrV4::new(
        Ipv4Addr::new(114, 114, 114, 114),
        53,
    )),
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(223, 5, 5, 5), 53)),
    SocketAddr::V4(std::net::SocketAddrV4::new(
        Ipv4Addr::new(119, 29, 29, 29),
        53,
    )),
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)),
    SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::new(0x2400, 0x3200, 0, 0, 0, 0, 0, 1),
        53,
        0,
        0,
    )),
    SocketAddr::V6(std::net::SocketAddrV6::new(
        Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
        53,
        0,
        0,
    )),
];

/// Returns true when `ip` belongs to the RFC 2544 benchmark range (`198.18.0.0/15`)
/// or tun2proxy's IPv6 VirtualDNS range (`fdfe:dcba:9877::/64`).
pub fn is_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_fake_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            segs[0] == 0xfdfe && segs[1] == 0xdcba && segs[2] == 0x9877 && segs[3] == 0
        }
    }
}

/// Whether a configured/injected resolver address may be
/// queried over the protected socket.
///
/// Loopback resolvers ARE usable: systemd-resolved's stub
/// (127.0.0.53 / 127.0.0.54), Docker's embedded DNS
/// (127.0.0.11), NetworkManager/dnsmasq and a local
/// AdGuard/Pi-hole (127.0.0.1 / ::1) are the OS-configured
/// resolver on a large share of Linux desktops and containers,
/// and excluding them left protected DNS with no server at all
/// (fail-closed, no resolution at all) on exactly those
/// hosts. Querying the
/// stub over the protected socket mirrors what the OS does;
/// if its upstream is the TUN fake-IP DNS, the answer is
/// fake-IP and is filtered by the caller, so this cannot
/// silently reintroduce fake-IP results. Unspecified,
/// multicast and fake-IP addresses stay excluded, as do
/// link-local addresses without a scope (see
/// [`is_usable_dns_addr`]).
#[cfg(any(windows, unix))]
fn is_usable_dns_ip(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_multicast() || is_fake_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_usable_dns_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            !v6.is_unicast_link_local() && (seg0 & 0xffc0) != 0xfec0
        }
    }
}

/// Address-level check: an IPv6 link-local resolver (the
/// `fe80::1` a router advertises via RA) is usable only with
/// a scope id naming the link; scopeless link-local would
/// fail or, worse, egress the wrong interface.
#[cfg(any(windows, unix))]
fn is_usable_dns_addr(addr: SocketAddr) -> bool {
    match addr {
        SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() => v6.scope_id() != 0,
        _ => is_usable_dns_ip(addr.ip()),
    }
}

/// Parse one resolv.conf `nameserver` value, including the
/// scoped form glibc accepts (`fe80::1%eth0`, `fe80::1%3`).
/// Returns `None` for unparseable values and for a named
/// scope this platform cannot resolve to an interface index.
#[cfg(unix)]
fn parse_resolv_nameserver(value: &str) -> Option<SocketAddr> {
    let (ip_text, scope_text) = match value.split_once('%') {
        Some((ip, scope)) => (ip, Some(scope)),
        None => (value, None),
    };
    let ip: IpAddr = ip_text.parse().ok()?;
    let scope_id = match scope_text {
        None => 0,
        Some(scope) => match scope.parse::<u32>() {
            Ok(index) => index,
            Err(_) => interface_index(scope)?,
        },
    };
    let addr = match ip {
        IpAddr::V4(v4) => SocketAddr::V4(std::net::SocketAddrV4::new(v4, 53)),
        IpAddr::V6(v6) => SocketAddr::V6(std::net::SocketAddrV6::new(v6, 53, 0, scope_id)),
    };
    is_usable_dns_addr(addr).then_some(addr)
}

#[cfg(all(unix, any(target_os = "linux", target_os = "ios")))]
fn interface_index(name: &str) -> Option<u32> {
    let c_name = std::ffi::CString::new(name).ok()?;
    // SAFETY: if_nametoindex takes a NUL-terminated name and
    // returns 0 on failure; no memory is retained.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    (index != 0).then_some(index)
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "ios"))))]
fn interface_index(_name: &str) -> Option<u32> {
    // No libc dependency on this target: numeric scopes
    // (`fe80::1%3`) still parse above.
    None
}

#[cfg(any(test, windows))]
pub(crate) fn is_tunnel_or_vpn_adapter(if_type: u32, name: &str, description: &str) -> bool {
    // 24 = IF_TYPE_SOFTWARE_LOOPBACK, 53 = IF_TYPE_PROP_VIRTUAL (Wintun/Tailscale/WireGuard),
    // 131 = IF_TYPE_TUNNEL.
    if matches!(if_type, 24 | 53 | 131) {
        return true;
    }
    let name_lower = name.to_ascii_lowercase();
    let desc_lower = description.to_ascii_lowercase();
    const KEYWORDS: [&str; 15] = [
        "wintun",
        "wireguard",
        "tailscale",
        "zerotier",
        "tap-windows",
        "tap adapter",
        "openvpn",
        "sing-tun",
        "clash",
        "mihomo",
        "neto",
        "secovpn",
        "xbclient",
        "utun",
        "npcap",
    ];
    KEYWORDS
        .iter()
        .any(|kw| name_lower.contains(kw) || desc_lower.contains(kw))
}

#[cfg(any(test, windows))]
pub(crate) fn is_hypervisor_bridge_adapter(name: &str, description: &str) -> bool {
    let name_lower = name.to_ascii_lowercase();
    let desc_lower = description.to_ascii_lowercase();
    const BRIDGE_KEYWORDS: [&str; 5] = ["vethernet", "wsl", "vmware", "virtualbox", "docker"];
    BRIDGE_KEYWORDS
        .iter()
        .any(|kw| name_lower.contains(kw) || desc_lower.contains(kw))
}

type SocketProtector = Arc<dyn Fn(i32) -> Result<()> + Send + Sync + 'static>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OutboundInterface {
    pub name: Option<String>,
    pub ipv4_index: Option<u32>,
    pub ipv6_index: Option<u32>,
}

// Process-global by design: the embedding host (Android VPN
// service / desktop TUN app) owns exactly one protector and one
// outbound interface per process. Running several independent
// cores with different protectors in one process is not
// supported; the last setter wins.
static SOCKET_PROTECTOR: RwLock<Option<SocketProtector>> = RwLock::new(None);
/// Host-injected protected DNS servers (iOS/Android hosts read
/// them from NetworkExtension / ConnectivityManager, where no
/// resolv.conf exists). Preferred over platform collection.
static INJECTED_DNS_SERVERS: RwLock<Vec<SocketAddr>> = RwLock::new(Vec::new());
/// Hardcoded public resolvers leak every queried name to third
/// parties; they are opt-in only, never a silent default.
static ALLOW_PUBLIC_DNS_FALLBACK: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Inject the host's protected DNS servers. Loopback stub /
/// local resolvers (127.0.0.53, 127.0.0.11, 127.0.0.1, ::1)
/// and scoped link-local resolvers (`[fe80::1%3]:53`) are
/// accepted; unspecified, multicast, fake-IP and scopeless
/// link-local entries are dropped **with a warning** so the
/// host can tell its injection was filtered instead of
/// discovering it via fail-closed resolution.
pub fn set_protected_dns_servers(servers: Vec<SocketAddr>) {
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    for server in servers {
        let server = if server.port() == 0 {
            SocketAddr::new(server.ip(), 53)
        } else {
            server
        };
        if is_usable_dns_addr(server) {
            if !accepted.contains(&server) {
                accepted.push(server);
            }
        } else {
            rejected.push(server);
        }
    }
    if !rejected.is_empty() {
        tracing::warn!(
            rejected = ?rejected,
            "host-injected protected DNS servers filtered out (unspecified/multicast/fake-IP/scopeless link-local); protected DNS may fail closed"
        );
    }
    *INJECTED_DNS_SERVERS
        .write()
        .unwrap_or_else(|e| e.into_inner()) = accepted;
}

pub fn clear_protected_dns_servers() {
    INJECTED_DNS_SERVERS
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

pub fn set_public_dns_fallback_allowed(allowed: bool) {
    ALLOW_PUBLIC_DNS_FALLBACK.store(allowed, std::sync::atomic::Ordering::SeqCst);
}

fn public_dns_fallback_allowed() -> bool {
    // audit19 L12: env read cached once; an unknown spelling
    // warned on every resolution attempt before.
    static ENV_ALLOWED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    ALLOW_PUBLIC_DNS_FALLBACK.load(std::sync::atomic::Ordering::SeqCst)
        || *ENV_ALLOWED
            .get_or_init(|| crate::io_util::env_bool("AERION_ALLOW_PUBLIC_DNS_FALLBACK", false))
}
static OUTBOUND_INTERFACE: RwLock<Option<OutboundInterface>> = RwLock::new(None);

pub fn set_socket_protector<F>(protector: F)
where
    F: Fn(i32) -> Result<()> + Send + Sync + 'static,
{
    *SOCKET_PROTECTOR.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(protector));
}

pub fn clear_socket_protector() {
    *SOCKET_PROTECTOR.write().unwrap_or_else(|e| e.into_inner()) = None;
}

pub fn set_outbound_interface(interface: OutboundInterface) {
    // Log after releasing the lock: a log subscriber that
    // re-enters this module would otherwise deadlock.
    let changed = {
        let mut guard = OUTBOUND_INTERFACE
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let changed = guard.as_ref() != Some(&interface);
        *guard = Some(interface.clone());
        changed
    };
    if changed {
        tracing::info!(
            name = ?interface.name,
            ipv4_index = ?interface.ipv4_index,
            ipv6_index = ?interface.ipv6_index,
            "Aerion outbound interface updated"
        );
    }
}

pub fn clear_outbound_interface() {
    *OUTBOUND_INTERFACE
        .write()
        .unwrap_or_else(|e| e.into_inner()) = None;
}

pub fn detect_default_outbound_interface() -> Option<OutboundInterface> {
    #[cfg(windows)]
    {
        return windows_udp::detect_default_interface();
    }
    #[cfg(target_os = "linux")]
    {
        let table = std::fs::read_to_string("/proc/net/route").ok()?;
        parse_linux_default_route_interface(&table).map(|iface| OutboundInterface {
            name: Some(iface),
            ipv4_index: None,
            ipv6_index: None,
        })
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        None
    }
}

/// Pick the interface of the lowest-metric IPv4 default route
/// from `/proc/net/route` contents, skipping known tunnel/VPN
/// interfaces. (The first default route in the file is not
/// necessarily the one the kernel prefers.)
#[cfg(any(target_os = "linux", test))]
fn parse_linux_default_route_interface(table: &str) -> Option<String> {
    const TUNNEL_PREFIXES: [&str; 9] = [
        "tun",
        "utun",
        "wg",
        "tailscale",
        "zt",
        "clash",
        "sing",
        "Meta",
        "neto",
    ];
    let mut best: Option<(u32, &str)> = None;
    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Iface Destination Gateway Flags RefCnt Use Metric Mask ...
        if cols.len() < 7 || cols[1] != "00000000" {
            continue;
        }
        let iface = cols[0];
        if TUNNEL_PREFIXES
            .iter()
            .any(|prefix| iface.starts_with(prefix))
        {
            continue;
        }
        let metric: u32 = cols[6].parse().unwrap_or(u32::MAX);
        if best.is_none_or(|(best_metric, _)| metric < best_metric) {
            best = Some((metric, iface));
        }
    }
    best.map(|(_, iface)| iface.to_string())
}

pub fn configure_udp_socket_buffers(socket: &Socket) {
    for size in UDP_BUF_SIZES {
        if socket.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in UDP_BUF_SIZES {
        if socket.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

/// Set Don't-Fragment on a UDP socket so QUIC DPLPMTUD probes
/// measure the real path MTU instead of being IP-fragmented and
/// ACKed at an inflated size. Returns true only when DF is
/// actually in effect; callers report `may_fragment() = !result`
/// to quinn, which disables MTU discovery when fragmentation is
/// possible. Linux only for now; other platforms return false
/// (discovery stays off there, the pre-existing behaviour).
pub fn set_udp_dont_fragment(socket: &std::net::UdpSocket) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = socket.as_raw_fd();
        let is_v6 = socket
            .local_addr()
            .map(|addr| addr.is_ipv6())
            .unwrap_or(false);
        // SAFETY: fd is a live UDP socket owned by `socket`;
        // setsockopt with a 4-byte int option value.
        unsafe {
            // IP_PMTUDISC_PROBE (like quinn-udp), not DO: DF is
            // set, but the kernel's cached PMTU guess is ignored
            // so probes measure the real path instead of failing
            // locally against a stale ICMP PTB value.
            let value: libc::c_int = 3; // IP_PMTUDISC_PROBE
            let v4_ok = libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                10, // IP_MTU_DISCOVER
                &value as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0;
            if !is_v6 {
                return v4_ok;
            }
            let one: libc::c_int = 1;
            let v6_frag_ok = libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                62, // IPV6_DONTFRAG
                &one as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0;
            let probe: libc::c_int = 3; // IPV6_PMTUDISC_PROBE
            let v6_probe_ok = libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                23, // IPV6_MTU_DISCOVER
                &probe as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            ) == 0;
            let v6_ok = v6_frag_ok && v6_probe_ok;
            // Dual-stack socket: v4-mapped destinations use the v4
            // option, native v6 the v6 one; require both so no
            // destination class can fragment.
            v4_ok && v6_ok
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        false
    }
}

/// True for EMSGSIZE send failures. With DF set, an MTU probe
/// larger than the path MTU fails locally with EMSGSIZE instead
/// of being dropped on the wire; quinn-udp swallows that as a
/// successful send (the probe simply never gets ACKed and the
/// MTU stays put), and custom AsyncUdpSocket impls must do the
/// same or the error propagates and kills the connection.
pub fn is_message_too_large(error: &std::io::Error) -> bool {
    // EMSGSIZE raw codes (libc is only a linux/ios dependency):
    // linux/android 90, apple 40, windows WSAEMSGSIZE 10040.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        error.raw_os_error() == Some(90)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos"
    ))]
    {
        error.raw_os_error() == Some(40)
    }
    #[cfg(windows)]
    {
        error.raw_os_error() == Some(10040)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        windows
    )))]
    {
        let _ = error;
        false
    }
}

pub fn protect_socket_fd(fd: i32) -> Result<()> {
    let protector = SOCKET_PROTECTOR
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(protector) = protector {
        protector(fd)?;
    }
    Ok(())
}

pub async fn connect_proxy_target(target: &ProxyTarget) -> Result<TcpStream> {
    target.validate()?;
    match tokio::time::timeout(Duration::from_secs(15), async {
        match target {
            ProxyTarget::Ip(addr) => connect_tcp_addr(*addr)
                .await
                .with_context(|| format!("connect target {addr}")),
            ProxyTarget::Domain(host, port) => connect_tcp_host_port(host, *port)
                .await
                .with_context(|| format!("connect target {host}:{port}")),
        }
    })
    .await
    {
        Ok(result) => result,
        Err(_) => {
            let err = std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("connect target {} timed out", target_name(target)),
            );
            Err(err).context("connect target timed out")
        }
    }
}

pub async fn resolve_host_non_fakeip(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    // Handshake bound: a peer that accepts then never speaks
    // must not pin the task/admission permit forever.
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        resolve_host_non_fakeip_inner(host, port),
    )
    .await
    .map_err(|_| anyhow::anyhow!("resolve_host_non_fakeip timed out"))?
}

pub async fn resolve_host_non_fakeip_inner(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let trimmed_host = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    if trimmed_host.is_empty()
        || trimmed_host.eq_ignore_ascii_case("invalid")
        || trimmed_host
            .get(trimmed_host.len().saturating_sub(8)..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".invalid"))
    {
        let err = std::io::Error::new(
            std::io::ErrorKind::HostUnreachable,
            format!("RFC 6761 invalid domain: {host}:{port}"),
        );
        return Err(err).with_context(|| format!("resolve peer {host}:{port}"));
    }
    if let Ok(ip) = trimmed_host.parse::<IpAddr>() {
        if is_fake_ip(ip) {
            let err = std::io::Error::new(
                std::io::ErrorKind::HostUnreachable,
                format!("refusing direct resolution of synthetic FakeIP {ip}:{port}"),
            );
            return Err(err).with_context(|| format!("resolve peer {host}:{port}"));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let has_tunnel_protection = SOCKET_PROTECTOR
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .is_some()
        || OUTBOUND_INTERFACE
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
    let mut saw_fake_ip = false;
    let mut lookup_err = None;
    let mut addrs = Vec::new();
    match tokio::net::lookup_host((trimmed_host, port)).await {
        Ok(iter) => {
            for addr in iter {
                if is_fake_ip(addr.ip()) {
                    saw_fake_ip = true;
                } else if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
        }
        Err(error) => {
            lookup_err = Some(error);
        }
    }

    if addrs.is_empty() && (saw_fake_ip || has_tunnel_protection) {
        tracing::warn!(
            host = %trimmed_host,
            saw_fake_ip,
            has_lookup_error = lookup_err.is_some(),
            "OS DNS produced no routable addresses; falling back to protected UDP DNS"
        );
        match resolve_via_protected_udp_dns(trimmed_host, port).await {
            Ok(resolved) if !resolved.is_empty() => addrs = resolved,
            Ok(_) => {}
            Err(udp_err) => {
                if let Some(error) = lookup_err {
                    let err = std::io::Error::new(
                        std::io::ErrorKind::HostUnreachable,
                        format!("{host}:{port}: {error}; protected UDP DNS failed: {udp_err:#}"),
                    );
                    return Err(err).with_context(|| format!("resolve peer {host}:{port}"));
                }
                return Err(udp_err);
            }
        }
    } else if let Some(error) = lookup_err {
        let err = std::io::Error::new(
            std::io::ErrorKind::HostUnreachable,
            format!("{host}:{port}: {error}"),
        );
        return Err(err).with_context(|| format!("resolve peer {host}:{port}"));
    }
    if addrs.is_empty() {
        let err = std::io::Error::new(
            std::io::ErrorKind::HostUnreachable,
            format!("peer resolved to no routable addresses: {host}:{port}"),
        );
        return Err(err.into());
    }
    Ok(addrs)
}

/// DNS servers the OS/physical adapters are configured with
/// (Windows adapter list / `/etc/resolv.conf`), excluding
/// fake-IP and tunnel-adapter entries. Loopback stub/local
/// resolvers and scoped link-local resolvers are kept (see
/// [`is_usable_dns_ip`]). Empty when the platform exposes
/// none.
fn collect_configured_dns_servers() -> Vec<SocketAddr> {
    let injected = INJECTED_DNS_SERVERS
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if !injected.is_empty() {
        return injected;
    }
    let mut servers = Vec::new();
    #[cfg(windows)]
    {
        for addr in windows_udp::detect_physical_dns_servers() {
            if !servers.contains(&addr) {
                servers.push(addr);
            }
        }
    }
    #[cfg(unix)]
    if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in resolv.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if let Some(rest) = line.strip_prefix("nameserver")
                && let Some(value) = rest.split_whitespace().next()
                && let Some(sa) = parse_resolv_nameserver(value)
                && !servers.contains(&sa)
            {
                servers.push(sa);
            }
        }
    }
    servers
}

/// Servers to query, in order. When configured resolvers exist
/// they are used exclusively (at most three, queried
/// sequentially): racing hardcoded public resolvers alongside
/// them leaks every name to third parties and lets the fastest
/// — possibly spoofed or split-horizon-wrong — answer win. The
/// public fallback list is used only when the host explicitly
/// opted in (`set_public_dns_fallback_allowed` /
/// `AERION_ALLOW_PUBLIC_DNS_FALLBACK=1`): silently querying
/// hardcoded public resolvers on platforms without a readable
/// configured list (iOS/Android) leaked every name and broke
/// split-horizon answers. With no configured/injected resolver
/// and no opt-in, protected DNS fails closed.
fn collect_protected_dns_servers() -> Vec<SocketAddr> {
    select_dns_servers(
        collect_configured_dns_servers(),
        public_dns_fallback_allowed(),
    )
}

fn select_dns_servers(mut configured: Vec<SocketAddr>, allow_public: bool) -> Vec<SocketAddr> {
    if !configured.is_empty() {
        configured.truncate(3);
        return configured;
    }
    if allow_public {
        FALLBACK_DNS_SERVERS.to_vec()
    } else {
        Vec::new()
    }
}

fn random_dns_tx_id() -> u16 {
    let mut bytes = [0u8; 2];
    // getrandom failure is not expected; fall back to a
    // time/pid mix rather than a predictable constant.
    if getrandom::fill(&mut bytes).is_err() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        return (nanos ^ std::process::id()) as u16;
    }
    u16::from_be_bytes(bytes)
}

async fn resolve_via_protected_udp_dns(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    // Fresh random transaction IDs per resolution (never the old
    // fixed 0x4101/0x4102, which made off-path spoofing trivial).
    let servers = collect_protected_dns_servers();
    if servers.is_empty() {
        anyhow::bail!(
            "no configured or host-injected DNS resolver for protected resolution of {host}; \
             public fallback is opt-in only (set_public_dns_fallback_allowed(true) or \
             AERION_ALLOW_PUBLIC_DNS_FALLBACK=1; see docs/limitations.md)"
        );
    }
    // Sequential per-server queries over a *connected* UDP socket
    // (kernel drops datagrams from any other source), stopping at
    // the first server that answers validly. A CNAME-only answer
    // is chased against the same server (bounded rounds).
    for server in servers {
        let mut chase_name = host.to_string();
        for _round in 0..4 {
            let id_a = random_dns_tx_id();
            let mut id_aaaa = random_dns_tx_id();
            if id_aaaa == id_a {
                id_aaaa = id_aaaa.wrapping_add(1);
            }
            let q_a = build_dns_query(&chase_name, 1, id_a)?;
            let q_aaaa = build_dns_query(&chase_name, 28, id_aaaa)?;
            match query_dns_server(server, &chase_name, &q_a, id_a, &q_aaaa, id_aaaa).await {
                Ok(Some((ips, cname_target))) => {
                    if ips.is_empty()
                        && let Some(target) = cname_target
                        && !target.eq_ignore_ascii_case(&chase_name)
                    {
                        chase_name = target;
                        continue;
                    }
                    let addrs: Vec<SocketAddr> = ips
                        .into_iter()
                        .filter(|ip| !is_fake_ip(*ip))
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect();
                    if !addrs.is_empty() {
                        return Ok(addrs);
                    }
                    // Empty (NXDOMAIN/NODATA) or all-fake-IP answer:
                    // correctness first — a split-horizon or filtering
                    // resolver must not mask a later server that can
                    // answer, so keep trying instead of returning empty.
                    break;
                }
                Ok(None) => break, // no valid answer; try next server
                Err(_) => break,
            }
        }
    }
    Ok(Vec::new())
}

/// Query one server for A+AAAA. `Ok(Some(ips))` = at least one
/// fully validated response was received (possibly empty:
/// NODATA / NXDOMAIN — the caller still tries the next server on
/// empty); `Ok(None)` = timeout with no valid response.
async fn query_dns_server(
    server: SocketAddr,
    host: &str,
    q_a: &[u8],
    id_a: u16,
    q_aaaa: &[u8],
    id_aaaa: u16,
) -> Result<Option<(Vec<IpAddr>, Option<String>)>> {
    let sock = bind_dns_query_socket(server)?;
    connect_dual_stack(&sock, server)
        .await
        .context("connect protected DNS socket")?;
    sock.send(q_a).await.context("send DNS A query")?;
    sock.send(q_aaaa).await.context("send DNS AAAA query")?;
    let expected_source = dual_stack_dest(sock.local_addr()?, server);
    let mut out: Vec<IpAddr> = Vec::new();
    let mut cname_target: Option<String> = None;
    let mut got_a = false;
    let mut got_aaaa = false;
    let mut buf = [0u8; 1500];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
    while (!got_a || !got_aaaa) && tokio::time::Instant::now() < deadline {
        // Grace policy, correctness first: if the family that
        // answered so far was empty (NODATA/NXDOMAIN), it must not
        // mask a slower other family — wait for it until the full
        // deadline. Only once we hold at least one usable address
        // does a short grace for the other family apply.
        let recv_deadline = dns_recv_deadline(
            got_a || got_aaaa,
            out.is_empty(),
            tokio::time::Instant::now(),
            deadline,
        );
        match tokio::time::timeout_at(recv_deadline, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, source))) => {
                // Connected socket already filters by source in
                // the kernel; verify explicitly as well (mapped
                // forms canonicalised) so a platform quirk cannot
                // silently widen the trust boundary.
                if crate::protocol::canonicalize_socket_addr(source)
                    != crate::protocol::canonicalize_socket_addr(expected_source)
                {
                    continue;
                }
                if n < 12 {
                    continue;
                }
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                let (qtype, got) = if id == id_a {
                    (1u16, &mut got_a)
                } else if id == id_aaaa {
                    (28u16, &mut got_aaaa)
                } else {
                    continue;
                };
                if *got {
                    continue;
                }
                // Strict validation: anything malformed or
                // mismatched is ignored (not treated as an
                // answer), so a spoofed packet cannot suppress
                // the genuine response still in flight.
                if let Some(ips) = parse_dns_answers(&buf[..n], host, qtype, id) {
                    if cname_target.is_none() {
                        cname_target = extract_cname_target(&buf[..n], host);
                    }
                    *got = true;
                    for ip in ips {
                        if !out.contains(&ip) {
                            out.push(ip);
                        }
                    }
                }
            }
            Ok(Err(_)) => break,
            Err(_) => break,
        }
    }
    if got_a || got_aaaa {
        Ok(Some((out, cname_target)))
    } else {
        Ok(None)
    }
}

/// When to stop waiting for the second family: only a non-empty
/// first answer earns a short grace; an empty first answer (or no
/// answer yet) waits until the full deadline.
fn dns_recv_deadline(
    got_any: bool,
    out_empty: bool,
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
) -> tokio::time::Instant {
    if got_any && !out_empty {
        (now + Duration::from_millis(200)).min(deadline)
    } else {
        deadline
    }
}

fn build_dns_query(host: &str, qtype: u16, tx_id: u16) -> Result<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64 + host.len());
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0; 6]); // AN/NS/AR = 0
    let name = host.trim_end_matches('.');
    anyhow::ensure!(
        !name.is_empty() && name.len() <= 253,
        "invalid DNS name {host}"
    );
    // 0x20 case randomization: extra spoofing entropy beyond
    // the 16-bit TXID; the parser compares case-insensitively.
    let mut case_bits = [0u8; 32];
    let _ = getrandom::fill(&mut case_bits);
    let mut bit = 0usize;
    for label in name.split('.') {
        anyhow::ensure!(
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "invalid DNS label in {host}"
        );
        pkt.push(label.len() as u8);
        for b in label.bytes() {
            let upper = case_bits[bit / 8] >> (bit % 8) & 1 == 1;
            bit += 1;
            pkt.push(if b.is_ascii_alphabetic() {
                if upper {
                    b.to_ascii_uppercase()
                } else {
                    b.to_ascii_lowercase()
                }
            } else {
                b
            });
        }
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(pkt)
}

/// Decode a (possibly compressed) DNS name at `pos`, returning
/// the lowercased dotted name and the offset just past the name
/// in the original stream. Pointer loops / out-of-bounds /
/// oversized labels are rejected.
fn decode_dns_name(pkt: &[u8], pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut cursor = pos;
    let mut next: Option<usize> = None;
    let mut jumps = 0usize;
    loop {
        let len = usize::from(*pkt.get(cursor)?);
        if len == 0 {
            if next.is_none() {
                next = Some(cursor + 1);
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            let target = ((len & 0x3F) << 8) | usize::from(*pkt.get(cursor + 1)?);
            if next.is_none() {
                next = Some(cursor + 2);
            }
            jumps += 1;
            if jumps > 16 || target >= pkt.len() {
                return None;
            }
            cursor = target;
            continue;
        }
        if len & 0xC0 != 0 || len > 63 {
            return None;
        }
        let start = cursor + 1;
        let end = start.checked_add(len)?;
        let label = pkt.get(start..end)?;
        if label.iter().any(|b| *b == 0 || *b == b'.') {
            return None;
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        if labels.iter().map(|l| l.len() + 1).sum::<usize>() > 255 {
            return None;
        }
        cursor = end;
    }
    Some((labels.join("."), next?))
}

/// Validate a DNS response against the query we sent and extract
/// A/AAAA answers. Returns `None` for anything that is not a
/// well-formed answer to exactly this query: wrong TXID, QR=0,
/// non-zero opcode, truncation, question name/qtype/qclass
/// mismatch, or answer records outside the CNAME chain starting
/// at the queried name / of unexpected type or class. A valid
/// NXDOMAIN/NODATA yields `Some(vec![])`.
/// Last CNAME target in a validated answer's chain, if any.
/// Only called after `parse_dns_answers` accepted the packet.
fn extract_cname_target(pkt: &[u8], host: &str) -> Option<String> {
    let ancount = u16::from_be_bytes([*pkt.get(6)?, *pkt.get(7)?]) as usize;
    let (_, mut pos) = decode_dns_name(pkt, 12)?;
    pos += 4;
    let mut chain = vec![host.trim_end_matches('.').to_ascii_lowercase()];
    let mut last = None;
    for _ in 0..ancount {
        let (name, next) = decode_dns_name(pkt, pos)?;
        if next + 10 > pkt.len() {
            return last;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata = next + 10;
        if rdata + rdlen > pkt.len() {
            return last;
        }
        if rtype == 5
            && chain.contains(&name)
            && let Some((target, _)) = decode_dns_name(pkt, rdata)
        {
            chain.push(target.clone());
            last = Some(target);
        }
        pos = rdata + rdlen;
    }
    last
}

fn parse_dns_answers(pkt: &[u8], host: &str, qtype: u16, tx_id: u16) -> Option<Vec<IpAddr>> {
    if pkt.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([pkt[0], pkt[1]]) != tx_id {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if flags & 0x8000 == 0 {
        return None; // QR: not a response
    }
    if flags & 0x7800 != 0 {
        return None; // opcode must be QUERY (0)
    }
    if flags & 0x0200 != 0 {
        return None; // TC: truncated; not usable over UDP
    }
    // Validate the question section before trusting any rcode:
    // an NXDOMAIN that does not echo exactly our name/qtype/qclass
    // is a spoof/mismatch, not a definitive empty answer, and
    // must not suppress the genuine response still in flight.
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if qdcount != 1 {
        return None;
    }
    let want_name = host.trim_end_matches('.').to_ascii_lowercase();
    let (qname, mut pos) = decode_dns_name(pkt, 12)?;
    if qname != want_name {
        return None;
    }
    if pos + 4 > pkt.len() {
        return None;
    }
    let got_qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let got_qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    if got_qtype != qtype || got_qclass != 1 {
        return None;
    }
    pos += 4;
    let rcode = flags & 0x000F;
    if rcode != 0 {
        // NXDOMAIN (3) with a validated question is a definitive
        // empty answer; other rcodes (SERVFAIL etc.) are not —
        // let the next server be tried by reporting no valid
        // answer.
        return if rcode == 3 { Some(Vec::new()) } else { None };
    }
    // Names whose records we accept: the queried name plus each
    // CNAME target in order. Anything else is a spoof/mismatch.
    let mut chain: Vec<String> = vec![want_name];
    let mut out = Vec::new();
    for _ in 0..ancount {
        let (name, next) = decode_dns_name(pkt, pos)?;
        if next + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata = next + 10;
        if rdata + rdlen > pkt.len() || rclass != 1 {
            return None;
        }
        if !chain.contains(&name) {
            return None;
        }
        match rtype {
            5 => {
                // CNAME: rdata is a name; it extends the chain.
                let (target, _) = decode_dns_name(pkt, rdata)?;
                if target.is_empty() || chain.len() > 16 {
                    return None;
                }
                chain.push(target);
            }
            1 if qtype == 1 => {
                if rdlen != 4 {
                    return None;
                }
                out.push(IpAddr::V4(Ipv4Addr::new(
                    pkt[rdata],
                    pkt[rdata + 1],
                    pkt[rdata + 2],
                    pkt[rdata + 3],
                )));
            }
            28 if qtype == 28 => {
                if rdlen != 16 {
                    return None;
                }
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&pkt[rdata..rdata + 16]);
                out.push(IpAddr::V6(Ipv6Addr::from(oct)));
            }
            // A answer to an AAAA query (or vice versa) and any
            // other type in the answer section: not an answer to
            // this query.
            _ => return None,
        }
        pos = rdata + rdlen;
    }
    Some(out)
}

pub async fn connect_tcp_host_port(host: &str, port: u16) -> Result<TcpStream> {
    // Handshake bound: a peer that accepts then never speaks
    // must not pin the task/admission permit forever.
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        connect_tcp_host_port_inner(host, port),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect_tcp_host_port timed out"))?
}

pub async fn connect_tcp_host_port_inner(host: &str, port: u16) -> Result<TcpStream> {
    let addrs = resolve_host_non_fakeip(host, port)
        .await
        .with_context(|| format!("resolve TCP peer {host}:{port}"))?;
    if addrs.len() == 1 {
        return connect_tcp_addr(addrs[0])
            .await
            .with_context(|| format!("connect target {}", addrs[0]));
    }
    // Happy Eyeballs (RFC 8305) stagger instead of racing every
    // resolved address at once: the first address gets a 250 ms
    // head start, each failure (or stagger expiry) launches the
    // next. The common case — first address works — now costs
    // one SYN and one socket instead of N, which matters when a
    // popular domain resolves to a dozen A/AAAA records and
    // thousands of clients dial it; a black-holed first address
    // still falls through within 250 ms.
    const DIAL_STAGGER: Duration = Duration::from_millis(250);
    let mut pending = addrs.into_iter().peekable();
    let mut racers = JoinSet::new();
    macro_rules! launch {
        () => {
            if let Some(addr) = pending.next() {
                racers.spawn(
                    async move { connect_tcp_addr(addr).await.map_err(|error| (addr, error)) },
                );
            }
        };
    }
    launch!();
    let mut best_error: Option<anyhow::Error> = None;
    loop {
        if racers.is_empty() {
            break;
        }
        let result = tokio::select! {
            result = racers.join_next() => result,
            _ = tokio::time::sleep(DIAL_STAGGER), if pending.peek().is_some() => {
                launch!();
                continue;
            }
        };
        let Some(result) = result else { break };
        match result {
            Ok(Ok(stream)) => {
                racers.abort_all();
                return Ok(stream);
            }
            Ok(Err((addr, error))) => {
                let candidate = error.context(format!("connect target {addr}"));
                best_error = Some(match best_error {
                    Some(prev) => prefer_dial_error(prev, candidate),
                    None => candidate,
                });
                // A failure launches the next address immediately,
                // without waiting out the stagger.
                launch!();
            }
            Err(join_error) => {
                if best_error.is_none() {
                    best_error = Some(anyhow::anyhow!("TCP dial task failed: {join_error}"));
                }
                launch!();
            }
        }
    }
    if let Some(error) = best_error {
        return Err(error);
    }
    let err = std::io::Error::new(
        std::io::ErrorKind::HostUnreachable,
        format!("TCP peer resolved to no addresses: {host}:{port}"),
    );
    Err(err.into())
}

fn dial_error_rank(error: &anyhow::Error) -> u8 {
    for cause in error.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            return match io_err.kind() {
                std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::PermissionDenied => 3,
                std::io::ErrorKind::HostUnreachable => 2,
                std::io::ErrorKind::NetworkUnreachable
                | std::io::ErrorKind::NetworkDown
                | std::io::ErrorKind::AddrNotAvailable => 1,
                _ => 2,
            };
        }
    }
    0
}

fn prefer_dial_error(prev: anyhow::Error, next: anyhow::Error) -> anyhow::Error {
    if dial_error_rank(&next) >= dial_error_rank(&prev) {
        next
    } else {
        prev
    }
}

pub async fn connect_tcp_addr(addr: SocketAddr) -> Result<TcpStream> {
    let stream = connect_tcp_addr_inner(addr).await?;
    configure_tcp_socket(&stream);
    Ok(stream)
}

pub fn configure_tcp_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    enable_tcp_keepalive(stream);
}

pub fn reset_tcp_stream(stream: &TcpStream) {
    let _ = socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO));
}

pub fn is_connection_reset_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                )
            })
    })
}

pub fn enable_tcp_keepalive(stream: &TcpStream) {
    let socket = socket2::SockRef::from(stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_TIME);
    let _ = socket.set_tcp_keepalive(&keepalive);
}

async fn connect_tcp_addr_inner(addr: SocketAddr) -> Result<TcpStream> {
    if is_fake_ip(addr.ip()) {
        tracing::warn!(
            target = %addr,
            "refusing direct TCP dial to synthetic FakeIP"
        );
        let err = std::io::Error::new(
            std::io::ErrorKind::HostUnreachable,
            format!("refusing direct TCP dial to synthetic FakeIP {addr}"),
        );
        return Err(err).with_context(|| format!("connect TCP peer {addr}"));
    }
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4().context("create outbound IPv4 TCP socket")?
    } else {
        TcpSocket::new_v6().context("create outbound IPv6 TCP socket")?
    };
    let is_loopback = addr.ip().is_loopback();
    #[cfg(unix)]
    {
        protect_socket_fd(socket.as_raw_fd())?;
        apply_unix_outbound_interface(&socket, is_loopback)?;
    }
    #[cfg(windows)]
    {
        apply_windows_outbound_interface(&socket, addr.is_ipv6(), false, is_loopback)?;
    }
    socket
        .connect(addr)
        .await
        .with_context(|| format!("connect TCP peer {addr}"))
}

/// Socket for one protected DNS query: family-matched to the
/// server, protector applied, but **not** bound to the
/// outbound interface when the server is loopback or
/// link-local — `SO_BINDTODEVICE eth0` cannot reach
/// 127.0.0.53, and a scoped `fe80::1%eth0` already names its
/// link. Remote servers keep the interface binding that
/// keeps the query off the TUN default route.
fn bind_dns_query_socket(server: SocketAddr) -> Result<UdpSocket> {
    let domain = if server.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .context("create protected DNS socket")?;
    socket
        .set_nonblocking(true)
        .context("set protected DNS socket nonblocking")?;
    disable_windows_udp_connreset(&socket)?;
    let local_only = server.ip().is_loopback()
        || matches!(server.ip(), IpAddr::V6(v6) if v6.is_unicast_link_local());
    #[cfg(windows)]
    apply_windows_outbound_interface(&socket, server.is_ipv6(), false, local_only)?;
    #[cfg(unix)]
    {
        protect_socket_fd(socket.as_raw_fd())?;
        apply_unix_outbound_interface(&socket, local_only)?;
    }
    let bind_addr = if server.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    socket
        .bind(&bind_addr.into())
        .context("bind protected DNS socket")?;
    UdpSocket::from_std(socket.into()).context("create tokio protected DNS socket")
}

pub async fn bind_udp(addr: SocketAddr) -> Result<UdpSocket> {
    let socket = bind_udp_std_inner(addr, false)?;
    UdpSocket::from_std(socket).context("create tokio UDP socket from protected socket")
}

pub async fn bind_tunnel_udp(addr: SocketAddr) -> Result<UdpSocket> {
    let socket = bind_udp_std_inner(addr, true)?;
    UdpSocket::from_std(socket).context("create tokio UDP socket from protected socket")
}

pub async fn bind_dual_stack_udp() -> Result<UdpSocket> {
    bind_dual_stack_udp_inner(false).await
}

pub async fn bind_dual_stack_tunnel_udp() -> Result<UdpSocket> {
    bind_dual_stack_udp_inner(true).await
}

async fn bind_dual_stack_udp_inner(large_buffers: bool) -> Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
        .context("create dual-stack UDP socket")?;
    socket.set_only_v6(false).context("enable dual-stack UDP")?;
    socket
        .set_nonblocking(true)
        .context("set dual-stack UDP socket nonblocking")?;
    if large_buffers {
        configure_udp_socket_buffers(&socket);
    }
    disable_windows_udp_connreset(&socket)?;
    #[cfg(windows)]
    apply_windows_outbound_interface(&socket, true, true, false)?;
    #[cfg(unix)]
    {
        protect_socket_fd(socket.as_raw_fd())?;
        apply_unix_outbound_interface(&socket, false)?;
    }
    socket
        .bind(&std::net::SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())
        .context("bind dual-stack UDP socket")?;
    UdpSocket::from_std(socket.into()).context("create tokio dual-stack UDP socket")
}

pub fn dual_stack_dest(local: SocketAddr, dest: SocketAddr) -> SocketAddr {
    match (local.ip(), dest) {
        (IpAddr::V6(_), SocketAddr::V4(v4)) => {
            SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port()))
        }
        _ => dest,
    }
}

pub async fn send_to_dual_stack(
    socket: &UdpSocket,
    buf: &[u8],
    dest: SocketAddr,
) -> std::io::Result<usize> {
    socket
        .send_to(buf, dual_stack_dest(socket.local_addr()?, dest))
        .await
}

/// Whether [`peek_udp_datagram_len`] can report a length on this
/// platform (Linux only for now).
pub const UDP_PEEK_LEN_SUPPORTED: bool = cfg!(target_os = "linux");

/// Length of the next queued UDP datagram without consuming it,
/// or `None` when this platform cannot report it. Linux:
/// `recvmsg(MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT)` returns the
/// full datagram length even with a 1-byte iovec, so a receiver
/// can park on socket readiness holding *no* buffer and borrow a
/// right-sized pooled buffer only when a packet actually lands
/// (the DPDK/Seastar lesson that applies here: memory follows
/// in-flight packets, not idle sessions). `Ok(None)` on
/// WouldBlock (spurious readiness) and on non-Linux platforms;
/// callers fall back to a parked pooled buffer there.
pub fn peek_udp_datagram_len(socket: &UdpSocket) -> std::io::Result<Option<usize>> {
    #[cfg(target_os = "linux")]
    {
        let fd = socket.as_raw_fd();
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        // SAFETY: msghdr is fully initialized below; iov points at
        // a live 1-byte buffer; fd is a live UDP socket owned by
        // `socket`. MSG_PEEK does not consume the datagram.
        let received = unsafe {
            let mut header: libc::msghdr = std::mem::zeroed();
            header.msg_iov = &mut iov;
            header.msg_iovlen = 1;
            libc::recvmsg(
                fd,
                &mut header,
                libc::MSG_PEEK | libc::MSG_TRUNC | libc::MSG_DONTWAIT,
            )
        };
        if received >= 0 {
            return Ok(Some(received as usize));
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        Err(error)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Ok(None)
    }
}

pub async fn connect_dual_stack(socket: &UdpSocket, dest: SocketAddr) -> std::io::Result<()> {
    socket
        .connect(dual_stack_dest(socket.local_addr()?, dest))
        .await
}

pub fn bind_udp_std(addr: SocketAddr) -> Result<std::net::UdpSocket> {
    bind_udp_std_inner(addr, false)
}

pub fn bind_tunnel_udp_std(addr: SocketAddr) -> Result<std::net::UdpSocket> {
    bind_udp_std_inner(addr, true)
}

fn bind_udp_std_inner(addr: SocketAddr, large_buffers: bool) -> Result<std::net::UdpSocket> {
    // Protect / interface-bind *before* bind: a bound-but-not-
    // yet-protected socket briefly exists on the default route.
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .context("create protected UDP socket")?;
    if large_buffers {
        configure_udp_socket_buffers(&socket);
    }
    disable_windows_udp_connreset(&socket)?;
    let is_loopback = addr.ip().is_loopback();
    #[cfg(windows)]
    apply_windows_outbound_interface(&socket, addr.is_ipv6(), false, is_loopback)?;
    #[cfg(unix)]
    {
        protect_socket_fd(socket.as_raw_fd())?;
        apply_unix_outbound_interface(&socket, is_loopback)?;
    }
    socket
        .bind(&addr.into())
        .with_context(|| format!("bind protected UDP socket on {addr}"))?;
    let socket: std::net::UdpSocket = socket.into();
    socket
        .set_nonblocking(true)
        .context("set protected UDP socket nonblocking")?;
    Ok(socket)
}

#[cfg(unix)]
fn apply_unix_outbound_interface<S: AsFd>(socket: &S, is_loopback: bool) -> Result<()> {
    if is_loopback {
        return Ok(());
    }
    let iface = OUTBOUND_INTERFACE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|item| item.name.clone());
    let Some(name) = iface else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        // Fail loud: the operator configured this interface to
        // keep traffic off the default route; silently using
        // the default route on bind failure is exactly the
        // leak the setting exists to prevent.
        socket2::SockRef::from(socket)
            .bind_device(Some(name.as_bytes()))
            .with_context(|| {
                format!("bind outbound socket to interface {name} failed; refusing default route")
            })?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        bail!(
            "outbound interface {name} is configured but interface binding is not supported on this platform; refusing default route"
        )
    }
}

#[cfg(windows)]
fn apply_windows_outbound_interface<S: std::os::windows::io::AsRawSocket>(
    socket: &S,
    ipv6: bool,
    dual_stack: bool,
    is_loopback: bool,
) -> Result<()> {
    if is_loopback {
        return Ok(());
    }
    let iface = OUTBOUND_INTERFACE
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if let Some(iface) = iface {
        windows_udp::bind_unicast_if(socket, &iface, ipv6, dual_stack)?;
    }
    Ok(())
}

#[cfg(windows)]
mod windows_udp {
    use super::*;
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_GATEWAYS, GetAdaptersAddresses, GetBestInterfaceEx,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET as WS_AF_INET, AF_INET6 as WS_AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN,
        SOCKADDR_IN6,
    };

    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    const IPPROTO_IP: i32 = 0;
    const IPPROTO_IPV6: i32 = 41;
    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;

    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *const core::ffi::c_void,
            optlen: i32,
        ) -> i32;

        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *mut core::ffi::c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut core::ffi::c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut core::ffi::c_void,
            lp_completion_routine: *mut core::ffi::c_void,
        ) -> i32;
    }

    unsafe fn pwstr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        // SAFETY: ptr comes from GetAdaptersAddresses, which
        // NUL-terminates FriendlyName/Description inside the
        // caller buffer. The scan is still bounded so a
        // malformed list cannot walk unbounded memory.
        const MAX_WIDE: usize = 4096;
        let mut len = 0usize;
        while len < MAX_WIDE && unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
    }

    unsafe fn sockaddr_to_ip(sa: *const SOCKADDR) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        let fam = unsafe { (*sa).sa_family };
        if fam == WS_AF_INET {
            let sin = unsafe { &*(sa.cast::<SOCKADDR_IN>()) };
            let ip = Ipv4Addr::from(unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes());
            Some(IpAddr::V4(ip))
        } else if fam == WS_AF_INET6 {
            let sin6 = unsafe { &*(sa.cast::<SOCKADDR_IN6>()) };
            let ip = Ipv6Addr::from(unsafe { sin6.sin6_addr.u.Byte });
            Some(IpAddr::V6(ip))
        } else {
            None
        }
    }

    struct PhysicalCandidate {
        name: String,
        if_index_v4: u32,
        if_index_v6: u32,
        metric_v4: u32,
        metric_v6: u32,
        has_v4_gw: bool,
        has_v6_gw: bool,
        is_bridge: bool,
        dns_servers: Vec<IpAddr>,
    }

    fn enumerate_physical_candidates() -> Vec<PhysicalCandidate> {
        let mut size: u32 = 32 * 1024;
        // u64 backing store: the adapter structs written into
        // this buffer require pointer alignment a Vec<u8> does
        // not guarantee.
        let mut buf: Vec<u64> = vec![0u64; (size as usize).div_ceil(8)];
        let mut succeeded = false;
        for _ in 0..3 {
            let rc = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC as u32,
                    GAA_FLAG_INCLUDE_GATEWAYS,
                    std::ptr::null(),
                    buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut size,
                )
            };
            if rc == NO_ERROR {
                succeeded = true;
                break;
            }
            if rc == ERROR_BUFFER_OVERFLOW {
                buf.resize((size as usize).div_ceil(8), 0);
                continue;
            }
            return Vec::new();
        }
        if !succeeded {
            // Still overflowing after retries: the buffer holds
            // a truncated list; parsing it would walk off the
            // end. Report no candidates instead.
            tracing::warn!("GetAdaptersAddresses kept overflowing; no adapter candidates");
            return Vec::new();
        }

        let mut out = Vec::new();
        let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // Bounded walks: a cyclic/corrupt OS list must not spin.
        let mut adapter_budget = 4096usize;
        while !cur.is_null() && adapter_budget > 0 {
            adapter_budget -= 1;
            let adapter = unsafe { &*cur };
            cur = adapter.Next;
            if adapter.OperStatus != IfOperStatusUp {
                continue;
            }
            let name = unsafe { pwstr_to_string(adapter.FriendlyName) };
            let desc = unsafe { pwstr_to_string(adapter.Description) };
            if is_tunnel_or_vpn_adapter(adapter.IfType, &name, &desc) {
                continue;
            }

            let mut has_v4_gw = false;
            let mut has_v6_gw = false;
            let mut gw = adapter.FirstGatewayAddress;
            let mut gw_budget = 256usize;
            while !gw.is_null() && gw_budget > 0 {
                gw_budget -= 1;
                let gw_ref = unsafe { &*gw };
                if let Some(ip) = unsafe { sockaddr_to_ip(gw_ref.Address.lpSockaddr) } {
                    match ip {
                        IpAddr::V4(ip)
                            if !ip.is_unspecified()
                                && !ip.is_loopback()
                                && !is_fake_ip(IpAddr::V4(ip)) =>
                        {
                            has_v4_gw = true;
                        }
                        IpAddr::V6(ip)
                            if !ip.is_unspecified()
                                && !ip.is_loopback()
                                && !is_fake_ip(IpAddr::V6(ip)) =>
                        {
                            has_v6_gw = true;
                        }
                        _ => {}
                    }
                }
                gw = gw_ref.Next;
            }

            if !has_v4_gw && !has_v6_gw {
                continue;
            }
            let mut dns_servers = Vec::new();
            let mut dns = adapter.FirstDnsServerAddress;
            let mut dns_budget = 256usize;
            while !dns.is_null() && dns_budget > 0 {
                dns_budget -= 1;
                let dns_ref = unsafe { &*dns };
                if let Some(ip) = unsafe { sockaddr_to_ip(dns_ref.Address.lpSockaddr) }
                    && is_usable_dns_ip(ip)
                    && !dns_servers.contains(&ip)
                {
                    dns_servers.push(ip);
                }
                dns = dns_ref.Next;
            }
            let if_index_v4 = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            out.push(PhysicalCandidate {
                is_bridge: is_hypervisor_bridge_adapter(&name, &desc),
                name,
                if_index_v4,
                if_index_v6: adapter.Ipv6IfIndex,
                metric_v4: adapter.Ipv4Metric,
                metric_v6: adapter.Ipv6Metric,
                has_v4_gw,
                has_v6_gw,
                dns_servers,
            });
        }
        out
    }

    pub(super) fn detect_physical_dns_servers() -> Vec<SocketAddr> {
        let outbound = OUTBOUND_INTERFACE
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut candidates = enumerate_physical_candidates();
        candidates.sort_by_key(|c| {
            let matches_outbound = outbound.as_ref().is_some_and(|iface| {
                (iface.ipv4_index.is_some() && iface.ipv4_index == Some(c.if_index_v4))
                    || (iface.ipv6_index.is_some() && iface.ipv6_index == Some(c.if_index_v6))
            });
            (!matches_outbound, c.is_bridge, c.metric_v4.min(c.metric_v6))
        });
        let mut out = Vec::new();
        for c in candidates {
            for ip in c.dns_servers {
                let sa = SocketAddr::new(ip, 53);
                if !out.contains(&sa) {
                    out.push(sa);
                }
            }
        }
        out
    }

    pub(super) fn detect_default_interface() -> Option<OutboundInterface> {
        let probe_v4 = SockAddrIn {
            sin_family: AF_INET,
            sin_port: 53u16.to_be(),
            sin_addr: [8, 8, 8, 8],
            sin_zero: [0; 8],
        };
        let mut idx_v4 = 0u32;
        let best_v4 =
            (unsafe { GetBestInterfaceEx((&probe_v4 as *const SockAddrIn).cast(), &mut idx_v4) }
                == 0
                && idx_v4 != 0)
                .then_some(idx_v4);

        let probe_v6 = SockAddrIn6 {
            sin6_family: AF_INET6,
            sin6_port: 53u16.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: [
                0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88,
            ],
            sin6_scope_id: 0,
        };
        let mut idx_v6 = 0u32;
        let best_v6 =
            (unsafe { GetBestInterfaceEx((&probe_v6 as *const SockAddrIn6).cast(), &mut idx_v6) }
                == 0
                && idx_v6 != 0)
                .then_some(idx_v6);

        let candidates = enumerate_physical_candidates();
        if !candidates.is_empty() {
            let chosen_v4 = best_v4
                .and_then(|idx| {
                    candidates
                        .iter()
                        .find(|c| c.has_v4_gw && c.if_index_v4 == idx && !c.is_bridge)
                })
                .or_else(|| {
                    candidates
                        .iter()
                        .filter(|c| c.has_v4_gw && c.if_index_v4 != 0)
                        .min_by_key(|c| (c.is_bridge, c.metric_v4, c.if_index_v4))
                });

            let chosen_v6 = best_v6
                .and_then(|idx| {
                    candidates
                        .iter()
                        .find(|c| c.has_v6_gw && c.if_index_v6 == idx && !c.is_bridge)
                })
                .or_else(|| {
                    candidates
                        .iter()
                        .filter(|c| c.has_v6_gw && c.if_index_v6 != 0)
                        .min_by_key(|c| (c.is_bridge, c.metric_v6, c.if_index_v6))
                })
                .or_else(|| chosen_v4.filter(|c| c.if_index_v6 != 0));

            let ipv4_index = chosen_v4.map(|c| c.if_index_v4);
            let ipv6_index = chosen_v6.map(|c| c.if_index_v6);
            let name = chosen_v4
                .or(chosen_v6)
                .map(|c| c.name.clone())
                .filter(|s| !s.is_empty());
            if ipv4_index.is_some() || ipv6_index.is_some() {
                return Some(OutboundInterface {
                    name,
                    ipv4_index,
                    ipv6_index,
                });
            }
        }

        tracing::warn!(
            best_v4 = ?best_v4,
            best_v6 = ?best_v6,
            "no physical outbound adapter with gateway found on Windows"
        );
        None
    }

    pub(super) fn bind_unicast_if<S: AsRawSocket>(
        socket: &S,
        iface: &OutboundInterface,
        ipv6: bool,
        dual_stack: bool,
    ) -> Result<()> {
        // Fail loud on any configured-interface failure: falling
        // back to the default route is the leak the interface
        // setting exists to prevent.
        let raw = socket.as_raw_socket() as usize;
        if !ipv6 || dual_stack {
            let Some(idx4) = iface.ipv4_index else {
                bail!("outbound interface has no IPv4 index; refusing default route");
            };
            let net_idx = idx4.to_be();
            let rc = unsafe {
                setsockopt(
                    raw,
                    IPPROTO_IP,
                    IP_UNICAST_IF,
                    (&net_idx as *const u32).cast(),
                    4,
                )
            };
            ensure!(
                rc == 0,
                "bind outbound socket to IPv4 interface {idx4} failed: {}; refusing default route",
                std::io::Error::last_os_error()
            );
        }
        if ipv6 {
            let Some(idx6) = iface.ipv6_index else {
                bail!("outbound interface has no IPv6 index; refusing default route");
            };
            let rc = unsafe {
                setsockopt(
                    raw,
                    IPPROTO_IPV6,
                    IPV6_UNICAST_IF,
                    (&idx6 as *const u32).cast(),
                    4,
                )
            };
            ensure!(
                rc == 0,
                "bind outbound socket to IPv6 interface {idx6} failed: {}; refusing default route",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    pub(super) fn disable_connreset<S: AsRawSocket>(socket: &S) -> Result<()> {
        let mut enable: i32 = 0;
        let mut bytes_returned = 0u32;
        let result = unsafe {
            WSAIoctl(
                socket.as_raw_socket() as usize,
                SIO_UDP_CONNRESET,
                (&mut enable as *mut i32).cast(),
                4,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if result != 0 {
            anyhow::bail!(
                "disable Windows UDP connreset failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }
}

#[cfg(windows)]
pub fn disable_windows_udp_connreset<S: std::os::windows::io::AsRawSocket>(
    socket: &S,
) -> Result<()> {
    windows_udp::disable_connreset(socket)
}

#[cfg(not(windows))]
pub fn disable_windows_udp_connreset<T>(_: &T) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_tunnel_and_fake_ip_ranges() {
        assert!(is_fake_ip("198.18.0.1".parse().unwrap()));
        assert!(is_fake_ip("198.19.255.254".parse().unwrap()));
        assert!(!is_fake_ip("198.20.0.1".parse().unwrap()));
        assert!(!is_fake_ip("8.8.8.8".parse().unwrap()));
        assert!(is_fake_ip("fdfe:dcba:9877::1".parse().unwrap()));
        assert!(!is_fake_ip("fdfe:dcba:9878::1".parse().unwrap()));
        assert!(!is_fake_ip("2001:4860:4860::8888".parse().unwrap()));

        assert!(is_tunnel_or_vpn_adapter(53, "wintun", "wintun Tunnel"));
        assert!(is_tunnel_or_vpn_adapter(
            53,
            "Tailscale",
            "Tailscale Tunnel"
        ));
        assert!(is_tunnel_or_vpn_adapter(
            6,
            "以太网 5",
            "TAP-Windows Adapter V9 #2"
        ));
        assert!(!is_tunnel_or_vpn_adapter(
            71,
            "WLAN 2",
            "Intel(R) Wi-Fi 6E AX211 160MHz #2"
        ));
        assert!(is_hypervisor_bridge_adapter(
            "vEthernet (WSL)",
            "Hyper-V Virtual Ethernet Adapter"
        ));
    }

    #[tokio::test]
    async fn rejects_direct_dial_to_fake_ip() {
        let err = connect_tcp_addr("198.18.0.214:443".parse().unwrap())
            .await
            .unwrap_err();
        let has_unreachable = err.chain().any(|c| {
            c.downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == std::io::ErrorKind::HostUnreachable)
        });
        assert!(has_unreachable, "unexpected error: {err:#}");
    }

    #[test]
    fn dns_wire_codec_round_trips_answers() {
        let q = build_dns_query("example.com", 1, 0x4101).unwrap();
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01; // 1 answer
        resp.extend_from_slice(&[0xC0, 0x0C]); // pointer to example.com
        resp.extend_from_slice(&1u16.to_be_bytes()); // A
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        resp.extend_from_slice(&[93, 184, 216, 34]);
        assert_eq!(
            parse_dns_answers(&resp, "example.com", 1, 0x4101).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        );
    }

    #[test]
    fn default_outbound_interface_never_selects_tunnel_adapter() {
        if let Some(iface) = detect_default_outbound_interface()
            && let Some(name) = iface.name.as_deref()
        {
            assert!(
                !is_tunnel_or_vpn_adapter(0, name, ""),
                "selected tunnel interface: {iface:?}"
            );
        }
    }
    fn dns_response(host: &str, qtype: u16, tx_id: u16) -> Vec<u8> {
        let mut resp = build_dns_query(host, qtype, tx_id).unwrap();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp
    }

    fn push_answer(resp: &mut Vec<u8>, rtype: u16, rdata: &[u8]) {
        let ancount = u16::from_be_bytes([resp[6], resp[7]]) + 1;
        resp[6..8].copy_from_slice(&ancount.to_be_bytes());
        resp.extend_from_slice(&[0xC0, 0x0C]); // name = question
        resp.extend_from_slice(&rtype.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(rdata);
    }

    #[test]
    fn dns_response_validation_rejects_spoofs() {
        // Genuine A answer passes.
        let mut resp = dns_response("example.com", 1, 0x1234);
        push_answer(&mut resp, 1, &[93, 184, 216, 34]);
        assert_eq!(
            parse_dns_answers(&resp, "example.com", 1, 0x1234).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        );
        // Wrong TXID / wrong question name / wrong qtype.
        assert!(parse_dns_answers(&resp, "example.com", 1, 0x9999).is_none());
        assert!(parse_dns_answers(&resp, "other.com", 1, 0x1234).is_none());
        assert!(parse_dns_answers(&resp, "example.com", 28, 0x1234).is_none());
        // QR=0 (a query, not a response).
        let mut query = resp.clone();
        query[2] = 0x01;
        assert!(parse_dns_answers(&query, "example.com", 1, 0x1234).is_none());
        // Non-zero opcode.
        let mut opcode = resp.clone();
        opcode[2] = 0x89;
        assert!(parse_dns_answers(&opcode, "example.com", 1, 0x1234).is_none());
        // AAAA answer to an A query.
        let mut wrong_type = dns_response("example.com", 1, 0x1234);
        push_answer(&mut wrong_type, 28, &[0u8; 16]);
        assert!(parse_dns_answers(&wrong_type, "example.com", 1, 0x1234).is_none());
        // Answer for an unrelated name (not in the CNAME chain).
        let mut unrelated = dns_response("example.com", 1, 0x1234);
        unrelated[6] = 0;
        unrelated[7] = 1;
        unrelated.extend_from_slice(&[5]);
        unrelated.extend_from_slice(b"evil!");
        unrelated.push(0);
        unrelated.extend_from_slice(&1u16.to_be_bytes());
        unrelated.extend_from_slice(&1u16.to_be_bytes());
        unrelated.extend_from_slice(&60u32.to_be_bytes());
        unrelated.extend_from_slice(&4u16.to_be_bytes());
        unrelated.extend_from_slice(&[6, 6, 6, 6]);
        assert!(parse_dns_answers(&unrelated, "example.com", 1, 0x1234).is_none());
        // NXDOMAIN is a valid empty answer; SERVFAIL is not.
        let mut nx = dns_response("example.com", 1, 0x1234);
        nx[3] = 0x83;
        assert_eq!(
            parse_dns_answers(&nx, "example.com", 1, 0x1234),
            Some(Vec::new())
        );
        let mut servfail = dns_response("example.com", 1, 0x1234);
        servfail[3] = 0x82;
        assert!(parse_dns_answers(&servfail, "example.com", 1, 0x1234).is_none());
    }

    #[test]
    fn dns_response_follows_cname_chain() {
        let mut resp = dns_response("www.example.com", 1, 0x2222);
        // CNAME www.example.com -> cdn.example.net (uncompressed)
        let mut cname_rdata = Vec::new();
        for label in ["cdn", "example", "net"] {
            cname_rdata.push(label.len() as u8);
            cname_rdata.extend_from_slice(label.as_bytes());
        }
        cname_rdata.push(0);
        push_answer(&mut resp, 5, &cname_rdata);
        // A record owned by the CNAME target.
        let ancount = u16::from_be_bytes([resp[6], resp[7]]) + 1;
        resp[6..8].copy_from_slice(&ancount.to_be_bytes());
        for label in ["cdn", "example", "net"] {
            resp.push(label.len() as u8);
            resp.extend_from_slice(label.as_bytes());
        }
        resp.push(0);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            parse_dns_answers(&resp, "www.example.com", 1, 0x2222).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
        );
    }

    #[test]
    fn nxdomain_requires_validated_question() {
        // Matching question: definitive empty answer.
        let mut nx = dns_response("example.com", 1, 0x1234);
        nx[3] = 0x83;
        assert_eq!(
            parse_dns_answers(&nx, "example.com", 1, 0x1234),
            Some(Vec::new())
        );
        // Same NXDOMAIN but for another name / qtype: spoof, ignore.
        assert!(parse_dns_answers(&nx, "other.com", 1, 0x1234).is_none());
        assert!(parse_dns_answers(&nx, "example.com", 28, 0x1234).is_none());
        // No question section at all.
        let mut bare = nx.clone();
        bare[4] = 0;
        bare[5] = 0;
        assert!(parse_dns_answers(&bare, "example.com", 1, 0x1234).is_none());
        // Truncated question.
        assert!(parse_dns_answers(&nx[..14], "example.com", 1, 0x1234).is_none());
    }

    #[test]
    fn dns_grace_only_after_nonempty_answer() {
        let now = tokio::time::Instant::now();
        let deadline = now + Duration::from_millis(600);
        // Empty first family: wait for the other until deadline.
        assert_eq!(dns_recv_deadline(true, true, now, deadline), deadline);
        // No answer yet: full deadline.
        assert_eq!(dns_recv_deadline(false, true, now, deadline), deadline);
        // Non-empty: short grace, capped by deadline.
        assert_eq!(
            dns_recv_deadline(true, false, now, deadline),
            now + Duration::from_millis(200)
        );
        let late = now + Duration::from_millis(550);
        assert_eq!(dns_recv_deadline(true, false, late, deadline), deadline);
    }

    #[tokio::test]
    #[ignore = "sandbox blocks UDP send (EPERM); run on a real host"]
    async fn empty_first_family_does_not_mask_slow_other_family() {
        // Fake resolver: A answers NODATA immediately, AAAA answers
        // after 250ms (past the old 80ms grace). The AAAA address
        // must still be returned.
        let server = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server_addr = server.local_addr().unwrap();
        let responder = server.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            for _ in 0..2 {
                let Ok((n, peer)) = responder.recv_from(&mut buf).await else {
                    return;
                };
                let query = buf[..n].to_vec();
                let sock = responder.clone();
                tokio::spawn(async move {
                    let qtype = u16::from_be_bytes([query[n - 4], query[n - 3]]);
                    let mut resp = query.clone();
                    resp[2] = 0x81;
                    resp[3] = 0x80;
                    if qtype == 28 {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        resp[6] = 0;
                        resp[7] = 1;
                        resp.extend_from_slice(&[0xC0, 0x0C]);
                        resp.extend_from_slice(&28u16.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&60u32.to_be_bytes());
                        resp.extend_from_slice(&16u16.to_be_bytes());
                        resp.extend_from_slice(
                            &"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets(),
                        );
                    }
                    let _ = sock.send_to(&resp, peer).await;
                });
            }
        });
        let q_a = build_dns_query("example.com", 1, 0x1111).unwrap();
        let q_aaaa = build_dns_query("example.com", 28, 0x2222).unwrap();
        let (ips, _) = query_dns_server(server_addr, "example.com", &q_a, 0x1111, &q_aaaa, 0x2222)
            .await
            .unwrap()
            .expect("validated answer");
        assert_eq!(ips, vec!["2001:db8::1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn dns_server_selection_prefers_configured() {
        let configured: Vec<SocketAddr> = (1..=5)
            .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)), 53))
            .collect();
        let selected = select_dns_servers(configured, false);
        assert_eq!(selected.len(), 3, "configured only, capped at three");
        assert!(selected.iter().all(|a| !FALLBACK_DNS_SERVERS.contains(a)));
        // No configured resolvers: fail closed by default;
        // public fallback only on explicit opt-in.
        assert!(select_dns_servers(Vec::new(), false).is_empty());
        assert_eq!(
            select_dns_servers(Vec::new(), true),
            FALLBACK_DNS_SERVERS.to_vec()
        );
    }

    #[test]
    fn stub_and_local_resolvers_are_usable() {
        // systemd-resolved stub, Docker embedded DNS, local
        // AdGuard/Pi-hole / dnsmasq: the OS-configured resolver
        // on stock Linux desktops and containers.
        for ip in ["127.0.0.53", "127.0.0.54", "127.0.0.11", "127.0.0.1", "::1"] {
            assert!(is_usable_dns_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "198.18.0.1",
            "169.254.1.1",
            "fe80::1",
        ] {
            assert!(!is_usable_dns_ip(ip.parse().unwrap()), "{ip}");
        }
        // Link-local needs a scope; with one it is usable.
        let scopeless: SocketAddr = "[fe80::1]:53".parse().unwrap();
        assert!(!is_usable_dns_addr(scopeless));
        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            53,
            0,
            3,
        ));
        assert!(is_usable_dns_addr(scoped));
    }

    #[cfg(unix)]
    #[test]
    fn resolv_nameserver_parsing_keeps_stub_and_scoped_link_local() {
        assert_eq!(
            parse_resolv_nameserver("127.0.0.53"),
            Some("127.0.0.53:53".parse().unwrap())
        );
        assert_eq!(
            parse_resolv_nameserver("fe80::1%3"),
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                "fe80::1".parse().unwrap(),
                53,
                0,
                3
            )))
        );
        // Scopeless link-local and fake-IP stay excluded.
        assert_eq!(parse_resolv_nameserver("fe80::1"), None);
        assert_eq!(parse_resolv_nameserver("198.18.0.1"), None);
        assert_eq!(parse_resolv_nameserver("not-an-ip"), None);
    }

    #[test]
    fn linux_default_route_picks_lowest_metric_non_tunnel() {
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
            tun0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\n\
            wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\n\
            eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n\
            eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\n";
        assert_eq!(
            parse_linux_default_route_interface(table).as_deref(),
            Some("eth0")
        );
        assert_eq!(parse_linux_default_route_interface("Iface\n"), None);
    }
}
