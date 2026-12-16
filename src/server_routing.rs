//! Server-side routing: the route table + outbound selection that
//! every protocol server consults before dialling a destination.
//!
//! A `ServerRouter` is attached to a node's `ProxyCore` (one core per
//! node instance), so all protocol handlers for that node share it
//! and different nodes never see each other's rules. When no router
//! is attached (standalone Aerion use), dialling behaves exactly as
//! before: direct, unfiltered.
//!
//! Decision order is whatever order the table was built in; the
//! NodeRS compiler builds: private-IP block, block toggles
//! (ads/BT/PT/SMTP/antivirus/competitor/abuse), panel custom routes,
//! panel routes, default direct. See `block_rules` below.

use crate::core::CoreSession;
use crate::protocol::{ProxyTarget, canonicalize_socket_addr, target_name};
use crate::routing::{
    DomainMatcher, HeadlessRule, IpCidr, PRIVATE_BLOCK_CIDRS, PortRange, RouteContext,
    RouteDecision, RouteNetwork, RouteRule, RouteTable,
};
use crate::sniff::{SniffOutcome, SniffResult, sniff_tcp, sniff_udp};
use crate::socket_protect;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};

/// A dialled outbound stream: direct TCP or a SOCKS5 tunnel to a
/// locally-running outbound client (proxy outbounds are exposed to
/// the router as loopback SOCKS listeners, the same pattern the
/// client-side route proxy uses).
pub type BoxedStream = Pin<Box<dyn AsyncReadWrite>>;

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T> AsyncReadWrite for T where T: AsyncRead + AsyncWrite + Send + Unpin {}

const SNIFF_MAX_BYTES: usize = 16 * 1024;
const DEFAULT_SNIFF_TIMEOUT: Duration = Duration::from_millis(300);

#[derive(Debug)]
pub struct ServerRouter {
    table: RouteTable,
    /// tag -> loopback SOCKS upstream for proxy outbounds.
    outbounds: BTreeMap<String, SocketAddr>,
    sniff_timeout: Duration,
    /// When true, a domain destination that resolves into the
    /// private block ranges is refused at dial time (DNS-rebinding
    /// SSRF guard). Set by the table builder that installs the
    /// private-IP block rule.
    private_block: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UdpDecision {
    Direct,
    Block,
    Proxy { tag: String, upstream: SocketAddr },
}

impl ServerRouter {
    pub fn new(table: RouteTable, outbounds: BTreeMap<String, SocketAddr>) -> Self {
        Self {
            table,
            outbounds,
            sniff_timeout: DEFAULT_SNIFF_TIMEOUT,
            private_block: false,
        }
    }

    pub fn with_private_block(mut self, enabled: bool) -> Self {
        self.private_block = enabled;
        self
    }

    pub fn private_block(&self) -> bool {
        self.private_block
    }

    /// Whether a resolved destination address falls in the private
    /// block ranges (only consulted when the private block is on).
    pub fn resolved_ip_blocked(&self, addr: SocketAddr) -> bool {
        if !self.private_block {
            return false;
        }
        let ip = crate::srs::canonical_ip(addr.ip());
        // Parsed once: this runs per UDP packet / TCP dial.
        static PARSED: std::sync::OnceLock<Vec<IpCidr>> = std::sync::OnceLock::new();
        PARSED
            .get_or_init(|| {
                PRIVATE_BLOCK_CIDRS
                    .iter()
                    .filter_map(|cidr| IpCidr::parse(cidr).ok())
                    .collect()
            })
            .iter()
            .any(|cidr| cidr.contains(ip))
    }

    pub fn with_sniff_timeout(mut self, timeout: Duration) -> Self {
        self.sniff_timeout = timeout;
        self
    }

    pub fn table(&self) -> &RouteTable {
        &self.table
    }

    /// Loopback SOCKS listener address for a proxy outbound tag
    /// (case-insensitive), if present.
    pub fn outbound_addr(&self, tag: &str) -> Option<SocketAddr> {
        self.outbounds
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(tag))
            .map(|(_, addr)| *addr)
    }

    pub fn decide(
        &self,
        target: &ProxyTarget,
        network: RouteNetwork,
        context: &RouteContext,
    ) -> Result<RouteDecision> {
        self.table.try_decide_with_context(target, network, context)
    }

    pub fn needs_sniff(&self, target: &ProxyTarget) -> bool {
        self.table.needs_sniff(target)
    }

    /// Dial a TCP destination, sniffing the client's first payload
    /// bytes first when a rule could match on protocol or on a
    /// domain the client did not state. Peeked bytes are written to
    /// the remote and charged to `session` as upload, so accounting
    /// sees exactly what the relay would have counted.
    pub async fn dial_tcp<S>(
        &self,
        target: &ProxyTarget,
        source: Option<SocketAddr>,
        client: &mut S,
        session: Option<&CoreSession>,
    ) -> Result<BoxedStream>
    where
        S: AsyncRead + Unpin,
    {
        let mut context = RouteContext {
            source,
            ..RouteContext::default()
        };
        let mut peeked = Vec::new();
        if self.needs_sniff(target) {
            peeked = self.sniff_peek(client, &mut context).await?;
        }
        let decision = self.decide(target, RouteNetwork::Tcp, &context)?;
        let mut remote = self.dial_decision(&decision, target).await?;
        if !peeked.is_empty() {
            remote
                .write_all(&peeked)
                .await
                .context("write sniffed prefix to destination")?;
            if let Some(session) = session {
                session.record_upload(peeked.len()).await?;
            }
        }
        Ok(remote)
    }

    /// Dial without sniffing (framed transports like Vision where
    /// the client stream is not the raw payload). Rules that need
    /// sniffed metadata simply do not match, exactly as a
    /// destination-only decision in sing-box/xray without sniffing.
    pub async fn dial_tcp_no_sniff(
        &self,
        target: &ProxyTarget,
        source: Option<SocketAddr>,
    ) -> Result<BoxedStream> {
        let context = RouteContext {
            source,
            ..RouteContext::default()
        };
        let decision = self.decide(target, RouteNetwork::Tcp, &context)?;
        self.dial_decision(&decision, target).await
    }

    async fn dial_decision(
        &self,
        decision: &RouteDecision,
        target: &ProxyTarget,
    ) -> Result<BoxedStream> {
        match decision {
            RouteDecision::Direct => {
                if self.private_block {
                    if let ProxyTarget::Domain(host, port) = target {
                        // Resolve ourselves so a domain pointing into
                        // private space cannot bypass the IP block.
                        let addrs: Vec<SocketAddr> =
                            tokio::net::lookup_host((host.as_str(), *port))
                                .await
                                .with_context(|| format!("resolve {host}:{port}"))?
                                .collect();
                        ensure!(
                            !addrs.is_empty(),
                            "destination {host}:{port} resolved to no addresses"
                        );
                        let allowed: Vec<SocketAddr> = addrs
                            .into_iter()
                            .filter(|addr| !self.resolved_ip_blocked(*addr))
                            .collect();
                        ensure!(
                            !allowed.is_empty(),
                            "routing rule blocks {} (resolves to a private address)",
                            target_name(target)
                        );
                        let mut last_error = None;
                        for addr in allowed {
                            match socket_protect::connect_proxy_target(&ProxyTarget::Ip(addr)).await
                            {
                                Ok(stream) => return Ok(Box::pin(stream)),
                                Err(error) => last_error = Some(error),
                            }
                        }
                        return Err(last_error.expect("at least one address tried"))
                            .with_context(|| format!("connect {}", target_name(target)));
                    }
                }
                let stream = socket_protect::connect_proxy_target(target)
                    .await
                    .with_context(|| format!("connect {}", target_name(target)))?;
                Ok(Box::pin(stream))
            }
            RouteDecision::Block => {
                bail!("routing rule blocks {}", target_name(target))
            }
            RouteDecision::Proxy(tag) => {
                let upstream = self
                    .outbounds
                    .get(tag)
                    .with_context(|| format!("route outbound {tag} is not running"))?;
                let stream = crate::socks::connect_tcp(*upstream, target)
                    .await
                    .with_context(|| {
                        format!("connect {} via outbound {tag}", target_name(target))
                    })?;
                Ok(Box::pin(stream))
            }
        }
    }

    async fn sniff_peek<S>(&self, client: &mut S, context: &mut RouteContext) -> Result<Vec<u8>>
    where
        S: AsyncRead + Unpin,
    {
        let mut buffer = Vec::with_capacity(4096);
        let deadline = tokio::time::Instant::now() + self.sniff_timeout;
        loop {
            let (outcome, result) = sniff_tcp(&buffer);
            match outcome {
                SniffOutcome::Identified => {
                    context.sniffed_protocol = result.protocol.map(str::to_string);
                    context.sniffed_domain = result.domain;
                    return Ok(buffer);
                }
                SniffOutcome::Unknown => return Ok(buffer),
                SniffOutcome::NeedMore => {}
            }
            if buffer.len() >= SNIFF_MAX_BYTES {
                return Ok(buffer);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(buffer);
            }
            let mut chunk = [0u8; 4096];
            match tokio::time::timeout(remaining, client.read(&mut chunk)).await {
                Ok(Ok(0)) => return Ok(buffer),
                Ok(Ok(read)) => buffer.extend_from_slice(&chunk[..read]),
                Ok(Err(error)) => return Err(error).context("read payload for sniffing"),
                Err(_) => return Ok(buffer),
            }
        }
    }

    /// Decide a UDP packet. The payload is sniffed for
    /// bittorrent/DNS so the BT block rule covers uTP, UDP tracker
    /// and DHT traffic, not just TCP handshakes.
    pub fn check_udp(
        &self,
        target: &ProxyTarget,
        source: Option<SocketAddr>,
        payload: &[u8],
    ) -> Result<UdpDecision> {
        // Per-packet gate: sniffing (DHT scans, DNS label parsing)
        // only runs when a rule can actually read the result.
        let sniffed = if self.needs_sniff(target) {
            sniff_udp(payload)
        } else {
            SniffResult::default()
        };
        let context = RouteContext {
            source,
            sniffed_protocol: sniffed.protocol.map(str::to_string),
            sniffed_domain: sniffed.domain,
        };
        match self.decide(target, RouteNetwork::Udp, &context)? {
            RouteDecision::Direct => Ok(UdpDecision::Direct),
            RouteDecision::Block => Ok(UdpDecision::Block),
            RouteDecision::Proxy(tag) => {
                let upstream = self
                    .outbounds
                    .get(&tag)
                    .copied()
                    .with_context(|| format!("route outbound {tag} is not running"))?;
                Ok(UdpDecision::Proxy { tag, upstream })
            }
        }
    }
}

/// Convenience for protocol handlers: dial through the session's
/// node router when one is attached, otherwise dial direct as
/// before. The client stream is sniffed when a rule needs it.
pub async fn dial_tcp_routed<S>(
    session: &CoreSession,
    target: &ProxyTarget,
    client: &mut S,
) -> Result<BoxedStream>
where
    S: AsyncRead + Unpin,
{
    match session.server_router() {
        Some(router) => {
            router
                .dial_tcp(target, session.source(), client, Some(session))
                .await
        }
        None => Ok(Box::pin(
            socket_protect::connect_proxy_target(target).await?,
        )),
    }
}

/// Like `dial_tcp_routed` for framed transports whose client stream
/// is not the raw payload (Vision, VMess body, mux substreams):
/// destination-only decision, no sniffing.
pub async fn dial_tcp_routed_no_sniff(
    session: &CoreSession,
    target: &ProxyTarget,
) -> Result<BoxedStream> {
    match session.server_router() {
        Some(router) => router.dial_tcp_no_sniff(target, session.source()).await,
        None => Ok(Box::pin(
            socket_protect::connect_proxy_target(target).await?,
        )),
    }
}

/// Dial when the handler already holds the first payload bytes
/// (AnyTLS/Flux initial payload, Naive pending bytes). The prefix
/// is sniffed for the decision but NOT written or charged here;
/// the handler's existing relay path does that.
pub async fn dial_tcp_routed_prefix(
    session: &CoreSession,
    target: &ProxyTarget,
    prefix: &[u8],
) -> Result<BoxedStream> {
    match session.server_router() {
        Some(router) => {
            let sniffed = if router.needs_sniff(target) {
                sniff_tcp(prefix).1
            } else {
                SniffResult::default()
            };
            let context = RouteContext {
                source: session.source(),
                sniffed_protocol: sniffed.protocol.map(str::to_string),
                sniffed_domain: sniffed.domain,
            };
            let decision = router.decide(target, RouteNetwork::Tcp, &context)?;
            router.dial_decision(&decision, target).await
        }
        None => Ok(Box::pin(
            socket_protect::connect_proxy_target(target).await?,
        )),
    }
}

/// Core-based variant for handlers whose session is optional
/// (Naive without credentials): routing still applies.
pub async fn dial_tcp_routed_core(
    core: &crate::core::ProxyCore,
    source: Option<SocketAddr>,
    target: &ProxyTarget,
    prefix: &[u8],
) -> Result<BoxedStream> {
    match core.server_router() {
        Some(router) => {
            let sniffed = if router.needs_sniff(target) {
                sniff_tcp(prefix).1
            } else {
                SniffResult::default()
            };
            let context = RouteContext {
                source,
                sniffed_protocol: sniffed.protocol.map(str::to_string),
                sniffed_domain: sniffed.domain,
            };
            let decision = router.decide(target, RouteNetwork::Tcp, &context)?;
            router.dial_decision(&decision, target).await
        }
        None => Ok(Box::pin(
            socket_protect::connect_proxy_target(target).await?,
        )),
    }
}

/// UDP gate for protocol handlers that cannot relay through a
/// proxy outbound. Returns false when the packet must be dropped.
/// Proxy decisions are dropped here (fail-closed, never silently
/// direct); handlers that can relay use `RoutedUdpSocket` instead,
/// which forwards proxy-routed packets through the outbound's
/// loopback SOCKS UDP association.
pub fn udp_allowed(session: &CoreSession, target: &ProxyTarget, payload: &[u8]) -> bool {
    let Some(router) = session.server_router() else {
        return true;
    };
    match router.check_udp(target, session.source(), payload) {
        Ok(UdpDecision::Direct) => true,
        Ok(UdpDecision::Block) => {
            tracing::debug!("routing rule blocks UDP {}", target_name(target));
            false
        }
        Ok(UdpDecision::Proxy { tag, .. }) => {
            tracing::warn!(
                "UDP {} routed to outbound {tag}, which this protocol handler cannot relay; dropping",
                target_name(target)
            );
            false
        }
        Err(error) => {
            tracing::warn!(
                "UDP routing decision failed for {}: {error:#}",
                target_name(target)
            );
            false
        }
    }
}

/// Gate for a UDP destination after DNS resolution: drops packets
/// whose resolved address is in the private block ranges.
pub fn udp_resolved_allowed(session: &CoreSession, addr: SocketAddr) -> bool {
    match session.server_router() {
        Some(router) => !router.resolved_ip_blocked(addr),
        None => true,
    }
}

// ---------------------------------------------------------------------
// UDP proxy relay
// ---------------------------------------------------------------------

/// One SOCKS5 UDP association to a locally-running outbound client
/// (the loopback listener a proxy outbound is exposed as). The
/// control connection is held for the association's lifetime;
/// dropping the relay closes it and ends the association.
pub struct UdpProxyRelay {
    control: Mutex<tokio::net::TcpStream>,
    udp: UdpSocket,
    bind: SocketAddr,
}

impl UdpProxyRelay {
    pub async fn connect(upstream: SocketAddr) -> Result<Self> {
        let association = crate::socks::udp_associate(upstream)
            .await
            .with_context(|| format!("SOCKS UDP associate via outbound at {upstream}"))?;
        Ok(Self {
            control: Mutex::new(association.control),
            udp: association.udp,
            bind: association.bind,
        })
    }

    /// Send one packet to `target` through the association. The
    /// target is forwarded unresolved (domain form preserved) so
    /// the outbound client resolves it at the exit, exactly like a
    /// SOCKS UDP ASSOCIATE client would.
    pub async fn send(&self, target: &ProxyTarget, payload: &[u8]) -> Result<()> {
        let packet = crate::uot::encode_socks_udp_packet(target, payload)?;
        self.udp
            .send_to(&packet, self.bind)
            .await
            .with_context(|| format!("send UDP via outbound to {}", target_name(target)))?;
        Ok(())
    }

    /// Receive one reply packet with its source target.
    pub async fn recv(&self) -> Result<(ProxyTarget, Vec<u8>)> {
        let mut buffer = vec![0u8; u16::MAX as usize + 512];
        loop {
            let (read, _peer) = self
                .udp
                .recv_from(&mut buffer)
                .await
                .context("receive UDP reply via outbound")?;
            match crate::uot::parse_socks_udp_packet(&buffer[..read]) {
                Ok((source, payload)) => return Ok((source, payload.to_vec())),
                Err(error) => {
                    tracing::debug!(%error, "dropping malformed SOCKS UDP reply from outbound");
                }
            }
        }
    }

    /// True once the outbound closed the association's control
    /// connection (the association is then dead).
    async fn control_closed(&self) -> bool {
        let mut control = self.control.lock().await;
        let mut byte = [0u8; 1];
        match control.read(&mut byte).await {
            Ok(0) | Err(_) => true,
            Ok(_) => false,
        }
    }
}

/// A UDP socket for protocol handlers that honors the node router
/// per packet: direct packets go out the wrapped socket, blocked
/// packets are dropped, and proxy-routed packets are relayed
/// through the outbound client's SOCKS UDP association (created
/// lazily per upstream, replies merged into `recv`).
///
/// Billing contract: `send_routed_counted` records the upload only
/// after the packet is known to be sendable (decision made, relay
/// association up, direct target resolved and allowed) and refunds
/// it if the actual send fails, so a dropped/blocked/failed packet
/// is never billed and a sent packet is billed exactly once.
/// Download billing stays with the handler's receive loop, which
/// sees proxy replies through the same `recv` as direct replies.
pub struct RoutedUdpSocket {
    direct: Arc<UdpSocket>,
    proxies: Arc<Mutex<HashMap<SocketAddr, Arc<UdpProxyRelay>>>>,
    reply_tx: mpsc::Sender<(ProxyTarget, Vec<u8>, bool)>,
    replies: Mutex<mpsc::Receiver<(ProxyTarget, Vec<u8>, bool)>>,
    pumps: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Short-lived direct-target resolution cache so domain
    /// destinations are not re-resolved per packet (the mux UDP
    /// handler cached this before; keep the behavior centrally).
    resolve_cache: StdMutex<HashMap<String, (SocketAddr, std::time::Instant)>>,
    /// Reused 64 KiB receive scratch (recv_tagged is serialised
    /// by the replies lock): was a fresh zero-filled allocation
    /// per reply packet.
    recv_buffer: Mutex<Vec<u8>>,
}

const UDP_RESOLVE_CACHE_TTL: Duration = Duration::from_secs(60);
const UDP_RESOLVE_CACHE_MAX: usize = 64;

const UDP_REPLY_QUEUE: usize = 128;

impl RoutedUdpSocket {
    pub fn new(direct: Arc<UdpSocket>) -> Self {
        let (reply_tx, replies) = mpsc::channel(UDP_REPLY_QUEUE);
        Self {
            direct,
            proxies: Arc::new(Mutex::new(HashMap::new())),
            reply_tx,
            replies: Mutex::new(replies),
            pumps: StdMutex::new(Vec::new()),
            resolve_cache: StdMutex::new(HashMap::new()),
            recv_buffer: Mutex::new(vec![0u8; u16::MAX as usize]),
        }
    }

    /// Wrap a freshly bound dual-stack socket (the common handler
    /// shape).
    pub async fn bind_dual_stack() -> Result<Self> {
        Ok(Self::new(Arc::new(
            socket_protect::bind_dual_stack_udp().await?,
        )))
    }

    pub fn direct_socket(&self) -> &Arc<UdpSocket> {
        &self.direct
    }

    async fn relay_for(&self, upstream: SocketAddr) -> Result<Arc<UdpProxyRelay>> {
        let mut proxies = self.proxies.lock().await;
        if let Some(relay) = proxies.get(&upstream) {
            return Ok(relay.clone());
        }
        // Hold the lock across the loopback association setup so
        // concurrent packets to the same outbound share one
        // association instead of racing to create several.
        let relay = Arc::new(UdpProxyRelay::connect(upstream).await?);
        proxies.insert(upstream, relay.clone());
        let pump_relay = relay.clone();
        let reply_tx = self.reply_tx.clone();
        let proxies = self.proxies.clone();
        let pump = tokio::spawn(async move {
            // Evict the relay when the pump ends (control closed /
            // receive error) so the next packet re-associates
            // instead of blackholing into a dead association, e.g.
            // after the outbound client restarts.
            let evict = |proxies: Arc<Mutex<HashMap<SocketAddr, Arc<UdpProxyRelay>>>>,
                         relay: Arc<UdpProxyRelay>| async move {
                let mut proxies = proxies.lock().await;
                if proxies
                    .get(&upstream)
                    .is_some_and(|current| Arc::ptr_eq(current, &relay))
                {
                    proxies.remove(&upstream);
                }
            };
            loop {
                tokio::select! {
                    reply = pump_relay.recv() => {
                        match reply {
                            Ok((source, payload)) => {
                                if reply_tx.send((source, payload, true)).await.is_err() {
                                    evict(proxies, pump_relay).await;
                                    return;
                                }
                            }
                            Err(error) => {
                                tracing::debug!(%error, "UDP proxy relay receive ended");
                                evict(proxies, pump_relay).await;
                                return;
                            }
                        }
                    }
                    closed = pump_relay.control_closed() => {
                        if closed {
                            tracing::debug!("UDP proxy relay control connection closed");
                            evict(proxies, pump_relay).await;
                            return;
                        }
                    }
                }
            }
        });
        self.pumps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(pump);
        Ok(relay)
    }

    async fn resolve_direct(&self, target: &ProxyTarget) -> Result<SocketAddr> {
        if let ProxyTarget::Domain(host, port) = target {
            let key = format!("{host}:{port}");
            {
                let cache = self
                    .resolve_cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some((addr, at)) = cache.get(&key)
                    && at.elapsed() < UDP_RESOLVE_CACHE_TTL
                {
                    return Ok(*addr);
                }
            }
            let addr = crate::protocol::resolve_target_addr(target).await?;
            let mut cache = self
                .resolve_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if cache.len() >= UDP_RESOLVE_CACHE_MAX {
                cache.retain(|_, (_, at)| at.elapsed() < UDP_RESOLVE_CACHE_TTL);
            }
            if cache.len() < UDP_RESOLVE_CACHE_MAX {
                cache.insert(key, (addr, std::time::Instant::now()));
            }
            return Ok(addr);
        }
        crate::protocol::resolve_target_addr(target).await
    }

    /// Route and send one packet, billing the upload exactly once
    /// on success. Returns `Ok(false)` when routing blocks the
    /// packet (dropped, not billed); `Err` for resolve/association/
    /// send/limit failures (not billed, or refunded).
    pub async fn send_routed_counted(
        &self,
        session: &CoreSession,
        target: &ProxyTarget,
        payload: &[u8],
    ) -> Result<bool> {
        enum Prepared {
            Direct(SocketAddr),
            Proxy(Arc<UdpProxyRelay>),
            Blocked,
        }
        let prepared = match session.server_router() {
            None => Prepared::Direct(self.resolve_direct(target).await?),
            Some(router) => match router.check_udp(target, session.source(), payload) {
                Ok(UdpDecision::Direct) => {
                    let addr = self.resolve_direct(target).await?;
                    if router.resolved_ip_blocked(addr) {
                        tracing::debug!(
                            "routing rule blocks UDP {} (resolves to a private address)",
                            target_name(target)
                        );
                        Prepared::Blocked
                    } else {
                        Prepared::Direct(addr)
                    }
                }
                Ok(UdpDecision::Block) => {
                    tracing::debug!("routing rule blocks UDP {}", target_name(target));
                    Prepared::Blocked
                }
                Ok(UdpDecision::Proxy { tag, upstream }) => {
                    let relay = self.relay_for(upstream).await.with_context(|| {
                        format!("relay UDP {} via outbound {tag}", target_name(target))
                    })?;
                    Prepared::Proxy(relay)
                }
                Err(error) => {
                    // Fail closed, exactly like the simple gate.
                    tracing::warn!(
                        "UDP routing decision failed for {}: {error:#}",
                        target_name(target)
                    );
                    Prepared::Blocked
                }
            },
        };
        if matches!(prepared, Prepared::Blocked) {
            return Ok(false);
        }
        session.record_upload(payload.len()).await?;
        let sent = match &prepared {
            Prepared::Direct(addr) => {
                if self.direct.peer_addr().is_ok() {
                    // Connected socket (per-target handlers): the
                    // kernel filters replies to the connected peer.
                    self.direct.send(payload).await.map(|_| ())
                } else {
                    socket_protect::send_to_dual_stack(&self.direct, payload, *addr)
                        .await
                        .map(|_| ())
                }
                .map_err(anyhow::Error::from)
                .with_context(|| format!("send UDP payload to {}", target_name(target)))
            }
            Prepared::Proxy(relay) => relay.send(target, payload).await,
            Prepared::Blocked => unreachable!("blocked returned above"),
        };
        if let Err(error) = sent {
            session.unrecord_upload(payload.len());
            return Err(error);
        }
        Ok(true)
    }

    /// Receive the next reply, direct or via a proxy relay, with
    /// its source target. Direct sources are IP targets; proxy
    /// sources keep whatever form the outbound returned.
    pub async fn recv(&self) -> Result<(ProxyTarget, Vec<u8>)> {
        let (source, payload, _via_proxy) = self.recv_tagged().await?;
        Ok((source, payload))
    }

    /// Like `recv`, but also reports whether the reply arrived
    /// through a proxy relay (trusted: it came from our own
    /// outbound client) versus the direct socket (untrusted source
    /// address, for handlers that filter replies by destination).
    pub async fn recv_tagged(&self) -> Result<(ProxyTarget, Vec<u8>, bool)> {
        let mut replies = self.replies.lock().await;
        let mut buffer = self.recv_buffer.lock().await;
        tokio::select! {
            received = self.direct.recv_from(&mut buffer) => {
                let (read, source) = received.context("receive UDP response")?;
                // Dual-stack sockets report IPv4 peers in mapped
                // form ([::ffff:127.0.0.1]); canonicalize so source
                // filtering and reply encoding see the IPv4 form
                // the destination was dialled as.
                Ok((
                    ProxyTarget::Ip(canonicalize_socket_addr(source)),
                    buffer[..read].to_vec(),
                    false,
                ))
            }
            reply = replies.recv() => {
                match reply {
                    Some(packet) => Ok(packet),
                    // All pumps ended; only direct replies can still
                    // arrive. Park on the direct socket instead of
                    // busy-looping on the closed channel.
                    None => {
                        let (read, source) = self
                            .direct
                            .recv_from(&mut buffer)
                            .await
                            .context("receive UDP response")?;
                        Ok((
                            ProxyTarget::Ip(canonicalize_socket_addr(source)),
                            buffer[..read].to_vec(),
                            false,
                        ))
                    }
                }
            }
        }
    }
}

impl RoutedUdpSocket {
    /// Receive the next reply for a fixed-target association,
    /// dropping packets from other sources. This preserves the
    /// source filtering a connected UDP socket gave fixed-target
    /// handlers (VLESS/VMess UDP) now that replies can also arrive
    /// through a proxy relay: an IP target only accepts replies
    /// from that address; a domain target accepts its own domain
    /// form (proxy replies) and IP replies (direct replies come
    /// from the resolved address, which cannot be compared
    /// against the domain without resolving locally — exactly
    /// what proxy routing avoids).
    pub async fn recv_from_expected(
        &self,
        expected: &ProxyTarget,
    ) -> Result<(ProxyTarget, Vec<u8>)> {
        loop {
            let (source, payload) = self.recv().await?;
            let accepted = match (expected, &source) {
                (ProxyTarget::Ip(want), ProxyTarget::Ip(got)) => {
                    canonicalize_socket_addr(*want) == canonicalize_socket_addr(*got)
                }
                (ProxyTarget::Ip(_), ProxyTarget::Domain(..)) => false,
                (ProxyTarget::Domain(host, port), ProxyTarget::Ip(got)) => {
                    // Direct reply: must come from the address we
                    // resolved the domain to (when the send path
                    // cached it); without a cache entry there is
                    // nothing to compare against.
                    let cache = self
                        .resolve_cache
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    match cache.get(&format!("{host}:{port}")) {
                        Some((addr, _)) => {
                            canonicalize_socket_addr(*addr) == canonicalize_socket_addr(*got)
                        }
                        None => true,
                    }
                }
                (ProxyTarget::Domain(..), ProxyTarget::Domain(..)) => source == *expected,
            };
            if accepted {
                return Ok((source, payload));
            }
            tracing::debug!(
                "dropping UDP reply from unexpected source {} (expected {})",
                target_name(&source),
                target_name(expected)
            );
        }
    }
}

impl Drop for RoutedUdpSocket {
    fn drop(&mut self) {
        if let Ok(pumps) = self.pumps.lock() {
            for pump in pumps.iter() {
                pump.abort();
            }
        }
    }
}

// ---------------------------------------------------------------------
// Built-in block rules (xbnode v1.0.5 ads + v1.0.8 six rules)
// ---------------------------------------------------------------------

/// Toggle state for the built-in block rules. Every rule defaults
/// off, matching xbnode: nothing is blocked until the operator
/// turns it on (the private-IP SSRF block is separate and always
/// on in the NodeRS table builder).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlockToggles {
    pub ads: bool,
    pub bt_proto: bool,
    pub pt_tracker: bool,
    pub smtp: bool,
    pub antivirus: bool,
    pub competitor: bool,
    pub abuse: bool,
}

impl BlockToggles {
    pub fn any(&self) -> bool {
        self.ads
            || self.bt_proto
            || self.pt_tracker
            || self.smtp
            || self.antivirus
            || self.competitor
            || self.abuse
    }
}

/// Rule-set data for the category rules, loaded from `.srs` files.
/// A missing entry means the data file was not available; the
/// corresponding rule is then omitted (xbnode's iron rule: a failed
/// geo download must never take the node down), and the caller is
/// responsible for warning about it.
#[derive(Clone, Debug, Default)]
pub struct BlockRuleSets {
    pub ads: Vec<Arc<Vec<HeadlessRule>>>,
    pub pt_tracker: Vec<Arc<Vec<HeadlessRule>>>,
    pub antivirus: Vec<Arc<Vec<HeadlessRule>>>,
    pub competitor: Vec<Arc<Vec<HeadlessRule>>>,
}

const ABUSE_SUFFIXES: &[&str] = &["xunlei.com", "sandai.net"];
/// V2bX abuse regexes, verbatim (unanchored, as in xbnode; the
/// anchoring question is still open with the operator).
const ABUSE_REGEXES: &[&str] = &[
    r"(.*\.|)(laomoe|jiyou|ssss|lolicp|vv1234|0z|4321q|868123|ksweb|mm126)\.(com|cloud|fun|cn|gs|xyz|cc)",
    r"(flows|miaoko)\.(pages)\.(dev)",
];

/// The always-on private-IP block rule.
pub fn private_block_rule() -> RouteRule {
    let mut rule = RouteRule::new(RouteDecision::Block);
    rule.ip_cidrs = PRIVATE_BLOCK_CIDRS
        .iter()
        .map(|cidr| IpCidr::parse(cidr).expect("static CIDR"))
        .collect();
    rule
}

/// Build the enabled block rules in xbnode's emission order:
/// ads, bt-proto, pt-tracker, smtp, antivirus, competitor, abuse.
pub fn block_rules(toggles: &BlockToggles, sets: &BlockRuleSets) -> Result<Vec<RouteRule>> {
    let mut rules = Vec::new();
    fn category(rules: &mut Vec<RouteRule>, enabled: bool, sets: &[Arc<Vec<HeadlessRule>>]) {
        if enabled {
            for set in sets {
                let mut rule = RouteRule::new(RouteDecision::Block);
                rule.rule_sets = vec![set.clone()];
                rules.push(rule);
            }
        }
    }
    category(&mut rules, toggles.ads, &sets.ads);
    if toggles.bt_proto {
        let mut rule = RouteRule::new(RouteDecision::Block);
        rule.protocols = vec!["bittorrent".to_string()];
        rules.push(rule);
    }
    category(&mut rules, toggles.pt_tracker, &sets.pt_tracker);
    if toggles.smtp {
        let mut rule = RouteRule::new(RouteDecision::Block);
        rule.ports = vec![PortRange::parse("25")?];
        rules.push(rule);
    }
    category(&mut rules, toggles.antivirus, &sets.antivirus);
    category(&mut rules, toggles.competitor, &sets.competitor);
    if toggles.abuse {
        let mut rule = RouteRule::new(RouteDecision::Block);
        for suffix in ABUSE_SUFFIXES {
            rule.domains.push(DomainMatcher::suffix(suffix));
        }
        for pattern in ABUSE_REGEXES {
            rule.domains.push(DomainMatcher::regex(pattern)?);
        }
        rules.push(rule);
    }
    Ok(rules)
}

/// Validate that every proxy tag a table can decide on has a running
/// outbound, so a typo'd panel route fails at config-apply time
/// instead of per-connection.
pub fn validate_outbounds(
    table: &RouteTable,
    outbounds: &BTreeMap<String, SocketAddr>,
) -> Result<()> {
    let check = |decision: &RouteDecision| -> Result<()> {
        if let RouteDecision::Proxy(tag) = decision {
            ensure!(
                outbounds.contains_key(tag),
                "route outbound {tag} is not defined"
            );
        }
        Ok(())
    };
    for rule in &table.rules {
        check(&rule.action)?;
    }
    check(&table.default)
}

#[cfg(test)]
mod tests;
