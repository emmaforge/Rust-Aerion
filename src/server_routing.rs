//! Server-side routing: the route table + outbound selection that
//! every protocol server consults before dialling a destination.
//!
//! A `ServerRouter` is attached to a node's `ProxyCore` (one core per
//! node instance), so all protocol handlers for that node share it
//! and different nodes never see each other's rules. When no router
//! is attached (standalone Aerion use), dialling behaves exactly as
//! before: direct, unfiltered; standalone server entry points
//! therefore attach [`private_block_router`] unless the operator
//! explicitly allows private destinations.
//!
//! Decision order is whatever order the table was built in; the
//! RsNode compiler builds: private-IP block, block toggles
//! (ads/BT/PT/SMTP/antivirus/competitor/abuse), panel custom routes,
//! panel routes, default direct. See `block_rules` below.

use crate::core::{CoreSession, ProxyCore};
use crate::protocol::{ProxyTarget, canonicalize_socket_addr, target_name};
use crate::routing::{
    DomainMatcher, HeadlessRule, PortRange, RouteContext, RouteDecision, RouteNetwork, RouteRule,
    RouteTable,
};
use crate::sniff::{SniffOutcome, SniffResult, sniff_tcp, sniff_udp_filtered};
use crate::socket_protect;
use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};

/// A dialled outbound stream: direct TCP or a SOCKS5 tunnel to a
/// locally-running outbound client (proxy outbounds are exposed to
/// the router as loopback SOCKS listeners, the same pattern the
/// client-side route proxy uses).
pub type BoxedStream = Pin<Box<dyn AsyncReadWrite>>;

pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin + std::any::Any {
    /// Extract the raw TCP stream if this stream is one (possibly
    /// boxed at dial-path depth), else hand it back untouched.
    fn try_into_tcp(
        self: Box<Self>,
    ) -> std::result::Result<tokio::net::TcpStream, Box<dyn AsyncReadWrite>>;
}
impl<T> AsyncReadWrite for T
where
    T: AsyncRead + AsyncWrite + Send + Unpin + std::any::Any,
{
    fn try_into_tcp(
        self: Box<Self>,
    ) -> std::result::Result<tokio::net::TcpStream, Box<dyn AsyncReadWrite>> {
        let concrete = std::any::TypeId::of::<T>();
        if concrete == std::any::TypeId::of::<tokio::net::TcpStream>() {
            let any: Box<dyn std::any::Any> = self;
            return Ok(*any
                .downcast::<tokio::net::TcpStream>()
                .expect("concrete type checked"));
        }
        if concrete == std::any::TypeId::of::<Box<tokio::net::TcpStream>>() {
            let any: Box<dyn std::any::Any> = self;
            return Ok(**any
                .downcast::<Box<tokio::net::TcpStream>>()
                .expect("concrete type checked"));
        }
        if concrete == std::any::TypeId::of::<Box<dyn AsyncReadWrite>>() {
            let any: Box<dyn std::any::Any> = self;
            let inner = *any
                .downcast::<Box<dyn AsyncReadWrite>>()
                .expect("concrete type checked");
            return inner.try_into_tcp();
        }
        Err(self)
    }
}

/// Recover the raw TCP stream from a dialled outbound when the
/// payload rides the socket unframed: such streams can take the
/// kernel splice relay. Anything wrapped comes back unchanged
/// for the generic relay.
pub fn into_tcp_stream(
    stream: BoxedStream,
) -> std::result::Result<tokio::net::TcpStream, BoxedStream> {
    Pin::into_inner(stream).try_into_tcp().map_err(Pin::new)
}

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
    /// Sniff/decision flags precomputed from the table at build
    /// time. The table inside a router never changes (hot-swap
    /// replaces the whole router), so per-packet rescans of
    /// every rule — recursing into rule-sets — were pure waste.
    uses_domain: bool,
    sniff_for_ip: bool,
    sniff_for_domain: bool,
    /// Lowercased sniffed-protocol names some rule matches on.
    /// UDP sniffing only looks for these (plus DNS names when a
    /// domain rule applies to a bare-IP target), so a BT-only
    /// table never pays DNS parsing per packet.
    sniff_protocols: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UdpDecision {
    Direct,
    Block,
    Proxy { tag: String, upstream: SocketAddr },
}

/// Candidate cap for one direct domain dial (see dial_decision).
const DIRECT_DIAL_MAX_ADDRS: usize = 8;
/// Total budget for one direct domain dial, matching the 15s
/// single-target connect timeout in socket_protect: resolving
/// (5s cap above) plus every candidate attempt together must
/// not exceed what one plain connect would have taken.
const DIRECT_DIAL_TOTAL_TIMEOUT: Duration = Duration::from_secs(15);
/// Happy-eyeballs stagger between candidate attempts: the first
/// address gets a head start so the common case stays a single
/// connection, later candidates race in only if earlier ones
/// have not connected yet.
const DIRECT_DIAL_STAGGER: Duration = Duration::from_millis(250);

/// Dial the first reachable of `addrs` under one total deadline.
/// Attempts are staggered (not fully serial, not all-at-once)
/// and aborted as soon as one connects; if every attempt fails
/// the last error surfaces, and if the deadline passes first the
/// dial fails as a timeout instead of queueing behind the
/// remaining blackhole candidates.
async fn dial_direct_addrs(
    addrs: &[SocketAddr],
    deadline: tokio::time::Instant,
) -> Result<tokio::net::TcpStream> {
    debug_assert!(!addrs.is_empty());
    let mut attempts = tokio::task::JoinSet::new();
    for (index, addr) in addrs.iter().enumerate() {
        let addr = *addr;
        attempts.spawn(async move {
            if index > 0 {
                tokio::time::sleep(DIRECT_DIAL_STAGGER * index as u32).await;
            }
            socket_protect::connect_proxy_target(&ProxyTarget::Ip(addr)).await
        });
    }
    let mut last_error = None;
    loop {
        match tokio::time::timeout_at(deadline, attempts.join_next()).await {
            Ok(Some(Ok(Ok(stream)))) => {
                attempts.abort_all();
                return Ok(stream);
            }
            Ok(Some(Ok(Err(error)))) => last_error = Some(error),
            Ok(Some(Err(join_error))) => {
                last_error = Some(anyhow::anyhow!("direct dial attempt failed: {join_error}"));
            }
            Ok(None) => {
                return Err(last_error.expect("at least one address tried"));
            }
            Err(_) => {
                attempts.abort_all();
                return Err(last_error.unwrap_or_else(|| {
                    anyhow::anyhow!(
                        "direct dial timed out after {}s",
                        DIRECT_DIAL_TOTAL_TIMEOUT.as_secs()
                    )
                }));
            }
        }
    }
}

/// Router that only blocks private/reserved destinations —
/// the standalone-server default (SSRF guard). Literal targets
/// match the block rule; domain targets are re-checked after
/// DNS resolution via `private_block`.
pub fn private_block_router() -> ServerRouter {
    let table = RouteTable {
        rules: vec![private_block_rule()],
        ..RouteTable::default()
    };
    ServerRouter::new(table, BTreeMap::new()).with_private_block(true)
}

/// Attach the standalone SSRF guard unless the operator opted
/// into private destinations or a router is already installed.
/// Called from both the no-core `run_*_server` entry points and
/// the `*_with_core` variants: an embedder that installed its
/// own router (NodeRS) keeps it, while an embedder that forgot
/// gets the guard instead of silently unfiltered dialling
/// (audit12 A2-L-02). First attach wins on a shared core.
pub fn attach_standalone_private_block(core: &ProxyCore, allow_private_destinations: bool) {
    if allow_private_destinations {
        core.note_allow_private_intent();
        if core
            .server_router()
            .is_some_and(|router| router.private_block())
        {
            tracing::warn!(
                "shared core already blocks private destinations; this server's allow_private_destinations=true is NOT in effect"
            );
        }
        return;
    }
    match core.server_router() {
        None => {
            core.set_server_router(Some(Arc::new(private_block_router())));
            if core.saw_allow_private_intent() {
                tracing::warn!(
                    "shared core: an earlier server allowed private destinations, now private-address blocking is installed for the whole core"
                );
            }
        }
        Some(router) if !router.private_block() && core.saw_allow_private_intent() => {
            // Shared-core order dependence (audit14 L-07): an
            // allow_private server shares this core and the
            // installed router has no block, so this server's
            // blocking request would silently not apply. (A
            // router installed by the embedder itself, e.g.
            // NodeRS with block_private=false and no allow
            // intent recorded, is the operator's explicit
            // choice and does not warn.)
            tracing::warn!(
                "shared core already has a router without private-address blocking; this server's allow_private_destinations=false is NOT in effect"
            );
        }
        Some(_) => {}
    }
}

impl ServerRouter {
    pub fn new(table: RouteTable, outbounds: BTreeMap<String, SocketAddr>) -> Self {
        let uses_domain = table.rules.iter().any(|rule| rule.uses_domain());
        let any_protocols = table.rules.iter().any(|rule| !rule.protocols.is_empty());
        let mut sniff_protocols: Vec<String> = Vec::new();
        for rule in &table.rules {
            for protocol in &rule.protocols {
                let protocol = protocol.to_ascii_lowercase();
                if !sniff_protocols.contains(&protocol) {
                    sniff_protocols.push(protocol);
                }
            }
        }
        Self {
            table,
            outbounds,
            sniff_timeout: DEFAULT_SNIFF_TIMEOUT,
            private_block: false,
            uses_domain,
            sniff_for_ip: any_protocols || uses_domain,
            sniff_for_domain: any_protocols,
            sniff_protocols,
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
        // Includes IPv4 embedded in NAT64/6to4/Teredo
        // translation prefixes: a translator would deliver to
        // the embedded private address.
        crate::routing::is_private_blocked_ip(crate::srs::canonical_ip(addr.ip()))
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
        // Validate before deciding, exactly as `check_udp` does:
        // an invalid domain must never reach rule matching (where
        // a suffix/keyword rule could route it to a proxy outbound
        // that resolves it under different rules) or sniffing.
        target.validate()?;
        self.table
            .try_decide_with_flags(target, network, context, self.uses_domain)
    }

    pub fn needs_sniff(&self, target: &ProxyTarget) -> bool {
        match target {
            ProxyTarget::Ip(_) => self.sniff_for_ip,
            ProxyTarget::Domain(..) => self.sniff_for_domain,
        }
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
        target.validate()?;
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
            // Charge BEFORE writing (quota/limiter gate): a
            // quota-exhausted session must not get the sniffed
            // prefix delivered for free. `write_counted` refunds
            // exactly the unwritten remainder on failure or
            // cancellation, mirroring the relay pump semantics.
            match session {
                Some(session) => {
                    session.record_upload(peeked.len()).await?;
                    crate::relay::write_counted(&mut remote, &peeked, session, true)
                        .await
                        .context("write sniffed prefix to destination")?;
                }
                None => {
                    remote
                        .write_all(&peeked)
                        .await
                        .context("write sniffed prefix to destination")?;
                }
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
        target.validate()?;
        // Defense in depth: the private block is normally a route
        // rule evaluated first, but if that rule is missing or
        // ordered after a proxy/direct rule, an IP-literal target
        // in the block ranges must still never be dialled (directly
        // or via an outbound, whose exit would resolve it against
        // its own localhost/private network).
        if self.private_block
            && let ProxyTarget::Ip(addr) = target
            && self.resolved_ip_blocked(*addr)
        {
            bail!(
                "routing rule blocks {} (private address)",
                target_name(target)
            );
        }
        match decision {
            RouteDecision::Direct => {
                if self.private_block
                    && let ProxyTarget::Domain(host, port) = target
                {
                    // One total deadline covers resolution and
                    // every candidate attempt (see
                    // dial_direct_addrs).
                    let dial_deadline = tokio::time::Instant::now() + DIRECT_DIAL_TOTAL_TIMEOUT;
                    // Resolve ourselves so a domain pointing into
                    // private space cannot bypass the IP block.
                    let addrs: Vec<SocketAddr> = tokio::time::timeout(
                        Duration::from_secs(5),
                        tokio::net::lookup_host((host.as_str(), *port)),
                    )
                    .await
                    .with_context(|| format!("resolve {host}:{port} timed out"))?
                    .with_context(|| format!("resolve {host}:{port}"))?
                    .collect();
                    ensure!(
                        !addrs.is_empty(),
                        "destination {host}:{port} resolved to no addresses"
                    );
                    let mut allowed: Vec<SocketAddr> = Vec::new();
                    for addr in addrs {
                        if !self.resolved_ip_blocked(addr) && !allowed.contains(&addr) {
                            allowed.push(addr);
                        }
                        // Cap the candidate set: a hostile or
                        // broken name can resolve to dozens of
                        // blackhole addresses, and trying them
                        // all serially at up to 15s each pinned
                        // the connection task + admission
                        // permit for minutes. Eight candidates
                        // is past any real dual-stack answer.
                        if allowed.len() >= DIRECT_DIAL_MAX_ADDRS {
                            break;
                        }
                    }
                    ensure!(
                        !allowed.is_empty(),
                        "routing rule blocks {} (resolves to a private address)",
                        target_name(target)
                    );
                    let stream = dial_direct_addrs(&allowed, dial_deadline)
                        .await
                        .with_context(|| format!("connect {}", target_name(target)))?;
                    return Ok(Box::pin(stream));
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
                // Private-IP boundary: IP-literal targets in the
                // block ranges were refused above for every
                // decision (direct AND proxy). A *domain* routed
                // to a proxy outbound is deliberately NOT resolved
                // locally: resolution happens at the outbound's
                // egress, which the operator configured and trusts
                // (chain-proxy semantics — local resolution would
                // both leak the name to local DNS and break exits
                // whose view of the name differs). The egress is
                // therefore responsible for its own private-space
                // policy for names it resolves; direct domains, by
                // contrast, are resolved and checked here. No
                // config flag changes this split: `private_block`
                // governs literal + direct-resolved addresses only.
                let upstream = self
                    .outbound_addr(tag)
                    .with_context(|| format!("route outbound {tag} is not running"))?;
                let stream = crate::socks::connect_tcp(upstream, target)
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
        let started = tokio::time::Instant::now();
        let mut deadline = started + self.sniff_timeout;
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
            // A partial recognised handshake (BT header prefix,
            // TLS/HTTP head) gets longer to complete: dripping
            // the rest past the 300ms first-byte deadline was a
            // trivial protocol/domain-rule bypass. Connections
            // that send nothing still decide at sniff_timeout.
            if !buffer.is_empty() {
                deadline = deadline.max(started + Duration::from_secs(3));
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

    /// Sniff one UDP payload for exactly what this table's rules
    /// can read, normalized so equal routing inputs compare
    /// equal: a sniffed protocol no rule names is dropped (it
    /// cannot match a protocol rule), and a sniffed domain is
    /// kept only for bare-IP targets under domain rules (the
    /// only place rule matching reads it). Every packet is
    /// still sniffed when rules need it — a BT packet arriving
    /// mid-association is still identified and blocked — but
    /// the normalized result is a sound decision-cache key.
    pub fn sniff_udp_payload(&self, target: &ProxyTarget, payload: &[u8]) -> SniffResult {
        if !self.needs_sniff(target) {
            return SniffResult::default();
        }
        let want_bittorrent = self
            .sniff_protocols
            .iter()
            .any(|protocol| protocol == "bittorrent");
        let domain_matters = matches!(target, ProxyTarget::Ip(_)) && self.uses_domain;
        let want_dns = domain_matters
            || self
                .sniff_protocols
                .iter()
                .any(|protocol| protocol == "dns");
        let mut sniffed = sniff_udp_filtered(payload, want_bittorrent, want_dns);
        if let Some(protocol) = sniffed.protocol
            && !self.sniff_protocols.iter().any(|wanted| wanted == protocol)
        {
            sniffed.protocol = None;
        }
        if !domain_matters {
            sniffed.domain = None;
        }
        sniffed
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
        let sniffed = self.sniff_udp_payload(target, payload);
        self.decide_udp_sniffed(target, source, &sniffed)
    }

    /// `check_udp` with the sniff already done (the routed
    /// socket sniffs first so the result can key its decision
    /// cache; deciding twice would sniff twice).
    pub fn decide_udp_sniffed(
        &self,
        target: &ProxyTarget,
        source: Option<SocketAddr>,
        sniffed: &SniffResult,
    ) -> Result<UdpDecision> {
        target.validate()?;
        // Same defense in depth as `dial_decision`: an IP-literal
        // target in the private block ranges is dropped even if
        // the block rule is missing/misordered in the table.
        if self.private_block
            && let ProxyTarget::Ip(addr) = target
            && self.resolved_ip_blocked(*addr)
        {
            return Ok(UdpDecision::Block);
        }
        let context = RouteContext {
            source,
            sniffed_protocol: sniffed.protocol.map(str::to_string),
            sniffed_domain: sniffed.domain.clone(),
        };
        match self.decide(target, RouteNetwork::Udp, &context)? {
            RouteDecision::Direct => Ok(UdpDecision::Direct),
            RouteDecision::Block => Ok(UdpDecision::Block),
            RouteDecision::Proxy(tag) => {
                let upstream = self
                    .outbound_addr(&tag)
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
    /// Set when the reply pump evicts this relay (association
    /// dead); decision-cache entries holding it must not reuse it.
    dead: std::sync::atomic::AtomicBool,
}

/// Receive one datagram, borrowing a pooled buffer only once a
/// packet is actually queued. On Linux the receiver parks on
/// readiness holding no buffer at all and peeks the datagram
/// length (MSG_PEEK|MSG_TRUNC) to borrow a right-sized buffer;
/// elsewhere it parks in `recv_from` on a pooled 64 KiB buffer
/// (still no per-session allocation, and the pool cap bounds
/// retention). Idle UDP sessions therefore hold ~0 receive
/// memory on Linux instead of 64 KiB each.
async fn recv_datagram(socket: &UdpSocket) -> Result<(crate::relay::UdpBuffer, usize, SocketAddr)> {
    if socket_protect::UDP_PEEK_LEN_SUPPORTED {
        loop {
            socket.readable().await.context("wait for UDP datagram")?;
            let peeked = socket_protect::peek_udp_datagram_len(socket);
            let oversized = matches!(&peeked, Ok(Some(len)) if *len > u16::MAX as usize + 512);
            let size = match peeked {
                Ok(Some(len)) => len.clamp(1, u16::MAX as usize + 512),
                // Spurious readiness: fall through with a full
                // buffer; try_recv_from clears readiness on
                // WouldBlock so the next readable() really parks.
                Ok(None) => u16::MAX as usize + 512,
                Err(error) => return Err(error).context("peek UDP datagram"),
            };
            let mut buffer = crate::relay::UdpBuffer::acquire(size);
            match socket.try_recv_from(&mut buffer) {
                // Oversized datagram: consumed and dropped rather
                // than delivered silently truncated.
                Ok(_) if oversized => {
                    tracing::debug!("dropping oversized UDP datagram");
                    continue;
                }
                Ok((read, source)) => return Ok((buffer, read, source)),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(error) => return Err(error).context("receive UDP datagram"),
            }
        }
    }
    let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 512);
    let (read, source) = socket
        .recv_from(&mut buffer)
        .await
        .context("receive UDP datagram")?;
    Ok((buffer, read, source))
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
            dead: std::sync::atomic::AtomicBool::new(false),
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
        loop {
            let (buffer, read, peer) = recv_datagram(&self.udp)
                .await
                .context("receive UDP reply via outbound")?;
            if canonicalize_socket_addr(peer) != canonicalize_socket_addr(self.bind) {
                tracing::debug!(%peer, "dropping UDP reply from non-association source");
                continue;
            }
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

/// Refunds a charged UDP upload unless disarmed after a
/// successful send. Covers send errors and cancellation of the
/// send future alike.
struct UploadRefundGuard<'a> {
    session: &'a CoreSession,
    bytes: usize,
    armed: bool,
}

impl<'a> UploadRefundGuard<'a> {
    fn new(session: &'a CoreSession, bytes: usize) -> Self {
        Self {
            session,
            bytes,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for UploadRefundGuard<'_> {
    fn drop(&mut self) {
        if self.armed && self.bytes > 0 {
            self.session.unrecord_upload(self.bytes);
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
    /// The full allowed address set is kept, not just the chosen
    /// address: a domain's replies may legitimately come from
    /// any address it resolved to.
    resolve_cache: StdMutex<HashMap<String, ResolveCacheEntry>>,
    /// Recent routing decisions for this session, keyed by
    /// (router identity, target, source, normalized sniff
    /// result). The sniff result is part of the key, so
    /// sniff-dependent tables (BT block) cache soundly: every
    /// packet is still sniffed, a BT packet keys to the Block
    /// entry and a plain packet to the Direct entry, and rule
    /// semantics are exactly the uncached ones — the cache only
    /// skips re-walking the rule table, re-resolving, and
    /// re-locking the proxy map for a repeated input. Bounded
    /// small table (multi-destination associations no longer
    /// evict each other every packet). A hit refreshes recency
    /// (`at`) for LRU/idle expiry, but `created_at` never moves:
    /// past `UDP_DECISION_CACHE_MAX_AGE` the entry is re-decided
    /// no matter how hot the flow is, so a cached direct address
    /// cannot stay permanently stale under continuous traffic.
    decision_cache: StdMutex<Vec<CachedDecision>>,
    /// Destinations this socket actually sent to, for reply
    /// source validation (see `reply_source_allowed`). Direct
    /// sends record the resolved address set; proxy sends record
    /// the target as forwarded to the outbound. Replies from
    /// anywhere else are dropped inside `recv`/`recv_tagged`,
    /// before any handler can bill them as download — this is
    /// the shared guard for every multi-destination association
    /// on this socket (Hysteria/Hysteria2/TUIC/Mieru/Flux/Trojan
    /// and the rest), replacing per-handler allow-lists that
    /// domain targets could not populate.
    contacted: StdMutex<ContactedReplies>,
    /// Per-domain direct-address fallback state (see
    /// `UdpAddrFallback`): a domain resolving to several
    /// addresses must not pin every packet to the first one
    /// when it errors or never answers.
    addr_fallback: StdMutex<HashMap<String, UdpAddrFallback>>,
}

/// Fallback state for one multi-address UDP domain target.
/// `pick` rotates to the next candidate when the previous
/// packet went unanswered for `UDP_FALLBACK_REPLY_WINDOW`;
/// an accepted reply from any candidate clears the wait, and
/// a successful send to a rotated candidate sticks to it.
#[derive(Clone)]
struct UdpAddrFallback {
    candidates: Arc<[SocketAddr]>,
    index: usize,
    awaiting_since: Option<std::time::Instant>,
    at: std::time::Instant,
}

/// How long a candidate may stay silent before the next
/// packet to the same domain tries the next address.
const UDP_FALLBACK_REPLY_WINDOW: Duration = Duration::from_secs(2);
/// Cap on send attempts per packet across candidates.
const UDP_FALLBACK_MAX_ATTEMPTS: usize = 8;

impl UdpAddrFallback {
    fn new(candidates: Arc<[SocketAddr]>, now: std::time::Instant) -> Self {
        Self {
            candidates,
            index: 0,
            awaiting_since: None,
            at: now,
        }
    }

    /// Candidate index for the next packet. Rotates (once per
    /// packet) when the previous send has been unanswered past
    /// the reply window; a fresh resolution set resets to 0.
    fn pick(&mut self, candidates: &Arc<[SocketAddr]>, now: std::time::Instant) -> usize {
        if self.candidates.as_ref() != candidates.as_ref() {
            self.candidates = candidates.clone();
            self.index = 0;
            self.awaiting_since = None;
        }
        if candidates.len() > 1
            && self.awaiting_since.is_some_and(|since| {
                now.saturating_duration_since(since) >= UDP_FALLBACK_REPLY_WINDOW
            })
        {
            self.index = (self.index + 1) % candidates.len();
            self.awaiting_since = None;
        }
        self.at = now;
        self.index.min(candidates.len().saturating_sub(1))
    }

    fn on_send_success(&mut self, index: usize, now: std::time::Instant) {
        self.index = index;
        if self.awaiting_since.is_none() {
            self.awaiting_since = Some(now);
        }
        self.at = now;
    }

    fn on_reply(&mut self) {
        self.awaiting_since = None;
    }
}

#[derive(Clone)]
enum Prepared {
    /// Send to `addr`; replies may come from any of `allowed`
    /// (the full non-blocked resolution set for a domain, or
    /// just `addr` itself for an IP literal).
    Direct {
        addr: SocketAddr,
        allowed: Arc<[SocketAddr]>,
    },
    Proxy(Arc<UdpProxyRelay>),
    Blocked,
}

/// One cached direct resolution. The allowed set was filtered
/// by the router that resolved it (its private-block state), so
/// the entry carries that router's identity: a hot-swapped
/// router — in particular one that just turned the private
/// block on — must never be served the previous router's
/// allowed set, which may contain private siblings. `Weak`
/// keeps identity exact without pinning a replaced router (and
/// its table) alive for the cache TTL.
struct ResolveCacheEntry {
    addr: SocketAddr,
    allowed: Arc<[SocketAddr]>,
    at: std::time::Instant,
    router: Option<Weak<ServerRouter>>,
    private_block: bool,
}

/// Cache key for a direct resolution: hostnames are
/// case-insensitive, so `Example.COM` and `example.com` share
/// one entry instead of evicting each other under the cap.
/// audit32 L-1: the key is the canonical domain host (same
/// function as the contacted/reply keys), so a resolution
/// recorded under the client's spelling (`example.com.`,
/// non-ASCII uppercase) is found when the reply check looks
/// it up under the canonical destination from the Naive
/// contacted table, and vice versa.
fn resolve_cache_key(host: &str, port: u16) -> String {
    format!("{}:{port}", crate::uot::canonical_domain_host(host))
}

/// Whether a cached resolution may serve the current router:
/// same router incarnation (or both router-less) and the same
/// private-block state the allowed set was filtered under.
fn resolve_cache_matches(entry: &ResolveCacheEntry, router: Option<&Arc<ServerRouter>>) -> bool {
    let private_block = router.is_some_and(|router| router.private_block());
    if entry.private_block != private_block {
        return false;
    }
    match (&entry.router, router) {
        (None, None) => true,
        (Some(cached), Some(current)) => cached
            .upgrade()
            .is_some_and(|cached| Arc::ptr_eq(&cached, current)),
        _ => false,
    }
}

struct CachedDecision {
    router: Option<Arc<ServerRouter>>,
    target: ProxyTarget,
    source: Option<SocketAddr>,
    sniffed_protocol: Option<&'static str>,
    sniffed_domain: Option<String>,
    prepared: Prepared,
    /// Last hit/insertion (idle expiry + LRU recency).
    at: std::time::Instant,
    /// First insertion; never refreshed by hits (absolute cap).
    created_at: std::time::Instant,
}

/// What the decision cache says about a reply destination
/// (audit33 L-1). `None` is the only outcome that may fall
/// through to the resolve-cache fallback; a decided verdict
/// (including non-Direct) and an inconsistent canonical
/// merge both decide alone.
enum DecisionLookup {
    /// No fresh decision under the current router for this
    /// spelling or its canonical form.
    None,
    /// Only canonical-form matches, and they disagree (mixed
    /// Direct/Proxy/Blocked, or Direct sets that differ):
    /// which spelling's flow a reply belongs to is unknowable
    /// from the canonical form, so fail closed instead of
    /// taking whichever entry the cache order yields first.
    Inconsistent,
    Decided {
        /// Union of the exact spelling's Direct resolution
        /// sets (exact decisions can differ by sniff/source
        /// context for packets actually sent to that
        /// spelling), or the single agreed canonical Direct
        /// set. `None` when no Direct decision applies.
        direct: Option<Arc<[SocketAddr]>>,
        /// A Proxy decision applies to this spelling (exact),
        /// or every canonical match is Proxy.
        proxy: bool,
    },
}

const UDP_DECISION_CACHE_MAX: usize = 16;
/// Absolute cap on a cached decision's age, however hot the
/// flow: five resolve TTLs, then the next packet re-decides and
/// re-resolves. Bounds how stale a direct address (or a Block /
/// Proxy verdict under an unchanged router) can get.
const UDP_DECISION_CACHE_MAX_AGE: Duration = Duration::from_secs(300);
/// Blocked verdicts expire far sooner than Direct/Proxy ones: a
/// Block cached from a private-address resolution would
/// otherwise keep dropping a hot flow for the full 300s after
/// DNS moved the name back to public space (and a rule-Block
/// re-decision is cheap). Re-resolving a still-blocked name
/// every 30s under continuous traffic is the accepted cost.
const UDP_BLOCKED_DECISION_MAX_AGE: Duration = Duration::from_secs(30);

/// Reply-source allow-list for one association socket. Entries
/// expire after `UDP_REPLY_SOURCE_TTL` without traffic in either
/// direction (sends and accepted replies both refresh), matching
/// the 300s association idle timeouts handlers already use, and
/// each map is capped so a client spraying destinations cannot
/// grow it without bound (oldest evicted first).
#[derive(Default)]
struct ContactedReplies {
    /// Canonical source addresses direct replies may come from.
    direct: HashMap<SocketAddr, std::time::Instant>,
    /// Normalized targets forwarded through a proxy outbound,
    /// keyed by `contacted_target_key`; proxy replies must name
    /// one of these, or an IP on the port of a contacted domain
    /// (see `reply_source_allowed`).
    proxy: HashMap<String, std::time::Instant>,
    /// Ports of contacted proxy-routed domains, for accepting
    /// IP-form proxy replies (the exit resolved the name, so the
    /// reply IP is not knowable locally — only its port is).
    proxy_domain_ports: HashMap<u16, std::time::Instant>,
}

const UDP_REPLY_SOURCE_TTL: Duration = Duration::from_secs(300);
const UDP_REPLY_SOURCE_MAX: usize = 1024;
/// Cap on one domain's recorded resolution set.
const UDP_RESOLVED_SET_MAX: usize = 64;

/// Insert/refresh one contacted entry, pruning expired entries
/// and evicting the oldest when at capacity.
fn remember_contacted<K: Clone + Eq + std::hash::Hash>(
    map: &mut HashMap<K, std::time::Instant>,
    key: K,
    now: std::time::Instant,
) {
    if !map.contains_key(&key) && map.len() >= UDP_REPLY_SOURCE_MAX {
        map.retain(|_, at| now.saturating_duration_since(*at) < UDP_REPLY_SOURCE_TTL);
        while map.len() >= UDP_REPLY_SOURCE_MAX {
            let Some(oldest) = map
                .iter()
                .min_by_key(|(_, at)| *at)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            map.remove(&oldest);
        }
    }
    map.insert(key, now);
}

/// Key for a target in the contacted-proxy set: canonical IP
/// form, canonical domain host (`ProxyTarget` is not
/// `Hash`). audit32 L-1: the domain host goes through
/// `canonical_domain_host` — trailing dot stripped, Unicode
/// case folded — on both the remember side and the reply
/// side, so a proxy exit's domain-form source
/// (`example.com`, `ä…`) matches a destination contacted as
/// `example.com.` / `Ä…` instead of being dropped as
/// uncontacted. ASCII-only lowercasing missed both.
fn contacted_target_key(target: &ProxyTarget) -> String {
    match target {
        ProxyTarget::Ip(addr) => format!("ip:{}", canonicalize_socket_addr(*addr)),
        ProxyTarget::Domain(host, port) => {
            format!("domain:{}:{port}", crate::uot::canonical_domain_host(host))
        }
    }
}

/// Look up a cached prepared decision for exactly this routing
/// input. Router identity is part of the match so a hot-swapped
/// table is never served stale, and a dead proxy relay never
/// hits (the next packet re-associates).
fn cached_prepared(
    cache: &mut Vec<CachedDecision>,
    router: &Option<Arc<ServerRouter>>,
    target: &ProxyTarget,
    source: Option<SocketAddr>,
    sniffed: &SniffResult,
) -> Option<Prepared> {
    let index = cache.iter().position(|cached| {
        cached.target == *target
            && cached.source == source
            && cached.sniffed_protocol == sniffed.protocol
            && cached.sniffed_domain == sniffed.domain
            && cached.at.elapsed() < UDP_RESOLVE_CACHE_TTL
            && cached.created_at.elapsed()
                < if matches!(cached.prepared, Prepared::Blocked) {
                    UDP_BLOCKED_DECISION_MAX_AGE
                } else {
                    UDP_DECISION_CACHE_MAX_AGE
                }
            && match (&cached.router, router) {
                (None, None) => true,
                (Some(cached), Some(current)) => Arc::ptr_eq(cached, current),
                _ => false,
            }
            && !matches!(&cached.prepared, Prepared::Proxy(relay)
                if relay.dead.load(std::sync::atomic::Ordering::Relaxed))
    })?;
    // LRU: a hit refreshes recency (and idle expiry), so
    // eviction drops the coldest entry instead of the hottest
    // long-lived flow. `created_at` deliberately does not move:
    // the absolute-age cap above forces a re-decision even for
    // a flow that never goes idle.
    let mut hit = cache.remove(index);
    hit.at = std::time::Instant::now();
    let prepared = hit.prepared.clone();
    cache.push(hit);
    Some(prepared)
}

const UDP_RESOLVE_CACHE_TTL: Duration = Duration::from_secs(60);
const UDP_RESOLVE_CACHE_MAX: usize = 64;

const UDP_REPLY_QUEUE: usize = 128;

/// Insert a reply pump, pruning finished handles first so a
/// long-lived association that re-associates many times
/// (outbound restarts) does not accumulate dead JoinHandles.
fn insert_pump(
    pumps: &StdMutex<Vec<tokio::task::JoinHandle<()>>>,
    pump: tokio::task::JoinHandle<()>,
) {
    let mut pumps = pumps
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    pumps.retain(|pump| !pump.is_finished());
    pumps.push(pump);
}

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
            decision_cache: StdMutex::new(Vec::new()),
            contacted: StdMutex::new(ContactedReplies::default()),
            addr_fallback: StdMutex::new(HashMap::new()),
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
        // Never hold the proxies lock across association setup: one
        // slow/dead outbound must not stall every other upstream,
        // and the reply pump's eviction needs the same lock. A
        // dead relay is never handed out again.
        {
            let mut proxies = self.proxies.lock().await;
            match proxies.get(&upstream) {
                Some(relay) if !relay.dead.load(std::sync::atomic::Ordering::Relaxed) => {
                    return Ok(relay.clone());
                }
                Some(_) => {
                    proxies.remove(&upstream);
                }
                None => {}
            }
        }
        let relay = Arc::new(
            tokio::time::timeout(Duration::from_secs(10), UdpProxyRelay::connect(upstream))
                .await
                .with_context(|| format!("UDP associate via outbound {upstream} timed out"))??,
        );
        let mut proxies = self.proxies.lock().await;
        if let Some(existing) = proxies.get(&upstream)
            && !existing.dead.load(std::sync::atomic::Ordering::Relaxed)
        {
            // Lost the race: use the winner, drop ours (its
            // control connection closes with it).
            return Ok(existing.clone());
        }
        proxies.insert(upstream, relay.clone());
        drop(proxies);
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
                relay.dead.store(true, std::sync::atomic::Ordering::Relaxed);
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
        insert_pump(&self.pumps, pump);
        Ok(relay)
    }

    /// Resolve a direct target to the address to send to plus
    /// the full set replies may legitimately come from. For a
    /// domain that is every non-blocked resolved address
    /// (canonicalized, deduped, capped): anycast/CDN names may
    /// answer from a sibling address, and recording only the
    /// chosen one would drop those replies — while recording
    /// nothing (the old domain behaviour in several handlers)
    /// let anyone who learned the ephemeral port inject replies.
    async fn resolve_direct(
        &self,
        target: &ProxyTarget,
        router: Option<&Arc<ServerRouter>>,
    ) -> Result<(SocketAddr, Arc<[SocketAddr]>)> {
        let ProxyTarget::Domain(host, port) = target else {
            let addr = crate::protocol::resolve_target_addr(target).await?;
            let addr = canonicalize_socket_addr(addr);
            return Ok((addr, Arc::from([addr])));
        };
        let key = resolve_cache_key(host, *port);
        {
            let cache = self
                .resolve_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = cache.get(&key)
                && entry.at.elapsed() < UDP_RESOLVE_CACHE_TTL
                && resolve_cache_matches(entry, router)
            {
                return Ok((entry.addr, entry.allowed.clone()));
            }
        }
        // Resolve with a timeout and consider every address: the
        // first answer being private/unusable must not block a
        // name that also resolves publicly.
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host.as_str(), *port)),
        )
        .await
        .with_context(|| format!("resolve UDP target {host}:{port} timed out"))?
        .with_context(|| format!("resolve UDP target {host}:{port}"))?
        .collect();
        let mut allowed: Vec<SocketAddr> = Vec::new();
        for addr in addrs.iter().copied() {
            if router.is_some_and(|router| router.resolved_ip_blocked(addr)) {
                continue;
            }
            let addr = canonicalize_socket_addr(addr);
            if !allowed.contains(&addr) {
                allowed.push(addr);
                if allowed.len() >= UDP_RESOLVED_SET_MAX {
                    break;
                }
            }
        }
        let Some(&addr) = allowed.first() else {
            // Every address is private-blocked: hand the first
            // back uncached so the caller's block check drops the
            // packet (Ok(false)) instead of erroring the handler.
            // The allowed set stays empty: nothing was contacted,
            // so no reply source is authorized by this packet.
            let first = addrs
                .first()
                .copied()
                .with_context(|| format!("UDP target resolved to no addresses: {host}:{port}"))?;
            return Ok((first, Arc::from([])));
        };
        let allowed: Arc<[SocketAddr]> = Arc::from(allowed);
        let mut cache = self
            .resolve_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.len() >= UDP_RESOLVE_CACHE_MAX {
            cache.retain(|_, entry| entry.at.elapsed() < UDP_RESOLVE_CACHE_TTL);
        }
        // Replace unconditionally when there is room (or the key
        // already exists under a previous router): the fresh
        // entry carries the current router identity.
        if cache.len() < UDP_RESOLVE_CACHE_MAX || cache.contains_key(&key) {
            cache.insert(
                key,
                ResolveCacheEntry {
                    addr,
                    allowed: allowed.clone(),
                    at: std::time::Instant::now(),
                    router: router.map(Arc::downgrade),
                    private_block: router.is_some_and(|router| router.private_block()),
                },
            );
        }
        Ok((addr, allowed))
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
        self.send_routed_counted_with_contact_hook(session, target, payload, || {})
            .await
    }

    /// Like `send_routed_counted`, plus a contact hook for
    /// handlers that keep their own reply-source allow-list
    /// (Naive UOT associate destinations, audit31 L-5).
    /// `on_contact` runs at most once, at the same point the
    /// socket records the destination as contacted: after the
    /// routing decision and the billing gate pass, immediately
    /// before the packet is sent. It never runs for a blocked
    /// packet (`Ok(false)`), a quota refusal, or a
    /// resolve/relay failure — those reveal no ephemeral port
    /// and must not authorize a reply source — and because it
    /// runs before the send, a fast reply cannot race past the
    /// handler's allow-list. A send failure after the hook
    /// leaves the record in place, exactly like the socket's
    /// own contacted entry (see `send_prepared`).
    pub async fn send_routed_counted_with_contact_hook<F>(
        &self,
        session: &CoreSession,
        target: &ProxyTarget,
        payload: &[u8],
        on_contact: F,
    ) -> Result<bool>
    where
        F: FnOnce() + Send,
    {
        let router = session.server_router();
        let source = session.source();
        // Sniff first (when rules need it): the normalized
        // result keys the decision cache, so BT/DNS payload
        // rules no longer disable caching for the whole
        // association, while every packet is still inspected.
        let sniffed = match &router {
            Some(router) => router.sniff_udp_payload(target, payload),
            None => SniffResult::default(),
        };
        {
            // Clone the decision out and release the lock before
            // any await (std MutexGuard is not Send).
            let hit = {
                let mut cache = self
                    .decision_cache
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                cached_prepared(&mut cache, &router, target, source, &sniffed)
            };
            if let Some(prepared) = hit {
                return self
                    .send_prepared(session, target, payload, prepared, on_contact)
                    .await;
            }
        }
        let mut cacheable = true;
        let prepared = match &router {
            None => {
                let (addr, allowed) = self.resolve_direct(target, None).await?;
                Prepared::Direct { addr, allowed }
            }
            Some(router) => match router.decide_udp_sniffed(target, source, &sniffed) {
                Ok(UdpDecision::Direct) => {
                    let (addr, allowed) = self.resolve_direct(target, Some(router)).await?;
                    if allowed.is_empty() || router.resolved_ip_blocked(addr) {
                        tracing::debug!(
                            "routing rule blocks UDP {} (resolves to a private address)",
                            target_name(target)
                        );
                        Prepared::Blocked
                    } else {
                        Prepared::Direct { addr, allowed }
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
                    // Fail closed, exactly like the simple gate —
                    // but do not cache the failure: an outbound
                    // that comes up (or a geo set that loads) must
                    // not stay blocked for the cache TTL.
                    cacheable = false;
                    tracing::warn!(
                        "UDP routing decision failed for {}: {error:#}",
                        target_name(target)
                    );
                    Prepared::Blocked
                }
            },
        };
        // DNS-query decisions key on the queried name; caching
        // them only lets a stream of distinct lookups evict real
        // flow decisions from the 16-entry table.
        if cacheable && sniffed.protocol != Some("dns") {
            let mut cache = self
                .decision_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.retain(|cached| {
                cached.at.elapsed() < UDP_RESOLVE_CACHE_TTL
                    && cached.created_at.elapsed()
                        < if matches!(cached.prepared, Prepared::Blocked) {
                            UDP_BLOCKED_DECISION_MAX_AGE
                        } else {
                            UDP_DECISION_CACHE_MAX_AGE
                        }
                    && !(cached.target == *target
                        && cached.source == source
                        && cached.sniffed_protocol == sniffed.protocol
                        && cached.sniffed_domain == sniffed.domain
                        && match (&cached.router, &router) {
                            (None, None) => true,
                            (Some(cached), Some(current)) => Arc::ptr_eq(cached, current),
                            _ => false,
                        })
            });
            if cache.len() >= UDP_DECISION_CACHE_MAX {
                cache.remove(0);
            }
            cache.push(CachedDecision {
                router,
                target: target.clone(),
                source,
                sniffed_protocol: sniffed.protocol,
                sniffed_domain: sniffed.domain,
                prepared: prepared.clone(),
                at: std::time::Instant::now(),
                created_at: std::time::Instant::now(),
            });
        }
        self.send_prepared(session, target, payload, prepared, on_contact)
            .await
    }

    async fn send_prepared<F>(
        &self,
        session: &CoreSession,
        target: &ProxyTarget,
        payload: &[u8],
        prepared: Prepared,
        on_contact: F,
    ) -> Result<bool>
    where
        F: FnOnce() + Send,
    {
        if matches!(prepared, Prepared::Blocked) {
            return Ok(false);
        }
        // A connected direct socket sends to its connected peer
        // whatever address was prepared. If that peer is not the
        // prepared destination, sending would deliver to the
        // wrong target while billing/contacted-recording the
        // prepared one — refuse before billing instead. (No
        // current handler constructs a connected socket; this
        // keeps the branch from becoming a silent trap for one
        // that does.)
        if let Prepared::Direct { addr, .. } = &prepared
            && let Ok(peer) = self.direct.peer_addr()
            && canonicalize_socket_addr(peer) != canonicalize_socket_addr(*addr)
        {
            bail!(
                "connected UDP socket peer {peer} does not match prepared destination {addr} for {}",
                target_name(target)
            );
        }
        session.record_upload(payload.len()).await?;
        // RAII refund from here to a successful send: a handler
        // select (session cancelled, sibling finished) dropping
        // this future mid-send, or a send error, must not bill
        // a packet that was never sent — same semantics as the
        // relay write_counted guard.
        let mut refund_guard = UploadRefundGuard::new(session, payload.len());
        // Record the contacted destination after the billing
        // gate (a quota-refused or routing-blocked packet never
        // reveals our ephemeral port and must not authorize a
        // reply source) but before the send itself, so a reply
        // racing the send is not filtered out. A send failure
        // leaves the entry: the destination was client-requested
        // and earlier packets may already have revealed the port;
        // it expires with the rest of the allow-list.
        self.remember_contacted(target, &prepared);
        // Handler allow-lists record at this same point
        // (audit31 L-5); no lock is held here, so the hook may
        // take its own.
        on_contact();
        let sent = match &prepared {
            Prepared::Direct { addr, allowed } => {
                if self.direct.peer_addr().is_ok() {
                    // Connected socket (per-target handlers): the
                    // kernel filters replies to the connected peer.
                    self.direct
                        .send(payload)
                        .await
                        .map(|_| ())
                        .map_err(anyhow::Error::from)
                        .with_context(|| format!("send UDP payload to {}", target_name(target)))
                } else {
                    self.send_direct_fallback(target, payload, *addr, allowed)
                        .await
                }
            }
            Prepared::Proxy(relay) => relay.send(target, payload).await,
            Prepared::Blocked => unreachable!("blocked returned above"),
        };
        match sent {
            Ok(()) => {
                refund_guard.disarm();
                Ok(true)
            }
            // Guard drop refunds the charged packet.
            Err(error) => Err(error),
        }
    }

    /// Send to a direct target with multi-address fallback:
    /// start at the fallback state's candidate (rotated when
    /// the previous packet went unanswered), and on a send
    /// error try the remaining candidates before failing.
    /// Billing is the caller's single record; this only
    /// succeeds or fails as a whole, so a packet is billed
    /// exactly once however many candidates were tried.
    async fn send_direct_fallback(
        &self,
        target: &ProxyTarget,
        payload: &[u8],
        first: SocketAddr,
        allowed: &Arc<[SocketAddr]>,
    ) -> Result<()> {
        if allowed.len() <= 1 {
            return socket_protect::send_to_dual_stack(&self.direct, payload, first)
                .await
                .map(|_| ())
                .map_err(anyhow::Error::from)
                .with_context(|| format!("send UDP payload to {}", target_name(target)));
        }
        let key = contacted_target_key(target);
        let now = std::time::Instant::now();
        let start = {
            let mut states = self
                .addr_fallback
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if states.len() >= UDP_RESOLVE_CACHE_MAX && !states.contains_key(&key) {
                // Hard cap: evict the oldest entry (expired or
                // not) instead of retaining-then-inserting past
                // the bound, which grew without limit under a
                // spray of multi-address targets.
                if let Some(oldest) = states
                    .iter()
                    .min_by_key(|(_, state)| state.at)
                    .map(|(key, _)| key.clone())
                {
                    states.remove(&oldest);
                }
            }
            states
                .entry(key.clone())
                .or_insert_with(|| UdpAddrFallback::new(allowed.clone(), now))
                .pick(allowed, now)
        };
        let attempts = allowed.len().min(UDP_FALLBACK_MAX_ATTEMPTS);
        let mut last_error = None;
        for offset in 0..attempts {
            let index = (start + offset) % allowed.len();
            let addr = allowed[index];
            match socket_protect::send_to_dual_stack(&self.direct, payload, addr).await {
                Ok(_) => {
                    let mut states = self
                        .addr_fallback
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if let Some(state) = states.get_mut(&key) {
                        state.on_send_success(index, std::time::Instant::now());
                    }
                    return Ok(());
                }
                Err(error) => {
                    tracing::debug!(
                        "UDP send to {addr} for {} failed ({error}); trying next address",
                        target_name(target)
                    );
                    last_error = Some(error);
                }
            }
        }
        Err(anyhow::Error::from(
            last_error.expect("at least one candidate attempted"),
        ))
        .with_context(|| format!("send UDP payload to {}", target_name(target)))
    }

    /// Record a destination this socket is about to send to so
    /// its replies pass `reply_source_allowed`.
    fn remember_contacted(&self, target: &ProxyTarget, prepared: &Prepared) {
        let now = std::time::Instant::now();
        let mut contacted = self
            .contacted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match prepared {
            Prepared::Direct { allowed, .. } => {
                for addr in allowed.iter() {
                    remember_contacted(&mut contacted.direct, *addr, now);
                }
            }
            Prepared::Proxy(_) => {
                remember_contacted(&mut contacted.proxy, contacted_target_key(target), now);
                if let ProxyTarget::Domain(_, port) = target {
                    remember_contacted(&mut contacted.proxy_domain_ports, *port, now);
                }
            }
            Prepared::Blocked => {}
        }
    }

    /// Whether a reply source is one this socket contacted.
    /// Direct replies must come from an exact contacted address
    /// (IP + port; for domain targets, any address in the
    /// recorded resolution set). Proxy replies arrive over our
    /// own outbound association — already source-checked against
    /// the association bind in `UdpProxyRelay::recv` — and must
    /// name a contacted target exactly, except that an IP-form
    /// reply to a contacted domain is accepted on port match
    /// alone: the exit resolved the name, so the reply IP is
    /// not knowable here, and the association channel itself is
    /// the trust boundary for that case. Accepted replies
    /// refresh the entry, so a receive-only flow stays
    /// authorized while it is actually flowing and expires
    /// after `UDP_REPLY_SOURCE_TTL` of silence either way.
    fn reply_source_allowed(&self, source: &ProxyTarget, via_proxy: bool) -> bool {
        let now = std::time::Instant::now();
        let mut contacted = self
            .contacted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !via_proxy {
            let ProxyTarget::Ip(addr) = source else {
                return false;
            };
            let addr = canonicalize_socket_addr(*addr);
            let allowed = match contacted.direct.get_mut(&addr) {
                Some(at) if now.saturating_duration_since(*at) < UDP_REPLY_SOURCE_TTL => {
                    *at = now;
                    true
                }
                _ => false,
            };
            if allowed {
                // An answer from any candidate proves the
                // current pick works: stop rotating.
                drop(contacted);
                let mut states = self
                    .addr_fallback
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                for state in states.values_mut() {
                    if state.candidates.contains(&addr) {
                        state.on_reply();
                    }
                }
            }
            return allowed;
        }
        let key = contacted_target_key(source);
        if let Some(at) = contacted.proxy.get_mut(&key)
            && now.saturating_duration_since(*at) < UDP_REPLY_SOURCE_TTL
        {
            *at = now;
            return true;
        }
        if let ProxyTarget::Ip(addr) = source
            && let Some(at) = contacted.proxy_domain_ports.get_mut(&addr.port())
            && now.saturating_duration_since(*at) < UDP_REPLY_SOURCE_TTL
        {
            *at = now;
            return true;
        }
        false
    }

    /// Receive the next reply, direct or via a proxy relay, with
    /// its source target. Direct sources are IP targets; proxy
    /// sources keep whatever form the outbound returned.
    /// Replies from sources this socket never contacted are
    /// dropped here, before the handler can bill or forward
    /// them (see `reply_source_allowed`).
    pub async fn recv(&self) -> Result<(ProxyTarget, Vec<u8>)> {
        let (source, payload, _via_proxy) = self.recv_tagged().await?;
        Ok((source, payload))
    }

    /// Like `recv`, but also reports whether the reply arrived
    /// through a proxy relay (trusted: it came from our own
    /// outbound client) versus the direct socket (untrusted source
    /// address, for handlers that filter replies by destination).
    pub async fn recv_tagged(&self) -> Result<(ProxyTarget, Vec<u8>, bool)> {
        loop {
            let (source, payload, via_proxy) = self.recv_tagged_unfiltered().await?;
            if self.reply_source_allowed(&source, via_proxy) {
                return Ok((source, payload, via_proxy));
            }
            tracing::debug!(
                "dropping UDP reply from uncontacted source {}",
                target_name(&source)
            );
        }
    }

    async fn recv_tagged_unfiltered(&self) -> Result<(ProxyTarget, Vec<u8>, bool)> {
        let mut replies = self.replies.lock().await;
        // Unbiased: a biased direct-first select starved queued
        // proxy replies under sustained direct traffic. Dropping
        // the losing recv_datagram future loses nothing — it only
        // consumes a packet inside the poll that completes.
        tokio::select! {
            received = recv_datagram(&self.direct) => {
                let (buffer, read, source) = received.context("receive UDP response")?;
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
                        let (buffer, read, source) = recv_datagram(&self.direct)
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
        session: &CoreSession,
    ) -> Result<(ProxyTarget, Vec<u8>)> {
        loop {
            let (source, payload, via_proxy) = self.recv_tagged().await?;
            // audit33 L-1: validate cached decisions and
            // resolutions against the router incarnation
            // current at reply time (see
            // `source_matches_expected_tagged`).
            let router = session.server_router();
            if self.source_matches_expected_tagged(expected, &source, via_proxy, router.as_ref()) {
                return Ok((source, payload));
            }
            tracing::debug!(
                "dropping UDP reply from unexpected source {} (expected {})",
                target_name(&source),
                target_name(expected)
            );
        }
    }

    /// Whether a reply source is acceptable for a destination
    /// this socket sent to (see `recv_from_expected` for the
    /// rules). Multi-destination associations (Naive UOT) check
    /// the source against every destination they contacted
    /// instead of accepting unsolicited packets from anyone who
    /// learns the ephemeral port. `router` is the incarnation
    /// current at reply time: cached decisions/resolutions
    /// recorded under a previous router never authorize a
    /// reply (audit33 L-1).
    pub(crate) fn source_matches_expected(
        &self,
        expected: &ProxyTarget,
        source: &ProxyTarget,
        router: Option<&Arc<ServerRouter>>,
    ) -> bool {
        // Untagged legacy path: a cached proxy decision for this
        // target means IP-form replies may legitimately arrive
        // via the outbound. Callers that can use
        // `recv_tagged` + `source_matches_expected_tagged` get
        // strict direct-source filtering; this fallback cannot
        // distinguish an injected direct packet in that case.
        let via_proxy = matches!(
            (expected, source),
            (ProxyTarget::Domain(..), ProxyTarget::Ip(_))
        ) && self.has_cached_proxy_decision(expected, router);
        self.source_matches_expected_tagged(expected, source, via_proxy, router)
    }

    fn has_cached_proxy_decision(
        &self,
        expected: &ProxyTarget,
        router: Option<&Arc<ServerRouter>>,
    ) -> bool {
        // audit32 L-1: `expected` may be the canonical form
        // of the contacted destination while the decision was
        // recorded under the client's spelling (`example.com.`,
        // non-ASCII uppercase). An exact-spelling decision
        // decides alone — routing folds ASCII only, so two
        // spellings of one name can legitimately hold
        // different decisions — and the canonical-key match
        // is only the fallback when no exact decision is
        // cached. (The prepare-side lookup stays exact for
        // the same reason: sharing a decision across
        // spellings would bypass routing.)
        // audit33 L-1: the canonical fallback no longer takes
        // "any Proxy" — canonical matches that disagree fail
        // closed (`DecisionLookup::Inconsistent`), so one
        // spelling's Proxy verdict cannot turn another
        // spelling's direct reply into a port-only check.
        // Naive's snapshot now carries the exact spellings,
        // so the canonical path is only a fallback for
        // destinations checked in canonical form.
        matches!(
            self.lookup_cached_decision(expected, router),
            DecisionLookup::Decided { proxy: true, .. }
        )
    }

    /// Decision-cache verdict for a reply destination.
    /// Exact-spelling decisions (fresh, recorded under the
    /// current router incarnation) decide alone; canonical
    /// matches are consulted only when no exact decision
    /// exists, and only when they all agree. A decision
    /// recorded under a previous router incarnation counts
    /// as no decision: a hot swap — in particular one that
    /// just turned the private block on — must not be served
    /// the previous router's verdict or allowed set, exactly
    /// as `cached_prepared` and `resolve_cache_matches`
    /// already require on the send side.
    fn lookup_cached_decision(
        &self,
        expected: &ProxyTarget,
        router: Option<&Arc<ServerRouter>>,
    ) -> DecisionLookup {
        let cache = self
            .decision_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let fresh_and_current = |cached: &CachedDecision| {
            cached.at.elapsed() < UDP_RESOLVE_CACHE_TTL
                && match (&cached.router, router) {
                    (None, None) => true,
                    (Some(cached), Some(current)) => Arc::ptr_eq(cached, current),
                    _ => false,
                }
        };
        // Exact spelling: union the verdicts. Decisions for
        // one spelling can differ by sniff/source context for
        // packets actually sent to it (a DNS-sniffed packet
        // proxied, the next direct); either flow's reply is
        // legitimate, and cache order must not pick between
        // them.
        let mut exact_any = false;
        let mut exact_proxy = false;
        let mut exact_direct: Vec<SocketAddr> = Vec::new();
        for cached in cache
            .iter()
            .filter(|cached| cached.target == *expected && fresh_and_current(cached))
        {
            exact_any = true;
            match &cached.prepared {
                Prepared::Direct { allowed, .. } => {
                    for addr in allowed.iter() {
                        if !exact_direct.contains(addr) {
                            exact_direct.push(*addr);
                        }
                    }
                }
                Prepared::Proxy(_) => exact_proxy = true,
                Prepared::Blocked => {}
            }
        }
        if exact_any {
            return DecisionLookup::Decided {
                direct: if exact_direct.is_empty() {
                    None
                } else {
                    Some(Arc::from(exact_direct))
                },
                proxy: exact_proxy,
            };
        }
        // Canonical fallback: every fresh match under the
        // current router must agree on the verdict (and, for
        // Direct, on the resolution set). Disagreement means
        // spellings routing treats differently were merged by
        // the canonical key; fail closed rather than letting
        // cache order — or a later resolve-cache fallback —
        // authorize the reply under another spelling's
        // verdict.
        let expected_key = contacted_target_key(expected);
        let mut canonical_direct: Option<Arc<[SocketAddr]>> = None;
        let mut seen_direct = false;
        let mut seen_proxy = false;
        let mut seen_blocked = false;
        for cached in cache.iter().filter(|cached| {
            contacted_target_key(&cached.target) == expected_key && fresh_and_current(cached)
        }) {
            match &cached.prepared {
                Prepared::Direct { allowed, .. } => {
                    seen_direct = true;
                    match &canonical_direct {
                        None => canonical_direct = Some(allowed.clone()),
                        Some(previous) if **previous != **allowed => {
                            return DecisionLookup::Inconsistent;
                        }
                        Some(_) => {}
                    }
                }
                Prepared::Proxy(_) => seen_proxy = true,
                Prepared::Blocked => seen_blocked = true,
            }
        }
        let categories = seen_direct as u8 + seen_proxy as u8 + seen_blocked as u8;
        match categories {
            0 => DecisionLookup::None,
            1 => DecisionLookup::Decided {
                direct: canonical_direct,
                proxy: seen_proxy,
            },
            _ => DecisionLookup::Inconsistent,
        }
    }

    /// Tagged variant: `via_proxy` replies came through our own
    /// outbound association (trusted, source form is whatever the
    /// exit returned); direct replies to a domain target must
    /// come from the exact address we resolved and sent to —
    /// with no fresh resolution on record they are dropped, not
    /// waved through.
    pub(crate) fn source_matches_expected_tagged(
        &self,
        expected: &ProxyTarget,
        source: &ProxyTarget,
        via_proxy: bool,
        router: Option<&Arc<ServerRouter>>,
    ) -> bool {
        match (expected, source) {
            (ProxyTarget::Ip(want), ProxyTarget::Ip(got)) => {
                canonicalize_socket_addr(*want) == canonicalize_socket_addr(*got)
            }
            (ProxyTarget::Ip(_), ProxyTarget::Domain(..)) => false,
            (ProxyTarget::Domain(host, port), ProxyTarget::Ip(got)) => {
                if via_proxy {
                    // The exit resolved the name; only the port
                    // is checkable locally (the association
                    // channel is the trust boundary — see
                    // `reply_source_allowed`).
                    return got.port() == *port;
                }
                // Direct: the source must be in the recorded
                // resolution set for this domain, not merely
                // any IP that shows up while a domain flow is
                // active.
                let resolved = match self.lookup_cached_decision(expected, router) {
                    DecisionLookup::Decided { direct, .. } => direct,
                    // audit33 L-1: an inconsistent canonical
                    // merge decides alone (fail closed); it
                    // must not fall through to the resolve
                    // cache and borrow another spelling's
                    // resolution set.
                    DecisionLookup::Inconsistent => None,
                    // No decision on record: the resolve cache
                    // may still authorize, but only the entry
                    // recorded under the current router
                    // incarnation and private-block state —
                    // the same identity check `resolve_direct`
                    // applies before serving the set on the
                    // send side. The old fallback skipped it,
                    // so a pre-swap entry (possibly holding
                    // private siblings) kept authorizing
                    // replies after the block turned on.
                    DecisionLookup::None => self
                        .resolve_cache
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .get(&resolve_cache_key(host, *port))
                        .filter(|entry| {
                            entry.at.elapsed() < UDP_RESOLVE_CACHE_TTL
                                && resolve_cache_matches(entry, router)
                        })
                        .map(|entry| entry.allowed.clone()),
                };
                match resolved {
                    Some(allowed) => allowed
                        .iter()
                        .any(|addr| *addr == canonicalize_socket_addr(*got)),
                    None => false,
                }
            }
            (ProxyTarget::Domain(..), ProxyTarget::Domain(..)) => {
                contacted_target_key(source) == contacted_target_key(expected)
            }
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
/// on in the RsNode table builder).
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
///
/// Deliberately NOT the same predicate as
/// `crate::routing::is_private_ip`, and the difference is
/// load-bearing, not drift: `is_private_ip` implements the
/// sing-box `ip_is_private` route-rule semantics (RFC1918 +
/// loopback + link-local + ULA) that operator rules match on,
/// while this block is an SSRF guard and is wider — CGNAT
/// (100.64/10), benchmarking (198.18/15), IETF special-purpose
/// (192.0.0/24), 0.0.0.0/8, multicast and broadcast are blocked
/// as destinations even though `ip_is_private` rules do not
/// match them. Narrowing the block to `is_private_ip` would
/// reopen those destinations; widening `is_private_ip` would
/// silently change what operator `ip_is_private` rules match.
/// The documentation TEST-NET ranges (192.0.2/24,
/// 198.51.100/24, 203.0.113/24) are in `PRIVATE_BLOCK_CIDRS`
/// (audit12): not routable, but a destination guard should
/// not depend on that staying true everywhere.
/// `private_block_and_is_private_ip_semantics_differ_on_purpose`
/// in the tests pins this split.
pub fn private_block_rule() -> RouteRule {
    let mut rule = RouteRule::new(RouteDecision::Block);
    // Flag, not just CIDRs: the flag also judges IPv4 embedded
    // in NAT64/6to4/Teredo translation prefixes, which no CIDR
    // on the outer address can express.
    rule.ip_is_private_blocked = true;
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
                outbounds
                    .keys()
                    .any(|candidate| candidate.eq_ignore_ascii_case(tag)),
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
