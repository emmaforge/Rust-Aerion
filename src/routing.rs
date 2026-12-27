use crate::protocol::ProxyTarget;
use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, RwLock};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteDecision {
    Proxy(String),
    Direct,
    Block,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteNetwork {
    Tcp,
    Udp,
    Dns,
}

#[derive(Clone, Debug)]
pub struct RouteTable {
    pub rules: Vec<RouteRule>,
    pub default: RouteDecision,
    pub geoip_sets: BTreeMap<String, Vec<IpCidr>>,
    pub geosite_sets: BTreeMap<String, Vec<DomainMatcher>>,
}

#[derive(Clone, Debug)]
pub struct SharedRouteTable {
    inner: Arc<RwLock<RouteTable>>,
}

/// Per-connection metadata beyond the destination itself: the client
/// source address and whatever protocol sniffing recovered from the
/// first payload bytes. Server-side routing uses this; client-side
/// route tables simply pass the default (empty) context.
#[derive(Clone, Debug, Default)]
pub struct RouteContext {
    pub source: Option<SocketAddr>,
    pub sniffed_protocol: Option<String>,
    pub sniffed_domain: Option<String>,
}

/// A compiled domain set (e.g. from a binary .srs rule-set) that can
/// answer membership without materialising every domain as a matcher.
pub trait DomainSetMatcher: Send + Sync + Debug {
    fn matches_domain(&self, domain: &str) -> bool;
}

/// A compiled IP range set (e.g. from a binary .srs rule-set).
pub trait IpSetMatcher: Send + Sync + Debug {
    fn matches_ip(&self, ip: IpAddr) -> bool;
}

/// One headless rule from a rule-set: matching conditions only, no
/// action. A rule-set matches when any of its headless rules matches
/// (logical rules combine their children with AND/OR).
#[derive(Clone, Debug)]
pub enum HeadlessRule {
    Default(Box<HeadlessDefaultRule>),
    Logical {
        or_mode: bool,
        rules: Vec<HeadlessRule>,
        invert: bool,
    },
}

#[derive(Clone, Debug, Default)]
pub struct HeadlessDefaultRule {
    pub networks: Vec<RouteNetwork>,
    pub domains: Vec<DomainMatcher>,
    pub domain_sets: Vec<Arc<dyn DomainSetMatcher>>,
    pub ip_cidrs: Vec<IpCidr>,
    pub ip_sets: Vec<Arc<dyn IpSetMatcher>>,
    pub source_ip_cidrs: Vec<IpCidr>,
    pub source_ip_sets: Vec<Arc<dyn IpSetMatcher>>,
    pub ports: Vec<PortRange>,
    pub source_ports: Vec<PortRange>,
    pub invert: bool,
}

/// Everything a headless rule can match against, derived from the
/// destination, network and connection context.
pub struct MatchInput<'a> {
    pub domain: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub source: Option<SocketAddr>,
    pub port: u16,
    pub network: RouteNetwork,
}

impl HeadlessRule {
    pub fn matches(&self, input: &MatchInput<'_>) -> bool {
        self.matches_inner(input, false)
    }

    /// Like `matches`, for callers that already normalized
    /// `input.domain` (the route-table decision path normalizes
    /// once per packet; re-normalizing per headless rule was a
    /// repeated scan of the same string).
    pub(crate) fn matches_normalized_domain(&self, input: &MatchInput<'_>) -> bool {
        self.matches_inner(input, true)
    }

    fn matches_inner(&self, input: &MatchInput<'_>, domain_normalized: bool) -> bool {
        match self {
            Self::Default(rule) => rule.matches_inner(input, domain_normalized),
            Self::Logical {
                or_mode,
                rules,
                invert,
            } => {
                let matched = if *or_mode {
                    rules
                        .iter()
                        .any(|rule| rule.matches_inner(input, domain_normalized))
                } else {
                    rules
                        .iter()
                        .all(|rule| rule.matches_inner(input, domain_normalized))
                };
                matched != *invert
            }
        }
    }
}

impl HeadlessRule {
    fn uses_domain(&self) -> bool {
        match self {
            Self::Default(rule) => !rule.domains.is_empty() || !rule.domain_sets.is_empty(),
            Self::Logical { rules, .. } => rules.iter().any(Self::uses_domain),
        }
    }
}

impl HeadlessDefaultRule {
    pub fn matches(&self, input: &MatchInput<'_>) -> bool {
        self.matches_inner(input, false)
    }

    fn matches_inner(&self, input: &MatchInput<'_>, domain_normalized: bool) -> bool {
        let matched = self.matches_conditions(input, domain_normalized);
        matched != self.invert
    }

    fn matches_conditions(&self, input: &MatchInput<'_>, domain_normalized: bool) -> bool {
        if !self.networks.is_empty() && !self.networks.contains(&input.network) {
            return false;
        }
        if !self.ports.is_empty() && !self.ports.iter().any(|r| r.contains(input.port)) {
            return false;
        }
        if !self.source_ports.is_empty() {
            let Some(source) = input.source else {
                return false;
            };
            if !self.source_ports.iter().any(|r| r.contains(source.port())) {
                return false;
            }
        }
        if !self.domains.is_empty() || !self.domain_sets.is_empty() {
            let Some(domain) = input.domain else {
                return false;
            };
            let domain = if domain_normalized {
                Cow::Borrowed(domain)
            } else {
                normalize_domain_cow(domain)
            };
            if !self.domains.iter().any(|m| m.matches(&domain))
                && !self.domain_sets.iter().any(|s| s.matches_domain(&domain))
            {
                return false;
            }
        }
        if !self.ip_cidrs.is_empty() || !self.ip_sets.is_empty() {
            let Some(ip) = input.ip else {
                return false;
            };
            if !self.ip_cidrs.iter().any(|c| c.contains(ip))
                && !self.ip_sets.iter().any(|s| s.matches_ip(ip))
            {
                return false;
            }
        }
        if !self.source_ip_cidrs.is_empty() || !self.source_ip_sets.is_empty() {
            let Some(source) = input.source else {
                return false;
            };
            let ip = source.ip();
            if !self.source_ip_cidrs.iter().any(|c| c.contains(ip))
                && !self.source_ip_sets.iter().any(|s| s.matches_ip(ip))
            {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug)]
pub struct RouteRule {
    pub action: RouteDecision,
    pub networks: Vec<RouteNetwork>,
    pub domains: Vec<DomainMatcher>,
    pub ip_cidrs: Vec<IpCidr>,
    pub geoip_sets: Vec<String>,
    pub geosite_sets: Vec<String>,
    pub ip_is_private: bool,
    pub ports: Vec<PortRange>,
    /// Source (client) address conditions; empty means any source.
    pub source_cidrs: Vec<IpCidr>,
    pub source_ports: Vec<PortRange>,
    /// Sniffed application protocols ("tls", "http", "bittorrent",
    /// ...); empty means any protocol. A rule with protocols only
    /// matches when sniffing identified one of them.
    pub protocols: Vec<String>,
    /// Compiled rule-sets referenced by this rule. When non-empty,
    /// at least one referenced set must match (sing-box semantics:
    /// multiple rule_set tags are ORed), on top of the rule's own
    /// conditions.
    pub rule_sets: Vec<Arc<Vec<HeadlessRule>>>,
    /// Negate the whole rule (sing-box `invert`).
    pub invert: bool,
}

#[derive(Clone, Debug)]
pub enum DomainMatcher {
    Exact(String),
    Suffix(String),
    Keyword(String),
    Dotless(String),
    /// Boxed: a compiled `Regex` is far larger than the 24-byte
    /// `String` variants, and geosite sets hold thousands of
    /// matchers of which almost none are regexes — unboxed, every
    /// matcher in the vec paid the regex size (data-oriented
    /// design: size the common case, indirect the rare one).
    Regex(Box<Regex>),
}

/// A CIDR prefix in 18 bytes instead of the 32 an
/// `(IpAddr, u8)` pair pads to: geoip sets hold tens of
/// thousands of these and scan them linearly, so the smaller
/// stride is also a cache-locality win. IPv4 networks live in
/// the first 4 bytes with `v6 == false`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpCidr {
    addr: [u8; 16],
    prefix: u8,
    v6: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortRange {
    start: u16,
    end: u16,
}

impl Default for RouteTable {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            default: RouteDecision::Direct,
            geoip_sets: BTreeMap::new(),
            geosite_sets: BTreeMap::new(),
        }
    }
}

impl RouteTable {
    pub fn decide(&self, target: &ProxyTarget, network: RouteNetwork) -> RouteDecision {
        self.try_decide(target, network)
            .expect("route table decision failed")
    }

    pub fn try_decide(&self, target: &ProxyTarget, network: RouteNetwork) -> Result<RouteDecision> {
        self.try_decide_with_context(target, network, &RouteContext::default())
    }

    pub fn try_decide_with_context(
        &self,
        target: &ProxyTarget,
        network: RouteNetwork,
        context: &RouteContext,
    ) -> Result<RouteDecision> {
        let needs_domain = self.rules.iter().any(|rule| rule.uses_domain());
        self.try_decide_with_flags(target, network, context, needs_domain)
    }

    /// Decision with the table's `uses_domain` scan precomputed
    /// by the caller (the server router caches it at build time;
    /// rescanning every rule — including recursing into rule-sets
    /// — per UDP packet was pure overhead).
    pub(crate) fn try_decide_with_flags(
        &self,
        target: &ProxyTarget,
        network: RouteNetwork,
        context: &RouteContext,
        needs_domain: bool,
    ) -> Result<RouteDecision> {
        // Normalize the effective domain once per decision, not
        // once per rule evaluated (this runs per UDP packet).
        // Cow: already-normalized domains (the common case, and
        // sniffed domains are lowercased at the source) borrow.
        let effective_domain: Option<Cow<'_, str>> = if needs_domain {
            match target {
                ProxyTarget::Domain(host, _) => Some(normalize_domain_cow(host)),
                ProxyTarget::Ip(_) => context.sniffed_domain.as_deref().map(normalize_domain_cow),
            }
        } else {
            None
        };
        self.rules
            .iter()
            .find_map(|rule| {
                match rule.try_matches_with_context(
                    self,
                    target,
                    network,
                    context,
                    effective_domain.as_deref(),
                ) {
                    Ok(true) => Some(Ok(rule.action.clone())),
                    Ok(false) => None,
                    Err(error) => Some(Err(error)),
                }
            })
            .unwrap_or_else(|| Ok(self.default.clone()))
    }

    /// Whether deciding for this target needs the first payload bytes
    /// sniffed: some rule matches on sniffed protocol, or matches on
    /// domain while the destination is a bare IP (the domain can then
    /// only come from TLS SNI / HTTP Host).
    pub fn needs_sniff(&self, target: &ProxyTarget) -> bool {
        self.rules.iter().any(|rule| {
            !rule.protocols.is_empty()
                || (matches!(target, ProxyTarget::Ip(_)) && rule.uses_domain())
        })
    }

    pub fn add_geoip_set(&mut self, name: impl AsRef<str>, cidrs: Vec<IpCidr>) {
        self.geoip_sets.insert(route_set_name(name.as_ref()), cidrs);
    }

    pub fn add_geosite_set(&mut self, name: impl AsRef<str>, domains: Vec<DomainMatcher>) {
        self.geosite_sets
            .insert(route_set_name(name.as_ref()), domains);
    }

    pub fn add_geoip_lines<I, S>(&mut self, name: impl AsRef<str>, lines: I) -> Result<()>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut cidrs = Vec::new();
        for line in lines {
            if let Some(line) = route_set_line(line.as_ref()) {
                cidrs.push(IpCidr::parse(line)?);
            }
        }
        self.add_geoip_set(name, cidrs);
        Ok(())
    }

    pub fn add_geosite_lines<I, S>(&mut self, name: impl AsRef<str>, lines: I) -> Result<()>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut domains = Vec::new();
        for line in lines {
            if let Some(line) = route_set_line(line.as_ref()) {
                if let Some(matcher) = DomainMatcher::from_prefixed(line)? {
                    domains.push(matcher);
                }
            }
        }
        self.add_geosite_set(name, domains);
        Ok(())
    }

    pub fn load_geoip_set_file(
        &mut self,
        name: impl AsRef<str>,
        path: impl AsRef<Path>,
    ) -> Result<()> {
        // Capped regular-file read (geo lists are operator
        // files; 64 MiB is far above real geoip/geosite text).
        let text =
            crate::io_util::read_regular_file_to_string_capped(path.as_ref(), 64 * 1024 * 1024)
                .with_context(|| format!("read geoip route set {}", path.as_ref().display()))?;
        self.add_geoip_lines(name, text.lines())
    }

    pub fn load_geosite_set_file(
        &mut self,
        name: impl AsRef<str>,
        path: impl AsRef<Path>,
    ) -> Result<()> {
        let text =
            crate::io_util::read_regular_file_to_string_capped(path.as_ref(), 64 * 1024 * 1024)
                .with_context(|| format!("read geosite route set {}", path.as_ref().display()))?;
        self.add_geosite_lines(name, text.lines())
    }
}

impl SharedRouteTable {
    pub fn new(routes: RouteTable) -> Self {
        Self {
            inner: Arc::new(RwLock::new(routes)),
        }
    }

    pub fn replace(&self, routes: RouteTable) {
        *self.inner.write().expect("route table lock poisoned") = routes;
    }

    pub fn snapshot(&self) -> RouteTable {
        self.inner
            .read()
            .expect("route table lock poisoned")
            .clone()
    }

    pub fn decide(&self, target: &ProxyTarget, network: RouteNetwork) -> RouteDecision {
        self.try_decide(target, network)
            .expect("route table decision failed")
    }

    pub fn try_decide(&self, target: &ProxyTarget, network: RouteNetwork) -> Result<RouteDecision> {
        self.inner
            .read()
            .expect("route table lock poisoned")
            .try_decide(target, network)
    }

    pub fn try_decide_with_context(
        &self,
        target: &ProxyTarget,
        network: RouteNetwork,
        context: &RouteContext,
    ) -> Result<RouteDecision> {
        self.inner
            .read()
            .expect("route table lock poisoned")
            .try_decide_with_context(target, network, context)
    }
}

impl RouteRule {
    pub fn new(action: RouteDecision) -> Self {
        Self {
            action,
            networks: Vec::new(),
            domains: Vec::new(),
            ip_cidrs: Vec::new(),
            geoip_sets: Vec::new(),
            geosite_sets: Vec::new(),
            ip_is_private: false,
            ports: Vec::new(),
            source_cidrs: Vec::new(),
            source_ports: Vec::new(),
            protocols: Vec::new(),
            rule_sets: Vec::new(),
            invert: false,
        }
    }

    pub fn matches(&self, target: &ProxyTarget, network: RouteNetwork) -> bool {
        self.try_matches(&RouteTable::default(), target, network)
            .expect("route rule match failed")
    }

    /// Whether any condition of this rule reads the effective
    /// domain (directly, via geosite, or via a rule-set).
    pub(crate) fn uses_domain(&self) -> bool {
        !self.domains.is_empty()
            || !self.geosite_sets.is_empty()
            || self
                .rule_sets
                .iter()
                .any(|set| set.iter().any(HeadlessRule::uses_domain))
    }

    fn try_matches(
        &self,
        table: &RouteTable,
        target: &ProxyTarget,
        network: RouteNetwork,
    ) -> Result<bool> {
        let effective_domain = match target {
            ProxyTarget::Domain(host, _) => Some(normalize_domain_cow(host)),
            ProxyTarget::Ip(_) => None,
        };
        self.try_matches_with_context(
            table,
            target,
            network,
            &RouteContext::default(),
            effective_domain.as_deref(),
        )
    }

    fn try_matches_with_context(
        &self,
        table: &RouteTable,
        target: &ProxyTarget,
        network: RouteNetwork,
        context: &RouteContext,
        effective_domain: Option<&str>,
    ) -> Result<bool> {
        let matched = self.matches_conditions(table, target, network, context, effective_domain)?;
        Ok(matched != self.invert)
    }

    fn matches_conditions(
        &self,
        table: &RouteTable,
        target: &ProxyTarget,
        network: RouteNetwork,
        context: &RouteContext,
        effective_domain: Option<&str>,
    ) -> Result<bool> {
        if !self.networks.is_empty() && !self.networks.contains(&network) {
            return Ok(false);
        }

        if !self.ports.is_empty()
            && !self
                .ports
                .iter()
                .any(|range| range.contains(target_port(target)))
        {
            return Ok(false);
        }

        if !self.protocols.is_empty() {
            let Some(protocol) = context.sniffed_protocol.as_deref() else {
                return Ok(false);
            };
            if !self
                .protocols
                .iter()
                .any(|expected| expected.eq_ignore_ascii_case(protocol))
            {
                return Ok(false);
            }
        }

        if !self.source_cidrs.is_empty() {
            let Some(source) = context.source else {
                return Ok(false);
            };
            if !self
                .source_cidrs
                .iter()
                .any(|cidr| cidr.contains(source.ip()))
            {
                return Ok(false);
            }
        }

        if !self.source_ports.is_empty() {
            let Some(source) = context.source else {
                return Ok(false);
            };
            if !self
                .source_ports
                .iter()
                .any(|range| range.contains(source.port()))
            {
                return Ok(false);
            }
        }

        // Effective domain (destination, or sniffed SNI/Host for a
        // bare IP) is normalized once by the caller.
        if !self.domains.is_empty() || !self.geosite_sets.is_empty() {
            let Some(host) = effective_domain else {
                return Ok(false);
            };
            let mut matched = self.domains.iter().any(|matcher| matcher.matches(host));
            for name in &self.geosite_sets {
                let domains = table
                    .geosite_sets
                    .get(name)
                    .with_context(|| format!("route geosite set {name} is missing"))?;
                matched |= domains.iter().any(|matcher| matcher.matches(host));
            }
            if !matched {
                return Ok(false);
            }
        }

        if self.ip_is_private || !self.ip_cidrs.is_empty() || !self.geoip_sets.is_empty() {
            let ProxyTarget::Ip(addr) = target else {
                return Ok(false);
            };
            let ip = addr.ip();
            if self.ip_is_private && !is_private_ip(ip) {
                return Ok(false);
            }
            if !self.ip_cidrs.is_empty() && !self.ip_cidrs.iter().any(|cidr| cidr.contains(ip)) {
                return Ok(false);
            }
            if !self.geoip_sets.is_empty() {
                let mut matched = false;
                for name in &self.geoip_sets {
                    let cidrs = table
                        .geoip_sets
                        .get(name)
                        .with_context(|| format!("route geoip set {name} is missing"))?;
                    matched |= cidrs.iter().any(|cidr| cidr.contains(ip));
                }
                if !matched {
                    return Ok(false);
                }
            }
        }

        if !self.rule_sets.is_empty() {
            let input = MatchInput {
                domain: effective_domain,
                ip: match target {
                    ProxyTarget::Ip(addr) => Some(addr.ip()),
                    ProxyTarget::Domain(_, _) => None,
                },
                source: context.source,
                port: target_port(target),
                network,
            };
            let matched = self.rule_sets.iter().any(|set| {
                set.iter()
                    .any(|rule| rule.matches_normalized_domain(&input))
            });
            if !matched {
                return Ok(false);
            }
        }

        Ok(true)
    }

    pub fn add_geoip_set(&mut self, name: impl AsRef<str>) {
        self.geoip_sets.push(route_set_name(name.as_ref()));
    }

    pub fn add_geosite_set(&mut self, name: impl AsRef<str>) {
        self.geosite_sets.push(route_set_name(name.as_ref()));
    }
}

impl RouteDecision {
    pub fn from_outbound(value: &str) -> Result<Self> {
        let value = value.trim();
        ensure!(!value.is_empty(), "route outbound is empty");
        if value.eq_ignore_ascii_case("direct") {
            return Ok(Self::Direct);
        }
        if matches_ignore_ascii_case(value, &["reject", "block"]) {
            return Ok(Self::Block);
        }
        Ok(Self::Proxy(value.to_string()))
    }
}

impl RouteNetwork {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "dns" => Ok(Self::Dns),
            other => bail!("unsupported route network {other}"),
        }
    }
}

impl DomainMatcher {
    pub fn exact(domain: &str) -> Self {
        Self::Exact(normalize_domain(domain))
    }

    pub fn suffix(domain: &str) -> Self {
        Self::Suffix(normalize_domain(domain))
    }

    pub fn keyword(keyword: &str) -> Self {
        Self::Keyword(keyword.trim().to_ascii_lowercase())
    }

    pub fn dotless(keyword: &str) -> Self {
        Self::Dotless(keyword.trim().to_ascii_lowercase())
    }

    pub fn regex(pattern: &str) -> Result<Self> {
        // The regex crate is linear-time (no ReDoS), but an unbounded
        // pattern from panel config still costs compile time/memory.
        ensure!(
            pattern.len() <= 1024,
            "route domain regex is too long ({} bytes)",
            pattern.len()
        );
        Ok(Self::Regex(Box::new(Regex::new(pattern)?)))
    }

    pub fn wildcard(pattern: &str) -> Result<Self> {
        let pattern = normalize_domain(pattern);
        ensure!(!pattern.is_empty(), "empty route domain wildcard");
        let mut regex = String::from("^");
        for ch in pattern.chars() {
            match ch {
                '*' => regex.push_str(".*"),
                '?' => regex.push('.'),
                _ => regex.push_str(&regex::escape(&ch.to_string())),
            }
        }
        regex.push('$');
        Self::regex(&regex)
    }

    pub fn clash_wildcard(pattern: &str) -> Result<Self> {
        let pattern = normalize_domain(pattern);
        ensure!(!pattern.is_empty(), "empty clash domain wildcard");
        if let Some(domain) = pattern.strip_prefix("+.") {
            ensure!(!domain.is_empty(), "empty clash + domain wildcard");
            return Ok(Self::suffix(domain));
        }
        if let Some(domain) = pattern.strip_prefix('.') {
            ensure!(!domain.is_empty(), "empty clash . domain wildcard");
            return Self::regex(&format!(r"^.+\.{}$", regex::escape(domain)));
        }
        if pattern.contains('*') {
            let mut regex = String::from("^");
            for ch in pattern.chars() {
                match ch {
                    '*' => regex.push_str("[^.]+"),
                    _ => regex.push_str(&regex::escape(&ch.to_string())),
                }
            }
            regex.push('$');
            return Self::regex(&regex);
        }
        Ok(Self::exact(&pattern))
    }

    pub fn from_prefixed(value: &str) -> Result<Option<Self>> {
        let value = value.trim();
        if value.is_empty() {
            return Ok(None);
        }
        if let Some(pattern) = value
            .strip_prefix("regexp:")
            .or_else(|| value.strip_prefix("regex:"))
        {
            return Self::regex(pattern).map(Some);
        }
        if let Some(domain) = value
            .strip_prefix("full:")
            .or_else(|| value.strip_prefix("domain_full:"))
        {
            return Ok(Some(Self::exact(domain)));
        }
        if let Some(domain) = value
            .strip_prefix("domain:")
            .or_else(|| value.strip_prefix("suffix:"))
        {
            return Ok(Some(Self::suffix(domain)));
        }
        if let Some(keyword) = value.strip_prefix("keyword:") {
            return Ok(Some(Self::keyword(keyword)));
        }
        if let Some(keyword) = value.strip_prefix("dotless:") {
            return Ok(Some(Self::dotless(keyword)));
        }
        if let Some(domain) = value.strip_prefix("*.") {
            return Ok(Some(Self::suffix(domain)));
        }
        if Self::geosite_name(value).is_some() {
            bail!("geosite route rules require rule-set data");
        }
        if value
            .get(..4)
            .map(|prefix| prefix.eq_ignore_ascii_case("ext:"))
            .unwrap_or(false)
        {
            bail!("external domain route rules require rule-set data");
        }
        Ok(Some(Self::exact(value)))
    }

    pub fn xray(value: &str) -> Result<Option<Self>> {
        let value = value.trim();
        if value.is_empty() {
            return Ok(None);
        }
        if let Some(name) = Self::geosite_name(value) {
            bail!("xray geosite {name} must be represented as a route set");
        }
        if let Some(matcher) = Self::from_prefixed(value)? {
            let prefixed = matches!(
                value.split_once(':').map(|(prefix, _)| prefix.to_ascii_lowercase()),
                Some(prefix)
                    if matches!(
                        prefix.as_str(),
                        "regexp"
                            | "regex"
                            | "full"
                            | "domain_full"
                            | "domain"
                            | "suffix"
                            | "keyword"
                            | "dotless"
                    )
            );
            if prefixed || value.strip_prefix("*.").is_some() {
                return Ok(Some(matcher));
            }
        }
        Ok(Some(Self::keyword(value)))
    }

    pub fn geosite_name(value: &str) -> Option<String> {
        let value = value.trim();
        value
            .get(..8)
            .filter(|prefix| prefix.eq_ignore_ascii_case("geosite:"))
            .map(|_| route_set_name(&value[8..]))
    }

    pub fn matches(&self, domain: &str) -> bool {
        match self {
            Self::Exact(expected) => domain == expected,
            Self::Suffix(suffix) => domain
                .strip_suffix(suffix.as_str())
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.')),
            Self::Keyword(keyword) => domain.contains(keyword),
            Self::Dotless(keyword) => !domain.contains('.') && domain.contains(keyword),
            Self::Regex(regex) => regex.is_match(domain),
        }
    }
}

impl IpCidr {
    pub fn parse(value: &str) -> Result<Self> {
        let value = value.trim();
        ensure!(!value.is_empty(), "empty route CIDR");
        if value.eq_ignore_ascii_case("geoip:private") {
            bail!("geoip:private must be represented as ip_is_private");
        }
        if Self::geoip_name(value).is_some() {
            bail!("geoip route rules require geoip data");
        }
        let (network, prefix) = match value.split_once('/') {
            Some((network, prefix)) => (network.parse::<IpAddr>()?, prefix.parse::<u8>()?),
            None => {
                let network = value.parse::<IpAddr>()?;
                let prefix = match network {
                    IpAddr::V4(_) => 32,
                    IpAddr::V6(_) => 128,
                };
                (network, prefix)
            }
        };
        match network {
            IpAddr::V4(_) => ensure!(prefix <= 32, "invalid IPv4 prefix length {prefix}"),
            IpAddr::V6(_) => ensure!(prefix <= 128, "invalid IPv6 prefix length {prefix}"),
        }
        let mut addr = [0u8; 16];
        let v6 = match network {
            IpAddr::V4(v4) => {
                addr[..4].copy_from_slice(&v4.octets());
                false
            }
            IpAddr::V6(v6) => {
                addr = v6.octets();
                true
            }
        };
        Ok(Self { addr, prefix, v6 })
    }

    pub fn network(&self) -> IpAddr {
        if self.v6 {
            IpAddr::V6(std::net::Ipv6Addr::from(self.addr))
        } else {
            IpAddr::V4(std::net::Ipv4Addr::new(
                self.addr[0],
                self.addr[1],
                self.addr[2],
                self.addr[3],
            ))
        }
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        // Canonicalise IPv4-mapped IPv6 on both sides so a mapped
        // loopback/private address cannot bypass an IPv4 CIDR rule
        // (and vice versa).
        let stored = self.network();
        let network = crate::srs::canonical_ip(stored);
        let prefix = match (stored, network) {
            (IpAddr::V6(_), IpAddr::V4(_)) => self.prefix.saturating_sub(96),
            _ => self.prefix,
        };
        let ip = crate::srs::canonical_ip(ip);
        match (network, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                let mask = prefix_to_mask_v4(prefix);
                u32::from(network) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                let mask = prefix_to_mask_v6(prefix);
                u128::from(network) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }

    pub fn geoip_name(value: &str) -> Option<String> {
        let value = value.trim();
        value
            .get(..6)
            .filter(|prefix| prefix.eq_ignore_ascii_case("geoip:"))
            .map(|_| route_set_name(&value[6..]))
    }
}

impl PortRange {
    pub fn parse(value: &str) -> Result<Self> {
        let value = value.trim();
        ensure!(!value.is_empty(), "empty route port range");
        if let Ok(port) = value.parse::<u16>() {
            return Ok(Self {
                start: port,
                end: port,
            });
        }
        let (start, end) = value
            .split_once(':')
            .or_else(|| value.split_once('-'))
            .ok_or_else(|| anyhow::anyhow!("invalid route port range {value}"))?;
        let start = start.parse::<u16>()?;
        let end = end.parse::<u16>()?;
        ensure!(start <= end, "invalid route port range {value}");
        Ok(Self { start, end })
    }

    pub fn contains(&self, port: u16) -> bool {
        self.start <= port && port <= self.end
    }
}

pub fn normalize_domain(domain: &str) -> String {
    normalize_domain_cow(domain).into_owned()
}

/// Borrowing form of [`normalize_domain`]: trim and trailing-dot
/// stripping are slices, and only an ASCII uppercase letter forces
/// an allocation.
pub fn normalize_domain_cow(domain: &str) -> Cow<'_, str> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

pub fn route_set_name(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

fn route_set_line(line: &str) -> Option<&str> {
    let line = line.split('#').next().unwrap_or_default().trim();
    (!line.is_empty()).then_some(line)
}

/// CIDRs blocked unconditionally by the server router (SSRF guard),
/// mirroring xbnode's private-IP block in both kernels. Note this is
/// deliberately wider than `is_private_ip`: CGNAT, benchmarking and
/// documentation ranges are included, as are the non-unicast ranges
/// a proxy target must never be: `0.0.0.0/8` ("this network" —
/// connecting to `0.0.0.0` reaches localhost on Linux, so it was a
/// loopback bypass), `::/128` (unspecified), multicast
/// (`224.0.0.0/4`, `ff00::/8`) and limited broadcast.
pub const PRIVATE_BLOCK_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "255.255.255.255/32",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

pub fn is_private_ip(ip: IpAddr) -> bool {
    match crate::srs::canonical_ip(ip) {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback() || ip.is_unicast_link_local(),
    }
}

fn target_port(target: &ProxyTarget) -> u16 {
    match target {
        ProxyTarget::Ip(addr) => addr.port(),
        ProxyTarget::Domain(_, port) => *port,
    }
}

fn prefix_to_mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn prefix_to_mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

fn matches_ignore_ascii_case(value: &str, candidates: &[&str]) -> bool {
    candidates
        .iter()
        .any(|candidate| value.eq_ignore_ascii_case(candidate))
}

#[cfg(test)]
mod tests;
