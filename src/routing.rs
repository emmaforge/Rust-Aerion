use crate::protocol::ProxyTarget;
use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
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
    /// `Err` means membership could not be determined (match
    /// budget exhausted): callers must fail closed, never read
    /// it as "not in set" — a block-list lookup that silently
    /// answers false under attacker-shaped input is a bypass.
    fn matches_domain(&self, domain: &str) -> Result<bool>;
    /// audit27 M4: an empty set never matches; it must not
    /// count as a live condition (empty set + invert would
    /// become a catch-all).
    fn is_empty(&self) -> bool {
        false
    }
}

/// A compiled IP range set (e.g. from a binary .srs rule-set).
pub trait IpSetMatcher: Send + Sync + Debug {
    fn matches_ip(&self, ip: IpAddr) -> bool;
    /// audit27 M4: see DomainSetMatcher::is_empty.
    fn is_empty(&self) -> bool {
        false
    }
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
    pub fn matches(&self, input: &MatchInput<'_>) -> Result<bool> {
        self.matches_inner(input, false)
    }

    /// Like `matches`, for callers that already normalized
    /// `input.domain` (the route-table decision path normalizes
    /// once per packet; re-normalizing per headless rule was a
    /// repeated scan of the same string).
    pub(crate) fn matches_normalized_domain(&self, input: &MatchInput<'_>) -> Result<bool> {
        self.matches_inner(input, true)
    }

    fn matches_inner(&self, input: &MatchInput<'_>, domain_normalized: bool) -> Result<bool> {
        match self {
            Self::Default(rule) => rule.matches_inner(input, domain_normalized),
            Self::Logical {
                or_mode,
                rules,
                invert,
            } => {
                // An undetermined child (budget exhausted)
                // propagates unless another child already
                // determines the outcome: OR+true, AND+false.
                let mut undetermined = None;
                let mut matched = !*or_mode;
                for rule in rules {
                    match rule.matches_inner(input, domain_normalized) {
                        Ok(true) if *or_mode => {
                            matched = true;
                            undetermined = None;
                            break;
                        }
                        Ok(false) if !*or_mode => {
                            matched = false;
                            undetermined = None;
                            break;
                        }
                        Ok(_) => {}
                        Err(error) => undetermined = Some(error),
                    }
                }
                if let Some(error) = undetermined {
                    return Err(error);
                }
                Ok(matched != *invert)
            }
        }
    }
}

impl HeadlessRule {
    /// audit26 M7: a headless rule with no live condition is a
    /// catch-all (or, inverted, dead); SRS/inline loaders reject it.
    pub fn has_conditions(&self) -> bool {
        match self {
            Self::Default(rule) => rule.has_conditions(),
            // audit28: OR needs one live child, AND needs all.
            Self::Logical { or_mode, rules, .. } => {
                !rules.is_empty()
                    && if *or_mode {
                        rules.iter().any(Self::has_conditions)
                    } else {
                        rules.iter().all(Self::has_conditions)
                    }
            }
        }
    }
    pub(crate) fn uses_domain(&self) -> bool {
        match self {
            Self::Default(rule) => {
                rule.domains.iter().any(|m| !m.is_dead())
                    || rule.domain_sets.iter().any(|set| !set.is_empty())
            }
            Self::Logical { rules, .. } => rules.iter().any(Self::uses_domain),
        }
    }
}

impl HeadlessRule {
    pub(crate) fn uses_ip(&self) -> bool {
        match self {
            Self::Default(rule) => {
                !rule.ip_cidrs.is_empty() || rule.ip_sets.iter().any(|set| !set.is_empty())
            }
            Self::Logical { rules, .. } => rules.iter().any(Self::uses_ip),
        }
    }

    /// audit31 L31-2-1: every match of this rule requires a
    /// domain (resp. IP) condition to hold. Unlike
    /// `uses_domain`, OR branches only force a side when
    /// every branch does, and an inverted rule forces
    /// nothing (it matches precisely when its conditions
    /// fail, e.g. an IP target with no sniffed domain).
    fn forces_domain(&self) -> bool {
        match self {
            Self::Default(rule) => {
                !rule.invert
                    && (rule.domains.iter().any(|m| !m.is_dead())
                        || rule.domain_sets.iter().any(|set| !set.is_empty()))
            }
            Self::Logical {
                or_mode,
                rules,
                invert,
            } => {
                !invert
                    && !rules.is_empty()
                    && if *or_mode {
                        rules.iter().all(Self::forces_domain)
                    } else {
                        rules.iter().any(Self::forces_domain)
                    }
            }
        }
    }

    fn forces_ip(&self) -> bool {
        match self {
            Self::Default(rule) => {
                !rule.invert
                    && (!rule.ip_cidrs.is_empty() || rule.ip_sets.iter().any(|set| !set.is_empty()))
            }
            Self::Logical {
                or_mode,
                rules,
                invert,
            } => {
                !invert
                    && !rules.is_empty()
                    && if *or_mode {
                        rules.iter().all(Self::forces_ip)
                    } else {
                        rules.iter().any(Self::forces_ip)
                    }
            }
        }
    }
}

impl HeadlessDefaultRule {
    pub fn has_conditions(&self) -> bool {
        !self.networks.is_empty()
            || self.domains.iter().any(|m| !m.is_dead())
            || self.domain_sets.iter().any(|set| !set.is_empty())
            || !self.ip_cidrs.is_empty()
            || self.ip_sets.iter().any(|set| !set.is_empty())
            || !self.source_ip_cidrs.is_empty()
            || self.source_ip_sets.iter().any(|set| !set.is_empty())
            || !self.ports.is_empty()
            || !self.source_ports.is_empty()
    }
    pub fn matches(&self, input: &MatchInput<'_>) -> Result<bool> {
        self.matches_inner(input, false)
    }

    fn matches_inner(&self, input: &MatchInput<'_>, domain_normalized: bool) -> Result<bool> {
        let matched = self.matches_conditions(input, domain_normalized)?;
        Ok(matched != self.invert)
    }

    fn matches_conditions(&self, input: &MatchInput<'_>, domain_normalized: bool) -> Result<bool> {
        if !self.networks.is_empty() && !self.networks.contains(&input.network) {
            return Ok(false);
        }
        if !self.ports.is_empty() && !self.ports.iter().any(|r| r.contains(input.port)) {
            return Ok(false);
        }
        if !self.source_ports.is_empty() {
            let Some(source) = input.source else {
                return Ok(false);
            };
            if !self.source_ports.iter().any(|r| r.contains(source.port())) {
                return Ok(false);
            }
        }
        // audit28 L05: dead-only domains / empty sets do not
        // force a domain requirement (API-constructed rules).
        if self.domains.iter().any(|m| !m.is_dead())
            || self.domain_sets.iter().any(|set| !set.is_empty())
        {
            let Some(domain) = input.domain else {
                return Ok(false);
            };
            let domain = if domain_normalized {
                Cow::Borrowed(domain)
            } else {
                normalize_domain_cow(domain)
            };
            if !self.domains.iter().any(|m| m.matches(&domain)) {
                let mut undetermined = None;
                let mut matched = false;
                for set in &self.domain_sets {
                    match set.matches_domain(&domain) {
                        Ok(true) => {
                            matched = true;
                            undetermined = None;
                            break;
                        }
                        Ok(false) => {}
                        Err(error) => undetermined = Some(error),
                    }
                }
                if !matched {
                    if let Some(error) = undetermined {
                        return Err(error);
                    }
                    return Ok(false);
                }
            }
        }
        if !self.ip_cidrs.is_empty() || self.ip_sets.iter().any(|set| !set.is_empty()) {
            let Some(ip) = input.ip else {
                return Ok(false);
            };
            if !self.ip_cidrs.iter().any(|c| c.contains(ip))
                && !self.ip_sets.iter().any(|s| s.matches_ip(ip))
            {
                return Ok(false);
            }
        }
        if !self.source_ip_cidrs.is_empty() || self.source_ip_sets.iter().any(|set| !set.is_empty())
        {
            let Some(source) = input.source else {
                return Ok(false);
            };
            let ip = source.ip();
            if !self.source_ip_cidrs.iter().any(|c| c.contains(ip))
                && !self.source_ip_sets.iter().any(|s| s.matches_ip(ip))
            {
                return Ok(false);
            }
        }
        Ok(true)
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
    /// Match the unconditional private-block ranges, including
    /// an IPv4 embedded in NAT64/6to4/Teredo translation
    /// prefixes (see `is_private_blocked_ip`).
    pub ip_is_private_blocked: bool,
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
    /// audit27 M7: additional rule-set groups, ANDed across
    /// groups and ORed within each group (and ANDed with
    /// `rule_sets`, which is one OR group). Cross-field
    /// geosite + geoip + rule_set conditions must not collapse
    /// into a single OR vector.
    pub rule_set_groups: Vec<Vec<Arc<Vec<HeadlessRule>>>>,
    /// Negate the whole rule (sing-box `invert`).
    pub invert: bool,
}

impl RouteRule {
    /// audit17 L20 helper: any match condition at all.
    pub fn has_conditions(&self) -> bool {
        !self.networks.is_empty()
            || self.domains.iter().any(|m| !m.is_dead())
            || !self.ip_cidrs.is_empty()
            || !self.geoip_sets.is_empty()
            || !self.geosite_sets.is_empty()
            || self.ip_is_private
            || self.ip_is_private_blocked
            || !self.ports.is_empty()
            || !self.source_cidrs.is_empty()
            || !self.source_ports.is_empty()
            || !self.protocols.is_empty()
            || self.rule_sets.iter().any(|set| !set.is_empty())
            || self
                .rule_set_groups
                .iter()
                .any(|group| group.iter().any(|set| !set.is_empty()))
    }

    /// audit29 L05: domain-side conditions, including those
    /// mediated by rule_sets / geosite sets.
    pub fn has_domain_conditions(&self) -> bool {
        self.domains.iter().any(|m| !m.is_dead())
            || !self.geosite_sets.is_empty()
            || self
                .rule_sets
                .iter()
                .chain(self.rule_set_groups.iter().flatten())
                .any(|set| set.iter().any(|rule| rule.uses_domain()))
    }

    /// audit29 L05: IP-side conditions, including those
    /// mediated by rule_sets / geoip sets.
    pub fn has_ip_conditions(&self) -> bool {
        self.ip_is_private
            || self.ip_is_private_blocked
            || !self.ip_cidrs.is_empty()
            || !self.geoip_sets.is_empty()
            || self
                .rule_sets
                .iter()
                .chain(self.rule_set_groups.iter().flatten())
                .any(|set| set.iter().any(|rule| rule.uses_ip()))
    }

    /// Domain AND IP only matches an IP target with a
    /// sniffed domain; warn instead of silently never
    /// matching on plain domain targets.
    pub fn warn_if_domain_and_ip(&self, entrance: &str) {
        if self.domain_ip_forced() {
            tracing::warn!(
                "{entrance} combines domain and IP matchers; it only matches IP targets with a sniffed domain"
            );
        }
    }

    /// audit31 L31-2-1: warn only when every matching path
    /// forces both a domain and an IP condition. The old
    /// `uses_*` any() scan missed a single binary set whose
    /// one headless rule carries domain+IP (one OR group,
    /// so the two-group test failed), and false-warned when
    /// one OR group held a domain-only set beside an
    /// ip-only set plus an unrelated group, or when every
    /// set in a group mentioned IP but also offered a
    /// domain-only branch. A group forces a side only when
    /// every set in it does, a set only when every headless
    /// rule in it does (sets and groups are ORs); the same
    /// group may then force both sides legitimately. An
    /// inverted rule matches when its conditions fail, so
    /// it forces neither side.
    fn domain_ip_forced(&self) -> bool {
        if self.invert {
            return false;
        }
        let flat_domain =
            self.domains.iter().any(|m| !m.is_dead()) || !self.geosite_sets.is_empty();
        let flat_ip = self.ip_is_private
            || self.ip_is_private_blocked
            || !self.ip_cidrs.is_empty()
            || !self.geoip_sets.is_empty();
        let mut groups: Vec<&Vec<Arc<Vec<HeadlessRule>>>> = Vec::new();
        if !self.rule_sets.is_empty() {
            groups.push(&self.rule_sets);
        }
        groups.extend(self.rule_set_groups.iter());
        let group_forces = |group: &Vec<Arc<Vec<HeadlessRule>>>, ip: bool| {
            !group.is_empty()
                && group.iter().all(|set| {
                    !set.is_empty()
                        && set.iter().all(|rule| {
                            if ip {
                                rule.forces_ip()
                            } else {
                                rule.forces_domain()
                            }
                        })
                })
        };
        let forced_domain = flat_domain || groups.iter().any(|g| group_forces(g, false));
        let forced_ip = flat_ip || groups.iter().any(|g| group_forces(g, true));
        forced_domain && forced_ip
    }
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
    Regex(Box<RegexMatcher>),
}

/// audit31 M31-R4: the never-match judgement is computed
/// once at construction and cached here. `is_dead` sits on
/// the per-packet path (`matches_conditions`, `uses_domain`,
/// `needs_sniff`); re-parsing the HIR and re-scanning class
/// ranges there made every packet pay construction cost.
#[derive(Clone, Debug)]
pub struct RegexMatcher {
    regex: Regex,
    dead: bool,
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
        // Fail closed: a decision error (missing geo set,
        // rule-set match budget exhausted) must never fall back
        // to the table default — with a Direct default that
        // silently bypassed every block/proxy rule.
        match self.try_decide(target, network) {
            Ok(decision) => decision,
            Err(error) => {
                tracing::warn!("route decision failed, blocking: {error:?}");
                RouteDecision::Block
            }
        }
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
        // audit28 M04: an empty/all-comment asset must not
        // silently kill the rules referencing it.
        ensure!(
            !cidrs.is_empty(),
            "geoip route set {} is empty",
            name.as_ref()
        );
        self.add_geoip_set(name, cidrs);
        Ok(())
    }

    pub fn add_geosite_lines<I, S>(&mut self, name: impl AsRef<str>, lines: I) -> Result<()>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut domains = Vec::new();
        // audit29 L09: dead lines used to vanish silently,
        // narrowing a block list with no trace. Count and
        // warn once per set (per-line would spam big assets).
        let mut dropped_dead = 0usize;
        // audit33 M33-2-1: judge work is budgeted across
        // the whole set, not just per regexp line; a
        // crafted geosite file must not multiply the
        // single-pattern bound by its line count.
        let mut judge_budget = RegexJudgeBudget::geosite();
        for line in lines {
            if let Some(line) = route_set_line(line.as_ref()) {
                match DomainMatcher::from_prefixed_budgeted(line, Some(&mut judge_budget))? {
                    Some(matcher) if !matcher.is_dead() => domains.push(matcher),
                    _ => dropped_dead += 1,
                }
            }
        }
        if dropped_dead > 0 {
            tracing::warn!(
                "geosite route set {}: dropped {dropped_dead} dead/unparseable line(s) that can never match a domain",
                name.as_ref()
            );
        }
        ensure!(
            domains.iter().any(|m| !m.is_dead()),
            "geosite route set {} is empty",
            name.as_ref()
        );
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
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = routes;
    }

    pub fn snapshot(&self) -> RouteTable {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn decide(&self, target: &ProxyTarget, network: RouteNetwork) -> RouteDecision {
        match self.try_decide(target, network) {
            Ok(decision) => decision,
            Err(error) => {
                tracing::warn!("route decision failed, blocking: {error:?}");
                RouteDecision::Block
            }
        }
    }

    pub fn try_decide(&self, target: &ProxyTarget, network: RouteNetwork) -> Result<RouteDecision> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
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
            .unwrap_or_else(|e| e.into_inner())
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
            ip_is_private_blocked: false,
            ports: Vec::new(),
            source_cidrs: Vec::new(),
            source_ports: Vec::new(),
            protocols: Vec::new(),
            rule_sets: Vec::new(),
            rule_set_groups: Vec::new(),
            invert: false,
        }
    }

    /// audit27 M7: AND another rule's rule-set conditions into
    /// this rule. Each side's `rule_sets` is one OR group;
    /// combining two sides must keep them as separate groups,
    /// never extend one OR vector with the other.
    pub fn merge_rule_set_groups(
        &mut self,
        rule_sets: Vec<Arc<Vec<HeadlessRule>>>,
        groups: Vec<Vec<Arc<Vec<HeadlessRule>>>>,
    ) {
        if !rule_sets.is_empty() {
            if self.rule_sets.is_empty() {
                self.rule_sets = rule_sets;
            } else {
                let own = std::mem::take(&mut self.rule_sets);
                self.rule_set_groups.push(own);
                self.rule_set_groups.push(rule_sets);
            }
        }
        self.rule_set_groups.extend(groups);
    }

    pub fn matches(&self, target: &ProxyTarget, network: RouteNetwork) -> bool {
        self.try_matches(&RouteTable::default(), target, network)
            .unwrap_or(false)
    }

    /// Whether any condition of this rule reads the effective
    /// domain (directly, via geosite, or via a rule-set).
    pub(crate) fn uses_domain(&self) -> bool {
        self.domains.iter().any(|m| !m.is_dead())
            || !self.geosite_sets.is_empty()
            || self
                .rule_sets
                .iter()
                .chain(self.rule_set_groups.iter().flatten())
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

        if self.ip_is_private
            || self.ip_is_private_blocked
            || !self.ip_cidrs.is_empty()
            || !self.geoip_sets.is_empty()
        {
            let ProxyTarget::Ip(addr) = target else {
                return Ok(false);
            };
            let ip = addr.ip();
            if self.ip_is_private && !is_private_ip(ip) {
                return Ok(false);
            }
            if self.ip_is_private_blocked && !is_private_blocked_ip(ip) {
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

        // audit27 M7: `rule_sets` is one OR group; each entry
        // of `rule_set_groups` is another OR group ANDed with
        // the rest. An empty group never matches.
        if !self.rule_sets.is_empty() || !self.rule_set_groups.is_empty() {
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
            let groups = std::iter::once(&self.rule_sets)
                .filter(|group| !group.is_empty())
                .chain(self.rule_set_groups.iter());
            for group in groups {
                let mut undetermined = None;
                let mut matched = false;
                'sets: for set in group {
                    for rule in set.iter() {
                        match rule.matches_normalized_domain(&input) {
                            Ok(true) => {
                                matched = true;
                                undetermined = None;
                                break 'sets;
                            }
                            Ok(false) => {}
                            Err(error) => undetermined = Some(error),
                        }
                    }
                }
                if !matched {
                    if let Some(error) = undetermined {
                        return Err(error);
                    }
                    return Ok(false);
                }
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
    /// audit17 M4: like `from_outbound`, but an outbound
    /// literally tagged `direct`/`block`/`reject` shadows the
    /// builtin name (upstream sing-box semantics; NodeRS
    /// decision_for_tag does the same). Tag match is exact.
    pub fn from_outbound_with_tags(
        value: &str,
        outbound_tags: &std::collections::BTreeSet<String>,
    ) -> Result<Self> {
        let trimmed = value.trim();
        ensure!(!trimmed.is_empty(), "route outbound is empty");
        if outbound_tags.contains(trimmed) {
            return Ok(Self::Proxy(trimmed.to_string()));
        }
        // audit18 L17: builtin names match case-insensitively
        // in from_outbound, so a tag "direct" referenced as
        // "Direct" (or vice versa) must still shadow the
        // builtin instead of silently going direct/block.
        // Two distinct tags differing only by case are
        // ambiguous and fail loudly.
        if matches_ignore_ascii_case(trimmed, &["direct", "block", "reject"]) {
            let mut matches = outbound_tags
                .iter()
                .filter(|tag| tag.eq_ignore_ascii_case(trimmed));
            if let Some(tag) = matches.next() {
                ensure!(
                    matches.next().is_none(),
                    "route outbound {trimmed:?} is ambiguous between case-variant outbound tags"
                );
                return Ok(Self::Proxy(tag.clone()));
            }
        }
        Self::from_outbound(value)
    }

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

/// audit28 M03/M17 + audit29 M02/M03 + audit30 M30-2-1/2,
/// M30-6-1/2 + audit31 M31-R1/R2/R3 + audit32 M32-2-1/2/3,
/// M32-6-2: conservative never-match regex shapes, judged
/// against the domain alphabet a matcher can actually see.
/// Only shapes that are *provably* dead are loud at
/// construction; the judgement walks the regex-syntax HIR
/// -- the same parse the regex crate compiles -- where
/// flags, classes (exact ranges, POSIX, `\p{...}`,
/// intersections) and repetitions are already resolved.
/// Anything not provably dead stays live (entrances may
/// warn).
///
/// audit32 union alphabet/structure: the matching surface
/// is `validate_domain_target` (protocol.rs: Unicode
/// alphanumeric labels plus `-`/`_`, label <= 63 bytes, no
/// hyphen label edges, last label not all digits, no
/// `0x...` whole name, total <= 253) UNION the sniff
/// surface (sniff.rs: SNI/HTTP `is_plausible_domain` --
/// ASCII alphanumeric/`-`/`_`/`.`, contains a dot, total
/// <= 253, no leading/trailing dot, no `..`, but labels
/// may exceed 63 bytes, start/end with `-`, and end in an
/// all-digit label; DNS query names -- ASCII labels
/// <= 63 bytes with the same hyphen/digit/`0x` freedom,
/// single label allowed). ASCII uppercase is folded by
/// `normalize_domain_cow` before matching on every
/// surface (non-ASCII uppercase is *not* folded), and
/// leading/trailing dots are stripped there. So label
/// length > 63, hyphen label edges, all-digit last label
/// and the `0x...` form are sniff-live and must NOT be
/// judged dead (audit31 R3 killed them and could loud-
/// reject a whole config whose regex genuinely matches
/// sniffed traffic; audit32 M32-6-2). Prefer missing a
/// dead shape over killing a live one. What stays dead:
/// chars outside the union alphabet (non-ASCII
/// punctuation/symbols, combining marks and join controls
/// in regexes -- the exact/suffix/keyword IDN exemption
/// is the older L29-07 residual -- and bytes that can
/// never appear in UTF-8 text), `..`, anchored
/// leading/trailing dot, empty-only anchored shapes,
/// total length > 253, and assertion contradictions.
/// The optional-quantifier / end-anchor-only spellings of
/// the sniff-live shapes (`^[0-9]*$`, `\.[0-9]+$`, ...)
/// are likewise live (audit32 M32-2-2 reconciled against
/// M32-6-2 in favour of the union).
///
/// audit32 M32-2-1: construction-time judge cost is
/// bounded. HIR summaries are memoized per (node,
/// mandatory-before, mandatory-after) -- the old walk
/// recomputed anchored alternation subtrees twice per
/// nesting level (2^k node visits inside the 1024-byte
/// pattern cap, a crafted SRS/geosite regex could hang
/// startup) -- class summaries are shared per exact range
/// set, large Unicode classes are intersected with a
/// precomputed domain-alphabet interval table instead of
/// scanning ~1.1M codepoints per occurrence, and a total
/// work budget backstops the rest: exceeding it is a loud
/// construction error, never a silent live verdict.
///
/// audit33 M33-2-1: that bound was per pattern, so a
/// crafted collection (SRS domain_regex entries, geosite
/// `regexp:` lines, mihomo rule-provider lines) could
/// multiply it by the entry count and hang loading.
/// Two fixes compose: Unicode class summaries are now
/// batched by domain-alphabet interval (a class spanning
/// 16k CJK codepoints is one segment, not 8k `note()`
/// calls up to the scan cap), which crushes the crafted
/// shape's real cost to segment count; and bulk entrances
/// charge every pattern's judge work against a
/// collection-wide `RegexJudgeBudget`, loud-refusing the
/// whole set past it. The allowance pools a base (one
/// pattern may always spend up to the single-pattern
/// budget) plus a per-regex grant, capped by a ceiling:
/// legitimate geo data (simple patterns, work in the
/// hundreds each) stays orders of magnitude under it,
/// while an average-work attack stops after roughly
/// base / (work - grant) patterns instead of running
/// entry-count times single-pattern cost.
const JUDGE_WORK_BUDGET: usize = 4_000_000;
/// Per-regex allowance granted to a collection budget.
const JUDGE_GRANT_PER_REGEX: usize = 4096;
/// Collection ceilings: SRS (<=10k regex entries) and
/// geosite text share one; mihomo providers allow 200k
/// lines, so theirs is higher.
const JUDGE_COLLECTION_CEILING: usize = 32_000_000;
const JUDGE_PROVIDER_CEILING: usize = 64_000_000;

/// Collection-wide judge-work budget for bulk regex
/// entrances (audit33 M33-2-1). Charge after judging:
/// one pattern may overshoot the allowance by at most
/// its single-pattern budget, then the caller aborts
/// the whole set loudly -- total work stays
/// O(ceiling + JUDGE_WORK_BUDGET), never
/// O(entries * JUDGE_WORK_BUDGET).
#[derive(Debug)]
pub(crate) struct RegexJudgeBudget {
    used: usize,
    allowance: usize,
    ceiling: usize,
    grant_per_regex: usize,
}

impl RegexJudgeBudget {
    pub(crate) fn new(grant_per_regex: usize, ceiling: usize) -> Self {
        Self {
            used: 0,
            // Base allowance: a single legitimately complex
            // pattern is never refused by the aggregate
            // budget alone.
            allowance: JUDGE_WORK_BUDGET.min(ceiling),
            ceiling,
            grant_per_regex,
        }
    }

    pub(crate) fn geosite() -> Self {
        Self::new(JUDGE_GRANT_PER_REGEX, JUDGE_COLLECTION_CEILING)
    }

    pub(crate) fn srs() -> Self {
        Self::new(JUDGE_GRANT_PER_REGEX, JUDGE_COLLECTION_CEILING)
    }

    pub(crate) fn provider() -> Self {
        Self::new(JUDGE_GRANT_PER_REGEX, JUDGE_PROVIDER_CEILING)
    }

    /// Grant this pattern's allowance, then charge its
    /// actual judge work. Loud past the pooled allowance.
    pub(crate) fn charge(&mut self, work: usize) -> Result<()> {
        self.allowance = self
            .allowance
            .saturating_add(self.grant_per_regex)
            .min(self.ceiling);
        self.used = self.used.saturating_add(work);
        ensure!(
            self.used <= self.allowance,
            "aggregate route domain regex judge budget exceeded \
             ({} work units over {} allowance, ceiling {}); \
             refusing the whole set instead of judging further patterns",
            self.used,
            self.allowance,
            self.ceiling
        );
        Ok(())
    }
}
/// Cap on domain chars noted per class scan; past it the
/// summary is conservatively resolved (see `class_info`).
const CLASS_SCAN_CAP: usize = 8192;

#[derive(PartialEq, Eq, Hash)]
enum ClassKey {
    Unicode(Vec<(u32, u32)>),
    Bytes(Vec<(u8, u8)>),
}

struct Judge {
    memo: HashMap<(usize, bool, bool), HirInfo>,
    class_cache: HashMap<ClassKey, HirInfo>,
    work: usize,
    budget: usize,
    exceeded: bool,
}

impl Judge {
    fn new(budget: usize) -> Self {
        Self {
            memo: HashMap::new(),
            class_cache: HashMap::new(),
            work: 0,
            budget,
            exceeded: false,
        }
    }

    fn charge(&mut self, units: usize) {
        self.work = self.work.saturating_add(units);
        if self.work > self.budget {
            self.exceeded = true;
        }
    }
}

#[cfg(test)]
fn regex_never_matches(pattern: &str) -> Result<bool> {
    Ok(regex_never_matches_with_work(pattern)?.0)
}

/// Judge verdict plus the work units spent, for the
/// collection budget (audit33 M33-2-1). Syntax-error
/// patterns spend no judge work (the compile error is
/// reported by `Regex::new` downstream).
fn regex_never_matches_with_work(pattern: &str) -> Result<(bool, usize)> {
    regex_never_matches_with_budget(pattern, JUDGE_WORK_BUDGET)
}

fn regex_never_matches_with_budget(pattern: &str, budget: usize) -> Result<(bool, usize)> {
    // audit30 M30-2-2: judge the exact string that gets
    // compiled; trimming here let " example\\.com " count
    // live while the compiled regex demanded the spaces.
    let hir = match regex_syntax::Parser::new().parse(pattern) {
        Ok(hir) => hir,
        Err(_) => {
            // audit32 M32-2-3: the default parser rejects
            // `(?-u)` high-byte spellings as invalid
            // UTF-8 before the judge can see the byte
            // classes, so `(?-u)[\xC2][\xA9]` never
            // reached the byte-run recheck. Retry with
            // utf8(false) purely for judging: a dead
            // verdict drops a geosite line / loud-refuses
            // a direct entrance, a live verdict still has
            // to compile below. Other syntax errors fail
            // both parses and stay live here (the compile
            // error is reported by Regex::new).
            let Ok(hir) = regex_syntax::ParserBuilder::new()
                .utf8(false)
                .build()
                .parse(pattern)
            else {
                return Ok((false, 0));
            };
            hir
        }
    };
    let mut judge = Judge::new(budget);
    let info = hir_info(&mut judge, &hir, false, false);
    ensure!(
        !judge.exceeded,
        "route domain regex {pattern:?} is too complex to judge safely          (work budget {budget} exceeded); refusing it instead of guessing"
    );
    Ok((info.dead, judge.work))
}

/// Can this char appear in a normalized domain? The
/// union alphabet (`is_alphanumeric`
/// incl. non-ASCII uppercase and Nl/No, `-`, `_`, `.`)
/// minus ASCII uppercase, which normalization folds away.
/// A case-insensitive pattern reaches the HIR with both
/// cases already in its classes, so no ci flag is needed.
fn domain_char(c: char) -> bool {
    !c.is_ascii_uppercase() && (c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Word-category of a domain char for boundary assertions:
/// ASCII word chars are also Unicode word chars; a
/// Unicode-only word char (Ä, 汉) is a non-word char to
/// ASCII boundaries; `-`, `.` and Nl/No numerics (²) are
/// non-word to both.
const CAT_NONWORD: u8 = 1;
const CAT_ASCII_WORD: u8 = 2;
const CAT_UNICODE_WORD: u8 = 4;
const CAT_ALL: u8 = CAT_NONWORD | CAT_ASCII_WORD | CAT_UNICODE_WORD;

fn char_cat(c: char) -> u8 {
    if c.is_ascii_alphanumeric() || c == '_' {
        CAT_ASCII_WORD
    } else if regex_syntax::is_word_character(c) {
        CAT_UNICODE_WORD
    } else {
        CAT_NONWORD
    }
}

/// Zero-width assertions at one position, as constraints
/// on the neighbouring chars' word categories.
/// audit31 L31-2-3: `\b{start}`/`\b{end}`/half variants
/// and mandatory neighbouring chars (`example\B\.com`,
/// `a\b[a-z]`) used to slip through; merging constraints
/// at a position catches same-position contradictions
/// (`\b{start}\b{end}`, nested `(?:\b)\B`) and context
/// contradictions alike.
#[derive(Clone, Copy)]
struct LookConstraints {
    prev_mask: u8,
    next_mask: u8,
    boundary_ascii: Option<bool>,
    boundary_unicode: Option<bool>,
    at_start: bool,
    at_end: bool,
}

impl LookConstraints {
    const NONE: Self = Self {
        prev_mask: CAT_ALL,
        next_mask: CAT_ALL,
        boundary_ascii: None,
        boundary_unicode: None,
        at_start: false,
        at_end: false,
    };

    /// Both assertion sets hold at the same position.
    fn merge(self, other: Self) -> Self {
        fn boundary(a: Option<bool>, b: Option<bool>) -> (Option<bool>, bool) {
            match (a, b) {
                (Some(x), Some(y)) if x != y => (None, true),
                (Some(x), _) => (Some(x), false),
                (None, y) => (y, false),
            }
        }
        let (boundary_ascii, bad_ascii) = boundary(self.boundary_ascii, other.boundary_ascii);
        let (boundary_unicode, bad_unicode) =
            boundary(self.boundary_unicode, other.boundary_unicode);
        Self {
            // A boundary contradiction is encoded as an
            // empty prev mask so `feasible` rejects it.
            prev_mask: if bad_ascii || bad_unicode {
                0
            } else {
                self.prev_mask & other.prev_mask
            },
            next_mask: self.next_mask & other.next_mask,
            boundary_ascii,
            boundary_unicode,
            at_start: self.at_start || other.at_start,
            at_end: self.at_end || other.at_end,
        }
    }

    /// Assertions common to every alternative (the weaker
    /// set that holds whichever branch matched).
    fn intersect(self, other: Self) -> Self {
        Self {
            prev_mask: self.prev_mask | other.prev_mask,
            next_mask: self.next_mask | other.next_mask,
            boundary_ascii: if self.boundary_ascii == other.boundary_ascii {
                self.boundary_ascii
            } else {
                None
            },
            boundary_unicode: if self.boundary_unicode == other.boundary_unicode {
                self.boundary_unicode
            } else {
                None
            },
            at_start: self.at_start && other.at_start,
            at_end: self.at_end && other.at_end,
        }
    }

    /// Some prev/next category pair in the given possible
    /// sets satisfies every constraint. `at_start`/`at_end`
    /// are checked by the caller against mandatory
    /// consumption, not here.
    fn feasible(&self, prev_cats: u8, next_cats: u8) -> bool {
        let prev_mask = self.prev_mask & prev_cats;
        let next_mask = self.next_mask & next_cats;
        for prev in [CAT_NONWORD, CAT_ASCII_WORD, CAT_UNICODE_WORD] {
            if prev_mask & prev == 0 {
                continue;
            }
            for next in [CAT_NONWORD, CAT_ASCII_WORD, CAT_UNICODE_WORD] {
                if next_mask & next == 0 {
                    continue;
                }
                let ascii = (prev == CAT_ASCII_WORD) != (next == CAT_ASCII_WORD);
                let unicode = (prev != CAT_NONWORD) != (next != CAT_NONWORD);
                if self.boundary_ascii.is_none_or(|b| b == ascii)
                    && self.boundary_unicode.is_none_or(|b| b == unicode)
                {
                    return true;
                }
            }
        }
        false
    }
}

fn look_constraints(look: regex_syntax::hir::Look) -> LookConstraints {
    use regex_syntax::hir::Look;
    let mut c = LookConstraints::NONE;
    match look {
        // Domains contain no newline, so line anchors are
        // text anchors here.
        Look::Start | Look::StartLF | Look::StartCRLF => {
            c.at_start = true;
            c.prev_mask = CAT_NONWORD;
        }
        Look::End | Look::EndLF | Look::EndCRLF => {
            c.at_end = true;
            c.next_mask = CAT_NONWORD;
        }
        Look::WordAscii => c.boundary_ascii = Some(true),
        Look::WordAsciiNegate => c.boundary_ascii = Some(false),
        Look::WordUnicode => c.boundary_unicode = Some(true),
        Look::WordUnicodeNegate => c.boundary_unicode = Some(false),
        Look::WordStartAscii => {
            c.prev_mask = CAT_NONWORD | CAT_UNICODE_WORD;
            c.next_mask = CAT_ASCII_WORD;
        }
        Look::WordEndAscii => {
            c.prev_mask = CAT_ASCII_WORD;
            c.next_mask = CAT_NONWORD | CAT_UNICODE_WORD;
        }
        Look::WordStartUnicode => {
            c.prev_mask = CAT_NONWORD;
            c.next_mask = CAT_ASCII_WORD | CAT_UNICODE_WORD;
        }
        Look::WordEndUnicode => {
            c.prev_mask = CAT_ASCII_WORD | CAT_UNICODE_WORD;
            c.next_mask = CAT_NONWORD;
        }
        // Half variants constrain only one side (regex
        // crate semantics: start-half = prev is non-word
        // or absent, end-half = next is non-word or absent).
        Look::WordStartHalfAscii => c.prev_mask = CAT_NONWORD | CAT_UNICODE_WORD,
        Look::WordEndHalfAscii => c.next_mask = CAT_NONWORD | CAT_UNICODE_WORD,
        Look::WordStartHalfUnicode => c.prev_mask = CAT_NONWORD,
        Look::WordEndHalfUnicode => c.next_mask = CAT_NONWORD,
    }
    c
}

/// Summary of every match of an HIR node, over domain
/// strings. Most fields are "for every match" guarantees;
/// the `starts_*`/`first_*` family is vacuous for empty
/// matches (read together with `min_len`). Composition is
/// conservative: an underestimated guarantee only ever
/// keeps a shape live, never kills a legal one.
///
/// audit31 M31-R3 tracked label structure (run bytes,
/// mandatory `..`/`-.`/`.-`, anchored dot/hyphen edges,
/// all-digit last label, `0x…` form, byte length);
/// audit32 M32-6-2: of those, only `..`, anchored
/// leading/trailing dot, empty-only and total length
/// are dead on the validate∪sniff union -- the rest are
/// sniff-live and tracked only as summary data, never
/// as a dead verdict (see `finalize`).
#[derive(Clone, Copy)]
struct HirInfo {
    dead: bool,
    /// Minimum chars / bytes consumed (capped at 254).
    min_len: usize,
    min_bytes: usize,
    /// Some match consumes at least one char.
    can_consume: bool,
    /// Every match consumes zero chars.
    empty_only: bool,
    /// No match contains `.` / every match contains `.`.
    never_dot: bool,
    has_dot_always: bool,
    /// Every nonempty match starts/ends with `.` / `-`.
    starts_dot: bool,
    starts_hyphen: bool,
    ends_dot: bool,
    ends_hyphen: bool,
    /// Every match contains the substring.
    has_double_dot: bool,
    has_hyphen_dot: bool,
    has_dot_hyphen: bool,
    /// Guaranteed longest non-dot run, and guaranteed
    /// initial/final non-dot run, in bytes (capped 254).
    /// Summary data only: a run > 63 bytes is sniff-live
    /// (SNI labels may exceed 63), never dead by itself.
    run_bytes: usize,
    prefix_run_bytes: usize,
    suffix_run_bytes: usize,
    /// Every match's last label is nonempty all-ASCII-digit.
    last_label_digits: bool,
    /// Every char of every match is an ASCII digit / hex
    /// digit (vacuous for empty matches).
    chars_all_digits: bool,
    chars_all_hex: bool,
    /// First char is `0` / `x` whenever present; second
    /// char is `x` whenever present; chars from index 1 /
    /// 2 on are all hex. For the anchored `0x…` form.
    first_zero: bool,
    first_x: bool,
    second_x: bool,
    tail1_hex: bool,
    tail2_hex: bool,
    /// Every match has exactly this many chars.
    exact_len: Option<usize>,
    /// Possible word categories of the first/last char of
    /// nonempty matches.
    first_cats: u8,
    last_cats: u8,
    /// Assertions guaranteed at the match start/end
    /// position (`at_start` in prefix = anchored to text
    /// start, `at_end` in suffix = anchored to text end).
    prefix_asserts: LookConstraints,
    suffix_asserts: LookConstraints,
    /// Contains a start/end anchor anywhere (context
    /// recomputation in concat/repetition only pays for
    /// anchored subtrees).
    has_anchor: bool,
}

const EMPTY_INFO: HirInfo = HirInfo {
    dead: false,
    min_len: 0,
    min_bytes: 0,
    can_consume: false,
    empty_only: true,
    never_dot: true,
    has_dot_always: false,
    starts_dot: true,
    starts_hyphen: true,
    ends_dot: true,
    ends_hyphen: true,
    has_double_dot: false,
    has_hyphen_dot: false,
    has_dot_hyphen: false,
    run_bytes: 0,
    prefix_run_bytes: 0,
    suffix_run_bytes: 0,
    last_label_digits: false,
    chars_all_digits: true,
    chars_all_hex: true,
    first_zero: true,
    first_x: true,
    second_x: true,
    tail1_hex: true,
    tail2_hex: true,
    exact_len: Some(0),
    first_cats: 0,
    last_cats: 0,
    prefix_asserts: LookConstraints::NONE,
    suffix_asserts: LookConstraints::NONE,
    has_anchor: false,
};

fn cap254(n: usize) -> usize {
    n.min(254)
}

/// Structural dead shapes, applied to every node's
/// summary so a dead branch is excluded by alternation
/// and skipped by optional repetition, while a dead
/// mandatory part kills the whole pattern.
fn finalize(mut info: HirInfo) -> HirInfo {
    if !info.dead {
        let anchored_start = info.prefix_asserts.at_start;
        let anchored_end = info.suffix_asserts.at_end;
        // audit32 M32-6-2 union verdict: run_bytes > 63,
        // has_hyphen_dot / has_dot_hyphen, anchored hyphen
        // edges, last_label_digits and the 0x-hex form are
        // all sniff-live (SNI/HTTP/DNS names may carry
        // them), so none of them kill a shape here -- not
        // even in the optional-quantifier (`^[0-9]*$`) or
        // end-anchor-only (`\.[0-9]+$`) spellings of
        // audit32 M32-2-2, which match the same sniffed
        // names. Prefer a missed dead shape over a loud
        // rejection of a config that matches real traffic.
        info.dead = info.min_bytes > 253
            || info.min_len > 253
            || info.has_double_dot
            || (anchored_start && info.min_len > 0 && info.starts_dot)
            || (anchored_end && info.min_len > 0 && info.ends_dot)
            || (anchored_start && anchored_end && info.empty_only);
    }
    info
}

fn compose_concat(a: HirInfo, b: HirInfo) -> HirInfo {
    let strong = |flag: bool, info: &HirInfo| flag && info.min_len > 0;
    HirInfo {
        dead: a.dead || b.dead,
        min_len: cap254(a.min_len + b.min_len),
        min_bytes: cap254(a.min_bytes + b.min_bytes),
        can_consume: a.can_consume || b.can_consume,
        empty_only: a.empty_only && b.empty_only,
        never_dot: a.never_dot && b.never_dot,
        has_dot_always: a.has_dot_always || b.has_dot_always,
        starts_dot: a.starts_dot && (a.min_len > 0 || b.starts_dot),
        starts_hyphen: a.starts_hyphen && (a.min_len > 0 || b.starts_hyphen),
        ends_dot: b.ends_dot && (b.min_len > 0 || a.ends_dot),
        ends_hyphen: b.ends_hyphen && (b.min_len > 0 || a.ends_hyphen),
        has_double_dot: a.has_double_dot
            || b.has_double_dot
            || (strong(a.ends_dot, &a) && strong(b.starts_dot, &b)),
        has_hyphen_dot: a.has_hyphen_dot
            || b.has_hyphen_dot
            || (strong(a.ends_hyphen, &a) && strong(b.starts_dot, &b)),
        has_dot_hyphen: a.has_dot_hyphen
            || b.has_dot_hyphen
            || (strong(a.ends_dot, &a) && strong(b.starts_hyphen, &b)),
        run_bytes: a
            .run_bytes
            .max(b.run_bytes)
            .max(cap254(a.suffix_run_bytes + b.prefix_run_bytes)),
        prefix_run_bytes: if a.never_dot {
            cap254(a.min_bytes + b.prefix_run_bytes)
        } else {
            a.prefix_run_bytes
        },
        suffix_run_bytes: if b.never_dot {
            cap254(b.min_bytes + a.suffix_run_bytes)
        } else {
            b.suffix_run_bytes
        },
        last_label_digits: if b.empty_only {
            a.last_label_digits
        } else if b.has_dot_always {
            b.last_label_digits
        } else {
            b.last_label_digits && (a.last_label_digits || a.empty_only || strong(a.ends_dot, &a))
        },
        chars_all_digits: a.chars_all_digits && b.chars_all_digits,
        chars_all_hex: a.chars_all_hex && b.chars_all_hex,
        first_zero: a.first_zero && (a.min_len > 0 || b.first_zero),
        first_x: a.first_x && (a.min_len > 0 || b.first_x),
        second_x: match a.exact_len {
            Some(0) => b.second_x,
            Some(1) => b.first_x,
            Some(_) => a.second_x,
            None => a.second_x && b.first_x && b.second_x,
        },
        tail1_hex: match a.exact_len {
            Some(0) => b.tail1_hex,
            Some(_) => a.tail1_hex && b.chars_all_hex,
            None => a.tail1_hex && b.tail1_hex && b.chars_all_hex,
        },
        tail2_hex: match a.exact_len {
            Some(0) => b.tail2_hex,
            Some(1) => b.tail1_hex,
            Some(_) => a.tail2_hex && b.chars_all_hex,
            None => a.tail2_hex && b.tail1_hex && b.tail2_hex && b.chars_all_hex,
        },
        exact_len: match (a.exact_len, b.exact_len) {
            (Some(x), Some(y)) => Some(x.saturating_add(y)),
            _ => None,
        },
        first_cats: a.first_cats | if a.min_len == 0 { b.first_cats } else { 0 },
        last_cats: b.last_cats | if b.min_len == 0 { a.last_cats } else { 0 },
        prefix_asserts: if a.empty_only {
            a.prefix_asserts.merge(b.prefix_asserts)
        } else {
            a.prefix_asserts
        },
        suffix_asserts: if b.empty_only {
            a.suffix_asserts.merge(b.suffix_asserts)
        } else {
            b.suffix_asserts
        },
        has_anchor: a.has_anchor || b.has_anchor,
    }
}

fn compose_alternation(live: &[HirInfo]) -> HirInfo {
    let Some((first, rest)) = live.split_first() else {
        return HirInfo {
            dead: true,
            ..EMPTY_INFO
        };
    };
    let mut info = *first;
    for other in rest {
        info.min_len = info.min_len.min(other.min_len);
        info.min_bytes = info.min_bytes.min(other.min_bytes);
        info.can_consume |= other.can_consume;
        info.empty_only &= other.empty_only;
        info.never_dot &= other.never_dot;
        info.has_dot_always &= other.has_dot_always;
        info.starts_dot &= other.starts_dot;
        info.starts_hyphen &= other.starts_hyphen;
        info.ends_dot &= other.ends_dot;
        info.ends_hyphen &= other.ends_hyphen;
        info.has_double_dot &= other.has_double_dot;
        info.has_hyphen_dot &= other.has_hyphen_dot;
        info.has_dot_hyphen &= other.has_dot_hyphen;
        info.run_bytes = info.run_bytes.min(other.run_bytes);
        info.prefix_run_bytes = info.prefix_run_bytes.min(other.prefix_run_bytes);
        info.suffix_run_bytes = info.suffix_run_bytes.min(other.suffix_run_bytes);
        info.last_label_digits &= other.last_label_digits;
        info.chars_all_digits &= other.chars_all_digits;
        info.chars_all_hex &= other.chars_all_hex;
        info.first_zero &= other.first_zero;
        info.first_x &= other.first_x;
        info.second_x &= other.second_x;
        info.tail1_hex &= other.tail1_hex;
        info.tail2_hex &= other.tail2_hex;
        if info.exact_len != other.exact_len {
            info.exact_len = None;
        }
        info.first_cats |= other.first_cats;
        info.last_cats |= other.last_cats;
        info.prefix_asserts = info.prefix_asserts.intersect(other.prefix_asserts);
        info.suffix_asserts = info.suffix_asserts.intersect(other.suffix_asserts);
        info.has_anchor |= other.has_anchor;
    }
    info.dead = false;
    info
}

fn compose_repetition(base: HirInfo, min: u32, max: Option<u32>) -> HirInfo {
    if max == Some(0) || (min == 0 && base.dead) {
        return EMPTY_INFO;
    }
    if min == 0 {
        // Skippable: a dead sub-expression does not kill
        // the repetition, and a consuming one does not
        // force consumption (audit31 M31-R2: the old code
        // propagated `can_consume` from a dead base, so
        // `^(?:[A-Z]?)$` counted live).
        return finalize(HirInfo {
            can_consume: base.can_consume,
            empty_only: !base.can_consume,
            never_dot: base.never_dot,
            starts_dot: base.starts_dot,
            starts_hyphen: base.starts_hyphen,
            ends_dot: base.ends_dot,
            ends_hyphen: base.ends_hyphen,
            chars_all_digits: base.chars_all_digits,
            chars_all_hex: base.chars_all_hex,
            first_zero: base.first_zero,
            first_x: base.first_x,
            second_x: base.second_x && (max == Some(1) || base.first_x),
            tail1_hex: base.tail1_hex && (max == Some(1) || base.chars_all_hex),
            tail2_hex: base.tail2_hex && (max == Some(1) || base.chars_all_hex),
            exact_len: if base.empty_only { Some(0) } else { None },
            first_cats: base.first_cats,
            last_cats: base.last_cats,
            has_anchor: base.has_anchor,
            ..EMPTY_INFO
        });
    }
    if base.dead {
        return HirInfo {
            dead: true,
            ..EMPTY_INFO
        };
    }
    let min_len = cap254(base.min_len.saturating_mul(min as usize));
    let min_bytes = cap254(base.min_bytes.saturating_mul(min as usize));
    let junction = min >= 2 && base.min_len > 0;
    finalize(HirInfo {
        dead: false,
        min_len,
        min_bytes,
        can_consume: base.can_consume,
        empty_only: base.empty_only,
        never_dot: base.never_dot,
        has_dot_always: base.has_dot_always,
        starts_dot: base.starts_dot,
        starts_hyphen: base.starts_hyphen,
        ends_dot: base.ends_dot,
        ends_hyphen: base.ends_hyphen,
        has_double_dot: base.has_double_dot || (junction && base.ends_dot && base.starts_dot),
        has_hyphen_dot: base.has_hyphen_dot || (junction && base.ends_hyphen && base.starts_dot),
        has_dot_hyphen: base.has_dot_hyphen || (junction && base.ends_dot && base.starts_hyphen),
        run_bytes: base
            .run_bytes
            .max(if junction {
                cap254(base.suffix_run_bytes + base.prefix_run_bytes)
            } else {
                0
            })
            .max(if base.never_dot { min_bytes } else { 0 }),
        prefix_run_bytes: if base.never_dot {
            min_bytes
        } else {
            base.prefix_run_bytes
        },
        suffix_run_bytes: if base.never_dot {
            min_bytes
        } else {
            base.suffix_run_bytes
        },
        last_label_digits: if base.has_dot_always {
            base.last_label_digits
        } else {
            base.never_dot && base.chars_all_digits && base.min_len > 0
        },
        chars_all_digits: base.chars_all_digits,
        chars_all_hex: base.chars_all_hex,
        first_zero: base.first_zero,
        first_x: base.first_x,
        second_x: match base.exact_len {
            Some(0) => true,
            Some(1) => base.first_x,
            _ if base.min_len >= 2 => base.second_x,
            _ => base.second_x && base.first_x,
        },
        tail1_hex: base.tail1_hex && (max == Some(1) || base.chars_all_hex),
        tail2_hex: base.tail2_hex && (max == Some(1) || base.chars_all_hex),
        exact_len: match (max, base.exact_len) {
            (Some(m), Some(len)) if m == min => Some(len.saturating_mul(min as usize)),
            _ => None,
        },
        first_cats: base.first_cats,
        last_cats: base.last_cats,
        prefix_asserts: base.prefix_asserts,
        suffix_asserts: base.suffix_asserts,
        has_anchor: base.has_anchor,
    })
}

fn literal_info(bytes: &[u8]) -> HirInfo {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let chars: Vec<char> = text.chars().collect();
        let segments: Vec<&str> = text.split('.').collect();
        let run = segments.iter().map(|s| s.len()).max().unwrap_or(0);
        return finalize(HirInfo {
            dead: chars.iter().any(|c| !domain_char(*c)),
            min_len: cap254(chars.len()),
            min_bytes: cap254(text.len()),
            can_consume: !chars.is_empty(),
            empty_only: chars.is_empty(),
            never_dot: !text.contains('.'),
            has_dot_always: text.contains('.'),
            starts_dot: chars.first().is_none_or(|c| *c == '.'),
            starts_hyphen: chars.first().is_none_or(|c| *c == '-'),
            ends_dot: chars.last().is_none_or(|c| *c == '.'),
            ends_hyphen: chars.last().is_none_or(|c| *c == '-'),
            has_double_dot: text.contains(".."),
            has_hyphen_dot: text.contains("-."),
            has_dot_hyphen: text.contains(".-"),
            run_bytes: cap254(run),
            prefix_run_bytes: cap254(segments.first().map_or(0, |s| s.len())),
            suffix_run_bytes: cap254(segments.last().map_or(0, |s| s.len())),
            last_label_digits: segments
                .last()
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())),
            chars_all_digits: chars.iter().all(|c| c.is_ascii_digit()),
            chars_all_hex: chars.iter().all(|c| c.is_ascii_hexdigit()),
            first_zero: chars.first().is_none_or(|c| *c == '0'),
            first_x: chars.first().is_none_or(|c| matches!(c, 'x' | 'X')),
            second_x: chars.get(1).is_none_or(|c| matches!(c, 'x' | 'X')),
            tail1_hex: chars.iter().skip(1).all(|c| c.is_ascii_hexdigit()),
            tail2_hex: chars.iter().skip(2).all(|c| c.is_ascii_hexdigit()),
            exact_len: Some(chars.len()),
            first_cats: chars.first().map_or(0, |c| char_cat(*c)),
            last_cats: chars.last().map_or(0, |c| char_cat(*c)),
            ..EMPTY_INFO
        });
    }
    // Invalid UTF-8 literal: bytes that can never appear
    // in UTF-8 text (C0/C1/F5..=FF) or a non-domain ASCII
    // byte are dead; a fragment that could join with
    // neighbouring bytes to form a domain char stays live
    // with conservative guarantees. Adjacent literals are
    // merged before this is called (see `flatten_atoms`),
    // so a split `(?-u)\xC2(?-u)\xA9` is judged as ©.
    let has_high = bytes.iter().any(|b| *b >= 0x80);
    let segments: Vec<&[u8]> = bytes.split(|b| *b == b'.').collect();
    let edge_cats = |byte: Option<&u8>| match byte {
        None => 0,
        Some(b) if b.is_ascii() => char_cat(*b as char),
        Some(_) => CAT_NONWORD | CAT_UNICODE_WORD,
    };
    finalize(HirInfo {
        dead: bytes.iter().any(|b| {
            matches!(*b, 0xC0 | 0xC1 | 0xF5..=0xFF) || (b.is_ascii() && !domain_char(*b as char))
        }),
        min_len: 0,
        min_bytes: cap254(bytes.len()),
        can_consume: !bytes.is_empty(),
        empty_only: bytes.is_empty(),
        never_dot: !bytes.contains(&b'.'),
        has_dot_always: bytes.contains(&b'.'),
        starts_dot: bytes.first().is_none_or(|b| *b == b'.'),
        starts_hyphen: bytes.first().is_none_or(|b| *b == b'-'),
        ends_dot: bytes.last().is_none_or(|b| *b == b'.'),
        ends_hyphen: bytes.last().is_none_or(|b| *b == b'-'),
        has_double_dot: bytes.windows(2).any(|w| w == b".."),
        has_hyphen_dot: bytes.windows(2).any(|w| w == b"-."),
        has_dot_hyphen: bytes.windows(2).any(|w| w == b".-"),
        run_bytes: cap254(segments.iter().map(|s| s.len()).max().unwrap_or(0)),
        prefix_run_bytes: cap254(segments.first().map_or(0, |s| s.len())),
        suffix_run_bytes: cap254(segments.last().map_or(0, |s| s.len())),
        last_label_digits: segments
            .last()
            .is_some_and(|s| !s.is_empty() && s.iter().all(|b| b.is_ascii_digit())),
        chars_all_digits: bytes.iter().all(|b| b.is_ascii_digit()),
        chars_all_hex: bytes.iter().all(|b| b.is_ascii_hexdigit()),
        first_zero: bytes.first().is_none_or(|b| *b == b'0'),
        first_x: bytes.first().is_none_or(|b| matches!(*b, b'x' | b'X')),
        second_x: !has_high,
        tail1_hex: !has_high,
        tail2_hex: !has_high,
        exact_len: None,
        first_cats: edge_cats(bytes.first()),
        last_cats: edge_cats(bytes.last()),
        ..EMPTY_INFO
    })
}

/// Merged codepoint intervals of `domain_char`, tagged
/// with the word category (`char_cat`) so a whole
/// interval segment can be summarized in O(1), built
/// once per process and only when a Unicode class
/// actually needs intersecting (audit32 M32-2-1: the old
/// per-occurrence scan walked ~1.1M codepoints for a
/// class like `[^\w.-]` whose domain members are only
/// `-`/`.`/Nl/No, and ~140 repeats inside the pattern
/// cap multiplied that to ~1.5e8 checks; audit33
/// M33-2-1: per-char noting inside the intersection
/// still cost ~8k notes for a 16k-codepoint CJK class,
/// multiplied by entry count in bulk sets).
fn domain_intervals() -> &'static [(u32, u32, u8)] {
    static INTERVALS: std::sync::OnceLock<Vec<(u32, u32, u8)>> = std::sync::OnceLock::new();
    INTERVALS.get_or_init(|| {
        let mut intervals: Vec<(u32, u32, u8)> = Vec::new();
        for cp in 0..=0x10FFFFu32 {
            let Some(c) = char::from_u32(cp) else {
                continue;
            };
            if domain_char(c) {
                let cat = char_cat(c);
                match intervals.last_mut() {
                    Some((_, end, last_cat)) if *end + 1 == cp && *last_cat == cat => {
                        *end = cp;
                    }
                    _ => intervals.push((cp, cp, cat)),
                }
            }
        }
        intervals
    })
}

/// Does any domain char lie in `lo..=hi`? Interval-table
/// lookup for the byte-run UTF-8 completion check.
fn domain_char_in(lo: u32, hi: u32) -> bool {
    let intervals = domain_intervals();
    let idx = intervals.partition_point(|&(_, end, _)| end < lo);
    intervals.get(idx).is_some_and(|&(start, _, _)| start <= hi)
}

fn class_info(judge: &mut Judge, class: &regex_syntax::hir::Class) -> HirInfo {
    use regex_syntax::hir::Class;
    // audit32 M32-2-1: identical range sets share one
    // summary; a pattern repeating `[^\w.-]` pays once.
    let key = match class {
        Class::Unicode(cls) => ClassKey::Unicode(
            cls.ranges()
                .iter()
                .map(|r| (r.start() as u32, r.end() as u32))
                .collect(),
        ),
        Class::Bytes(cls) => {
            ClassKey::Bytes(cls.ranges().iter().map(|r| (r.start(), r.end())).collect())
        }
    };
    if let Some(info) = judge.class_cache.get(&key) {
        return *info;
    }
    // Domain members of the class, summarized by the
    // subset predicates the composition needs.
    #[derive(Clone, Copy)]
    struct Summary {
        has_domain: bool,
        all_digits: bool,
        all_hex: bool,
        all_dot: bool,
        all_hyphen: bool,
        all_zero: bool,
        all_x: bool,
        cats: u8,
        min_bytes: usize,
        noted: usize,
    }
    impl Summary {
        fn note(&mut self, c: char) {
            self.has_domain = true;
            self.noted += 1;
            self.all_digits &= c.is_ascii_digit();
            self.all_hex &= c.is_ascii_hexdigit();
            self.all_dot &= c == '.';
            self.all_hyphen &= c == '-';
            self.all_zero &= c == '0';
            // audit32 L32-6-2: `x|X`, matching the literal
            // summary (a `(?i)[x]` class carries both).
            self.all_x &= matches!(c, 'x' | 'X');
            self.cats |= char_cat(c);
            self.min_bytes = self.min_bytes.min(c.len_utf8());
        }
        /// Batch-note a whole domain-alphabet interval
        /// segment `lo..=hi` (every codepoint in it is a
        /// domain char of category `cat`): the same
        /// summary `note` would reach char by char, in
        /// O(1). Each `all_*` predicate is "segment is a
        /// subset of the tiny member set", checked by
        /// overlap count; `min_bytes` is at `lo` (UTF-8
        /// length is monotone in codepoint).
        fn note_segment(&mut self, lo: u32, hi: u32, cat: u8) {
            fn subset(lo: u32, hi: u32, members: &[(u32, u32)]) -> bool {
                let covered: u64 = members
                    .iter()
                    .map(|&(a, b)| {
                        let (a, b) = (a.max(lo), b.min(hi));
                        if a <= b { u64::from(b - a) + 1 } else { 0 }
                    })
                    .sum();
                covered == u64::from(hi - lo) + 1
            }
            self.has_domain = true;
            self.noted += (hi - lo + 1) as usize;
            self.all_digits &= subset(lo, hi, &[(b'0' as u32, b'9' as u32)]);
            self.all_hex &= subset(
                lo,
                hi,
                &[
                    (b'0' as u32, b'9' as u32),
                    (b'a' as u32, b'f' as u32),
                    (b'A' as u32, b'F' as u32),
                ],
            );
            self.all_dot &= subset(lo, hi, &[(b'.' as u32, b'.' as u32)]);
            self.all_hyphen &= subset(lo, hi, &[(b'-' as u32, b'-' as u32)]);
            self.all_zero &= subset(lo, hi, &[(b'0' as u32, b'0' as u32)]);
            self.all_x &= subset(
                lo,
                hi,
                &[(b'x' as u32, b'x' as u32), (b'X' as u32, b'X' as u32)],
            );
            self.cats |= cat;
            if let Some(c) = char::from_u32(lo) {
                self.min_bytes = self.min_bytes.min(c.len_utf8());
            }
        }
        fn resolved(&self) -> bool {
            self.has_domain
                && !self.all_digits
                && !self.all_hex
                && !self.all_dot
                && !self.all_hyphen
                && !self.all_zero
                && !self.all_x
                && self.cats == CAT_ALL
                && self.min_bytes == 1
        }
        /// Past the scan cap every `all_*` predicate is
        /// necessarily already false (their member sets
        /// are tiny: digits/hex/dot/hyphen/zero/x), and
        /// forcing `cats` full / `min_bytes` 1 only ever
        /// widens feasibility and shrinks length
        /// guarantees -- the live direction, never a kill.
        fn capped(&mut self) -> bool {
            if self.noted > CLASS_SCAN_CAP {
                self.cats = CAT_ALL;
                self.min_bytes = 1;
                true
            } else {
                false
            }
        }
    }
    let mut sum = Summary {
        has_domain: false,
        all_digits: true,
        all_hex: true,
        all_dot: true,
        all_hyphen: true,
        all_zero: true,
        all_x: true,
        cats: 0,
        min_bytes: usize::MAX,
        noted: 0,
    };
    let (never_dot, exact_len, min_len) = match class {
        Class::Unicode(cls) => {
            let ranges = cls.ranges();
            let total: u64 = ranges
                .iter()
                .map(|r| u64::from(r.end() as u32 - r.start() as u32) + 1)
                .sum();
            if total <= 256 {
                // Small class: direct scan, no need to
                // build the interval table for it.
                'scan: for range in ranges {
                    for cp in range.start() as u32..=range.end() as u32 {
                        let Some(c) = char::from_u32(cp) else {
                            continue;
                        };
                        if domain_char(c) {
                            sum.note(c);
                            if sum.resolved() || sum.capped() {
                                break 'scan;
                            }
                        }
                    }
                }
                judge.charge(total as usize);
            } else {
                // Intersect with the domain alphabet and
                // batch-note each interval segment
                // (audit33 M33-2-1): cost is segment
                // count, not domain-member count -- the
                // crafted 53-class pattern of 16k-wide
                // CJK classes drops from ~43万 notes to
                // ~53 segment notes. Ranges are disjoint
                // and sorted, so the interval cursor only
                // moves forward: examined intervals are
                // O(intervals + ranges) per class, and
                // that is what gets charged.
                let intervals = domain_intervals();
                let mut examined = ranges.len();
                // Binary-search the first interval that can
                // intersect instead of rescanning the prefix
                // per class: the crafted 53 CJK classes each
                // linearly skipped ~400 intervals below
                // U+4E00 (work 21307 for one pattern, most
                // of it prefix skipping, not segments).
                // Charge a flat 16 for the search steps
                // (interval table is well under 2^16).
                let mut i = match ranges.first() {
                    Some(first) => {
                        examined += 16;
                        intervals.partition_point(|&(_, end, _)| end < first.start() as u32)
                    }
                    None => 0,
                };
                'scan: for range in ranges {
                    let (lo, hi) = (range.start() as u32, range.end() as u32);
                    while i < intervals.len() && intervals[i].1 < lo {
                        i += 1;
                        examined += 1;
                    }
                    let mut j = i;
                    while j < intervals.len() && intervals[j].0 <= hi {
                        examined += 1;
                        let seg_lo = intervals[j].0.max(lo);
                        let seg_hi = intervals[j].1.min(hi);
                        if seg_lo <= seg_hi {
                            sum.note_segment(seg_lo, seg_hi, intervals[j].2);
                            // No capped() early stop here:
                            // segment count is bounded by the
                            // interval table, so scanning to
                            // the end keeps the summary exact.
                            // capped() widening cats to full
                            // after one 16k-wide single-category
                            // segment (noted > cap in one note)
                            // lost the dead verdict for e.g.
                            // `^[CJK]\B\.com$`.
                            if sum.resolved() {
                                break 'scan;
                            }
                        }
                        j += 1;
                    }
                }
                judge.charge(examined);
            }
            (
                !ranges.iter().any(|r| r.start() <= '.' && '.' <= r.end()),
                Some(1),
                1,
            )
        }
        Class::Bytes(cls) => {
            // A byte >= 0x80 may be one byte of a UTF-8
            // domain char; bytes that can never appear in
            // UTF-8 (C0/C1/F5..=FF) cannot. Whether a run
            // of such byte atoms can only assemble a non-domain
            // char is rechecked at the concat layer
            // (audit32 M32-2-3, `byte_run_dead`).
            let mut has_high = false;
            for range in cls.ranges() {
                for b in range.start()..=range.end() {
                    if b.is_ascii() {
                        if domain_char(b as char) {
                            sum.note(b as char);
                        }
                    } else if !matches!(b, 0xC0 | 0xC1 | 0xF5..=0xFF) {
                        has_high = true;
                        sum.has_domain = true;
                        sum.all_digits = false;
                        sum.all_hex = false;
                        sum.all_dot = false;
                        sum.all_hyphen = false;
                        sum.all_zero = false;
                        sum.all_x = false;
                        sum.cats |= CAT_NONWORD | CAT_UNICODE_WORD;
                        sum.min_bytes = sum.min_bytes.min(1);
                    }
                }
            }
            judge.charge(256);
            let never_dot = !cls
                .ranges()
                .iter()
                .any(|r| r.start() <= b'.' && b'.' <= r.end());
            (
                never_dot,
                if has_high { None } else { Some(1) },
                if has_high { 0 } else { 1 },
            )
        }
    };
    let min_bytes = if sum.has_domain { sum.min_bytes } else { 1 };
    let info = finalize(HirInfo {
        dead: !sum.has_domain,
        min_len,
        min_bytes,
        can_consume: true,
        empty_only: false,
        never_dot,
        has_dot_always: sum.all_dot && sum.has_domain,
        starts_dot: sum.all_dot,
        starts_hyphen: sum.all_hyphen,
        ends_dot: sum.all_dot,
        ends_hyphen: sum.all_hyphen,
        run_bytes: if never_dot { min_bytes } else { 0 },
        prefix_run_bytes: if never_dot { min_bytes } else { 0 },
        suffix_run_bytes: if never_dot { min_bytes } else { 0 },
        last_label_digits: sum.all_digits && sum.has_domain,
        chars_all_digits: sum.all_digits,
        chars_all_hex: sum.all_hex,
        first_zero: sum.all_zero,
        first_x: sum.all_x,
        exact_len,
        first_cats: sum.cats,
        last_cats: sum.cats,
        ..EMPTY_INFO
    });
    judge.class_cache.insert(key, info);
    info
}

/// One flattened concat atom: captures and nested concats
/// are expanded (audit31 M31-R2: `^(?:$)` / `(?:\b)\B`
/// hid anchors and boundaries one group deep from the old
/// direct-child scan), adjacent literals merged so split
/// UTF-8 fragments are judged whole.
enum Atom<'a> {
    Literal(Vec<u8>),
    Node(&'a regex_syntax::hir::Hir),
}

fn flatten_atoms<'a>(hir: &'a regex_syntax::hir::Hir, atoms: &mut Vec<Atom<'a>>) {
    use regex_syntax::hir::HirKind;
    match hir.kind() {
        HirKind::Capture(cap) => flatten_atoms(&cap.sub, atoms),
        HirKind::Concat(parts) => {
            for part in parts {
                flatten_atoms(part, atoms);
            }
        }
        HirKind::Literal(lit) => {
            if let Some(Atom::Literal(bytes)) = atoms.last_mut() {
                bytes.extend_from_slice(&lit.0);
            } else {
                atoms.push(Atom::Literal(lit.0.to_vec()));
            }
        }
        _ => atoms.push(Atom::Node(hir)),
    }
}

fn atom_info(
    judge: &mut Judge,
    atom: &Atom<'_>,
    before_mandatory: bool,
    after_mandatory: bool,
) -> HirInfo {
    match atom {
        Atom::Literal(bytes) => {
            judge.charge(bytes.len());
            literal_info(bytes)
        }
        Atom::Node(hir) => hir_info(judge, hir, before_mandatory, after_mandatory),
    }
}

/// Byte set of an atom that consumes a fixed number of
/// bytes with known per-position choices: a literal
/// (singleton per byte), a byte class (one byte), or a
/// Unicode class whose members are all ASCII (one byte).
/// `None` for anything else (alternation, non-exact
/// repetition, non-ASCII class), which breaks a byte run.
///
/// audit33 L33-2-1: zero-width atoms (look assertions,
/// empty) are transparent -- `Some` of no bytes -- so a
/// separator spelling like `(?-u)[\xC2]\b(?-u)[\xA9]`
/// or `[\xC2](?:)[\xA9]` no longer breaks the run and
/// dodges the DP (the assertion itself is judged by
/// `concat_scan_dead`; it can only restrict the byte
/// sequence further, never rescue a non-domain
/// assembly). Exact repetitions (`{1}`, and `{n}` up to
/// a bounded expansion) unwrap to their sub-atom's sets
/// repeated, likewise for captures/concats inside them.
fn atom_byte_sets(atom: &Atom<'_>) -> Option<Vec<[u64; 4]>> {
    fn set_of(bytes: impl Iterator<Item = u8>) -> [u64; 4] {
        let mut set = [0u64; 4];
        for b in bytes {
            set[usize::from(b) / 64] |= 1u64 << (b % 64);
        }
        set
    }
    fn hir_byte_sets(hir: &regex_syntax::hir::Hir) -> Option<Vec<[u64; 4]>> {
        use regex_syntax::hir::{Class, HirKind};
        /// Bound on exact-repetition expansion so a short
        /// pattern cannot materialise an unbounded run;
        /// past it the run breaks (conservative live).
        const MAX_EXPANDED_SETS: usize = 1024;
        match hir.kind() {
            HirKind::Empty | HirKind::Look(_) => Some(Vec::new()),
            HirKind::Literal(lit) => Some(lit.0.iter().map(|b| set_of([*b].into_iter())).collect()),
            HirKind::Class(Class::Bytes(cls)) => Some(vec![set_of(
                cls.ranges().iter().flat_map(|r| r.start()..=r.end()),
            )]),
            HirKind::Class(Class::Unicode(cls))
                if cls.ranges().iter().all(|r| r.end() <= '\u{7f}') =>
            {
                Some(vec![set_of(
                    cls.ranges()
                        .iter()
                        .flat_map(|r| (r.start() as u32)..=(r.end() as u32))
                        .map(|cp| cp as u8),
                )])
            }
            HirKind::Capture(cap) => hir_byte_sets(&cap.sub),
            HirKind::Concat(parts) => {
                let mut sets = Vec::new();
                for part in parts {
                    sets.extend(hir_byte_sets(part)?);
                    if sets.len() > MAX_EXPANDED_SETS {
                        return None;
                    }
                }
                Some(sets)
            }
            HirKind::Repetition(rep) if rep.max == Some(rep.min) => {
                if rep.min == 0 {
                    return Some(Vec::new());
                }
                let base = hir_byte_sets(&rep.sub)?;
                let total = base.len().checked_mul(rep.min as usize)?;
                if total > MAX_EXPANDED_SETS {
                    return None;
                }
                let mut sets = Vec::with_capacity(total);
                for _ in 0..rep.min {
                    sets.extend_from_slice(&base);
                }
                Some(sets)
            }
            _ => None,
        }
    }
    match atom {
        Atom::Literal(bytes) => Some(bytes.iter().map(|b| set_of([*b].into_iter())).collect()),
        Atom::Node(hir) => hir_byte_sets(hir),
    }
}

/// audit32 M32-2-3: a maximal run of byte-determined
/// atoms in a concat is mandatory and byte-aligned, so
/// recheck the combination: `(?-u)[\xC2][\xA9]` only
/// assembles ©, `(?-u)[\xC2][\x80-\x9F]` only C1
/// controls -- each byte looked conservatively live to
/// the per-atom class summary, the assembled char is
/// provably non-domain. UTF-8 decoder DP over the byte
/// choices; a completed char must be a domain char.
///
/// Soundness guards (prefer a miss over a kill): the run
/// must contain a high byte (pure-ASCII runs are already
/// judged per atom), and its first byte choices must
/// contain no continuation byte -- otherwise a preceding
/// atom could supply the lead byte (e.g. an alternation
/// of lead bytes before `(?-u)[\xA9]`, which can
/// assemble é) and the run need not start at a char
/// boundary. Ending mid-char is allowed when the
/// partial char can still complete to a domain char,
/// since following atoms may supply the continuation.
fn byte_run_dead(judge: &mut Judge, atoms: &[Atom<'_>]) -> bool {
    let mut i = 0;
    while i < atoms.len() {
        let Some(first) = atom_byte_sets(&atoms[i]) else {
            i += 1;
            continue;
        };
        let mut run: Vec<[u64; 4]> = first;
        let mut j = i + 1;
        while j < atoms.len() {
            let Some(sets) = atom_byte_sets(&atoms[j]) else {
                break;
            };
            run.extend(sets);
            j += 1;
        }
        i = j;
        let has_high = run.iter().any(|set| set[2] != 0 || set[3] != 0);
        if !has_high || run.is_empty() {
            continue;
        }
        // First byte must not be a possible continuation.
        let first_set = run[0];
        let cont_possible =
            (0x80u8..=0xBF).any(|b| first_set[usize::from(b) / 64] >> (b % 64) & 1 == 1);
        if cont_possible {
            continue;
        }
        // Decoder states: (continuations still needed,
        // codepoint bits so far, minimum codepoint for
        // this sequence length -- overlong guard).
        let mut states: HashSet<(u8, u32, u32)> = HashSet::from([(0, 0, 0)]);
        for set in &run {
            let mut next: HashSet<(u8, u32, u32)> = HashSet::new();
            for &(needed, cp, lower) in &states {
                for (word, &word_bits) in set.iter().enumerate() {
                    let mut bits = word_bits;
                    while bits != 0 {
                        let b = (word * 64 + bits.trailing_zeros() as usize) as u8;
                        bits &= bits - 1;
                        judge.charge(1);
                        if judge.exceeded {
                            return false;
                        }
                        if needed == 0 {
                            match b {
                                0x00..=0x7F => {
                                    if domain_char(b as char) {
                                        next.insert((0, 0, 0));
                                    }
                                }
                                0xC2..=0xDF => {
                                    next.insert((1, u32::from(b & 0x1F), 0x80));
                                }
                                0xE0..=0xEF => {
                                    next.insert((2, u32::from(b & 0x0F), 0x800));
                                }
                                0xF0..=0xF4 => {
                                    next.insert((3, u32::from(b & 0x07), 0x1_0000));
                                }
                                _ => {}
                            }
                        } else if (0x80..=0xBF).contains(&b) {
                            let cp = (cp << 6) | u32::from(b & 0x3F);
                            if needed == 1 {
                                if cp >= lower && char::from_u32(cp).is_some_and(domain_char) {
                                    next.insert((0, 0, 0));
                                }
                            } else {
                                next.insert((needed - 1, cp, lower));
                            }
                        }
                    }
                }
            }
            states = next;
            if states.is_empty() {
                return true;
            }
        }
        // Live iff some state ends at a char boundary or
        // mid-char with a domain completion still open.
        let live = states.iter().any(|&(needed, cp, lower)| {
            if needed == 0 {
                return true;
            }
            let shift = 6 * u32::from(needed);
            let lo = (cp << shift).max(lower);
            let hi = (((cp + 1) << shift) - 1).min(0x10FFFF);
            lo <= hi && domain_char_in(lo, hi)
        });
        if !live {
            return true;
        }
    }
    false
}

/// Assertion scan over flattened atoms: constraints
/// pending at the current position must be feasible
/// against the mandatory neighbouring chars, and an
/// at-start/at-end assertion must not sit after/before
/// mandatory consumption.
fn concat_scan_dead(infos: &[HirInfo], before_mandatory: bool, after_mandatory: bool) -> bool {
    let suffix_mandatory = suffix_mandatory(infos);
    let mut pending = LookConstraints::NONE;
    let mut prev_cats = CAT_ALL;
    let mut mandatory_before = before_mandatory;
    for (i, info) in infos.iter().enumerate() {
        if info.dead {
            return true;
        }
        pending = pending.merge(info.prefix_asserts);
        let mandatory_after = suffix_mandatory[i] || after_mandatory;
        if pending.at_start && mandatory_before {
            return true;
        }
        if info.empty_only {
            pending = pending.merge(info.suffix_asserts);
            if (pending.at_start && mandatory_before)
                || (pending.at_end && mandatory_after)
                || !pending.feasible(prev_cats, CAT_ALL)
            {
                return true;
            }
            continue;
        }
        if info.min_len > 0 {
            if (pending.at_end && (mandatory_after || info.min_len > 0))
                || !pending.feasible(prev_cats, info.first_cats)
            {
                return true;
            }
            prev_cats = info.last_cats;
            mandatory_before = true;
            pending = info.suffix_asserts;
            if pending.at_start
                || (pending.at_end && mandatory_after)
                || !pending.feasible(prev_cats, CAT_ALL)
            {
                return true;
            }
        } else {
            // May consume or match empty: dead only when
            // both scenarios contradict the pending
            // assertions. Afterwards the position is
            // ambiguous, so pending constraints reset
            // (conservative: shapes that need the
            // disjunction tracked stay live).
            let empty_pending = pending.merge(info.suffix_asserts);
            let empty_ok = !(empty_pending.at_start && mandatory_before)
                && !(empty_pending.at_end && mandatory_after)
                && empty_pending.feasible(prev_cats, CAT_ALL);
            let consume_ok = !pending.at_end && pending.feasible(prev_cats, info.first_cats);
            if !empty_ok && !consume_ok {
                return true;
            }
            prev_cats |= info.last_cats;
            pending = LookConstraints::NONE;
        }
    }
    (pending.at_start && mandatory_before)
        || (pending.at_end && after_mandatory)
        || !pending.feasible(prev_cats, CAT_ALL)
}

/// `suffix_mandatory[i]` = some atom after `i` consumes
/// mandatorily. Reverse scan (audit32 M32-2-1: the old
/// per-index rescan was O(n^2) in atom count).
fn suffix_mandatory(infos: &[HirInfo]) -> Vec<bool> {
    let mut out = vec![false; infos.len()];
    let mut seen = false;
    for i in (0..infos.len()).rev() {
        out[i] = seen;
        seen |= infos[i].min_len > 0;
    }
    out
}

fn concat_info(
    judge: &mut Judge,
    parts: &[regex_syntax::hir::Hir],
    before_mandatory: bool,
    after_mandatory: bool,
) -> HirInfo {
    let mut atoms = Vec::new();
    for part in parts {
        flatten_atoms(part, &mut atoms);
    }
    judge.charge(atoms.len());
    // Base infos first; only anchored atoms are
    // recomputed with their mandatory-consumption context
    // (memoized per node+context, audit32 M32-2-1).
    let mut infos: Vec<HirInfo> = atoms
        .iter()
        .map(|a| atom_info(judge, a, false, false))
        .collect();
    let suffix_mandatory = suffix_mandatory(&infos);
    let mut mandatory_before = before_mandatory;
    for (i, atom) in atoms.iter().enumerate() {
        let ctx_after = after_mandatory || suffix_mandatory[i];
        if infos[i].has_anchor && (mandatory_before || ctx_after) {
            infos[i] = atom_info(judge, atom, mandatory_before, ctx_after);
        }
        if infos[i].min_len > 0 {
            mandatory_before = true;
        }
    }
    let mut summary = EMPTY_INFO;
    for info in &infos {
        summary = compose_concat(summary, *info);
    }
    if concat_scan_dead(&infos, before_mandatory, after_mandatory) || byte_run_dead(judge, &atoms) {
        summary.dead = true;
    }
    finalize(summary)
}

fn hir_info(
    judge: &mut Judge,
    hir: &regex_syntax::hir::Hir,
    before_mandatory: bool,
    after_mandatory: bool,
) -> HirInfo {
    use regex_syntax::hir::{HirKind, Look};
    if judge.exceeded {
        return EMPTY_INFO;
    }
    // audit32 M32-2-1 memo: the same subtree under the
    // same mandatory-consumption context is judged once.
    // Node identity is the HIR tree address; the tree
    // outlives the judge (owned by the parse result).
    let key = (
        hir as *const regex_syntax::hir::Hir as usize,
        before_mandatory,
        after_mandatory,
    );
    if let Some(info) = judge.memo.get(&key) {
        return *info;
    }
    judge.charge(1);
    let info = match hir.kind() {
        HirKind::Empty => EMPTY_INFO,
        HirKind::Literal(lit) => {
            judge.charge(lit.0.len());
            literal_info(&lit.0)
        }
        HirKind::Class(class) => class_info(judge, class),
        HirKind::Look(look) => {
            // Start-of-text/line after mandatory consumption
            // cannot hold (position > 0, previous domain
            // char is never '\n'); end is symmetric.
            let dead = match look {
                Look::Start | Look::StartLF | Look::StartCRLF => before_mandatory,
                Look::End | Look::EndLF | Look::EndCRLF => after_mandatory,
                _ => false,
            };
            let asserts = look_constraints(*look);
            HirInfo {
                dead,
                prefix_asserts: asserts,
                suffix_asserts: asserts,
                has_anchor: asserts.at_start || asserts.at_end,
                ..EMPTY_INFO
            }
        }
        HirKind::Capture(cap) => hir_info(judge, &cap.sub, before_mandatory, after_mandatory),
        HirKind::Repetition(rep) => {
            if rep.max == Some(0) {
                EMPTY_INFO
            } else {
                let base = hir_info(judge, &rep.sub, before_mandatory, after_mandatory);
                let mut iteration_dead = false;
                if rep.min >= 2 && base.min_len > 0 && !base.dead {
                    // Later iterations are preceded (and earlier
                    // ones followed) by mandatory consumption:
                    // `(^a){2}` / `(a$){2}`. Judge the first,
                    // last and (for 3+) middle iteration
                    // positions separately -- `(?:^a|a$){2}`
                    // matches "aa" and must stay live.
                    let first_dead =
                        base.has_anchor && hir_info(judge, &rep.sub, before_mandatory, true).dead;
                    let last_dead =
                        base.has_anchor && hir_info(judge, &rep.sub, true, after_mandatory).dead;
                    let middle_dead = rep.min >= 3
                        && base.has_anchor
                        && hir_info(judge, &rep.sub, true, true).dead;
                    // Assertion junction between iterations:
                    // `(?:a\b){2}` demands a boundary between
                    // two word chars.
                    let junction = base.suffix_asserts.merge(base.prefix_asserts);
                    let junction_dead = junction.at_start
                        || junction.at_end
                        || !junction.feasible(base.last_cats, base.first_cats);
                    iteration_dead = first_dead || last_dead || middle_dead || junction_dead;
                }
                if iteration_dead {
                    HirInfo {
                        dead: true,
                        ..EMPTY_INFO
                    }
                } else {
                    compose_repetition(base, rep.min, rep.max)
                }
            }
        }
        HirKind::Alternation(branches) => {
            // audit31 M31-R2: dead branches must not pollute
            // min_len / empty_only / structure guarantees
            // (`(?:[A-Z]|a{200})b{100}` took its min_len
            // from the dead branch and counted live).
            let live: Vec<HirInfo> = branches
                .iter()
                .map(|b| hir_info(judge, b, before_mandatory, after_mandatory))
                .filter(|info| !info.dead)
                .collect();
            finalize(compose_alternation(&live))
        }
        HirKind::Concat(parts) => concat_info(judge, parts, before_mandatory, after_mandatory),
    };
    if !judge.exceeded {
        judge.memo.insert(key, info);
    }
    info
}

impl DomainMatcher {
    pub fn exact(domain: &str) -> Self {
        // audit26 M3: leading dots are generator spelling, not
        // part of the host; pure dots normalize to empty = dead.
        Self::Exact(normalize_domain(domain.trim().trim_start_matches('.')))
    }

    pub fn suffix(domain: &str) -> Self {
        let domain = domain.trim();
        let domain = domain.strip_prefix("*.").unwrap_or(domain);
        Self::Suffix(normalize_domain(domain.trim_start_matches('.')))
    }

    /// audit26 M3: normalized-empty matcher never matches but
    /// used to count as a condition (invert => catch-all).
    pub fn is_dead(&self) -> bool {
        // audit27 M3 + audit28 M17: a matcher that can never
        // match a real (normalized, dot-separated) domain must
        // not count as a condition: invert would turn it into
        // a catch-all and a block rule would silently vanish.
        // Keyword(".") is NOT dead: it matches every dotted
        // domain (near-catch-all; entrances warn on it).
        fn bad_chars(v: &str) -> bool {
            // audit29 L07: ZWNJ/ZWJ and combining marks are
            // legal IDN label characters, not dead syntax.
            v.chars().any(|c| {
                !(c.is_alphanumeric()
                    || matches!(c, '-' | '_' | '.' | '\u{200c}' | '\u{200d}')
                    || matches!(c,
                        '\u{0300}'..='\u{036f}' // combining diacriticals
                        | '\u{0483}'..='\u{0489}'
                        | '\u{0591}'..='\u{05bd}' | '\u{05bf}' | '\u{05c1}'..='\u{05c2}'
                        | '\u{05c4}'..='\u{05c7}'
                        | '\u{0610}'..='\u{061a}' | '\u{064b}'..='\u{065f}'
                        | '\u{0670}' | '\u{06d6}'..='\u{06dc}'
                        | '\u{0e31}' | '\u{0e34}'..='\u{0e3a}' | '\u{0e47}'..='\u{0e4e}'
                        | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}'
                        | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}'))
            })
        }
        // audit29 L07: label/total limits are on the wire
        // (punycode) form; byte length mis-rejects unicode
        // labels whose punycode fits. ASCII keeps the exact
        // byte check, non-ASCII uses char count (conservative
        // live; punycode expansion is not computed here).
        fn over_limit(v: &str, limit: usize) -> bool {
            if v.is_ascii() {
                v.len() > limit
            } else {
                v.chars().count() > limit
            }
        }
        // audit32 M32-6-2 union: all-digit last label,
        // whole-name 0x-hex form, hyphen label edges and
        // (dotted) labels over 63 bytes are sniff-live
        // (SNI/HTTP/DNS names carry them), so exact/suffix
        // matchers requiring them can match sniffed
        // traffic and are not dead. What stays dead on
        // every surface: empty, empty label (`..`), bad
        // chars, total > 253. A dotless exact label over
        // 63 bytes stays dead: validate and DNS cap
        // labels at 63 and SNI/HTTP names contain a dot.
        match self {
            Self::Exact(v) => {
                let v = v.trim().trim_matches('.');
                v.is_empty()
                    || over_limit(v, 253)
                    || bad_chars(v)
                    || v.split('.').any(|label| label.is_empty())
                    || (!v.contains('.') && over_limit(v, 63))
            }
            Self::Suffix(v) => {
                let v = v.trim().trim_matches('.');
                v.is_empty()
                    || over_limit(v, 253)
                    || bad_chars(v)
                    || v.split('.').any(|label| label.is_empty())
            }
            // audit29 M03 + audit32 union: a keyword
            // segment over 63 bytes can appear inside a
            // sniffed SNI label, so only total length,
            // `..` and charset kill a keyword.
            Self::Keyword(v) => {
                v.is_empty() || v.contains("..") || bad_chars(v) || over_limit(v, 253)
            }
            // audit30 L30-6-1: Dotless is a contains match
            // against dotless hosts, so a numeric/hex
            // substring (dotless:12345 matching a12345) is
            // live; only length/charset can kill it. The
            // 63 cap stays: dotless hosts come from
            // validate/DNS single labels (SNI has a dot).
            Self::Dotless(v) => {
                v.is_empty() || v.contains('.') || bad_chars(v) || over_limit(v, 63)
            }
            // audit31 M31-R4: cached at construction; this
            // runs per packet and must not re-parse the HIR.
            Self::Regex(matcher) => matcher.dead,
        }
    }

    /// audit28 M06: near-catch-all shapes entrances must warn
    /// on (keyword "." matches every dotted domain; the regex
    /// spellings match essentially every domain).
    pub fn is_catch_all(&self) -> bool {
        match self {
            Self::Keyword(v) => v == ".",
            Self::Regex(matcher) => {
                let regex = &matcher.regex;
                let p = regex.as_str();
                // audit31 L31-2-2: the old 4-probe set both
                // false-warned on an exact alternation of
                // the probes themselves and missed
                // `^.{4,}$` (every domain of length >= 4,
                // but not the `a.b` probe). Probe a wider
                // set, and warn when every dotted probe or
                // every length>=4 probe matches.
                const DOTTED: &[&str] = &[
                    "a.b",
                    "x.y",
                    "example.com",
                    "www.example.co.uk",
                    "a.b.c.d",
                    "foo.bar",
                    "a1.b2",
                    "ab.cd",
                    "test.org",
                    "my-site.example.net",
                    "domain123.com",
                    "sub.domain.example.com",
                    "q.w.e.r",
                    "host-name.example.io",
                ];
                const DOTLESS: &[&str] = &["localhost", "host", "intranet", "server1"];
                matches!(
                    p,
                    ".*" | "^.*$"
                        | ".+"
                        | "^.+$"
                        | "[\\s\\S]*"
                        | "^[\\s\\S]*$"
                        | "[\\s\\S]+"
                        | "^[\\s\\S]+$"
                        | "^.*"
                        | ".*$"
                        | "^.+"
                        | ".+$"
                ) || DOTTED.iter().all(|probe| regex.is_match(probe))
                    || DOTTED
                        .iter()
                        .chain(DOTLESS)
                        .filter(|probe| probe.len() >= 4)
                        .all(|probe| regex.is_match(probe))
            }
            _ => false,
        }
    }

    pub fn warn_if_catch_all(&self, entrance: &str) {
        if self.is_catch_all() {
            tracing::warn!(
                "{entrance}: domain matcher is a near catch-all (matches essentially every domain)"
            );
        }
    }

    pub fn keyword(keyword: &str) -> Self {
        let matcher = Self::Keyword(keyword.trim().to_ascii_lowercase());
        matcher.warn_if_catch_all("route domain keyword");
        matcher
    }

    pub fn dotless(keyword: &str) -> Self {
        Self::Dotless(keyword.trim().to_ascii_lowercase())
    }

    pub fn regex(pattern: &str) -> Result<Self> {
        Self::regex_budgeted(pattern, None)
    }

    /// `regex` charging judge work to a collection
    /// budget (audit33 M33-2-1, bulk entrances only).
    pub(crate) fn regex_budgeted(
        pattern: &str,
        budget: Option<&mut RegexJudgeBudget>,
    ) -> Result<Self> {
        // audit28 M03: dead regex beside true conditions
        // poisons the AND (invert => catch-all); refuse at
        // construction so every entrance is covered.
        let matcher = Self::regex_cached_budgeted(pattern, budget)?
            .with_context(|| format!("route domain regex {pattern:?} can never match a domain"))?;
        matcher.warn_if_catch_all("route domain regex");
        Ok(matcher)
    }

    /// Judge + compile once, caching the verdict in the
    /// matcher (audit31 M31-R4). `None` = judged dead:
    /// geosite lines drop it (counted warn by the
    /// caller), direct entrances loud-refuse it. Judge
    /// first (audit32 M32-2-3) so a dead byte-fragment
    /// spelling the &str compiler rejects as invalid
    /// UTF-8 is still classified dead instead of failing
    /// a whole geosite set with a compile error. A judge
    /// work-budget overflow is a loud error here too
    /// (audit32 M32-2-1), never a silently-live matcher.
    /// With a collection budget (audit33 M33-2-1) the
    /// pattern's judge work is charged to it -- dead
    /// patterns included, they cost the same judging --
    /// and an aggregate overflow is likewise loud, never
    /// a dropped line.
    fn regex_cached_budgeted(
        pattern: &str,
        budget: Option<&mut RegexJudgeBudget>,
    ) -> Result<Option<Self>> {
        // audit25 M1: an empty/whitespace regex matches every
        // domain; a written placeholder must not become catch-all.
        ensure!(
            !pattern.trim().is_empty(),
            "route domain regex must not be empty"
        );
        // The regex crate is linear-time (no ReDoS), but an unbounded
        // pattern from panel config still costs compile time/memory.
        ensure!(
            pattern.len() <= 1024,
            "route domain regex is too long ({} bytes)",
            pattern.len()
        );
        let (dead, work) = regex_never_matches_with_work(pattern)?;
        if let Some(budget) = budget {
            budget.charge(work)?;
        }
        if dead {
            return Ok(None);
        }
        Ok(Some(Self::Regex(Box::new(RegexMatcher {
            regex: Regex::new(pattern)?,
            dead: false,
        }))))
    }

    pub fn wildcard(pattern: &str) -> Result<Self> {
        Self::wildcard_budgeted(pattern, None)
    }

    pub(crate) fn wildcard_budgeted(
        pattern: &str,
        budget: Option<&mut RegexJudgeBudget>,
    ) -> Result<Self> {
        // audit26 M3: "*."/"*.." is an empty suffix, not "*".
        let raw = pattern.trim();
        ensure!(
            !(raw.trim_end_matches('.') == "*" && raw.ends_with('.')),
            "empty route domain wildcard suffix"
        );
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
        Self::regex_budgeted(&regex, budget)
    }

    pub fn clash_wildcard(pattern: &str) -> Result<Self> {
        Self::clash_wildcard_budgeted(pattern, None)
    }

    pub(crate) fn clash_wildcard_budgeted(
        pattern: &str,
        budget: Option<&mut RegexJudgeBudget>,
    ) -> Result<Self> {
        let raw = pattern.trim();
        // audit28 M04: "+."/"+.."/"+.?" placeholders: normalize
        // would strip the trailing dot and leave Exact("+").
        if let Some(rest) = raw.strip_prefix('+') {
            ensure!(
                !rest.trim_matches('.').is_empty()
                    && !rest.trim_matches('.').chars().all(|c| c == '?'),
                "empty clash + domain wildcard"
            );
        }
        ensure!(
            !(raw.trim_end_matches('.') == "*" && raw.ends_with('.')),
            "empty clash domain wildcard suffix"
        );
        // audit29 L08: `..example.com` / `+..example.com` /
        // `+.*.example.com` used to be silently rescued into
        // a wider suffix; a doubled dot or a wildcard inside
        // the +-suffix is a typo, refuse it loudly.
        ensure!(
            !raw.contains(".."),
            "clash domain wildcard contains an empty label: {raw}"
        );
        if let Some(rest) = raw.strip_prefix("+.") {
            ensure!(
                !rest.contains('*') && !rest.contains('?'),
                "clash + domain wildcard must be a plain suffix: {raw}"
            );
        }
        // audit26 M3: a single leading dot is clash subdomain-
        // only spelling; normalize_domain would strip it.
        let pattern = if raw.starts_with('.') {
            format!(".{}", normalize_domain(raw))
        } else {
            normalize_domain(pattern)
        };
        ensure!(
            !pattern.trim_matches('.').is_empty(),
            "empty clash domain wildcard"
        );
        if let Some(domain) = pattern.strip_prefix("+.") {
            ensure!(
                !domain.trim_matches('.').is_empty(),
                "empty clash + domain wildcard"
            );
            let matcher = Self::suffix(domain);
            ensure!(!matcher.is_dead(), "dead clash + domain wildcard");
            return Ok(matcher);
        }
        if let Some(domain) = pattern.strip_prefix('.') {
            ensure!(
                !domain.trim_matches('.').is_empty(),
                "empty clash . domain wildcard"
            );
            return Self::regex_budgeted(&format!(r"^.+\.{}$", regex::escape(domain)), budget);
        }
        if pattern.contains('*') {
            // audit29 L06: `*.*` / `*?` cover essentially
            // every real domain but dodge the probe warn.
            if pattern.chars().all(|c| matches!(c, '*' | '?' | '+' | '.')) {
                tracing::warn!(
                    "clash domain wildcard {raw:?} is a near catch-all (matches essentially every domain)"
                );
            }
            let mut regex = String::from("^");
            for ch in pattern.chars() {
                match ch {
                    '*' => regex.push_str("[^.]+"),
                    _ => regex.push_str(&regex::escape(&ch.to_string())),
                }
            }
            regex.push('$');
            return Self::regex_budgeted(&regex, budget);
        }
        let matcher = Self::exact(&pattern);
        ensure!(!matcher.is_dead(), "dead clash domain wildcard");
        Ok(matcher)
    }

    pub fn from_prefixed(value: &str) -> Result<Option<Self>> {
        Self::from_prefixed_budgeted(value, None)
    }

    pub(crate) fn from_prefixed_budgeted(
        value: &str,
        budget: Option<&mut RegexJudgeBudget>,
    ) -> Result<Option<Self>> {
        let value = value.trim();
        if value.is_empty() {
            return Ok(None);
        }
        fn strip_ci<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
            value
                .get(..prefix.len())
                .filter(|head| head.eq_ignore_ascii_case(prefix))
                .map(|_| &value[prefix.len()..])
        }
        if let Some(pattern) = strip_ci(value, "regexp:").or_else(|| strip_ci(value, "regex:")) {
            // audit30 M30-2-2: judge and compile the same
            // string. A space after the colon is generator
            // spelling in geosite text, so trim once here;
            // direct regex entrances keep the loud dead
            // judgement for leading/trailing spaces.
            let pattern = pattern.trim();
            if pattern.is_empty() {
                return Ok(None);
            }
            // audit31 M31-R4: one compile + one judgement,
            // cached in the matcher; a dead line drops to
            // None (counted by add_geosite_lines) instead
            // of failing the whole set.
            let Some(matcher) = Self::regex_cached_budgeted(pattern, budget)? else {
                return Ok(None);
            };
            matcher.warn_if_catch_all("route domain regex");
            return Ok(Some(matcher));
        }
        if let Some(domain) = strip_ci(value, "full:").or_else(|| strip_ci(value, "domain_full:")) {
            // audit24 L12: empty domain is a dead matcher, not
            // a condition; None lets catch-all guards reject it.
            if domain.trim().is_empty() {
                return Ok(None);
            }
            let m = Self::exact(domain);
            return Ok((!m.is_dead()).then_some(m));
        }
        if let Some(domain) = strip_ci(value, "domain:").or_else(|| strip_ci(value, "suffix:")) {
            if domain.trim().is_empty() {
                return Ok(None);
            }
            let m = Self::suffix(domain);
            return Ok((!m.is_dead()).then_some(m));
        }
        if let Some(keyword) = strip_ci(value, "keyword:") {
            if keyword.trim().is_empty() {
                return Ok(None);
            }
            let m = Self::keyword(keyword);
            return Ok((!m.is_dead()).then_some(m));
        }
        if let Some(keyword) = strip_ci(value, "dotless:") {
            if keyword.trim().is_empty() {
                return Ok(None);
            }
            let m = Self::dotless(keyword);
            return Ok((!m.is_dead()).then_some(m));
        }
        if let Some(domain) = value.strip_prefix("*.") {
            if domain.trim().is_empty() {
                return Ok(None);
            }
            let m = Self::suffix(domain);
            return Ok((!m.is_dead()).then_some(m));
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
        let m = Self::exact(value);
        Ok((!m.is_dead()).then_some(m))
    }

    pub fn xray(value: &str) -> Result<Option<Self>> {
        let value = value.trim();
        if value.is_empty() {
            return Ok(None);
        }
        if let Some(name) = Self::geosite_name(value) {
            bail!("xray geosite {name} must be represented as a route set");
        }
        // audit25 M1: a recognized prefix with an empty value is a
        // placeholder (None), never a literal keyword dead matcher.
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
        ) || value.strip_prefix("*.").is_some();
        match Self::from_prefixed(value)? {
            Some(matcher) if prefixed => Ok(Some(matcher)),
            None if prefixed => Ok(None),
            _ => {
                let m = Self::keyword(value);
                Ok((!m.is_dead()).then_some(m))
            }
        }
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
            // An empty keyword must never match: `contains("")`
            // is true for every domain, so a blank rule entry
            // (panel/srs) would silently become a catch-all.
            Self::Keyword(keyword) => !keyword.is_empty() && domain.contains(keyword),
            Self::Dotless(keyword) => {
                !keyword.is_empty() && !domain.contains('.') && domain.contains(keyword)
            }
            Self::Regex(matcher) => matcher.regex.is_match(domain),
        }
    }
}

impl IpCidr {
    pub fn parse(value: &str) -> Result<Self> {
        Self::parse_inner(value, Some("route IP CIDR"))
    }

    /// audit31 L31-2-2: a source /0 is a source catch-all,
    /// not a destination one; warn with source wording so
    /// the log does not claim the rule matches every
    /// destination (and SRS source sets warn the same).
    /// Public so NodeRS's source entrances (xray `source`,
    /// sing-box-shaped `source_ip_cidr`) warn with the same
    /// source wording instead of the destination one.
    pub fn parse_source(value: &str) -> Result<Self> {
        Self::parse_inner(value, Some("route source IP CIDR"))
    }

    /// audit30 L30-2-2: /0 is the normal WireGuard
    /// allowed_ips full-tunnel spelling, not a route
    /// catch-all; those callers parse without the warn.
    pub(crate) fn parse_quiet(value: &str) -> Result<Self> {
        Self::parse_inner(value, None)
    }

    fn parse_inner(value: &str, warn_catch_all: Option<&str>) -> Result<Self> {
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
        // audit29 L06: a /0 CIDR is an IP catch-all; warn like
        // the domain near-catch-all shapes.
        if prefix == 0
            && let Some(kind) = warn_catch_all
        {
            tracing::warn!("{kind} {value} is a catch-all (matches every address)");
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

    /// Prefix length in unified 128-bit space (IPv4 CIDRs sit
    /// in the mapped block at +96). Longest-prefix comparisons
    /// across families must use this: raw, a mapped /96 beats
    /// an IPv4 /32 although it is far less specific.
    pub fn effective_prefix128(&self) -> u16 {
        if self.v6 {
            u16::from(self.prefix)
        } else {
            u16::from(self.prefix) + 96
        }
    }

    /// This CIDR as a range in unified 128-bit space: an IPv4
    /// CIDR maps to the IPv4-mapped block (`::ffff:a.b.c.d`,
    /// prefix + 96), an IPv6 CIDR keeps its raw range. Comparing
    /// in this space is exact for every prefix — the previous
    /// canonicalise-then-subtract-96 form turned a mapped CIDR
    /// with prefix < 96 into a v4 /0 (and dropped its non-mapped
    /// v6 part entirely).
    pub(crate) fn range128(&self) -> (u128, u128) {
        let (network, prefix) = if self.v6 {
            (
                u128::from_be_bytes(self.addr),
                u32::from(self.prefix.min(128)),
            )
        } else {
            let v4 = u32::from_be_bytes([self.addr[0], self.addr[1], self.addr[2], self.addr[3]]);
            (
                0xffff_0000_0000u128 | u128::from(v4),
                u32::from(self.prefix.min(32)) + 96,
            )
        };
        let host_bits = 128 - prefix;
        let mask = if host_bits == 128 {
            0
        } else {
            u128::MAX << host_bits
        };
        let from = network & mask;
        (from, from | !mask)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        // Canonicalise the address (mapped/translated forms fold
        // to IPv4, then re-expand into mapped space) so a mapped
        // loopback/private address cannot bypass an IPv4 CIDR
        // rule, and vice versa.
        let ip128 = match crate::srs::canonical_ip(ip) {
            IpAddr::V4(v4) => 0xffff_0000_0000u128 | u128::from(u32::from(v4)),
            IpAddr::V6(v6) => u128::from(v6),
        };
        let (from, to) = self.range128();
        from <= ip128 && ip128 <= to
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
            ensure!(port != 0, "route port must not be 0");
            return Ok(Self {
                start: port,
                end: port,
            });
        }
        let (start, end) = value
            .split_once(':')
            .or_else(|| value.split_once('-'))
            .ok_or_else(|| anyhow::anyhow!("invalid route port range {value}"))?;
        // audit28: sing-box port_range ":2000" / "2000:" have
        // an open end (0 / 65535).
        let start = if start.trim().is_empty() {
            0
        } else {
            start.trim().parse::<u16>()?
        };
        let end = if end.trim().is_empty() {
            u16::MAX
        } else {
            end.trim().parse::<u16>()?
        };
        ensure!(start <= end, "invalid route port range {value}");
        // audit29 L18: ":"/"-" (both ends open) is a
        // placeholder that compiled to the full port range,
        // and an end of 0 can never match; single "0" was
        // already rejected, keep the口径 consistent.
        ensure!(
            !matches!(value, ":" | "-"),
            "route port range {value} has both ends open"
        );
        ensure!(end != 0, "route port range {value} can never match");
        if start == 0 && end == u16::MAX {
            tracing::warn!("route port range {value} matches every port (near catch-all)");
        }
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
    let trimmed = domain.trim().trim_start_matches('.').trim_end_matches('.');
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
    // '#' starts a comment only at line start or after
    // whitespace; a '#' inside a token (regex/domain) is data.
    let line = match line.find(" #") {
        Some(index) => &line[..index],
        None if line.trim_start().starts_with('#') => "",
        None => line,
    }
    .trim();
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
    "192.0.2.0/24",
    "192.168.0.0/16",
    // Deprecated 6to4 relay anycast (audit13 L-03).
    "192.88.99.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
    // ::/96 covers unspecified, loopback and the deprecated
    // IPv4-compatible ::a.b.c.d form in one range.
    "::/96",
    "100::/64",
    // IETF special-purpose 2001::/23 (Teredo/benchmarking/AMT/
    // AS112/ORCHIDv2 2001:20::/28 etc.; audit13 L-03). No
    // ordinary global-unicast destination lives in here.
    "2001::/23",
    "2001:2::/48",
    // IPv6 documentation (RFC 9637) and SRv6 SIDs (RFC 9603):
    // never a legitimate proxy destination; in an SRv6 network
    // 5f00::/16 can reach internal segments.
    "3fff::/20",
    "5f00::/16",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
];

pub fn is_private_ip(ip: IpAddr) -> bool {
    match crate::srs::canonical_ip(ip) {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => {
            ip.is_unique_local()
                || ip.is_loopback()
                || ip.is_unicast_link_local()
                || embedded_ipv4s(ip).iter().any(|embedded| {
                    embedded.is_private() || embedded.is_loopback() || embedded.is_link_local()
                })
        }
    }
}

/// IPv4 addresses embedded in IPv6 translation prefixes:
/// NAT64 well-known `64:ff9b::/96` (RFC 6052, IPv4 in the last
/// 32 bits), NAT64 local-use `64:ff9b:1::/48` (RFC 6052 /48
/// encoding: IPv4 bits split around the reserved u octet at
/// bits 64..72; the contiguous-bits reading some translators
/// use is judged too, defence in depth), 6to4 `2002::/16`
/// (bits 16..48), and Teredo
/// `2001:0000::/32` (server IPv4 in bits 32..64, client
/// external IPv4 XOR-obfuscated in the last 32 bits). A
/// translator/relay would deliver to the embedded address, so
/// private-target guards must judge it, not just the outer
/// prefix — `64:ff9b::7f00:1` is 127.0.0.1 through a NAT64.
pub fn embedded_ipv4s(ip: std::net::Ipv6Addr) -> Vec<std::net::Ipv4Addr> {
    let octets = ip.octets();
    let v4 = |bytes: &[u8]| std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
    if octets[..12] == [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0] {
        return vec![v4(&octets[12..16])];
    }
    if octets[..6] == [0x00, 0x64, 0xff, 0x9b, 0x00, 0x01] {
        // RFC 6052 /48: [o6,o7] + u octet o8 + [o9,o10].
        let rfc = std::net::Ipv4Addr::new(octets[6], octets[7], octets[9], octets[10]);
        let contiguous = v4(&octets[6..10]);
        return if rfc == contiguous {
            vec![rfc]
        } else {
            vec![rfc, contiguous]
        };
    }
    if octets[..2] == [0x20, 0x02] {
        return vec![v4(&octets[2..6])];
    }
    if octets[..4] == [0x20, 0x01, 0x00, 0x00] {
        let client = [
            octets[12] ^ 0xff,
            octets[13] ^ 0xff,
            octets[14] ^ 0xff,
            octets[15] ^ 0xff,
        ];
        return vec![v4(&octets[4..8]), v4(&client)];
    }
    Vec::new()
}

/// Unconditional private-block judgement: the address itself in
/// [`PRIVATE_BLOCK_CIDRS`], or an embedded translation IPv4 in
/// those ranges.
pub fn is_private_blocked_ip(ip: IpAddr) -> bool {
    let ip = crate::protocol::canonical_ip(ip);
    static BLOCK_CIDRS: std::sync::OnceLock<Vec<IpCidr>> = std::sync::OnceLock::new();
    let cidrs = BLOCK_CIDRS.get_or_init(|| {
        PRIVATE_BLOCK_CIDRS
            .iter()
            .filter_map(|cidr| IpCidr::parse(cidr).ok())
            .collect()
    });
    let in_block = |addr: IpAddr| cidrs.iter().any(|cidr| cidr.contains(addr));
    if in_block(ip) {
        return true;
    }
    match ip {
        IpAddr::V6(ip) => embedded_ipv4s(ip)
            .into_iter()
            .any(|embedded| in_block(IpAddr::V4(embedded))),
        IpAddr::V4(_) => false,
    }
}

fn target_port(target: &ProxyTarget) -> u16 {
    match target {
        ProxyTarget::Ip(addr) => addr.port(),
        ProxyTarget::Domain(_, port) => *port,
    }
}

fn matches_ignore_ascii_case(value: &str, candidates: &[&str]) -> bool {
    candidates
        .iter()
        .any(|candidate| value.eq_ignore_ascii_case(candidate))
}

#[cfg(test)]
mod tests;
