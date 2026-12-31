//! Auto-extracted from the xray compatibility module. See `mod.rs` for shared
//! types, imports, and helper functions (brought in via `use super::*`).

use super::*;

/// Resolve an xray outbound tag to a route decision by the
/// outbound's actual protocol, never by its name: a VLESS
/// outbound tagged `direct` must still proxy, and a freedom
/// outbound tagged `block` must still go direct. Only
/// freedom/blackhole map to Direct/Block. An unknown tag is a
/// config error at load time, not a runtime route failure.
fn xray_route_decision_for_tag(
    tag: &str,
    outbounds: &[XrayOutbound],
    context: &str,
) -> Result<RouteDecision> {
    let tag = tag.trim();
    ensure!(!tag.is_empty(), "{context} outbound tag is empty");
    let outbound = outbounds
        .iter()
        .find(|outbound| {
            outbound
                .tag
                .as_deref()
                .map(str::trim)
                .is_some_and(|candidate| candidate == tag)
        })
        .with_context(|| {
            format!("{context} outboundTag {tag:?} was not found in outbounds; declare it or fix the tag")
        })?;
    Ok(
        match outbound.protocol.trim().to_ascii_lowercase().as_str() {
            "freedom" => RouteDecision::Direct,
            "blackhole" => RouteDecision::Block,
            _ => RouteDecision::Proxy(tag.to_string()),
        },
    )
}

impl XrayRoutingConfig {
    pub fn to_route_table(&self, outbounds: &[XrayOutbound]) -> Result<RouteTable> {
        ensure_no_extra_fields("xray routing", &self.extra)?;
        // Duplicate tags resolve first-wins everywhere else;
        // warn here too instead of silently picking one.
        let mut seen_outbound_tags = std::collections::BTreeSet::new();
        for outbound in outbounds {
            if let Some(tag) = outbound
                .tag
                .as_deref()
                .map(str::trim)
                .filter(|tag| !tag.is_empty())
                && !seen_outbound_tags.insert(tag.to_string())
            {
                tracing::warn!(
                    "xray config has multiple outbounds tagged {tag:?}; the first one wins"
                );
            }
        }
        let mut seen_balancer_tags = std::collections::BTreeSet::new();
        for balancer in &self.balancers {
            let tag = balancer.tag.trim();
            if !tag.is_empty() && !seen_balancer_tags.insert(tag.to_string()) {
                tracing::warn!(
                    "xray routing has multiple balancers tagged {tag:?}; the first one wins"
                );
            }
        }
        if let Some(matcher) = self.domain_matcher.as_deref().map(str::trim) {
            ensure!(
                matcher.is_empty()
                    || matcher.eq_ignore_ascii_case("linear")
                    || matcher.eq_ignore_ascii_case("hybrid")
                    || matcher.eq_ignore_ascii_case("mph"),
                "unsupported xray routing.domainMatcher {matcher}"
            );
            if matcher.eq_ignore_ascii_case("hybrid") || matcher.eq_ignore_ascii_case("mph") {
                tracing::warn!(
                    domain_matcher = matcher,
                    "xray routing.domainMatcher is a performance hint; Aerion uses its own matcher"
                );
            }
        }
        if let Some(strategy) = self.domain_strategy.as_deref().map(str::trim) {
            ensure!(
                strategy.is_empty() || strategy.eq_ignore_ascii_case("AsIs"),
                "xray routing.domainStrategy {strategy} requires DNS resolution during routing"
            );
        }
        let mut table = RouteTable::default();
        for (index, rule) in self.rules.iter().enumerate() {
            table
                .rules
                .push(rule.to_route_rule(index, &self.balancers, outbounds)?);
        }
        table.default = xray_default_route_decision(outbounds)?;
        Ok(table)
    }
}

impl XrayRoutingRule {
    fn to_route_rule(
        &self,
        index: usize,
        balancers: &[XrayBalancer],
        outbounds: &[XrayOutbound],
    ) -> Result<RouteRule> {
        ensure_no_extra_fields(&format!("xray routing.rules[{index}]"), &self.extra)?;
        self.reject_unsupported_match_metadata(index)?;
        if let Some(rule_tag) = &self.rule_tag {
            ensure!(
                rule_tag.as_str().is_some() || value_is_default_placeholder(rule_tag),
                "xray routing.rules[{index}] ruleTag must be a string"
            );
        }
        ensure!(
            self.kind.trim().is_empty() || self.kind.trim().eq_ignore_ascii_case("field"),
            "unsupported xray routing.rules[{index}] type {}",
            self.kind
        );
        ensure!(
            self.outbound_tag.trim().is_empty() || self.balancer_tag.trim().is_empty(),
            "xray routing.rules[{index}] sets both outboundTag and balancerTag; keep one"
        );
        let action = if !self.outbound_tag.trim().is_empty() {
            xray_route_decision_for_tag(
                &self.outbound_tag,
                outbounds,
                &format!("xray routing.rules[{index}]"),
            )?
        } else if !self.balancer_tag.trim().is_empty() {
            let balancer_tag = self.balancer_tag.trim();
            let balancer = balancers
                .iter()
                .find(|balancer| balancer.tag.trim() == balancer_tag)
                .with_context(|| {
                    format!("xray routing.rules[{index}] balancerTag {balancer_tag} was not found")
                })?;
            let target = balancer.static_target(outbounds)?;
            xray_route_decision_for_tag(
                &target,
                outbounds,
                &format!("xray routing.rules[{index}] balancer {balancer_tag}"),
            )?
        } else {
            bail!("xray routing.rules[{index}] is missing outboundTag or balancerTag");
        };
        let mut rule = RouteRule::new(action);
        for domain in self.domain.iter().flatten() {
            ensure!(
                !domain.trim().is_empty(),
                "xray routing.rules[{index}] domain entry is an empty placeholder"
            );
            if let Some(name) = DomainMatcher::geosite_name(domain) {
                bail!("xray routing.rules[{index}] geosite {name} requires geosite rule-set data");
            } else if let Some(matcher) = DomainMatcher::xray(domain)? {
                rule.domains.push(matcher);
            } else {
                bail!("xray routing.rules[{index}] domain {domain:?} is an empty placeholder");
            }
        }
        for ip in self.ip.iter().flatten() {
            let ip = ip.trim();
            ensure!(
                !ip.is_empty(),
                "xray routing.rules[{index}] ip entry is an empty placeholder"
            );
            if let Some(value) = ip.strip_prefix('!') {
                ensure!(
                    !value.trim().is_empty(),
                    "xray routing.rules[{index}] inverse IP matcher is empty"
                );
                bail!(
                    "xray routing.rules[{index}] inverse IP matcher {value} requires negative route matching"
                );
            } else if ip
                .get(..4)
                .map(|prefix| prefix.eq_ignore_ascii_case("ext:"))
                .unwrap_or(false)
            {
                bail!(
                    "xray routing.rules[{index}] external IP matcher {ip} requires geoip rule-set data"
                );
            } else if ip.eq_ignore_ascii_case("geoip:private") {
                rule.ip_is_private = true;
            } else if let Some(name) = IpCidr::geoip_name(ip) {
                bail!("xray routing.rules[{index}] geoip {name} requires geoip rule-set data");
            } else {
                rule.ip_cidrs.push(IpCidr::parse(ip)?);
            }
        }
        if let Some(network) = &self.network {
            // audit26 M6/L09: "tcp,,udp"/"tcp," comma hole loud.
            ensure!(
                !network.split(',').any(|v| v.trim().is_empty()),
                "xray routing.rules[{index}] network {network:?} has an empty placeholder segment"
            );
            let values = network
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .collect::<Vec<_>>();
            // network: "," used to silently become match-all.
            ensure!(
                values.is_empty() == network.trim().is_empty(),
                "xray routing.rules[{index}] network {network:?} has no network names"
            );
            for value in values {
                rule.networks.push(RouteNetwork::parse(value)?);
            }
        }
        for value in xray_route_value_strings(self.port.as_ref())? {
            rule.ports.push(PortRange::parse(&value)?);
        }
        // audit17 L20: placeholder-only conditions must not
        // silently become a catch-all (domain:[""] etc.).
        // audit24 M1: metadata conditions written as placeholders
        // count as written; alone they must not become catch-all.
        let wrote_condition = self.domain.is_some()
            || self.ip.is_some()
            || self.network.is_some()
            || self.port.is_some()
            || self.source_port.is_some()
            || self.local_port.is_some()
            || self.source_ip.is_some()
            || self.local_ip.is_some()
            || self.user.is_some()
            || self.vless_route.is_some()
            || self.inbound_tag.is_some()
            || self.protocol.is_some()
            || self.attrs.is_some()
            || self.process.is_some()
            || self.webhook.is_some();
        ensure!(
            !wrote_condition || rule.has_conditions(),
            "xray routing.rules[{index}] conditions are all placeholders; refusing to compile a catch-all rule"
        );
        // audit25 M6: placeholder condition beside real ones.
        if let Some(network) = &self.network {
            ensure!(
                !network.trim().is_empty(),
                "xray routing.rules[{index}] network is written as a placeholder"
            );
        }
        if let Some(value) = self.port.as_ref().filter(|v| !v.is_null()) {
            ensure!(
                crate::config_compat::common::value_has_data(value),
                "xray routing.rules[{index}] port is written as a placeholder"
            );
            // audit26 L09: "443," / ["443",""] / ["443,,80"].
            let hole = match value {
                Value::String(text) => text.split(',').any(|s| s.trim().is_empty()),
                Value::Array(items) => items.iter().any(|i| {
                    !crate::config_compat::common::value_has_data(i)
                        || matches!(i, Value::String(text) if text.split(',').any(|s| s.trim().is_empty()))
                }),
                _ => false,
            };
            ensure!(
                !hole,
                "xray routing.rules[{index}] port has an empty placeholder segment"
            );
        }
        if let Some(domains) = &self.domain {
            ensure!(
                !domains.is_empty(),
                "xray routing.rules[{index}] domain is written as a placeholder"
            );
        }
        if let Some(ips) = &self.ip {
            ensure!(
                !ips.is_empty(),
                "xray routing.rules[{index}] ip is written as a placeholder"
            );
        }
        // audit30 L30-2-1: xray flat domain+ip gets the same
        // warn as the sing-box entrance.
        rule.warn_if_domain_and_ip(&format!("xray routing.rules[{index}]"));
        Ok(rule)
    }

    fn reject_unsupported_match_metadata(&self, index: usize) -> Result<()> {
        for (field, value, reason) in [
            (
                "sourcePort",
                &self.source_port,
                "source port matching metadata",
            ),
            ("localPort", &self.local_port, "local inbound port metadata"),
            (
                "sourceIP/source",
                &self.source_ip,
                "source IP matching metadata",
            ),
            ("localIP", &self.local_ip, "local inbound IP metadata"),
            ("user", &self.user, "authenticated inbound user metadata"),
            (
                "vlessRoute",
                &self.vless_route,
                "VLESS inbound route metadata",
            ),
            ("inboundTag", &self.inbound_tag, "inbound tag metadata"),
            ("protocol", &self.protocol, "sniffed protocol metadata"),
            ("attrs", &self.attrs, "sniffed HTTP attribute metadata"),
            ("process", &self.process, "process metadata"),
            ("webhook", &self.webhook, "route-hit webhook side effects"),
        ] {
            // audit25 M6: written placeholder metadata beside a
            // real condition must not silently vanish; only
            // null/absent counts as absent.
            ensure!(
                value.as_ref().is_none_or(Value::is_null),
                "xray routing.rules[{index}] {field} requires {reason}"
            );
        }
        Ok(())
    }
}

fn xray_default_route_decision(outbounds: &[XrayOutbound]) -> Result<RouteDecision> {
    let Some(outbound) = outbounds.first() else {
        // Zero outbounds must not silently become Direct: in a
        // chain-forwarding setup that leaks traffic out of the
        // local interface.
        bail!("xray routing has no outbounds; add an outbound (e.g. freedom for direct)");
    };
    if let Some(tag) = outbound
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
    {
        return xray_route_decision_for_tag(tag, outbounds, "xray routing default");
    }
    match outbound.protocol.trim().to_ascii_lowercase().as_str() {
        "freedom" => Ok(RouteDecision::Direct),
        "blackhole" => Ok(RouteDecision::Block),
        protocol => bail!(
            "xray routing default uses first outbound protocol {protocol} without tag; Aerion route proxy requires a tag"
        ),
    }
}

impl XrayBalancer {
    fn static_target(&self, outbounds: &[XrayOutbound]) -> Result<String> {
        ensure_no_extra_fields(&format!("xray routing.balancers {}", self.tag), &self.extra)?;
        ensure!(
            self.fallback_tag.trim().is_empty(),
            "xray routing.balancers {} fallbackTag requires active observatory state",
            self.tag
        );
        ensure!(
            option_value_is_default_placeholder(self.strategy.as_ref())
                || self
                    .strategy
                    .as_ref()
                    .map(value_is_empty_object)
                    .unwrap_or(false),
            "xray routing.balancers {} strategy requires active load balancing policy",
            self.tag
        );
        let selectors = self
            .selector
            .iter()
            .map(|selector| selector.trim())
            .filter(|selector| !selector.is_empty())
            .collect::<Vec<_>>();
        ensure!(
            !selectors.is_empty(),
            "xray routing.balancers {} has no selector",
            self.tag
        );
        let mut matches = Vec::new();
        for outbound in outbounds {
            let tag = outbound.tag.as_deref().map(str::trim).unwrap_or_default();
            if !tag.is_empty()
                && selectors.iter().any(|selector| tag.starts_with(selector))
                && !matches.iter().any(|matched| matched == tag)
            {
                matches.push(tag.to_string());
            }
        }
        ensure!(
            matches.len() == 1,
            "xray routing.balancers {} matches {} outbounds [{}]; Aerion only supports statically equivalent single-outbound balancers",
            self.tag,
            matches.len(),
            matches.join(", ")
        );
        Ok(matches.remove(0))
    }
}
