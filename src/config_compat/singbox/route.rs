//! Auto-extracted from the singbox compatibility module. See `mod.rs` for shared
//! types, imports, and helper functions (brought in via `use super::*`).

use super::*;

/// A rule-set compiled from inline/source JSON rules, or from a
/// local binary `.srs` file (headless rules matched directly).
#[derive(Clone)]
enum CompiledRuleSet {
    Inline(Vec<SingBoxRouteRule>),
    Binary(Arc<Vec<HeadlessRule>>),
}
impl std::fmt::Debug for CompiledRuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("CompiledRuleSet").finish_non_exhaustive()
    }
}

impl SingBoxRouteConfig {
    pub fn to_route_table(
        &self,
        source_dir: Option<&Path>,
        outbounds: &[SingBoxOutbound],
    ) -> Result<RouteTable> {
        self.reject_unsupported_route_options()?;
        let rule_sets = self.static_rule_sets(source_dir)?;
        // audit17 M4: outbound tags shadow builtin direct/block.
        let outbound_tags: std::collections::BTreeSet<String> = outbounds
            .iter()
            .filter_map(|outbound| outbound.tag.as_deref())
            .map(str::trim)
            .filter(|tag| !tag.is_empty())
            .map(str::to_string)
            .collect();
        let mut table = RouteTable::default();
        for (index, rule) in self.rules.iter().enumerate() {
            table
                .rules
                .extend(rule.to_route_rules(index, &rule_sets, &outbound_tags)?);
            ensure!(
                table.rules.len() <= 100_000,
                "sing-box route rules expand to more than 100000 rules"
            );
        }
        table.default = match self
            .final_outbound
            .as_deref()
            .map(|tag| RouteDecision::from_outbound_with_tags(tag, &outbound_tags))
            .transpose()?
        {
            Some(default) => default,
            None => singbox_default_route_decision(outbounds)?,
        };
        Ok(table)
    }

    fn reject_unsupported_route_options(&self) -> Result<()> {
        ensure_no_extra_fields("sing-box route has unsupported fields", &self.extra)?;
        for (field, value, reason) in [
            (
                "auto_detect_interface",
                &self.auto_detect_interface,
                "active platform interface detection",
            ),
            (
                "override_android_vpn",
                &self.override_android_vpn,
                "Android VPN route ownership",
            ),
            (
                "default_interface",
                &self.default_interface,
                "platform interface binding",
            ),
            (
                "default_mark",
                &self.default_mark,
                "platform socket mark support",
            ),
            (
                "default_domain_resolver",
                &self.default_domain_resolver,
                "DNS resolver integration during routing",
            ),
            (
                "default_network_strategy",
                &self.default_network_strategy,
                "DNS network strategy integration",
            ),
            (
                "default_network_type",
                &self.default_network_type,
                "platform network metadata",
            ),
            (
                "default_fallback_network_type",
                &self.default_fallback_network_type,
                "platform network fallback metadata",
            ),
            (
                "default_fallback_delay",
                &self.default_fallback_delay,
                "platform network fallback timers",
            ),
            (
                "find_process",
                &self.find_process,
                "process metadata lookup",
            ),
            (
                "find_neighbor",
                &self.find_neighbor,
                "LAN neighbor metadata lookup",
            ),
            (
                "dhcp_lease_files",
                &self.dhcp_lease_files,
                "DHCP lease metadata lookup",
            ),
            (
                "default_http_client",
                &self.default_http_client,
                "remote rule-set HTTP client integration",
            ),
            (
                "default_transport",
                &self.default_transport,
                "global dialer transport policy",
            ),
            (
                "default_udp_timeout",
                &self.default_udp_timeout,
                "global UDP session timeout policy",
            ),
            (
                "geoip",
                &self.geoip,
                "loading sing-box legacy geoip databases",
            ),
            (
                "geosite",
                &self.geosite,
                "loading sing-box legacy geosite databases",
            ),
        ] {
            ensure!(
                !value.as_ref().map(value_has_data).unwrap_or(false),
                "sing-box route {field} requires {reason}"
            );
        }
        Ok(())
    }

    fn static_rule_sets(
        &self,
        source_dir: Option<&Path>,
    ) -> Result<BTreeMap<String, CompiledRuleSet>> {
        // Only compile rule-sets reachable from the route rules
        // (transitively through inline sets): an unreferenced
        // remote set must not fail startup, and unreferenced
        // local files are not read.
        fn collect_refs(rule: &SingBoxRouteRule, refs: &mut BTreeSet<String>) {
            if let Ok(values) = route_value_strings(rule.rule_set.as_ref()) {
                refs.extend(values);
            }
            for child in &rule.rules {
                collect_refs(child, refs);
            }
        }
        let mut referenced = BTreeSet::new();
        for rule in &self.rules {
            collect_refs(rule, &mut referenced);
        }
        loop {
            let mut added = false;
            for rule_set in &self.rule_sets {
                if referenced.contains(rule_set.tag.trim()) {
                    for rule in &rule_set.rules {
                        let before = referenced.len();
                        collect_refs(rule, &mut referenced);
                        added |= referenced.len() != before;
                    }
                }
            }
            if !added {
                break;
            }
        }
        let mut rule_sets = BTreeMap::new();
        for rule_set in &self.rule_sets {
            if !referenced.contains(rule_set.tag.trim()) {
                tracing::warn!(
                    rule_set = %rule_set.tag,
                    "sing-box route.rule_set is not referenced by any rule; skipping it"
                );
                continue;
            }
            let tag = rule_set.tag.trim();
            ensure!(!tag.is_empty(), "sing-box route.rule_set tag is empty");
            ensure!(
                rule_sets
                    .insert(tag.to_string(), rule_set.static_rules(source_dir)?)
                    .is_none(),
                "sing-box route.rule_set {tag} is duplicated"
            );
        }
        Ok(rule_sets)
    }
}

fn opt_value_has_data(value: &Option<Value>) -> bool {
    value
        .as_ref()
        .is_some_and(crate::config_compat::common::value_has_data)
}

impl SingBoxRuleSet {
    fn static_rules(&self, source_dir: Option<&Path>) -> Result<CompiledRuleSet> {
        ensure_no_extra_fields(
            &format!("sing-box route.rule_set {}", self.tag),
            &self.extra,
        )?;
        let kind = self
            .kind
            .as_deref()
            .map(str::trim)
            .filter(|kind| !kind.is_empty())
            .unwrap_or("inline")
            .to_ascii_lowercase();
        match kind.as_str() {
            "inline" => {
                ensure!(
                    !opt_value_has_data(&self.format)
                        && !opt_value_has_data(&self.path)
                        && !opt_value_has_data(&self.url)
                        && !opt_value_has_data(&self.http_client)
                        && !opt_value_has_data(&self.update_interval)
                        && !opt_value_has_data(&self.download_detour),
                    "sing-box inline route.rule_set {} sets local/remote rule-set fields",
                    self.tag
                );
                ensure!(
                    !self.rules.is_empty(),
                    "sing-box inline route.rule_set {} has no rules",
                    self.tag
                );
                Ok(CompiledRuleSet::Inline(self.rules.clone()))
            }
            "local" => self.local_source_rules(source_dir),
            "remote" => bail!(
                "sing-box remote route.rule_set {} requires downloading rule-set data",
                self.tag
            ),
            other => bail!(
                "unsupported sing-box route.rule_set {} type {other}",
                self.tag
            ),
        }
    }

    fn local_source_rules(&self, source_dir: Option<&Path>) -> Result<CompiledRuleSet> {
        ensure!(
            self.rules.is_empty()
                && !opt_value_has_data(&self.url)
                && !opt_value_has_data(&self.http_client)
                && !opt_value_has_data(&self.update_interval)
                && !opt_value_has_data(&self.download_detour),
            "sing-box local route.rule_set {} sets inline/remote rule-set fields",
            self.tag
        );
        let path = value_path(self.path.as_ref())?.with_context(|| {
            format!("sing-box local route.rule_set {} is missing path", self.tag)
        })?;
        let format = self.rule_set_format(Some(&path))?;
        ensure!(
            format == "source" || format == "binary",
            "sing-box local route.rule_set {} format {format} is not supported",
            self.tag
        );
        let path = match (path.is_absolute(), source_dir) {
            (true, _) | (false, None) => path,
            (false, Some(source_dir)) => source_dir.join(path),
        };
        // Operator-supplied local files, read with a cap (and
        // regular-file check) so a wrong path cannot OOM or
        // hang startup; 64 MiB is far above real rule-sets.
        const MAX_RULE_SET_FILE_LEN: usize = 64 * 1024 * 1024;
        if format == "binary" {
            let bytes = crate::io_util::read_regular_file_capped(&path, MAX_RULE_SET_FILE_LEN)
                .with_context(|| {
                    format!(
                        "read sing-box local route.rule_set {} file {}",
                        self.tag,
                        path.display()
                    )
                })?;
            let rules = crate::srs::parse_srs(&bytes).with_context(|| {
                format!(
                    "parse sing-box local route.rule_set {} binary file {}",
                    self.tag,
                    path.display()
                )
            })?;
            ensure!(
                !rules.is_empty(),
                "sing-box local route.rule_set {} binary has no rules",
                self.tag
            );
            return Ok(CompiledRuleSet::Binary(Arc::new(rules)));
        }
        let text = crate::io_util::read_regular_file_to_string_capped(&path, MAX_RULE_SET_FILE_LEN)
            .with_context(|| {
                format!(
                    "read sing-box local route.rule_set {} file {}",
                    self.tag,
                    path.display()
                )
            })?;
        // audit19 L08: same duplicate-key rejection as the
        // main JSONC config.
        let text = text.trim_start_matches('\u{feff}');
        if let Some(key) = crate::config::find_duplicate_json_key(text) {
            anyhow::bail!(
                "sing-box local route.rule_set {} source file {} has duplicate JSON key {key:?}",
                self.tag,
                path.display()
            );
        }
        let source: SingBoxSourceRuleSet = serde_json::from_str(text).with_context(|| {
            format!(
                "parse sing-box local route.rule_set {} source file {}",
                self.tag,
                path.display()
            )
        })?;
        ensure_no_extra_fields(
            &format!(
                "sing-box local route.rule_set {} source has unsupported fields",
                self.tag
            ),
            &source.extra,
        )?;
        ensure!(
            (1..=4).contains(&source.version),
            "sing-box local route.rule_set {} source version {} is not supported",
            self.tag,
            source.version
        );
        ensure!(
            !source.rules.is_empty(),
            "sing-box local route.rule_set {} source has no rules",
            self.tag
        );
        Ok(CompiledRuleSet::Inline(source.rules))
    }

    fn rule_set_format(&self, path: Option<&Path>) -> Result<String> {
        if let Some(value) = &self.format {
            return value
                .as_str()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| value.to_ascii_lowercase())
                .with_context(|| {
                    format!(
                        "sing-box route.rule_set {} format must be a string",
                        self.tag
                    )
                });
        }
        let extension = path
            .and_then(Path::extension)
            .and_then(|value| value.to_str())
            .map(str::trim)
            .unwrap_or_default();
        if extension.eq_ignore_ascii_case("json") {
            return Ok("source".to_string());
        }
        if extension.eq_ignore_ascii_case("srs") {
            return Ok("binary".to_string());
        }
        bail!("sing-box route.rule_set {} is missing format", self.tag)
    }
}

fn singbox_default_route_decision(outbounds: &[SingBoxOutbound]) -> Result<RouteDecision> {
    let Some(outbound) = outbounds.first() else {
        // No final and no outbounds: silently defaulting to
        // Direct would leak traffic out of the local interface
        // in a chain-forwarding setup. Require an explicit
        // `final` (e.g. "direct") instead.
        bail!("sing-box route has no final outbound and no outbounds; set route.final explicitly");
    };
    if let Some(tag) = outbound
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
    {
        // audit17 M4: the first outbound itself is the default;
        // a proxy outbound tagged "direct" must not become a
        // builtin direct decision.
        return Ok(match outbound.kind.trim().to_ascii_lowercase().as_str() {
            "direct" => RouteDecision::Direct,
            "block" => RouteDecision::Block,
            _ => RouteDecision::Proxy(tag.to_string()),
        });
    }
    match outbound.kind.trim().to_ascii_lowercase().as_str() {
        "direct" => Ok(RouteDecision::Direct),
        "block" => Ok(RouteDecision::Block),
        kind => bail!(
            "sing-box route default uses first outbound type {kind} without tag; Aerion route proxy requires a tag"
        ),
    }
}

impl SingBoxRouteRule {
    fn to_route_rules(
        &self,
        index: usize,
        rule_sets: &BTreeMap<String, CompiledRuleSet>,
        outbound_tags: &std::collections::BTreeSet<String>,
    ) -> Result<Vec<RouteRule>> {
        ensure_no_extra_fields(
            &format!("sing-box route.rules[{index}] has unsupported fields"),
            &self.extra,
        )?;
        let kind = self
            .kind
            .as_deref()
            .map(str::trim)
            .filter(|kind| !kind.is_empty());
        if matches!(kind, Some(kind) if kind.eq_ignore_ascii_case("logical")) {
            return self.to_logical_route_rules(index, None, rule_sets, outbound_tags, true);
        }
        if let Some(kind) = kind {
            ensure!(
                kind.eq_ignore_ascii_case("default"),
                "unsupported sing-box route.rules[{index}] type {kind}"
            );
        }
        self.to_default_route_rules(index, None, rule_sets, outbound_tags, true)
    }

    fn to_default_route_rules(
        &self,
        index: usize,
        action_override: Option<&RouteDecision>,
        rule_sets: &BTreeMap<String, CompiledRuleSet>,
        outbound_tags: &std::collections::BTreeSet<String>,
        // audit31 L31-2-1: false when this rule will be
        // merged into a parent (logical AND / inline
        // branch); the parent warns once on the final rule.
        warn_domain_ip: bool,
    ) -> Result<Vec<RouteRule>> {
        ensure!(
            !self.rule_set_ip_cidr_match_source.unwrap_or(false),
            "sing-box route.rules[{index}] rule_set_ip_cidr_match_source requires source IP matching"
        );
        let rule_set_refs = route_value_strings(self.rule_set.as_ref())?;
        // audit28 M05: logical children may use rule_set;
        // binary sets compile to one OR group below, inline
        // multi-branch in AND is rejected by the AND merger.
        let base = self.to_default_route_rule(
            index,
            action_override,
            outbound_tags,
            !rule_set_refs.is_empty(),
        )?;
        if rule_set_refs.is_empty() {
            if warn_domain_ip {
                base.warn_if_domain_and_ip(&format!("sing-box route.rules[{index}]"));
            }
            return Ok(vec![base]);
        }
        let action = base.action.clone();
        // audit28 M16: binary rule_sets are one OR group on a
        // single rule, so invert negates base AND (set1 OR
        // set2), not each branch separately.
        let mut binary_sets = Vec::new();
        let mut inline_refs: Vec<String> = Vec::new();
        // audit30 L30-2-3: the same tag written twice is OR
        // with itself; dedupe so invert does not see two
        // identical branches and refuse a legal config.
        let mut seen_tags: Vec<&String> = Vec::new();
        for tag in &rule_set_refs {
            if seen_tags.contains(&tag) {
                continue;
            }
            seen_tags.push(tag);
            let set = rule_sets.get(tag).with_context(|| {
                format!("sing-box route.rules[{index}] rule_set {tag} is missing")
            })?;
            match set {
                CompiledRuleSet::Binary(headless) => binary_sets.push(headless.clone()),
                CompiledRuleSet::Inline(_) => inline_refs.push(tag.clone()),
            }
        }
        if inline_refs.is_empty() {
            let mut merged = base;
            merged.rule_sets.extend(binary_sets);
            if warn_domain_ip {
                merged.warn_if_domain_and_ip(&format!("sing-box route.rules[{index}]"));
            }
            return Ok(vec![merged]);
        }
        // audit29 M04: binary + inline refs are OR in
        // sing-box. Compiling every inline branch with the
        // binary group ANDed them (rule silently narrowed,
        // invert widened). Split into base+binary and
        // base+each-inline-branch rules; invert over the
        // mixed OR cannot be expressed flat, refuse loudly.
        ensure!(
            binary_sets.is_empty() || !base.invert,
            "sing-box route.rules[{index}] invert with mixed binary+inline rule_set is not supported"
        );
        let mut rules = Vec::new();
        if !binary_sets.is_empty() {
            let mut merged = base.clone();
            merged.rule_sets.extend(binary_sets.iter().cloned());
            ensure!(
                merged.has_conditions(),
                "sing-box route.rules[{index}] rule_set branch has no match conditions; refusing to compile a catch-all rule"
            );
            if warn_domain_ip {
                merged.warn_if_domain_and_ip(&format!("sing-box route.rules[{index}]"));
            }
            rules.push(merged);
        }
        for tag in inline_refs {
            let set = rule_sets.get(&tag).with_context(|| {
                format!("sing-box route.rules[{index}] rule_set {tag} is missing")
            })?;
            if let CompiledRuleSet::Inline(set_rules) = set {
                let before = rules.len();
                for set_rule in set_rules {
                    for branch in set_rule.to_child_route_rules(
                        index,
                        &action,
                        rule_sets,
                        outbound_tags,
                        false,
                    )? {
                        let mut merged = base.clone();
                        merge_singbox_and_route_rule(&mut merged, branch, index)?;
                        ensure!(
                            merged.has_conditions(),
                            "sing-box route.rules[{index}] rule_set branch has no match conditions; refusing to compile a catch-all rule"
                        );
                        // audit30 L30-2-1: inline branches get
                        // the same domain+IP warn as binary;
                        // audit31: once, on the merged rule.
                        if warn_domain_ip {
                            merged.warn_if_domain_and_ip(&format!("sing-box route.rules[{index}]"));
                        }
                        rules.push(merged);
                    }
                }
                // audit30 L30-6-2: an inline set expanding to
                // zero branches must not be masked by a
                // sibling binary branch.
                ensure!(
                    rules.len() > before,
                    "sing-box route.rules[{index}] inline rule_set {tag} expanded to no rules"
                );
            }
        }
        ensure!(
            !base.invert || rules.len() <= 1,
            "sing-box route.rules[{index}] invert with multiple inline rule_set branches is not supported"
        );
        ensure!(
            !rules.is_empty(),
            "sing-box route.rules[{index}] rule_set expanded to no rules"
        );
        Ok(rules)
    }

    fn to_default_route_rule(
        &self,
        index: usize,
        action_override: Option<&RouteDecision>,
        outbound_tags: &std::collections::BTreeSet<String>,
        has_rule_set: bool,
    ) -> Result<RouteRule> {
        ensure_no_extra_fields(
            &format!("sing-box route.rules[{index}] has unsupported fields"),
            &self.extra,
        )?;
        ensure!(
            self.mode.is_none() && self.rules.is_empty(),
            "sing-box route.rules[{index}] sets logical fields on a default rule"
        );
        self.reject_unsupported_metadata_matchers(index)?;
        let mut rule = RouteRule::new(match action_override {
            Some(action) => action.clone(),
            None => self.route_decision(index, outbound_tags)?,
        });
        for value in route_value_strings(self.network.as_ref())? {
            ensure!(
                !value.eq_ignore_ascii_case("icmp"),
                "sing-box route.rules[{index}] network icmp requires ICMP routing support"
            );
            rule.networks.push(RouteNetwork::parse(&value)?);
        }
        for value in route_value_strings(self.domain.as_ref())? {
            let matcher = DomainMatcher::exact(&value);
            ensure!(
                !matcher.is_dead(),
                "sing-box route.rules[{index}] domain {value:?} is an empty placeholder"
            );
            rule.domains.push(matcher);
        }
        for value in route_value_strings(self.domain_suffix.as_ref())? {
            let matcher = DomainMatcher::suffix(&value);
            ensure!(
                !matcher.is_dead(),
                "sing-box route.rules[{index}] domain_suffix {value:?} is an empty placeholder"
            );
            rule.domains.push(matcher);
        }
        for value in route_value_strings(self.domain_keyword.as_ref())? {
            let matcher = DomainMatcher::keyword(&value);
            ensure!(
                !matcher.is_dead(),
                "sing-box route.rules[{index}] domain_keyword {value:?} is an empty placeholder"
            );
            rule.domains.push(matcher);
        }
        for value in route_value_strings_no_split(self.domain_regex.as_ref())? {
            rule.domains.push(DomainMatcher::regex(&value)?);
        }
        // Any geosite entry is unsupported here; report the first
        // (a loop that always bails on iteration one is never_loop).
        if let Some(value) = route_value_strings(self.geosite.as_ref())?
            .into_iter()
            .next()
        {
            bail!("sing-box route.rules[{index}] geosite {value} requires geosite rule-set data");
        }
        for value in route_value_strings(self.ip_cidr.as_ref())? {
            rule.ip_cidrs.push(IpCidr::parse(&value)?);
        }
        for value in route_value_strings(self.geoip.as_ref())? {
            if value.eq_ignore_ascii_case("private") {
                rule.ip_is_private = true;
            } else {
                bail!("sing-box route.rules[{index}] geoip {value} requires geoip rule-set data");
            }
        }
        rule.ip_is_private |= self.ip_is_private.unwrap_or(false);
        for value in route_value_strings(self.port.as_ref())? {
            rule.ports.push(PortRange::parse(&value)?);
        }
        for value in route_value_strings(self.port_range.as_ref())? {
            rule.ports.push(PortRange::parse(&value)?);
        }
        for value in route_value_strings(self.protocol.as_ref())? {
            let protocol = value.trim().to_ascii_lowercase();
            ensure!(
                matches!(
                    protocol.as_str(),
                    "tls" | "http" | "bittorrent" | "ssh" | "dns"
                ),
                "sing-box route.rules[{index}] protocol {value} is not sniffable by this build"
            );
            rule.protocols.push(protocol);
        }
        for value in route_value_strings(self.source_ip_cidr.as_ref())? {
            rule.source_cidrs.push(IpCidr::parse_source(&value)?);
        }
        for value in route_value_strings(self.source_port.as_ref())? {
            rule.source_ports.push(PortRange::parse(&value)?);
        }
        for value in route_value_strings(self.source_port_range.as_ref())? {
            rule.source_ports.push(PortRange::parse(&value)?);
        }
        rule.invert = self.invert;
        // audit17 L20: condition fields were written but every
        // entry was a placeholder, so the rule would silently
        // compile to a catch-all. A truly unconditional rule
        // (no condition fields at all) stays legal.
        let wrote_condition = [
            &self.network,
            &self.domain,
            &self.domain_suffix,
            &self.domain_keyword,
            &self.domain_regex,
            &self.geosite,
            &self.protocol,
            &self.ip_cidr,
            &self.geoip,
            &self.source_ip_cidr,
            &self.port,
            &self.port_range,
            &self.source_port,
            &self.source_port_range,
            // audit22 M2: metadata conditions written as
            // placeholders are still written conditions.
            &self.inbound,
            &self.ip_version,
            &self.auth_user,
            &self.client,
            &self.source_geoip,
            &self.source_ip_is_private,
            &self.process_name,
            &self.process_path,
            &self.process_path_regex,
            &self.package_name,
            &self.package_name_regex,
            &self.user,
            &self.user_id,
            &self.clash_mode,
            &self.wifi_ssid,
            &self.wifi_bssid,
            // audit23 M2: rule_set written empty/placeholder is
            // a written condition; refs empty must not pass as
            // unconditional. Remaining metadata fields alike.
            &self.rule_set,
            &self.network_type,
            &self.network_is_expensive,
            &self.network_is_constrained,
            &self.interface_address,
            &self.network_interface_address,
            &self.default_interface_address,
            &self.preferred_by,
            &self.source_mac_address,
            &self.source_hostname,
        ]
        .iter()
        .any(|value| matches!(value, Some(value) if !value.is_null()))
            || self.ip_is_private.is_some();
        ensure!(
            has_rule_set || !wrote_condition || rule.has_conditions(),
            "sing-box route.rules[{index}] conditions are all placeholders; refusing to compile a catch-all rule"
        );
        // audit25 M6: any written placeholder condition field
        // (or placeholder element) beside real conditions would
        // silently widen/narrow the rule; fail loud. null absent.
        for (field, value) in [
            ("network", &self.network),
            ("domain", &self.domain),
            ("domain_suffix", &self.domain_suffix),
            ("domain_keyword", &self.domain_keyword),
            ("domain_regex", &self.domain_regex),
            ("geosite", &self.geosite),
            ("protocol", &self.protocol),
            ("ip_cidr", &self.ip_cidr),
            ("geoip", &self.geoip),
            ("source_ip_cidr", &self.source_ip_cidr),
            ("port", &self.port),
            ("port_range", &self.port_range),
            ("source_port", &self.source_port),
            ("source_port_range", &self.source_port_range),
            ("rule_set", &self.rule_set),
        ] {
            if let Some(value) = value.as_ref().filter(|v| !v.is_null()) {
                // audit27: regex/keyword values legitimately
                // contain ",,".
                let comma_placeholder = |text: &str| {
                    !matches!(field, "domain_regex" | "domain_keyword")
                        && text.contains(',')
                        && text.split(',').any(|s| s.trim().is_empty())
                };
                let placeholder = !crate::config_compat::common::value_has_data(value)
                    || matches!(value, Value::Array(items) if items.iter().any(|i| !crate::config_compat::common::value_has_data(i)))
                    || matches!(value, Value::String(text) if comma_placeholder(text))
                    // audit26 M6: array element "a,,b" comma hole.
                    || matches!(value, Value::Array(items) if items.iter().any(|i| matches!(i, Value::String(text) if comma_placeholder(text))));
                ensure!(
                    !placeholder,
                    "sing-box route.rules[{index}] {field} is written as a placeholder; remove it or give it a value"
                );
            }
        }
        // audit25 M7: unconditional invert is a dead rule.
        ensure!(
            has_rule_set || !rule.invert || rule.has_conditions(),
            "sing-box route.rules[{index}] invert with no conditions never matches; refusing dead rule"
        );
        Ok(rule)
    }

    fn reject_unsupported_metadata_matchers(&self, index: usize) -> Result<()> {
        for (field, value, reason) in [
            ("inbound", &self.inbound, "inbound tag metadata"),
            ("ip_version", &self.ip_version, "IP-version route metadata"),
            (
                "auth_user",
                &self.auth_user,
                "authenticated inbound user metadata",
            ),
            ("client", &self.client, "sniffed client metadata"),
            ("source_geoip", &self.source_geoip, "source IP metadata"),
            (
                "source_ip_is_private",
                &self.source_ip_is_private,
                "source IP metadata",
            ),
            ("process_name", &self.process_name, "process metadata"),
            ("process_path", &self.process_path, "process metadata"),
            (
                "process_path_regex",
                &self.process_path_regex,
                "process metadata",
            ),
            ("package_name", &self.package_name, "process metadata"),
            (
                "package_name_regex",
                &self.package_name_regex,
                "process metadata",
            ),
            ("user", &self.user, "process owner metadata"),
            ("user_id", &self.user_id, "process owner metadata"),
            ("clash_mode", &self.clash_mode, "Clash mode state"),
            (
                "network_type",
                &self.network_type,
                "platform network metadata",
            ),
            (
                "network_is_expensive",
                &self.network_is_expensive,
                "platform network metadata",
            ),
            (
                "network_is_constrained",
                &self.network_is_constrained,
                "platform network metadata",
            ),
            (
                "interface_address",
                &self.interface_address,
                "platform interface metadata",
            ),
            (
                "network_interface_address",
                &self.network_interface_address,
                "platform interface metadata",
            ),
            (
                "default_interface_address",
                &self.default_interface_address,
                "platform interface metadata",
            ),
            ("wifi_ssid", &self.wifi_ssid, "platform Wi-Fi metadata"),
            ("wifi_bssid", &self.wifi_bssid, "platform Wi-Fi metadata"),
            (
                "preferred_by",
                &self.preferred_by,
                "platform route ownership metadata",
            ),
            (
                "source_mac_address",
                &self.source_mac_address,
                "source device metadata",
            ),
            (
                "source_hostname",
                &self.source_hostname,
                "source device metadata",
            ),
        ] {
            // audit25 M6: written placeholder metadata beside a
            // real condition must not silently vanish either.
            ensure!(
                value.as_ref().is_none_or(Value::is_null),
                "sing-box route.rules[{index}] {field} requires {reason}"
            );
        }
        Ok(())
    }

    fn to_logical_route_rules(
        &self,
        index: usize,
        action_override: Option<&RouteDecision>,
        rule_sets: &BTreeMap<String, CompiledRuleSet>,
        outbound_tags: &std::collections::BTreeSet<String>,
        warn_domain_ip: bool,
    ) -> Result<Vec<RouteRule>> {
        // audit25 M7: nested logical parents check extra too.
        ensure_no_extra_fields(
            &format!("sing-box route.rules[{index}] has unsupported fields"),
            &self.extra,
        )?;
        let mode = self
            .mode
            .as_deref()
            .map(str::trim)
            .filter(|mode| !mode.is_empty())
            .with_context(|| format!("sing-box route.rules[{index}] logical rule is missing mode"))?
            .to_ascii_lowercase();
        ensure!(
            !self.rules.is_empty(),
            "sing-box route.rules[{index}] logical rule has no child rules"
        );
        ensure!(
            !self.has_match_fields(),
            "sing-box route.rules[{index}] logical rule sets parent match fields"
        );
        let action = match action_override {
            Some(action) => {
                ensure!(
                    self.outbound.is_none() && self.action.is_none(),
                    "sing-box route.rules[{index}] inherited logical child sets its own action"
                );
                action.clone()
            }
            None => self.route_decision(index, outbound_tags)?,
        };
        match mode.as_str() {
            "or" => {
                ensure!(
                    !self.invert,
                    "sing-box route.rules[{index}] logical or invert is not supported"
                );
                let mut rules = Vec::new();
                for rule in &self.rules {
                    // OR children are final branches: each
                    // warns for itself.
                    let child = rule.to_child_route_rules(
                        index,
                        &action,
                        rule_sets,
                        outbound_tags,
                        warn_domain_ip,
                    )?;
                    // audit24 M1: unconditional logical child {}
                    // turns OR into a catch-all branch.
                    ensure!(
                        child.iter().all(|rule| rule.has_conditions()),
                        "sing-box route.rules[{index}] logical child has no match conditions; refusing to compile a catch-all rule"
                    );
                    rules.extend(child);
                }
                Ok(rules)
            }
            "and" => self
                .to_logical_and_route_rule(index, &action, rule_sets, outbound_tags)
                .map(|mut rule| {
                    rule.invert = self.invert;
                    // audit31 L31-2-1: warn once, on the
                    // final merged rule (invert applied, so
                    // an inverted AND does not warn).
                    if warn_domain_ip {
                        rule.warn_if_domain_and_ip(&format!(
                            "sing-box route.rules[{index}] logical"
                        ));
                    }
                    vec![rule]
                }),
            other => bail!("unsupported sing-box route.rules[{index}] logical mode {other}"),
        }
    }

    fn to_child_route_rules(
        &self,
        index: usize,
        action: &RouteDecision,
        rule_sets: &BTreeMap<String, CompiledRuleSet>,
        outbound_tags: &std::collections::BTreeSet<String>,
        warn_domain_ip: bool,
    ) -> Result<Vec<RouteRule>> {
        ensure_no_extra_fields(
            &format!("sing-box route.rules[{index}] has unsupported fields"),
            &self.extra,
        )?;
        ensure!(
            self.outbound.is_none() && self.action.is_none(),
            "sing-box route.rules[{index}] logical child sets its own action"
        );
        let kind = self
            .kind
            .as_deref()
            .map(str::trim)
            .filter(|kind| !kind.is_empty());
        if matches!(kind, Some(kind) if kind.eq_ignore_ascii_case("logical")) {
            return self.to_logical_route_rules(
                index,
                Some(action),
                rule_sets,
                outbound_tags,
                warn_domain_ip,
            );
        }
        if let Some(kind) = kind {
            ensure!(
                kind.eq_ignore_ascii_case("default"),
                "unsupported sing-box route.rules[{index}] logical child type {kind}"
            );
        }
        self.to_default_route_rules(
            index,
            Some(action),
            rule_sets,
            outbound_tags,
            warn_domain_ip,
        )
    }

    fn to_logical_and_route_rule(
        &self,
        index: usize,
        action: &RouteDecision,
        rule_sets: &BTreeMap<String, CompiledRuleSet>,
        outbound_tags: &std::collections::BTreeSet<String>,
    ) -> Result<RouteRule> {
        let mut merged = RouteRule::new(action.clone());
        for child in &self.rules {
            let mut rules =
                child.to_child_route_rules(index, action, rule_sets, outbound_tags, false)?;
            ensure!(
                rules.iter().all(|rule| rule.has_conditions()),
                "sing-box route.rules[{index}] logical child has no match conditions; refusing to compile a catch-all rule"
            );
            ensure!(
                rules.len() == 1,
                "sing-box route.rules[{index}] logical and child expands to multiple branches"
            );
            merge_singbox_and_route_rule(&mut merged, rules.remove(0), index)?;
        }
        // audit31 L31-2-1: no warn here; the caller warns
        // once on the final rule after applying invert.
        Ok(merged)
    }

    fn route_decision(
        &self,
        index: usize,
        outbound_tags: &std::collections::BTreeSet<String>,
    ) -> Result<RouteDecision> {
        let outbound = self
            .outbound
            .as_deref()
            .map(str::trim)
            .filter(|outbound| !outbound.is_empty());
        let action = self
            .action
            .as_deref()
            .map(str::trim)
            .filter(|action| !action.is_empty());
        let Some(action) = action else {
            let outbound = outbound
                .with_context(|| format!("sing-box route.rules[{index}] is missing outbound"))?;
            return RouteDecision::from_outbound_with_tags(outbound, outbound_tags);
        };
        match action.to_ascii_lowercase().as_str() {
            "route" => {
                let outbound = outbound.with_context(|| {
                    format!("sing-box route.rules[{index}] route action is missing outbound")
                })?;
                RouteDecision::from_outbound_with_tags(outbound, outbound_tags)
            }
            "direct" => {
                ensure!(
                    outbound.is_none(),
                    "sing-box route.rules[{index}] direct action must not set outbound"
                );
                Ok(RouteDecision::Direct)
            }
            "reject" | "block" => {
                ensure!(
                    outbound.is_none(),
                    "sing-box route.rules[{index}] reject action must not set outbound"
                );
                Ok(RouteDecision::Block)
            }
            other => bail!("unsupported sing-box route.rules[{index}] action {other}"),
        }
    }

    // audit24 M1: logical parent match fields count when
    // *written* (placeholder included), not only with data:
    // domain: [] on the parent must not silently widen to the
    // child conditions alone.
    fn has_match_fields(&self) -> bool {
        wrote_opt(&self.network)
            || wrote_opt(&self.domain)
            || wrote_opt(&self.domain_suffix)
            || wrote_opt(&self.domain_keyword)
            || wrote_opt(&self.domain_regex)
            || wrote_opt(&self.geosite)
            || wrote_opt(&self.inbound)
            || wrote_opt(&self.ip_version)
            || wrote_opt(&self.auth_user)
            || wrote_opt(&self.protocol)
            || wrote_opt(&self.client)
            || wrote_opt(&self.ip_cidr)
            || wrote_opt(&self.geoip)
            || self.ip_is_private.is_some()
            || wrote_opt(&self.source_geoip)
            || wrote_opt(&self.source_ip_cidr)
            || wrote_opt(&self.source_ip_is_private)
            || wrote_opt(&self.port)
            || wrote_opt(&self.port_range)
            || wrote_opt(&self.source_port)
            || wrote_opt(&self.source_port_range)
            || wrote_opt(&self.process_name)
            || wrote_opt(&self.process_path)
            || wrote_opt(&self.process_path_regex)
            || wrote_opt(&self.package_name)
            || wrote_opt(&self.package_name_regex)
            || wrote_opt(&self.user)
            || wrote_opt(&self.user_id)
            || wrote_opt(&self.clash_mode)
            || wrote_opt(&self.network_type)
            || wrote_opt(&self.network_is_expensive)
            || wrote_opt(&self.network_is_constrained)
            || wrote_opt(&self.interface_address)
            || wrote_opt(&self.network_interface_address)
            || wrote_opt(&self.default_interface_address)
            || wrote_opt(&self.wifi_ssid)
            || wrote_opt(&self.wifi_bssid)
            || wrote_opt(&self.preferred_by)
            || wrote_opt(&self.source_mac_address)
            || wrote_opt(&self.source_hostname)
            || wrote_opt(&self.rule_set)
            || self.rule_set_ip_cidr_match_source.is_some()
    }
}

fn wrote_opt(value: &Option<Value>) -> bool {
    matches!(value, Some(value) if !value.is_null())
}

fn merge_singbox_and_route_rule(
    target: &mut RouteRule,
    rule: RouteRule,
    index: usize,
) -> Result<()> {
    ensure!(
        target.networks.is_empty() || rule.networks.is_empty(),
        "sing-box route.rules[{index}] logical and combines multiple network matchers"
    );
    let target_has_domain = !target.domains.is_empty() || !target.geosite_sets.is_empty();
    let rule_has_domain = !rule.domains.is_empty() || !rule.geosite_sets.is_empty();
    ensure!(
        !target_has_domain || !rule_has_domain,
        "sing-box route.rules[{index}] logical and combines multiple domain matchers"
    );
    ensure!(
        target.ip_cidrs.is_empty() || rule.ip_cidrs.is_empty(),
        "sing-box route.rules[{index}] logical and combines multiple IP CIDR matchers"
    );
    ensure!(
        target.geoip_sets.is_empty() || rule.geoip_sets.is_empty(),
        "sing-box route.rules[{index}] logical and combines multiple geoip matchers"
    );
    ensure!(
        target.ports.is_empty() || rule.ports.is_empty(),
        "sing-box route.rules[{index}] logical and combines multiple port matchers"
    );
    ensure!(
        !rule.invert,
        "sing-box route.rules[{index}] logical and combines an inverted child"
    );
    ensure!(
        target.protocols.is_empty() || rule.protocols.is_empty(),
        "sing-box route.rules[{index}] logical and combines multiple protocol matchers"
    );
    ensure!(
        target.source_cidrs.is_empty() || rule.source_cidrs.is_empty(),
        "sing-box route.rules[{index}] logical and combines multiple source CIDR matchers"
    );
    ensure!(
        target.source_ports.is_empty() || rule.source_ports.is_empty(),
        "sing-box route.rules[{index}] logical and combines multiple source port matchers"
    );
    // audit27 M7: rule-set groups AND across children (see
    // RouteRule::merge_rule_set_groups); no longer rejected.
    ensure!(
        !target.ip_is_private || rule.ip_cidrs.is_empty() && rule.geoip_sets.is_empty(),
        "sing-box route.rules[{index}] logical and combines ip_is_private with IP matchers"
    );
    ensure!(
        !rule.ip_is_private || target.ip_cidrs.is_empty() && target.geoip_sets.is_empty(),
        "sing-box route.rules[{index}] logical and combines ip_is_private with IP matchers"
    );
    // audit31 L31-2-1: domain+IP warn happens once on the
    // final merged rule (see warn_if_domain_and_ip); the
    // merge-step warn duplicated it.
    target.networks.extend(rule.networks);
    target.domains.extend(rule.domains);
    target.geosite_sets.extend(rule.geosite_sets);
    target.ip_cidrs.extend(rule.ip_cidrs);
    target.geoip_sets.extend(rule.geoip_sets);
    target.ip_is_private |= rule.ip_is_private;
    target.ports.extend(rule.ports);
    target.protocols.extend(rule.protocols);
    target.source_cidrs.extend(rule.source_cidrs);
    target.source_ports.extend(rule.source_ports);
    target.merge_rule_set_groups(rule.rule_sets, rule.rule_set_groups);
    Ok(())
}
