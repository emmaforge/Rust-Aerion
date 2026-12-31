use super::*;
use std::net::SocketAddr;

#[test]
fn routes_by_domain_suffix_and_keyword() {
    let mut suffix = RouteRule::new(RouteDecision::Direct);
    suffix.domains.push(DomainMatcher::suffix("example.com"));
    let mut keyword = RouteRule::new(RouteDecision::Proxy("proxy".to_string()));
    keyword.domains.push(DomainMatcher::keyword("video"));
    let table = RouteTable {
        rules: vec![suffix, keyword],
        default: RouteDecision::Block,
        ..RouteTable::default()
    };
    assert_eq!(
        table.decide(
            &ProxyTarget::Domain("api.example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Direct
    );
    assert_eq!(
        table.decide(
            &ProxyTarget::Domain("video.cdn.test".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Proxy("proxy".to_string())
    );
    assert_eq!(
        table.decide(
            &ProxyTarget::Domain("other.test".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Block
    );
}

#[test]
fn routes_by_cidr_private_ip_port_and_network() -> Result<()> {
    let mut rule = RouteRule::new(RouteDecision::Direct);
    rule.networks.push(RouteNetwork::Udp);
    rule.ip_cidrs.push(IpCidr::parse("10.0.0.0/8")?);
    rule.ports.push(PortRange::parse("53")?);
    let table = RouteTable {
        rules: vec![rule],
        default: RouteDecision::Proxy("proxy".to_string()),
        ..RouteTable::default()
    };
    assert_eq!(
        table.decide(
            &ProxyTarget::Ip("10.1.2.3:53".parse::<SocketAddr>()?),
            RouteNetwork::Udp
        ),
        RouteDecision::Direct
    );
    assert_eq!(
        table.decide(
            &ProxyTarget::Ip("10.1.2.3:53".parse::<SocketAddr>()?),
            RouteNetwork::Tcp
        ),
        RouteDecision::Proxy("proxy".to_string())
    );
    Ok(())
}

#[test]
fn prefixed_domain_matchers_follow_xray_style() -> Result<()> {
    let exact = DomainMatcher::from_prefixed("full:api.example.com")?.unwrap();
    let suffix = DomainMatcher::from_prefixed("domain:example.org")?.unwrap();
    let regex = DomainMatcher::from_prefixed(r"regexp:^cdn\d+\.example\.net$")?.unwrap();
    let dotless = DomainMatcher::from_prefixed("dotless:local")?.unwrap();
    assert!(exact.matches("api.example.com"));
    assert!(!exact.matches("www.api.example.com"));
    assert!(suffix.matches("static.example.org"));
    assert!(regex.matches("cdn12.example.net"));
    assert!(dotless.matches("my-local-host"));
    assert!(!dotless.matches("my-local-host.example.com"));
    Ok(())
}

#[test]
fn xray_plain_domain_matchers_are_substrings() -> Result<()> {
    let plain = DomainMatcher::xray("cdn")?.unwrap();
    let full = DomainMatcher::xray("full:cdn.example.com")?.unwrap();
    assert!(plain.matches("video-cdn.example.com"));
    assert!(!plain.matches("video.example.com"));
    assert!(full.matches("cdn.example.com"));
    assert!(!full.matches("video-cdn.example.com"));
    Ok(())
}

#[test]
fn wildcard_domain_matchers_follow_glob_style() -> Result<()> {
    let wildcard = DomainMatcher::wildcard("*.cdn?.example.com")?;
    assert!(wildcard.matches("img.cdn1.example.com"));
    assert!(wildcard.matches("static.cdn2.example.com"));
    assert!(!wildcard.matches("cdn1.example.com"));
    assert!(!wildcard.matches("img.cdn12.example.com"));
    Ok(())
}

#[test]
fn clash_domain_wildcards_follow_mihomo_style() -> Result<()> {
    let plus = DomainMatcher::clash_wildcard("+.baidu.com")?;
    assert!(plus.matches("baidu.com"));
    assert!(plus.matches("tieba.baidu.com"));
    assert!(plus.matches("123.tieba.baidu.com"));

    let dot = DomainMatcher::clash_wildcard(".baidu.com")?;
    assert!(!dot.matches("baidu.com"));
    assert!(dot.matches("tieba.baidu.com"));
    assert!(dot.matches("123.tieba.baidu.com"));

    let star = DomainMatcher::clash_wildcard("*.baidu.com")?;
    assert!(!star.matches("baidu.com"));
    assert!(star.matches("tieba.baidu.com"));
    assert!(!star.matches("123.tieba.baidu.com"));
    Ok(())
}

#[test]
fn routes_by_geoip_and_geosite_sets() -> Result<()> {
    let mut domain_rule = RouteRule::new(RouteDecision::Proxy("site".to_string()));
    domain_rule.add_geosite_set("category-test");
    let mut ip_rule = RouteRule::new(RouteDecision::Proxy("ip".to_string()));
    ip_rule.add_geoip_set("test");
    let mut table = RouteTable {
        rules: vec![domain_rule, ip_rule],
        default: RouteDecision::Direct,
        ..RouteTable::default()
    };
    table.add_geosite_set("category-test", vec![DomainMatcher::suffix("example.com")]);
    table.add_geoip_set("test", vec![IpCidr::parse("203.0.113.0/24")?]);

    assert_eq!(
        table.try_decide(
            &ProxyTarget::Domain("api.example.com".to_string(), 443),
            RouteNetwork::Tcp
        )?,
        RouteDecision::Proxy("site".to_string())
    );
    assert_eq!(
        table.try_decide(
            &ProxyTarget::Ip("203.0.113.10:443".parse::<SocketAddr>()?),
            RouteNetwork::Tcp
        )?,
        RouteDecision::Proxy("ip".to_string())
    );
    Ok(())
}

#[test]
fn loads_geo_sets_from_text_lines() -> Result<()> {
    let mut table = RouteTable::default();
    table.add_geosite_lines(
        "ads",
        [
            "# comment",
            "domain:example.com",
            "full:api.example.net # inline comment",
            "keyword:tracker",
        ],
    )?;
    table.add_geoip_lines("lab", ["203.0.113.0/24", "", "2001:db8::/32"])?;

    assert!(
        table
            .geosite_sets
            .get("ads")
            .expect("geosite set")
            .iter()
            .any(|matcher| matcher.matches("cdn.example.com"))
    );
    let ipv6_sample = "2001:db8::1".parse()?;
    assert!(
        table
            .geoip_sets
            .get("lab")
            .expect("geoip set")
            .iter()
            .any(|cidr| cidr.contains(ipv6_sample))
    );
    Ok(())
}

#[test]
fn missing_geo_set_is_explicit_error() {
    let mut rule = RouteRule::new(RouteDecision::Direct);
    rule.add_geosite_set("missing");
    let table = RouteTable {
        rules: vec![rule],
        default: RouteDecision::Block,
        ..RouteTable::default()
    };
    let error = table
        .try_decide(
            &ProxyTarget::Domain("example.com".to_string(), 443),
            RouteNetwork::Tcp,
        )
        .expect_err("missing geosite set must fail explicitly");
    assert!(error.to_string().contains("geosite set missing"));
}

#[test]
fn shared_route_table_reflects_replacement() {
    let target = ProxyTarget::Domain("example.com".to_string(), 443);
    let shared = SharedRouteTable::new(RouteTable {
        rules: Vec::new(),
        default: RouteDecision::Direct,
        ..RouteTable::default()
    });
    assert_eq!(
        shared.decide(&target, RouteNetwork::Tcp),
        RouteDecision::Direct
    );

    shared.replace(RouteTable {
        rules: Vec::new(),
        default: RouteDecision::Block,
        ..RouteTable::default()
    });
    assert_eq!(
        shared.decide(&target, RouteNetwork::Tcp),
        RouteDecision::Block
    );
}

#[test]
fn normalize_domain_cow_borrows_when_already_normalized() {
    assert!(matches!(
        normalize_domain_cow("api.example.com"),
        Cow::Borrowed("api.example.com")
    ));
    assert!(matches!(
        normalize_domain_cow(" api.example.com. "),
        Cow::Borrowed("api.example.com")
    ));
    assert_eq!(normalize_domain_cow("API.Example.COM."), "api.example.com");
    assert_eq!(normalize_domain("API.Example.COM."), "api.example.com");
}

#[test]
fn decide_normalizes_uppercase_target_once_for_all_rules() {
    let mut first = RouteRule::new(RouteDecision::Proxy("proxy".to_string()));
    first.domains.push(DomainMatcher::suffix("other.test"));
    let mut second = RouteRule::new(RouteDecision::Direct);
    second.domains.push(DomainMatcher::suffix("example.com"));
    let table = RouteTable {
        rules: vec![first, second],
        default: RouteDecision::Block,
        ..RouteTable::default()
    };
    assert_eq!(
        table.decide(
            &ProxyTarget::Domain("API.EXAMPLE.COM.".to_string(), 443),
            RouteNetwork::Udp
        ),
        RouteDecision::Direct
    );
}

#[test]
fn needs_sniff_only_when_a_rule_can_read_sniffed_metadata() {
    let ip_target = ProxyTarget::Ip("203.0.113.7:443".parse::<SocketAddr>().unwrap());
    // IP-only rule-set: sniffed domain/protocol are never read.
    let mut ip_rule = RouteRule::new(RouteDecision::Block);
    ip_rule
        .rule_sets
        .push(Arc::new(vec![HeadlessRule::Default(Box::new(
            HeadlessDefaultRule {
                ip_cidrs: vec![IpCidr::parse("203.0.113.0/24").unwrap()],
                ..HeadlessDefaultRule::default()
            },
        ))]));
    let table = RouteTable {
        rules: vec![ip_rule],
        ..RouteTable::default()
    };
    assert!(!table.needs_sniff(&ip_target));

    // Domain rule-set against a bare IP: SNI recovery is needed.
    let mut domain_rule = RouteRule::new(RouteDecision::Block);
    domain_rule
        .rule_sets
        .push(Arc::new(vec![HeadlessRule::Default(Box::new(
            HeadlessDefaultRule {
                domains: vec![DomainMatcher::suffix("example.com")],
                ..HeadlessDefaultRule::default()
            },
        ))]));
    let table = RouteTable {
        rules: vec![domain_rule],
        ..RouteTable::default()
    };
    assert!(table.needs_sniff(&ip_target));
    assert!(!table.needs_sniff(&ProxyTarget::Domain("example.com".to_string(), 443)));
}

#[test]
fn mapped_cidr_prefix_below_96_is_exact_not_v4_slash0() {
    // ::ffff:10.0.0.0/104 is exactly 10.0.0.0/8 in mapped space.
    let cidr = IpCidr::parse("::ffff:10.0.0.0/104").unwrap();
    assert!(cidr.contains("10.1.2.3".parse().unwrap()));
    assert!(cidr.contains("::ffff:10.1.2.3".parse().unwrap()));
    assert!(!cidr.contains("11.0.0.1".parse().unwrap()));
    // Prefix < 96: the range also covers non-mapped v6 space and
    // must not collapse to "all IPv4" by saturating_sub — here
    // /95 covers the whole mapped block (first 95 bits match the
    // mapped pattern) plus ::fffe:0:0/95's sibling space.
    let wide = IpCidr::parse("::ffff:10.0.0.0/95").unwrap();
    assert!(wide.contains("192.168.1.1".parse().unwrap()));
    assert!(wide.contains("::fffe:1.2.3.4".parse().unwrap()));
    assert!(!wide.contains("2001:db8::1".parse().unwrap()));
    // A v6 CIDR that does not cover the mapped block must not
    // match IPv4 addresses.
    let v6 = IpCidr::parse("2001:db8::/32").unwrap();
    assert!(!v6.contains("10.0.0.1".parse().unwrap()));
    // IPv4 CIDR still catches mapped forms (private-block bypass).
    let v4 = IpCidr::parse("127.0.0.0/8").unwrap();
    assert!(v4.contains("::ffff:127.0.0.1".parse().unwrap()));
    assert!(!v4.contains("::1".parse().unwrap()));
}

#[test]
fn empty_domain_keyword_never_matches() {
    assert!(!DomainMatcher::keyword("").matches("example.com"));
    assert!(!DomainMatcher::keyword("  ").matches("example.com"));
    assert!(!DomainMatcher::dotless("").matches("localhost"));
    assert!(DomainMatcher::keyword("ample").matches("example.com"));
    assert!(DomainMatcher::from_prefixed("keyword:").unwrap().is_none());
    assert!(DomainMatcher::from_prefixed("dotless:").unwrap().is_none());
    // audit25 M1: empty regex / empty prefixed values are
    // placeholders (None), never catch-all or dead keyword.
    assert!(DomainMatcher::regex("").is_err());
    assert!(DomainMatcher::regex("  ").is_err());
    for v in [
        "regexp:", "regex:", "full:", "domain:", "keyword:", "*.", "FULL:", "Regexp:",
    ] {
        assert!(DomainMatcher::xray(v).unwrap().is_none(), "{v}");
        assert!(DomainMatcher::from_prefixed(v).unwrap().is_none(), "{v}");
    }
    assert!(DomainMatcher::xray("FULL:example.com").unwrap().is_some());
}

#[test]
fn decide_error_blocks_instead_of_default_direct() {
    // Rule references a geosite set that was never loaded:
    // decision error must Block, not fall back to Direct.
    let mut rule = RouteRule::new(RouteDecision::Block);
    rule.add_geosite_set("missing-set");
    let table = RouteTable {
        rules: vec![rule],
        default: RouteDecision::Direct,
        ..RouteTable::default()
    };
    assert_eq!(
        table.decide(
            &ProxyTarget::Domain("example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Block
    );
    let shared = SharedRouteTable::new(table);
    assert_eq!(
        shared.decide(
            &ProxyTarget::Domain("example.com".to_string(), 443),
            RouteNetwork::Tcp
        ),
        RouteDecision::Block
    );
}

#[test]
fn embedded_translation_ipv4_is_private_blocked() {
    let blocked = [
        "64:ff9b::7f00:1",           // NAT64 well-known -> 127.0.0.1
        "64:ff9b::a00:1",            // NAT64 -> 10.0.0.1
        "64:ff9b:1:c0a8:101::",      // NAT64 local-use -> 192.168.1.1
        "2002:7f00:1::",             // 6to4 -> 127.0.0.1
        "2002:c0a8:101::",           // 6to4 -> 192.168.1.1
        "2001:0:7f00:1::",           // Teredo server 127.0.0.1
        "2001:0:808:808::f5ff:fffe", // Teredo client ~10.0.0.1 (XOR)
    ];
    for addr in blocked {
        let ip: IpAddr = addr.parse().expect("parse");
        assert!(is_private_blocked_ip(ip), "{addr} must be blocked");
        assert!(is_private_ip(ip), "{addr} must read private");
    }
    // audit12 A2-L-01: documentation/reserved/discard ranges and
    // the deprecated IPv4-compatible form are blocked too.
    for addr in [
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "240.0.0.1",
        "100::1",
        "2001:2::1",
        "2001:db8::1",
        "fec0::1",
        "::127.0.0.1",
        "::10.0.0.1",
        "64:ff9b:1:c0a8:1:100::", // RFC 6052 /48 -> 192.168.1.1
    ] {
        let ip: IpAddr = addr.parse().expect("parse");
        assert!(is_private_blocked_ip(ip), "{addr} must be blocked");
    }
    // Public embedded addresses are not blocked for the prefix.
    for addr in [
        "64:ff9b::808:808",
        "64:ff9b:1:808:8:800::", // RFC 6052 /48 -> 8.8.8.8
        "2002:808:808::",
        "2001:4860:4860::8888",
    ] {
        let ip: IpAddr = addr.parse().expect("parse");
        assert!(!is_private_blocked_ip(ip), "{addr} must not be blocked");
    }
}

#[test]
fn audit18_builtin_case_variant_tag_shadows() {
    let tags: std::collections::BTreeSet<String> = ["Direct".to_string()].into_iter().collect();
    assert_eq!(
        RouteDecision::from_outbound_with_tags("direct", &tags).unwrap(),
        RouteDecision::Proxy("Direct".to_string())
    );
    let ambiguous: std::collections::BTreeSet<String> =
        ["Direct".to_string(), "DIRECT".to_string()]
            .into_iter()
            .collect();
    assert!(RouteDecision::from_outbound_with_tags("direct", &ambiguous).is_err());
    // No such outbound: builtin fallback kept.
    assert_eq!(
        RouteDecision::from_outbound_with_tags("direct", &Default::default()).unwrap(),
        RouteDecision::Direct
    );
}

#[test]
fn audit26_dead_domain_matchers_not_conditions() {
    // Pure-dot exact/suffix/keyword are dead and must not count
    // as a rule condition (invert would become catch-all).
    assert!(DomainMatcher::exact(".").is_dead());
    assert!(DomainMatcher::suffix(".").is_dead());
    // audit27 M3: keyword "." is live (near-catch-all), not dead.
    assert!(!DomainMatcher::keyword(".").is_dead());
    assert!(DomainMatcher::keyword(".").matches("www.example.com"));
    assert!(DomainMatcher::from_prefixed("full:.").unwrap().is_none());
    assert!(DomainMatcher::from_prefixed("domain:.").unwrap().is_none());
    // Leading-dot suffix spelling normalizes to a live suffix.
    let m = DomainMatcher::suffix(".example.com");
    assert!(!m.is_dead());
    assert!(m.matches("www.example.com"));
    assert!(m.matches("example.com"));
    // Empty wildcard suffix is rejected, explicit * stays legal.
    assert!(DomainMatcher::wildcard("*.").is_err());
    assert!(DomainMatcher::clash_wildcard("*.").is_err());
    assert!(DomainMatcher::wildcard("*").is_ok());
    let mut rule = RouteRule::new(RouteDecision::Direct);
    rule.domains.push(DomainMatcher::suffix("."));
    assert!(!rule.has_conditions());
}

#[test]
fn audit27_dead_matchers_and_rule_set_groups() {
    // audit27 M3: `*` / internal `..` / dotless-with-dot never
    // match and must not count as conditions.
    for matcher in [
        DomainMatcher::exact("*"),
        DomainMatcher::exact("*.example.com"),
        DomainMatcher::exact("example..com"),
        DomainMatcher::suffix("*"),
        DomainMatcher::suffix("*example.com"),
        DomainMatcher::suffix("example..com"),
        DomainMatcher::keyword("*"),
        DomainMatcher::keyword("a*b"),
        DomainMatcher::dotless("a.b"),
        DomainMatcher::dotless("*"),
    ] {
        assert!(matcher.is_dead(), "{matcher:?} should be dead");
        let mut rule = RouteRule::new(RouteDecision::Direct);
        rule.domains.push(matcher);
        assert!(!rule.has_conditions());
    }
    // (?!) never compiles with the regex crate: loud already.
    assert!(DomainMatcher::regex("(?!)").is_err());
    assert!(DomainMatcher::clash_wildcard("+.*").is_err());
    assert!(DomainMatcher::from_prefixed("full:*").unwrap().is_none());
    assert!(
        DomainMatcher::from_prefixed("dotless:a.b")
            .unwrap()
            .is_none()
    );
    assert!(!DomainMatcher::keyword(".").is_dead());
    assert!(!DomainMatcher::dotless("localhost").is_dead());

    // audit27 M7: rule_set_groups AND across groups, OR within.
    use crate::routing::{HeadlessDefaultRule, HeadlessRule};
    use std::sync::Arc;
    let domain_set = |suffix: &str| {
        Arc::new(vec![HeadlessRule::Default(Box::new(HeadlessDefaultRule {
            domains: vec![DomainMatcher::suffix(suffix)],
            ..Default::default()
        }))])
    };
    let mut rule = RouteRule::new(RouteDecision::Block);
    rule.rule_set_groups = vec![
        vec![domain_set("example.com"), domain_set("example.org")],
        vec![domain_set("www.example.com")],
    ];
    assert!(rule.has_conditions());
    let target = |host: &str| crate::protocol::ProxyTarget::Domain(host.to_string(), 443);
    assert!(rule.matches(&target("www.example.com"), RouteNetwork::Tcp));
    // First group matches, second does not: AND must fail
    // (the old single OR vector would have matched).
    assert!(!rule.matches(&target("mail.example.com"), RouteNetwork::Tcp));
    assert!(!rule.matches(&target("www.example.org"), RouteNetwork::Tcp));
}

#[test]
fn audit28_dead_syntax_empty_geo_and_clash_placeholder() {
    // Dead regex is loud at construction (beside true
    // conditions it would poison the AND / invert catch-all).
    for pattern in ["^$", "^$|^$", "a^", "[^\\s\\S]", "^\\.{0}$"] {
        assert!(DomainMatcher::regex(pattern).is_err(), "{pattern}");
        assert!(
            DomainMatcher::from_prefixed(&format!("regexp:{pattern}"))
                .unwrap()
                .is_none(),
            "{pattern}"
        );
    }
    for matcher in [
        DomainMatcher::keyword(".."),
        DomainMatcher::keyword("a..b"),
        DomainMatcher::keyword("a b"),
        DomainMatcher::exact("example.com:443"),
        DomainMatcher::suffix("example.com/path"),
        DomainMatcher::exact("+"),
    ] {
        assert!(matcher.is_dead(), "{matcher:?} should be dead");
    }
    // audit32 union: hyphen-edge suffix is sniff-live.
    assert!(!DomainMatcher::suffix("-bad.example.com").is_dead());
    assert!(!DomainMatcher::keyword(".example.").is_dead());
    assert!(DomainMatcher::keyword(".").is_catch_all());
    assert!(DomainMatcher::regex(".*").unwrap().is_catch_all());
    // clash placeholders and empty geo assets are loud.
    for pattern in ["+.", "+..", "+.?"] {
        assert!(DomainMatcher::clash_wildcard(pattern).is_err(), "{pattern}");
    }
    let mut table = RouteTable::default();
    assert!(table.add_geosite_lines("cn", ["# only a comment"]).is_err());
    assert!(table.add_geosite_lines("cn", ["keyword:*"]).is_err());
    assert!(table.add_geoip_lines("cn", [""]).is_err());
    assert!(table.add_geosite_lines("cn", ["example.com"]).is_ok());
}

#[test]
fn audit29_dead_regex_legal_forms_and_alphabet() {
    // Legal grouped/flag/alternation spellings must compile
    // and match (audit29 M02: previous anchor scan rejected
    // all of these at every entrance).
    for (pattern, domain) in [
        (r"(?i:^example\.com$)", "example.com"),
        (r"(?i)^example\.com$", "example.com"),
        (r"(?m)^a\.example$", "a.example"),
        (r"(?:^a\.com$|^b\.com$)", "b.com"),
        (r"(a$|b)", "xb"),
        (r"x(foo$|bar)y", "xbary"),
        (r"[]^a]", "^"),
        (r"(?P<n>^a)", "a.example"),
        (r"(^a|b)\.com", "b.com"),
        (r"x{0}^a", "a.example"),
        (r"^.*\..*$", "example.com"),
    ] {
        let matcher = DomainMatcher::regex(pattern)
            .unwrap_or_else(|e| panic!("{pattern} should compile: {e}"));
        assert!(matcher.matches(domain), "{pattern} should match {domain}");
    }
    // Provably dead shapes stay loud (audit29 M03).
    for pattern in [
        r"^\s+$",
        r"^\+$",
        r"^example\.com:443$",
        r"^a/b$",
        r"(?:^$)",
        r"(^$)",
        r"^(?:)$",
        r"^a{0,0}$",
        r"^\b\B$",
        r"^.{254,}$",
        r"x[^\s\S]",
        r"a\Ab",
        r"a\Zb",
        r"^[A-Z]+$",
        // audit31 M31-R1: ^[^\w.-]+$ moved to the live
        // matrix below -- under the unified alphabet it
        // matches Nl/No domains such as ².example, which
        // validate_domain_target accepts.
        r"^$|^$",
    ] {
        assert!(
            DomainMatcher::regex(pattern).is_err(),
            "{pattern} should be dead"
        );
    }
    // Case-insensitive uppercase is live again.
    assert!(DomainMatcher::regex(r"(?i)^[A-Z]+$").is_ok());
    // wildcard "+." lands on ^\+$ and is loud now.
    assert!(DomainMatcher::wildcard("+.").is_err());
    // Keyword/dotless length (audit29 M03).
    assert!(DomainMatcher::keyword(&"a".repeat(254)).is_dead());
    // audit32 union: a >63 keyword segment / dotted label
    // can appear in a sniffed SNI name, so it is live;
    // dotless hosts (validate/DNS single label) keep 63.
    assert!(!DomainMatcher::keyword(&format!("{}.com", "a".repeat(64))).is_dead());
    assert!(!DomainMatcher::keyword(&"a".repeat(64)).is_dead());
    assert!(!DomainMatcher::keyword(&"a".repeat(63)).is_dead());
    assert!(DomainMatcher::dotless(&"a".repeat(64)).is_dead());
    // Numeric TLD / hex-IP forms: sniff-live (audit32
    // M32-6-2 union), no longer dead.
    assert!(!DomainMatcher::exact("example.123").is_dead());
    assert!(!DomainMatcher::suffix("123").is_dead());
    assert!(!DomainMatcher::dotless("12345").is_dead()); // audit30: contains match, a12345 is live
    assert!(!DomainMatcher::exact("0xdeadbeef").is_dead());
    assert!(!DomainMatcher::suffix("www.0xdeadbeef").is_dead());
    assert!(!DomainMatcher::exact("-a.com").is_dead());
    assert!(!DomainMatcher::exact("a-.com").is_dead());
    assert!(!DomainMatcher::exact(&format!("{}.com", "a".repeat(64))).is_dead());
    // Dotless exact label over 63 stays dead (validate/DNS
    // cap, SNI contains a dot).
    assert!(DomainMatcher::exact(&"a".repeat(64)).is_dead());
    assert!(!DomainMatcher::keyword("123").is_dead());
    // IDN: ZWNJ/combining marks and unicode label length.
    assert!(!DomainMatcher::exact("می\u{200c}خواهم.example").is_dead());
    assert!(!DomainMatcher::exact("cafe\u{0301}.example").is_dead());
    assert!(!DomainMatcher::exact("example\u{064b}.example").is_dead()); // Arabic mark
    assert!(!DomainMatcher::exact(&format!("{}.example", "汉".repeat(22))).is_dead());
    // Clash widening shapes are loud (audit29 L08).
    for pattern in ["+..example.com", "..example.com", "+.*.example.com"] {
        assert!(DomainMatcher::clash_wildcard(pattern).is_err(), "{pattern}");
    }
    assert!(DomainMatcher::clash_wildcard("+.example.com").is_ok());
    // PortRange placeholders (audit29 L18).
    assert!(PortRange::parse(":").is_err());
    assert!(PortRange::parse("-").is_err());
    assert!(PortRange::parse("0:0").is_err());
    assert!(PortRange::parse(":0").is_err());
    assert!(PortRange::parse(":2000").is_ok());
    assert!(PortRange::parse("2000:").is_ok());
    // Catch-all probe: dotted-all warns, narrow alternation not.
    assert!(DomainMatcher::regex(r"^.*\..*$").unwrap().is_catch_all());
    assert!(
        !DomainMatcher::regex(r"^(localhost|a\.b|x|example\.com)$")
            .unwrap()
            .is_catch_all()
    );
}

#[test]
fn audit30_dead_regex_hir_matrix() {
    // Legal shapes the hand scanner mis-rejected.
    for pattern in [
        r"^[b-y]+$",
        // Digit class itself is live; only the anchored
        // all-digit last label is dead (audit31 M31-R3,
        // moved to the dead list below).
        r"^[2-8]+\.com$",
        r"^[c-x]+\.com$",
        // audit32 union: all-digit single label is a live
        // DNS query name, not dead.
        r"^[2-8]+$",
        r"(?i)^[A-Y]+$",
        r"(?i)[B-Y]",
        r"[[:^alpha:]]",
        r"[[:^digit:]]",
        r"(?x)^example \.com$",
        r"(?x: ^ a \.com $ )",
        r"(a?)^b",
        r"(?:a{0})^b",
        r"a$(b?)",
        r"a$(?:)",
        r"a$(\b)",
        r"a(?i)[A-Z]",
        r"(?x)^a b$",
        r"[]^a]",
        r"(?i:^example\.com$)",
        r"(?:^a$|^b$)",
    ] {
        assert!(
            DomainMatcher::regex(pattern).is_ok(),
            "{pattern} should be live"
        );
    }
    // Provably dead shapes that used to slip through.
    for pattern in [
        r" example\.com ",
        r"(?-i)^[A-Z]+$",
        r"(?m-i)^[A-Z]+$",
        r"(?-i:[A-Z]+)",
        r"(ab){200}",
        r"(?:a{100}b{100})c{100}",
        r"(?:a{200}|b{200})c{100}",
        r"^(?:a{200}){2}$",
        r"$a?b",
        r"$a*b",
        r"$a{0}b",
        r"^(?:a{0})$",
        r"^(?i)$",
        r"[\x20]",
        r"\p{White_Space}",
        r"[a&&b]",
        r"\b^\B",
        r"(^a){2}",
        r"(a$){2}",
    ] {
        assert!(
            DomainMatcher::regex(pattern).is_err(),
            "{pattern} should be dead"
        );
    }
}

#[test]
fn audit31_dead_regex_alphabet_unified() {
    // audit31 M31-R1: one alphabet (validate_domain_target
    // minus folded ASCII uppercase) for literal, class and
    // byte-class judgements. Non-ASCII uppercase and Nl/No
    // numerics are live in every spelling.
    for (pattern, domain) in [
        (r"[Ä]", "Ä.example"),
        (r"[À-Þ]", "Ä.example"),
        (r"[\u{391}-\u{3a9}]", "Α.example"),
        (r"[²]", "².example"),
        (r"[½]", "½.example"),
        (r"[①]", "①.example"),
        (r"Ä", "Ä.example"),
        (r"^[^\w.-]+$", "²"),
        (r"[^\w.-]", "².example"),
    ] {
        let matcher = DomainMatcher::regex(pattern)
            .unwrap_or_else(|e| panic!("{pattern} should be live: {e}"));
        assert!(matcher.matches(domain), "{pattern} should match {domain}");
        assert!(!matcher.is_dead());
    }
    // A lone UTF-8 lead byte class can match invalid
    // UTF-8, so the &str regex compiler itself rejects it
    // loud at construction (never a live matcher, never an
    // invert catch-all); the judge need not classify it.
    assert!(DomainMatcher::regex(r"(?-u)[\xC3]").is_err());
    // Non-ASCII punctuation/symbols, combining marks, join
    // controls and impossible UTF-8 bytes are dead in
    // every spelling (invert would make them catch-alls).
    for pattern in [
        r"^©+$",
        r"^€\.com$",
        r"^\u{a0}$",
        r"^\u{200b}$",
        r"[\u{301}]",
        r"[\u{200c}]",
        r"©",
        r"€",
        r"(?-u)\xFF",
        r"(?-u)[\xC0-\xC1]",
        r"(?-u)[\xF5-\xFF]",
        r"(?-u)\xC2(?-u)\xA9",
    ] {
        assert!(
            DomainMatcher::regex(pattern).is_err(),
            "{pattern} should be dead"
        );
    }
}

#[test]
fn audit31_dead_regex_hir_composition() {
    // audit31 M31-R2: nested anchors/boundaries, optional
    // dead branches and alternation min_len from live
    // branches only.
    for pattern in [
        r"^(?:$)",
        r"(?:^)$",
        r"^(?:\b$)",
        r"(?m:^(?:$))",
        r"(?:\b)\B",
        r"\b(?:\B)",
        r"((\b))\B",
        r"^(?:[A-Z]?)$",
        r"^(?:\s?)$",
        r"\b(?:[A-Z]?)\B",
        r"(?:[A-Z]|a{200})b{100}",
        r"(?:a\b){2}",
    ] {
        assert!(
            DomainMatcher::regex(pattern).is_err(),
            "{pattern} should be dead"
        );
    }
    for (pattern, domain) in [
        (r"^(?:a?)$", "a"),
        (r"^(?:[A-Z]|a)$", "a"),
        (r"(?:\b)?\B", "ab"),
        (r"(?:^a|a$){2}", "aa"),
        (r"(?:^a?){2}", "a"),
        (r"(?:[A-Z]|a{10})b{10}", "aaaaaaaaaabbbbbbbbbb"),
    ] {
        let matcher = DomainMatcher::regex(pattern)
            .unwrap_or_else(|e| panic!("{pattern} should be live: {e}"));
        assert!(matcher.matches(domain), "{pattern} should match {domain}");
    }
}

#[test]
fn audit31_dead_regex_label_structure() {
    // audit31 M31-R3 label structure, rejudged on the
    // validate∪sniff union in audit32 (M32-6-2): label
    // >63, hyphen label edges, all-digit last label and
    // 0x-hex are sniff-live and must not be killed --
    // including the optional-quantifier and
    // end-anchor-only spellings (M32-2-2). `..`, anchored
    // leading/trailing dot and total >253 stay dead.
    for pattern in [
        r"^a\.\\.b$",
        r"a\.\\.b",
        r"^\.a$",
        r"a\.$",
        r"^.{254,}$",
        // Optional dead sub-expression, anchored: only
        // the empty match remains, which is no domain.
        r"^(?:©)?$",
        r"^(?:a\.\\.b)?$",
        r"^(?:[A-Z])?$",
    ] {
        assert!(
            DomainMatcher::regex(pattern).is_err(),
            "{pattern} should be dead"
        );
    }
    let long_label = "a".repeat(64);
    for (pattern, domain) in [
        (r"^[a-z]{64,}\.com$", format!("{long_label}.com")),
        (r"[^\\.]{64}", long_label.clone()),
        (r"^a{100}\.com$", format!("{}.com", "a".repeat(100))),
        (r"^-a\.com$", "-a.com".to_string()),
        (r"^a-\.com$", "a-.com".to_string()),
        (r"a-\.com", "a-.com".to_string()),
        (r"^a\.-b\.com$", "a.-b.com".to_string()),
        (r"^example\.123$", "example.123".to_string()),
        (r"^[a-z]+\.[0-9]+$", "example.123".to_string()),
        (r"^[0-9]+$", "123".to_string()),
        (r"^0x[0-9a-f]+$", "0xabc".to_string()),
        (r"(?i)^0x[0-9a-f]+$", "0xabc".to_string()),
        // audit32 L32-6-2: all_x recognises x|X.
        (r"^(?i)0[x][0-9a-f]+$", "0xabc".to_string()),
        // Optional-quantifier spellings (M32-2-2).
        (r"^[0-9]*$", "123".to_string()),
        (r"^[0-9]?$", "1".to_string()),
        (r"^(?:[0-9]+)?$", "123".to_string()),
        (r"^[a-z]+\.[0-9]*$", "example.123".to_string()),
        (r"^[a-z]+\.[0-9]?$", "example.1".to_string()),
        (r"^(?:-a\.com)?$", "-a.com".to_string()),
        (r"^(?:example\.123)?$", "example.123".to_string()),
        // End-anchor-only spellings (M32-2-2).
        (r"\.[0-9]+$", "example.123".to_string()),
        (r"example\.123$", "example.123".to_string()),
        (r"[a-z]+\.[0-9]+$", "example.123".to_string()),
        (r"[0-9]+\.[0-9]+$", "1.2".to_string()),
        (
            r"^[a-z]{63}$",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        ),
        (r"^example\.[0-9]+[a-z]$", "example.123a".to_string()),
        (r"[0-9]+$", "example.a123".to_string()),
        (r"-a\.com", "x-a.com".to_string()),
        (r"^0x[0-9a-f]+\.com$", "0xabc.com".to_string()),
    ] {
        let matcher = DomainMatcher::regex(pattern)
            .unwrap_or_else(|e| panic!("{pattern} should be live: {e}"));
        assert!(matcher.matches(&domain), "{pattern} should match {domain}");
        assert!(!matcher.is_dead());
    }
    // Conservative misses stay live rather than risk a
    // kill: a dotless >63 run and a 22-CJK label are
    // dead on every surface, but the summary no longer
    // proves it without the sniff context.
    assert!(DomainMatcher::regex(r"^a{64}$").is_ok());
    assert!(DomainMatcher::regex(r"^(?:汉){22}$").is_ok());
    assert!(DomainMatcher::regex(r"^(?:汉){21}$").is_ok());
    // Wildcard/suffix spellings of the sniff-live shapes.
    assert!(DomainMatcher::wildcard("*.123").is_ok());
    assert!(DomainMatcher::clash_wildcard("+.123").is_ok());
    assert!(DomainMatcher::clash_wildcard("+.-a.com").is_ok());
}

#[test]
fn audit32_judge_memo_class_sharing_and_budget() {
    // M32-2-1: nested anchored alternation used to cost
    // 2^k judge visits. P(k+1) = (?:^a|P(k)b), pattern
    // xP(k)y, k=80 (~650 bytes): memoized, returns live.
    let mut nested = r"[^\w.-]".to_string();
    for _ in 0..80 {
        nested = format!(r"(?:^a|{nested}b)");
    }
    let pattern = format!("x{nested}y");
    assert!(pattern.len() <= 1024);
    assert!(DomainMatcher::regex(&pattern).is_ok());
    // Repeated large class: summary shared, interval
    // intersection instead of 140 full codepoint scans.
    let repeated = r"[^\w.-]".repeat(140);
    // Round 33 judge now proves this dead (every atom
    // excludes all domain chars); loud rejection is
    // the correct verdict, summary sharing still
    // bounds the work.
    assert!(DomainMatcher::regex(&repeated).is_err());
    // Budget overflow is loud, never a silent live.
    let err = regex_never_matches_with_budget(r"^example\.com$", 1).unwrap_err();
    assert!(err.to_string().contains("too complex to judge"), "{err}");
    assert!(!regex_never_matches(r"^example\.com$").unwrap());
    assert!(regex_never_matches(r"^[A-Z]+$").unwrap());
}

#[test]
fn audit32_byte_class_utf8_fragments() {
    // M32-2-3: byte-class/literal fragments that can
    // only assemble a non-domain char are judged dead
    // by the concat byte-run UTF-8 DP. (Measured: the
    // &str regex compiler itself also loud-rejects
    // every (?-u) high-byte spelling below, so none of
    // them could ever construct a live matcher; the
    // judge verdict is asserted directly so the DP is
    // what is under test, and the public entrance is
    // asserted loud either way.)
    for pattern in [
        r"(?-u)[\xC2][\xA9]",       // ©
        r"(?-u)\xC2[\xA9]",         // ©
        r"(?-u)[\xE2][\x82][\xAC]", // €
        r"(?-u)[\xC2][\x80-\x9F]",  // C1 controls
        r"a(?-u)[\xC2][\xA9]",      // after a domain char
        r"(?-u)[\xC2][\xA9]\.com",  // before a suffix
    ] {
        assert!(
            regex_never_matches(pattern).unwrap(),
            "{pattern} should be judged dead"
        );
        assert!(
            DomainMatcher::regex(pattern).is_err(),
            "{pattern} should be loud"
        );
    }
    // Fragments that can assemble a domain char are
    // judged live: C3 A9 = é, C2 B5 = µ.
    for pattern in [
        r"(?-u)[\xC3][\xA9]",
        r"(?-u)[\xC2-\xC3][\xA9]",
        r"(?-u)[\xC2][\xA9\xB5]",
        // Run starting with a continuation byte is not
        // rechecked: a preceding alternation can supply
        // the lead byte (é path).
        r"(?:(?-u)[\xC2]|(?-u)[\xC3])(?-u)[\xA9]",
    ] {
        assert!(
            !regex_never_matches(pattern).unwrap(),
            "{pattern} should be judged live"
        );
    }
}

#[test]
fn audit33_judge_aggregate_budget_and_class_batching() {
    // M33-2-1 crafted shape: 53 distinct 16k-wide CJK
    // classes (endpoint decremented to dodge the class
    // cache). Interval batching makes each class one
    // segment note, so the whole pattern's judge work
    // is far under one collection grant -- it stays
    // live and cheap instead of ~43万 notes.
    let crafted: String = (0..53)
        .map(|i| format!(r"[\u{{4e00}}-\u{{{:x}}}]", 0x8dff - i))
        .collect();
    assert!(crafted.len() <= 1024);
    let (dead, work) = regex_never_matches_with_work(&crafted).unwrap();
    assert!(!dead, "crafted CJK pattern is live");
    assert!(work < JUDGE_GRANT_PER_REGEX, "batched work {work}");
    assert!(DomainMatcher::regex(&crafted).is_ok());

    // Batch summary equivalence spot checks: live
    // non-ASCII classes, a dead private-use class, and
    // word-category tagging across a segment boundary.
    let matcher = DomainMatcher::regex(r"^[\u{0400}-\u{052f}]+$").unwrap();
    assert!(matcher.matches("ж"));
    assert!(DomainMatcher::regex(r"^[\u{e000}-\u{f8ff}]+$").is_err());
    assert!(DomainMatcher::regex(r"^[\u{4e00}-\u{8dff}]\b\.com$").is_ok());
    assert!(DomainMatcher::regex(r"^[\u{4e00}-\u{8dff}]\B\.com$").is_err());
    assert!(DomainMatcher::regex(r"^example\.[\d\u{4e00}-\u{8dff}]+$").is_ok());

    // Aggregate budget arithmetic: base allowance lets
    // one pattern spend the single-pattern budget, the
    // per-regex grant pools, and sustained over-grant
    // work loud-refuses instead of multiplying.
    let mut budget = RegexJudgeBudget::new(JUDGE_GRANT_PER_REGEX, JUDGE_COLLECTION_CEILING);
    budget.charge(JUDGE_WORK_BUDGET).unwrap();
    // Two charges pool base + 2 grants of allowance, so
    // the second must spend 2 grants + 1 to exceed it
    // (exactly 2 grants lands on the allowance).
    let err = budget.charge(JUDGE_GRANT_PER_REGEX * 2 + 1).unwrap_err();
    assert!(err.to_string().contains("aggregate"), "{err}");
    // Legitimate geo volume: thousands of simple
    // patterns (work in the hundreds) never approach it.
    let mut budget = RegexJudgeBudget::geosite();
    for _ in 0..10_000 {
        budget.charge(200).unwrap();
    }

    // Geosite entrance wiring: a high-work shape (53
    // classes over ~300 domain intervals each, work
    // well over one grant) repeated past the pooled
    // allowance loud-refuses the whole set; the same
    // set with simple regexp lines loads fine.
    let heavy: String = (0..53)
        .map(|i| format!(r"[\u{{370}}-\u{{{:x}}}]", 0x2fff - i))
        .collect();
    let (dead, work) = regex_never_matches_with_work(&heavy).unwrap();
    assert!(!dead && work > JUDGE_GRANT_PER_REGEX * 2, "work {work}");
    let mut table = RouteTable::default();
    let lines: Vec<String> = (0..1000).map(|_| format!("regexp:{heavy}")).collect();
    let err = table.add_geosite_lines("heavy", lines).unwrap_err();
    assert!(err.to_string().contains("aggregate"), "{err}");
    let mut table = RouteTable::default();
    let lines: Vec<String> = (0..2000)
        .map(|i| format!(r"regexp:^cdn{i}\.example\.net$"))
        .collect();
    table.add_geosite_lines("legit", lines).unwrap();
    // The crafted-but-batched shape also loads in bulk:
    // cheap work is not refused for its spelling.
    let mut table = RouteTable::default();
    let lines: Vec<String> = (0..200).map(|_| format!("regexp:{crafted}")).collect();
    table.add_geosite_lines("crafted", lines).unwrap();
}

#[test]
fn audit33_byte_fragment_separators() {
    // L33-2-1: zero-width / {1} separators no longer
    // break the byte run and dodge the DP.
    for pattern in [
        r"(?-u)[\xC2]\b(?-u)[\xA9]",
        r"(?-u)[\xC2]\B(?-u)[\xA9]",
        r"(?-u)[\xC2]{1}(?-u)[\xA9]",
        r"(?-u)[\xC2](?:)(?-u)[\xA9]",
        r"(?:(?-u)[\xC2]){1}(?-u)[\xA9]",
        r"(?-u)[\xC2](?:\b)(?-u)[\xA9]",
    ] {
        assert!(
            regex_never_matches(pattern).unwrap(),
            "{pattern} should be judged dead"
        );
        // Geosite spelling drops the dead line instead
        // of failing the whole set with a compile error.
        assert!(
            DomainMatcher::from_prefixed(&format!("regexp:{pattern}"))
                .unwrap()
                .is_none(),
            "{pattern} should drop as a dead geosite line"
        );
    }
    // Separated fragments that assemble a domain char
    // stay judged live (C3 A9 = é).
    for pattern in [
        r"(?-u)[\xC3]\b(?-u)[\xA9]",
        r"(?-u)[\xC3]{1}(?-u)[\xA9]",
        r"(?-u)[\xC3](?:)(?-u)[\xA9]",
    ] {
        assert!(
            !regex_never_matches(pattern).unwrap(),
            "{pattern} should be judged live"
        );
    }
}

#[test]
fn audit31_word_boundary_context() {
    // audit31 L31-2-3: \b{start/end/half} pairing and
    // mandatory neighbouring char wordness.
    for pattern in [
        r"\b{start}\b{end}",
        r"a\b{start}b",
        r"a\b{end}b",
        r"example\B\.com",
        r"a\b[a-z]",
        r"\b{start-half}\b{end}",
        r"a\b{start-half}",
    ] {
        assert!(
            DomainMatcher::regex(pattern).is_err(),
            "{pattern} should be dead"
        );
    }
    for (pattern, domain) in [
        (r"example\b\.com", "example.com"),
        (r"\b{start}example", "example.com"),
        (r"example\b{end}\.com", "example.com"),
        (r"a\B[a-z]", "ab.example"),
    ] {
        let matcher = DomainMatcher::regex(pattern)
            .unwrap_or_else(|e| panic!("{pattern} should be live: {e}"));
        assert!(matcher.matches(domain), "{pattern} should match {domain}");
    }
}

#[test]
fn audit31_catch_all_probes_and_cached_dead() {
    // audit31 L31-2-2: exact alternation of the old probe
    // set is not a catch-all; ^.{4,}$ is.
    assert!(
        !DomainMatcher::regex(r"^(a\.b|example\.com|www\.example\.co\.uk|a\.b\.c\.d)$")
            .unwrap()
            .is_catch_all()
    );
    assert!(DomainMatcher::regex(r"^.{4,}$").unwrap().is_catch_all());
    assert!(DomainMatcher::regex(r"^.*\..*$").unwrap().is_catch_all());
    assert!(
        !DomainMatcher::regex(r"^[a-z]+\.[a-z]+$")
            .unwrap()
            .is_catch_all()
    );
    // audit31 M31-R4: dead verdict cached at construction;
    // geosite regexp lines drop dead shapes to None in one
    // compile+judge pass.
    let matcher = DomainMatcher::regex(r"[\u{E000}-\u{10FFFF}]").unwrap();
    assert!(!matcher.is_dead());
    assert!(
        DomainMatcher::from_prefixed(r"regexp:^[A-Z]+$")
            .unwrap()
            .is_none()
    );
    assert!(
        DomainMatcher::from_prefixed(r"regexp:^cdn\d+\.example\.net$")
            .unwrap()
            .is_some()
    );
    // Source /0 parses with source wording (log only).
    assert_eq!(IpCidr::parse_source("0.0.0.0/0").unwrap().prefix(), 0);
}

#[test]
fn audit31_domain_ip_warn_forces() {
    // audit31 L31-2-1: structural forcing, not any() scans.
    fn headless(domain: bool, ip: bool) -> HeadlessRule {
        let mut rule = HeadlessDefaultRule::default();
        if domain {
            rule.domains.push(DomainMatcher::exact("example.com"));
        }
        if ip {
            rule.ip_cidrs.push(IpCidr::parse("10.0.0.0/8").unwrap());
        }
        HeadlessRule::Default(Box::new(rule))
    }
    fn rule_with_sets(sets: Vec<Vec<HeadlessRule>>) -> RouteRule {
        let mut rule = RouteRule::new(RouteDecision::Direct);
        rule.rule_sets = sets.into_iter().map(Arc::new).collect();
        rule
    }
    // Single binary set, one headless rule with domain+IP:
    // forces both (old code missed this).
    assert!(rule_with_sets(vec![vec![headless(true, true)]]).domain_ip_forced());
    // Domain-only set beside ip-only set in one OR group:
    // forces neither, even with an unrelated port group.
    let mut rule = rule_with_sets(vec![
        vec![headless(true, false)],
        vec![headless(false, true)],
    ]);
    assert!(!rule.domain_ip_forced());
    let mut port_rule = HeadlessDefaultRule::default();
    port_rule.ports.push(PortRange::parse("443").unwrap());
    rule.rule_set_groups
        .push(vec![Arc::new(vec![HeadlessRule::Default(Box::new(
            port_rule,
        ))])]);
    assert!(!rule.domain_ip_forced());
    // Flat domain + group whose set offers a domain-only
    // branch beside an ip-only branch: no force.
    let mut rule = rule_with_sets(vec![vec![headless(true, false), headless(false, true)]]);
    rule.domains.push(DomainMatcher::exact("example.com"));
    assert!(!rule.domain_ip_forced());
    // Flat domain + set forcing IP: forced.
    let mut rule = rule_with_sets(vec![vec![headless(false, true)]]);
    rule.domains.push(DomainMatcher::exact("example.com"));
    assert!(rule.domain_ip_forced());
    // Logical AND inside a set forces both; OR neither.
    let and = HeadlessRule::Logical {
        or_mode: false,
        rules: vec![headless(true, false), headless(false, true)],
        invert: false,
    };
    assert!(rule_with_sets(vec![vec![and]]).domain_ip_forced());
    let or = HeadlessRule::Logical {
        or_mode: true,
        rules: vec![headless(true, false), headless(false, true)],
        invert: false,
    };
    assert!(!rule_with_sets(vec![vec![or]]).domain_ip_forced());
    // Inverted rule forces neither side.
    let mut rule = RouteRule::new(RouteDecision::Direct);
    rule.domains.push(DomainMatcher::exact("example.com"));
    rule.ip_cidrs.push(IpCidr::parse("10.0.0.0/8").unwrap());
    assert!(rule.domain_ip_forced());
    rule.invert = true;
    assert!(!rule.domain_ip_forced());
}
