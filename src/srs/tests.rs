use super::*;
use crate::routing::MatchInput;
use std::io::Write;

fn domain_input(domain: &str) -> MatchInput<'_> {
    MatchInput {
        domain: Some(domain),
        ip: None,
        source: None,
        port: 443,
        network: RouteNetwork::Tcp,
    }
}

fn set_matches(rules: &[HeadlessRule], domain: &str) -> bool {
    rules.iter().any(|rule| rule.matches(&domain_input(domain)))
}

#[test]
fn parses_real_geosite_ads_fixture() {
    // Real upstream file (SagerNet sing-geosite rule-set branch),
    // the same fixture xbnode ships for its ad-blocking rule.
    let bytes = include_bytes!("testdata/geosite-category-ads-all.srs");
    let rules = parse_srs(bytes).expect("parse ads srs");
    assert!(!rules.is_empty());
    // pangle.cn is the entry xbnode's docs call out as present only
    // in the SagerNet list; doubleclick.net is a canonical ads domain.
    assert!(set_matches(&rules, "pangle.cn"), "pangle.cn should match");
    assert!(
        set_matches(&rules, "www.pangle.cn"),
        "subdomain of a suffix entry should match"
    );
    assert!(set_matches(&rules, "doubleclick.net"));
    assert!(!set_matches(&rules, "example.com"));
    assert!(!set_matches(&rules, "notpangle.cn.evil.example"));
}

#[test]
fn parses_real_antivirus_fixture() {
    let bytes = include_bytes!("testdata/geosite-category-antivirus.srs");
    let rules = parse_srs(bytes).expect("parse antivirus srs");
    assert!(!rules.is_empty());
    assert!(!set_matches(&rules, "example.com"));
}

#[test]
fn rejects_garbage_and_truncation() {
    assert!(parse_srs(b"").is_err());
    assert!(parse_srs(b"NOPE1234").is_err());
    assert!(parse_srs(b"SRS\x09xxxx").is_err(), "future version");
    let bytes = include_bytes!("testdata/geosite-category-ads-all.srs");
    for cut in [4, 10, 100, bytes.len() / 2, bytes.len() - 1] {
        assert!(parse_srs(&bytes[..cut]).is_err(), "truncated at {cut}");
    }
    // Bit flips in the payload must error, never panic.
    for index in (4..bytes.len()).step_by(97) {
        let mut mutated = bytes.to_vec();
        mutated[index] ^= 0xff;
        let _ = parse_srs(&mutated);
    }
}

fn uvarint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn string_list(values: &[&str], out: &mut Vec<u8>) {
    uvarint(values.len() as u64, out);
    for value in values {
        uvarint(value.len() as u64, out);
        out.extend_from_slice(value.as_bytes());
    }
}

fn wrap_srs(payload: &[u8], version: u8) -> Vec<u8> {
    let mut out = b"SRS".to_vec();
    out.push(version);
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(payload).unwrap();
    out.extend_from_slice(&encoder.finish().unwrap());
    out
}

#[test]
fn parses_synthetic_keyword_ip_port_and_logical_rules() {
    let mut payload = Vec::new();
    uvarint(2, &mut payload); // two rules
    // Rule 1 (default): domain_keyword + port, not inverted.
    payload.push(0);
    payload.push(ITEM_DOMAIN_KEYWORD);
    string_list(&["tracker"], &mut payload);
    payload.push(ITEM_PORT);
    uvarint(1, &mut payload);
    payload.extend_from_slice(&443u16.to_be_bytes());
    payload.push(ITEM_FINAL);
    payload.push(0);
    // Rule 2 (logical OR): ip_cidr range OR domain_regex, inverted=false.
    payload.push(1);
    payload.push(1); // OR
    uvarint(2, &mut payload);
    payload.push(0);
    payload.push(ITEM_IP_CIDR);
    payload.push(1); // ip set version
    payload.extend_from_slice(&1u64.to_be_bytes()); // one range
    uvarint(4, &mut payload);
    payload.extend_from_slice(&[203, 0, 113, 0]);
    uvarint(4, &mut payload);
    payload.extend_from_slice(&[203, 0, 113, 255]);
    payload.push(ITEM_FINAL);
    payload.push(0);
    payload.push(0);
    payload.push(ITEM_DOMAIN_REGEX);
    string_list(&[r"^ads\d+\.example\.com$"], &mut payload);
    payload.push(ITEM_FINAL);
    payload.push(0);
    payload.push(0); // logical invert = false

    let rules = parse_srs(&wrap_srs(&payload, 2)).expect("parse synthetic srs");
    assert_eq!(rules.len(), 2);
    assert!(set_matches(&rules, "x.tracker.example"));
    assert!(set_matches(&rules, "ads42.example.com"));
    assert!(!set_matches(&rules, "example.com"));

    let ip_input = |ip: &str| MatchInput {
        domain: None,
        ip: Some(ip.parse().unwrap()),
        source: None,
        port: 80,
        network: RouteNetwork::Tcp,
    };
    assert!(rules.iter().any(|r| r.matches(&ip_input("203.0.113.7"))));
    assert!(!rules.iter().any(|r| r.matches(&ip_input("203.0.114.7"))));
    // IPv4-mapped IPv6 must canonicalise into the v4 range.
    assert!(
        rules
            .iter()
            .any(|r| r.matches(&ip_input("::ffff:203.0.113.7")))
    );
}

#[test]
fn rejects_unsupported_metadata_items() {
    let mut payload = Vec::new();
    uvarint(1, &mut payload);
    payload.push(0);
    payload.push(ITEM_PROCESS_NAME);
    string_list(&["curl"], &mut payload);
    payload.push(ITEM_FINAL);
    payload.push(0);
    let error = parse_srs(&wrap_srs(&payload, 2)).expect_err("process item must fail loudly");
    assert!(format!("{error:#}").contains("metadata"), "{error:#}");
}

#[test]
fn rejects_zlib_bomb_and_huge_counts() {
    // Decompressed payload over the cap.
    let payload = vec![0u8; (MAX_DECOMPRESSED + 1) as usize];
    assert!(parse_srs(&wrap_srs(&payload, 2)).is_err());
    // Rule count over the cap (payload itself tiny).
    let mut payload = Vec::new();
    uvarint(MAX_TOTAL_RULES + 1, &mut payload);
    assert!(parse_srs(&wrap_srs(&payload, 2)).is_err());
}

#[test]
fn capacity_is_capped_by_remaining_payload() {
    let data = [0u8; 16];
    let reader = Reader::new(&data);
    // A huge declared count in a tiny payload must not reserve
    // a huge Vec: at most remaining/min_item + 1 slots.
    assert_eq!(reader.capacity(1_000_000, 8), 3);
    assert_eq!(reader.capacity(1_000_000, 1), 17);
    assert_eq!(reader.capacity(2, 8), 2);
    assert_eq!(reader.capacity(0, 8), 0);
}

#[test]
fn rejects_nested_rule_amplification() {
    // Each layer alone is under the old per-layer cap; together
    // they exceed the file-wide rule budget and must be rejected
    // at declaration time, before the children are read/allocated.
    let mut payload = Vec::new();
    uvarint(60_000, &mut payload); // top-level rules
    payload.push(1); // logical
    payload.push(1); // OR
    uvarint(60_000, &mut payload); // nested children: 120k total
    let error = parse_srs(&wrap_srs(&payload, 2)).expect_err("nested amplification");
    assert!(format!("{error:#}").contains("rules budget"), "{error:#}");
}

#[test]
fn rejects_string_entries_across_items() {
    // First keyword item consumes 600k of the 1M file-wide string
    // budget (empty strings); a second item declaring another
    // 600k must be rejected before its strings are read.
    let mut payload = Vec::new();
    uvarint(1, &mut payload);
    payload.push(0); // default rule
    payload.push(ITEM_DOMAIN_KEYWORD);
    uvarint(600_000, &mut payload);
    payload.resize(payload.len() + 600_000, 0); // 600k empty strings
    payload.push(ITEM_DOMAIN_KEYWORD);
    uvarint(600_000, &mut payload);
    let error = parse_srs(&wrap_srs(&payload, 2)).expect_err("string amplification");
    assert!(
        format!("{error:#}").contains("string entries budget"),
        "{error:#}"
    );
}

#[test]
fn budget_charges_are_cumulative_across_categories() {
    let mut budget = Budget::default();
    budget.charge_trie_entries(20_000_000).unwrap();
    assert!(budget.charge_trie_entries(20_000_000).is_err());
    let mut budget = Budget::default();
    budget.charge_ip_ranges(MAX_TOTAL_IP_RANGES).unwrap();
    assert!(budget.charge_ip_ranges(1).is_err());
    let mut budget = Budget::default();
    budget
        .charge_regex_entries(MAX_TOTAL_REGEX_ENTRIES)
        .unwrap();
    assert!(budget.charge_regex_entries(1).is_err());
}

#[test]
fn reverse_domain_handles_254_to_256_byte_domains() {
    for len in [253usize, 254, 255, 256] {
        let domain = "a".repeat(len);
        assert_eq!(&*reverse_domain(&domain), domain.as_bytes());
    }
    // Multibyte char straddling the old buf[len..len + 4] panic.
    for ascii in [252usize, 253, 254] {
        let domain = format!("{}é", "a".repeat(ascii));
        assert!(domain.len() <= 256);
        let reversed = reverse_domain(&domain);
        assert_eq!(reversed.len(), domain.len());
        assert!(reversed.starts_with("é".as_bytes()), "ascii={ascii}");
    }
    // Long domain takes the heap path and still reverses exactly.
    let domain = format!("{}.example.com", "a".repeat(300));
    let reversed = reverse_domain(&domain);
    assert!(reversed.starts_with(b"moc.elpmaxe."));
    assert_eq!(reversed.len(), domain.len());
}

fn succinct_set(labels: Vec<u8>, label_bitmap: Vec<u64>) -> SuccinctSet {
    let mut set = SuccinctSet {
        leaves: vec![0; label_bitmap.len()],
        label_bitmap,
        labels,
        ranks: Vec::new(),
        selects: Vec::new(),
    };
    set.init();
    set
}

#[test]
fn adguard_wildcard_chain_is_step_bounded() {
    // Chain of 40 `*` nodes: each level branches over every key
    // position, so unbounded matching is exponential in the key
    // length. Encoding per level: one label bit (0) + terminator
    // (1); labels are all `*`.
    let levels = 40usize;
    let mut bitmap = vec![0u64; (levels * 2).div_ceil(64)];
    for level in 0..levels {
        let terminator = level * 2 + 1;
        bitmap[terminator / 64] |= 1u64 << (terminator % 64);
    }
    let matcher = AdGuardTrieMatcher {
        set: succinct_set(vec![ANY_LABEL; levels], bitmap),
    };
    // Long (but valid-length) domain: must fail safe, not hang.
    let domain = format!("{}.example.com", "a".repeat(240));
    assert!(!matcher.matches_domain(&domain));
}

#[test]
fn domain_trie_huge_sibling_list_is_step_bounded() {
    // Root with 1M `a` siblings then a terminator: matching a
    // non-`a` first byte would scan all of them per packet.
    let siblings = 1_000_000usize;
    let mut bitmap = vec![0u64; (siblings + 1).div_ceil(64)];
    bitmap[siblings / 64] |= 1u64 << (siblings % 64);
    let matcher = DomainTrieMatcher {
        set: succinct_set(vec![b'a'; siblings], bitmap),
    };
    assert!(!matcher.matches_domain("zzzz.example.com"));
}

#[test]
fn ip_range_set_matches_inside_overlapping_ranges() {
    // [10.0.0.0, 10.0.0.100] shadowed by the later-starting
    // [10.0.0.50, 10.0.0.60]: 10.0.0.70 is only in the first
    // range and must still match (disjointness is not assumed).
    let v4 = |last: u8| IpAddr::V4(Ipv4Addr::new(10, 0, 0, last));
    let set =
        IpRangeSet::new(vec![(v4(50), v4(60)), (v4(0), v4(100)), (v4(101), v4(110))]).unwrap();
    for last in [0, 49, 50, 60, 70, 100, 101, 110] {
        assert!(set.matches_ip(v4(last)), "10.0.0.{last} should match");
    }
    assert!(!set.matches_ip(v4(111)));
    assert!(!set.matches_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 0))));
    // Overlapping + adjacent ranges coalesce into one.
    assert_eq!(set.len(), 1);
    // Same for IPv6, including a range ending at the top of the
    // address space (adjacency arithmetic must not overflow).
    let v6 = |last: u128| IpAddr::V6(Ipv6Addr::from(last));
    let set = IpRangeSet::new(vec![
        (v6(50), v6(60)),
        (v6(0), v6(u128::MAX)),
        (v6(1000), v6(2000)),
    ])
    .unwrap();
    assert!(set.matches_ip(v6(70)));
    assert!(set.matches_ip(v6(u128::MAX)));
    assert_eq!(set.len(), 1);
    // Disjoint ranges stay disjoint.
    let set = IpRangeSet::new(vec![(v4(0), v4(10)), (v4(20), v4(30))]).unwrap();
    assert_eq!(set.len(), 2);
    assert!(!set.matches_ip(v4(15)));
}
