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
    uvarint(MAX_RULES + 1, &mut payload);
    assert!(parse_srs(&wrap_srs(&payload, 2)).is_err());
}
