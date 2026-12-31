use super::*;

#[test]
fn parses_default_scheme() {
    let scheme = PaddingScheme::default();
    assert_eq!(scheme.preface_padding_len().unwrap(), 30);
    assert!(!scheme.md5().is_empty());
}

#[test]
fn rejects_missing_stop() {
    let error = PaddingScheme::from_text("1=100-200").unwrap_err();
    assert!(error.to_string().contains("missing stop"));
}

#[test]
fn rejects_invalid_rule() {
    let error = PaddingScheme::from_text("stop=8\n1=bad").unwrap_err();
    assert!(error.to_string().contains("invalid padding range"));
}

#[test]
fn samples_padding_range_inclusive() {
    // Inclusive + unbiased: 10-11 must produce both values
    // (the old half-open modulo always produced 10).
    let scheme = PaddingScheme::from_text("stop=8\n1=10-11").unwrap();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..64 {
        let sizes = scheme.record_payload_sizes(1).unwrap();
        assert!(sizes == vec![10] || sizes == vec![11]);
        seen.insert(sizes[0]);
    }
    assert_eq!(seen.len(), 2);
}

#[test]
fn rejects_oversized_and_malformed_schemes() {
    // Server-pushed scheme must not be able to force a huge
    // allocation on the client.
    assert!(PaddingScheme::from_text("stop=8\n0=100000000-100000000").is_err());
    assert!(PaddingScheme::from_text("stop=8\n0=65536-65536").is_err());
    assert!(PaddingScheme::from_text("stop=8\n0=500-100").is_err());
    assert!(PaddingScheme::from_text("stop=8\nstop=9\n0=1-1").is_err());
    assert!(PaddingScheme::from_text("stop=8\n0=1-1\n0=2-2").is_err());
    assert!(PaddingScheme::from_text("stop=2000000\n0=1-1").is_err());
    let many_rules = format!("stop=8\n0={}", vec!["1-1"; 65].join(","));
    assert!(PaddingScheme::from_text(&many_rules).is_err());
    // Boundary values still parse.
    assert!(PaddingScheme::from_text("stop=8\n0=65535-65535").is_ok());
}

#[test]
fn audit18_padding_cumulative_cap() {
    // 5 packets x 60000B each pass the per-packet cap but
    // exceed the cumulative cap.
    let scheme = (0..5)
        .map(|i| format!("{i}=60000-60000"))
        .collect::<Vec<_>>()
        .join("\n");
    let error = PaddingScheme::from_text(&format!("stop=8\n{scheme}")).unwrap_err();
    assert!(error.to_string().contains("cumulative"), "{error}");
}
