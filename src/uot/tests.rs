use super::*;

include!("../../tests/performance/uot.rs");

#[test]
fn stream_packet_parsing_preserves_following_and_partial_packets() -> Result<()> {
    for target in [
        ProxyTarget::Ip("[::1]:53".parse()?),
        ProxyTarget::Domain("example.com".into(), 53),
    ] {
        let request = legacy_associate_request();
        let first = encode_associate_packet(&target, b"first")?;
        let second = encode_associate_packet(&target, b"second")?;
        let mut pending = bytes::BytesMut::from(&first[..]);
        pending.extend_from_slice(&second[..second.len() - 1]);
        let (destination, payload, connect) = take_stream_packet(&request, &mut pending)?.unwrap();
        assert_eq!(destination, target);
        assert_eq!(payload, b"first");
        assert!(!connect);
        assert_eq!(&pending[..], &second[..second.len() - 1]);
        assert!(take_stream_packet(&request, &mut pending)?.is_none());
        pending.extend_from_slice(&[*second.last().unwrap()]);
        assert_eq!(
            take_stream_packet(&request, &mut pending)?.unwrap().1,
            b"second"
        );
        assert!(pending.is_empty());
    }
    Ok(())
}

#[test]
fn roundtrips_associate_packet() {
    let target = ProxyTarget::Domain("example.com".to_string(), 53);
    let packet = encode_associate_packet(&target, b"abc").unwrap();
    let (decoded, payload) = decode_associate_packet(&packet).unwrap();
    assert_eq!(decoded, target);
    assert_eq!(payload, b"abc");
}

#[test]
fn mapped_ipv6_source_encodes_as_ipv4() {
    // Dual-stack UDP sockets report IPv4 peers as [::ffff:a.b.c.d];
    // the associate packet must carry the IPv4 form peers expect.
    let mapped = ProxyTarget::Ip("[::ffff:127.0.0.1]:53".parse().unwrap());
    let packet = encode_associate_packet(&mapped, b"abc").unwrap();
    assert_eq!(packet[0], AF_IPV4);
    let (decoded, payload) = decode_associate_packet(&packet).unwrap();
    assert_eq!(decoded, ProxyTarget::Ip("127.0.0.1:53".parse().unwrap()));
    assert_eq!(payload, b"abc");
}

#[test]
fn parses_socks_udp_packet() {
    let target = ProxyTarget::Ip("1.2.3.4:53".parse().unwrap());
    let packet = encode_socks_udp_packet(&target, b"abc").unwrap();
    let (decoded, payload) = parse_socks_udp_packet(&packet).unwrap();
    assert_eq!(decoded, target);
    assert_eq!(payload, b"abc");
}

#[test]
fn legacy_request_preserves_initial_packet() {
    let target = ProxyTarget::Domain(LEGACY_MAGIC_ADDRESS.to_string(), 0);
    let (request, packet) = decode_request_for_target(&target, b"abc").unwrap();
    assert!(!request.is_connect);
    assert_eq!(packet, b"abc");
}

#[test]
fn v2_request_can_be_split_and_preserves_initial_packet() {
    let target = magic_target();
    let request = encode_v2_associate_request().unwrap();
    assert!(!v2_request_complete(&request[..3]).unwrap());
    assert!(v2_request_complete(&request).unwrap());

    let packet =
        encode_associate_packet(&ProxyTarget::Ip("1.2.3.4:53".parse().unwrap()), b"abc").unwrap();
    let mut payload = request;
    payload.extend_from_slice(&packet);
    let (decoded, initial_packet) = decode_request_for_target(&target, &payload).unwrap();
    assert!(!decoded.is_connect);
    assert_eq!(initial_packet, packet);
}

#[test]
fn reassembles_stream_packets_from_pending_buffer() {
    let target = ProxyTarget::Ip("1.2.3.4:53".parse().unwrap());
    let request = UotRequest {
        is_connect: false,
        destination: target.clone(),
    };
    let packet = encode_associate_packet(&target, b"hello").unwrap();
    let mut pending = bytes::BytesMut::from(&packet[..3]);
    assert!(
        take_stream_packet(&request, &mut pending)
            .unwrap()
            .is_none()
    );
    pending.extend_from_slice(&packet[3..]);
    let (decoded, payload, _) = take_stream_packet(&request, &mut pending)
        .unwrap()
        .expect("complete packet");
    assert_eq!(decoded, target);
    assert_eq!(payload, b"hello");
    assert!(pending.is_empty());
}

#[test]
fn decode_rejects_empty_domain_zero_port_and_bad_flag() -> Result<()> {
    // Associate packet to port 0.
    let packet = encode_associate_packet(&ProxyTarget::Ip("127.0.0.1:0".parse()?), b"x")?;
    assert!(decode_associate_packet(&packet).is_err());
    // Connect request with an invalid flag byte.
    let mut request = encode_v2_associate_request()?;
    request[0] = 2;
    assert!(decode_v2_request(&request).is_err());
    // Associate placeholder (0.0.0.0:0) stays valid.
    assert!(!decode_v2_request(&encode_v2_associate_request()?)?.is_connect);
    // SOCKS UDP packet to an empty domain.
    let socks = [0u8, 0, 0, 3, 0, 0, 53, b'x'];
    assert!(parse_socks_udp_packet(&socks).is_err());
    Ok(())
}

#[test]
fn audit27_stream_pending_drain_and_capacity_reclaim() {
    // audit27: the old over-cap sample died on port-0
    // validation, never reaching the cap. A single packet is
    // at most ~65.8 KiB, so the reachable semantics are:
    // complete packet + incomplete residual forwards the
    // complete one, and draining to empty reclaims capacity
    // (associate branch included).
    let request = legacy_associate_request();
    let target = ProxyTarget::Ip("127.0.0.1:53".parse().unwrap());
    let packet = encode_associate_packet(&target, b"hello").unwrap();
    let mut pending = bytes::BytesMut::with_capacity(MAX_STREAM_PENDING + 4096);
    pending.extend_from_slice(&packet);
    pending.extend_from_slice(&packet[..5]); // incomplete next header
    let (_, payload, _) = take_stream_packet(&request, &mut pending)
        .unwrap()
        .expect("complete packet drains beside residual");
    assert_eq!(payload, b"hello");
    assert!(
        take_stream_packet(&request, &mut pending)
            .unwrap()
            .is_none()
    );
    pending.clear();
    // Simulate a drained-to-empty buffer via a full packet.
    pending.extend_from_slice(&packet);
    assert!(
        take_stream_packet(&request, &mut pending)
            .unwrap()
            .is_some()
    );
    assert!(pending.is_empty());
    assert!(
        pending.capacity() <= MAX_STREAM_PENDING,
        "capacity {} not reclaimed",
        pending.capacity()
    );
}

#[test]
fn mapped_ipv6_destination_decodes_as_ipv4() {
    // audit31 M-3: a client spelling the destination as mapped
    // IPv6 (AF_IPV6 `::ffff:8.8.8.8`) names the IPv4 host.
    // Decoding must canonicalize, or the destination key never
    // equals the IPv4 reply source and the reply is dropped
    // as uncontacted. The Shadowrocket (`::ffff:0:a.b.c.d`)
    // and IPv4-compatible (`::a.b.c.d`) spellings unwrap the
    // same way `canonical_ip` does everywhere else.
    for octets in [
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 8, 8, 8, 8],
        [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 8, 8, 8, 8],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8],
    ] {
        let mut packet = vec![AF_IPV6];
        packet.extend_from_slice(&octets);
        packet.extend_from_slice(&53u16.to_be_bytes());
        packet.extend_from_slice(&3u16.to_be_bytes());
        packet.extend_from_slice(b"abc");
        let (destination, payload) = decode_associate_packet(&packet).unwrap();
        assert_eq!(
            destination,
            ProxyTarget::Ip("8.8.8.8:53".parse().unwrap()),
            "octets {octets:?}"
        );
        assert_eq!(payload, b"abc");
    }
    // A real IPv6 destination keeps its form.
    let mut packet = vec![AF_IPV6];
    packet.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    packet.extend_from_slice(&53u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.push(b'x');
    let (destination, _) = decode_associate_packet(&packet).unwrap();
    assert_eq!(
        destination,
        ProxyTarget::Ip("[2001:db8::1]:53".parse().unwrap())
    );
}

#[test]
fn mapped_ipv6_connect_destination_decodes_as_ipv4() {
    // audit31 M-3, connect form: SOCKS-type 0x04 carrying a
    // mapped address in the v2 request header.
    let mut request = vec![1u8, 0x04];
    request.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 8, 8, 8, 8]);
    request.extend_from_slice(&53u16.to_be_bytes());
    let decoded = decode_v2_request(&request).unwrap();
    assert!(decoded.is_connect);
    assert_eq!(
        decoded.destination,
        ProxyTarget::Ip("8.8.8.8:53".parse().unwrap())
    );
}

#[test]
fn domain_destination_key_canonicalizes_spelling_variants() {
    // audit32 L-1: trailing dot and case (ASCII and
    // non-ASCII) are one destination key. The proxy exit's
    // domain-form reply source is usually the
    // no-trailing-dot lowercase spelling; the client may
    // have contacted any of these.
    for host in ["example.com", "example.com.", "EXAMPLE.COM", "Example.Com."] {
        assert_eq!(
            canonical_target(&ProxyTarget::Domain(host.into(), 53)),
            ProxyTarget::Domain("example.com".into(), 53),
            "{host}"
        );
    }
    for host in ["ä.example.com", "Ä.example.com", "Ä.EXAMPLE.COM."] {
        assert_eq!(
            canonical_target(&ProxyTarget::Domain(host.into(), 53)),
            ProxyTarget::Domain("ä.example.com".into(), 53),
            "{host}"
        );
    }
    // Final sigma folds to σ (Unicode case folding), so the
    // key does not depend on how the exit lowercased `Σ`.
    for host in ["ΟΣ.example", "ος.example", "οσ.example"] {
        assert_eq!(canonical_domain_host(host), "οσ.example", "{host}");
    }
    assert_eq!(canonical_domain_host("ẞ.example."), "ß.example");
    // Port is part of the key; a different host stays apart.
    assert_ne!(
        canonical_target(&ProxyTarget::Domain("example.com.".into(), 53)),
        canonical_target(&ProxyTarget::Domain("example.com".into(), 54))
    );
    assert_ne!(
        canonical_domain_host("other.example.com."),
        canonical_domain_host("example.com")
    );
}

#[test]
fn domain_destination_spelling_preserved_at_decode() {
    // audit32 L-1: canonicalization is keying-only. The
    // destination routing/dialling sees keeps the client's
    // spelling (trailing dot, non-ASCII uppercase) in both
    // associate and connect form, so no valid target is
    // rewritten into a name validation or the resolver
    // would treat differently.
    let target = ProxyTarget::Domain("Ä.Example.COM.".into(), 53);
    let packet = encode_associate_packet(&target, b"abc").unwrap();
    let (decoded, payload) = decode_associate_packet(&packet).unwrap();
    assert_eq!(decoded, target);
    assert_eq!(payload, b"abc");

    let host = "Ä.Example.COM.";
    let mut request = vec![1u8, 0x03, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&53u16.to_be_bytes());
    let decoded = decode_v2_request(&request).unwrap();
    assert!(decoded.is_connect);
    assert_eq!(decoded.destination, target);
}
