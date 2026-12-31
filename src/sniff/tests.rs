use super::*;

fn client_hello(sni: &str) -> Vec<u8> {
    let mut extensions = Vec::new();
    // server_name extension
    let mut entry = vec![0u8];
    entry.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    entry.extend_from_slice(sni.as_bytes());
    let mut list = (entry.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&entry);
    extensions.extend_from_slice(&0u16.to_be_bytes());
    extensions.extend_from_slice(&(list.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&list);
    // a padding-ish second extension after SNI
    extensions.extend_from_slice(&0x0015u16.to_be_bytes());
    extensions.extend_from_slice(&4u16.to_be_bytes());
    extensions.extend_from_slice(&[0, 0, 0, 0]);

    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(&[7u8; 32]);
    hello.push(0); // session id
    hello.extend_from_slice(&2u16.to_be_bytes());
    hello.extend_from_slice(&[0x13, 0x01]);
    hello.push(1);
    hello.push(0);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);

    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&[
        ((hello.len() >> 16) & 0xff) as u8,
        ((hello.len() >> 8) & 0xff) as u8,
        (hello.len() & 0xff) as u8,
    ]);
    handshake.extend_from_slice(&hello);

    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[test]
fn tls_sni_extracted_and_prefixes_need_more() {
    let hello = client_hello("Www.Example.COM");
    let (outcome, result) = sniff_tcp(&hello);
    assert_eq!(outcome, SniffOutcome::Identified);
    assert_eq!(result.protocol, Some("tls"));
    assert_eq!(result.domain.as_deref(), Some("www.example.com"));
    for cut in [1, 3, 5, 20, hello.len() - 10] {
        let (outcome, _) = sniff_tcp(&hello[..cut]);
        assert_eq!(outcome, SniffOutcome::NeedMore, "cut {cut}");
    }
}

#[test]
fn tls_without_sni_still_tls() {
    let mut hello = client_hello("example.com");
    // Corrupt the extension type so no SNI is found.
    let pos = hello.windows(2).position(|w| w == [0, 0]).unwrap();
    hello[pos + 1] = 0x2b;
    let (outcome, result) = sniff_tcp(&hello);
    assert_eq!(outcome, SniffOutcome::Identified);
    assert_eq!(result.protocol, Some("tls"));
}

#[test]
fn http_host_and_connect_authority() {
    let (outcome, result) = sniff_tcp(b"GET / HTTP/1.1\r\nHost: Ads.Example.com:8080\r\n\r\n");
    assert_eq!(outcome, SniffOutcome::Identified);
    assert_eq!(result.protocol, Some("http"));
    assert_eq!(result.domain.as_deref(), Some("ads.example.com"));

    let (_, result) = sniff_tcp(b"CONNECT tracker.example.net:443 HTTP/1.1\r\n\r\n");
    assert_eq!(result.domain.as_deref(), Some("tracker.example.net"));

    let (outcome, _) = sniff_tcp(b"GET / HTTP/1.1\r\nHo");
    assert_eq!(outcome, SniffOutcome::NeedMore);
    let (outcome, _) = sniff_tcp(b"GE");
    assert_eq!(outcome, SniffOutcome::NeedMore);
}

#[test]
fn bittorrent_handshake_and_near_misses() {
    let mut handshake = b"\x13BitTorrent protocol".to_vec();
    handshake.extend_from_slice(&[0u8; 48]);
    let (outcome, result) = sniff_tcp(&handshake);
    assert_eq!(outcome, SniffOutcome::Identified);
    assert_eq!(result.protocol, Some("bittorrent"));

    let (outcome, _) = sniff_tcp(b"\x13BitTorrent prot");
    assert_eq!(outcome, SniffOutcome::NeedMore);
    let (outcome, _) = sniff_tcp(b"\x13BitTorrent protocoX");
    assert_eq!(outcome, SniffOutcome::Unknown);
    let (outcome, _) = sniff_tcp(b"\x13Something else entirely......");
    assert_eq!(outcome, SniffOutcome::Unknown);
}

#[test]
fn udp_bittorrent_variants_and_dns() {
    // uTP: type=ST_DATA(0) version=1, no extensions, nonzero
    // connection_id (0 would read as a WireGuard initiation),
    // 20-byte header.
    let mut utp = vec![0x01, 0, 0x12, 0x34];
    utp.extend_from_slice(&[0u8; 16]);
    utp.extend_from_slice(b"payload");
    assert_eq!(sniff_udp(&utp).protocol, Some("bittorrent"));

    // UDP tracker connect.
    let mut tracker = vec![0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80];
    tracker.extend_from_slice(&[0, 0, 0, 0]);
    tracker.extend_from_slice(&[1, 2, 3, 4]);
    assert_eq!(sniff_udp(&tracker).protocol, Some("bittorrent"));

    // DHT ping query.
    let dht = b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe";
    assert_eq!(sniff_udp(dht).protocol, Some("bittorrent"));

    // DNS query for www.example.com.
    let mut dns = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    dns.extend_from_slice(b"\x03www\x07example\x03com\x00\x00\x01\x00\x01");
    let result = sniff_udp(&dns);
    assert_eq!(result.protocol, Some("dns"));
    assert_eq!(result.domain.as_deref(), Some("www.example.com"));

    // Random / truncated packets identify nothing and never panic.
    for len in 0..64 {
        let packet: Vec<u8> = (0..len).map(|i| (i * 37 % 251) as u8).collect();
        let _ = sniff_udp(&packet);
        let _ = sniff_tcp(&packet);
    }
}

#[test]
fn ssh_banner() {
    let (outcome, result) = sniff_tcp(b"SSH-2.0-OpenSSH_9.6\r\n");
    assert_eq!(outcome, SniffOutcome::Identified);
    assert_eq!(result.protocol, Some("ssh"));
}

#[test]
fn wireguard_initiation_is_not_utp() {
    // WireGuard handshake initiation: type 1 + reserved, 148 bytes.
    let mut packet = vec![0u8; 148];
    packet[0] = 0x01;
    packet[4..8].copy_from_slice(&0xdead_beefu32.to_le_bytes());
    assert_eq!(sniff_udp(&packet).protocol, None);
    // A real uTP data packet (nonzero connection id) still matches.
    let mut utp = vec![0u8; 64];
    utp[0] = 0x01; // ST_DATA, version 1
    utp[2..4].copy_from_slice(&0x1234u16.to_be_bytes());
    assert_eq!(sniff_udp(&utp).protocol, Some("bittorrent"));
}

#[test]
fn tls_sni_survives_record_fragmentation() {
    let hello = client_hello("frag.example.com");
    // Split the handshake body across two TLS records.
    let body = &hello[5..];
    let split = body.len() / 2;
    let mut fragmented = vec![0x16, 0x03, 0x01];
    fragmented.extend_from_slice(&(split as u16).to_be_bytes());
    fragmented.extend_from_slice(&body[..split]);
    fragmented.extend_from_slice(&[0x16, 0x03, 0x03]);
    fragmented.extend_from_slice(&((body.len() - split) as u16).to_be_bytes());
    fragmented.extend_from_slice(&body[split..]);
    let (outcome, result) = sniff_tcp(&fragmented);
    assert_eq!(outcome, SniffOutcome::Identified);
    assert_eq!(result.domain.as_deref(), Some("frag.example.com"));
}
