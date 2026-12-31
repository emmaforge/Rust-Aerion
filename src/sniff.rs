//! Protocol sniffing over the first payload bytes of a connection.
//!
//! Used by server-side routing when a rule matches on sniffed
//! protocol (the BT block rule) or on domain while the client
//! addressed a bare IP (TLS SNI / HTTP Host recovery). Parsers here
//! run on unauthenticated network input: they are total functions
//! over byte slices, never panic, and report `NeedMore` only when
//! the bytes so far are a strict prefix of a recognisable handshake.

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SniffResult {
    pub protocol: Option<&'static str>,
    pub domain: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SniffOutcome {
    /// Protocol/domain identified (either may still be empty when
    /// the handshake carries no domain, e.g. BitTorrent).
    Identified,
    /// Bytes are a prefix of a known handshake; read more.
    NeedMore,
    /// Not a protocol we recognise; stop sniffing.
    Unknown,
}

const BT_HEADER: &[u8] = b"\x13BitTorrent protocol";

/// Sniff a TCP stream prefix.
pub fn sniff_tcp(data: &[u8]) -> (SniffOutcome, SniffResult) {
    if data.is_empty() {
        return (SniffOutcome::NeedMore, SniffResult::default());
    }
    // BitTorrent handshake: 0x13 + "BitTorrent protocol" + reserved
    // + infohash + peer id.
    if BT_HEADER.starts_with(data) || data.starts_with(BT_HEADER) {
        if data.len() < BT_HEADER.len() {
            return (SniffOutcome::NeedMore, SniffResult::default());
        }
        return (
            SniffOutcome::Identified,
            SniffResult {
                protocol: Some("bittorrent"),
                domain: None,
            },
        );
    }
    // TLS record: handshake (22), version 0x0301..0x0304.
    if data[0] == 0x16 {
        return sniff_tls(data);
    }
    // SSH banner.
    if data.starts_with(b"SSH-") {
        return (
            SniffOutcome::Identified,
            SniffResult {
                protocol: Some("ssh"),
                domain: None,
            },
        );
    }
    if b"SSH-".starts_with(data) {
        return (SniffOutcome::NeedMore, SniffResult::default());
    }
    // HTTP request line.
    sniff_http(data)
}

/// Sniff a single UDP packet.
pub fn sniff_udp(data: &[u8]) -> SniffResult {
    sniff_udp_filtered(data, true, true)
}

/// Sniff only what the caller's rules can read: with only a
/// bittorrent protocol rule configured, parsing every packet as
/// DNS (and allocating the query name) is pure waste, and vice
/// versa. Semantics are unchanged for the requested parts.
pub fn sniff_udp_filtered(data: &[u8], want_bittorrent: bool, want_dns: bool) -> SniffResult {
    if want_bittorrent && (is_utp(data) || is_udp_tracker(data) || is_dht(data)) {
        return SniffResult {
            protocol: Some("bittorrent"),
            domain: None,
        };
    }
    if want_dns && let Some(domain) = parse_dns_query_name(data) {
        return SniffResult {
            protocol: Some("dns"),
            domain: Some(domain),
        };
    }
    SniffResult::default()
}

/// uTP (BEP 29): version 1, type 0..=4, extension chain well-formed.
fn is_utp(data: &[u8]) -> bool {
    if data.len() < 20 {
        return false;
    }
    let version = data[0] & 0x0f;
    let kind = data[0] >> 4;
    if version != 1 || kind > 4 {
        return false;
    }
    // WireGuard handshake initiation is `01 00 00 00` + 144 bytes:
    // as uTP that reads type=ST_DATA, extension=0, connection_id=0.
    // A real uTP data packet with connection_id 0 is a 1/65536
    // coincidence; a WireGuard initiation is deterministic. Do
    // not let the BT block rule kill WireGuard tunnels wholesale.
    if kind == 0 && data[1] == 0 && data[2] == 0 && data[3] == 0 {
        return false;
    }
    // The extension chain walk is what keeps random UDP (and DNS,
    // whose first byte is a transaction id) from matching: every
    // extension header must fit inside the packet.
    let mut extension = data[1];
    let mut offset = 20usize;
    while extension != 0 {
        if extension > 0x04 {
            return false;
        }
        let Some(&next) = data.get(offset) else {
            return false;
        };
        let Some(&length) = data.get(offset + 1) else {
            return false;
        };
        offset += 2 + usize::from(length);
        if offset > data.len() {
            return false;
        }
        extension = next;
    }
    true
}

/// UDP tracker protocol (BEP 15) connect request.
fn is_udp_tracker(data: &[u8]) -> bool {
    data.len() >= 16
        && data[..8] == [0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80]
        && data[8..12] == [0, 0, 0, 0]
}

/// Mainline DHT (BEP 5): bencoded dict carrying a query (`1:q`) or
/// response (`1:r`) plus a transaction id (`1:t`). Requiring all
/// three markers keeps arbitrary bencode from matching.
fn is_dht(data: &[u8]) -> bool {
    if data.len() < 20 || data[0] != b'd' || !data.ends_with(b"e") {
        return false;
    }
    // First-byte-filtered substring search: `windows().any()`
    // compared the full needle at every offset of a packet that
    // can be 64 KiB; DHT markers start with rare bytes.
    let has = |needle: &[u8]| {
        data.iter()
            .enumerate()
            .filter(|(_, byte)| **byte == needle[0])
            .any(|(index, _)| data[index..].starts_with(needle))
    };
    // Require the `y` type key with its value, not bare `1:q` /
    // `1:r` substrings that arbitrary bencode can contain.
    has(b"1:t")
        && ((has(b"1:ad2:id20:") && has(b"1:y1:q")) || (has(b"1:rd2:id20:") && has(b"1:y1:r")))
}

fn parse_dns_query_name(data: &[u8]) -> Option<String> {
    // Header: id(2) flags(2) qd(2) an(2) ns(2) ar(2). Queries have
    // QR=0 and at least one question.
    if data.len() < 13 {
        return None;
    }
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if flags & 0x8000 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([data[4], data[5]]);
    if qdcount == 0 || qdcount > 16 {
        return None;
    }
    let mut offset = 12usize;
    // One allocation for the whole name (was one per label plus
    // the join): sniffing runs per UDP packet when domain rules
    // apply to bare-IP destinations.
    let mut name = String::new();
    let mut labels = 0usize;
    loop {
        let length = usize::from(*data.get(offset)?);
        offset += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        let label = data.get(offset..offset + length)?;
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return None;
        }
        if labels > 0 {
            name.push('.');
        }
        name.extend(
            std::str::from_utf8(label)
                .ok()?
                .chars()
                .map(|ch| ch.to_ascii_lowercase()),
        );
        labels += 1;
        offset += length;
        if labels > 32 || offset > data.len() {
            return None;
        }
    }
    // qtype + qclass must follow.
    if offset + 4 > data.len() || labels == 0 {
        return None;
    }
    Some(name)
}

fn sniff_tls(data: &[u8]) -> (SniffOutcome, SniffResult) {
    // Record header: type(1) version(2) length(2), then handshake:
    // type(1)=ClientHello, length(3), version(2), random(32),
    // session id, cipher suites, compression, extensions.
    if data.len() < 5 {
        return (SniffOutcome::NeedMore, SniffResult::default());
    }
    if data[1] != 0x03 || data[2] > 0x04 {
        return (SniffOutcome::Unknown, SniffResult::default());
    }
    let record_len = usize::from(u16::from_be_bytes([data[3], data[4]]));
    if record_len == 0 || record_len > 18_432 {
        return (SniffOutcome::Unknown, SniffResult::default());
    }
    // A ClientHello may be fragmented across TLS records; strip
    // record headers and reassemble the handshake before parsing,
    // or the second record's header is misread as hello bytes and
    // the SNI is lost (a trivial domain-rule bypass).
    let reassembled;
    let body: &[u8] = if data.len() > 5 + record_len {
        let mut joined = Vec::with_capacity(data.len());
        let mut offset = 0usize;
        loop {
            if data.len() - offset < 5 {
                break;
            }
            let header = &data[offset..offset + 5];
            if header[0] != 0x16 || header[1] != 0x03 {
                break;
            }
            let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if len == 0 || len > 18_432 {
                break;
            }
            let start = offset + 5;
            let end = (start + len).min(data.len());
            joined.extend_from_slice(&data[start..end]);
            offset = start + len;
            if end < start + len || offset >= data.len() {
                break;
            }
        }
        reassembled = joined;
        &reassembled
    } else {
        &data[5..]
    };
    if body.len() < 4 {
        return (SniffOutcome::NeedMore, SniffResult::default());
    }
    if body[0] != 0x01 {
        // TLS but not a ClientHello (e.g. resumed/other handshake):
        // protocol known, no SNI to recover.
        return (
            SniffOutcome::Identified,
            SniffResult {
                protocol: Some("tls"),
                domain: None,
            },
        );
    }
    let handshake_len =
        (usize::from(body[1]) << 16) | (usize::from(body[2]) << 8) | usize::from(body[3]);
    let hello = &body[4..];
    match parse_client_hello_sni(hello) {
        SniParse::Domain(domain) => (
            SniffOutcome::Identified,
            SniffResult {
                protocol: Some("tls"),
                domain: Some(domain),
            },
        ),
        SniParse::NoSni => (
            SniffOutcome::Identified,
            SniffResult {
                protocol: Some("tls"),
                domain: None,
            },
        ),
        SniParse::NeedMore => {
            if hello.len() >= handshake_len {
                // Whole ClientHello is present but unparsable:
                // still TLS, just no SNI.
                (
                    SniffOutcome::Identified,
                    SniffResult {
                        protocol: Some("tls"),
                        domain: None,
                    },
                )
            } else {
                (SniffOutcome::NeedMore, SniffResult::default())
            }
        }
        SniParse::Invalid => (SniffOutcome::Unknown, SniffResult::default()),
    }
}

enum SniParse {
    Domain(String),
    NoSni,
    NeedMore,
    Invalid,
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let slice = self.data.get(self.pos..self.pos.checked_add(len)?)?;
        self.pos += len;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|s| u16::from_be_bytes([s[0], s[1]]))
    }

    fn skip(&mut self, len: usize) -> Option<()> {
        self.take(len).map(|_| ())
    }
}

fn parse_client_hello_sni(hello: &[u8]) -> SniParse {
    let mut cursor = Cursor {
        data: hello,
        pos: 0,
    };
    // version(2) + random(32)
    if cursor.skip(34).is_none() {
        return SniParse::NeedMore;
    }
    let Some(session_len) = cursor.u8() else {
        return SniParse::NeedMore;
    };
    if cursor.skip(usize::from(session_len)).is_none() {
        return SniParse::NeedMore;
    }
    let Some(ciphers_len) = cursor.u16() else {
        return SniParse::NeedMore;
    };
    if ciphers_len % 2 != 0 {
        return SniParse::Invalid;
    }
    if cursor.skip(usize::from(ciphers_len)).is_none() {
        return SniParse::NeedMore;
    }
    let Some(compression_len) = cursor.u8() else {
        return SniParse::NeedMore;
    };
    if cursor.skip(usize::from(compression_len)).is_none() {
        return SniParse::NeedMore;
    }
    let Some(extensions_len) = cursor.u16() else {
        return SniParse::NeedMore;
    };
    let extensions_end = cursor.pos + usize::from(extensions_len);
    let mut seen_sni_extension = false;
    let mut sni_domain: Option<String> = None;
    while cursor.pos + 4 <= extensions_end {
        let Some(kind) = cursor.u16() else {
            return SniParse::NeedMore;
        };
        let Some(length) = cursor.u16() else {
            return SniParse::NeedMore;
        };
        let length = usize::from(length);
        if kind == 0x0000 {
            if seen_sni_extension {
                // Duplicate SNI extension: ambiguous, trust none.
                return SniParse::NoSni;
            }
            seen_sni_extension = true;
            // server_name: list length(2), then entries of
            // type(1) + length(2) + name.
            let Some(list) = cursor.take(length) else {
                return SniParse::NeedMore;
            };
            let mut inner = Cursor { data: list, pos: 0 };
            let Some(_list_len) = inner.u16() else {
                return SniParse::NoSni;
            };
            let mut found: Option<String> = None;
            while inner.pos + 3 <= list.len() {
                let Some(name_type) = inner.u8() else {
                    break;
                };
                let Some(name_len) = inner.u16() else {
                    break;
                };
                let Some(name) = inner.take(usize::from(name_len)) else {
                    break;
                };
                if name_type == 0 {
                    let Ok(name) = std::str::from_utf8(name) else {
                        return SniParse::NoSni;
                    };
                    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !is_plausible_domain(&name) {
                        return SniParse::NoSni;
                    }
                    if found.as_deref().is_some_and(|prior| prior != name) {
                        return SniParse::NoSni;
                    }
                    found = Some(name);
                }
            }
            // Keep scanning the buffered extensions: a second
            // SNI extension later in the hello makes the first
            // ambiguous. (If the buffer ends first, the caller
            // decides with what it has, as before.)
            sni_domain = found;
            continue;
        }
        if cursor.skip(length).is_none() {
            return SniParse::NeedMore;
        }
    }
    if cursor.pos < extensions_end && hello.len() < extensions_end && sni_domain.is_none() {
        return SniParse::NeedMore;
    }
    match sni_domain {
        Some(name) => SniParse::Domain(name),
        None => SniParse::NoSni,
    }
}

pub fn is_plausible_domain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.contains('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains("..")
}

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

fn sniff_http(data: &[u8]) -> (SniffOutcome, SniffResult) {
    let mut prefix_of_method = false;
    for method in HTTP_METHODS {
        if data.starts_with(method) {
            return parse_http_host(data);
        }
        if method.starts_with(data) {
            prefix_of_method = true;
        }
    }
    if prefix_of_method {
        return (SniffOutcome::NeedMore, SniffResult::default());
    }
    (SniffOutcome::Unknown, SniffResult::default())
}

fn parse_http_host(data: &[u8]) -> (SniffOutcome, SniffResult) {
    // Headers end at CRLFCRLF; until then we may need more, but cap
    // the wait: sniffing reads at most a bounded prefix anyway.
    let text = String::from_utf8_lossy(data);
    let mut lines = text.lines();
    let request_line = lines.next().unwrap_or_default();
    // CONNECT authority-form carries the host in the request line.
    let mut domain = None;
    let mut parts = request_line.split_whitespace();
    if let (Some(method), Some(target)) = (parts.next(), parts.next()) {
        if method.eq_ignore_ascii_case("CONNECT") {
            domain = host_from_authority(target);
        } else if let Some(rest) = target
            .strip_prefix("http://")
            .or_else(|| target.strip_prefix("https://"))
        {
            domain = host_from_authority(rest.split('/').next().unwrap_or_default());
        }
    }
    if domain.is_none() {
        // Only trust a Host line that is CRLF-terminated: a
        // fragmented header could otherwise route on a truncated
        // hostname. The final line is complete only when the
        // buffer ends with a newline.
        let all_lines: Vec<&str> = lines.collect();
        let complete = if text.ends_with('\n') {
            all_lines.len()
        } else {
            all_lines.len().saturating_sub(1)
        };
        let mut ambiguous_host = false;
        for line in all_lines.into_iter().take(complete) {
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("host")
            {
                let found = host_from_authority(value.trim());
                // Duplicate Host headers with different
                // values are a smuggling ambiguity: trust
                // neither for routing.
                if domain.is_some() && domain != found {
                    ambiguous_host = true;
                } else if domain.is_none() {
                    domain = found;
                }
            }
        }
        if ambiguous_host {
            domain = None;
        }
    }
    match domain {
        Some(domain) => (
            SniffOutcome::Identified,
            SniffResult {
                protocol: Some("http"),
                domain: Some(domain),
            },
        ),
        None => {
            if data.windows(4).any(|w| w == b"\r\n\r\n") || data.len() >= 16_384 {
                (
                    SniffOutcome::Identified,
                    SniffResult {
                        protocol: Some("http"),
                        domain: None,
                    },
                )
            } else {
                (SniffOutcome::NeedMore, SniffResult::default())
            }
        }
    }
}

fn host_from_authority(authority: &str) -> Option<String> {
    let authority = authority.trim();
    // Strip userinfo and port (but keep bracketed IPv6 out: a domain
    // rule cannot match it anyway).
    let authority = authority.rsplit('@').next().unwrap_or_default();
    if authority.starts_with('[') {
        return None;
    }
    let host = authority.split(':').next().unwrap_or_default();
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    is_plausible_domain(&host).then_some(host)
}

#[cfg(test)]
mod tests;
