use crate::protocol::{
    ProxyTarget, canonicalize_socket_addr, decode_target, encode_target, validate_domain_target,
};
use anyhow::{Context, Result, bail, ensure};
use bytes::BytesMut;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

pub const MAGIC_ADDRESS: &str = "sp.v2.udp-over-tcp.arpa";
pub const LEGACY_MAGIC_ADDRESS: &str = "sp.udp-over-tcp.arpa";

const AF_IPV4: u8 = 0x00;
const AF_IPV6: u8 = 0x01;
const AF_FQDN: u8 = 0x02;

#[derive(Debug)]
pub struct UotRequest {
    pub is_connect: bool,
    pub destination: ProxyTarget,
}

/// Canonical domain host for destination keying and
/// reply-source comparison (audit32 L-1): the same shape
/// `normalize_domain_cow` gives routing (trim, leading and
/// trailing dots stripped — `example.com.` is the FQDN
/// spelling of `example.com`), plus case folding. Routing
/// folds ASCII only, but a proxy exit reporting a domain-form
/// reply source may fold non-ASCII uppercase too (`Ä…` comes
/// back `ä…`), so the key folds Unicode lowercase; final
/// sigma is folded to `σ` as in Unicode case folding, so
/// `ΟΣ…`, `ος…` and `οσ…` share one key however the exit
/// lowercased it. Keying only: the destination spelling on
/// the wire is never rewritten (see `decode_v2_request`), so
/// a fold that would not itself validate as a domain target
/// (e.g. `İ` lowercasing to `i` + combining dot) cannot get
/// a legitimate destination rejected or re-dialled under a
/// different name.
pub(crate) fn canonical_domain_host(host: &str) -> String {
    let host = host.trim().trim_start_matches('.').trim_end_matches('.');
    if host.is_ascii() {
        host.to_ascii_lowercase()
    } else {
        host.to_lowercase().replace('\u{3c2}', "\u{3c3}")
    }
}

/// Canonical form of a UOT target for destination keying and
/// reply-source comparison (audit31 M-3, audit32 L-1):
/// IPv4-mapped (and the Shadowrocket / IPv4-compatible
/// spellings `canonical_ip` unwraps) IPv6 addresses become
/// the IPv4 address they name, matching the form dual-stack
/// reply sources are reported in and `write_uot_address`
/// already encodes; a still-IPv6 address keeps its
/// flowinfo/scope_id. Domains take `canonical_domain_host`,
/// so a destination contacted as `example.com.:53` or with
/// non-ASCII uppercase hits the same entry as the
/// no-trailing-dot lowercase domain-form source a proxy exit
/// reports. Both sides of every comparison (remember and
/// reply check) go through here, or through
/// `canonical_domain_host` for string keys.
pub(crate) fn canonical_target(target: &ProxyTarget) -> ProxyTarget {
    match target {
        ProxyTarget::Ip(addr) => ProxyTarget::Ip(canonicalize_socket_addr(*addr)),
        ProxyTarget::Domain(host, port) => ProxyTarget::Domain(canonical_domain_host(host), *port),
    }
}

pub fn is_magic_target(target: &ProxyTarget) -> bool {
    match target {
        ProxyTarget::Domain(host, _) => {
            host.eq_ignore_ascii_case(MAGIC_ADDRESS)
                || host.eq_ignore_ascii_case(LEGACY_MAGIC_ADDRESS)
        }
        ProxyTarget::Ip(_) => false,
    }
}

pub fn is_legacy_magic_target(target: &ProxyTarget) -> bool {
    matches!(target, ProxyTarget::Domain(host, _) if host.eq_ignore_ascii_case(LEGACY_MAGIC_ADDRESS))
}

pub fn magic_target() -> ProxyTarget {
    ProxyTarget::Domain(MAGIC_ADDRESS.to_string(), 0)
}

pub fn encode_v2_associate_request() -> Result<Vec<u8>> {
    let mut bytes = vec![0];
    write_socks_address(
        &mut bytes,
        &ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
    )?;
    Ok(bytes)
}

pub fn decode_v2_request(payload: &[u8]) -> Result<UotRequest> {
    ensure!(!payload.is_empty(), "UOT request is empty");
    // The v2 flag is a boolean byte; anything but 0/1 is a
    // malformed (or non-UOT) stream, not "connect".
    ensure!(payload[0] <= 1, "invalid UOT request connect flag");
    let is_connect = payload[0] != 0;
    let (destination, tail) = read_socks_address(&payload[1..])?;
    // audit31 M-3: a connect destination spelled as mapped
    // IPv6 is the IPv4 host it names; canonicalize at decode
    // so routing/dialling/reply filtering all see one form.
    // audit32 L-1: a domain destination keeps its spelling
    // here — routing/dialling see what the client asked for,
    // and only the contacted/reply keys canonicalize (both
    // sides, via `canonical_target`/`canonical_domain_host`).
    // Rewriting the name itself could also turn a valid
    // target into one validation rejects (`İ` folds to `i` +
    // combining dot, not a domain character).
    let destination = match &destination {
        ProxyTarget::Ip(_) => canonical_target(&destination),
        ProxyTarget::Domain(..) => destination,
    };
    ensure!(tail.is_empty(), "UOT request has trailing bytes");
    if is_connect {
        // Associate requests carry a 0.0.0.0:0 placeholder, but a
        // connect destination must be a real target.
        validate_uot_target(&destination)?;
    }
    Ok(UotRequest {
        is_connect,
        destination,
    })
}

pub fn decode_request_for_target<'a>(
    target: &ProxyTarget,
    payload: &'a [u8],
) -> Result<(UotRequest, &'a [u8])> {
    if is_legacy_magic_target(target) {
        return Ok((legacy_associate_request(), payload));
    }
    let length = v2_request_len(payload)?.context("incomplete UOT request")?;
    ensure!(payload.len() >= length, "incomplete UOT request");
    Ok((decode_v2_request(&payload[..length])?, &payload[length..]))
}

pub fn v2_request_complete(payload: &[u8]) -> Result<bool> {
    Ok(v2_request_len(payload)?.is_some_and(|length| payload.len() >= length))
}

pub fn legacy_associate_request() -> UotRequest {
    UotRequest {
        is_connect: false,
        destination: ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)),
    }
}

pub fn take_v2_request(pending: &mut bytes::BytesMut) -> Result<Option<UotRequest>> {
    let Some(length) = v2_request_len(pending)? else {
        return Ok(None);
    };
    if pending.len() < length {
        return Ok(None);
    }
    let request = decode_v2_request(&pending[..length])?;
    let _ = pending.split_to(length);
    reclaim_pending_capacity(pending);
    Ok(Some(request))
}

/// Hard cap on buffered stream bytes awaiting a complete UOT
/// packet. One packet is at most a u16 payload plus address
/// header (~65.8 KiB); 192 KiB leaves room for a residual plus
/// one whole frame while bounding a peer that dribbles a
/// partial packet (audit26 L07).
pub const MAX_STREAM_PENDING: usize = 192 * 1024;

/// audit27: an emptied pending buffer must not retain a
/// 192 KiB-class allocation for the association's lifetime.
pub fn reclaim_pending_capacity(pending: &mut BytesMut) {
    if pending.is_empty() && pending.capacity() >= MAX_STREAM_PENDING {
        *pending = BytesMut::new();
    }
}

pub fn take_stream_packet(
    request: &UotRequest,
    pending: &mut bytes::BytesMut,
) -> Result<Option<(ProxyTarget, Vec<u8>, bool)>> {
    // audit26 L07: a complete packet drains even if pending
    // momentarily exceeds the cap (residual + whole frame);
    // the cap applies to the incomplete residual below.
    if request.is_connect {
        let Some(length) = connect_packet_len(pending)? else {
            return Ok(None);
        };
        if pending.len() < length {
            ensure!(
                pending.len() <= MAX_STREAM_PENDING,
                "UOT pending buffer exceeds limit"
            );
            return Ok(None);
        }
        let payload = decode_connect_packet(&pending[..length])?.to_vec();
        let _ = pending.split_to(length);
        reclaim_pending_capacity(pending);
        return Ok(Some((request.destination.clone(), payload, true)));
    }
    let Some(length) = associate_packet_len(pending)? else {
        return Ok(None);
    };
    if pending.len() < length {
        ensure!(
            pending.len() <= MAX_STREAM_PENDING,
            "UOT pending buffer exceeds limit"
        );
        return Ok(None);
    }
    let (destination, payload) = decode_associate_packet(&pending[..length])?;
    let payload = payload.to_vec();
    let _ = pending.split_to(length);
    reclaim_pending_capacity(pending);
    Ok(Some((destination, payload, false)))
}

pub fn encode_associate_packet(destination: &ProxyTarget, payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        payload.len() <= u16::MAX as usize,
        "UDP payload too large: {}",
        payload.len()
    );
    let mut bytes = Vec::new();
    write_uot_address(&mut bytes, destination)?;
    bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

pub fn decode_associate_packet(packet: &[u8]) -> Result<(ProxyTarget, &[u8])> {
    let (destination, tail) = read_uot_address(packet)?;
    ensure!(tail.len() >= 2, "UOT packet missing payload length");
    let length = u16::from_be_bytes([tail[0], tail[1]]) as usize;
    ensure!(
        tail.len() >= 2 + length,
        "UOT packet payload is shorter than declared length"
    );
    ensure!(
        tail.len() == 2 + length,
        "UOT packet has trailing bytes after payload"
    );
    validate_uot_target(&destination)?;
    Ok((destination, &tail[2..]))
}

/// Empty domains and port 0 are never valid UDP targets;
/// rejecting them here keeps every UOT consumer (Naive, TUIC,
/// Hy2 SOCKS paths) from dialing nonsense destinations.
fn validate_uot_target(target: &ProxyTarget) -> Result<()> {
    match target {
        ProxyTarget::Ip(addr) => ensure!(addr.port() != 0, "UOT target port is zero"),
        ProxyTarget::Domain(host, port) => {
            validate_domain_target(host)?;
            ensure!(*port != 0, "UOT target port is zero");
        }
    }
    Ok(())
}

pub fn encode_connect_packet(payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        payload.len() <= u16::MAX as usize,
        "UDP payload too large: {}",
        payload.len()
    );
    let mut bytes = Vec::with_capacity(2 + payload.len());
    bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

pub fn decode_connect_packet(packet: &[u8]) -> Result<&[u8]> {
    ensure!(
        packet.len() >= 2,
        "UOT connected packet missing payload length"
    );
    let length = u16::from_be_bytes([packet[0], packet[1]]) as usize;
    ensure!(
        packet.len() >= 2 + length,
        "UOT connected packet payload is shorter than declared length"
    );
    ensure!(
        packet.len() == 2 + length,
        "UOT connected packet has trailing bytes after payload"
    );
    Ok(&packet[2..])
}

pub fn parse_socks_udp_packet(packet: &[u8]) -> Result<(ProxyTarget, &[u8])> {
    ensure!(packet.len() >= 4, "SOCKS UDP packet is too short");
    ensure!(
        packet[0] == 0 && packet[1] == 0,
        "invalid SOCKS UDP reserved bytes"
    );
    ensure!(
        packet[2] == 0,
        "fragmented SOCKS UDP packets are not supported"
    );
    let (target, payload) = read_socks_address(&packet[3..])?;
    validate_uot_target(&target)?;
    Ok((target, payload))
}

pub fn encode_socks_udp_packet(source: &ProxyTarget, payload: &[u8]) -> Result<Vec<u8>> {
    let mut bytes = vec![0, 0, 0];
    write_socks_address(&mut bytes, source)?;
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

fn v2_request_len(packet: &[u8]) -> Result<Option<usize>> {
    if packet.len() < 2 {
        return Ok(None);
    }
    let address_offset = 1;
    match packet[address_offset] {
        0x01 => Ok(Some(address_offset + 7)),
        0x04 => Ok(Some(address_offset + 19)),
        0x03 => {
            if packet.len() < address_offset + 2 {
                return Ok(None);
            }
            Ok(Some(
                address_offset + 2 + packet[address_offset + 1] as usize + 2,
            ))
        }
        other => bail!("unsupported UOT request address type: {other}"),
    }
}

fn connect_packet_len(packet: &[u8]) -> Result<Option<usize>> {
    if packet.len() < 2 {
        return Ok(None);
    }
    let payload_len = u16::from_be_bytes([packet[0], packet[1]]) as usize;
    Ok(Some(2 + payload_len))
}

fn associate_packet_len(packet: &[u8]) -> Result<Option<usize>> {
    if packet.is_empty() {
        return Ok(None);
    }
    let payload_len_offset = match packet[0] {
        AF_IPV4 => {
            if packet.len() < 7 {
                return Ok(None);
            }
            7
        }
        AF_IPV6 => {
            if packet.len() < 19 {
                return Ok(None);
            }
            19
        }
        AF_FQDN => {
            if packet.len() < 2 {
                return Ok(None);
            }
            let address_len = packet[1] as usize;
            if packet.len() < 2 + address_len + 2 {
                return Ok(None);
            }
            2 + address_len + 2
        }
        other => bail!("unsupported UOT address family: {other}"),
    };
    if packet.len() < payload_len_offset + 2 {
        return Ok(None);
    }
    let payload_len =
        u16::from_be_bytes([packet[payload_len_offset], packet[payload_len_offset + 1]]) as usize;
    Ok(Some(payload_len_offset + 2 + payload_len))
}

pub(crate) fn write_socks_address(bytes: &mut Vec<u8>, target: &ProxyTarget) -> Result<()> {
    bytes.extend_from_slice(&encode_target(target)?);
    Ok(())
}

pub(crate) fn read_socks_address(packet: &[u8]) -> Result<(ProxyTarget, &[u8])> {
    decode_target(packet)
}

fn write_uot_address(bytes: &mut Vec<u8>, target: &ProxyTarget) -> Result<()> {
    match target {
        // Canonicalize mapped IPv6 ([::ffff:a.b.c.d]) to IPv4,
        // matching encode_target; otherwise dual-stack UDP reply
        // sources encode as 19-byte IPv6 addresses peers reject.
        ProxyTarget::Ip(addr) => match canonicalize_socket_addr(*addr).ip() {
            IpAddr::V4(ip) => {
                bytes.push(AF_IPV4);
                bytes.extend_from_slice(&ip.octets());
                bytes.extend_from_slice(&addr.port().to_be_bytes());
            }
            IpAddr::V6(ip) => {
                bytes.push(AF_IPV6);
                bytes.extend_from_slice(&ip.octets());
                bytes.extend_from_slice(&addr.port().to_be_bytes());
            }
        },
        ProxyTarget::Domain(host, port) => {
            ensure!(
                !host.is_empty() && host.len() <= u8::MAX as usize,
                "UOT domain length is invalid"
            );
            bytes.push(AF_FQDN);
            bytes.push(host.len() as u8);
            bytes.extend_from_slice(host.as_bytes());
            bytes.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

fn read_uot_address(packet: &[u8]) -> Result<(ProxyTarget, &[u8])> {
    ensure!(!packet.is_empty(), "UOT address is empty");
    match packet[0] {
        AF_IPV4 => {
            ensure!(packet.len() >= 7, "UOT IPv4 address is too short");
            let ip = Ipv4Addr::new(packet[1], packet[2], packet[3], packet[4]);
            let port = u16::from_be_bytes([packet[5], packet[6]]);
            Ok((
                ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port)),
                &packet[7..],
            ))
        }
        AF_IPV6 => {
            ensure!(packet.len() >= 19, "UOT IPv6 address is too short");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[1..17]);
            let port = u16::from_be_bytes([packet[17], packet[18]]);
            // audit31 M-3: AF_IPV6 carrying a mapped address
            // (`::ffff:8.8.8.8`) names the IPv4 host; without
            // canonicalizing here the destination key never
            // equals the IPv4 reply source and the reply is
            // filtered out as uncontacted.
            Ok((
                canonical_target(&ProxyTarget::Ip(SocketAddr::new(
                    IpAddr::from(octets),
                    port,
                ))),
                &packet[19..],
            ))
        }
        AF_FQDN => {
            ensure!(packet.len() >= 2, "UOT domain address is too short");
            let length = packet[1] as usize;
            let port_offset = 2 + length;
            ensure!(
                packet.len() >= port_offset + 2,
                "UOT domain address missing port"
            );
            let host = String::from_utf8(packet[2..port_offset].to_vec())
                .context("decode UOT domain address")?;
            // audit32 L-1: spelling preserved (trailing dot,
            // case) for routing/dialling; destination keying
            // and reply checks canonicalize both sides.
            crate::protocol::validate_domain_target(&host)?;
            let port = u16::from_be_bytes([packet[port_offset], packet[port_offset + 1]]);
            Ok((ProxyTarget::Domain(host, port), &packet[port_offset + 2..]))
        }
        other => bail!("unsupported UOT address family: {other}"),
    }
}

#[cfg(test)]
mod tests;
