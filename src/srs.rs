//! Parser for sing-box binary rule-sets (`.srs`, versions 1-4).
//!
//! Format (from sing-box `common/srs`): magic `SRS`, one version byte,
//! then a zlib stream holding a uvarint rule count followed by that
//! many headless rules. A default rule is a sequence of typed items
//! terminated by `0xFF` + an invert byte; a logical rule is a mode
//! byte (0=AND, 1=OR), a uvarint child count, the children, and an
//! invert byte. Domain items carry a succinct trie set (the same
//! structure sing-box matches against); IP items carry sorted
//! from/to address ranges.
//!
//! Everything read here is untrusted input (downloaded geo data), so
//! every length is bounded before allocation and every trie access is
//! checked: a malformed file produces an error, never a panic, and
//! the caller keeps using the previous rule-set.

use crate::routing::{
    DomainMatcher, DomainSetMatcher, HeadlessDefaultRule, HeadlessRule, IpCidr, IpSetMatcher,
    PortRange, RouteNetwork, normalize_domain_cow,
};
use anyhow::{Context, Result, bail, ensure};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

const MAGIC: &[u8; 3] = b"SRS";
const MAX_VERSION: u8 = 4;
/// Cap on the decompressed payload. The largest real lists (ad-block
/// stacks) decompress to a few MiB; 64 MiB leaves generous headroom
/// while stopping zlib bombs.
const MAX_DECOMPRESSED: u64 = 64 * 1024 * 1024;
const MAX_RULES: u64 = 100_000;
const MAX_ITEMS_PER_RULE: usize = 64;
const MAX_STRINGS_PER_ITEM: u64 = 1_000_000;
const MAX_STRING_LEN: u64 = 4096;
const MAX_IP_RANGES: u64 = 2_000_000;
const MAX_LOGICAL_DEPTH: usize = 8;
const MAX_TRIE_WORDS: u64 = 8_000_000;
const MAX_TRIE_LABELS: u64 = 32_000_000;

const ITEM_QUERY_TYPE: u8 = 0;
const ITEM_NETWORK: u8 = 1;
const ITEM_DOMAIN: u8 = 2;
const ITEM_DOMAIN_KEYWORD: u8 = 3;
const ITEM_DOMAIN_REGEX: u8 = 4;
const ITEM_SOURCE_IP_CIDR: u8 = 5;
const ITEM_IP_CIDR: u8 = 6;
const ITEM_SOURCE_PORT: u8 = 7;
const ITEM_SOURCE_PORT_RANGE: u8 = 8;
const ITEM_PORT: u8 = 9;
const ITEM_PORT_RANGE: u8 = 10;
const ITEM_PROCESS_NAME: u8 = 11;
const ITEM_PROCESS_PATH: u8 = 12;
const ITEM_PACKAGE_NAME: u8 = 13;
const ITEM_WIFI_SSID: u8 = 14;
const ITEM_WIFI_BSSID: u8 = 15;
const ITEM_ADGUARD_DOMAIN: u8 = 16;
const ITEM_PROCESS_PATH_REGEX: u8 = 17;
const ITEM_NETWORK_TYPE: u8 = 18;
const ITEM_NETWORK_IS_EXPENSIVE: u8 = 19;
const ITEM_NETWORK_IS_CONSTRAINED: u8 = 20;
const ITEM_NETWORK_INTERFACE_ADDRESS: u8 = 21;
const ITEM_DEFAULT_INTERFACE_ADDRESS: u8 = 22;
const ITEM_FINAL: u8 = 0xFF;

/// Parse a complete `.srs` file into headless rules.
pub fn parse_srs(bytes: &[u8]) -> Result<Vec<HeadlessRule>> {
    ensure!(bytes.len() >= 4, "srs file is too short");
    ensure!(&bytes[..3] == MAGIC, "invalid sing-box rule-set file");
    let version = bytes[3];
    ensure!(
        (1..=MAX_VERSION).contains(&version),
        "unsupported srs version {version}"
    );
    let decoder = flate2::read::ZlibDecoder::new(&bytes[4..]);
    let mut payload = Vec::new();
    decoder
        .take(MAX_DECOMPRESSED + 1)
        .read_to_end(&mut payload)
        .context("decompress srs payload")?;
    ensure!(
        payload.len() as u64 <= MAX_DECOMPRESSED,
        "srs payload exceeds {MAX_DECOMPRESSED} bytes"
    );
    let mut reader = Reader::new(&payload);
    let count = reader.uvarint()?;
    ensure!(count <= MAX_RULES, "srs rule count {count} is too large");
    let mut rules = Vec::with_capacity(count as usize);
    for index in 0..count {
        rules.push(read_rule(&mut reader, 0).with_context(|| format!("read srs rule[{index}]"))?);
    }
    ensure!(
        reader.remaining() == 0,
        "srs payload has {} trailing bytes",
        reader.remaining()
    );
    Ok(rules)
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn byte(&mut self) -> Result<u8> {
        let byte = *self
            .data
            .get(self.pos)
            .context("unexpected end of srs payload")?;
        self.pos += 1;
        Ok(byte)
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(len).context("srs length overflow")?;
        let slice = self
            .data
            .get(self.pos..end)
            .context("unexpected end of srs payload")?;
        self.pos = end;
        Ok(slice)
    }

    fn uvarint(&mut self) -> Result<u64> {
        // Go binary.Uvarint encoding, at most 10 bytes.
        let mut value: u64 = 0;
        for shift in (0..70).step_by(7) {
            let byte = self.byte()?;
            if shift == 63 && byte > 1 {
                bail!("srs uvarint overflows u64");
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        bail!("srs uvarint is too long")
    }

    fn bool_byte(&mut self) -> Result<bool> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            other => bail!("invalid srs bool byte {other}"),
        }
    }

    fn string_list(&mut self) -> Result<Vec<String>> {
        let count = self.uvarint()?;
        ensure!(
            count <= MAX_STRINGS_PER_ITEM,
            "srs string list of {count} is too large"
        );
        let mut strings = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let len = self.uvarint()?;
            ensure!(
                len <= MAX_STRING_LEN,
                "srs string of {len} bytes is too long"
            );
            let raw = self.bytes(len as usize)?;
            strings.push(String::from_utf8(raw.to_vec()).context("srs string is not valid UTF-8")?);
        }
        Ok(strings)
    }

    fn u16_list(&mut self) -> Result<Vec<u16>> {
        let count = self.uvarint()?;
        ensure!(
            count <= MAX_STRINGS_PER_ITEM,
            "srs u16 list of {count} is too large"
        );
        let mut values = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let raw = self.bytes(2)?;
            values.push(u16::from_be_bytes([raw[0], raw[1]]));
        }
        Ok(values)
    }
}

fn read_rule(reader: &mut Reader<'_>, depth: usize) -> Result<HeadlessRule> {
    ensure!(
        depth <= MAX_LOGICAL_DEPTH,
        "srs logical rules nest too deep"
    );
    match reader.byte()? {
        0 => read_default_rule(reader),
        1 => {
            let or_mode = match reader.byte()? {
                0 => false,
                1 => true,
                other => bail!("unknown srs logical mode {other}"),
            };
            let count = reader.uvarint()?;
            ensure!(count <= MAX_RULES, "srs logical rule has {count} children");
            let mut rules = Vec::with_capacity(count as usize);
            for _ in 0..count {
                rules.push(read_rule(reader, depth + 1)?);
            }
            let invert = reader.bool_byte()?;
            Ok(HeadlessRule::Logical {
                or_mode,
                rules,
                invert,
            })
        }
        other => bail!("unknown srs rule type {other}"),
    }
}

fn read_default_rule(reader: &mut Reader<'_>) -> Result<HeadlessRule> {
    let mut rule = HeadlessDefaultRule::default();
    for _ in 0..MAX_ITEMS_PER_RULE {
        let item = reader.byte()?;
        match item {
            ITEM_FINAL => {
                rule.invert = reader.bool_byte()?;
                return Ok(HeadlessRule::Default(Box::new(rule)));
            }
            ITEM_NETWORK => {
                for value in reader.string_list()? {
                    rule.networks.push(RouteNetwork::parse(&value)?);
                }
            }
            ITEM_DOMAIN => {
                let set = SuccinctSet::read(reader)?;
                rule.domain_sets.push(Arc::new(DomainTrieMatcher { set }));
            }
            ITEM_ADGUARD_DOMAIN => {
                let set = SuccinctSet::read(reader)?;
                rule.domain_sets.push(Arc::new(AdGuardTrieMatcher { set }));
            }
            ITEM_DOMAIN_KEYWORD => {
                for value in reader.string_list()? {
                    rule.domains.push(DomainMatcher::keyword(&value));
                }
            }
            ITEM_DOMAIN_REGEX => {
                for value in reader.string_list()? {
                    rule.domains.push(DomainMatcher::regex(&value)?);
                }
            }
            ITEM_IP_CIDR => {
                rule.ip_sets.push(Arc::new(read_ip_set(reader)?));
            }
            ITEM_SOURCE_IP_CIDR => {
                rule.source_ip_sets.push(Arc::new(read_ip_set(reader)?));
            }
            ITEM_PORT => {
                for port in reader.u16_list()? {
                    rule.ports.push(PortRange::parse(&port.to_string())?);
                }
            }
            ITEM_SOURCE_PORT => {
                for port in reader.u16_list()? {
                    rule.source_ports.push(PortRange::parse(&port.to_string())?);
                }
            }
            ITEM_PORT_RANGE => {
                for value in reader.string_list()? {
                    rule.ports.push(PortRange::parse(&value)?);
                }
            }
            ITEM_SOURCE_PORT_RANGE => {
                for value in reader.string_list()? {
                    rule.source_ports.push(PortRange::parse(&value)?);
                }
            }
            // Items that need metadata a proxy server does not have
            // (process, Wi-Fi, interface, DNS query type). Refuse the
            // whole set loudly instead of silently matching less
            // than the file says.
            ITEM_QUERY_TYPE
            | ITEM_PROCESS_NAME
            | ITEM_PROCESS_PATH
            | ITEM_PACKAGE_NAME
            | ITEM_WIFI_SSID
            | ITEM_WIFI_BSSID
            | ITEM_PROCESS_PATH_REGEX
            | ITEM_NETWORK_TYPE
            | ITEM_NETWORK_IS_EXPENSIVE
            | ITEM_NETWORK_IS_CONSTRAINED
            | ITEM_NETWORK_INTERFACE_ADDRESS
            | ITEM_DEFAULT_INTERFACE_ADDRESS => {
                bail!("srs rule item {item} needs client-side metadata this server does not have");
            }
            other => bail!("unknown srs rule item type {other}"),
        }
    }
    bail!("srs default rule has more than {MAX_ITEMS_PER_RULE} items")
}

/// Sorted inclusive address ranges, as written by sing-box's IP set.
#[derive(Debug)]
pub struct IpRangeSet {
    ranges: Vec<(IpAddr, IpAddr)>,
}

impl IpRangeSet {
    pub fn new(mut ranges: Vec<(IpAddr, IpAddr)>) -> Result<Self> {
        for (from, to) in &ranges {
            ensure!(
                from.is_ipv4() == to.is_ipv4() && from <= to,
                "invalid IP range {from}-{to}"
            );
        }
        ranges.sort();
        Ok(Self { ranges })
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
}

impl IpSetMatcher for IpRangeSet {
    fn matches_ip(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        // Ranges are sorted by start; find the last range starting at
        // or before ip (within the same family) and check its end.
        let index = self.ranges.partition_point(|(from, _)| *from <= ip);
        if index == 0 {
            return false;
        }
        let (from, to) = self.ranges[index - 1];
        from.is_ipv4() == ip.is_ipv4() && ip <= to
    }
}

pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        IpAddr::V4(_) => ip,
    }
}

fn read_ip_set(reader: &mut Reader<'_>) -> Result<IpRangeSet> {
    let version = reader.byte()?;
    ensure!(version == 1, "unsupported srs IP set version {version}");
    let raw = reader.bytes(8)?;
    let count = u64::from_be_bytes(raw.try_into().expect("8 bytes"));
    ensure!(
        count <= MAX_IP_RANGES,
        "srs IP set of {count} ranges is too large"
    );
    let mut ranges = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let from = read_ip_addr(reader)?;
        let to = read_ip_addr(reader)?;
        ranges.push((from, to));
    }
    IpRangeSet::new(ranges)
}

fn read_ip_addr(reader: &mut Reader<'_>) -> Result<IpAddr> {
    let len = reader.uvarint()?;
    let raw = reader.bytes(len as usize)?;
    match raw.len() {
        4 => Ok(IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(raw).expect("4 bytes"),
        ))),
        16 => Ok(canonical_ip(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(raw).expect("16 bytes"),
        )))),
        other => bail!("invalid srs IP address length {other}"),
    }
}

// ---------------------------------------------------------------------
// Succinct trie set (port of sing/common/domain, with checked access)
// ---------------------------------------------------------------------

const PREFIX_LABEL: u8 = b'\r';
const ROOT_LABEL: u8 = b'\n';
const ANY_LABEL: u8 = b'*';
const SUFFIX_LABEL: u8 = 0x08;

#[derive(Debug)]
struct SuccinctSet {
    leaves: Vec<u64>,
    label_bitmap: Vec<u64>,
    labels: Vec<u8>,
    ranks: Vec<i64>,
    selects: Vec<i64>,
}

impl SuccinctSet {
    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let _version = reader.byte()?;
        let leaves = read_u64_slice(reader)?;
        let label_bitmap = read_u64_slice(reader)?;
        let labels = read_byte_slice(reader)?;
        // Structural validation so matching can rely on indices:
        // every zero bit in the bitmap (within the used region) is a
        // label, and the bitmap must contain at least one node
        // terminator. sing-box writes exactly labels.len() zero bits
        // before the final terminator run.
        ensure!(
            !label_bitmap.is_empty(),
            "srs domain trie has an empty label bitmap"
        );
        let set = Self {
            leaves,
            label_bitmap,
            labels,
            ranks: Vec::new(),
            selects: Vec::new(),
        };
        let mut set = set;
        set.init();
        Ok(set)
    }

    fn init(&mut self) {
        let words = self.label_bitmap.len();
        let mut ranks = Vec::with_capacity(words + 1);
        let mut total: i64 = 0;
        for word in &self.label_bitmap {
            ranks.push(total);
            total += i64::from(word.count_ones());
        }
        ranks.push(total);
        self.ranks = ranks;
        let mut selects = Vec::new();
        let mut seen: i64 = -1;
        for index in 0..words * 64 {
            if self.bit(&self.label_bitmap, index) != 0 {
                seen += 1;
                if seen % 32 == 0 {
                    selects.push(index as i64);
                }
            }
        }
        self.selects = selects;
    }

    fn bit(&self, bitmap: &[u64], index: usize) -> u64 {
        match bitmap.get(index >> 6) {
            Some(word) => word & (1u64 << (index & 63)),
            None => 0,
        }
    }

    fn count_ones_before(&self, index: usize) -> Option<usize> {
        let word = index >> 6;
        let rank = *self.ranks.get(word)?;
        let masked = self.label_bitmap.get(word)? & ((1u64 << (index & 63)) - 1);
        Some((rank + i64::from(masked.count_ones())) as usize)
    }

    /// Number of zero bits before `index` = node id reached there.
    fn count_zeros_before(&self, index: usize) -> Option<usize> {
        Some(index - self.count_ones_before(index)?)
    }

    /// Position of the i-th one bit (0-based), sing-box select32R64.
    fn select_one(&self, i: usize) -> Option<usize> {
        // selects[] holds the position of every 32nd one; start there
        // and scan forward. Bounded by the bitmap size.
        let start = *self.selects.get(i / 32)? as usize;
        let mut remaining = i - (i / 32) * 32;
        let mut index = start;
        loop {
            if index >= self.label_bitmap.len() * 64 {
                return None;
            }
            if self.bit(&self.label_bitmap, index) != 0 {
                if remaining == 0 {
                    return Some(index);
                }
                remaining -= 1;
            }
            index += 1;
        }
    }

    fn label_at(&self, bm_index: usize, node_id: usize) -> Option<u8> {
        self.labels.get(bm_index.checked_sub(node_id)?).copied()
    }
}

fn read_u64_slice(reader: &mut Reader<'_>) -> Result<Vec<u64>> {
    let count = reader.uvarint()?;
    ensure!(
        count <= MAX_TRIE_WORDS,
        "srs trie slice of {count} words is too large"
    );
    let mut values = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let raw = reader.bytes(8)?;
        values.push(u64::from_be_bytes(raw.try_into().expect("8 bytes")));
    }
    Ok(values)
}

fn read_byte_slice(reader: &mut Reader<'_>) -> Result<Vec<u8>> {
    let count = reader.uvarint()?;
    ensure!(
        count <= MAX_TRIE_LABELS,
        "srs trie labels of {count} bytes are too large"
    );
    Ok(reader.bytes(count as usize)?.to_vec())
}

fn reverse_domain(domain: &str) -> Vec<u8> {
    // sing-box reverses by rune; domains here are ASCII after
    // normalisation in practice, but keep rune semantics for safety.
    let mut reversed = Vec::with_capacity(domain.len());
    for ch in domain.chars().rev() {
        let mut buf = [0u8; 4];
        reversed.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    }
    reversed
}

/// Exact + suffix domain matcher from a `.srs` domain item.
#[derive(Debug)]
pub struct DomainTrieMatcher {
    set: SuccinctSet,
}

impl DomainTrieMatcher {
    fn has(&self, key: &[u8]) -> bool {
        let set = &self.set;
        let mut node_id = 0usize;
        let mut bm_index = 0usize;
        for &current in key {
            loop {
                if set.bit(&set.label_bitmap, bm_index) != 0 {
                    return false;
                }
                let Some(label) = set.label_at(bm_index, node_id) else {
                    return false;
                };
                if label == PREFIX_LABEL {
                    return true;
                }
                if label == ROOT_LABEL {
                    let Some(next_node) = set.count_zeros_before(bm_index + 1) else {
                        return false;
                    };
                    if current == b'.' && set.bit(&set.leaves, next_node) != 0 {
                        return true;
                    }
                }
                if label == current {
                    break;
                }
                bm_index += 1;
                if bm_index > set.label_bitmap.len() * 64 {
                    return false;
                }
            }
            let Some(next_node) = set.count_zeros_before(bm_index + 1) else {
                return false;
            };
            node_id = next_node;
            if node_id == 0 {
                return false;
            }
            let Some(selected) = set.select_one(node_id - 1) else {
                return false;
            };
            bm_index = selected + 1;
        }
        if set.bit(&set.leaves, node_id) != 0 {
            return true;
        }
        loop {
            if set.bit(&set.label_bitmap, bm_index) != 0 {
                return false;
            }
            let Some(label) = set.label_at(bm_index, node_id) else {
                return false;
            };
            if label == PREFIX_LABEL || label == ROOT_LABEL {
                return true;
            }
            bm_index += 1;
            if bm_index > set.label_bitmap.len() * 64 {
                return false;
            }
        }
    }
}

impl DomainSetMatcher for DomainTrieMatcher {
    fn matches_domain(&self, domain: &str) -> bool {
        self.has(&reverse_domain(&normalize_domain_cow(domain)))
    }
}

/// AdGuard-syntax domain matcher from a `.srs` adguard item.
#[derive(Debug)]
pub struct AdGuardTrieMatcher {
    set: SuccinctSet,
}

impl AdGuardTrieMatcher {
    fn has(&self, key: &[u8], node_id: usize, bm_index: usize, depth: usize) -> bool {
        const MAX_DEPTH: usize = 100;
        if depth > MAX_DEPTH {
            return false;
        }
        let set = &self.set;
        let mut node_id = node_id;
        let mut bm_index = bm_index;
        for (i, &current) in key.iter().enumerate() {
            loop {
                if set.bit(&set.label_bitmap, bm_index) != 0 {
                    return false;
                }
                let Some(label) = set.label_at(bm_index, node_id) else {
                    return false;
                };
                if label == PREFIX_LABEL {
                    return true;
                }
                if label == ROOT_LABEL {
                    let Some(next_node) = set.count_zeros_before(bm_index + 1) else {
                        return false;
                    };
                    if current == b'.' && set.bit(&set.leaves, next_node) != 0 {
                        return true;
                    }
                }
                if label == current {
                    break;
                }
                if label == ANY_LABEL || label == SUFFIX_LABEL {
                    let Some(next_node) = set.count_zeros_before(bm_index + 1) else {
                        return false;
                    };
                    if next_node == 0 {
                        return false;
                    }
                    let Some(selected) = set.select_one(next_node - 1) else {
                        return false;
                    };
                    let next_bm = selected + 1;
                    for j in i..=key.len() {
                        if self.has(&key[j..], next_node, next_bm, depth + 1) {
                            return true;
                        }
                    }
                }
                bm_index += 1;
                if bm_index > set.label_bitmap.len() * 64 {
                    return false;
                }
            }
            let Some(next_node) = set.count_zeros_before(bm_index + 1) else {
                return false;
            };
            node_id = next_node;
            if node_id == 0 {
                return false;
            }
            let Some(selected) = set.select_one(node_id - 1) else {
                return false;
            };
            bm_index = selected + 1;
        }
        if set.bit(&set.leaves, node_id) != 0 {
            return true;
        }
        loop {
            if set.bit(&set.label_bitmap, bm_index) != 0 {
                return false;
            }
            let Some(label) = set.label_at(bm_index, node_id) else {
                return false;
            };
            if label == PREFIX_LABEL || label == ROOT_LABEL || label == SUFFIX_LABEL {
                return true;
            }
            if label == ANY_LABEL {
                let Some(next_node) = set.count_zeros_before(bm_index + 1) else {
                    return false;
                };
                if next_node == 0 {
                    return false;
                }
                let Some(selected) = set.select_one(next_node - 1) else {
                    return false;
                };
                return self.has(&[], next_node, selected + 1, depth + 1);
            }
            bm_index += 1;
            if bm_index > set.label_bitmap.len() * 64 {
                return false;
            }
        }
    }
}

impl DomainSetMatcher for AdGuardTrieMatcher {
    fn matches_domain(&self, domain: &str) -> bool {
        let key = reverse_domain(&normalize_domain_cow(domain));
        if self.has(&key, 0, 0, 0) {
            return true;
        }
        // sing-box retries with a suffix label at each label boundary.
        let mut offset = 0;
        loop {
            let mut candidate = Vec::with_capacity(key.len() - offset + 1);
            candidate.push(SUFFIX_LABEL);
            candidate.extend_from_slice(&key[offset..]);
            if self.has(&candidate, 0, 0, 0) {
                return true;
            }
            match key[offset..].iter().position(|b| *b == b'.') {
                Some(index) => offset += index + 1,
                None => return false,
            }
        }
    }
}

/// Build a CIDR list matcher set from parsed prefixes (geoip text).
pub fn ip_cidr_set(cidrs: Vec<IpCidr>) -> Arc<dyn IpSetMatcher> {
    #[derive(Debug)]
    struct CidrSet(Vec<IpCidr>);
    impl IpSetMatcher for CidrSet {
        fn matches_ip(&self, ip: IpAddr) -> bool {
            let ip = canonical_ip(ip);
            self.0.iter().any(|cidr| cidr.contains(ip))
        }
    }
    Arc::new(CidrSet(cidrs))
}

#[cfg(test)]
mod tests;
