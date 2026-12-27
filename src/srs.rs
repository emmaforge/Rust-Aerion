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
const MAX_ITEMS_PER_RULE: usize = 64;
const MAX_STRINGS_PER_ITEM: u64 = 1_000_000;
const MAX_STRING_LEN: u64 = 4096;
const MAX_LOGICAL_DEPTH: usize = 8;
const MAX_TRIE_WORDS: u64 = 8_000_000;
const MAX_TRIE_LABELS: u64 = 32_000_000;

// Global amplification budget for one whole `.srs` file. The
// per-item caps above alone multiply: 100k top-level rules could
// each nest 100k logical children, carry 64 items, and each item
// could declare 1M strings / 2M IP ranges / a 32M-label trie, so a
// small compressed file could force allocations and regex compiles
// orders of magnitude beyond its decompressed size. Every count
// below is therefore charged against a single file-wide budget
// *before* the allocation it describes, across all nesting levels
// and items. Caps stay generous for legitimate geo data: real
// geosite/geoip/ad-block rule-sets are typically one default rule
// holding one trie (a few million labels at most) or well under a
// million IP ranges, with at most a few thousand regexes.
const MAX_TOTAL_RULES: u64 = 100_000;
/// Rules + items + strings + u16s + IP ranges + trie words/labels.
const MAX_TOTAL_ENTRIES: u64 = 32_000_000;
const MAX_TOTAL_ITEMS: u64 = 1_000_000;
const MAX_TOTAL_STRING_ENTRIES: u64 = 1_000_000;
const MAX_TOTAL_STRING_BYTES: u64 = 32 * 1024 * 1024;
const MAX_TOTAL_REGEX_ENTRIES: u64 = 10_000;
const MAX_TOTAL_U16_ENTRIES: u64 = 1_000_000;
const MAX_TOTAL_IP_RANGES: u64 = 2_000_000;
/// Trie words (leaves + label bitmap) plus label bytes, all tries.
const MAX_TOTAL_TRIE_ENTRIES: u64 = 24_000_000;
/// Per-match work budget (label inspections + AdGuard recursive
/// calls, shared across the suffix-label retries). A real trie has
/// at most ~alphabet-size siblings per level and a domain is at
/// most 253 bytes, so legitimate matches use a few thousand steps;
/// a crafted trie (huge sibling list, chained `*` wildcards) stops
/// here and fails safe as "no match" instead of pinning a packet
/// handler in exponential wildcard backtracking.
const MAX_MATCH_STEPS: usize = 262_144;

/// File-wide counters charged before each allocation they bound.
#[derive(Default)]
struct Budget {
    rules: u64,
    entries: u64,
    items: u64,
    string_entries: u64,
    string_bytes: u64,
    regex_entries: u64,
    u16_entries: u64,
    ip_ranges: u64,
    trie_entries: u64,
}

impl Budget {
    fn charge(counter: &mut u64, count: u64, cap: u64, what: &str) -> Result<()> {
        *counter = counter
            .checked_add(count)
            .with_context(|| format!("srs {what} budget overflow"))?;
        ensure!(
            *counter <= cap,
            "srs total {what} budget exceeded ({counter} > {cap})"
        );
        Ok(())
    }

    fn charge_entries(&mut self, count: u64) -> Result<()> {
        Self::charge(&mut self.entries, count, MAX_TOTAL_ENTRIES, "entries")
    }

    fn charge_rules(&mut self, count: u64) -> Result<()> {
        Self::charge(&mut self.rules, count, MAX_TOTAL_RULES, "rules")?;
        self.charge_entries(count)
    }

    fn charge_item(&mut self) -> Result<()> {
        Self::charge(&mut self.items, 1, MAX_TOTAL_ITEMS, "items")?;
        self.charge_entries(1)
    }

    fn charge_string_entries(&mut self, count: u64) -> Result<()> {
        Self::charge(
            &mut self.string_entries,
            count,
            MAX_TOTAL_STRING_ENTRIES,
            "string entries",
        )?;
        self.charge_entries(count)
    }

    fn charge_string_bytes(&mut self, count: u64) -> Result<()> {
        Self::charge(
            &mut self.string_bytes,
            count,
            MAX_TOTAL_STRING_BYTES,
            "string bytes",
        )
    }

    fn charge_regex_entries(&mut self, count: u64) -> Result<()> {
        Self::charge(
            &mut self.regex_entries,
            count,
            MAX_TOTAL_REGEX_ENTRIES,
            "regex entries",
        )
    }

    fn charge_u16_entries(&mut self, count: u64) -> Result<()> {
        Self::charge(
            &mut self.u16_entries,
            count,
            MAX_TOTAL_U16_ENTRIES,
            "u16 entries",
        )?;
        self.charge_entries(count)
    }

    fn charge_ip_ranges(&mut self, count: u64) -> Result<()> {
        Self::charge(&mut self.ip_ranges, count, MAX_TOTAL_IP_RANGES, "IP ranges")?;
        self.charge_entries(count)
    }

    fn charge_trie_entries(&mut self, count: u64) -> Result<()> {
        Self::charge(
            &mut self.trie_entries,
            count,
            MAX_TOTAL_TRIE_ENTRIES,
            "trie entries",
        )?;
        self.charge_entries(count)
    }
}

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
    let mut budget = Budget::default();
    let count = reader.uvarint()?;
    // Charged up front: nested logical children draw from the same
    // pool, so declaration alone cannot reserve past the cap.
    budget.charge_rules(count)?;
    let mut rules = Vec::with_capacity(reader.capacity(count, 2));
    for index in 0..count {
        rules.push(
            read_rule(&mut reader, 0, &mut budget)
                .with_context(|| format!("read srs rule[{index}]"))?,
        );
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

    /// Pre-allocation capacity for a peer-declared `count`:
    /// never reserve more slots than the remaining payload could
    /// possibly fill (`min_item_bytes` per entry), so a tiny
    /// file declaring a huge count cannot force a huge
    /// allocation before the first short read fails.
    fn capacity(&self, count: u64, min_item_bytes: usize) -> usize {
        let possible = self.remaining() / min_item_bytes.max(1) + 1;
        (count as usize).min(possible)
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

    fn string_list(&mut self, budget: &mut Budget) -> Result<Vec<String>> {
        let count = self.uvarint()?;
        ensure!(
            count <= MAX_STRINGS_PER_ITEM,
            "srs string list of {count} is too large"
        );
        budget.charge_string_entries(count)?;
        let mut strings = Vec::with_capacity(self.capacity(count, 1));
        for _ in 0..count {
            let len = self.uvarint()?;
            ensure!(
                len <= MAX_STRING_LEN,
                "srs string of {len} bytes is too long"
            );
            budget.charge_string_bytes(len)?;
            let raw = self.bytes(len as usize)?;
            strings.push(String::from_utf8(raw.to_vec()).context("srs string is not valid UTF-8")?);
        }
        Ok(strings)
    }

    fn u16_list(&mut self, budget: &mut Budget) -> Result<Vec<u16>> {
        let count = self.uvarint()?;
        ensure!(
            count <= MAX_STRINGS_PER_ITEM,
            "srs u16 list of {count} is too large"
        );
        budget.charge_u16_entries(count)?;
        let mut values = Vec::with_capacity(self.capacity(count, 2));
        for _ in 0..count {
            let raw = self.bytes(2)?;
            values.push(u16::from_be_bytes([raw[0], raw[1]]));
        }
        Ok(values)
    }
}

fn read_rule(reader: &mut Reader<'_>, depth: usize, budget: &mut Budget) -> Result<HeadlessRule> {
    ensure!(
        depth <= MAX_LOGICAL_DEPTH,
        "srs logical rules nest too deep"
    );
    match reader.byte()? {
        0 => read_default_rule(reader, budget),
        1 => {
            let or_mode = match reader.byte()? {
                0 => false,
                1 => true,
                other => bail!("unknown srs logical mode {other}"),
            };
            let count = reader.uvarint()?;
            budget.charge_rules(count)?;
            let mut rules = Vec::with_capacity(reader.capacity(count, 2));
            for _ in 0..count {
                rules.push(read_rule(reader, depth + 1, budget)?);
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

fn read_default_rule(reader: &mut Reader<'_>, budget: &mut Budget) -> Result<HeadlessRule> {
    let mut rule = HeadlessDefaultRule::default();
    for _ in 0..MAX_ITEMS_PER_RULE {
        let item = reader.byte()?;
        if item != ITEM_FINAL {
            budget.charge_item()?;
        }
        match item {
            ITEM_FINAL => {
                rule.invert = reader.bool_byte()?;
                return Ok(HeadlessRule::Default(Box::new(rule)));
            }
            ITEM_NETWORK => {
                for value in reader.string_list(budget)? {
                    rule.networks.push(RouteNetwork::parse(&value)?);
                }
            }
            ITEM_DOMAIN => {
                let set = SuccinctSet::read(reader, budget)?;
                rule.domain_sets.push(Arc::new(DomainTrieMatcher { set }));
            }
            ITEM_ADGUARD_DOMAIN => {
                let set = SuccinctSet::read(reader, budget)?;
                rule.domain_sets.push(Arc::new(AdGuardTrieMatcher { set }));
            }
            ITEM_DOMAIN_KEYWORD => {
                for value in reader.string_list(budget)? {
                    rule.domains.push(DomainMatcher::keyword(&value));
                }
            }
            ITEM_DOMAIN_REGEX => {
                let values = reader.string_list(budget)?;
                // Regex compilation is the expensive step; charge
                // the whole list before compiling the first one.
                budget.charge_regex_entries(values.len() as u64)?;
                for value in &values {
                    rule.domains.push(DomainMatcher::regex(value)?);
                }
            }
            ITEM_IP_CIDR => {
                rule.ip_sets.push(Arc::new(read_ip_set(reader, budget)?));
            }
            ITEM_SOURCE_IP_CIDR => {
                rule.source_ip_sets
                    .push(Arc::new(read_ip_set(reader, budget)?));
            }
            ITEM_PORT => {
                for port in reader.u16_list(budget)? {
                    rule.ports.push(PortRange::parse(&port.to_string())?);
                }
            }
            ITEM_SOURCE_PORT => {
                for port in reader.u16_list(budget)? {
                    rule.source_ports.push(PortRange::parse(&port.to_string())?);
                }
            }
            ITEM_PORT_RANGE => {
                for value in reader.string_list(budget)? {
                    rule.ports.push(PortRange::parse(&value)?);
                }
            }
            ITEM_SOURCE_PORT_RANGE => {
                for value in reader.string_list(budget)? {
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

/// Sorted inclusive address ranges, as written by sing-box's IP
/// set. Stored split by family as plain integers: an
/// `(IpAddr, IpAddr)` pair is 64 bytes, a `(u32, u32)` IPv4
/// range is 8 — geoip sets are mostly IPv4 and are binary
/// searched per packet, so the compact form is both smaller
/// and more cache-friendly (data-oriented design).
#[derive(Debug)]
pub struct IpRangeSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpRangeSet {
    pub fn new(ranges: Vec<(IpAddr, IpAddr)>) -> Result<Self> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (from, to) in ranges {
            ensure!(
                from.is_ipv4() == to.is_ipv4() && from <= to,
                "invalid IP range {from}-{to}"
            );
            match (from, to) {
                (IpAddr::V4(from), IpAddr::V4(to)) => v4.push((u32::from(from), u32::from(to))),
                (IpAddr::V6(from), IpAddr::V6(to)) => v6.push((u128::from(from), u128::from(to))),
                _ => unreachable!("family checked above"),
            }
        }
        v4.sort_unstable();
        v6.sort_unstable();
        // Coalesce overlapping/adjacent ranges. The matcher
        // binary-searches the last range starting at or before
        // the address, which is only correct when ranges are
        // disjoint: with [0,100] and [50,60] an address at 70
        // would check [50,60] and miss, even though [0,100]
        // contains it. sing-box writes disjoint ranges, but a
        // hand-built or merged set must not silently under-match
        // (these sets back private-IP / geoip routing rules).
        fn coalesce<T: Copy + Ord + std::ops::Add<Output = T> + From<u8>>(
            ranges: Vec<(T, T)>,
        ) -> Vec<(T, T)> {
            let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
            for (from, to) in ranges {
                match merged.last_mut() {
                    // Overlap or adjacency (from <= last_to + 1),
                    // written without overflow at the top of the
                    // address space: if last_to is max, from <=
                    // last_to already holds.
                    Some((_, last_to)) if from <= *last_to || from == *last_to + T::from(1) => {
                        *last_to = (*last_to).max(to);
                    }
                    _ => merged.push((from, to)),
                }
            }
            merged
        }
        Ok(Self {
            v4: coalesce(v4),
            v6: coalesce(v6),
        })
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
}

impl IpSetMatcher for IpRangeSet {
    fn matches_ip(&self, ip: IpAddr) -> bool {
        // Ranges are sorted by start; find the last range starting
        // at or before ip and check its end.
        match canonical_ip(ip) {
            IpAddr::V4(ip) => {
                let ip = u32::from(ip);
                let index = self.v4.partition_point(|(from, _)| *from <= ip);
                index > 0 && ip <= self.v4[index - 1].1
            }
            IpAddr::V6(ip) => {
                let ip = u128::from(ip);
                let index = self.v6.partition_point(|(from, _)| *from <= ip);
                index > 0 && ip <= self.v6[index - 1].1
            }
        }
    }
}

pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    // Delegate to the protocol canonicalisation, which also
    // unwraps Shadowrocket's `::ffff:0:a.b.c.d` form (extra zero
    // group). Routing and rule-set matching must see the same
    // address the dialer sees, or that form bypasses every IPv4
    // CIDR rule — including the private-IP block.
    crate::protocol::canonical_ip(ip)
}

fn read_ip_set(reader: &mut Reader<'_>, budget: &mut Budget) -> Result<IpRangeSet> {
    let version = reader.byte()?;
    ensure!(version == 1, "unsupported srs IP set version {version}");
    let raw = reader.bytes(8)?;
    let count = u64::from_be_bytes(raw.try_into().expect("8 bytes"));
    budget.charge_ip_ranges(count)?;
    // Each range is two length-prefixed addresses (>= 5 bytes each).
    let mut ranges = Vec::with_capacity(reader.capacity(count, 10));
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
    /// Rank/select indexes as u32: the bitmap is capped at
    /// MAX_TRIE_WORDS (8M words = 512M bits), far below u32::MAX,
    /// so i64 entries were double the necessary footprint.
    ranks: Vec<u32>,
    selects: Vec<u32>,
}

impl SuccinctSet {
    fn read(reader: &mut Reader<'_>, budget: &mut Budget) -> Result<Self> {
        let _version = reader.byte()?;
        let leaves = read_u64_slice(reader, budget)?;
        let label_bitmap = read_u64_slice(reader, budget)?;
        let labels = read_byte_slice(reader, budget)?;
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
        let mut total: u32 = 0;
        for word in &self.label_bitmap {
            ranks.push(total);
            total += word.count_ones();
        }
        ranks.push(total);
        self.ranks = ranks;
        // Word-wise scan: O(words + ones), not O(words * 64). The
        // old bit-at-a-time loop turned a maximal bitmap into
        // ~512M iterations at load time. `selects` holds the
        // position of every 32nd one bit, so its size is bounded
        // by total/32 + 1 entries.
        let mut selects = Vec::with_capacity((total / 32 + 1) as usize);
        let mut seen: u32 = 0;
        for (word_index, &word) in self.label_bitmap.iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                if seen % 32 == 0 {
                    selects.push((word_index * 64 + bits.trailing_zeros() as usize) as u32);
                }
                seen += 1;
                bits &= bits - 1;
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
        Some(rank as usize + masked.count_ones() as usize)
    }

    /// Number of zero bits before `index` = node id reached there.
    fn count_zeros_before(&self, index: usize) -> Option<usize> {
        Some(index - self.count_ones_before(index)?)
    }

    /// Position of the i-th one bit (0-based), sing-box select32R64.
    fn select_one(&self, i: usize) -> Option<usize> {
        // selects[] holds the position of every 32nd one; start
        // there and scan forward word-wise (at most 32 one bits
        // away), never bit-at-a-time across the whole bitmap.
        let start = *self.selects.get(i / 32)? as usize;
        let mut remaining = i % 32;
        let mut word_index = start >> 6;
        let offset = start & 63;
        let mut word = *self.label_bitmap.get(word_index)?
            & if offset == 0 {
                u64::MAX
            } else {
                u64::MAX << offset
            };
        loop {
            let ones = word.count_ones() as usize;
            if remaining < ones {
                for _ in 0..remaining {
                    word &= word - 1;
                }
                return Some(word_index * 64 + word.trailing_zeros() as usize);
            }
            remaining -= ones;
            word_index += 1;
            word = *self.label_bitmap.get(word_index)?;
        }
    }

    fn label_at(&self, bm_index: usize, node_id: usize) -> Option<u8> {
        self.labels.get(bm_index.checked_sub(node_id)?).copied()
    }
}

fn read_u64_slice(reader: &mut Reader<'_>, budget: &mut Budget) -> Result<Vec<u64>> {
    let count = reader.uvarint()?;
    ensure!(
        count <= MAX_TRIE_WORDS,
        "srs trie slice of {count} words is too large"
    );
    budget.charge_trie_entries(count)?;
    let mut values = Vec::with_capacity(reader.capacity(count, 8));
    for _ in 0..count {
        let raw = reader.bytes(8)?;
        values.push(u64::from_be_bytes(raw.try_into().expect("8 bytes")));
    }
    Ok(values)
}

fn read_byte_slice(reader: &mut Reader<'_>, budget: &mut Budget) -> Result<Vec<u8>> {
    let count = reader.uvarint()?;
    ensure!(
        count <= MAX_TRIE_LABELS,
        "srs trie labels of {count} bytes are too large"
    );
    budget.charge_trie_entries(count)?;
    Ok(reader.bytes(count as usize)?.to_vec())
}

/// Reversed domain key for the trie, in a stack buffer for the
/// common case (a valid domain is at most 253 bytes): matching
/// runs per UDP packet and previously heap-allocated the key
/// every time.
#[allow(clippy::large_enum_variant)] // stack buffer is the point
enum ReversedDomain {
    Stack { buf: [u8; 256], len: usize },
    Heap(Vec<u8>),
}

impl std::ops::Deref for ReversedDomain {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Self::Stack { buf, len } => &buf[..*len],
            Self::Heap(vec) => vec,
        }
    }
}

fn reverse_domain(domain: &str) -> ReversedDomain {
    // sing-box reverses by rune; domains here are ASCII after
    // normalisation in practice, but keep rune semantics for safety.
    if domain.len() <= 256 {
        let mut buf = [0u8; 256];
        let mut len = 0;
        for ch in domain.chars().rev() {
            // Encode via a scratch buffer: slicing
            // `buf[len..len + 4]` panics for 253-256 byte domains
            // once len passes 252, even when the char itself fits.
            let mut scratch = [0u8; 4];
            let encoded = ch.encode_utf8(&mut scratch).as_bytes();
            buf[len..len + encoded.len()].copy_from_slice(encoded);
            len += encoded.len();
        }
        return ReversedDomain::Stack { buf, len };
    }
    let mut reversed = Vec::with_capacity(domain.len());
    for ch in domain.chars().rev() {
        let mut buf = [0u8; 4];
        reversed.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
    }
    ReversedDomain::Heap(reversed)
}

fn spend_step(budget: &mut usize) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    true
}

/// Exact + suffix domain matcher from a `.srs` domain item.
#[derive(Debug)]
pub struct DomainTrieMatcher {
    set: SuccinctSet,
}

impl DomainTrieMatcher {
    fn has(&self, key: &[u8], budget: &mut usize) -> bool {
        let set = &self.set;
        let mut node_id = 0usize;
        let mut bm_index = 0usize;
        for &current in key {
            loop {
                if !spend_step(budget) {
                    return false;
                }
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
            if !spend_step(budget) {
                return false;
            }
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
        let key = reverse_domain(&normalize_domain_cow(domain));
        // A valid domain is at most 253 bytes; anything far beyond
        // that cannot match a real entry and must not turn matching
        // into per-byte work over an attacker-sized string.
        if key.len() > 1024 {
            return false;
        }
        let mut budget = MAX_MATCH_STEPS;
        self.has(&key, &mut budget)
    }
}

/// AdGuard-syntax domain matcher from a `.srs` adguard item.
#[derive(Debug)]
pub struct AdGuardTrieMatcher {
    set: SuccinctSet,
}

impl AdGuardTrieMatcher {
    fn has(
        &self,
        key: &[u8],
        node_id: usize,
        bm_index: usize,
        depth: usize,
        budget: &mut usize,
    ) -> bool {
        const MAX_DEPTH: usize = 100;
        // Total call/step budget shared by the whole match
        // (including suffix-label retries): chained `*`/`\x08`
        // wildcards otherwise branch over every key position at
        // every level — exponential in the domain length.
        if depth > MAX_DEPTH || !spend_step(budget) {
            return false;
        }
        let set = &self.set;
        let mut node_id = node_id;
        let mut bm_index = bm_index;
        for (i, &current) in key.iter().enumerate() {
            loop {
                if !spend_step(budget) {
                    return false;
                }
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
                        if self.has(&key[j..], next_node, next_bm, depth + 1, budget) {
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
            if !spend_step(budget) {
                return false;
            }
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
                return self.has(&[], next_node, selected + 1, depth + 1, budget);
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
        if key.len() > 1024 {
            return false;
        }
        let mut budget = MAX_MATCH_STEPS;
        if self.has(&key, 0, 0, 0, &mut budget) {
            return true;
        }
        // sing-box retries with a suffix label at each label boundary.
        let mut offset = 0;
        loop {
            let mut candidate = Vec::with_capacity(key.len() - offset + 1);
            candidate.push(SUFFIX_LABEL);
            candidate.extend_from_slice(&key[offset..]);
            if self.has(&candidate, 0, 0, 0, &mut budget) {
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
