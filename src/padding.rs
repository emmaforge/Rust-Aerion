use anyhow::{Context, Result, ensure};
use md5::{Digest as Md5Digest, Md5};

pub const PADDING_CHECKPOINT: isize = -1;

/// Bounds for a padding scheme, whoever supplied it. The scheme
/// can be pushed by the server to the client
/// (CMD_UPDATE_PADDING_SCHEME), and each range becomes a real
/// allocation + wire bytes, so an unbounded range is a remote
/// memory/bandwidth amplifier. AnyTLS record lengths are u16,
/// hence the 65535 range cap; the rest are generous multiples of
/// any scheme in the wild (the default is 9 lines / stop=8).
const MAX_PADDING_SCHEME_BYTES: usize = 64 * 1024;
const MAX_PADDING_LINES: usize = 1024;
const MAX_PADDING_RULES_PER_PACKET: usize = 64;
const MAX_PADDING_TOTAL_RULES: usize = 4096;
// audit17 L30: stop/per-packet totals near real schemes
// (default stop=8, ~1KiB/packet); the old 1e6 stop and
// 64x65535B per packet allowed ~4MiB WASTE per small frame.
const MAX_PADDING_STOP: u32 = 1024;
const MAX_PADDING_PACKET_BYTES: usize = 64 * 1024;
// audit18 L05: cumulative cap across all packet indexes --
// 1024 packets x 64KiB was ~64MiB WASTE per session from a
// server-pushed scheme. Real schemes total a few KiB.
const MAX_PADDING_TOTAL_BYTES: usize = 256 * 1024;
const MAX_PADDING_RANGE: usize = u16::MAX as usize;

const DEFAULT_SCHEME: &[&str] = &[
    "stop=8",
    "0=30-30",
    "1=100-400",
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
    "3=9-9,500-1000",
    "4=500-1000",
    "5=500-1000",
    "6=500-1000",
    "7=500-1000",
];

#[derive(Clone, Debug)]
pub struct PaddingScheme {
    raw: Vec<String>,
    md5: String,
    stop: u32,
    rules: Vec<(u32, Vec<PaddingRule>)>,
}

#[derive(Clone, Debug)]
enum PaddingRule {
    Range(usize, usize),
    Checkpoint,
}

impl Default for PaddingScheme {
    fn default() -> Self {
        Self::from_lines(Self::default_lines()).expect("default padding scheme must be valid")
    }
}

impl PaddingScheme {
    pub fn default_lines() -> Vec<String> {
        DEFAULT_SCHEME.iter().map(|line| line.to_string()).collect()
    }

    pub fn from_lines(lines: Vec<String>) -> Result<Self> {
        let raw = lines
            .into_iter()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>();
        Self::from_text(&raw.join("\n"))
    }

    pub fn from_text(raw: &str) -> Result<Self> {
        ensure!(
            raw.len() <= MAX_PADDING_SCHEME_BYTES,
            "padding scheme exceeds {MAX_PADDING_SCHEME_BYTES} bytes"
        );
        let raw_lines = raw
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>();
        ensure!(
            raw_lines.len() <= MAX_PADDING_LINES,
            "padding scheme exceeds {MAX_PADDING_LINES} lines"
        );
        let raw_text = raw_lines.join("\n");
        let mut stop = None;
        let mut rules: Vec<(u32, Vec<PaddingRule>)> = Vec::new();
        let mut total_rules = 0usize;
        let mut total_bytes = 0usize;
        for line in &raw_lines {
            let (key, value) = line
                .split_once('=')
                .with_context(|| format!("invalid padding line: {line}"))?;
            if key == "stop" {
                ensure!(stop.is_none(), "padding scheme has duplicate stop lines");
                let parsed = value.parse::<u32>().context("parse padding stop")?;
                ensure!(
                    (1..=MAX_PADDING_STOP).contains(&parsed),
                    "padding stop must be between 1 and {MAX_PADDING_STOP}"
                );
                stop = Some(parsed);
                continue;
            }
            let packet = key
                .parse::<u32>()
                .with_context(|| format!("parse padding packet index: {key}"))?;
            ensure!(
                packet <= MAX_PADDING_STOP,
                "padding packet index exceeds {MAX_PADDING_STOP}"
            );
            ensure!(
                !rules.iter().any(|(index, _)| *index == packet),
                "padding scheme has duplicate packet index {packet}"
            );
            let mut packet_rules = Vec::new();
            for rule in value.split(',') {
                if rule == "c" {
                    packet_rules.push(PaddingRule::Checkpoint);
                    continue;
                }
                let (min, max) = rule
                    .split_once('-')
                    .with_context(|| format!("invalid padding range: {rule}"))?;
                let min = min
                    .parse::<usize>()
                    .with_context(|| format!("parse padding range minimum: {rule}"))?;
                let max = max
                    .parse::<usize>()
                    .with_context(|| format!("parse padding range maximum: {rule}"))?;
                ensure!(
                    min > 0 && min <= max && max <= MAX_PADDING_RANGE,
                    "padding range must satisfy 1 <= min <= max <= {MAX_PADDING_RANGE}: {rule}"
                );
                packet_rules.push(PaddingRule::Range(min, max));
            }
            ensure!(
                packet_rules.len() <= MAX_PADDING_RULES_PER_PACKET,
                "padding packet {packet} exceeds {MAX_PADDING_RULES_PER_PACKET} rules"
            );
            let packet_bytes: usize = packet_rules
                .iter()
                .map(|rule| match rule {
                    PaddingRule::Range(_, max) => *max,
                    PaddingRule::Checkpoint => 0,
                })
                .sum();
            ensure!(
                packet_bytes <= MAX_PADDING_PACKET_BYTES,
                "padding packet {packet} exceeds {MAX_PADDING_PACKET_BYTES} total padding bytes"
            );
            total_bytes += packet_bytes;
            ensure!(
                total_bytes <= MAX_PADDING_TOTAL_BYTES,
                "padding scheme exceeds {MAX_PADDING_TOTAL_BYTES} cumulative padding bytes"
            );
            total_rules += packet_rules.len();
            ensure!(
                total_rules <= MAX_PADDING_TOTAL_RULES,
                "padding scheme exceeds {MAX_PADDING_TOTAL_RULES} total rules"
            );
            rules.push((packet, packet_rules));
        }
        let stop = stop.context("padding scheme missing stop")?;
        Ok(Self {
            raw: raw_lines,
            md5: hex::encode(Md5::digest(raw_text.as_bytes())),
            stop,
            rules,
        })
    }

    pub fn md5(&self) -> &str {
        &self.md5
    }

    pub fn raw_text(&self) -> String {
        self.raw.join("\n")
    }

    pub fn stop(&self) -> u32 {
        self.stop
    }

    pub fn preface_padding_len(&self) -> Result<usize> {
        let size = self
            .record_payload_sizes(0)?
            .into_iter()
            .find(|size| *size >= 0)
            .unwrap_or(0);
        ensure!(
            size <= u16::MAX as isize,
            "preface padding length out of range"
        );
        Ok(size as usize)
    }

    pub fn record_payload_sizes(&self, packet: u32) -> Result<Vec<isize>> {
        let Some((_, rules)) = self.rules.iter().find(|(index, _)| *index == packet) else {
            return Ok(Vec::new());
        };
        let mut sizes = Vec::with_capacity(rules.len());
        for rule in rules {
            match rule {
                PaddingRule::Checkpoint => sizes.push(PADDING_CHECKPOINT),
                PaddingRule::Range(min, max) if min == max => sizes.push(*min as isize),
                PaddingRule::Range(min, max) => {
                    // Inclusive range, unbiased: the old
                    // half-open modulo made a 10-11 rule always
                    // produce 10 and skewed every other range.
                    let span = (*max - *min) as u64 + 1;
                    let offset = crate::io_util::random_below(span)?;
                    sizes.push((*min + offset as usize) as isize);
                }
            }
        }
        Ok(sizes)
    }
}

#[cfg(test)]
mod tests;
