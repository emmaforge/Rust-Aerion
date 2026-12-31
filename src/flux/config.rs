pub(crate) const SESSION_RESUME_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
use crate::tls::ServerTlsMaterial;
use crate::utls::{UtlsFingerprint, deserialize_optional_fingerprint};
use crate::vless_transport::VlessTransportConfig;
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use x25519_dalek::{PublicKey, StaticSecret};

pub const MAX_FLUX_EXPANDED_PORTS: usize = 64;

// audit20 L07: null/empty placeholder = field default for
// FluxOptions/FluxChannelWireConfig (mihomo YAML empty values,
// panel nulls), instead of a serde error rejecting the node.
fn placeholder_value<'de, D, T>(
    d: D,
    default: impl FnOnce() -> T,
) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    placeholder_value_inner(d, default, false)
}

/// audit24 L13: container placeholders (`weight: {}`/`[]`) only
/// align for numeric fields; for other fields `enabled: []` /
/// `http_headers: []` must not silently read as the default.
fn placeholder_value_numeric<'de, D, T>(
    d: D,
    default: impl FnOnce() -> T,
) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    placeholder_value_inner(d, default, true)
}

fn placeholder_value_inner<'de, D, T>(
    d: D,
    default: impl FnOnce() -> T,
    allow_container: bool,
) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    // audit21 L06: null AND empty string are placeholders.
    match Option::<serde_json::Value>::deserialize(d)? {
        None | Some(serde_json::Value::Null) => Ok(default()),
        Some(serde_json::Value::String(s)) if s.trim().is_empty() => Ok(default()),
        // audit23 L06: weight: {} / [] placeholder containers
        // align with the panel surface (absent), not type errors.
        Some(serde_json::Value::Array(items)) if allow_container && items.is_empty() => {
            Ok(default())
        }
        Some(serde_json::Value::Object(map)) if allow_container && map.is_empty() => Ok(default()),
        Some(v) => serde_json::from_value(v).map_err(serde::de::Error::custom),
    }
}
fn null_default<'de, D, T>(d: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + serde::de::DeserializeOwned,
{
    placeholder_value(d, T::default)
}
fn null_bool_true<'de, D>(d: D) -> std::result::Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    crate::config_compat::common::deserialize_bool_true(d)
}
fn null_standby<'de, D>(d: D) -> std::result::Result<usize, D::Error>
where
    D: serde::Deserializer<'de>,
{
    placeholder_value_numeric(d, || DEFAULT_STANDBY_CHANNELS)
}
fn null_channel_max<'de, D>(d: D) -> std::result::Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    placeholder_value_numeric(d, || DEFAULT_CHANNEL_MAX_MBPS)
}
fn null_rotation_interval<'de, D>(d: D) -> std::result::Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    placeholder_value_numeric(d, || DEFAULT_ROTATION_INTERVAL_SEC)
}
fn null_rotation_bytes<'de, D>(d: D) -> std::result::Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    placeholder_value_numeric(d, || DEFAULT_ROTATION_BYTES_MB)
}
fn null_ip_strategy<'de, D>(d: D) -> std::result::Result<FluxIpStrategy, D::Error>
where
    D: serde::Deserializer<'de>,
{
    placeholder_value(d, FluxIpStrategy::default)
}
fn null_auto<'de, D>(d: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // ip_version: 4 (number) reads as "4" (audit21 L06).
    match Option::<serde_json::Value>::deserialize(d)? {
        None | Some(serde_json::Value::Null) => Ok(default_auto()),
        Some(serde_json::Value::String(s)) if s.trim().is_empty() => Ok(default_auto()),
        Some(serde_json::Value::Number(n)) => Ok(n.to_string()),
        Some(v) => serde_json::from_value(v).map_err(serde::de::Error::custom),
    }
}
fn null_slash<'de, D>(d: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    placeholder_value(d, default_slash)
}
fn null_weight<'de, D>(d: D) -> std::result::Result<u8, D::Error>
where
    D: serde::Deserializer<'de>,
{
    placeholder_value_numeric(d, default_weight)
}
fn null_role<'de, D>(d: D) -> std::result::Result<FluxChannelRole, D::Error>
where
    D: serde::Deserializer<'de>,
{
    placeholder_value(d, FluxChannelRole::default)
}
fn null_option_enum<'de, D, T>(d: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    match Option::<serde_json::Value>::deserialize(d)? {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) if s.trim().is_empty() => Ok(None),
        Some(v) => serde_json::from_value(v)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}
fn null_option_string<'de, D>(d: D) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    null_option_enum(d)
}
/// audit24 M4: channel alpn explicit empty (`[]`/`[""]`/`""`/`{}`)
/// is kept as a [""] sentinel so into_client_channel can reject
/// it instead of silently using the default ALPN. null/absent
/// stays empty (inherit default).
fn deserialize_channel_alpn<'de, D>(d: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match Option::<serde_json::Value>::deserialize(d)? {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::String(s)) if s.trim().is_empty() => Ok(vec![String::new()]),
        Some(serde_json::Value::String(s)) => Ok(vec![s]),
        Some(serde_json::Value::Array(items)) if items.is_empty() => Ok(vec![String::new()]),
        Some(serde_json::Value::Object(map)) if map.is_empty() => Ok(vec![String::new()]),
        Some(v) => serde_json::from_value(v).map_err(serde::de::Error::custom),
    }
}

/// audit24 L13: channel http_headers array/scalar values join /
/// stringify like the panel surface instead of failing the
/// whole file (http-opts headers already accept OneOrMany).
fn deserialize_http_headers<'de, D>(d: D) -> std::result::Result<BTreeMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match Option::<serde_json::Value>::deserialize(d)? {
        None | Some(serde_json::Value::Null) => Ok(BTreeMap::new()),
        Some(serde_json::Value::String(s)) if s.trim().is_empty() => Ok(BTreeMap::new()),
        Some(serde_json::Value::Object(map)) => {
            let mut out = BTreeMap::new();
            for (key, value) in map {
                let text = match value {
                    serde_json::Value::Null => continue,
                    serde_json::Value::String(s) => s,
                    serde_json::Value::Array(items) => {
                        // audit25 L04: null/object elements drop
                        // like the panel surface, never "null".
                        let parts: Vec<String> = items
                            .iter()
                            .filter_map(|item| match item {
                                serde_json::Value::String(s) => Some(s.clone()),
                                serde_json::Value::Number(n) => Some(n.to_string()),
                                serde_json::Value::Bool(b) => Some(b.to_string()),
                                _ => None,
                            })
                            .collect();
                        if parts.is_empty() {
                            continue;
                        }
                        parts.join(", ")
                    }
                    serde_json::Value::Object(_) => {
                        return Err(serde::de::Error::custom(
                            "http_headers values must be strings or scalar arrays",
                        ));
                    }
                    other => other.to_string(),
                };
                // audit28 M13: empty header value drops like
                // null (generator templates emit both).
                if text.trim().is_empty() {
                    continue;
                }
                out.insert(key, text);
            }
            Ok(out)
        }
        Some(_) => Err(serde::de::Error::custom("http_headers must be a mapping")),
    }
}

pub const DEFAULT_STANDBY_CHANNELS: usize = 2;
pub const DEFAULT_CHANNEL_MAX_MBPS: u64 = 20;
pub const DEFAULT_ROTATION_INTERVAL_SEC: u64 = 180;
pub const DEFAULT_ROTATION_BYTES_MB: u64 = 96;

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FluxIpStrategy {
    #[serde(alias = "auto", alias = "both", alias = "dual-stack")]
    Dual,
    #[default]
    #[serde(
        alias = "latency-first",
        alias = "latency_first",
        alias = "lowest_latency",
        alias = "lowest-latency",
        alias = "rtt"
    )]
    Latency,
    #[serde(alias = "prefer-v4", alias = "ipv4_first")]
    PreferV4,
    #[serde(alias = "prefer-v6", alias = "ipv6_first")]
    PreferV6,
    #[serde(alias = "v4-only", alias = "ipv4", alias = "ipv4_only")]
    V4Only,
    #[serde(alias = "v6-only", alias = "ipv6", alias = "ipv6_only")]
    V6Only,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum FluxTransportKind {
    #[default]
    #[serde(alias = "raw")]
    Tcp,
    #[serde(alias = "quic", alias = "h3")]
    Udp,
    #[serde(alias = "ws", alias = "websocket", alias = "httpupgrade", alias = "h2")]
    Http,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum FluxHttpMode {
    #[default]
    #[serde(alias = "websocket")]
    Ws,
    #[serde(alias = "http-upgrade", alias = "http_upgrade", alias = "upgrade")]
    HttpUpgrade,
    #[serde(alias = "http2", alias = "http")]
    H2,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum FluxSecurityMode {
    #[default]
    #[serde(alias = "salamander")]
    Obfs,
    Tls,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FluxCertMode {
    #[default]
    Inherit,
    #[serde(alias = "path")]
    File,
    #[serde(alias = "origin-plain", alias = "none", alias = "plain")]
    OriginPlain,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FluxChannelRole {
    #[default]
    #[serde(alias = "equal", alias = "normal")]
    Primary,
    #[serde(alias = "high", alias = "preferred")]
    Prefer,
    #[serde(
        alias = "udp_only",
        alias = "udp-only",
        alias = "udp-relay",
        alias = "udp"
    )]
    UdpRelay,
    #[serde(alias = "standby", alias = "failover")]
    Backup,
}

impl FluxChannelRole {
    pub fn normalized_for_transport(self, transport: FluxTransportKind) -> Self {
        if self == Self::UdpRelay && transport != FluxTransportKind::Udp {
            Self::Primary
        } else {
            self
        }
    }

    pub fn is_primary_tier(self) -> bool {
        matches!(self, Self::Primary | Self::Prefer)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct FluxOptions {
    #[serde(
        alias = "ip-strategy",
        alias = "ipStrategy",
        deserialize_with = "null_ip_strategy"
    )]
    pub ip_strategy: FluxIpStrategy,
    #[serde(
        alias = "standby-channels",
        alias = "standbyChannels",
        deserialize_with = "null_standby"
    )]
    pub standby_channels: usize,
    #[serde(
        default = "default_channel_max_mbps",
        alias = "channel-max-mbps",
        alias = "channelMaxMbps",
        deserialize_with = "null_channel_max"
    )]
    pub channel_max_mbps: u64,
    #[serde(
        alias = "rotation-interval-sec",
        alias = "rotation-interval",
        alias = "rotationIntervalSec",
        deserialize_with = "null_rotation_interval"
    )]
    pub rotation_interval_sec: u64,
    #[serde(
        alias = "rotation-bytes-mb",
        alias = "rotation-bytes",
        alias = "rotationBytesMb",
        deserialize_with = "null_rotation_bytes"
    )]
    pub rotation_bytes_mb: u64,
}

fn default_channel_max_mbps() -> u64 {
    DEFAULT_CHANNEL_MAX_MBPS
}

impl Default for FluxOptions {
    fn default() -> Self {
        Self {
            ip_strategy: FluxIpStrategy::Latency,
            standby_channels: DEFAULT_STANDBY_CHANNELS,
            channel_max_mbps: DEFAULT_CHANNEL_MAX_MBPS,
            rotation_interval_sec: DEFAULT_ROTATION_INTERVAL_SEC,
            rotation_bytes_mb: DEFAULT_ROTATION_BYTES_MB,
        }
    }
}

impl FluxOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.standby_channels <= 16,
            "Flux standby_channels must be at most 16"
        );
        ensure!(
            self.channel_max_mbps <= 10_000,
            "Flux channel_max_mbps must be at most 10000"
        );
        ensure!(
            self.rotation_interval_sec <= 365 * 24 * 3600,
            "Flux rotation_interval_sec is unreasonably large"
        );
        ensure!(
            self.rotation_bytes_mb <= 1_000_000,
            "Flux rotation_bytes_mb is unreasonably large"
        );
        Ok(())
    }

    pub fn channel_max_bytes_per_sec(&self) -> Option<u64> {
        (self.channel_max_mbps > 0).then(|| self.channel_max_mbps.saturating_mul(125_000))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum PortSpecInput {
    Number(u16),
    Text(String),
    List(Vec<u16>),
}

impl Default for PortSpecInput {
    fn default() -> Self {
        Self::Text(String::new())
    }
}

impl PortSpecInput {
    pub fn to_spec_string(&self) -> String {
        match self {
            Self::Number(port) => port.to_string(),
            Self::Text(text) => text.trim().to_string(),
            Self::List(list) => list
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(","),
        }
    }
}

pub fn parse_port_spec(spec: &str, max_ports: usize) -> Result<Vec<u16>> {
    fn parse_port(raw: &str, token: &str) -> Result<u16> {
        let raw = raw.trim();
        // Digits only: "+443" is not a port spelling we accept.
        ensure!(
            !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()),
            "invalid Flux port: {token}"
        );
        raw.parse()
            .with_context(|| format!("invalid Flux port: {token}"))
    }
    let mut ports = Vec::new();
    let mut seen = HashSet::new();
    for token in spec.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        if let Some((start_raw, end_raw)) = token.split_once('-') {
            let start = parse_port(start_raw, token)?;
            let end = parse_port(end_raw, token)?;
            ensure!(
                start > 0 && start <= end,
                "invalid Flux port range {start}-{end}"
            );
            // Budget counts only ports not already seen, so
            // overlapping ranges are not falsely rejected.
            for port in start..=end {
                if seen.insert(port) {
                    ensure!(
                        ports.len() < max_ports,
                        "Flux expanded ports exceed limit of {max_ports}"
                    );
                    ports.push(port);
                }
            }
        } else {
            let port = parse_port(token, token)?;
            ensure!(port > 0, "Flux port cannot be 0");
            if seen.insert(port) {
                ensure!(
                    ports.len() < max_ports,
                    "Flux expanded ports exceed limit of {max_ports}"
                );
                ports.push(port);
            }
        }
    }
    ensure!(!ports.is_empty(), "Flux port specification is empty");
    Ok(ports)
}

pub fn parse_flux_x25519_key(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "Flux X25519 key is empty");
    let bytes = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(trimmed).context("decode Flux hex X25519 key")?
    } else {
        URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| URL_SAFE.decode(trimmed))
            .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
            .or_else(|_| STANDARD.decode(trimmed))
            .context("decode Flux base64 X25519 key")?
    };
    ensure!(bytes.len() == 32, "Flux X25519 key must be 32 bytes");
    let key: [u8; 32] = bytes.try_into().expect("32-byte key");
    ensure!(
        key.iter().any(|&b| b != 0),
        "Flux X25519 key cannot be all zeros"
    );
    Ok(key)
}

/// Reject low-order X25519 public keys at config time: DH with
/// one yields a non-contributory (all-zero) shared secret.
pub fn validate_flux_public_key(raw: &str) -> Result<[u8; 32]> {
    let key = parse_flux_x25519_key(raw)?;
    let probe = StaticSecret::from([0x2a; 32]);
    ensure!(
        probe
            .diffie_hellman(&PublicKey::from(key))
            .was_contributory(),
        "Flux X25519 public key is a low-order point"
    );
    Ok(key)
}

pub fn generate_flux_x25519_keypair() -> Result<(String, String)> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| anyhow::anyhow!("Flux X25519 keygen: {e}"))?;
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    Ok((
        URL_SAFE_NO_PAD.encode(secret.to_bytes()),
        URL_SAFE_NO_PAD.encode(public.to_bytes()),
    ))
}

pub fn derive_flux_x25519_public_key(private_key: &str) -> Result<String> {
    let raw = parse_flux_x25519_key(private_key)?;
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    Ok(URL_SAFE_NO_PAD.encode(public.to_bytes()))
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
// audit19 L13: unknown channel keys (a `transprot:` typo,
// dial fields) silently dropped and changed transport.
#[serde(default, deny_unknown_fields)]
pub struct FluxChannelWireConfig {
    #[serde(deserialize_with = "null_default")]
    pub id: String,
    #[serde(
        default = "default_true",
        alias = "Enabled",
        alias = "ENABLED",
        alias = "enable",
        deserialize_with = "null_bool_true"
    )]
    pub enabled: bool,
    #[serde(
        alias = "connect_host",
        alias = "connect-host",
        alias = "connectHost",
        alias = "host",
        deserialize_with = "null_default"
    )]
    pub server: String,
    #[serde(
        alias = "connect_ports",
        alias = "connect-ports",
        alias = "connectPorts",
        alias = "port",
        default,
        deserialize_with = "null_default"
    )]
    pub ports: PortSpecInput,
    #[serde(
        alias = "ip-version",
        alias = "ipVersion",
        default = "default_auto",
        deserialize_with = "null_auto"
    )]
    pub ip_version: String,
    #[serde(
        alias = "resolved-v4",
        alias = "resolvedV4",
        deserialize_with = "null_default"
    )]
    pub resolved_v4: Vec<Ipv4Addr>,
    #[serde(
        alias = "resolved-v6",
        alias = "resolvedV6",
        deserialize_with = "null_default"
    )]
    pub resolved_v6: Vec<Ipv6Addr>,
    #[serde(default, alias = "network", deserialize_with = "null_option_string")]
    pub transport: Option<String>,
    #[serde(
        alias = "http-mode",
        alias = "httpMode",
        default,
        deserialize_with = "null_option_enum"
    )]
    pub http_mode: Option<FluxHttpMode>,
    #[serde(
        alias = "http-host",
        alias = "httpHost",
        default,
        deserialize_with = "null_option_string"
    )]
    pub http_host: Option<String>,
    #[serde(
        alias = "http-path",
        alias = "httpPath",
        alias = "path",
        default = "default_slash",
        deserialize_with = "null_slash"
    )]
    pub http_path: String,
    #[serde(
        alias = "http-headers",
        alias = "httpHeaders",
        alias = "headers",
        deserialize_with = "deserialize_http_headers"
    )]
    pub http_headers: BTreeMap<String, String>,
    #[serde(default, deserialize_with = "null_option_enum")]
    pub security: Option<FluxSecurityMode>,
    #[serde(
        alias = "servername",
        alias = "server_name",
        alias = "server-name",
        alias = "serverName",
        default,
        deserialize_with = "null_option_string"
    )]
    pub sni: Option<String>,
    #[serde(default, deserialize_with = "deserialize_channel_alpn")]
    pub alpn: Vec<String>,
    #[serde(
        default,
        alias = "client-fingerprint",
        alias = "client_fingerprint",
        alias = "clientFingerprint",
        deserialize_with = "deserialize_optional_fingerprint"
    )]
    pub fingerprint: Option<UtlsFingerprint>,
    #[serde(
        alias = "skip-cert-verify",
        alias = "skip_cert_verify",
        alias = "allow_insecure",
        alias = "allowInsecure",
        alias = "skipCertVerify"
    )]
    pub insecure: Option<bool>,
    #[serde(
        alias = "public-key",
        alias = "publicKey",
        default,
        deserialize_with = "null_option_string"
    )]
    pub public_key: Option<String>,
    #[serde(
        default = "default_true",
        alias = "tls-binding",
        alias = "tlsBinding",
        deserialize_with = "null_bool_true"
    )]
    pub tls_binding: bool,
    #[serde(deserialize_with = "null_role")]
    pub role: FluxChannelRole,
    #[serde(default = "default_weight", deserialize_with = "null_weight")]
    pub weight: u8,
    // audit30 M30-4-7: server-side fields on the shared
    // channel object are accepted and ignored on the client
    // surface instead of deny_unknown_fields rejecting the
    // whole client config (mirror of the panel surface
    // accepting client fields).
    #[serde(default, alias = "listenIp", alias = "listen-ip", skip_serializing)]
    pub listen_ip: Option<serde_json::Value>,
    #[serde(
        default,
        alias = "listenPorts",
        alias = "listen-ports",
        skip_serializing
    )]
    pub listen_ports: Option<serde_json::Value>,
    #[serde(default, alias = "certMode", alias = "cert-mode", skip_serializing)]
    pub cert_mode: Option<serde_json::Value>,
    #[serde(default, alias = "certPath", alias = "cert-path", skip_serializing)]
    pub cert_path: Option<serde_json::Value>,
    #[serde(default, alias = "keyPath", alias = "key-path", skip_serializing)]
    pub key_path: Option<serde_json::Value>,
    #[serde(default, alias = "privateKey", alias = "private-key", skip_serializing)]
    pub private_key: Option<serde_json::Value>,
}

/// audit29 M14: a disabled channel short-circuits at the
/// Value layer, before typed deserialization: garbage in a
/// disabled channel (bad enum, alpn:[123], weight:"abc",
/// http_headers object values, unknown keys) must not reject
/// the whole config. The disabled entry is preserved as a
/// minimal disabled wire config so all-disabled stays loud
/// downstream instead of synthesizing defaults.
/// audit31 M31-C5: merge keys expand here (and in the
/// budgeted YAML entry), Enabled/enable/disabled spellings
/// normalise to `enabled`, and kebab/camel server fields
/// are accepted-and-ignored like their snake/camel twins.
/// audit32 L5: one bool-spelling table for the wire
/// short-circuit, the merge expansion in config.rs and
/// (via parse_bool_value) the typed layer. Any finite
/// nonzero number is true (enabled: 2 / 0.0 read the same
/// everywhere); non-finite numbers are unrecognised.
pub(crate) fn flux_bool_spelling(v: &serde_yaml::Value) -> Option<bool> {
    match v {
        serde_yaml::Value::Bool(b) => Some(*b),
        serde_yaml::Value::Number(n) => n.as_f64().filter(|f| f.is_finite()).map(|f| f != 0.0),
        serde_yaml::Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "1" | "enabled" => Some(true),
            "false" | "no" | "off" | "0" | "none" | "disabled" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub(crate) fn flux_is_placeholder(v: &serde_yaml::Value) -> bool {
    match v {
        serde_yaml::Value::Null => true,
        serde_yaml::Value::String(s) => s.trim().is_empty(),
        serde_yaml::Value::Sequence(items) => items.is_empty(),
        serde_yaml::Value::Mapping(map) => map.is_empty(),
        _ => false,
    }
}

pub(crate) const FLUX_ENABLED_KEYS: &[&str] = &["enabled", "Enabled", "ENABLED", "enable"];
pub(crate) const FLUX_DISABLED_KEYS: &[&str] = &["disabled", "Disabled", "DISABLED"];

/// Explicit enabled state on a channel mapping (recognised
/// spellings only) plus whether enabled/disabled spellings
/// contradict each other.
pub(crate) fn flux_explicit_state(map: &serde_yaml::Mapping) -> (Option<bool>, bool) {
    let mut state: Option<bool> = None;
    let mut conflict = false;
    for key in FLUX_ENABLED_KEYS {
        if let Some(b) = map
            .get(serde_yaml::Value::String((*key).to_string()))
            .and_then(flux_bool_spelling)
        {
            conflict |= state.is_some_and(|s| s != b);
            state = Some(b);
        }
    }
    for key in FLUX_DISABLED_KEYS {
        if let Some(b) = map
            .get(serde_yaml::Value::String((*key).to_string()))
            .and_then(flux_bool_spelling)
        {
            conflict |= state.is_some_and(|s| s == b);
            state = Some(!b);
        }
    }
    (state, conflict)
}

/// audit32 M7: alias spellings of one channel field.
/// Merge expansion fills by exact key, so a merged base
/// using one spelling beside an explicit other spelling
/// (base server: a + explicit connect-host: b) left both
/// keys for the typed layer to reject as a duplicate
/// field, while the same-spelling override worked.
pub(crate) const FLUX_CHANNEL_ALIAS_GROUPS: &[(&str, &[&str])] = &[
    (
        "server",
        &[
            "server",
            "connect_host",
            "connect-host",
            "connectHost",
            "host",
        ],
    ),
    (
        "ports",
        &[
            "ports",
            "connect_ports",
            "connect-ports",
            "connectPorts",
            "port",
        ],
    ),
    ("ip_version", &["ip_version", "ip-version", "ipVersion"]),
    ("resolved_v4", &["resolved_v4", "resolved-v4", "resolvedV4"]),
    ("resolved_v6", &["resolved_v6", "resolved-v6", "resolvedV6"]),
    ("transport", &["transport", "network"]),
    ("http_mode", &["http_mode", "http-mode", "httpMode"]),
    ("http_host", &["http_host", "http-host", "httpHost"]),
    ("http_path", &["http_path", "http-path", "httpPath", "path"]),
    (
        "http_headers",
        &["http_headers", "http-headers", "httpHeaders", "headers"],
    ),
    (
        "sni",
        &[
            "sni",
            "servername",
            "server_name",
            "server-name",
            "serverName",
        ],
    ),
    (
        "fingerprint",
        &[
            "fingerprint",
            "client-fingerprint",
            "client_fingerprint",
            "clientFingerprint",
        ],
    ),
    (
        "insecure",
        &[
            "insecure",
            "skip-cert-verify",
            "skip_cert_verify",
            "skipCertVerify",
            "allow_insecure",
            "allowInsecure",
        ],
    ),
    ("public_key", &["public_key", "public-key", "publicKey"]),
    ("tls_binding", &["tls_binding", "tls-binding", "tlsBinding"]),
    ("listen_ip", &["listen_ip", "listenIp", "listen-ip"]),
    (
        "listen_ports",
        &["listen_ports", "listenPorts", "listen-ports"],
    ),
    ("cert_mode", &["cert_mode", "certMode", "cert-mode"]),
    ("cert_path", &["cert_path", "certPath", "cert-path"]),
    ("key_path", &["key_path", "keyPath", "key-path"]),
    ("private_key", &["private_key", "privateKey", "private-key"]),
];

/// Coalesce alias spellings after merge expansion.
/// `explicit` holds the keys written on the channel itself
/// (before expansion): an explicit spelling wins over a
/// merged one, mirroring same-key merge semantics.
/// `merged_order` lists keys in merge-fill order (sequence
/// merges are first-wins). Multiple explicit spellings
/// with different values, or merged spellings with
/// different values and no fill order to break the tie,
/// fail loud instead of picking silently. The
/// enabled/disabled inverse spellings follow the same
/// rule: base disabled: true + explicit enabled: true
/// overrides, like base enabled: false does.
pub(crate) fn coalesce_flux_channel_aliases(
    map: &mut serde_yaml::Mapping,
    explicit: &HashSet<String>,
    merged_order: &[String],
) -> std::result::Result<(), String> {
    let key_of = |name: &str| serde_yaml::Value::String(name.to_string());
    // enabled/disabled inverse group first.
    let explicit_state = {
        let mut state: Option<bool> = None;
        let mut conflict = false;
        let mut unrecognised = false;
        let mut placeholder = false;
        for (keys, invert) in [(FLUX_ENABLED_KEYS, false), (FLUX_DISABLED_KEYS, true)] {
            for key in keys {
                if !explicit.contains(*key) {
                    continue;
                }
                if let Some(v) = map.get(key_of(key)) {
                    match flux_bool_spelling(v) {
                        Some(b) => {
                            let b = b ^ invert;
                            conflict |= state.is_some_and(|s| s != b);
                            state = Some(b);
                        }
                        None if !flux_is_placeholder(v) => unrecognised = true,
                        // audit33 M6: an explicit placeholder
                        // state (enabled: "") is the default
                        // true, stated -- it must beat a
                        // merged disabled: true just like it
                        // beats a merged enabled: false (same
                        // key, merge never fills it).
                        None => placeholder = true,
                    }
                }
            }
        }
        if conflict {
            return Err("Flux channel sets conflicting enabled/disabled values".to_string());
        }
        (state, unrecognised, placeholder)
    };
    let (explicit_state, unrecognised_explicit, placeholder_explicit) = explicit_state;
    let any_state_key = FLUX_ENABLED_KEYS
        .iter()
        .chain(FLUX_DISABLED_KEYS)
        .any(|k| map.contains_key(key_of(k)));
    if any_state_key && !unrecognised_explicit {
        let chosen = match explicit_state {
            Some(b) => Some(b),
            // Explicit recognised spelling beats the
            // placeholder; the placeholder beats merged.
            None if placeholder_explicit => Some(true),
            None => {
                // No explicit state: earliest merged spelling
                // wins; without fill order, agreeing merged
                // spellings normalise and disagreeing ones
                // stay for the wire layer to reject.
                let mut state: Option<bool> = None;
                let mut disagree = false;
                for name in merged_order {
                    let invert = FLUX_DISABLED_KEYS.contains(&name.as_str());
                    if !invert && !FLUX_ENABLED_KEYS.contains(&name.as_str()) {
                        continue;
                    }
                    if let Some(b) = map.get(key_of(name)).and_then(flux_bool_spelling) {
                        state = Some(b ^ invert);
                        break;
                    }
                }
                if state.is_none() && merged_order.is_empty() {
                    let (merged_state, conflict) = flux_explicit_state(map);
                    if conflict {
                        disagree = true;
                    } else {
                        state = merged_state;
                    }
                }
                if disagree { None } else { state }
            }
        };
        if let Some(b) = chosen {
            for key in FLUX_ENABLED_KEYS.iter().chain(FLUX_DISABLED_KEYS) {
                map.remove(key_of(key));
            }
            map.insert(key_of("enabled"), serde_yaml::Value::Bool(b));
        }
    }
    for (canonical, spellings) in FLUX_CHANNEL_ALIAS_GROUPS {
        let present: Vec<&str> = spellings
            .iter()
            .copied()
            .filter(|name| map.contains_key(key_of(name)))
            .collect();
        if present.len() <= 1 {
            continue;
        }
        let explicit_present: Vec<&str> = present
            .iter()
            .copied()
            .filter(|name| explicit.contains(*name))
            .collect();
        // audit33 M6: a placeholder spelling (server: "")
        // is absent, not a conflicting value -- explicit
        // server: "" beside connect-host: b reads b, and
        // a merged spelling beats an explicit placeholder.
        let is_placeholder = |name: &str| map.get(key_of(name)).is_some_and(flux_is_placeholder);
        let explicit_data: Vec<&str> = explicit_present
            .iter()
            .copied()
            .filter(|name| !is_placeholder(name))
            .collect();
        let chosen_name: &str = if !explicit_data.is_empty() {
            let first = map.get(key_of(explicit_data[0])).cloned();
            if explicit_data[1..]
                .iter()
                .any(|name| map.get(key_of(name)).cloned() != first)
            {
                return Err(format!(
                    "Flux channel sets conflicting values for {canonical} aliases {present:?}; keep one"
                ));
            }
            explicit_data[0]
        } else if let Some(name) = merged_order
            .iter()
            .find(|name| present.contains(&name.as_str()) && !explicit.contains(name.as_str()))
        {
            // Earliest merged spelling wins (sequence merge
            // is first-wins per field, not per spelling).
            spellings
                .iter()
                .copied()
                .find(|s| *s == name.as_str())
                .unwrap_or(present[0])
        } else if !explicit_present.is_empty() {
            explicit_present[0]
        } else {
            let data: Vec<&str> = present
                .iter()
                .copied()
                .filter(|name| !is_placeholder(name))
                .collect();
            if data.is_empty() {
                present[0]
            } else {
                let first = map.get(key_of(data[0])).cloned();
                if data[1..]
                    .iter()
                    .any(|name| map.get(key_of(name)).cloned() != first)
                {
                    return Err(format!(
                        "Flux channel sets conflicting values for {canonical} aliases {present:?}; keep one"
                    ));
                }
                data[0]
            }
        };
        let chosen = map
            .get(key_of(chosen_name))
            .cloned()
            .unwrap_or(serde_yaml::Value::Null);
        for name in &present {
            map.remove(key_of(name));
        }
        map.insert(key_of(canonical), chosen);
    }
    Ok(())
}

/// audit33 M6: effective disabled state after merge
/// expansion, for the disabled short-circuit. An explicit
/// recognised state decides (conflict = not disabled, it
/// fails loud); an explicit placeholder state is the
/// default true and an explicit unrecognised state must
/// reach the typed layer loud -- neither short-circuits
/// on a merged disabled. Otherwise the post-merge state
/// decides, so a merged-disabled channel carrying an
/// explicit alias conflict (server: + connect-host:)
/// collapses to disabled instead of rejecting the whole
/// config in coalesce before the channel layer can
/// short-circuit it.
pub(crate) fn flux_effective_disabled(
    map: &serde_yaml::Mapping,
    explicit: &HashSet<String>,
) -> bool {
    let key_of = |name: &str| serde_yaml::Value::String(name.to_string());
    let mut state: Option<bool> = None;
    let mut conflict = false;
    for (keys, invert) in [(FLUX_ENABLED_KEYS, false), (FLUX_DISABLED_KEYS, true)] {
        for key in keys {
            if !explicit.contains(*key) {
                continue;
            }
            if let Some(v) = map.get(key_of(key)) {
                match flux_bool_spelling(v) {
                    Some(b) => {
                        let b = b ^ invert;
                        conflict |= state.is_some_and(|s| s != b);
                        state = Some(b);
                    }
                    // Placeholder (= default true) or
                    // unrecognised explicit state: never
                    // short-circuit on merged disabled.
                    None => return false,
                }
            }
        }
    }
    if conflict {
        return false;
    }
    if let Some(b) = state {
        return !b;
    }
    let (merged_state, merged_conflict) = flux_explicit_state(map);
    merged_state == Some(false) && !merged_conflict
}

/// audit32 M7 + audit33 M6/L4: own YAML merge expansion
/// (replacing serde_yaml apply_merge), shared by the
/// budgeted config entry and the wire channel
/// deserializer so both entries share one口径:
/// - an explicitly disabled mapping drops its merge value
///   unvalidated;
/// - nested merges inside the merge source expand first;
/// - a tagged merge source / sequence element
///   (`<<: !tag {...}`) unwraps instead of bailing;
/// - inside a `channels:` list item, alias spellings
///   coalesce explicit-over-merged, sequence merges
///   first-wins per field, and a merged-disabled item
///   skips coalesce entirely (disabled garbage must not
///   reject the whole config).
///
/// Explicit keys win, scalar merge values fail loud.
/// Quoted "<<" is indistinguishable at the Value layer
/// and expands too (unchanged).
pub(crate) fn expand_yaml_merge_value(
    value: &mut serde_yaml::Value,
    in_channels: bool,
) -> std::result::Result<(), String> {
    fn unwrap_tagged(value: serde_yaml::Value) -> serde_yaml::Value {
        match value {
            serde_yaml::Value::Tagged(tagged) => unwrap_tagged(tagged.value),
            other => other,
        }
    }
    match value {
        serde_yaml::Value::Mapping(map) => {
            let merge_key = serde_yaml::Value::String("<<".to_string());
            if let Some(merged) = map.remove(&merge_key) {
                let (state, conflict) = flux_explicit_state(map);
                if state == Some(false) && !conflict {
                    // Explicitly disabled: garbage in the
                    // merge value must not reject the config.
                } else {
                    let explicit: HashSet<String> = map
                        .keys()
                        .filter_map(|k| k.as_str().map(str::to_string))
                        .collect();
                    let mut merged = merged;
                    expand_yaml_merge_value(&mut merged, false)?;
                    let mut merged_order: Vec<String> = Vec::new();
                    let fill = |map: &mut serde_yaml::Mapping,
                                merge: serde_yaml::Mapping,
                                merged_order: &mut Vec<String>| {
                        for (k, v) in merge {
                            if !map.contains_key(&k) {
                                if let Some(name) = k.as_str() {
                                    merged_order.push(name.to_string());
                                }
                                map.insert(k, v);
                            }
                        }
                    };
                    match unwrap_tagged(merged) {
                        serde_yaml::Value::Mapping(merge) => fill(map, merge, &mut merged_order),
                        serde_yaml::Value::Sequence(sequence) => {
                            for entry in sequence {
                                match unwrap_tagged(entry) {
                                    serde_yaml::Value::Mapping(merge) => {
                                        fill(map, merge, &mut merged_order)
                                    }
                                    _ => {
                                        return Err(
                                            "YAML merge key: sequence element must be a mapping"
                                                .to_string(),
                                        );
                                    }
                                }
                            }
                        }
                        _ => {
                            return Err(
                                "YAML merge key: value must be a mapping or sequence of mappings"
                                    .to_string(),
                            );
                        }
                    }
                    if in_channels && !flux_effective_disabled(map, &explicit) {
                        coalesce_flux_channel_aliases(map, &explicit, &merged_order)
                            .map_err(|e| format!("YAML merge key: {e}"))?;
                    }
                }
            }
            for (key, child) in map.iter_mut() {
                if key.as_str() == Some("channels")
                    && let serde_yaml::Value::Sequence(items) = child
                {
                    for item in items {
                        expand_yaml_merge_value(item, true)?;
                    }
                    continue;
                }
                expand_yaml_merge_value(child, false)?;
            }
            Ok(())
        }
        serde_yaml::Value::Sequence(items) => {
            for item in items {
                expand_yaml_merge_value(item, in_channels)?;
            }
            Ok(())
        }
        serde_yaml::Value::Tagged(tagged) => {
            expand_yaml_merge_value(&mut tagged.value, in_channels)
        }
        _ => Ok(()),
    }
}

pub fn deserialize_flux_wire_channels<'de, D>(
    d: D,
) -> std::result::Result<Option<Vec<FluxChannelWireConfig>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    // audit30 L30-6-3: YAML Value intermediate, not JSON:
    // a disabled channel carrying YAML-only values (.inf,
    // non-string keys) used to fail the JSON Value parse
    // before the disabled check could short-circuit it.
    let raw = Option::<Vec<serde_yaml::Value>>::deserialize(d)?;
    let Some(items) = raw else { return Ok(None) };
    // audit31 M31-C5/a4-L3: one bool-spelling table for the
    // disabled short-circuit and the typed layer. Empty
    // string / null / empty container is a placeholder
    // (= default true), never "disabled"; the old table
    // read enabled:"" as disabled while parse_bool_value
    // read it as the default.
    fn bool_spelling(v: &serde_yaml::Value) -> Option<bool> {
        flux_bool_spelling(v)
    }
    fn is_placeholder(v: &serde_yaml::Value) -> bool {
        flux_is_placeholder(v)
    }
    fn explicit_state(map: &serde_yaml::Mapping) -> (Option<bool>, bool) {
        flux_explicit_state(map)
    }
    const ENABLED_KEYS: &[&str] = FLUX_ENABLED_KEYS;
    const DISABLED_KEYS: &[&str] = FLUX_DISABLED_KEYS;
    let mut out = Vec::with_capacity(items.len());
    for mut item in items {
        // Explicitly disabled short-circuits before merge
        // expansion, so garbage in the merge value or any
        // other field cannot reject the whole config.
        if let Some(map) = item.as_mapping() {
            let (state, conflict) = explicit_state(map);
            if state == Some(false) && !conflict {
                out.push(FluxChannelWireConfig {
                    enabled: false,
                    ..Default::default()
                });
                continue;
            }
        }
        // audit31 M31-C5/a6-L1: YAML merge keys are expanded
        // at the Value layer (enabled channel via
        // `<<: *anchor` works; a merged enabled:false still
        // short-circuits below).
        // audit32 M7 + audit33 M6: own expansion with
        // merged_order (sequence merge first-wins per
        // field, like the budgeted entry -- serde_yaml
        // apply_merge filled both spellings and coalesce
        // with no order then conflicted), explicit-over-
        // merged alias coalesce, and merged-disabled
        // skipping coalesce so alias garbage in a
        // disabled channel cannot reject the whole file.
        // A channel with no merge key still coalesces its
        // explicit spellings (agreeing dedup, conflicting
        // loud at selection time).
        let has_merge = item
            .as_mapping()
            .is_some_and(|map| map.contains_key(serde_yaml::Value::String("<<".to_string())));
        expand_yaml_merge_value(&mut item, true).map_err(serde::de::Error::custom)?;
        if !has_merge && let Some(map) = item.as_mapping_mut() {
            let explicit_keys: HashSet<String> = map
                .keys()
                .filter_map(|k| k.as_str().map(str::to_string))
                .collect();
            if !flux_effective_disabled(map, &explicit_keys) {
                coalesce_flux_channel_aliases(map, &explicit_keys, &[])
                    .map_err(serde::de::Error::custom)?;
            }
        }
        if let Some(map) = item.as_mapping_mut() {
            let (state, conflict) = explicit_state(map);
            if conflict {
                return Err(serde::de::Error::custom(
                    "Flux channel sets conflicting enabled/disabled values",
                ));
            }
            // Normalise every enabled spelling to the
            // canonical key (Enabled:true no longer hits
            // deny_unknown_fields; disabled:true reads as
            // enabled:false). Unrecognised spellings are
            // left in place so the typed layer fails loud.
            let mut recognised = state.is_some();
            for key in ENABLED_KEYS.iter().chain(DISABLED_KEYS) {
                let k = serde_yaml::Value::String((*key).to_string());
                if let Some(v) = map.get(&k)
                    && (bool_spelling(v).is_some() || is_placeholder(v))
                {
                    map.remove(&k);
                } else if map.contains_key(&k) {
                    recognised = false;
                }
            }
            if recognised && let Some(b) = state {
                map.insert(
                    serde_yaml::Value::String("enabled".to_string()),
                    serde_yaml::Value::Bool(b),
                );
            }
            if state == Some(false) && recognised {
                out.push(FluxChannelWireConfig {
                    enabled: false,
                    ..Default::default()
                });
                continue;
            }
        }
        out.push(FluxChannelWireConfig::deserialize(item).map_err(serde::de::Error::custom)?);
    }
    Ok(Some(out))
}

impl std::fmt::Debug for FluxChannelWireConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("FluxChannelWireConfig")
            .finish_non_exhaustive()
    }
}

fn default_true() -> bool {
    true
}

fn default_auto() -> String {
    "auto".to_string()
}

fn default_slash() -> String {
    "/".to_string()
}

fn default_weight() -> u8 {
    100
}

impl FluxChannelWireConfig {
    /// audit23 M5: a channel element carrying no data at all
    /// (`channels: [{}]`) is an explicit placeholder, not a
    /// request to synthesize a default channel.
    pub fn is_placeholder(&self) -> bool {
        self.id.trim().is_empty()
            && self.enabled
            && self.server.trim().is_empty()
            && self
                .ports
                .to_spec_string()
                .split(',')
                .all(|p| matches!(p.trim(), "" | "0"))
            && matches!(
                self.ip_version.trim().to_ascii_lowercase().as_str(),
                "" | "auto" | "dual" | "both" | "dual-stack" | "dual_stack"
            )
            && self.resolved_v4.is_empty()
            && self.resolved_v6.is_empty()
            && matches!(
                self.transport
                    .as_deref()
                    .map(|v| v.trim().to_ascii_lowercase())
                    .as_deref(),
                None | Some("" | "tcp" | "raw")
            )
            && matches!(self.http_mode, None | Some(FluxHttpMode::Ws))
            && self.http_host.is_none()
            && matches!(self.http_path.trim(), "" | "/")
            && self.http_headers.is_empty()
            && matches!(self.security, None | Some(FluxSecurityMode::Tls))
            && self.sni.is_none()
            && self.alpn.iter().all(|v| v.trim().is_empty())
            && self.fingerprint.is_none()
            && self.insecure != Some(true)
            && self.public_key.is_none()
            && self.tls_binding
            && self.role == FluxChannelRole::default()
            && self.weight == default_weight()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn into_client_channel(
        self,
        index: usize,
        default_host: &str,
        default_port: u16,
        default_sni: Option<&str>,
        default_fingerprint: Option<UtlsFingerprint>,
        default_insecure: bool,
        remaining_port_budget: usize,
    ) -> Result<Option<FluxChannelClientConfig>> {
        // audit28 M13: disabled channel short-circuits before
        // placeholder checks.
        if !self.enabled {
            return Ok(None);
        }
        // audit27: mixed empty+real alpn is loud too.
        ensure!(
            self.alpn.iter().all(|v| !v.trim().is_empty()),
            "Flux channel {} sets explicit empty alpn placeholder; remove alpn or list a protocol",
            if self.id.trim().is_empty() {
                format!("ch-{}", index + 1)
            } else {
                self.id.trim().to_string()
            }
        );
        let id = if self.id.trim().is_empty() {
            format!("ch-{}", index + 1)
        } else {
            self.id.trim().to_string()
        };
        let server_host = if self.server.trim().is_empty() {
            default_host.trim().to_string()
        } else {
            self.server.trim().to_string()
        };
        ensure!(
            !server_host.is_empty(),
            "Flux channel {id} server host is empty"
        );
        let port_spec = self.ports.to_spec_string();
        let ports = if port_spec.is_empty() || port_spec == "0" {
            ensure!(default_port > 0, "Flux channel {id} port is missing");
            ensure!(
                remaining_port_budget >= 1,
                "Flux expanded ports exceed limit of {MAX_FLUX_EXPANDED_PORTS}"
            );
            vec![default_port]
        } else {
            parse_port_spec(&port_spec, remaining_port_budget)?
        };
        let (transport, inferred_http_mode) = parse_transport_and_mode(self.transport.as_deref())?;
        let http_mode = self.http_mode.or(inferred_http_mode).unwrap_or_default();
        let security = self.security.unwrap_or_else(|| {
            if self
                .public_key
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
            {
                FluxSecurityMode::Obfs
            } else {
                FluxSecurityMode::Tls
            }
        });
        let role = self.role.normalized_for_transport(transport);
        let ip_version = normalize_ip_version(&self.ip_version)?;
        let sni = self
            .sni
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .or_else(|| default_sni.map(str::trim).filter(|v| !v.is_empty()))
            .unwrap_or(&server_host)
            .to_string();
        let (public_key, tls_binding) = match security {
            FluxSecurityMode::Obfs => {
                let key = self
                    .public_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .with_context(|| format!("Flux channel {id} obfs requires public_key"))?;
                let _ = validate_flux_public_key(key)
                    .with_context(|| format!("Flux channel {id} has invalid public_key"))?;
                (Some(key.to_string()), false)
            }
            FluxSecurityMode::Tls => {
                // TLS transport may still carry a server public_key:
                // the SessionHello credential mask then uses the
                // X25519 shared secret instead of the TLS exporter.
                // This is required for CDN -> origin_plain
                // deployments, where the origin leg has no TLS and
                // tls_binding must be off; without a DH secret the
                // mask key would be derivable from the plaintext
                // hello alone and the credential hash recoverable
                // by any observer of the origin leg.
                let key = self
                    .public_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(str::to_string);
                if let Some(key) = key.as_deref() {
                    let _ = validate_flux_public_key(key)
                        .with_context(|| format!("Flux channel {id} has invalid public_key"))?;
                }
                ensure!(
                    self.tls_binding || key.is_some(),
                    "Flux channel {id} disables tls_binding without a public_key;                      the credential mask would have no secret (set public_key for                      CDN origin_plain, or re-enable tls_binding)"
                );
                (key, self.tls_binding)
            }
        };
        ensure!(
            (1..=100).contains(&self.weight),
            "Flux channel {id} weight must be between 1 and 100"
        );
        Ok(Some(FluxChannelClientConfig {
            id,
            server_host,
            ports,
            ip_version,
            resolved_v4: self.resolved_v4,
            resolved_v6: self.resolved_v6,
            transport,
            http_mode,
            http_host: self.http_host.filter(|h| !h.trim().is_empty()),
            http_path: if self.http_path.trim().is_empty() {
                "/".to_string()
            } else if self.http_path.starts_with('/') {
                self.http_path
            } else {
                format!("/{}", self.http_path)
            },
            http_headers: self.http_headers,
            security,
            sni,
            alpn: self
                .alpn
                .iter()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .collect(),
            fingerprint: self.fingerprint.or(default_fingerprint),
            insecure: self.insecure.unwrap_or(default_insecure),
            ca_cert_paths: Vec::new(),
            ca_certificates: Vec::new(),
            pinned_cert_sha256: Vec::new(),
            public_key,
            tls_binding,
            role,
            weight: self.weight,
        }))
    }
}

pub fn parse_transport_and_mode(
    raw: Option<&str>,
) -> Result<(FluxTransportKind, Option<FluxHttpMode>)> {
    let normalized = raw
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase()
        .replace(['-', '_'], "");
    match normalized.as_str() {
        "" | "tcp" | "raw" => Ok((FluxTransportKind::Tcp, None)),
        "udp" | "quic" | "h3" => Ok((FluxTransportKind::Udp, None)),
        "http" | "ws" | "websocket" => Ok((FluxTransportKind::Http, Some(FluxHttpMode::Ws))),
        "httpupgrade" | "upgrade" => Ok((FluxTransportKind::Http, Some(FluxHttpMode::HttpUpgrade))),
        "h2" | "http2" => Ok((FluxTransportKind::Http, Some(FluxHttpMode::H2))),
        other => bail!("unsupported Flux channel transport {other}"),
    }
}

pub fn normalize_ip_version(raw: &str) -> Result<String> {
    let v = raw.trim().to_ascii_lowercase().replace(['-', '_'], "");
    match v.as_str() {
        "" | "auto" | "dual" | "both" | "dualstack" => Ok("auto".to_string()),
        "ipv4" | "v4" | "4" => Ok("ipv4".to_string()),
        "ipv6" | "v6" | "6" => Ok("ipv6".to_string()),
        other => bail!("unsupported Flux channel ip_version {other}"),
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct FluxChannelClientConfig {
    pub id: String,
    pub server_host: String,
    pub ports: Vec<u16>,
    pub ip_version: String,
    pub resolved_v4: Vec<Ipv4Addr>,
    pub resolved_v6: Vec<Ipv6Addr>,
    pub transport: FluxTransportKind,
    pub http_mode: FluxHttpMode,
    pub http_host: Option<String>,
    pub http_path: String,
    pub http_headers: BTreeMap<String, String>,
    pub security: FluxSecurityMode,
    pub sni: String,
    pub alpn: Vec<String>,
    pub fingerprint: Option<UtlsFingerprint>,
    pub insecure: bool,
    pub ca_cert_paths: Vec<PathBuf>,
    pub ca_certificates: Vec<String>,
    pub pinned_cert_sha256: Vec<String>,
    pub public_key: Option<String>,
    pub tls_binding: bool,
    pub role: FluxChannelRole,
    pub weight: u8,
}
impl std::fmt::Debug for FluxChannelClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("FluxChannelClientConfig")
            .finish_non_exhaustive()
    }
}

impl FluxChannelClientConfig {
    pub fn to_vless_transport(&self) -> VlessTransportConfig {
        let headers = self
            .http_headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        match self.transport {
            FluxTransportKind::Tcp | FluxTransportKind::Udp => VlessTransportConfig::tcp(),
            FluxTransportKind::Http => match self.http_mode {
                FluxHttpMode::Ws => VlessTransportConfig::websocket(
                    Some(self.http_path.clone()),
                    self.http_host.clone(),
                    headers,
                ),
                FluxHttpMode::HttpUpgrade => VlessTransportConfig::http_upgrade(
                    Some(self.http_path.clone()),
                    self.http_host.clone(),
                    headers,
                ),
                FluxHttpMode::H2 => VlessTransportConfig::http2(
                    Some(self.http_path.clone()),
                    self.http_host.clone(),
                    headers,
                ),
            },
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct FluxClientConfig {
    pub listen: SocketAddr,
    pub server_host: String,
    pub server_port: u16,
    pub key: String,
    pub udp: bool,
    pub options: FluxOptions,
    pub channels: Vec<FluxChannelClientConfig>,
}
impl std::fmt::Debug for FluxClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("FluxClientConfig").finish_non_exhaustive()
    }
}

impl FluxClientConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.key.trim().is_empty(), "Flux key is empty");
        ensure!(self.server_port != 0, "Flux server_port must not be 0");
        self.options.validate()?;
        ensure!(
            !self.channels.is_empty(),
            "Flux client requires at least one enabled channel"
        );
        let mut total_ports = 0usize;
        let mut channel_ids = HashSet::new();
        for channel in &self.channels {
            ensure!(
                !channel.id.trim().is_empty() && channel.id.len() <= u8::MAX as usize,
                "Flux channel id must be 1..=255 bytes"
            );
            ensure!(
                channel_ids.insert(channel.id.clone()),
                "duplicate Flux channel id {}",
                channel.id
            );
            ensure!(
                channel.ports.iter().all(|port| *port != 0),
                "Flux channel {} has port 0",
                channel.id
            );
            normalize_ip_version(&channel.ip_version)?;
            ensure!(
                (1..=100).contains(&channel.weight),
                "Flux channel {} weight must be 1..=100",
                channel.id
            );
            channel.to_vless_transport().validate()?;
            for alpn in &channel.alpn {
                ensure!(
                    !alpn.is_empty()
                        && alpn.len() <= 255
                        && alpn.bytes().all(|b| (0x21..0x7f).contains(&b)),
                    "Flux channel {} has invalid ALPN",
                    channel.id
                );
            }
            ensure!(
                !channel.server_host.trim().is_empty(),
                "Flux channel {} server_host is empty",
                channel.id
            );
            ensure!(
                !channel.ports.is_empty(),
                "Flux channel {} has no ports",
                channel.id
            );
            total_ports += channel.ports.len();
            ensure!(
                total_ports <= MAX_FLUX_EXPANDED_PORTS,
                "Flux expanded ports exceed limit of {MAX_FLUX_EXPANDED_PORTS}"
            );
            match channel.security {
                FluxSecurityMode::Tls => {
                    ensure!(
                        valid_flux_sni(&channel.sni),
                        "Flux channel {} TLS requires a valid sni",
                        channel.id
                    );
                    // Same invariant as the wire path (M-08):
                    // without TLS binding the credential mask
                    // needs the DH secret from public_key.
                    let public_key = channel
                        .public_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|v| !v.is_empty());
                    if let Some(key) = public_key {
                        validate_flux_public_key(key)?;
                    }
                    ensure!(
                        channel.tls_binding || public_key.is_some(),
                        "Flux channel {} disables tls_binding without a public_key; \
                         the credential mask would have no secret",
                        channel.id
                    );
                }
                FluxSecurityMode::Obfs => {
                    let key = channel
                        .public_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .with_context(|| {
                            format!("Flux channel {} obfs requires public_key", channel.id)
                        })?;
                    validate_flux_public_key(key)?;
                }
            }
        }
        Ok(())
    }

    pub fn all_static_ips(&self) -> Vec<IpAddr> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        if let Ok(ip) = parse_host_ip(&self.server_host)
            && seen.insert(ip)
        {
            out.push(ip);
        }
        for channel in &self.channels {
            if let Ok(ip) = channel
                .server_host
                .trim_matches(['[', ']'])
                .parse::<IpAddr>()
                && seen.insert(ip)
            {
                out.push(ip);
            }
            for v4 in &channel.resolved_v4 {
                let ip = IpAddr::V4(*v4);
                if seen.insert(ip) {
                    out.push(ip);
                }
            }
            for v6 in &channel.resolved_v6 {
                let ip = IpAddr::V6(*v6);
                if seen.insert(ip) {
                    out.push(ip);
                }
            }
        }
        out
    }
}

#[derive(Clone)]
pub struct FluxChannelServerConfig {
    pub id: String,
    pub listen_ip: IpAddr,
    pub ports: Vec<u16>,
    pub transport: FluxTransportKind,
    pub http_mode: FluxHttpMode,
    pub http_host: Option<String>,
    pub http_path: String,
    pub http_headers: BTreeMap<String, String>,
    pub security: FluxSecurityMode,
    pub cert_mode: FluxCertMode,
    pub tls_material: Option<ServerTlsMaterial>,
    pub private_key: Option<String>,
}
impl std::fmt::Debug for FluxChannelServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("FluxChannelServerConfig")
            .finish_non_exhaustive()
    }
}

impl FluxChannelServerConfig {
    pub fn to_vless_transport(&self) -> VlessTransportConfig {
        let headers = self
            .http_headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        match self.transport {
            FluxTransportKind::Tcp | FluxTransportKind::Udp => VlessTransportConfig::tcp(),
            FluxTransportKind::Http => match self.http_mode {
                FluxHttpMode::Ws => VlessTransportConfig::websocket(
                    Some(self.http_path.clone()),
                    self.http_host.clone(),
                    headers,
                ),
                FluxHttpMode::HttpUpgrade => VlessTransportConfig::http_upgrade(
                    Some(self.http_path.clone()),
                    self.http_host.clone(),
                    headers,
                ),
                FluxHttpMode::H2 => VlessTransportConfig::http2(
                    Some(self.http_path.clone()),
                    self.http_host.clone(),
                    headers,
                ),
            },
        }
    }
}

#[derive(Clone)]
pub struct FluxServerConfig {
    pub key: String,
    /// Standalone servers block private/reserved destinations
    /// (SSRF guard) unless this is set. Ignored when an embedder
    /// installs its own router on the core (NodeRS path).
    pub allow_private_destinations: bool,
    pub users: Vec<String>,
    pub udp: bool,
    pub listeners: Vec<FluxChannelServerConfig>,
}
impl std::fmt::Debug for FluxServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("FluxServerConfig").finish_non_exhaustive()
    }
}

impl FluxServerConfig {
    pub fn validate(&self) -> Result<()> {
        // No key/users requirement here: in core mode the
        // ProxyCore user table is the credential source and the
        // config key/users may legitimately be empty. Auth is
        // enforced at handshake against whichever source is set.
        ensure!(
            !self.listeners.is_empty(),
            "Flux server requires at least one channel listener"
        );
        let mut total_ports = 0usize;
        let mut bound: HashSet<(IpAddr, u16, bool)> = HashSet::new();
        let mut listener_ids = HashSet::new();
        for listener in &self.listeners {
            ensure!(
                !listener.id.trim().is_empty() && listener.id.len() <= u8::MAX as usize,
                "Flux listener id must be 1..=255 bytes"
            );
            ensure!(
                listener_ids.insert(listener.id.clone()),
                "duplicate Flux listener id {}",
                listener.id
            );
            // Port 0 = ephemeral bind (tests/embedding); the
            // bound port is reported back, so it is not an error.
            listener.to_vless_transport().validate()?;
            ensure!(
                !listener.ports.is_empty(),
                "Flux server listener {} has no ports",
                listener.id
            );
            total_ports += listener.ports.len();
            ensure!(
                total_ports <= MAX_FLUX_EXPANDED_PORTS,
                "Flux server expanded ports exceed limit of {MAX_FLUX_EXPANDED_PORTS}"
            );
            let is_udp = matches!(listener.transport, FluxTransportKind::Udp);
            for port in &listener.ports {
                // A wildcard conflicts only with a same-family
                // listener on the same port/protocol. Cross-family
                // combinations ([::] + 0.0.0.0, [::] + a specific
                // v4, 0.0.0.0 + a specific v6) are the supported
                // dual-stack shape: the server binds the v6
                // socket v6-only whenever an explicit v4 listener
                // shares the port (audit9 M-01).
                for (bound_ip, bound_port, bound_udp) in &bound {
                    if *bound_port == *port
                        && *bound_udp == is_udp
                        && bound_ip.is_ipv4() == listener.listen_ip.is_ipv4()
                    {
                        ensure!(
                            !(bound_ip.is_unspecified() || listener.listen_ip.is_unspecified()),
                            "conflicting Flux wildcard/specific listeners on port {port}"
                        );
                    }
                }
                ensure!(
                    bound.insert((listener.listen_ip, *port, is_udp)),
                    "conflicting Flux server listener on {}:{}/{}",
                    listener.listen_ip,
                    port,
                    if is_udp { "udp" } else { "tcp" }
                );
            }
            match listener.security {
                FluxSecurityMode::Tls => match listener.cert_mode {
                    FluxCertMode::OriginPlain => {
                        ensure!(
                            !is_udp,
                            "Flux UDP listener {} cannot use origin_plain without TLS",
                            listener.id
                        );
                        // The origin leg is plaintext and has no TLS
                        // exporter to mask the credential with, so a
                        // server X25519 key is mandatory: clients set
                        // the matching public_key (security stays
                        // tls, tls_binding off) and the mask uses
                        // the DH shared secret. Without it the
                        // credential hash is recoverable from the
                        // plaintext hello by any observer.
                        let key = listener
                            .private_key
                            .as_deref()
                            .map(str::trim)
                            .filter(|v| !v.is_empty())
                            .with_context(|| {
                                format!(
                                    "Flux listener {} origin_plain requires private_key                                      (clients set the matching public_key)",
                                    listener.id
                                )
                            })?;
                        parse_flux_x25519_key(key)?;
                    }
                    FluxCertMode::Inherit | FluxCertMode::File => {
                        let material = listener.tls_material.as_ref().with_context(|| {
                            format!(
                                "Flux listener {} missing TLS certificate material",
                                listener.id
                            )
                        })?;
                        material.ensure_supported()?;
                    }
                },
                FluxSecurityMode::Obfs => {
                    let key = listener
                        .private_key
                        .as_deref()
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .with_context(|| {
                            format!("Flux listener {} obfs requires private_key", listener.id)
                        })?;
                    parse_flux_x25519_key(key)?;
                }
            }
        }
        Ok(())
    }
}

/// SNI shape check (audit9 L-19): a hostname of
/// alphanumeric/hyphen/underscore labels separated by single
/// dots. Rejects paths, authorities, empty labels and
/// leading/trailing dots or hyphens that the old
/// control/whitespace-only check let through to fail (or
/// worse, be interpreted) inside the TLS stack. IP literals
/// pass the shape check; whether an IP SNI is useful is the
/// operator's call.
fn valid_flux_sni(sni: &str) -> bool {
    !sni.is_empty()
        && sni.len() <= 253
        && sni.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
        })
}

/// Parse a host that is an IP literal, with at most one pair of
/// brackets. `trim_matches` stripped any number of brackets, so
/// `[[1.2.3.4]]` silently became an IP.
fn parse_host_ip(host: &str) -> Result<IpAddr, std::net::AddrParseError> {
    let host = host.trim();
    let inner = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    inner.parse()
}
