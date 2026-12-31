use crate::config_compat::mihomo::MihomoConfig;
use crate::config_compat::singbox::SingBoxConfig;
use crate::config_compat::xray::XrayConfig;
use crate::naive::default_naive_quic_congestion_control;
use crate::padding::PaddingScheme;
use crate::utls::{UtlsFingerprint, deserialize_optional_fingerprint};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub enum FileConfig {
    Client { client: ClientFileConfig },
    Server { server: ServerFileConfig },
    Aerion(AerionFileConfig),
    Mihomo(MihomoConfig),
    Xray(XrayConfig),
    SingBox(SingBoxConfig),
}

// Manual Debug impls below redact every credential: these structs
// carry passwords, private keys and REALITY/ECH key material, and a
// stray `{:?}` in a log line must never print them.
impl std::fmt::Debug for FileConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let variant = match self {
            FileConfig::Client { .. } => "Client",
            FileConfig::Server { .. } => "Server",
            FileConfig::Aerion(_) => "Aerion",
            FileConfig::Mihomo(_) => "Mihomo",
            FileConfig::Xray(_) => "Xray",
            FileConfig::SingBox(_) => "SingBox",
        };
        write!(f, "FileConfig::{variant}(..)")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlFileConfig {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    client: Option<ClientFileConfig>,
    #[serde(default)]
    server: Option<ServerFileConfig>,
    #[serde(default)]
    clients: Vec<ClientFileConfig>,
    #[serde(default)]
    servers: Vec<ServerFileConfig>,
}
impl std::fmt::Debug for TomlFileConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TomlFileConfig").finish_non_exhaustive()
    }
}

pub struct AerionFileConfig {
    pub clients: Vec<ClientFileConfig>,
    pub servers: Vec<ServerFileConfig>,
}

impl std::fmt::Debug for AerionFileConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AerionFileConfig")
            .field("clients", &self.clients.len())
            .field("servers", &self.servers.len())
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFileConfig {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    pub listen: SocketAddr,
    pub server: String,
    #[serde(default = "default_mieru_username")]
    pub username: String,
    #[serde(default, alias = "uuid", alias = "id", alias = "user-id")]
    pub user_id: Option<String>,
    pub password: String,
    pub sni: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(
        default,
        alias = "certificate-fingerprint",
        alias = "certificateFingerprint",
        alias = "fingerprint"
    )]
    pub certificate_fingerprint: Option<String>,
    #[serde(
        default,
        alias = "ca-cert",
        alias = "ca_cert",
        alias = "ca-cert-path",
        alias = "ca_cert_path",
        alias = "certificate_path"
    )]
    pub ca_cert_paths: Vec<PathBuf>,
    #[serde(
        default,
        alias = "ca-cert-pem",
        alias = "ca_cert_pem",
        alias = "ca-certificates",
        alias = "ca_certificates",
        alias = "certificate"
    )]
    pub ca_certificates: Vec<String>,
    #[serde(
        default,
        alias = "disable-system-root",
        alias = "disable_system_root",
        alias = "disable-system-roots",
        alias = "disableSystemRoot"
    )]
    pub disable_system_roots: bool,
    #[serde(
        default,
        alias = "pinned-peer-cert-sha256",
        alias = "pinned_peer_cert_sha256",
        alias = "pinnedPeerCertSha256",
        alias = "certificate-sha256",
        alias = "certificateSha256"
    )]
    pub pinned_cert_sha256: Vec<String>,
    #[serde(default)]
    pub tls: Option<bool>,
    #[serde(default, alias = "cipher")]
    pub security: Option<String>,
    #[serde(default)]
    pub flow: String,
    #[serde(default, alias = "packet-encoding", alias = "packetEncoding")]
    pub packet_encoding: String,
    #[serde(default)]
    pub mux: bool,
    /// AnyTLS native multiplexing (panel `multiplex` switch):
    /// pack concurrent sessions onto shared TLS connections.
    #[serde(default)]
    pub multiplex: bool,
    #[serde(default, alias = "multiplex-max-connections")]
    pub multiplex_max_connections: u32,
    #[serde(default, alias = "multiplex-max-streams")]
    pub multiplex_max_streams: u32,
    #[serde(
        default,
        alias = "client-fingerprint",
        alias = "clientFingerprint",
        deserialize_with = "deserialize_optional_fingerprint"
    )]
    pub client_fingerprint: Option<UtlsFingerprint>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(
        default,
        alias = "public-key",
        alias = "publicKey",
        alias = "reality-public-key",
        alias = "realityPublicKey"
    )]
    pub reality_public_key: Option<String>,
    #[serde(
        default,
        alias = "short-id",
        alias = "shortId",
        alias = "reality-short-id",
        alias = "realityShortId"
    )]
    pub reality_short_id: Option<String>,
    /// Xray TCP HTTP header camouflage object (see server field).
    #[serde(
        default,
        alias = "http-header",
        alias = "httpHeader",
        alias = "tcp-http-header",
        alias = "tcpHttpHeader"
    )]
    pub http_header: Option<serde_json::Value>,
    #[serde(default)]
    pub obfs: Option<String>,
    #[serde(default, alias = "obfs-password", alias = "obfsPassword")]
    pub obfs_password: Option<String>,
    #[serde(
        default,
        alias = "upload",
        alias = "upload-bandwidth",
        alias = "uploadBandwidth",
        alias = "up-mbps",
        alias = "up_mbps",
        alias = "up"
    )]
    pub upload_bandwidth: Option<u64>,
    #[serde(default, alias = "down", alias = "download", alias = "down-mbps")]
    pub download_bandwidth: Option<u64>,
    #[serde(default = "default_udp")]
    pub udp: bool,
    #[serde(default, alias = "udp-over-tcp", alias = "udpOverTcp", alias = "uot")]
    pub udp_over_tcp: bool,
    #[serde(default = "default_hy2_congestion_control")]
    pub congestion_control: String,
    #[serde(
        default = "default_naive_quic_congestion_control",
        alias = "quic-congestion-control",
        alias = "quicCongestionControl"
    )]
    pub quic_congestion_control: String,
    #[serde(
        default = "default_tuic_udp_relay_mode",
        alias = "udp-relay-mode",
        alias = "udpRelayMode"
    )]
    pub udp_relay_mode: String,
    #[serde(default, alias = "alpn")]
    pub alpn_protocols: Vec<String>,
    #[serde(default = "PaddingScheme::default_lines")]
    pub padding_scheme: Vec<String>,
    #[serde(default = "default_heartbeat_interval_secs")]
    pub heartbeat_interval_secs: u64,
    #[serde(default)]
    pub mtu: usize,
    #[serde(default = "default_mieru_transport")]
    pub transport: String,
    #[serde(default, alias = "traffic-pattern", alias = "trafficPattern")]
    pub traffic_pattern: Option<String>,
    #[serde(default, alias = "nonce-pattern", alias = "noncePattern")]
    pub nonce_pattern: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerFileConfig {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    pub listen: SocketAddr,
    #[serde(default = "default_mieru_username")]
    pub username: String,
    #[serde(default, alias = "uuid", alias = "id", alias = "user-id")]
    pub user_id: Option<String>,
    pub password: String,
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default)]
    pub cert: Option<PathBuf>,
    #[serde(default)]
    pub key: Option<PathBuf>,
    #[serde(default, alias = "certificate", alias = "cert-pem", alias = "cert_pem")]
    pub certificates: Vec<String>,
    #[serde(
        default,
        alias = "key-pem",
        alias = "key_pem",
        alias = "private-key",
        alias = "private_key"
    )]
    pub key_pem: Option<String>,
    #[serde(default)]
    pub tls: Option<bool>,
    #[serde(default, alias = "cipher")]
    pub security: Option<String>,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, alias = "reality-private-key", alias = "realityPrivateKey")]
    pub reality_private_key: Option<String>,
    #[serde(default, alias = "reality-server-name", alias = "realityServerName")]
    pub reality_server_name: Option<String>,
    #[serde(default, alias = "reality-server-port", alias = "realityServerPort")]
    pub reality_server_port: Option<u16>,
    #[serde(default, alias = "reality-server-names", alias = "realityServerNames")]
    pub reality_server_names: Vec<String>,
    #[serde(default, alias = "short-ids", alias = "shortIds")]
    pub reality_short_ids: Vec<String>,
    /// REALITY max client time difference, in seconds (Xray
    /// `maxTimeDiff` is milliseconds in JSON; native TOML uses
    /// seconds to match `RealityServerConfig`). 0 = no limit.
    #[serde(
        default,
        alias = "reality-max-time-diff-secs",
        alias = "realityMaxTimeDiffSecs",
        alias = "reality_max_time_diff_secs"
    )]
    pub reality_max_time_diff_secs: u64,
    /// REALITY `minClientVer`, "x.y.z" form.
    #[serde(
        default,
        alias = "reality-min-client-version",
        alias = "realityMinClientVersion",
        alias = "reality_min_client_version",
        alias = "min-client-ver",
        alias = "minClientVer"
    )]
    pub reality_min_client_version: Option<String>,
    /// REALITY `maxClientVer`, "x.y.z" form.
    #[serde(
        default,
        alias = "reality-max-client-version",
        alias = "realityMaxClientVersion",
        alias = "reality_max_client_version",
        alias = "max-client-ver",
        alias = "maxClientVer"
    )]
    pub reality_max_client_version: Option<String>,
    /// Xray TCP HTTP header camouflage object
    /// (`{type: "http", request: {...}, response: {...}}`) as a
    /// TOML table, for network = "tcp" VLESS/VMess/Trojan.
    #[serde(
        default,
        alias = "http-header",
        alias = "httpHeader",
        alias = "tcp-http-header",
        alias = "tcpHttpHeader"
    )]
    pub http_header: Option<serde_json::Value>,
    #[serde(default)]
    pub obfs: Option<String>,
    #[serde(default, alias = "obfs-password", alias = "obfsPassword")]
    pub obfs_password: Option<String>,
    #[serde(
        default,
        alias = "upload",
        alias = "upload-bandwidth",
        alias = "uploadBandwidth",
        alias = "up-mbps",
        alias = "up_mbps",
        alias = "up"
    )]
    pub upload_bandwidth: Option<u64>,
    #[serde(
        default,
        alias = "download",
        alias = "download-bandwidth",
        alias = "downloadBandwidth",
        alias = "down-mbps",
        alias = "down_mbps",
        alias = "down"
    )]
    pub download_bandwidth: Option<u64>,
    /// Hysteria2 masquerade: URL string (`https://…`, `file://…`)
    /// or table (`{type = "proxy", url = …}` /
    /// `{type = "file", directory = …}` /
    /// `{type = "string", content = …, status_code = …}`),
    /// the panel/sing-box shape.
    #[serde(default)]
    pub masquerade: Option<serde_json::Value>,
    #[serde(default = "default_udp")]
    pub udp: bool,
    #[serde(default, alias = "udp-over-tcp", alias = "udpOverTcp", alias = "uot")]
    pub udp_over_tcp: bool,
    #[serde(default = "default_cc_rx")]
    pub cc_rx: String,
    #[serde(default = "default_hy2_congestion_control")]
    pub congestion_control: String,
    #[serde(default = "default_hy2_auth_timeout_secs", alias = "auth-timeout")]
    pub auth_timeout: u64,
    #[serde(
        default = "default_naive_quic_congestion_control",
        alias = "quic-congestion-control",
        alias = "quicCongestionControl"
    )]
    pub quic_congestion_control: String,
    #[serde(
        default = "default_tuic_udp_relay_mode",
        alias = "udp-relay-mode",
        alias = "udpRelayMode"
    )]
    pub udp_relay_mode: String,
    #[serde(default, alias = "alpn")]
    pub alpn_protocols: Vec<String>,
    #[serde(default = "PaddingScheme::default_lines")]
    pub padding_scheme: Vec<String>,
    #[serde(default = "default_heartbeat_interval_secs")]
    pub heartbeat_interval_secs: u64,
    /// AnyTLS native multiplexing (panel `multiplex` switch):
    /// with `multiplex_max_streams`, caps streams per TLS
    /// connection. Off keeps historical behaviour.
    #[serde(default)]
    pub multiplex: bool,
    #[serde(default, alias = "multiplex-max-streams")]
    pub multiplex_max_streams: u32,
    #[serde(
        default,
        alias = "ech-server-keys",
        alias = "echServerKeys",
        alias = "ech_server_keys"
    )]
    pub ech_server_keys: Option<String>,
    #[serde(default)]
    pub mtu: usize,
    #[serde(default, alias = "user-hint-mandatory", alias = "userHintMandatory")]
    pub user_hint_mandatory: bool,
    #[serde(default = "default_mieru_transport")]
    pub transport: String,
    #[serde(default, alias = "traffic-pattern", alias = "trafficPattern")]
    pub traffic_pattern: Option<String>,
    #[serde(default, alias = "nonce-pattern", alias = "noncePattern")]
    pub nonce_pattern: Option<String>,
    /// Standalone servers block private/reserved destinations
    /// (SSRF guard) by default; set true only when clients must
    /// reach LAN/loopback targets through this server.
    #[serde(
        default,
        alias = "allow-private-destinations",
        alias = "allowPrivateDestinations"
    )]
    pub allow_private_destinations: bool,
}

fn redacted(value: &str) -> &'static str {
    if value.is_empty() { "<empty>" } else { "***" }
}

impl std::fmt::Debug for ClientFileConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientFileConfig")
            .field("name", &self.name)
            .field("protocol", &self.protocol)
            .field("listen", &self.listen)
            .field("server", &self.server)
            .field("password", &redacted(&self.password))
            .field("headers", &self.headers.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for ServerFileConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerFileConfig")
            .field("name", &self.name)
            .field("protocol", &self.protocol)
            .field("listen", &self.listen)
            .field("password", &redacted(&self.password))
            .field("users", &self.users.len())
            .field("key_pem", &self.key_pem.as_deref().map(redacted))
            .field(
                "reality_private_key",
                &self.reality_private_key.as_deref().map(redacted),
            )
            .field(
                "ech_server_keys",
                &self.ech_server_keys.as_deref().map(redacted),
            )
            .field("headers", &self.headers.len())
            .finish_non_exhaustive()
    }
}

/// Generous sanity bounds for numeric native-config fields. These
/// only reject values that cannot be intentional (0 heartbeat is
/// rejected downstream anyway; a heartbeat of a year or an MTU of
/// a gigabyte is a typo, and `Duration::from_secs(u64::MAX)` style
/// values can panic or wrap in downstream timers).
fn validate_numeric_fields(
    heartbeat_interval_secs: u64,
    mtu: usize,
    upload_bandwidth: Option<u64>,
    download_bandwidth: Option<u64>,
) -> Result<()> {
    ensure!(
        (1..=7 * 24 * 3600).contains(&heartbeat_interval_secs),
        "heartbeat_interval_secs must be between 1 and {} seconds",
        7 * 24 * 3600
    );
    ensure!(mtu <= 65535, "mtu must not exceed 65535");
    for (name, value) in [
        ("upload_bandwidth", upload_bandwidth),
        ("download_bandwidth", download_bandwidth),
    ] {
        if let Some(value) = value {
            ensure!(value <= 1_000_000, "{name} must not exceed 1000000 (Mbps)");
        }
    }
    Ok(())
}

impl ClientFileConfig {
    pub fn validate(&self) -> Result<()> {
        validate_numeric_fields(
            self.heartbeat_interval_secs,
            self.mtu,
            self.upload_bandwidth,
            self.download_bandwidth,
        )
    }
}

impl ServerFileConfig {
    pub fn validate(&self) -> Result<()> {
        validate_numeric_fields(
            self.heartbeat_interval_secs,
            self.mtu,
            self.upload_bandwidth,
            self.download_bandwidth,
        )?;
        ensure!(
            (1..=24 * 3600).contains(&self.auth_timeout),
            "auth_timeout must be between 1 and {} seconds",
            24 * 3600
        );
        ensure!(
            self.reality_max_time_diff_secs <= 30 * 24 * 3600,
            "reality_max_time_diff_secs must not exceed {} seconds (0 = no limit)",
            30 * 24 * 3600
        );
        Ok(())
    }
}

/// Cap on operator config files. Configs are operator-trusted,
/// but a wrong path (log file, core dump, FIFO) must fail fast
/// instead of OOMing or hanging startup; 16 MiB holds tens of
/// thousands of nodes/users.
pub(crate) const MAX_CONFIG_FILE_LEN: usize = 16 * 1024 * 1024;

fn read_config_text(path: &Path, kind: &str) -> Result<String> {
    let text = crate::io_util::read_regular_file_to_string_capped(path, MAX_CONFIG_FILE_LEN)
        .with_context(|| {
            if kind.is_empty() {
                format!("read config file {}", path.display())
            } else {
                format!("read {kind} config file {}", path.display())
            }
        })?;
    // audit19 L09: strip a UTF-8 BOM like NodeRS custom_config;
    // Windows editors write one and every parser rejected it.
    Ok(text.trim_start_matches('\u{feff}').to_string())
}

/// Parse errors from TOML/YAML embed the offending source line,
/// which for a broken `password = "..."` line prints the password
/// to stderr/logs. Keep only the first line (location) and the
/// final message line, with quoted values redacted.
fn sanitized_parse_error(error: &dyn std::fmt::Display) -> String {
    let text = error.to_string();
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let first = lines.next().unwrap_or_default().trim().to_string();
    let last = text
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or_default()
        .trim()
        .to_string();
    let redact_quoted = |line: &str| -> String {
        // Redact double-quoted, single-quoted and unquoted
        // credential values (password=..., key: ...).
        let lower = line.to_ascii_lowercase();
        // Longest/most specific first so e.g. ech_server_keys is
        // cut at its own '=' rather than a shorter substring.
        for key in [
            "ech_server_keys",
            "obfs_password",
            "salamander",
            "private-key",
            "private_key",
            "public_key",
            "hashed_password",
            "password",
            "passwd",
            "secret",
            "token",
            "api_key",
            "api-key",
            "credential",
            "users",
            "uuid",
            "key",
        ] {
            if let Some(pos) = lower.find(key)
                && let Some(eq) = line[pos..].find(['=', ':'])
            {
                let cut = pos + eq + 1;
                return format!("{} ***", &line[..cut]);
            }
        }
        let mut out = String::with_capacity(line.len());
        let mut quote: Option<char> = None;
        let mut escaped = false;
        for ch in line.chars() {
            match quote {
                Some(active) => {
                    if escaped {
                        escaped = false;
                    } else if ch == '\\' && active == '"' {
                        escaped = true;
                    } else if ch == active {
                        quote = None;
                    }
                }
                None => {
                    if ch == '"' || ch == '\'' {
                        out.push_str("\"***\"");
                        quote = Some(ch);
                    } else {
                        out.push(ch);
                    }
                }
            }
        }
        out
    };
    if last.is_empty() || last == first || last.contains('|') {
        redact_quoted(&first)
    } else {
        format!("{}: {}", redact_quoted(&first), redact_quoted(&last))
    }
}

/// Cheap nesting-depth guard run before the real parsers: deeply
/// nested brackets are the classic stack-exhaustion / expansion
/// input for TOML/YAML/JSON parsers, and no legitimate proxy
/// config nests anywhere near this deep. Brackets inside quoted
/// strings are ignored; YAML anchors/aliases are counted so an
/// alias-expansion (billion-laughs) file is rejected up front.
fn ensure_config_nesting_bounded(text: &str) -> Result<()> {
    const MAX_DEPTH: usize = 128;
    const MAX_ALIASES: usize = 1_000;
    let mut depth = 0usize;
    let mut aliases = 0usize;
    let mut chars = text.chars().peekable();
    let mut quote: Option<char> = None;
    // TOML triple-quoted strings ("""...""" / '''...'''): brackets
    // inside must not count, and a lone quote inside must not end it.
    let mut triple_quote: Option<char> = None;
    let mut triple_run = 0usize;
    let mut escaped = false;
    let mut prev = '\n';
    while let Some(ch) = chars.next() {
        if let Some(active) = triple_quote {
            if escaped {
                escaped = false;
                triple_run = 0;
            } else if ch == '\\' && active == '"' {
                escaped = true;
                triple_run = 0;
            } else if ch == active {
                triple_run += 1;
                if triple_run >= 3 {
                    triple_quote = None;
                    triple_run = 0;
                }
            } else {
                triple_run = 0;
            }
            prev = ch;
            continue;
        }
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && active == '"' {
                escaped = true;
            } else if ch == active {
                quote = None;
            }
            prev = ch;
            continue;
        }
        // Opening triple quote: two more of the same quote follow.
        if (ch == '"'
            || (ch == '\'' && matches!(prev, '\n' | ' ' | '\t' | '=' | ':' | '[' | '{' | ',')))
            && chars.peek() == Some(&ch)
        {
            // Peek only shows one; consume it and check the next.
            let second = chars.next();
            if chars.peek() == Some(&ch) {
                chars.next();
                triple_quote = Some(ch);
                triple_run = 0;
                prev = ch;
                continue;
            }
            // Just an empty string "" / '' — already closed.
            let _ = second;
            prev = ch;
            continue;
        }
        match ch {
            // Comment text: apostrophes/brackets in comments are
            // not string starts or nesting.
            '#' if matches!(prev, '\n' | ' ' | '\t') => {
                for next in chars.by_ref() {
                    if next == '\n' {
                        break;
                    }
                }
                prev = '\n';
                continue;
            }
            '"' => quote = Some(ch),
            // A single quote only opens a string at a value
            // boundary; "don't" in plain text must not flip the
            // scanner into string mode and hide brackets.
            '\'' if matches!(prev, '\n' | ' ' | '\t' | '=' | ':' | '[' | '{' | ',') => {
                quote = Some(ch)
            }
            '[' | '{' => {
                depth += 1;
                ensure!(
                    depth <= MAX_DEPTH,
                    "config nesting exceeds {MAX_DEPTH} levels; refusing to parse"
                );
            }
            ']' | '}' => depth = depth.saturating_sub(1),
            '*' | '&' => {
                // YAML alias reference `*name`; multiplication or
                // glob text in values may over-count slightly,
                // which only matters near the generous cap.
                if chars.peek().is_some_and(|next| next.is_alphanumeric()) {
                    aliases += 1;
                    ensure!(
                        aliases <= MAX_ALIASES,
                        "config has more than {MAX_ALIASES} YAML aliases; refusing to parse"
                    );
                }
            }
            _ => {}
        }
        prev = ch;
    }
    Ok(())
}

/// audit19 L08: mihomo YAML duplicate mapping keys silently
/// last-won (serde_yaml folds them before the struct sees
/// them), unlike every other config surface. Walk the document
/// once with a duplicate-checking visitor; merge keys (`<<:`)
/// expand with explicit keys winning (audit31 M31-C5).
#[cfg(test)]
pub(crate) fn ensure_yaml_no_duplicate_keys(text: &str) -> Result<()> {
    // audit22 L09: duplicate/merge checking now runs inside the
    // budgeted parser. The old unbounded pre-pass expanded
    // aliases before the budget ever saw them (nested anchors
    // could amplify past every cap in the pre-check itself).
    // Ordinary syntax errors still defer to the real parse;
    // duplicate/merge/budget errors fail here.
    match parse_yaml_budgeted(text) {
        Ok(_) => Ok(()),
        Err(error) => {
            let message = error.to_string();
            // audit23 L09: match our own error shapes at the
            // start / as whole phrases, not loose substrings a
            // syntax error could accidentally contain.
            if message.starts_with("duplicate YAML key")
                || message.starts_with("YAML merge key")
                || message.contains("node budget")
                || message.starts_with("YAML document string data is too large")
                || message.starts_with("YAML sequence is too large")
                || message.starts_with("YAML mapping is too large")
                || message.starts_with("YAML nesting is too deep")
            {
                bail!("{message}");
            }
            Ok(())
        }
    }
}

// audit20 L07: mihomo YAML placeholder/scalar cleaning at the
// Value layer, mirroring clean_json_placeholders, plus Go-yaml
// scalar shapes: numeric/bool name/password/type/etc. read as
// their literal string, yes/on bool spellings for known bool
// keys read as bools.

fn parse_mihomo_yaml(text: &str) -> Result<MihomoConfig> {
    // audit21 L12: expanded-node budget like NodeRS's budgeted
    // YAML parser -- alias replay is charged per node during
    // deserialization, before the tree materialises.
    let mut value = parse_yaml_budgeted(text)?;
    clean_yaml_placeholders(&mut value);
    Ok(serde_yaml::from_value(value)?)
}

pub(crate) fn parse_yaml_budgeted(text: &str) -> Result<serde_yaml::Value> {
    use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
    use std::cell::Cell;
    const MAX_NODES: usize = 200_000;
    const MAX_DEPTH: usize = 64;
    const MAX_CONTAINER: usize = 100_000;
    const MAX_STRING_BYTES: usize = 16 * 1024 * 1024;
    #[derive(Default)]
    struct Budget {
        nodes: Cell<usize>,
        bytes: Cell<usize>,
    }
    impl Budget {
        fn charge<E: serde::de::Error>(&self) -> std::result::Result<(), E> {
            let n = self.nodes.get() + 1;
            if n > MAX_NODES {
                return Err(E::custom(
                    "YAML document expands beyond the total node budget (alias amplification?)",
                ));
            }
            self.nodes.set(n);
            Ok(())
        }
        fn charge_str<E: serde::de::Error>(&self, len: usize) -> std::result::Result<(), E> {
            let total = self.bytes.get().saturating_add(len);
            if total > MAX_STRING_BYTES {
                return Err(E::custom("YAML document string data is too large"));
            }
            self.bytes.set(total);
            Ok(())
        }
    }
    struct Seed<'a> {
        budget: &'a Budget,
        depth: usize,
    }
    impl<'de> DeserializeSeed<'de> for Seed<'_> {
        type Value = serde_yaml::Value;
        fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            if self.depth > MAX_DEPTH {
                return Err(serde::de::Error::custom("YAML nesting is too deep"));
            }
            self.budget.charge::<D::Error>()?;
            deserializer.deserialize_any(Vis {
                budget: self.budget,
                depth: self.depth,
            })
        }
    }
    struct Vis<'a> {
        budget: &'a Budget,
        depth: usize,
    }
    impl<'de> Visitor<'de> for Vis<'_> {
        type Value = serde_yaml::Value;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("any YAML value")
        }
        fn visit_bool<E: serde::de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
            Ok(serde_yaml::Value::Bool(v))
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
            Ok(serde_yaml::Value::Number(v.into()))
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(serde_yaml::Value::Number(v.into()))
        }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
            Ok(serde_yaml::Value::Number(serde_yaml::Number::from(v)))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            self.budget.charge_str::<E>(v.len())?;
            Ok(serde_yaml::Value::String(v.to_string()))
        }
        fn visit_string<E: serde::de::Error>(
            self,
            v: String,
        ) -> std::result::Result<Self::Value, E> {
            self.budget.charge_str::<E>(v.len())?;
            Ok(serde_yaml::Value::String(v))
        }
        fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(serde_yaml::Value::Null)
        }
        fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(serde_yaml::Value::Null)
        }
        fn visit_some<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            Seed {
                budget: self.budget,
                depth: self.depth,
            }
            .deserialize(deserializer)
        }
        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element_seed(Seed {
                budget: self.budget,
                depth: self.depth + 1,
            })? {
                items.push(item);
                if items.len() > MAX_CONTAINER {
                    return Err(serde::de::Error::custom("YAML sequence is too large"));
                }
            }
            Ok(serde_yaml::Value::Sequence(items))
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut object = serde_yaml::Mapping::new();
            let mut seen_keys = std::collections::HashSet::new();
            while let Some(key) = map.next_key_seed(Seed {
                budget: self.budget,
                depth: self.depth + 1,
            })? {
                // audit22 L09: duplicate rejection inside the
                // budget (identity bounded like audit20 L01).
                // Merge keys are expanded after the budgeted
                // parse (audit31 M31-C5); explicit keys still
                // collide here, merged keys yield to explicit.
                let repr = format!("{key:?}");
                let identity = if repr.len() > 256 {
                    use std::hash::{Hash, Hasher};
                    let mut hasher = std::collections::hash_map::DefaultHasher::new();
                    repr.hash(&mut hasher);
                    format!(
                        "{}…(len {}, hash {:016x})",
                        repr.chars().take(64).collect::<String>(),
                        repr.len(),
                        hasher.finish()
                    )
                } else {
                    repr
                };
                if !seen_keys.insert(identity.clone()) {
                    return Err(serde::de::Error::custom(format!(
                        "duplicate YAML key {identity}"
                    )));
                }
                let item = map.next_value_seed(Seed {
                    budget: self.budget,
                    depth: self.depth + 1,
                })?;
                object.insert(key, item);
                if object.len() > MAX_CONTAINER {
                    return Err(serde::de::Error::custom("YAML mapping is too large"));
                }
            }
            Ok(serde_yaml::Value::Mapping(object))
        }
    }
    // audit31 M31-C5: YAML merge keys (`<<: *anchor`) are
    // supported like mihomo/Go yaml instead of rejecting the
    // whole config -- a disabled Flux channel written via a
    // merge key was the reported shape. Expansion happens
    // after the budgeted parse below, so alias replay is
    // still charged per expanded node before it materialises.
    let budget = Budget::default();
    let mut documents = serde_yaml::Deserializer::from_str(text);
    let document = documents
        .next()
        .ok_or_else(|| anyhow::anyhow!("YAML document is empty"))?;
    let mut value = Seed {
        budget: &budget,
        depth: 0,
    }
    .deserialize(document)
    .map_err(|error: serde_yaml::Error| anyhow::anyhow!("{error}"))?;
    ensure!(
        documents.next().is_none(),
        "YAML document has trailing content after the first value"
    );
    apply_yaml_merge(&mut value, false)?;
    Ok(value)
}

/// audit32 M7 + audit33 M6: own YAML merge expansion
/// (replacing serde_yaml apply_merge, shared with the
/// wire deserializer in flux::config) so the
/// disabled-channel short-circuit and alias-spelling
/// symmetry hold on the main mihomo path:
/// - an explicitly disabled mapping drops its merge value
///   unvalidated (`enabled: false` + `<<: 5` no longer
///   rejects the whole config before the channel layer
///   can short-circuit it);
/// - nested merges inside the merge source expand first
///   (anchor-of-anchor);
/// - inside a `channels:` list item, alias spellings
///   coalesce with explicit winning over merged and
///   sequence merges first-wins per field.
///
/// Explicit keys win, sequence merges are first-wins,
/// scalar merge values fail loud -- same semantics as
/// apply_merge otherwise. Quoted "<<" is indistinguishable
/// at the Value layer and expands too (unchanged).
fn apply_yaml_merge(value: &mut serde_yaml::Value, in_channels: bool) -> Result<()> {
    crate::flux::config::expand_yaml_merge_value(value, in_channels)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

/// audit22 M2: route-rule condition keys. When a rule object
/// carries outbound/outboundTag, a placeholder condition
/// (`domain: []`, `network: ""`) must survive cleaning so the
/// sing-box/Xray catch-all guard can see it was written and
/// reject it, instead of compiling to match-all.
fn is_route_condition_key(norm: &str) -> bool {
    matches!(
        norm,
        "domain"
            | "domainsuffix"
            | "domainkeyword"
            | "domainregex"
            | "ip"
            | "ipcidr"
            | "ipsuffix"
            | "sourceipcidr"
            | "sourceipsuffix"
            | "network"
            | "port"
            | "sourceport"
            | "inbound"
            | "authuser"
            | "user"
            | "protocol"
            | "client"
            | "ipversion"
            | "querytype"
            | "processname"
            | "processpath"
            | "packagename"
            | "wifissid"
            | "wifibssid"
            | "ruleset"
            | "clashmode"
            | "geosite"
            | "geoip"
            | "sourcegeoip"
            | "balancer"
            | "userid"
            | "sourceipisprivate"
            | "ipisprivate"
            | "processpathregex"
            | "packagenameregex"
            | "networktype"
            | "portrange"
            | "sourceportrange"
            // audit24 M1: sing-box metadata + xray metadata
            // condition keys must survive cleaning too, or an
            // empty placeholder silently becomes a catch-all.
            | "networkisexpensive"
            | "networkisconstrained"
            | "interfaceaddress"
            | "networkinterfaceaddress"
            | "defaultinterfaceaddress"
            | "preferredby"
            | "sourcemacaddress"
            | "sourcehostname"
            | "rulesetipcidrmatchsource"
            | "localport"
            | "sourceip"
            | "source"
            | "localip"
            | "vlessroute"
            | "attrs"
            | "process"
            | "webhook"
            | "inboundtag"
    )
}

/// audit22 L06: explicit containers whose placeholder form is
/// meaningful (like allowed_ips): users/channels/peers written
/// as `[null]` must fail loud downstream, not synthesize an
/// open/default entry; alpn `[]` stays distinguishable.
fn is_explicit_container_key(norm: &str) -> bool {
    matches!(
        norm,
        "allowedips" | "alpn" | "users" | "clients" | "channels" | "peers"
    )
}

pub fn clean_yaml_placeholders(value: &mut serde_yaml::Value) {
    clean_yaml_inner(value, false, false, false);
}

fn clean_yaml_inner(
    value: &mut serde_yaml::Value,
    free_form: bool,
    keep_elements: bool,
    in_rules: bool,
) {
    use serde_yaml::Value as Y;
    fn placeholder(v: &Y) -> bool {
        match v {
            Y::Null => true,
            Y::String(t) => t.trim().is_empty(),
            Y::Sequence(items) => items.iter().all(placeholder),
            Y::Mapping(map) => map.values().all(placeholder),
            _ => false,
        }
    }
    fn norm_key(k: &str) -> String {
        k.chars()
            .filter(|c| *c != '-' && *c != '_')
            .flat_map(|c| c.to_lowercase())
            .collect()
    }
    // audit21 L06: norm-matched (server-name/server_name hit),
    // expanded list; headers/plugin-opts values handled below.
    const STRING_KEYS: &[&str] = &[
        "name",
        "password",
        "username",
        "type",
        "server",
        "uuid",
        "id",
        "cipher",
        "sni",
        "servername",
        "host",
        "path",
        "key",
        "token",
        "secret",
        "shortid",
        "publickey",
        "obfspassword",
        "flow",
        "transport",
        "mode",
        "filter",
        "grpcservicename",
        "fingerprint",
        "clientfingerprint",
        "security",
        "network",
        "congestioncontrol",
        "udprelaymode",
        "role",
        "httpmode",
        "certmode",
        "paddingmin",
        "paddingmax",
    ];
    const BOOL_KEYS: &[&str] = &[
        "allowlan",
        "ipv6",
        "udp",
        "skipcertverify",
        "insecure",
        "disableudp",
        "includeall",
        "includeallproxies",
        "includeallproviders",
        "enable",
        "enabled",
        "autoroute",
        "fastopen",
        "reducertt",
        "disablesni",
        "quic",
        "blockads",
        "allowinsecurepanel",
    ];
    // Free-form maps: null/empty values are real data there.
    const FREE_FORM_KEYS: &[&str] = &[
        "headers",
        "extraheaders",
        "httpheaders",
        "pluginopts",
        "metadata",
        "httpheader",
        "masquerade",
        "header",
    ];
    match value {
        Y::Mapping(map) => {
            if !free_form {
                let data_keys: std::collections::HashSet<String> = map
                    .iter()
                    .filter(|(_, v)| !placeholder(v))
                    .filter_map(|(k, _)| k.as_str().map(norm_key))
                    .collect();
                // audit23 M2: action-only / balancerTag rules and
                // logical & inline rule-set child rules (elements
                // of a `rules` array, no outbound of their own)
                // are route rules too; their placeholder
                // conditions must survive for the guard.
                let is_route_rule = in_rules
                    || map.keys().any(|k| {
                        k.as_str().map(norm_key).is_some_and(|n| {
                            matches!(
                                n.as_str(),
                                "outbound" | "outboundtag" | "balancertag" | "action"
                            )
                        })
                    });
                let remove: Vec<Y> = map
                    .iter()
                    .filter(|(k, v)| {
                        let key_norm = k.as_str().map(norm_key);
                        let keep_allowed = key_norm.as_deref().is_some_and(|n| {
                            is_explicit_container_key(n)
                                || (is_route_rule && is_route_condition_key(n))
                        });
                        !keep_allowed
                            && (v.is_null()
                                // audit21 L06: empty-string / empty-list
                                // single-write = absent (defaults),
                                // not just placeholder twins. Empty
                                // mappings stay (section presence can matter).
                                || matches!(v, Y::String(t) if t.trim().is_empty())
                                || matches!(v, Y::Sequence(items) if items.is_empty())
                                || (placeholder(v)
                                    && key_norm
                                        .is_some_and(|k| data_keys.contains(&k))))
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in remove {
                    map.remove(k);
                }
            }
            let is_route_rule = in_rules
                || map.keys().any(|k| {
                    k.as_str().map(norm_key).is_some_and(|n| {
                        matches!(
                            n.as_str(),
                            "outbound" | "outboundtag" | "balancertag" | "action"
                        )
                    })
                });
            for (k, v) in map.iter_mut() {
                let key_norm = k.as_str().map(norm_key);
                // audit22 L06: inside free-form maps, header names
                // colliding with bool/string keys keep their
                // literal string value (enabled: "yes" stays).
                if let Some(norm) = &key_norm
                    && !free_form
                {
                    if STRING_KEYS.contains(&norm.as_str()) {
                        match v {
                            Y::Number(n) => *v = Y::String(n.to_string()),
                            Y::Bool(b) => *v = Y::String(b.to_string()),
                            _ => {}
                        }
                    }
                    if BOOL_KEYS.contains(&norm.as_str())
                        && let Y::String(t) = v
                    {
                        match t.trim().to_ascii_lowercase().as_str() {
                            "yes" | "on" | "true" | "1" => *v = Y::Bool(true),
                            "no" | "off" | "false" | "0" => *v = Y::Bool(false),
                            _ => {}
                        }
                    }
                    // audit21 L06: headers/plugin-opts scalar
                    // values read as literal strings (Host: 123).
                    if FREE_FORM_KEYS.contains(&norm.as_str()) {
                        // audit23 L06: recurse -- array values and
                        // nested maps inside free-form sections
                        // get the same number/bool -> string
                        // reading as direct scalar values.
                        fn stringify_free_form(v: &mut Y) {
                            match v {
                                Y::Number(n) => *v = Y::String(n.to_string()),
                                Y::Bool(b) => *v = Y::String(b.to_string()),
                                Y::Sequence(items) => {
                                    items.iter_mut().for_each(stringify_free_form)
                                }
                                Y::Mapping(inner) => {
                                    inner.values_mut().for_each(stringify_free_form)
                                }
                                _ => {}
                            }
                        }
                        stringify_free_form(v);
                    }
                }
                let child_free = free_form
                    || key_norm
                        .as_deref()
                        .is_some_and(|n| FREE_FORM_KEYS.contains(&n));
                let child_keep = key_norm.as_deref().is_some_and(|n| {
                    is_explicit_container_key(n) || (is_route_rule && is_route_condition_key(n))
                }) && matches!(v, Y::Sequence(_));
                let child_rules = key_norm.as_deref() == Some("rules");
                clean_yaml_inner(v, child_free, child_keep, child_rules);
            }
        }
        Y::Sequence(items) => {
            // audit21 L06: scalar array-element placeholders drop
            // (proxies: [null]). audit22 L06: {} / [] elements
            // are entries missing fields and stay, so they fail
            // loud instead of silently vanishing; explicit
            // containers / route conditions keep everything.
            if !free_form && !keep_elements {
                items.retain(|item| {
                    !matches!(item, Y::Null) && !matches!(item, Y::String(t) if t.trim().is_empty())
                });
            }
            for item in items {
                clean_yaml_inner(item, free_form, false, in_rules);
            }
        }
        Y::Tagged(tagged) => {
            clean_yaml_inner(&mut tagged.value, free_form, keep_elements, in_rules)
        }
        _ => {}
    }
}

pub fn load_config(path: &Path) -> Result<FileConfig> {
    let text = read_config_text(path, "")?;
    ensure_config_nesting_bounded(&text)
        .with_context(|| format!("config file {}", path.display()))?;
    if is_yaml(path) {
        // audit23 L09: one budgeted parse (duplicate/merge/
        // budget checks live inside it), not pre-check + reparse.
        let mut config: MihomoConfig = parse_mihomo_yaml(&text).map_err(|error| {
            anyhow::anyhow!(
                "parse mihomo config file {}: {}",
                path.display(),
                sanitized_parse_error(&error)
            )
        })?;
        config.source_dir = path.parent().map(Path::to_path_buf);
        return Ok(FileConfig::Mihomo(config));
    }
    if is_json(path) {
        let json = load_jsonc_value(&text).map_err(|error| {
            anyhow::anyhow!(
                "parse json/jsonc config file {}: {}",
                path.display(),
                sanitized_parse_error(&error)
            )
        })?;
        return match detect_json_proxy_format(&json)? {
            JsonProxyFormat::Xray => {
                serde_json::from_value(json)
                    .map(FileConfig::Xray)
                    .map_err(|error| {
                        anyhow::anyhow!(
                            "parse xray config file {}: {}",
                            path.display(),
                            sanitized_parse_error(&error)
                        )
                    })
            }
            JsonProxyFormat::SingBox => {
                let mut config: SingBoxConfig = serde_json::from_value(json).map_err(|error| {
                    anyhow::anyhow!(
                        "parse sing-box config file {}: {}",
                        path.display(),
                        sanitized_parse_error(&error)
                    )
                })?;
                config.source_dir = path.parent().map(Path::to_path_buf);
                Ok(FileConfig::SingBox(config))
            }
        };
    }
    // audit22 L06: native TOML placeholder cleaning like the
    // compat surfaces -- empty strings are absent (mode = "",
    // security = "", alias twin cipher = ""), empty-string
    // array elements drop (alpn/users/padding [""]).
    let mut toml_value: toml::Value = toml::from_str(&text).map_err(|error| {
        anyhow::anyhow!(
            "parse config file {}: {}",
            path.display(),
            sanitized_parse_error(&error)
        )
    })?;
    fn clean_toml(value: &mut toml::Value) -> Result<()> {
        clean_toml_inner(value, false)
    }
    fn clean_toml_inner(value: &mut toml::Value, free_form: bool) -> Result<()> {
        // Credential fields keep "" (example configs parse;
        // validation rejects empty credentials where used).
        // audit23 L06: uuid is NOT kept -- an empty uuid twin
        // beside user_id is a placeholder alias and must drop
        // like id/user-id, not duplicate-field. A lone empty
        // uuid still fails validation downstream as missing.
        // audit24 L11: all key lists match by norm (alias /
        // hyphen spellings hit the same rule as canonical).
        fn norm(k: &str) -> String {
            k.chars()
                .filter(|c| *c != '-' && *c != '_')
                .flat_map(|c| c.to_lowercase())
                .collect()
        }
        const KEEP_EMPTY: &[&str] = &["password", "key", "token", "secret"];
        const FREE_FORM_KEYS: &[&str] = &[
            "headers",
            "extraheaders",
            "httpheaders",
            "pluginopts",
            "metadata",
            "httpheader",
            "masquerade",
            "header",
        ];
        // Array keys whose empty-string elements are placeholders.
        const DROP_EMPTY_ELEMS: &[&str] = &[
            "alpn",
            "alpnprotocols",
            "paddingscheme",
            "users",
            "certificates",
            "certificate",
            "cacertpaths",
            "cacert",
            "cacertificates",
            "realityservernames",
            "realityshortids",
            "shortids",
        ];
        match value {
            toml::Value::Table(table) => {
                if !free_form {
                    // audit24 M4: native TOML explicit empty alpn
                    // must fail loud, not synthesize the default.
                    // audit25 L13: alpn/alpn_protocols placeholder
                    // twin beside a data twin merges silently.
                    let alpn_twin_has_data = table.iter().any(|(k, v)| {
                        matches!(norm(k).as_str(), "alpn" | "alpnprotocols")
                            && match v {
                                toml::Value::Array(items) => items.iter().any(|item| {
                                    !matches!(item, toml::Value::String(t) if t.trim().is_empty())
                                }),
                                toml::Value::String(t) => !t.trim().is_empty(),
                                _ => false,
                            }
                    });
                    for (k, v) in table.iter() {
                        if matches!(norm(k).as_str(), "alpn" | "alpnprotocols" | "users")
                            && !(alpn_twin_has_data
                                && matches!(norm(k).as_str(), "alpn" | "alpnprotocols"))
                        {
                            let explicit_empty = match v {
                                toml::Value::Array(items) => items.iter().all(|item| {
                                    matches!(item, toml::Value::String(t) if t.trim().is_empty())
                                }),
                                toml::Value::String(t) => t.trim().is_empty(),
                                toml::Value::Table(map) => map.is_empty(),
                                _ => false,
                            };
                            ensure!(
                                !explicit_empty,
                                "explicit empty {k} placeholder container is not absent; remove it or list an entry"
                            );
                            // audit26 L09: mixed empty element
                            // beside real entries is loud too.
                            if let toml::Value::Array(items) = v {
                                let has_empty = items.iter().any(|item| {
                                    matches!(item, toml::Value::String(t) if t.trim().is_empty())
                                });
                                let has_data = items.iter().any(|item| {
                                    !matches!(item, toml::Value::String(t) if t.trim().is_empty())
                                });
                                ensure!(
                                    !(has_empty && has_data),
                                    "{k} has an empty placeholder element beside real entries; remove it"
                                );
                            }
                        }
                    }
                    let data_keys: std::collections::HashSet<String> = table
                        .iter()
                        .filter(
                            |(_, v)| !matches!(v, toml::Value::String(t) if t.trim().is_empty()),
                        )
                        .map(|(k, _)| norm(k))
                        .collect();
                    table.retain(|k, v| {
                        // audit23/24 L06/L11: unknown placeholder
                        // shapes align ("" / [] / [""] / {} all
                        // absent); explicit containers stay so
                        // downstream can reject them.
                        // audit25 L15: nested placeholders
                        // ([[]]/[{}]/[[""]]) align with [].
                        fn toml_placeholder(v: &toml::Value) -> bool {
                            match v {
                                toml::Value::String(t) => t.trim().is_empty(),
                                toml::Value::Array(items) => items.iter().all(toml_placeholder),
                                toml::Value::Table(map) => map.values().all(toml_placeholder),
                                _ => false,
                            }
                        }
                        let placeholder_container =
                            matches!(v, toml::Value::Array(_) | toml::Value::Table(_))
                                && toml_placeholder(v);
                        if placeholder_container
                            && (!is_explicit_container_key(&norm(k)) && norm(k) != "alpnprotocols"
                                || alpn_twin_has_data
                                    && matches!(norm(k).as_str(), "alpn" | "alpnprotocols"))
                        {
                            return false;
                        }
                        let empty = matches!(v, toml::Value::String(t) if t.trim().is_empty());
                        if !empty {
                            return true;
                        }
                        KEEP_EMPTY.contains(&norm(k).as_str()) && !data_keys.contains(&norm(k))
                    });
                }
                for (k, v) in table.iter_mut() {
                    if DROP_EMPTY_ELEMS.contains(&norm(k).as_str())
                        && let toml::Value::Array(items) = v
                    {
                        items.retain(
                            |item| !matches!(item, toml::Value::String(t) if t.trim().is_empty()),
                        );
                    }
                    let child_free = free_form || FREE_FORM_KEYS.contains(&norm(k).as_str());
                    clean_toml_inner(v, child_free)?;
                }
            }
            toml::Value::Array(items) => {
                for item in items {
                    clean_toml_inner(item, free_form)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    clean_toml(&mut toml_value)?;
    toml_value
        .try_into::<TomlFileConfig>()
        .map_err(|error| {
            anyhow::anyhow!(
                "parse config file {}: {}",
                path.display(),
                sanitized_parse_error(&error)
            )
        })?
        .into_file_config()
        .with_context(|| format!("load Aerion TOML config file {}", path.display()))
}

pub fn load_mihomo_config(path: &Path) -> Result<MihomoConfig> {
    let text = read_config_text(path, "mihomo")?;
    ensure_config_nesting_bounded(&text)?;
    let mut config: MihomoConfig = parse_mihomo_yaml(&text).map_err(|error| {
        anyhow::anyhow!(
            "parse mihomo config file {}: {}",
            path.display(),
            sanitized_parse_error(&error)
        )
    })?;
    config.source_dir = path.parent().map(Path::to_path_buf);
    Ok(config)
}

pub fn load_xray_config(path: &Path) -> Result<XrayConfig> {
    let text = read_config_text(path, "xray")?;
    ensure_config_nesting_bounded(&text)?;
    serde_json::from_value(load_jsonc_value(&text)?).map_err(|error| {
        anyhow::anyhow!(
            "parse xray config file {}: {}",
            path.display(),
            sanitized_parse_error(&error)
        )
    })
}

pub fn load_singbox_config(path: &Path) -> Result<SingBoxConfig> {
    let text = read_config_text(path, "sing-box")?;
    ensure_config_nesting_bounded(&text)?;
    let mut config: SingBoxConfig =
        serde_json::from_value(load_jsonc_value(&text)?).map_err(|error| {
            anyhow::anyhow!(
                "parse sing-box config file {}: {}",
                path.display(),
                sanitized_parse_error(&error)
            )
        })?;
    config.source_dir = path.parent().map(Path::to_path_buf);
    Ok(config)
}

pub fn default_heartbeat_interval_secs() -> u64 {
    30
}

pub fn default_protocol() -> String {
    "anytls".to_string()
}

pub fn default_udp() -> bool {
    true
}

pub fn default_cc_rx() -> String {
    "0".to_string()
}

pub fn default_hy2_congestion_control() -> String {
    "bbr".to_string()
}

pub fn default_hy2_auth_timeout_secs() -> u64 {
    10
}

pub fn default_tuic_udp_relay_mode() -> String {
    "native".to_string()
}

pub fn default_mieru_username() -> String {
    "default".to_string()
}

pub fn default_mieru_transport() -> String {
    "tcp".to_string()
}

impl TomlFileConfig {
    fn into_file_config(mut self) -> Result<FileConfig> {
        // audit20 L07: empty-string/empty-list placeholders take
        // the field default on the native TOML surface too.
        fn fill(value: &mut String, default: fn() -> String) {
            if value.trim().is_empty() {
                *value = default();
            }
        }
        for client in self.client.iter_mut().chain(self.clients.iter_mut()) {
            fill(&mut client.protocol, default_protocol);
            fill(&mut client.username, default_mieru_username);
            fill(
                &mut client.congestion_control,
                default_hy2_congestion_control,
            );
            fill(
                &mut client.quic_congestion_control,
                default_naive_quic_congestion_control,
            );
            fill(&mut client.udp_relay_mode, default_tuic_udp_relay_mode);
            fill(&mut client.transport, default_mieru_transport);
            if client.padding_scheme.is_empty() {
                client.padding_scheme = PaddingScheme::default_lines();
            }
        }
        for server in self.server.iter_mut().chain(self.servers.iter_mut()) {
            fill(&mut server.protocol, default_protocol);
            fill(&mut server.username, default_mieru_username);
            fill(
                &mut server.congestion_control,
                default_hy2_congestion_control,
            );
            fill(
                &mut server.quic_congestion_control,
                default_naive_quic_congestion_control,
            );
            fill(&mut server.udp_relay_mode, default_tuic_udp_relay_mode);
            fill(&mut server.transport, default_mieru_transport);
            // audit21 L06: cc_rx "" rejected non-hy2 servers.
            fill(&mut server.cc_rx, default_cc_rx);
            if server.padding_scheme.is_empty() {
                server.padding_scheme = PaddingScheme::default_lines();
            }
        }
        if let Some(client) = &self.client {
            client.validate()?;
        }
        if let Some(server) = &self.server {
            server.validate()?;
        }
        for client in &self.clients {
            client.validate()?;
        }
        for server in &self.servers {
            server.validate()?;
        }
        let mode = self.mode.as_deref().map(str::trim).map(str::to_string);
        match mode.as_deref() {
            Some(mode) if mode.eq_ignore_ascii_case("client") => {
                ensure!(
                    self.server.is_none() && self.clients.is_empty() && self.servers.is_empty(),
                    "mode = \"client\" must use a single [client] profile"
                );
                Ok(FileConfig::Client {
                    client: self.client.context("mode = \"client\" requires [client]")?,
                })
            }
            Some(mode) if mode.eq_ignore_ascii_case("server") => {
                ensure!(
                    self.client.is_none() && self.clients.is_empty() && self.servers.is_empty(),
                    "mode = \"server\" must use a single [server] profile"
                );
                Ok(FileConfig::Server {
                    server: self.server.context("mode = \"server\" requires [server]")?,
                })
            }
            Some(mode) => bail!("unsupported Aerion config mode: {mode}"),
            None => {
                let mut clients = self.clients;
                if let Some(client) = self.client {
                    clients.insert(0, client);
                }
                let mut servers = self.servers;
                if let Some(server) = self.server {
                    servers.insert(0, server);
                }
                ensure!(
                    !clients.is_empty() || !servers.is_empty(),
                    "Aerion TOML config has no [client], [server], [[clients]], or [[servers]] profiles"
                );
                Ok(FileConfig::Aerion(AerionFileConfig { clients, servers }))
            }
        }
    }
}

fn is_yaml(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| {
            extension.eq_ignore_ascii_case("yaml") || extension.eq_ignore_ascii_case("yml")
        })
        .unwrap_or(false)
}

fn is_json(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| {
            extension.eq_ignore_ascii_case("json") || extension.eq_ignore_ascii_case("jsonc")
        })
        .unwrap_or(false)
}

enum JsonProxyFormat {
    Xray,
    SingBox,
}

fn detect_json_proxy_format(value: &Value) -> Result<JsonProxyFormat> {
    let outbounds = value
        .get("outbounds")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let inbounds = value
        .get("inbounds")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    ensure!(
        !outbounds.is_empty() || !inbounds.is_empty(),
        "JSON proxy config is missing inbounds/outbounds arrays"
    );
    // audit18 L23: placeholder type/protocol (null/empty) does
    // not count toward either format.
    let has_data = |entry: &Value, key: &str| {
        entry.get(key).is_some_and(|value| {
            !value.is_null() && value.as_str().is_none_or(|s| !s.trim().is_empty())
        })
    };
    let has_singbox_shape = outbounds
        .iter()
        .chain(inbounds.iter())
        .any(|entry| has_data(entry, "type"));
    let has_xray = outbounds
        .iter()
        .chain(inbounds.iter())
        .any(|entry| has_data(entry, "protocol"));
    match (has_xray, has_singbox_shape) {
        (true, false) => Ok(JsonProxyFormat::Xray),
        (false, true) => Ok(JsonProxyFormat::SingBox),
        (true, true) => {
            bail!("JSON config mixes xray protocol outbounds and sing-box type outbounds")
        }
        (false, false) => {
            bail!("JSON config outbounds have neither xray protocol nor sing-box type fields")
        }
    }
}

fn load_jsonc_value(text: &str) -> Result<Value> {
    let stripped = strip_json_trailing_commas(&strip_json_comments(text));
    if let Some(key) = find_duplicate_json_key(&stripped) {
        bail!("duplicate JSON key {key:?} in config");
    }
    let mut value: Value = serde_json::from_str(&stripped).context("parse JSON/JSONC")?;
    clean_json_placeholders(&mut value);
    Ok(value)
}

/// audit20 L07: placeholder = absent (docs promise) at the
/// Value layer: null entries are removed recursively (container/
/// string/section nulls then take their field defaults, required
/// fields still fail as missing), and an empty placeholder whose
/// alias twin (same name modulo -/_/case) carries data is removed
/// so serde alias duplicate-field cannot misfire.
pub fn clean_json_placeholders(value: &mut Value) {
    clean_json_inner(value, false, false, false);
}

fn clean_json_inner(value: &mut Value, free_form: bool, keep_elements: bool, in_rules: bool) {
    fn placeholder(v: &Value) -> bool {
        match v {
            Value::Null => true,
            Value::String(t) => t.trim().is_empty(),
            Value::Array(items) => items.iter().all(placeholder),
            Value::Object(map) => map.values().all(placeholder),
            _ => false,
        }
    }
    fn norm_key(k: &str) -> String {
        k.chars()
            .filter(|c| *c != '-' && *c != '_')
            .flat_map(|c| c.to_lowercase())
            .collect()
    }
    const FREE_FORM_KEYS: &[&str] = &[
        "headers",
        "extraheaders",
        "httpheaders",
        "pluginopts",
        "metadata",
        "httpheader",
        "masquerade",
        "header",
    ];
    match value {
        Value::Object(map) => {
            if !free_form {
                let data_keys: std::collections::HashSet<String> = map
                    .iter()
                    .filter(|(_, v)| !placeholder(v))
                    .map(|(k, _)| norm_key(k))
                    .collect();
                let is_route_rule = in_rules
                    || map.keys().any(|k| {
                        matches!(
                            norm_key(k).as_str(),
                            "outbound" | "outboundtag" | "balancertag" | "action"
                        )
                    });
                map.retain(|k, v| {
                    let key_norm = norm_key(k);
                    // audit22 M2/L06: explicit containers and
                    // written route conditions survive cleaning
                    // so downstream guards can reject them.
                    is_explicit_container_key(&key_norm)
                        || (is_route_rule && is_route_condition_key(&key_norm))
                        || !(v.is_null()
                            || matches!(v, Value::String(t) if t.trim().is_empty())
                            || matches!(v, Value::Array(items) if items.is_empty())
                            || (placeholder(v) && data_keys.contains(&key_norm)))
                });
            }
            let is_route_rule = in_rules
                || map.keys().any(|k| {
                    matches!(
                        norm_key(k).as_str(),
                        "outbound" | "outboundtag" | "balancertag" | "action"
                    )
                });
            for (k, v) in map.iter_mut() {
                let key_norm = norm_key(k);
                let child_free = free_form || FREE_FORM_KEYS.contains(&key_norm.as_str());
                let child_keep = (is_explicit_container_key(&key_norm)
                    || (is_route_rule && is_route_condition_key(&key_norm)))
                    && v.is_array();
                let child_rules = key_norm == "rules";
                clean_json_inner(v, child_free, child_keep, child_rules);
            }
        }
        Value::Array(items) => {
            if !free_form && !keep_elements {
                items.retain(|item| {
                    !item.is_null() && !matches!(item, Value::String(t) if t.trim().is_empty())
                });
            }
            for item in items {
                clean_json_inner(item, free_form, false, in_rules);
            }
        }
        _ => {}
    }
}

/// audit18 L22: first duplicate object key in a JSON text, if
/// any. serde_json Value keeps only the last duplicate, so a
/// double-written key silently shadows the earlier value.
/// String escapes are decoded so "a" and "\u0061" collide.
pub(crate) fn find_duplicate_json_key(text: &str) -> Option<String> {
    // audit19 M1: depth-capped (serde_json's own 128 limit) and
    // byte-based: a hostile/broken panel response of `[[[[...`
    // must not grow an unbounded frame stack or a Vec<char> copy
    // before serde gets to reject it. Past the cap we stop
    // scanning; serde rejects such input anyway.
    const MAX_DEPTH: usize = 128;
    enum Frame {
        Object {
            keys: std::collections::HashSet<String>,
            expecting_key: bool,
        },
        Array,
    }
    let bytes = text.as_bytes();
    let mut stack: Vec<Frame> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                // audit20 L01: only object keys are decoded;
                // value strings are skipped byte-wise so a huge
                // string value costs no allocation here.
                let is_key = matches!(
                    stack.last(),
                    Some(Frame::Object {
                        expecting_key: true,
                        ..
                    })
                );
                if !is_key {
                    i += 1;
                    while i < bytes.len() {
                        match bytes[i] {
                            b'\\' => i += 2,
                            b'"' => {
                                i += 1;
                                break;
                            }
                            _ => i += 1,
                        }
                    }
                    continue;
                }
                // audit22 L07: bounded key decoding -- keep a
                // 256-byte prefix + full length + rolling hash,
                // never materialise a panel-sized key. Lone
                // surrogates hash their code unit so they do
                // not collide with a literal replacement char.
                struct KeyAcc {
                    prefix: String,
                    len: usize,
                    hasher: std::collections::hash_map::DefaultHasher,
                }
                impl KeyAcc {
                    fn push(&mut self, ch: char) {
                        use std::hash::Hash;
                        // audit23 L07: hash the code point as u32
                        // with a domain tag, identical whether the
                        // char arrived literally or via \u escape
                        // (char.hash != u32.hash before).
                        0u8.hash(&mut self.hasher);
                        (ch as u32).hash(&mut self.hasher);
                        self.len += ch.len_utf8();
                        if self.prefix.len() < 256 {
                            self.prefix.push(ch);
                        }
                    }
                    fn push_code(&mut self, code: u32) {
                        use std::hash::Hash;
                        if let Some(ch) = char::from_u32(code) {
                            self.push(ch);
                            return;
                        }
                        // Lone surrogate: distinct domain so it
                        // cannot collide with literal U+FFFD.
                        1u8.hash(&mut self.hasher);
                        code.hash(&mut self.hasher);
                        let ch = '\u{fffd}';
                        self.len += ch.len_utf8();
                        if self.prefix.len() < 256 {
                            self.prefix.push(ch);
                        }
                    }
                }
                let mut decoded = KeyAcc {
                    prefix: String::new(),
                    len: 0,
                    hasher: std::collections::hash_map::DefaultHasher::new(),
                };
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => {
                            i += 1;
                            match bytes.get(i) {
                                Some(b'n') => decoded.push('\n'),
                                Some(b't') => decoded.push('\t'),
                                Some(b'r') => decoded.push('\r'),
                                Some(b'b') => decoded.push('\u{8}'),
                                Some(b'f') => decoded.push('\u{c}'),
                                Some(b'u') => {
                                    let hex = |from: usize| -> Option<u32> {
                                        let slice = bytes.get(from..from + 4)?;
                                        std::str::from_utf8(slice)
                                            .ok()
                                            .and_then(|h| u32::from_str_radix(h, 16).ok())
                                    };
                                    let mut code = hex(i + 1).unwrap_or(0xfffd);
                                    i += 4;
                                    if (0xd800..0xdc00).contains(&code)
                                        && bytes.get(i + 1) == Some(&b'\\')
                                        && bytes.get(i + 2) == Some(&b'u')
                                        && let Some(low) = hex(i + 3)
                                        && (0xdc00..0xe000).contains(&low)
                                    {
                                        code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                                        i += 6;
                                    }
                                    decoded.push_code(code);
                                }
                                Some(other) => decoded.push(*other as char),
                                None => {}
                            }
                            i += 1;
                        }
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => {
                            // Copy one UTF-8 sequence verbatim so a
                            // literal key collides with its \u form.
                            let rest = &text[i..];
                            let ch = rest.chars().next().unwrap_or('\u{fffd}');
                            decoded.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                }
                if let Some(Frame::Object {
                    keys,
                    expecting_key,
                }) = stack.last_mut()
                    && *expecting_key
                {
                    // audit20 L01: store a bounded identity
                    // (prefix + length + hash) for long keys so
                    // the set cannot pin panel-sized strings;
                    // the returned name is likewise bounded.
                    let identity = if decoded.len > 256 {
                        use std::hash::Hasher;
                        format!(
                            "{}…(len {}, hash {:016x})",
                            decoded.prefix.chars().take(64).collect::<String>(),
                            decoded.len,
                            decoded.hasher.finish()
                        )
                    } else {
                        decoded.prefix.clone()
                    };
                    if !keys.insert(identity.clone()) {
                        return Some(identity);
                    }
                    *expecting_key = false;
                }
            }
            b'{' => {
                if stack.len() >= MAX_DEPTH {
                    return None;
                }
                stack.push(Frame::Object {
                    keys: std::collections::HashSet::new(),
                    expecting_key: true,
                });
                i += 1;
            }
            b'[' => {
                if stack.len() >= MAX_DEPTH {
                    return None;
                }
                stack.push(Frame::Array);
                i += 1;
            }
            b'}' | b']' => {
                stack.pop();
                i += 1;
            }
            b',' => {
                if let Some(Frame::Object { expecting_key, .. }) = stack.last_mut() {
                    *expecting_key = true;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn strip_json_trailing_commas(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut output = String::with_capacity(text.len());
    let mut in_string = false;
    let mut escaped = false;
    for (index, ch) in chars.iter().enumerate() {
        if in_string {
            output.push(*ch);
            if escaped {
                escaped = false;
            } else if *ch == '\\' {
                escaped = true;
            } else if *ch == '"' {
                in_string = false;
            }
            continue;
        }
        if *ch == '"' {
            in_string = true;
            output.push(*ch);
            continue;
        }
        if *ch == ','
            && chars[index + 1..]
                .iter()
                .find(|next| !next.is_whitespace())
                .is_some_and(|next| *next == '}' || *next == ']')
        {
            continue;
        }
        output.push(*ch);
    }
    output
}

fn strip_json_comments(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;
    while let Some(ch) = chars.next() {
        if in_string {
            output.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            output.push(ch);
            continue;
        }
        if ch == '/' {
            match chars.peek().copied() {
                Some('/') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if next == '\n' {
                            output.push('\n');
                            break;
                        }
                    }
                }
                Some('*') => {
                    chars.next();
                    // A block comment separates tokens; deleting it
                    // outright would splice `tru/**/e` into `true`.
                    output.push(' ');
                    let mut prev = '\0';
                    for next in chars.by_ref() {
                        if next == '\n' {
                            output.push('\n');
                        }
                        if prev == '*' && next == '/' {
                            break;
                        }
                        prev = next;
                    }
                }
                _ => output.push(ch),
            }
        } else {
            output.push(ch);
        }
    }
    output
}

#[cfg(test)]
mod tests;
