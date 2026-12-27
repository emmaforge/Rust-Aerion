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

#[derive(Debug)]
pub enum FileConfig {
    Client { client: ClientFileConfig },
    Server { server: ServerFileConfig },
    Aerion(AerionFileConfig),
    Mihomo(MihomoConfig),
    Xray(XrayConfig),
    SingBox(SingBoxConfig),
}

#[derive(Debug, Deserialize)]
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

#[derive(Debug)]
pub struct AerionFileConfig {
    pub clients: Vec<ClientFileConfig>,
    pub servers: Vec<ServerFileConfig>,
}

#[derive(Debug, Deserialize)]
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

#[derive(Debug, Deserialize)]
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
}

/// Cap on operator config files. Configs are operator-trusted,
/// but a wrong path (log file, core dump, FIFO) must fail fast
/// instead of OOMing or hanging startup; 16 MiB holds tens of
/// thousands of nodes/users.
pub(crate) const MAX_CONFIG_FILE_LEN: usize = 16 * 1024 * 1024;

fn read_config_text(path: &Path, kind: &str) -> Result<String> {
    crate::io_util::read_regular_file_to_string_capped(path, MAX_CONFIG_FILE_LEN).with_context(
        || {
            if kind.is_empty() {
                format!("read config file {}", path.display())
            } else {
                format!("read {kind} config file {}", path.display())
            }
        },
    )
}

pub fn load_config(path: &Path) -> Result<FileConfig> {
    let text = read_config_text(path, "")?;
    if is_yaml(path) {
        let mut config: MihomoConfig = serde_yaml::from_str(&text)
            .with_context(|| format!("parse mihomo config file {}", path.display()))?;
        config.source_dir = path.parent().map(Path::to_path_buf);
        return Ok(FileConfig::Mihomo(config));
    }
    if is_json(path) {
        let json = load_jsonc_value(&text)
            .with_context(|| format!("parse json/jsonc config file {}", path.display()))?;
        return match detect_json_proxy_format(&json)? {
            JsonProxyFormat::Xray => serde_json::from_value(json)
                .map(FileConfig::Xray)
                .with_context(|| format!("parse xray config file {}", path.display())),
            JsonProxyFormat::SingBox => {
                let mut config: SingBoxConfig = serde_json::from_value(json)
                    .with_context(|| format!("parse sing-box config file {}", path.display()))?;
                config.source_dir = path.parent().map(Path::to_path_buf);
                Ok(FileConfig::SingBox(config))
            }
        };
    }
    toml::from_str::<TomlFileConfig>(&text)
        .with_context(|| format!("parse config file {}", path.display()))?
        .into_file_config()
        .with_context(|| format!("load Aerion TOML config file {}", path.display()))
}

pub fn load_mihomo_config(path: &Path) -> Result<MihomoConfig> {
    let text = read_config_text(path, "mihomo")?;
    let mut config: MihomoConfig = serde_yaml::from_str(&text)
        .with_context(|| format!("parse mihomo config file {}", path.display()))?;
    config.source_dir = path.parent().map(Path::to_path_buf);
    Ok(config)
}

pub fn load_xray_config(path: &Path) -> Result<XrayConfig> {
    let text = read_config_text(path, "xray")?;
    serde_json::from_value(load_jsonc_value(&text)?)
        .with_context(|| format!("parse xray config file {}", path.display()))
}

pub fn load_singbox_config(path: &Path) -> Result<SingBoxConfig> {
    let text = read_config_text(path, "sing-box")?;
    let mut config: SingBoxConfig = serde_json::from_value(load_jsonc_value(&text)?)
        .with_context(|| format!("parse sing-box config file {}", path.display()))?;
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
    fn into_file_config(self) -> Result<FileConfig> {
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
    let has_sing_box = outbounds
        .iter()
        .chain(inbounds.iter())
        .any(|entry| entry.get("type").is_some());
    let has_xray = outbounds
        .iter()
        .chain(inbounds.iter())
        .any(|entry| entry.get("protocol").is_some());
    match (has_xray, has_sing_box) {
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
    serde_json::from_str(&strip_json_comments(text)).context("parse JSON/JSONC")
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
