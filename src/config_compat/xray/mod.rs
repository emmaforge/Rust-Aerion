use crate::client::ClientConfig;
use crate::config_compat::mihomo::OneOrManyStrings;
use crate::http_connect::HttpProxyClientConfig;
use crate::hysteria2::{Hysteria2ClientConfig, Hysteria2ServerConfig};
use crate::mieru::{MieruClientConfig, MieruServerConfig, MieruTransport, MieruUser};
use crate::padding::PaddingScheme;
use crate::reality::{
    RealityClientConfig, RealityFallbackLimit, RealityServerConfig, parse_reality_client_version,
};
use crate::router::RouteClientConfig;
use crate::routing::{
    DomainMatcher, IpCidr, PortRange, RouteDecision, RouteNetwork, RouteRule, RouteTable,
};
use crate::server::ServerConfig;
use crate::shadowsocks::{ShadowsocksClientConfig, ShadowsocksServerConfig};
use crate::socks::SocksProxyClientConfig;
use crate::tcp_http_header::TcpHttpHeaderOptions;
use crate::tls_ech::{TlsEchServerKeys, tls_ech_from_compat_reference};
use crate::trojan::{TrojanClientConfig, TrojanServerConfig};
use crate::tun::{TunConfig, socks_proxy_url};
use crate::utls::{UtlsFingerprint, deserialize_optional_fingerprint};
use crate::vless::{VlessClientConfig, VlessServerConfig};
use crate::vless_transport::{VlessTransportConfig, VlessTransportKind};
use crate::vmess::{VmessClientConfig, VmessServerConfig, ensure_vmess_packet_encoding};
use anyhow::{Context, Result, bail, ensure};
use serde::de;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use crate::config_compat::common::{
    alpn_explicit_empty, alpn_values, deserialize_optional_u16, parse_listen_ip,
};

/// A value equal to the xray default placeholder for its field:
/// null, `false`, numeric `0`, empty/whitespace string, or a
/// container whose every element is itself a placeholder.
/// Panel generators routinely emit these (`ocspStapling: 0`,
/// `sockopt: {"mark": 0, "tcpFastOpen": false}`,
/// `userLevel: 0`, `sniffing: {"enabled": false}`); rejecting
/// them made stock xray profiles fail to load, while honouring
/// a non-default value we do not implement must stay an error.
/// This is deliberately narrower than "ignore false/0": callers
/// apply it to known-default fields and to unknown-field maps
/// (where a placeholder carries no behaviour to drop), never to
/// a field whose false/0 is itself a meaningful setting.
fn value_is_default_placeholder(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(value) => !value,
        Value::Number(value) => value.as_f64().is_some_and(|value| value == 0.0),
        Value::String(value) => value.trim().is_empty(),
        Value::Array(values) => values.iter().all(value_is_default_placeholder),
        Value::Object(values) => values.values().all(value_is_default_placeholder),
    }
}

fn option_value_is_default_placeholder(value: Option<&Value>) -> bool {
    value.is_none_or(value_is_default_placeholder)
}

/// Unknown-field check for the xray surface: fields carrying
/// data fail (fail-loud subset, see docs/limitations.md), but
/// default placeholders (`"level": 0`, `"sniffing":
/// {"enabled": false}`) count as absent.
fn ensure_no_extra_fields(owner: &str, extra: &Map<String, Value>) -> Result<()> {
    let unsupported = extra
        .iter()
        .filter(|(_, value)| !value_is_default_placeholder(value))
        .map(|(key, _)| key)
        .collect::<Vec<_>>();
    ensure!(
        unsupported.is_empty(),
        "{owner} has unsupported fields {unsupported:?}"
    );
    Ok(())
}

/// Merge two spellings/sources of the same text field. Empty
/// counts as absent (fallback applies); two different
/// non-empty values are ambiguous and fail instead of one
/// silently winning. Values are compared exactly (credentials
/// may legitimately contain spaces); callers trim first for
/// non-credential fields where that is wanted.
fn merge_optional_text(
    owner: &str,
    field: &str,
    primary: Option<String>,
    fallback: Option<String>,
) -> Result<Option<String>> {
    let primary = primary.filter(|value| !value.is_empty());
    let fallback = fallback.filter(|value| !value.is_empty());
    match (primary, fallback) {
        (Some(primary), Some(fallback)) => {
            ensure!(
                primary == fallback,
                "{owner} sets {field} in two places with different values; keep one"
            );
            Ok(Some(primary))
        }
        (Some(primary), None) => Ok(Some(primary)),
        (None, fallback) => Ok(fallback),
    }
}

/// Like `merge_optional_text`, but whitespace-only counts as
/// absent and the result is trimmed. For hosts, methods, flows
/// and other non-credential fields.
fn merge_optional_trimmed_text(
    owner: &str,
    field: &str,
    primary: Option<String>,
    fallback: Option<String>,
) -> Result<Option<String>> {
    let trim = |value: Option<String>| {
        value
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    merge_optional_text(owner, field, trim(primary), trim(fallback))
}

/// Validate an outbound peer address/port at config load
/// instead of first dial: non-empty host without whitespace
/// or list separators, port non-zero.
fn validate_xray_peer(owner: &str, address: &str, port: u16) -> Result<String> {
    let address = address.trim();
    ensure!(
        !address.is_empty() && !address.contains(char::is_whitespace) && !address.contains(','),
        "{owner} has invalid server address {address:?}"
    );
    ensure!(port != 0, "{owner} has server port 0");
    Ok(address.to_string())
}

/// Merge nested (servers/vnext) and flat peer ports; 0 counts
/// as absent, distinct non-zero values conflict.
fn merge_peer_port(owner: &str, nested: u16, flat: Option<u16>) -> Result<u16> {
    let flat = flat.filter(|port| *port != 0);
    match (nested, flat) {
        (0, Some(flat)) => Ok(flat),
        (nested, Some(flat)) => {
            ensure!(
                nested == flat,
                "{owner} sets port in two places with different values; keep one"
            );
            Ok(nested)
        }
        (nested, None) => Ok(nested),
    }
}

/// Dedupe extra client credentials against the primary and
/// each other, preserving order. Never logs the credential.
fn dedupe_extra_credentials(owner: &str, primary: &str, users: Vec<String>) -> Vec<String> {
    let before = users.len();
    let mut seen = std::collections::HashSet::new();
    seen.insert(primary.to_string());
    let users = users
        .into_iter()
        .filter(|user| seen.insert(user.clone()))
        .collect::<Vec<_>>();
    if users.len() != before {
        tracing::warn!("{owner} has duplicate client credentials; deduplicated");
    }
    users
}

fn deserialize_optional_address<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<Value>::deserialize(deserializer)?;
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(Value::Array(values)) => {
            let mut parts = Vec::new();
            for value in values {
                match value {
                    Value::String(value) => parts.push(value),
                    other => {
                        return Err(de::Error::custom(format!(
                            "address array must contain strings, got {other}"
                        )));
                    }
                }
            }
            Ok(Some(parts.join(",")))
        }
        Some(other) => Err(de::Error::custom(format!(
            "address must be a string or string array, got {other}"
        ))),
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayConfig {
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default"
    )]
    pub inbounds: Vec<XrayInbound>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default"
    )]
    pub outbounds: Vec<XrayOutbound>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default"
    )]
    pub routing: XrayRoutingConfig,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayConfig").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayRoutingConfig {
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default"
    )]
    pub rules: Vec<XrayRoutingRule>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default"
    )]
    pub balancers: Vec<XrayBalancer>,
    #[serde(default, rename = "domainStrategy", alias = "domain_strategy")]
    pub domain_strategy: Option<String>,
    #[serde(default, rename = "domainMatcher", alias = "domain_matcher")]
    pub domain_matcher: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayRoutingConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayRoutingConfig").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayRoutingRule {
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default, rename = "outboundTag", alias = "outbound_tag")]
    pub outbound_tag: String,
    #[serde(default, rename = "balancerTag", alias = "balancer_tag")]
    pub balancer_tag: String,
    // audit22 M2: Option so written-empty [] is distinguishable
    // from absent for the catch-all guard.
    #[serde(default)]
    pub domain: Option<Vec<String>>,
    #[serde(default)]
    pub ip: Option<Vec<String>>,
    #[serde(default)]
    pub port: Option<Value>,
    #[serde(default, rename = "sourcePort", alias = "source_port")]
    pub source_port: Option<Value>,
    #[serde(default, rename = "localPort", alias = "local_port")]
    pub local_port: Option<Value>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, rename = "sourceIP", alias = "source", alias = "source_ip")]
    pub source_ip: Option<Value>,
    #[serde(default, rename = "localIP", alias = "local_ip")]
    pub local_ip: Option<Value>,
    #[serde(default)]
    pub user: Option<Value>,
    #[serde(default, rename = "vlessRoute", alias = "vless_route")]
    pub vless_route: Option<Value>,
    #[serde(default, rename = "inboundTag", alias = "inbound_tag")]
    pub inbound_tag: Option<Value>,
    #[serde(default)]
    pub protocol: Option<Value>,
    #[serde(default)]
    pub attrs: Option<Value>,
    #[serde(default)]
    pub process: Option<Value>,
    #[serde(default, rename = "ruleTag", alias = "rule_tag")]
    pub rule_tag: Option<Value>,
    #[serde(default)]
    pub webhook: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayRoutingRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayRoutingRule").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayBalancer {
    pub tag: String,
    #[serde(default)]
    pub selector: Vec<String>,
    #[serde(default, rename = "fallbackTag", alias = "fallback_tag")]
    pub fallback_tag: String,
    #[serde(default)]
    pub strategy: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayBalancer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayBalancer").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayInbound {
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_u16")]
    pub port: Option<u16>,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub settings: XrayOutboundSettings,
    #[serde(default, rename = "streamSettings")]
    pub stream_settings: XrayStreamSettings,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayInbound").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct XrayOutbound {
    pub tag: Option<String>,
    pub protocol: String,
    pub settings: XrayOutboundSettings,
    pub stream_settings: XrayStreamSettings,
    pub mux: Option<XrayMuxOptions>,
    pub decode_error: Option<String>,
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayOutbound").finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct XrayOutboundDecoded {
    #[serde(default)]
    tag: Option<String>,
    protocol: String,
    #[serde(default)]
    settings: XrayOutboundSettings,
    #[serde(default, rename = "streamSettings")]
    stream_settings: XrayStreamSettings,
    #[serde(default)]
    mux: Option<XrayMuxOptions>,
    #[serde(flatten)]
    extra: Map<String, Value>,
}

impl<'de> Deserialize<'de> for XrayOutbound {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let fields = Map::<String, Value>::deserialize(deserializer)?;
        let tag = fields
            .get("tag")
            .and_then(Value::as_str)
            .map(str::to_string);
        let protocol = fields
            .get("protocol")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let decoded = serde_json::from_value::<XrayOutboundDecoded>(Value::Object(fields));
        match decoded {
            Ok(decoded) => Ok(Self {
                tag: decoded.tag,
                protocol: decoded.protocol,
                settings: decoded.settings,
                stream_settings: decoded.stream_settings,
                mux: decoded.mux,
                decode_error: None,
                extra: decoded.extra,
            }),
            Err(error) => {
                if protocol.trim().is_empty() {
                    return Err(de::Error::custom(error));
                }
                Ok(Self {
                    tag,
                    protocol,
                    settings: XrayOutboundSettings::default(),
                    stream_settings: XrayStreamSettings::default(),
                    mux: None,
                    decode_error: Some(error.to_string()),
                    extra: Map::new(),
                })
            }
        }
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayOutboundSettings {
    #[serde(default)]
    pub version: Option<u8>,
    // TUN settings.address is commonly an array of CIDRs in
    // xray/sing-box-shaped profiles; accept string or string
    // array (joined with commas, split again by the TUN path).
    // Non-TUN consumers reject a comma/whitespace address in
    // peer validation instead of dialing it.
    #[serde(default, deserialize_with = "deserialize_optional_address")]
    pub address: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub auth: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default, rename = "pass")]
    pub pass: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, rename = "domainStrategy", alias = "domain_strategy")]
    pub domain_strategy: Option<String>,
    #[serde(default)]
    pub redirect: Option<String>,
    #[serde(default, rename = "userLevel", alias = "user_level")]
    pub user_level: Option<Value>,
    #[serde(default)]
    pub response: Option<Value>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default, rename = "packetEncoding", alias = "packet_encoding")]
    pub packet_encoding: Option<String>,
    #[serde(default)]
    pub security: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub decryption: Option<String>,
    #[serde(default, rename = "alterId", alias = "alter_id")]
    pub alter_id: Option<u16>,
    #[serde(
        default,
        alias = "users",
        deserialize_with = "crate::config_compat::common::deserialize_explicit_users"
    )]
    pub clients: Vec<XrayUser>,
    #[serde(default)]
    pub fallbacks: Vec<Value>,
    #[serde(default)]
    pub vnext: Vec<XrayVnext>,
    #[serde(default)]
    pub servers: Vec<XrayServer>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayOutboundSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XrayOutboundSettings")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct XrayVnext {
    pub address: String,
    pub port: u16,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_explicit_users"
    )]
    pub users: Vec<XrayUser>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayVnext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XrayVnext").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayUser {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub auth: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub encryption: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default, rename = "packetEncoding", alias = "packet_encoding")]
    pub packet_encoding: Option<String>,
    #[serde(default)]
    pub security: Option<String>,
    #[serde(default, rename = "alterId", alias = "alter_id")]
    pub alter_id: Option<u16>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XrayUser").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayServer {
    pub address: String,
    pub port: u16,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_explicit_users"
    )]
    pub users: Vec<XrayHttpUser>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XrayServer").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayHttpUser {
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default, rename = "pass")]
    pub pass: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayHttpUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayHttpUser").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct XrayStreamSettings {
    #[serde(default = "default_tcp_network")]
    pub network: String,
    #[serde(default)]
    pub security: String,
    #[serde(
        default,
        rename = "rawSettings",
        alias = "raw_settings",
        alias = "tcpSettings",
        alias = "tcp_settings"
    )]
    pub raw_settings: Option<Value>,
    #[serde(
        default,
        rename = "kcpSettings",
        alias = "kcp_settings",
        alias = "mkcpSettings",
        alias = "mKCPSettings",
        alias = "mkcp_settings"
    )]
    pub kcp_settings: Option<Value>,
    #[serde(default, rename = "quicSettings", alias = "quic_settings")]
    pub quic_settings: Option<Value>,
    #[serde(default, rename = "dsSettings", alias = "ds_settings")]
    pub ds_settings: Option<Value>,
    #[serde(default)]
    pub sockopt: Option<Value>,
    #[serde(default, rename = "hysteriaSettings", alias = "hysteria_settings")]
    pub hysteria_settings: Option<XrayHysteriaSettings>,
    #[serde(default)]
    pub finalmask: Option<XrayFinalMask>,
    #[serde(default, rename = "tlsSettings", alias = "tls_settings")]
    pub tls_settings: Option<XrayTlsSettings>,
    #[serde(default, rename = "realitySettings", alias = "reality_settings")]
    pub reality_settings: Option<XrayRealitySettings>,
    #[serde(default, rename = "wsSettings", alias = "ws_settings")]
    pub ws_settings: Option<XrayWsSettings>,
    #[serde(
        default,
        rename = "httpupgradeSettings",
        alias = "httpUpgradeSettings",
        alias = "http_upgrade_settings"
    )]
    pub http_upgrade_settings: Option<XrayHttpUpgradeSettings>,
    #[serde(default, rename = "grpcSettings", alias = "grpc_settings")]
    pub grpc_settings: Option<XrayGrpcSettings>,
    #[serde(
        default,
        rename = "httpSettings",
        alias = "h2Settings",
        alias = "http_settings",
        alias = "h2_settings"
    )]
    pub http_settings: Option<XrayHttpSettings>,
    #[serde(default, rename = "xhttpSettings", alias = "xhttp_settings")]
    pub xhttp_settings: Option<XrayXhttpSettings>,
    #[serde(
        default,
        rename = "splithttpSettings",
        alias = "splitHTTPSettings",
        alias = "splitHttpSettings",
        alias = "split_http_settings"
    )]
    pub split_http_settings: Option<XrayXhttpSettings>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayStreamSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayStreamSettings").finish_non_exhaustive()
    }
}

impl Default for XrayStreamSettings {
    fn default() -> Self {
        Self {
            network: default_tcp_network(),
            security: String::new(),
            raw_settings: None,
            kcp_settings: None,
            quic_settings: None,
            ds_settings: None,
            sockopt: None,
            hysteria_settings: None,
            finalmask: None,
            tls_settings: None,
            reality_settings: None,
            ws_settings: None,
            http_upgrade_settings: None,
            grpc_settings: None,
            http_settings: None,
            xhttp_settings: None,
            split_http_settings: None,
            extra: Map::new(),
        }
    }
}

impl XrayUser {
    /// Known user fields carrying data. Default spellings count
    /// as absent: `encryption: "none"`, `security: "auto"`
    /// (VMess default), `alterId: 0`, empty strings.
    fn present_fields(&self) -> Vec<&'static str> {
        let mut fields = Vec::new();
        if option_text_has_data(&self.id) {
            fields.push("id");
        }
        if option_text_has_data(&self.password) {
            fields.push("password");
        }
        if option_text_has_data(&self.auth) {
            fields.push("auth");
        }
        if option_text_has_data(&self.method) {
            fields.push("method");
        }
        if option_text_has_data(&self.encryption)
            && !self
                .encryption
                .as_deref()
                .map(str::trim)
                .is_some_and(|value| value.eq_ignore_ascii_case("none"))
        {
            fields.push("encryption");
        }
        if option_text_has_data(&self.flow) {
            fields.push("flow");
        }
        if option_text_has_data(&self.packet_encoding) {
            fields.push("packetEncoding");
        }
        if option_text_has_data(&self.security)
            && !self
                .security
                .as_deref()
                .map(str::trim)
                .is_some_and(|value| value.eq_ignore_ascii_case("auto"))
        {
            fields.push("security");
        }
        if self.alter_id.is_some_and(|alter_id| alter_id != 0) {
            fields.push("alterId");
        }
        fields
    }

    /// Reject known user fields the selected protocol does not
    /// consume (Trojan client `flow`, VMess client `security`
    /// beyond the auto default, VLESS client `encryption` on an
    /// inbound, ...). Unknown fields are handled by the extra
    /// check; this covers known-but-misplaced fields.
    fn reject_irrelevant_fields(&self, owner: &str, protocol: &str, inbound: bool) -> Result<()> {
        let protocol = protocol.trim().to_ascii_lowercase();
        let allowed: &[&str] = match (inbound, protocol.as_str()) {
            (true, "anytls" | "any-tls") => &["id", "password"],
            (true, "shadowsocks" | "ss") => &["password", "method", "security"],
            (true, "hysteria" | "hysteria2" | "hy2") => &["auth", "password"],
            (true, "mieru") => &["id", "password", "auth"],
            (true, "trojan") => &["password"],
            (true, "vless") => &["id", "flow"],
            (true, "vmess") => &["id", "alterId"],
            (false, "vless") => &["id", "encryption", "flow", "packetEncoding"],
            (false, "vmess") => &["id", "security", "packetEncoding", "alterId"],
            _ => return Ok(()),
        };
        let irrelevant = self
            .present_fields()
            .into_iter()
            .filter(|field| !allowed.contains(field))
            .collect::<Vec<_>>();
        ensure!(
            irrelevant.is_empty(),
            "{owner} sets user fields this protocol does not use: {irrelevant:?}; remove them or fix the protocol"
        );
        Ok(())
    }
}

impl XrayOutboundSettings {
    fn reject_unsupported_extra_fields(&self, owner: &str) -> Result<()> {
        ensure_no_extra_fields(&format!("{owner} settings"), &self.extra)?;
        for (index, client) in self.clients.iter().enumerate() {
            ensure_no_extra_fields(&format!("{owner} settings.clients[{index}]"), &client.extra)?;
        }
        for (vnext_index, vnext) in self.vnext.iter().enumerate() {
            ensure_no_extra_fields(
                &format!("{owner} settings.vnext[{vnext_index}]"),
                &vnext.extra,
            )?;
            for (user_index, user) in vnext.users.iter().enumerate() {
                ensure_no_extra_fields(
                    &format!("{owner} settings.vnext[{vnext_index}].users[{user_index}]"),
                    &user.extra,
                )?;
            }
        }
        for (server_index, server) in self.servers.iter().enumerate() {
            ensure_no_extra_fields(
                &format!("{owner} settings.servers[{server_index}]"),
                &server.extra,
            )?;
            for (user_index, user) in server.users.iter().enumerate() {
                ensure_no_extra_fields(
                    &format!("{owner} settings.servers[{server_index}].users[{user_index}]"),
                    &user.extra,
                )?;
            }
        }
        Ok(())
    }

    /// Names of settings fields carrying data (empty strings,
    /// empty collections and zero-ish defaults do not count, so
    /// panel generators emitting blank fields stay compatible).
    fn present_fields(&self) -> Vec<&'static str> {
        let mut fields = Vec::new();
        if self.version.is_some_and(|version| version != 0) {
            fields.push("version");
        }
        if option_text_has_data(&self.address) {
            fields.push("address");
        }
        if self.port.is_some_and(|port| port != 0) {
            fields.push("port");
        }
        if option_text_has_data(&self.id) {
            fields.push("id");
        }
        if option_text_has_data(&self.password) {
            fields.push("password");
        }
        if option_text_has_data(&self.auth) {
            fields.push("auth");
        }
        if option_text_has_data(&self.user) {
            fields.push("user");
        }
        if option_text_has_data(&self.pass) {
            fields.push("pass");
        }
        if !self.headers.is_empty() {
            fields.push("headers");
        }
        if option_text_has_data(&self.network) {
            fields.push("network");
        }
        // "AsIs" is the xray default domain strategy everywhere
        // it appears (routing and freedom settings alike).
        if option_text_has_data(&self.domain_strategy)
            && !self
                .domain_strategy
                .as_deref()
                .map(str::trim)
                .is_some_and(|value| value.eq_ignore_ascii_case("AsIs"))
        {
            fields.push("domainStrategy");
        }
        if option_text_has_data(&self.redirect) {
            fields.push("redirect");
        }
        if !option_value_is_default_placeholder(self.user_level.as_ref()) {
            fields.push("userLevel");
        }
        if !option_value_is_default_placeholder(self.response.as_ref())
            && !matches!(
                self.response.as_ref(),
                Some(Value::Object(object))
                    if object.len() == 1
                        && object
                            .get("type")
                            .and_then(Value::as_str)
                            .is_some_and(|value| value.trim().eq_ignore_ascii_case("none"))
            )
        {
            fields.push("response");
        }
        if option_text_has_data(&self.flow) {
            fields.push("flow");
        }
        if option_text_has_data(&self.packet_encoding) {
            fields.push("packetEncoding");
        }
        if option_text_has_data(&self.security) {
            fields.push("security");
        }
        if option_text_has_data(&self.method) {
            fields.push("method");
        }
        if option_text_has_data(&self.decryption)
            && !self
                .decryption
                .as_deref()
                .map(str::trim)
                .is_some_and(|value| value.eq_ignore_ascii_case("none"))
        {
            fields.push("decryption");
        }
        if self.alter_id.is_some_and(|alter_id| alter_id != 0) {
            fields.push("alterId");
        }
        if !self.clients.is_empty() {
            fields.push("clients");
        }
        if !self.fallbacks.is_empty() {
            fields.push("fallbacks");
        }
        if !self.vnext.is_empty() {
            fields.push("vnext");
        }
        if !self.servers.is_empty() {
            fields.push("servers");
        }
        fields
    }

    /// Reject known settings fields that the selected protocol
    /// does not use; silently dropping them hides misplaced
    /// credentials/options (e.g. a password under the wrong
    /// protocol shape).
    fn reject_irrelevant_fields(&self, owner: &str, protocol: &str, inbound: bool) -> Result<()> {
        let protocol = protocol.trim().to_ascii_lowercase();
        let allowed: &[&str] = match (inbound, protocol.as_str()) {
            (true, "anytls" | "any-tls") => &["password", "clients"],
            (true, "shadowsocks" | "ss") => {
                &["clients", "method", "security", "password", "network"]
            }
            (true, "hysteria" | "hysteria2" | "hy2") => &["version", "clients", "auth", "password"],
            (true, "mieru") => &["clients", "user", "password", "auth", "network"],
            (true, "trojan") => &["clients", "fallbacks"],
            (true, "vless") => &["clients", "fallbacks", "decryption", "flow"],
            (true, "vmess") => &["clients", "alterId"],
            (false, "anytls" | "any-tls") => &["servers", "address", "port", "password"],
            (false, "mieru") => &["servers", "address", "port", "password", "user", "network"],
            (false, "http") => &["servers", "address", "port", "user", "pass", "headers"],
            (false, "socks" | "socks5") => &[
                "servers", "address", "port", "user", "pass", "network", "headers",
            ],
            // Flat peer shape only: fields the conversion does
            // not consume (password/auth/method on VLESS/VMess,
            // security/alterId on VLESS, flow on VMess) are
            // rejected, not copied into a user and dropped.
            (false, "vless") => &["vnext", "address", "port", "id", "flow", "packetEncoding"],
            (false, "vmess") => &[
                "vnext",
                "address",
                "port",
                "id",
                "security",
                "packetEncoding",
                "alterId",
            ],
            (false, "shadowsocks" | "ss") => &[
                "servers", "address", "port", "password", "method", "security", "network",
            ],
            (false, "trojan") => &["servers", "address", "port", "password"],
            (false, "hysteria" | "hysteria2" | "hy2") => {
                &["version", "servers", "address", "port", "password", "auth"]
            }
            // freedom/blackhole keep their dedicated empty-settings
            // check; unknown protocols error out in the dispatcher.
            _ => return Ok(()),
        };
        let irrelevant: Vec<&str> = self
            .present_fields()
            .into_iter()
            .filter(|field| !allowed.contains(field))
            .collect();
        ensure!(
            irrelevant.is_empty(),
            "{owner} settings sets fields this protocol does not use: {irrelevant:?}; remove them or fix the protocol"
        );
        Ok(())
    }

    fn reject_local_socks_fields(&self, owner: &str) -> Result<()> {
        self.reject_unsupported_extra_fields(owner)?;
        let auth = self.auth.as_deref().unwrap_or_default().trim();
        ensure!(
            auth.is_empty() || auth.eq_ignore_ascii_case("noauth"),
            "{owner} settings.auth requires an authenticated local SOCKS listener"
        );
        // Same placeholder rules as present_fields: version: 0 /
        // port: 0 / userLevel: 0 / domainStrategy: "AsIs" /
        // decryption: "none" are defaults, not settings.
        let fields = self
            .present_fields()
            .into_iter()
            .filter(|field| *field != "auth")
            .collect::<Vec<_>>();
        ensure!(
            fields.is_empty(),
            "{owner} settings has unsupported local SOCKS fields {fields:?}"
        );
        Ok(())
    }
}

impl XrayStreamSettings {
    /// `allow_tcp_http_header` is true only for protocols whose
    /// transport layer consumes `tcpSettings.header` (VLESS,
    /// VMess, Trojan). For every other protocol an HTTP header is
    /// an explicit error, never a silent bare-TCP downgrade.
    fn reject_unsupported_fields(
        &self,
        owner: &str,
        allow_tcp_http_header: bool,
        protocol: &str,
    ) -> Result<()> {
        ensure_no_extra_fields(&format!("{owner} streamSettings"), &self.extra)?;
        // Reject sub-objects that the selected network/security
        // does not use. The dangerous case is a forgotten
        // `security: "tls"` next to a full tlsSettings block:
        // without this check the inbound would start in
        // plaintext while the operator believes TLS is on.
        // Empty sub-objects ({}) count as unset for panel
        // generator compatibility.
        let protocol = protocol.trim().to_ascii_lowercase();
        let network = self.network.trim().to_ascii_lowercase();
        let security = self.security.trim().to_ascii_lowercase();
        let implied_tls = matches!(
            protocol.as_str(),
            "anytls" | "any-tls" | "hysteria" | "hysteria2" | "hy2"
        );
        let hysteria_transport =
            network == "hysteria" || matches!(protocol.as_str(), "hysteria" | "hysteria2" | "hy2");
        // Parse tcpSettings first so header camouflage on a
        // non-TCP network names the header instead of falling
        // through to the generic unselected-sub-object error.
        let header = self.tcp_http_header(owner)?;
        ensure!(
            header.is_none() || matches!(network.as_str(), "" | "tcp" | "raw"),
            "{owner} streamSettings tcpSettings.header type http requires network tcp/raw, got network={:?}; remove the header or fix network",
            self.network
        );
        for (field, present, selected) in [
            (
                "tlsSettings",
                self.tls_settings
                    .as_ref()
                    .is_some_and(|settings| !tls_settings_is_placeholder(settings)),
                security == "tls" || (implied_tls && security != "reality"),
            ),
            (
                "realitySettings",
                self.reality_settings
                    .as_ref()
                    .is_some_and(|settings| !reality_settings_is_placeholder(settings)),
                security == "reality",
            ),
            (
                "hysteriaSettings",
                self.hysteria_settings
                    .as_ref()
                    .is_some_and(|settings| !hysteria_settings_is_placeholder(settings)),
                hysteria_transport,
            ),
            (
                "finalmask",
                self.finalmask
                    .as_ref()
                    .is_some_and(|settings| !finalmask_is_placeholder(settings)),
                hysteria_transport,
            ),
            (
                "wsSettings",
                self.ws_settings
                    .as_ref()
                    .is_some_and(|settings| !ws_settings_is_placeholder(settings)),
                matches!(network.as_str(), "ws" | "websocket"),
            ),
            (
                "httpupgradeSettings",
                self.http_upgrade_settings
                    .as_ref()
                    .is_some_and(|settings| !http_upgrade_settings_is_placeholder(settings)),
                network == "httpupgrade",
            ),
            (
                "grpcSettings",
                self.grpc_settings
                    .as_ref()
                    .is_some_and(|settings| !grpc_settings_is_placeholder(settings)),
                network == "grpc",
            ),
            (
                "httpSettings",
                self.http_settings
                    .as_ref()
                    .is_some_and(|settings| !http_settings_is_placeholder(settings)),
                matches!(network.as_str(), "h2" | "http2" | "http"),
            ),
            (
                "xhttpSettings",
                self.xhttp_settings
                    .as_ref()
                    .is_some_and(|settings| !xhttp_settings_is_placeholder(settings)),
                matches!(network.as_str(), "xhttp" | "splithttp"),
            ),
            (
                "splitHTTPSettings",
                self.split_http_settings
                    .as_ref()
                    .is_some_and(|settings| !xhttp_settings_is_placeholder(settings)),
                matches!(network.as_str(), "xhttp" | "splithttp"),
            ),
            (
                "rawSettings/tcpSettings",
                !option_value_is_default_placeholder(self.raw_settings.as_ref()),
                matches!(network.as_str(), "" | "tcp" | "raw"),
            ),
        ] {
            ensure!(
                !present || selected,
                "{owner} streamSettings sets {field} but network={:?} security={:?} does not select it; remove {field} or fix network/security",
                self.network,
                self.security
            );
        }
        ensure!(
            allow_tcp_http_header || header.is_none(),
            "{owner} streamSettings tcpSettings.header type http requires TCP HTTP header camouflage, which this protocol does not use"
        );
        for (field, value, reason) in [
            (
                "kcpSettings",
                &self.kcp_settings,
                "mKCP stream transport support",
            ),
            (
                "quicSettings",
                &self.quic_settings,
                "QUIC stream transport support",
            ),
            (
                "dsSettings",
                &self.ds_settings,
                "domain-socket stream transport support",
            ),
            ("sockopt", &self.sockopt, "socket option plumbing"),
        ] {
            // Default placeholders pass: sockopt
            // {"mark": 0, "tcpFastOpen": false} and friends are
            // what generators emit for "no socket options".
            ensure!(
                option_value_is_default_placeholder(value.as_ref())
                    || (*field == *"sockopt" && sockopt_is_default_placeholder(value.as_ref())),
                "{owner} streamSettings {field} requires {reason}"
            );
        }
        if let Some(tls) = &self.tls_settings {
            tls.reject_unsupported_fields(owner)?;
        }
        if let Some(reality) = &self.reality_settings {
            reality.reject_unsupported_extra_fields(owner)?;
        }
        if let Some(hysteria) = &self.hysteria_settings {
            hysteria.reject_unsupported_extra_fields(owner)?;
        }
        if let Some(finalmask) = &self.finalmask {
            finalmask.reject_unsupported_extra_fields(owner)?;
        }
        if let Some(ws) = &self.ws_settings {
            ws.reject_unsupported_extra_fields(owner)?;
        }
        if let Some(http_upgrade) = &self.http_upgrade_settings {
            http_upgrade.reject_unsupported_extra_fields(owner)?;
        }
        if let Some(grpc) = &self.grpc_settings {
            grpc.reject_unsupported_extra_fields(owner)?;
        }
        if let Some(http) = &self.http_settings {
            http.reject_unsupported_extra_fields(owner)?;
        }
        if let Some(xhttp) = &self.xhttp_settings {
            xhttp.reject_unsupported_extra_fields(owner, "xhttpSettings")?;
        }
        if let Some(split_http) = &self.split_http_settings {
            split_http.reject_unsupported_extra_fields(owner, "splitHTTPSettings")?;
        }
        Ok(())
    }

    /// Parse `rawSettings`/`tcpSettings`: only `header` (HTTP
    /// camouflage) is implemented; `acceptProxyProtocol: true`
    /// and unknown fields are explicit errors.
    fn tcp_http_header(&self, owner: &str) -> Result<Option<TcpHttpHeaderOptions>> {
        let Some(raw) = &self.raw_settings else {
            return Ok(None);
        };
        let Some(object) = raw.as_object() else {
            ensure!(
                value_is_default_placeholder(raw),
                "{owner} streamSettings rawSettings/tcpSettings must be an object"
            );
            return Ok(None);
        };
        let mut header = None;
        for (field, value) in object {
            match field.as_str() {
                "header" => {
                    header = TcpHttpHeaderOptions::parse_xray_header(value)
                        .with_context(|| format!("{owner} streamSettings tcpSettings.header"))?;
                }
                "acceptProxyProtocol" | "accept_proxy_protocol" => {
                    ensure!(
                        value_is_default_placeholder(value),
                        "{owner} streamSettings tcpSettings.acceptProxyProtocol requires PROXY protocol support"
                    );
                }
                other => {
                    ensure!(
                        value_is_default_placeholder(value),
                        "{owner} streamSettings tcpSettings has unsupported field {other:?}"
                    );
                }
            }
        }
        Ok(header)
    }

    fn reject_local_socks_listener_fields(&self, owner: &str) -> Result<()> {
        self.reject_unsupported_fields(owner, false, "socks")?;
        let network = self.network.trim();
        ensure!(
            network.is_empty()
                || network.eq_ignore_ascii_case("tcp")
                || network.eq_ignore_ascii_case("raw"),
            "{owner} uses stream network {network}; Aerion local SOCKS listener accepts raw TCP only"
        );
        let security = self.security.trim();
        ensure!(
            security.is_empty() || security.eq_ignore_ascii_case("none"),
            "{owner} uses stream security {security}; Aerion local SOCKS listener accepts raw TCP only"
        );
        ensure!(
            self.hysteria_settings
                .as_ref()
                .is_none_or(hysteria_settings_is_placeholder)
                && self.finalmask.as_ref().is_none_or(finalmask_is_placeholder)
                && self
                    .tls_settings
                    .as_ref()
                    .is_none_or(tls_settings_is_placeholder)
                && self
                    .reality_settings
                    .as_ref()
                    .is_none_or(reality_settings_is_placeholder)
                && self
                    .ws_settings
                    .as_ref()
                    .is_none_or(ws_settings_is_placeholder)
                && self
                    .http_upgrade_settings
                    .as_ref()
                    .is_none_or(http_upgrade_settings_is_placeholder)
                && self
                    .grpc_settings
                    .as_ref()
                    .is_none_or(grpc_settings_is_placeholder)
                && self
                    .http_settings
                    .as_ref()
                    .is_none_or(http_settings_is_placeholder)
                && self
                    .xhttp_settings
                    .as_ref()
                    .is_none_or(xhttp_settings_is_placeholder)
                && self
                    .split_http_settings
                    .as_ref()
                    .is_none_or(xhttp_settings_is_placeholder),
            "{owner} sets stream transport options; Aerion local SOCKS listener accepts plain SOCKS over TCP"
        );
        Ok(())
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayHysteriaSettings {
    #[serde(default)]
    pub version: Option<u8>,
    #[serde(default)]
    pub auth: Option<String>,
    #[serde(default)]
    pub congestion: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_xray_bandwidth")]
    pub up: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_optional_xray_bandwidth")]
    pub down: Option<u64>,
    #[serde(default, rename = "udpHop", alias = "udphop", alias = "udp_hop")]
    pub udp_hop: Option<Value>,
    #[serde(default)]
    pub masquerade: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayHysteriaSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XrayHysteriaSettings")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayFinalMask {
    #[serde(default)]
    pub tcp: Vec<XrayMask>,
    #[serde(default)]
    pub udp: Vec<XrayMask>,
    #[serde(default, rename = "quicParams", alias = "quic_params")]
    pub quic_params: Option<XrayQuicParams>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayFinalMask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayFinalMask").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct XrayMask {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub settings: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayMask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayMask").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayQuicParams {
    #[serde(default)]
    pub congestion: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub debug: bool,
    #[serde(default, rename = "bbrProfile", alias = "bbr_profile")]
    pub bbr_profile: Option<String>,
    #[serde(
        default,
        rename = "brutalUp",
        alias = "brutal_up",
        deserialize_with = "deserialize_optional_xray_bandwidth"
    )]
    pub brutal_up: Option<u64>,
    #[serde(
        default,
        rename = "brutalDown",
        alias = "brutal_down",
        deserialize_with = "deserialize_optional_xray_bandwidth"
    )]
    pub brutal_down: Option<u64>,
    #[serde(default, rename = "udpHop", alias = "udp_hop")]
    pub udp_hop: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayQuicParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayQuicParams").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayWsSettings {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayWsSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XrayWsSettings").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayHttpUpgradeSettings {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayHttpUpgradeSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XrayHttpUpgradeSettings")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayGrpcSettings {
    #[serde(default, rename = "serviceName", alias = "service_name")]
    pub service_name: Option<String>,
    #[serde(default)]
    pub authority: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayGrpcSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XrayGrpcSettings").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayHttpSettings {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<OneOrManyStrings>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayHttpSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XrayHttpSettings").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayXhttpSettings {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<OneOrManyStrings>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayXhttpSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XrayXhttpSettings").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayTlsSettings {
    #[serde(default, rename = "serverName", alias = "server_name")]
    pub server_name: Option<String>,
    #[serde(
        default,
        rename = "allowInsecure",
        alias = "allow_insecure",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub allow_insecure: bool,
    #[serde(
        default,
        rename = "verifyPeerCertByName",
        alias = "verify_peer_cert_by_name"
    )]
    pub verify_peer_cert_by_name: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_fingerprint",
        alias = "clientFingerprint",
        alias = "client_fingerprint"
    )]
    pub fingerprint: Option<UtlsFingerprint>,
    #[serde(default)]
    pub alpn: Option<OneOrManyStrings>,
    #[serde(
        default,
        rename = "disableSystemRoot",
        alias = "disable_system_root",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub disable_system_root: bool,
    #[serde(
        default,
        rename = "pinnedPeerCertSha256",
        alias = "pinned_peer_cert_sha256"
    )]
    pub pinned_peer_cert_sha256: Option<String>,
    // Chain pinning is not leaf pinning: keep it a separate
    // field so it fails explicitly instead of being silently
    // reinterpreted as pinnedPeerCertSha256.
    #[serde(
        default,
        rename = "pinnedPeerCertificateChainSha256",
        alias = "pinned_peer_certificate_chain_sha256"
    )]
    pub pinned_peer_certificate_chain_sha256: Option<String>,
    #[serde(
        default,
        rename = "rejectUnknownSni",
        alias = "reject_unknown_sni",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub reject_unknown_sni: bool,
    #[serde(default, rename = "minVersion", alias = "min_version")]
    pub min_version: Option<String>,
    #[serde(default, rename = "maxVersion", alias = "max_version")]
    pub max_version: Option<String>,
    #[serde(default, rename = "cipherSuites", alias = "cipher_suites")]
    pub cipher_suites: Option<String>,
    #[serde(
        default,
        rename = "enableSessionResumption",
        alias = "enable_session_resumption",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub enable_session_resumption: bool,
    #[serde(default, rename = "curvePreferences", alias = "curve_preferences")]
    pub curve_preferences: Option<Value>,
    #[serde(default, rename = "masterKeyLog", alias = "master_key_log")]
    pub master_key_log: Option<String>,
    #[serde(default, rename = "echServerKeys", alias = "ech_server_keys")]
    pub ech_server_keys: Option<String>,
    #[serde(default, rename = "echConfigList", alias = "ech_config_list")]
    pub ech_config_list: Option<String>,
    #[serde(default, rename = "echSockopt", alias = "ech_sockopt")]
    pub ech_sockopt: Option<Value>,
    #[serde(default)]
    pub certificates: Vec<XrayCertificate>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayTlsSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XrayTlsSettings").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayCertificate {
    #[serde(default)]
    pub usage: Option<String>,
    #[serde(default)]
    pub certificate: Vec<String>,
    #[serde(default)]
    pub key: Vec<String>,
    #[serde(default, rename = "certificateFile", alias = "certificate_file")]
    pub certificate_file: Option<PathBuf>,
    #[serde(default, rename = "keyFile", alias = "key_file")]
    pub key_file: Option<PathBuf>,
    #[serde(default, rename = "ocspStapling", alias = "ocsp_stapling")]
    pub ocsp_stapling: Option<Value>,
    #[serde(
        default,
        rename = "oneTimeLoading",
        alias = "one_time_loading",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub one_time_loading: bool,
    #[serde(
        default,
        rename = "buildChain",
        alias = "build_chain",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub build_chain: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XrayCertificate").finish_non_exhaustive()
    }
}

impl XrayTlsSettings {
    fn reject_unsupported_fields(&self, owner: &str) -> Result<()> {
        ensure_no_extra_fields(&format!("{owner} tlsSettings"), &self.extra)?;
        ensure!(
            !option_text_has_data(&self.pinned_peer_certificate_chain_sha256),
            "{owner} tlsSettings pinnedPeerCertificateChainSha256 requires certificate-chain pinning; Aerion only implements leaf pinning via pinnedPeerCertSha256"
        );
        for (field, value, reason) in [
            (
                "verifyPeerCertByName",
                &self.verify_peer_cert_by_name,
                "separate certificate name verification",
            ),
            ("minVersion", &self.min_version, "TLS version policy"),
            ("maxVersion", &self.max_version, "TLS version policy"),
            (
                "cipherSuites",
                &self.cipher_suites,
                "TLS cipher suite policy",
            ),
            ("masterKeyLog", &self.master_key_log, "TLS key log output"),
            ("echConfigList", &self.ech_config_list, "ECH client support"),
        ] {
            ensure!(
                !option_text_has_data(value),
                "{owner} tlsSettings {field} requires {reason}"
            );
        }
        for (field, value, reason) in [
            (
                "rejectUnknownSni",
                self.reject_unknown_sni,
                "SNI-based server rejection",
            ),
            (
                "enableSessionResumption",
                self.enable_session_resumption,
                "TLS session resumption policy",
            ),
        ] {
            ensure!(!value, "{owner} tlsSettings {field} requires {reason}");
        }
        for (field, value, reason) in [
            (
                "curvePreferences",
                &self.curve_preferences,
                "TLS curve preference policy",
            ),
            (
                "echSockopt",
                &self.ech_sockopt,
                "ECH socket option plumbing",
            ),
        ] {
            ensure!(
                option_value_is_default_placeholder(value.as_ref()),
                "{owner} tlsSettings {field} requires {reason}"
            );
        }
        for (index, certificate) in self.certificates.iter().enumerate() {
            certificate.reject_unsupported_fields(owner, index)?;
        }
        Ok(())
    }
}

impl XrayCertificate {
    fn reject_unsupported_fields(&self, owner: &str, index: usize) -> Result<()> {
        ensure_no_extra_fields(
            &format!("{owner} tlsSettings.certificates[{index}]"),
            &self.extra,
        )?;
        for (field, value, reason) in [
            (
                // ocspStapling: 0 is the xray default (disabled).
                "ocspStapling",
                !option_value_is_default_placeholder(self.ocsp_stapling.as_ref()),
                "OCSP stapling",
            ),
            (
                "oneTimeLoading",
                self.one_time_loading,
                "certificate one-time loading policy",
            ),
            ("buildChain", self.build_chain, "certificate chain building"),
        ] {
            ensure!(
                !value,
                "{owner} tlsSettings.certificates[{index}] {field} requires {reason}"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayRealitySettings {
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub show: bool,
    #[serde(default, alias = "target")]
    pub dest: Option<String>,
    #[serde(default)]
    pub xver: Option<u64>,
    #[serde(default, rename = "serverName", alias = "server_name")]
    pub server_name: Option<String>,
    #[serde(default, rename = "serverNames", alias = "server_names")]
    pub server_names: Vec<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_fingerprint",
        alias = "clientFingerprint",
        alias = "client_fingerprint"
    )]
    pub fingerprint: Option<UtlsFingerprint>,
    #[serde(
        default,
        rename = "publicKey",
        alias = "public_key",
        alias = "password"
    )]
    pub public_key: Option<String>,
    #[serde(default, rename = "privateKey", alias = "private_key")]
    pub private_key: Option<String>,
    #[serde(default, rename = "shortId", alias = "short_id")]
    pub short_id: Option<String>,
    #[serde(default, rename = "shortIds", alias = "short_ids")]
    pub short_ids: Vec<String>,
    #[serde(default)]
    pub alpn: Option<OneOrManyStrings>,
    #[serde(default, rename = "minClientVer", alias = "min_client_ver")]
    pub min_client_ver: Option<String>,
    #[serde(default, rename = "maxClientVer", alias = "max_client_ver")]
    pub max_client_ver: Option<String>,
    /// Xray expresses this in milliseconds.
    #[serde(default, rename = "maxTimeDiff", alias = "max_time_diff")]
    pub max_time_diff_ms: Option<u64>,
    #[serde(default, rename = "mldsa65Seed", alias = "mldsa65_seed")]
    pub mldsa65_seed: Option<String>,
    #[serde(default, rename = "mldsa65Verify", alias = "mldsa65_verify")]
    pub mldsa65_verify: Option<String>,
    #[serde(default, rename = "afterBytes", alias = "after_bytes")]
    pub after_bytes: Option<u64>,
    #[serde(default, rename = "bytesPerSec", alias = "bytes_per_sec")]
    pub bytes_per_sec: Option<u64>,
    #[serde(default, rename = "burstBytesPerSec", alias = "burst_bytes_per_sec")]
    pub burst_bytes_per_sec: Option<u64>,
    #[serde(default, rename = "spiderX", alias = "spider_x")]
    pub spider_x: Option<String>,
    #[serde(default, rename = "spiderY", alias = "spider_y")]
    pub spider_y: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayRealitySettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("XrayRealitySettings")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct XrayMuxOptions {
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub enabled: bool,
    /// Xray's cap on substreams per mux connection. Aerion's VLESS
    /// mux client opens one mux connection per client connection
    /// (one substream), which is within any positive cap, so a
    /// positive value is honoured by construction. Non-positive
    /// values have xray-specific meanings Aerion does not implement
    /// and are rejected in `xray_mux_enabled`.
    #[serde(default)]
    pub concurrency: Option<i64>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for XrayMuxOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayMuxOptions").finish_non_exhaustive()
    }
}

impl XrayHysteriaSettings {
    fn reject_unsupported_extra_fields(&self, owner: &str) -> Result<()> {
        ensure_no_extra_fields(
            &format!("{owner} streamSettings.hysteriaSettings"),
            &self.extra,
        )
    }
}

impl XrayFinalMask {
    fn reject_unsupported_extra_fields(&self, owner: &str) -> Result<()> {
        ensure_no_extra_fields(&format!("{owner} streamSettings.finalmask"), &self.extra)?;
        for (index, mask) in self.tcp.iter().enumerate() {
            mask.reject_unsupported_extra_fields(&format!(
                "{owner} streamSettings.finalmask.tcp[{index}]"
            ))?;
        }
        for (index, mask) in self.udp.iter().enumerate() {
            mask.reject_unsupported_extra_fields(&format!(
                "{owner} streamSettings.finalmask.udp[{index}]"
            ))?;
        }
        if let Some(quic_params) = &self.quic_params {
            quic_params.reject_unsupported_extra_fields(owner)?;
        }
        Ok(())
    }
}

impl XrayMask {
    fn reject_unsupported_extra_fields(&self, owner: &str) -> Result<()> {
        ensure_no_extra_fields(owner, &self.extra)?;
        if let Some(Value::Object(settings)) = &self.settings {
            let unsupported = settings
                .iter()
                .filter(|(key, value)| {
                    key.as_str() != "password" && !value_is_default_placeholder(value)
                })
                .map(|(key, _)| key)
                .collect::<Vec<_>>();
            ensure!(
                unsupported.is_empty(),
                "{owner} settings has unsupported fields {:?}",
                unsupported
            );
        }
        Ok(())
    }
}

impl XrayQuicParams {
    fn reject_unsupported_extra_fields(&self, owner: &str) -> Result<()> {
        ensure_no_extra_fields(
            &format!("{owner} streamSettings.finalmask.quicParams"),
            &self.extra,
        )
    }
}

impl XrayWsSettings {
    fn reject_unsupported_extra_fields(&self, owner: &str) -> Result<()> {
        ensure_no_extra_fields(&format!("{owner} streamSettings.wsSettings"), &self.extra)
    }
}

impl XrayHttpUpgradeSettings {
    fn reject_unsupported_extra_fields(&self, owner: &str) -> Result<()> {
        ensure_no_extra_fields(
            &format!("{owner} streamSettings.httpUpgradeSettings"),
            &self.extra,
        )
    }
}

impl XrayGrpcSettings {
    fn reject_unsupported_extra_fields(&self, owner: &str) -> Result<()> {
        ensure_no_extra_fields(&format!("{owner} streamSettings.grpcSettings"), &self.extra)
    }
}

impl XrayHttpSettings {
    fn reject_unsupported_extra_fields(&self, owner: &str) -> Result<()> {
        ensure_no_extra_fields(&format!("{owner} streamSettings.httpSettings"), &self.extra)
    }
}

impl XrayXhttpSettings {
    fn reject_unsupported_extra_fields(&self, owner: &str, field: &str) -> Result<()> {
        ensure_no_extra_fields(&format!("{owner} streamSettings.{field}"), &self.extra)
    }
}

impl XrayRealitySettings {
    fn reject_unsupported_extra_fields(&self, owner: &str) -> Result<()> {
        ensure_no_extra_fields(
            &format!("{owner} streamSettings.realitySettings"),
            &self.extra,
        )
    }
}

#[derive(Clone)]
pub enum XrayClientConfig {
    AnyTls(ClientConfig),
    Route(RouteClientConfig),
    HttpProxy(HttpProxyClientConfig),
    Shadowsocks(ShadowsocksClientConfig),
    SocksProxy(SocksProxyClientConfig),
    Mieru(MieruClientConfig),
    Vless(VlessClientConfig),
    Vmess(VmessClientConfig),
    Trojan(TrojanClientConfig),
    Hysteria2(Hysteria2ClientConfig),
}
impl std::fmt::Debug for XrayClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayClientConfig").finish_non_exhaustive()
    }
}

pub enum XrayServerConfig {
    AnyTls(ServerConfig),
    Shadowsocks(ShadowsocksServerConfig),
    Hysteria2(Hysteria2ServerConfig),
    Mieru(MieruServerConfig),
    Trojan(TrojanServerConfig),
    Vless(VlessServerConfig),
    Vmess(VmessServerConfig),
}
impl std::fmt::Debug for XrayServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("XrayServerConfig").finish_non_exhaustive()
    }
}

struct XrayServerUser {
    address: String,
    port: u16,
    user: XrayUser,
}

impl XrayConfig {
    pub fn reject_unsupported_top_level_fields(&self) -> Result<()> {
        crate::config_compat::common::warn_all_duplicate_names(
            "xray outbound",
            self.outbounds
                .iter()
                .filter_map(|outbound| outbound.tag.as_deref().map(str::trim)),
        );
        crate::config_compat::common::warn_all_duplicate_names(
            "xray inbound",
            self.inbounds
                .iter()
                .filter_map(|inbound| inbound.tag.as_deref()),
        );
        crate::config_compat::common::warn_all_duplicate_names(
            "xray balancer",
            self.routing
                .balancers
                .iter()
                .map(|balancer| balancer.tag.trim()),
        );
        ensure_no_extra_fields("xray config", &self.extra)
    }

    pub fn outbound(&self, tag: &str) -> Option<&XrayOutbound> {
        // Trim like route resolution, so a tag written with
        // surrounding whitespace is still found by its
        // trimmed route decision.
        let tag = tag.trim();
        let matches = |outbound: &XrayOutbound| {
            outbound
                .tag
                .as_deref()
                .map(str::trim)
                .is_some_and(|candidate| candidate == tag)
        };
        crate::config_compat::common::warn_if_duplicate_name(
            "xray outbound",
            tag,
            self.outbounds
                .iter()
                .filter(|outbound| matches(outbound))
                .count(),
        );
        self.outbounds.iter().find(|outbound| matches(outbound))
    }

    pub fn local_socks_listen(&self) -> Result<Option<SocketAddr>> {
        self.reject_unsupported_top_level_fields()?;
        for inbound in &self.inbounds {
            let protocol = inbound.protocol.trim();
            ensure!(
                protocol.eq_ignore_ascii_case("socks") || protocol.eq_ignore_ascii_case("tun"),
                "xray inbound {} protocol {protocol} is not a local SOCKS/TUN listener; Aerion config runner exposes SOCKS and TUN listeners only",
                inbound.name()
            );
        }
        // Trim consistently: " socks " passed the check above
        // but the untrimmed count/find below used to miss it and
        // silently expose no listener.
        let is_socks =
            |inbound: &XrayInbound| inbound.protocol.trim().eq_ignore_ascii_case("socks");
        ensure!(
            self.inbounds
                .iter()
                .filter(|inbound| is_socks(inbound))
                .count()
                <= 1,
            "xray config sets multiple SOCKS inbounds; Aerion exposes one local SOCKS listener"
        );
        let Some(inbound) = self.inbounds.iter().find(|inbound| is_socks(inbound)) else {
            return Ok(None);
        };
        let owner = format!("xray SOCKS inbound {}", inbound.name());
        ensure_no_extra_fields(&owner, &inbound.extra)?;
        inbound.settings.reject_local_socks_fields(&owner)?;
        inbound
            .stream_settings
            .reject_local_socks_listener_fields(&owner)?;
        let port = inbound.port.context("xray socks inbound is missing port")?;
        // R1: local SOCKS without listen defaults to loopback,
        // not all interfaces; explicit listen unchanged.
        let host = inbound.listen.as_deref().unwrap_or("127.0.0.1");
        Ok(Some(SocketAddr::new(parse_listen_ip("xray", host)?, port)))
    }

    pub fn tun_enabled(&self) -> bool {
        self.inbounds
            .iter()
            .any(|inbound| inbound.protocol.trim().eq_ignore_ascii_case("tun"))
    }

    pub fn tun_config(&self, proxy_listen: SocketAddr) -> Result<Option<TunConfig>> {
        let is_tun = |inbound: &XrayInbound| inbound.protocol.trim().eq_ignore_ascii_case("tun");
        ensure!(
            self.inbounds
                .iter()
                .filter(|inbound| is_tun(inbound))
                .count()
                <= 1,
            "xray config sets multiple TUN inbounds; Aerion exposes one TUN interface"
        );
        let Some(inbound) = self.inbounds.iter().find(|inbound| is_tun(inbound)) else {
            return Ok(None);
        };
        let owner = format!("xray TUN inbound {}", inbound.name());
        ensure_no_extra_fields(&owner, &inbound.extra)?;
        inbound
            .stream_settings
            .reject_local_socks_listener_fields(&owner)?;
        let settings = &inbound.settings;
        // Placeholder rules via present_fields; address is the
        // one named settings field TUN consumes.
        let proxy_fields = settings
            .present_fields()
            .into_iter()
            .filter(|field| *field != "address")
            .collect::<Vec<_>>();
        ensure!(
            proxy_fields.is_empty(),
            "{owner} sets proxy protocol settings {proxy_fields:?}; TUN only accepts interface settings"
        );
        // TUN interface settings live in settings.extra and are
        // validated against the TUN key list below.
        // Alias spellings of the same TUN option must agree;
        // silently taking the first hid the other value.
        let mut interface_name: Option<String> = None;
        for key in ["interfaceName", "interface_name", "device"] {
            if let Some(value) = settings.extra.get(key) {
                if value_is_default_placeholder(value) {
                    continue;
                }
                let value = value
                    .as_str()
                    .map(str::trim)
                    .filter(|value| !value.is_empty());
                ensure!(
                    value.is_some(),
                    "{owner} settings.{key} must be a non-empty string"
                );
                interface_name = merge_optional_trimmed_text(
                    &owner,
                    "interfaceName/device",
                    interface_name,
                    value.map(str::to_string),
                )?;
            }
        }
        let mut mtu: Option<u16> = None;
        if let Some(value) = settings.extra.get("mtu")
            && !value_is_default_placeholder(value)
        {
            let parsed = value
                .as_u64()
                .and_then(|mtu| u16::try_from(mtu).ok())
                .filter(|mtu| (576..=9000).contains(mtu));
            ensure!(
                parsed.is_some(),
                "{owner} settings.mtu must be an integer in 576..=9000 (the TUN runtime range)"
            );
            mtu = parsed;
        }
        let mut auto_route: Option<bool> = None;
        for key in ["autoRoute", "auto_route"] {
            if let Some(value) = settings.extra.get(key) {
                if value_is_default_placeholder(value) && !value.is_boolean() {
                    continue;
                }
                let parsed = value.as_bool();
                ensure!(parsed.is_some(), "{owner} settings.{key} must be a boolean");
                if let Some(existing) = auto_route {
                    ensure!(
                        existing == parsed.unwrap(),
                        "{owner} sets autoRoute/auto_route with different values; keep one"
                    );
                } else {
                    auto_route = parsed;
                }
            }
        }
        let mut config = TunConfig::new(socks_proxy_url(proxy_listen));
        config.tun_name = interface_name;
        if let Some(mtu) = mtu {
            config.mtu = mtu;
        }
        if let Some(auto_route) = auto_route {
            config.setup = auto_route;
        }
        // Both spellings merge (union) instead of one winning.
        let mut bypass = Vec::new();
        for key in ["routeExcludeAddress", "route_exclude_address"] {
            for value in xray_route_value_strings(settings.extra.get(key))? {
                if !bypass.contains(&value) {
                    bypass.push(value);
                }
            }
        }
        config.bypass = bypass;
        for value in &config.bypass {
            validate_xray_cidr(value, inbound.name())?;
        }
        // settings.address (string, comma list, or array joined
        // at deserialize time) plus extra addresses merge.
        let mut addresses = Vec::new();
        if let Some(address) = settings.address.as_deref() {
            addresses.extend(
                address
                    .split(',')
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string),
            );
        }
        for key in ["address", "addresses"] {
            for value in xray_route_value_strings(settings.extra.get(key))? {
                if !addresses.contains(&value) {
                    addresses.push(value);
                }
            }
        }
        for value in &addresses {
            validate_xray_cidr(value, inbound.name())?;
            if value.contains(':') {
                config.ipv6 = true;
            }
        }
        if !addresses.is_empty() {
            // tun2proxy assigns the interface address itself and
            // exposes no address knob; say so instead of silently
            // pretending the configured address was applied
            // (same warning as the sing-box TUN path).
            tracing::warn!(
                "{owner} address {addresses:?} cannot be applied (tun2proxy assigns the TUN address); only IPv6 enablement was honoured"
            );
        }
        let allowed = [
            "interfaceName",
            "interface_name",
            "device",
            "mtu",
            "autoRoute",
            "auto_route",
            "routeExcludeAddress",
            "route_exclude_address",
            "address",
            "addresses",
        ];
        let unsupported = settings
            .extra
            .iter()
            .filter(|(key, value)| {
                !allowed.contains(&key.as_str()) && !value_is_default_placeholder(value)
            })
            .map(|(key, _)| key)
            .collect::<Vec<_>>();
        ensure!(
            unsupported.is_empty(),
            "{owner} settings has unsupported fields {unsupported:?}"
        );
        Ok(Some(config))
    }

    pub fn route_table(&self) -> Result<RouteTable> {
        self.reject_unsupported_top_level_fields()?;
        self.routing.to_route_table(&self.outbounds)
    }
}

mod inbound;
mod outbound;
mod route;

fn ensure_tcp_network(format: &str, name: &str, network: &str) -> Result<()> {
    let network = network.trim();
    if network.is_empty()
        || network.eq_ignore_ascii_case("tcp")
        || network.eq_ignore_ascii_case("raw")
    {
        return Ok(());
    }
    bail!(
        "{format} outbound {name} uses network {network}; Aerion currently wires raw TCP transport only"
    )
}

fn xray_mux_enabled(owner: &str, mux: Option<&XrayMuxOptions>) -> Result<bool> {
    let Some(mux) = mux else {
        return Ok(false);
    };
    ensure_no_extra_fields(&format!("{owner} mux"), &mux.extra)?;
    if let Some(concurrency) = mux.concurrency {
        ensure!(
            concurrency >= 1 || (concurrency == 0 && !mux.enabled),
            "{owner} mux concurrency {concurrency} is not supported; use a positive cap or omit it"
        );
    }
    Ok(mux.enabled)
}

fn ensure_xray_mux_disabled(owner: &str, mux: Option<&XrayMuxOptions>, reason: &str) -> Result<()> {
    ensure!(
        !xray_mux_enabled(owner, mux)?,
        "{owner} enables mux; {reason}"
    );
    Ok(())
}

fn ensure_empty_route_settings(
    settings: &XrayOutboundSettings,
    protocol: &str,
    name: &str,
) -> Result<()> {
    // Placeholder rules via present_fields: freedom
    // domainStrategy "AsIs", userLevel: 0, version: 0 and
    // friends are defaults. A real redirect / non-AsIs
    // domainStrategy / blackhole HTTP response still fails.
    let fields = settings.present_fields();
    ensure!(
        fields.is_empty(),
        "xray {protocol} outbound {name} sets unsupported route settings fields {fields:?}"
    );
    Ok(())
}

fn option_text_has_data(value: &Option<String>) -> bool {
    value
        .as_deref()
        .map(str::trim)
        .is_some_and(|value| !value.is_empty())
}

fn value_is_empty_object(value: &Value) -> bool {
    matches!(value, Value::Object(object) if object.is_empty())
}

/// Stream sub-objects emitted by panel generators with only
/// default values (`tlsSettings: {"allowInsecure": false}`,
/// `wsSettings: {"path": ""}`) count as absent, so an
/// unselected placeholder block does not fail the profile.
/// Any non-default value still counts as present and must be
/// selected by network/security.
fn tls_settings_is_placeholder(settings: &XrayTlsSettings) -> bool {
    !option_text_has_data(&settings.server_name)
        && !settings.allow_insecure
        && !option_text_has_data(&settings.verify_peer_cert_by_name)
        && settings.fingerprint.is_none()
        && alpn_values(settings.alpn.as_ref()).is_empty()
        && !settings.disable_system_root
        && !option_text_has_data(&settings.pinned_peer_cert_sha256)
        && !option_text_has_data(&settings.pinned_peer_certificate_chain_sha256)
        && !settings.reject_unknown_sni
        && !option_text_has_data(&settings.min_version)
        && !option_text_has_data(&settings.max_version)
        && !option_text_has_data(&settings.cipher_suites)
        && !settings.enable_session_resumption
        && option_value_is_default_placeholder(settings.curve_preferences.as_ref())
        && !option_text_has_data(&settings.master_key_log)
        && !option_text_has_data(&settings.ech_server_keys)
        && !option_text_has_data(&settings.ech_config_list)
        && option_value_is_default_placeholder(settings.ech_sockopt.as_ref())
        && settings.certificates.iter().all(|certificate| {
            !option_text_has_data(&certificate.usage)
                && certificate.certificate.is_empty()
                && certificate.key.is_empty()
                && certificate.certificate_file.is_none()
                && certificate.key_file.is_none()
                && option_value_is_default_placeholder(certificate.ocsp_stapling.as_ref())
                && !certificate.one_time_loading
                && !certificate.build_chain
                && certificate.extra.values().all(value_is_default_placeholder)
        })
        && settings.extra.values().all(value_is_default_placeholder)
}

fn reality_settings_is_placeholder(settings: &XrayRealitySettings) -> bool {
    !settings.show
        && !option_text_has_data(&settings.dest)
        && settings.xver.is_none_or(|xver| xver == 0)
        && !option_text_has_data(&settings.server_name)
        && settings
            .server_names
            .iter()
            .all(|value| value.trim().is_empty())
        && settings.fingerprint.is_none()
        && !option_text_has_data(&settings.public_key)
        && !option_text_has_data(&settings.private_key)
        && !option_text_has_data(&settings.short_id)
        && settings
            .short_ids
            .iter()
            .all(|value| value.trim().is_empty())
        && alpn_values(settings.alpn.as_ref()).is_empty()
        && !option_text_has_data(&settings.min_client_ver)
        && !option_text_has_data(&settings.max_client_ver)
        && settings.max_time_diff_ms.is_none_or(|value| value == 0)
        && !option_text_has_data(&settings.mldsa65_seed)
        && !option_text_has_data(&settings.mldsa65_verify)
        && settings.after_bytes.is_none()
        && settings.bytes_per_sec.is_none()
        && settings.burst_bytes_per_sec.is_none()
        && !option_text_has_data(&settings.spider_x)
        && option_value_is_default_placeholder(settings.spider_y.as_ref())
        && settings.extra.values().all(value_is_default_placeholder)
}

fn hysteria_settings_is_placeholder(settings: &XrayHysteriaSettings) -> bool {
    settings.version.is_none_or(|version| version == 0)
        && !option_text_has_data(&settings.auth)
        && !option_text_has_data(&settings.congestion)
        && settings.up.is_none()
        && settings.down.is_none()
        && option_value_is_default_placeholder(settings.udp_hop.as_ref())
        && option_value_is_default_placeholder(settings.masquerade.as_ref())
        && settings.extra.values().all(value_is_default_placeholder)
}

fn finalmask_is_placeholder(settings: &XrayFinalMask) -> bool {
    settings.tcp.is_empty()
        && settings.udp.is_empty()
        && settings.quic_params.as_ref().is_none_or(|params| {
            !option_text_has_data(&params.congestion)
                && !params.debug
                && !option_text_has_data(&params.bbr_profile)
                && params.brutal_up.is_none()
                && params.brutal_down.is_none()
                && option_value_is_default_placeholder(params.udp_hop.as_ref())
                && params.extra.values().all(value_is_default_placeholder)
        })
        && settings.extra.values().all(value_is_default_placeholder)
}

/// sockopt with only xray-default values: numeric 0 / false /
/// empty placeholders, plus the string defaults `tproxy:
/// "off"` and `domainStrategy: "AsIs"`. Any other value is a
/// real socket option Aerion does not plumb and must fail.
fn sockopt_is_default_placeholder(value: Option<&Value>) -> bool {
    let Some(Value::Object(object)) = value else {
        return option_value_is_default_placeholder(value);
    };
    object.iter().all(|(key, value)| {
        value_is_default_placeholder(value)
            || matches!(
                (key.as_str(), value.as_str().map(str::trim)),
                ("tproxy", Some(text)) if text.eq_ignore_ascii_case("off")
            )
            || matches!(
                (key.as_str(), value.as_str().map(str::trim)),
                ("domainStrategy" | "domain_strategy", Some(text))
                    if text.eq_ignore_ascii_case("AsIs")
            )
    })
}

fn ws_settings_is_placeholder(settings: &XrayWsSettings) -> bool {
    !option_text_has_data(&settings.path)
        && settings.headers.is_empty()
        && settings.extra.values().all(value_is_default_placeholder)
}

fn http_upgrade_settings_is_placeholder(settings: &XrayHttpUpgradeSettings) -> bool {
    !option_text_has_data(&settings.path)
        && !option_text_has_data(&settings.host)
        && settings.headers.is_empty()
        && settings.extra.values().all(value_is_default_placeholder)
}

fn grpc_settings_is_placeholder(settings: &XrayGrpcSettings) -> bool {
    !option_text_has_data(&settings.service_name)
        && !option_text_has_data(&settings.authority)
        && settings.headers.is_empty()
        && settings.extra.values().all(value_is_default_placeholder)
}

fn http_settings_is_placeholder(settings: &XrayHttpSettings) -> bool {
    !option_text_has_data(&settings.path)
        && settings
            .host
            .as_ref()
            .map(|host| host.to_vec())
            .unwrap_or_default()
            .iter()
            .all(|host| host.trim().is_empty())
        && settings.headers.is_empty()
        && settings.extra.values().all(value_is_default_placeholder)
}

fn xhttp_settings_is_placeholder(settings: &XrayXhttpSettings) -> bool {
    !option_text_has_data(&settings.path)
        && settings
            .host
            .as_ref()
            .map(|host| host.to_vec())
            .unwrap_or_default()
            .iter()
            .all(|host| host.trim().is_empty())
        && !option_text_has_data(&settings.mode)
        && settings.headers.is_empty()
        && settings.extra.values().all(value_is_default_placeholder)
}

fn xray_tcp_udp_network(network: Option<&str>) -> Result<(bool, bool)> {
    match network
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "tcp" => Ok((true, false)),
        "udp" => Ok((false, true)),
        "tcp,udp" | "tcp+udp" | "both" => Ok((true, true)),
        other => bail!("xray Shadowsocks inbound uses network {other}; Aerion supports tcp or udp"),
    }
}

fn xray_tcp_udp_outbound_network(network: Option<&str>) -> Result<(bool, bool)> {
    match network
        .unwrap_or("tcp,udp")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "tcp,udp" | "tcp+udp" | "both" => Ok((true, true)),
        "tcp" => Ok((true, false)),
        "udp" => Ok((false, true)),
        other => bail!("xray SOCKS outbound uses network {other}; Aerion supports tcp or udp"),
    }
}

fn ensure_tls_or_reality(format: &str, name: &str, security: &str) -> Result<()> {
    let security = security.trim();
    ensure!(
        security.eq_ignore_ascii_case("tls") || security.eq_ignore_ascii_case("reality"),
        "{format} outbound {name} uses stream security {security}; Aerion requires TLS/REALITY for this protocol"
    );
    Ok(())
}

fn ensure_raw_or_tls_stream_security(format: &str, name: &str, security: &str) -> Result<()> {
    let security = security.trim();
    ensure!(
        security.is_empty()
            || security.eq_ignore_ascii_case("none")
            || security.eq_ignore_ascii_case("tls"),
        "{format} outbound {name} uses stream security {security}; Aerion VMess supports raw TCP or TLS"
    );
    Ok(())
}

fn ensure_no_alpn(format: &str, name: &str, alpn: Option<&OneOrManyStrings>) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    let values = alpn
        .map(OneOrManyStrings::to_vec)
        .unwrap_or_default()
        .into_iter()
        .filter(|value| !value.trim().is_empty())
        .collect::<Vec<_>>();
    ensure!(
        values.is_empty(),
        "{format} outbound {name} sets ALPN {:?}; this Aerion transport does not expose ALPN override",
        values
    );
    Ok(())
}

fn ensure_vless_alpn(
    format: &str,
    name: &str,
    transport: &VlessTransportConfig,
    alpn: Option<&OneOrManyStrings>,
) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    if matches!(
        transport.kind,
        VlessTransportKind::Http2 | VlessTransportKind::Grpc
    ) {
        let values = alpn
            .map(OneOrManyStrings::to_vec)
            .unwrap_or_default()
            .into_iter()
            .filter(|value| !value.trim().is_empty())
            .collect::<Vec<_>>();
        ensure!(
            values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("h2")),
            "{format} VLESS outbound {name} sets ALPN {:?}; {:?} transport requires h2",
            values,
            transport.kind
        );
        return Ok(());
    }
    if matches!(transport.kind, VlessTransportKind::Xhttp) {
        let values = alpn
            .map(OneOrManyStrings::to_vec)
            .unwrap_or_default()
            .into_iter()
            .filter(|value| !value.trim().is_empty())
            .collect::<Vec<_>>();
        ensure!(
            values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("http/1.1")),
            "{format} VLESS outbound {name} sets ALPN {:?}; XHTTP stream-one transport requires http/1.1",
            values
        );
        return Ok(());
    }
    ensure_no_alpn(format, name, alpn)
}

/// Hysteria congestion from the two spellings
/// (finalmask.quicParams.congestion / hysteriaSettings.
/// congestion): empty means the bbr default, distinct
/// non-empty values conflict instead of one winning.
fn xray_hysteria_congestion(
    owner: &str,
    primary: Option<String>,
    fallback: Option<String>,
) -> Result<String> {
    let congestion = merge_optional_trimmed_text(owner, "congestion", primary, fallback)?
        .unwrap_or_else(|| "bbr".to_string())
        .to_ascii_lowercase();
    ensure!(
        congestion == "bbr" || congestion == "reno",
        "{owner} uses congestion {congestion}; Aerion Hysteria2 supports bbr or reno"
    );
    Ok(congestion)
}

/// Hysteria version from settings.version /
/// hysteriaSettings.version: distinct values conflict.
fn xray_hysteria_version(
    owner: &str,
    settings_version: Option<u8>,
    hysteria_version: Option<u8>,
) -> Result<Option<u8>> {
    if let (Some(settings), Some(hysteria)) = (settings_version, hysteria_version) {
        ensure!(
            settings == hysteria,
            "{owner} sets version {settings} and hysteriaSettings.version {hysteria}; keep one"
        );
    }
    Ok(settings_version.or(hysteria_version))
}

/// Bandwidth from finalmask brutal* / hysteriaSettings up/down:
/// distinct values conflict instead of one winning.
fn xray_hysteria_bandwidth(
    owner: &str,
    field: &str,
    primary: Option<u64>,
    fallback: Option<u64>,
) -> Result<Option<u64>> {
    if let (Some(primary), Some(fallback)) = (primary, fallback) {
        ensure!(
            primary == fallback,
            "{owner} sets {field} in two places with different values; keep one"
        );
    }
    Ok(primary.or(fallback))
}

fn ensure_hysteria_alpn(format: &str, name: &str, alpn: Option<&OneOrManyStrings>) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    let values = alpn
        .map(OneOrManyStrings::to_vec)
        .unwrap_or_default()
        .into_iter()
        .filter(|value| !value.trim().is_empty())
        .collect::<Vec<_>>();
    ensure!(
        values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("h3")),
        "{format} Hysteria outbound {name} sets ALPN {:?}; Aerion Hysteria2 uses h3",
        values
    );
    Ok(())
}

fn ensure_http_alpn(format: &str, name: &str, alpn: Option<&OneOrManyStrings>) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    let values = alpn
        .map(OneOrManyStrings::to_vec)
        .unwrap_or_default()
        .into_iter()
        .filter(|value| !value.trim().is_empty())
        .collect::<Vec<_>>();
    ensure!(
        values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("http/1.1")),
        "{format} HTTP outbound {name} sets ALPN {:?}; Aerion HTTP proxy outbound uses HTTP/1.1 CONNECT",
        values
    );
    Ok(())
}

fn xray_tls_ech_server_keys(tls: Option<&XrayTlsSettings>) -> Result<Option<TlsEchServerKeys>> {
    let Some(value) = tls
        .and_then(|settings| settings.ech_server_keys.as_ref())
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    Ok(Some(tls_ech_from_compat_reference(value)))
}

fn xray_tls_server_identity(
    certificate: &XrayCertificate,
    protocol: &str,
    name: &str,
) -> Result<(PathBuf, PathBuf, Vec<String>, Option<String>)> {
    let certificates = if certificate.certificate.is_empty() {
        Vec::new()
    } else {
        vec![certificate.certificate.join("\n")]
    };
    let key = if certificate.key.is_empty() {
        None
    } else {
        Some(certificate.key.join("\n"))
    };
    ensure!(
        certificate.certificate_file.is_some() || !certificates.is_empty(),
        "xray {protocol} inbound {name} TLS certificate is missing certificate or certificateFile"
    );
    ensure!(
        certificate.key_file.is_some() || key.is_some(),
        "xray {protocol} inbound {name} TLS certificate is missing key or keyFile"
    );
    ensure!(
        certificate.certificate_file.is_none() || certificates.is_empty(),
        "xray {protocol} inbound {name} TLS certificate sets both certificateFile and certificate"
    );
    ensure!(
        certificate.key_file.is_none() || key.is_none(),
        "xray {protocol} inbound {name} TLS certificate sets both keyFile and key"
    );
    Ok((
        certificate.certificate_file.clone().unwrap_or_default(),
        certificate.key_file.clone().unwrap_or_default(),
        certificates,
        key,
    ))
}

fn xray_certificate_usage(certificate: &XrayCertificate) -> &str {
    certificate
        .usage
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
}

fn xray_first_server_certificate<'a>(
    tls: Option<&'a XrayTlsSettings>,
    protocol: &str,
    name: &str,
) -> Result<&'a XrayCertificate> {
    let certificates = tls.map(|tls| tls.certificates.as_slice()).unwrap_or(&[]);
    let mut server_certificate = None;
    for certificate in certificates {
        let usage = xray_certificate_usage(certificate);
        ensure!(
            usage.is_empty()
                || usage.eq_ignore_ascii_case("encipherment")
                || usage.eq_ignore_ascii_case("issue"),
            "xray {protocol} inbound {name} TLS certificate usage {usage:?} is not a server certificate usage; verify certificates (client authentication) are not implemented"
        );
        ensure!(
            server_certificate.is_none(),
            "xray {protocol} inbound {name} TLS sets multiple server certificates; Aerion serves one certificate per inbound"
        );
        server_certificate = Some(certificate);
    }
    server_certificate
        .with_context(|| format!("xray {protocol} inbound {name} TLS is missing certificates"))
}

fn xray_tls_client_roots(tls: Option<&XrayTlsSettings>) -> Result<(Vec<PathBuf>, Vec<String>)> {
    let Some(tls) = tls else {
        return Ok((Vec::new(), Vec::new()));
    };
    // Verify certificates are custom CA roots: they apply
    // whether or not system roots are disabled. Dropping them
    // when disableSystemRoot=false silently broke private-CA
    // setups.
    let mut paths = Vec::new();
    let mut certificates = Vec::new();
    for certificate in &tls.certificates {
        let usage = xray_certificate_usage(certificate);
        ensure!(
            usage.eq_ignore_ascii_case("verify"),
            "xray TLS outbound certificate usage {usage:?} is not \"verify\" (empty usage is the xray encipherment default); client certificates are not implemented"
        );
        ensure!(
            certificate.key.is_empty() && certificate.key_file.is_none(),
            "xray TLS verify certificate sets key/keyFile; a verify root has no private key and client certificates are not implemented"
        );
        ensure!(
            certificate.certificate_file.is_some() || !certificate.certificate.is_empty(),
            "xray TLS verify certificate is missing certificate or certificateFile"
        );
        ensure!(
            certificate.certificate_file.is_none() || certificate.certificate.is_empty(),
            "xray TLS verify certificate sets both certificateFile and certificate"
        );
        if let Some(path) = &certificate.certificate_file {
            paths.push(path.clone());
        }
        if !certificate.certificate.is_empty() {
            certificates.push(certificate.certificate.join("\n"));
        }
    }
    Ok((paths, certificates))
}

fn xray_disable_system_roots(tls: Option<&XrayTlsSettings>, tls_enabled: bool) -> bool {
    tls_enabled
        && tls
            .map(|settings| settings.disable_system_root)
            .unwrap_or(false)
}

fn xray_pinned_cert_sha256(tls: Option<&XrayTlsSettings>, tls_enabled: bool) -> Vec<String> {
    if !tls_enabled {
        return Vec::new();
    }
    tls.and_then(|settings| settings.pinned_peer_cert_sha256.clone())
        .into_iter()
        .collect()
}

#[derive(Deserialize)]
#[serde(untagged)]
enum XrayBandwidthValue {
    Number(u64),
    Float(f64),
    Text(String),
}

fn deserialize_optional_xray_bandwidth<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    let Some(value) = Option::<XrayBandwidthValue>::deserialize(deserializer)? else {
        return Ok(None);
    };
    match value {
        XrayBandwidthValue::Number(0) => Ok(None),
        XrayBandwidthValue::Number(value) => Ok(Some(value)),
        XrayBandwidthValue::Float(value) => {
            if value == 0.0 {
                return Ok(None);
            }
            // 2^64 is the first f64 that no longer fits u64;
            // `u64::MAX as f64` rounds up to it, so compare
            // against 2^64 directly instead of saturating.
            if !value.is_finite()
                || value < 0.0
                || value.fract() != 0.0
                || value >= 18_446_744_073_709_551_616.0
            {
                return Err(de::Error::custom(format!(
                    "xray bandwidth {value} is not a whole number of Mbps; Aerion bandwidth limits are whole Mbps"
                )));
            }
            Ok(Some(value as u64))
        }
        XrayBandwidthValue::Text(value) => {
            let value = value.trim();
            if value.is_empty() {
                return Ok(None);
            }
            // Numeric part may use scientific notation
            // ("1e3mbps"); a sign is only part of the number
            // directly after the exponent marker.
            let mut split = value.len();
            let mut seen_exponent = false;
            for (idx, ch) in value.char_indices() {
                let numeric = ch.is_ascii_digit()
                    || ch == '.'
                    || ((ch == 'e' || ch == 'E') && !seen_exponent)
                    || ((ch == '+' || ch == '-') && value[..idx].ends_with(['e', 'E']));
                if ch == 'e' || ch == 'E' {
                    seen_exponent = true;
                }
                if !numeric {
                    split = idx;
                    break;
                }
            }
            let number = value[..split].parse::<f64>().map_err(de::Error::custom)?;
            let unit = value[split..].trim().to_ascii_lowercase();
            // Decimal units, matching xray: kbps is /1000, not
            // /1024. The stored value is whole Mbps; a sub-Mbps
            // or fractional limit cannot be represented, and
            // rounding it up would silently raise the limit
            // (1kbps used to become 1Mbps), so reject it.
            let mbps = match unit.as_str() {
                "" | "m" | "mb" | "mbps" => number,
                "b" | "bps" => number / 1_000_000.0,
                "k" | "kb" | "kbps" => number / 1_000.0,
                "g" | "gb" | "gbps" => number * 1_000.0,
                "t" | "tb" | "tbps" => number * 1_000_000.0,
                _ => {
                    return Err(de::Error::custom(format!(
                        "unsupported xray bandwidth unit: {unit}"
                    )));
                }
            };
            if mbps == 0.0 {
                return Ok(None);
            }
            if !mbps.is_finite()
                || mbps < 0.0
                || mbps.fract() != 0.0
                || mbps >= 18_446_744_073_709_551_616.0
            {
                return Err(de::Error::custom(format!(
                    "xray bandwidth {value:?} is not a whole number of Mbps; Aerion bandwidth limits are whole Mbps"
                )));
            }
            Ok(Some(mbps as u64))
        }
    }
}

fn xray_route_value_strings(value: Option<&Value>) -> Result<Vec<String>> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(value)) => Ok(value
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .collect()),
        Some(Value::Number(value)) => Ok(vec![value.to_string()]),
        Some(Value::Array(values)) => {
            let mut result = Vec::new();
            for value in values {
                match value {
                    Value::String(text) => result.extend(
                        text.split(',')
                            .map(str::trim)
                            .filter(|value| !value.is_empty())
                            .map(str::to_string),
                    ),
                    Value::Number(number) => result.push(number.to_string()),
                    Value::Null => {}
                    _ => bail!("xray route array value must contain strings or numbers"),
                }
            }
            Ok(result)
        }
        Some(_) => bail!("xray route value must be a string, number, or array"),
    }
}

fn sni_or_server(value: Option<&str>, server: &str, name: &str) -> String {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(if server.is_empty() { name } else { server })
        .to_string()
}

fn xray_reality_server_config(
    name: &str,
    settings: &XrayRealitySettings,
    transport: &VlessTransportConfig,
) -> Result<RealityServerConfig> {
    let dest = settings
        .dest
        .as_deref()
        .with_context(|| format!("xray REALITY inbound {name} is missing realitySettings.dest"))?;
    let (server_name, server_port) =
        parse_host_port(dest).with_context(|| format!("parse xray REALITY inbound {name} dest"))?;
    ensure!(
        server_name.parse::<IpAddr>().is_err(),
        "xray REALITY inbound {name} dest {dest} is an IP address; Aerion REALITY fallback dials the dest hostname and uses it as the default server name, so dest must be a hostname"
    );
    let private_key = settings.private_key.as_deref().with_context(|| {
        format!("xray REALITY inbound {name} is missing realitySettings.privateKey")
    })?;
    // shortIds and shortId merge (union) instead of the
    // singular spelling being silently dropped.
    let mut short_ids: Vec<String> = Vec::new();
    for short_id in settings
        .short_ids
        .iter()
        .chain(settings.short_id.iter())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    {
        if !short_ids.contains(&short_id) {
            short_ids.push(short_id);
        }
    }
    // audit24 M4: explicit empty alpn must not fall back to
    // the transport default on this direct-read path either.
    ensure!(
        !crate::config_compat::common::alpn_explicit_empty(settings.alpn.as_ref()),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    let alpn_protocols = settings
        .alpn
        .as_ref()
        .map(|alpn| {
            alpn.to_vec()
                .into_iter()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
                .map(String::into_bytes)
                .collect::<Vec<_>>()
        })
        .filter(|alpn| !alpn.is_empty())
        .unwrap_or_else(|| transport.alpn_protocols());
    ensure!(
        !settings.show,
        "xray REALITY inbound {name} sets realitySettings.show; Aerion does not emit REALITY debug output"
    );
    ensure!(
        settings.xver.unwrap_or(0) == 0,
        "xray REALITY inbound {name} sets realitySettings.xver {}; PROXY protocol fallback is not implemented",
        settings.xver.unwrap_or(0)
    );
    ensure!(
        !option_text_has_data(&settings.mldsa65_seed)
            && !option_text_has_data(&settings.mldsa65_verify),
        "xray REALITY inbound {name} sets ML-DSA-65 REALITY signing; Aerion does not implement it"
    );
    ensure!(
        !option_text_has_data(&settings.public_key) && settings.fingerprint.is_none(),
        "xray REALITY inbound {name} sets client-side publicKey/fingerprint in server realitySettings"
    );
    ensure!(
        !option_text_has_data(&settings.spider_x)
            && !settings
                .spider_y
                .as_ref()
                .is_some_and(|value| !value_is_default_placeholder(value)),
        "xray REALITY inbound {name} sets client-side spiderX/spiderY in server realitySettings"
    );
    // serverNames and serverName merge (union) likewise.
    let mut server_names: Vec<String> = Vec::new();
    for server_name in settings
        .server_names
        .iter()
        .chain(settings.server_name.iter())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    {
        if !server_names
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&server_name))
        {
            server_names.push(server_name);
        }
    }
    let mut config = RealityServerConfig::from_strings(
        server_name,
        server_port,
        server_names,
        private_key,
        &short_ids,
        alpn_protocols,
    )?;
    // Xray maxTimeDiff is milliseconds; the wire timestamp has
    // one-second granularity, so round up to whole seconds
    // (1ms becomes a 1s window; rounding down to 0 would
    // disable the check entirely).
    config.max_time_diff_secs = settings
        .max_time_diff_ms
        .map(|ms| ms.div_ceil(1000))
        .unwrap_or(0);
    config.min_client_version = settings
        .min_client_ver
        .as_deref()
        .map(parse_reality_client_version)
        .transpose()
        .with_context(|| format!("xray REALITY inbound {name} minClientVer"))?
        .flatten();
    config.max_client_version = settings
        .max_client_ver
        .as_deref()
        .map(parse_reality_client_version)
        .transpose()
        .with_context(|| format!("xray REALITY inbound {name} maxClientVer"))?
        .flatten();
    if settings.after_bytes.is_some()
        || settings.bytes_per_sec.is_some()
        || settings.burst_bytes_per_sec.is_some()
    {
        // Absent fields keep the anti-abuse defaults; an
        // explicit 0 is the operator opting out of that limit.
        let defaults = RealityFallbackLimit::default();
        config.fallback_limit = RealityFallbackLimit {
            after_bytes: settings.after_bytes.unwrap_or(defaults.after_bytes),
            bytes_per_sec: settings.bytes_per_sec.unwrap_or(defaults.bytes_per_sec),
            burst_bytes: settings.burst_bytes_per_sec.unwrap_or(defaults.burst_bytes),
        };
    }
    config.validate()?;
    Ok(config)
}

fn parse_host_port(value: &str) -> Result<(String, u16)> {
    let value = value.trim();
    let (host, port) = value
        .rsplit_once(':')
        .with_context(|| format!("address must be host:port: {value}"))?;
    ensure!(
        !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()),
        "port in {value} must be decimal digits"
    );
    let port = port
        .parse::<u16>()
        .with_context(|| format!("parse port in {value}"))?;
    ensure!(port != 0, "port in {value} must not be 0");
    let host = host.trim();
    ensure!(!host.is_empty(), "host in {value} must not be empty");
    ensure!(
        !host.contains(char::is_whitespace),
        "host in {value} must not contain whitespace"
    );
    let host = if let Some(inner) = host.strip_prefix('[') {
        let inner = inner
            .strip_suffix(']')
            .with_context(|| format!("bracketed host in {value} must end with ]"))?;
        ensure!(
            inner.parse::<std::net::Ipv6Addr>().is_ok(),
            "bracketed host in {value} must be an IPv6 address"
        );
        inner
    } else {
        ensure!(
            !host.contains(['[', ']']),
            "host in {value} contains stray brackets"
        );
        host
    };
    Ok((host.to_string(), port))
}

fn default_tcp_network() -> String {
    "tcp".to_string()
}

#[cfg(test)]
mod tests;

fn validate_xray_cidr(value: &str, inbound: &str) -> Result<()> {
    let value = value.trim();
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (value, None),
    };
    let ip: IpAddr = address.parse().with_context(|| {
        format!("xray TUN inbound {inbound} address {value:?} is not a valid IP or CIDR")
    })?;
    if let Some(prefix) = prefix {
        let prefix: u32 = prefix.parse().with_context(|| {
            format!("xray TUN inbound {inbound} address {value:?} has an invalid prefix length")
        })?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        ensure!(
            prefix <= max,
            "xray TUN inbound {inbound} address {value:?} prefix exceeds /{max}"
        );
    }
    Ok(())
}
