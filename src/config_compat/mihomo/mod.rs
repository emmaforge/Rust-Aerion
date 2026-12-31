use crate::client::ClientConfig;
use crate::flux::{
    FluxChannelClientConfig, FluxChannelRole, FluxChannelWireConfig, FluxClientConfig,
    FluxHttpMode, FluxOptions, FluxSecurityMode, FluxTransportKind, MAX_FLUX_EXPANDED_PORTS,
};
use crate::http_connect::HttpProxyClientConfig;
use crate::hysteria2::Hysteria2ClientConfig;
use crate::mieru::{MieruClientConfig, MieruTrafficPattern, MieruTransport};
use crate::naive::{NaiveClientConfig, default_naive_quic_congestion_control};
use crate::padding::PaddingScheme;
use crate::reality::RealityClientConfig;
use crate::router::RouteClientConfig;
use crate::routing::{
    DomainMatcher, IpCidr, PortRange, RegexJudgeBudget, RouteDecision, RouteNetwork, RouteRule,
    RouteTable, route_set_name,
};
use crate::shadowsocks::ShadowsocksClientConfig;
use crate::socks::SocksProxyClientConfig;
use crate::sudoku::{SudokuClientConfig, SudokuOptions};
use crate::tcp_http_header::TcpHttpHeaderOptions;
use crate::trojan::TrojanClientConfig;
use crate::tuic::TuicClientConfig;
use crate::tun::{TunConfig, TunDnsStrategy, socks_proxy_url};
use crate::utls::{UtlsFingerprint, deserialize_optional_fingerprint};
use crate::vless::VlessClientConfig;
use crate::vless_transport::{VlessTransportConfig, VlessTransportKind};
use crate::vmess::{VmessClientConfig, ensure_vmess_packet_encoding};
use anyhow::{Context, Result, bail, ensure};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, de};
use serde_yaml::{Mapping, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use crate::config_compat::common::{alpn_explicit_empty, alpn_values};

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct MihomoConfig {
    #[serde(default, rename = "mixed-port", alias = "mixed_port")]
    pub mixed_port: Option<u16>,
    #[serde(default, rename = "socks-port", alias = "socks_port")]
    pub socks_port: Option<u16>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default, rename = "redir-port", alias = "redir_port")]
    pub redir_port: Option<Value>,
    #[serde(default, rename = "tproxy-port", alias = "tproxy_port")]
    pub tproxy_port: Option<Value>,
    #[serde(
        default,
        rename = "allow-lan",
        alias = "allow_lan",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub allow_lan: bool,
    #[serde(default, rename = "bind-address", alias = "bind_address")]
    pub bind_address: Option<String>,
    #[serde(default)]
    pub authentication: Option<Value>,
    #[serde(default, rename = "skip-auth-prefixes", alias = "skip_auth_prefixes")]
    pub skip_auth_prefixes: Option<Value>,
    #[serde(default, rename = "lan-allowed-ips", alias = "lan_allowed_ips")]
    pub lan_allowed_ips: Option<Value>,
    #[serde(default, rename = "lan-disallowed-ips", alias = "lan_disallowed_ips")]
    pub lan_disallowed_ips: Option<Value>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default_yaml"
    )]
    pub proxies: Vec<MihomoProxy>,
    #[serde(
        default,
        rename = "proxy-groups",
        alias = "proxy_groups",
        deserialize_with = "crate::config_compat::common::deserialize_null_default_yaml"
    )]
    pub proxy_groups: Vec<MihomoProxyGroup>,
    #[serde(
        default,
        rename = "rule-providers",
        alias = "rule_providers",
        deserialize_with = "crate::config_compat::common::deserialize_null_default_yaml"
    )]
    pub rule_providers: BTreeMap<String, MihomoRuleProvider>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default_yaml"
    )]
    pub rules: Vec<String>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub ipv6: bool,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default_yaml"
    )]
    pub dns: MihomoDnsConfig,
    #[serde(default)]
    pub tun: Option<MihomoTunConfig>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
    #[serde(skip)]
    pub source_dir: Option<PathBuf>,
}
impl std::fmt::Debug for MihomoConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoConfig").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct MihomoDnsConfig {
    #[serde(default, rename = "enhanced-mode", alias = "enhanced_mode")]
    pub enhanced_mode: Option<String>,
    #[serde(default, rename = "fake-ip-range", alias = "fake_ip_range")]
    pub fake_ip_range: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoDnsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("MihomoDnsConfig").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct MihomoTunConfig {
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub enable: bool,
    #[serde(
        default,
        alias = "interface-name",
        alias = "interface_name",
        alias = "tun-name",
        alias = "tun_name"
    )]
    pub device: Option<String>,
    #[serde(default, rename = "auto-route", alias = "auto_route")]
    pub auto_route: Option<bool>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default, rename = "dns-hijack", alias = "dns_hijack")]
    pub dns_hijack: Option<OneOrManyStrings>,
    #[serde(
        default,
        rename = "route-exclude-address",
        alias = "route_exclude_address"
    )]
    pub route_exclude_address: Option<OneOrManyStrings>,
    #[serde(
        default,
        rename = "route-exclude-address-set",
        alias = "route_exclude_address_set"
    )]
    pub route_exclude_address_set: Option<OneOrManyStrings>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoTunConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("MihomoTunConfig").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct MihomoRuleProvider {
    #[serde(rename = "type")]
    pub kind: String,
    pub behavior: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub payload: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoRuleProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("MihomoRuleProvider").finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum MihomoProxy {
    Shadowsocks(MihomoShadowsocksProxy),
    Socks(MihomoSocksProxy),
    Http(MihomoHttpProxy),
    Vless(MihomoVlessProxy),
    Vmess(MihomoVmessProxy),
    Trojan(MihomoTrojanProxy),
    Hysteria2(MihomoHysteria2Proxy),
    AnyTls(MihomoAnyTlsProxy),
    Mieru(MihomoMieruProxy),
    Sudoku(MihomoSudokuProxy),
    Flux(MihomoFluxProxy),
    Naive(MihomoNaiveProxy),
    Tuic(MihomoTuicProxy),
    Unsupported(MihomoUnsupportedProxy),
}
impl std::fmt::Debug for MihomoProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("MihomoProxy").finish_non_exhaustive()
    }
}

impl<'de> Deserialize<'de> for MihomoProxy {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut value = Value::deserialize(deserializer)?;
        let kind = {
            let Value::Mapping(mapping) = &value else {
                return Err(de::Error::custom("mihomo proxy entry must be a mapping"));
            };
            mihomo_mapping_str(mapping, "type")
                .ok_or_else(|| de::Error::custom("mihomo proxy entry is missing type"))?
                .to_string()
        };
        let normalized = kind.trim().to_ascii_lowercase();
        if normalized == "flux" {
            // audit33 M6/L4: expand merge keys (unwrapping a
            // tagged merge source) before the typed decode:
            // MihomoFluxProxy's flatten fields make serde
            // buffer the mapping as private Content, which
            // rejects a tagged value ("invalid type: enum")
            // before the wire channel deserializer -- the
            // layer that owns merge expansion -- ever sees
            // it. The budgeted entry already expanded, so
            // this is a no-op there; the direct/wire entry
            // now shares the same口径.
            crate::flux::config::expand_yaml_merge_value(&mut value, false)
                .map_err(de::Error::custom)?;
        }
        let Value::Mapping(mapping) = &value else {
            return Err(de::Error::custom("mihomo proxy entry must be a mapping"));
        };
        match normalized.as_str() {
            "ss" | "shadowsocks" => {
                decode_known_mihomo_proxy(&value, mapping, &kind, MihomoProxy::Shadowsocks)
            }
            "socks" | "socks5" | "socks5h" => {
                decode_known_mihomo_proxy(&value, mapping, &kind, MihomoProxy::Socks)
            }
            "http" => decode_known_mihomo_proxy(&value, mapping, &kind, MihomoProxy::Http),
            "vless" => decode_known_mihomo_proxy(&value, mapping, &kind, MihomoProxy::Vless),
            "vmess" => decode_known_mihomo_proxy(&value, mapping, &kind, MihomoProxy::Vmess),
            "trojan" => decode_known_mihomo_proxy(&value, mapping, &kind, MihomoProxy::Trojan),
            "hysteria2" | "hy2" => {
                decode_known_mihomo_proxy(&value, mapping, &kind, MihomoProxy::Hysteria2)
            }
            "anytls" | "any-tls" => {
                decode_known_mihomo_proxy(&value, mapping, &kind, MihomoProxy::AnyTls)
            }
            "sudoku" => decode_known_mihomo_proxy(&value, mapping, &kind, MihomoProxy::Sudoku),
            "flux" => decode_known_mihomo_proxy(&value, mapping, &kind, MihomoProxy::Flux),
            "mieru" => decode_known_mihomo_proxy(&value, mapping, &kind, MihomoProxy::Mieru),
            "naive" | "naive+https" | "naive+quic" => {
                decode_known_mihomo_proxy(&value, mapping, &kind, MihomoProxy::Naive)
            }
            "tuic" => decode_known_mihomo_proxy(&value, mapping, &kind, MihomoProxy::Tuic),
            _ => mihomo_raw_proxy(mapping, &kind),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct MihomoUnsupportedProxy {
    pub name: String,
    pub kind: String,
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoUnsupportedProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("MihomoUnsupportedProxy")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct MihomoProxyGroup {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default_yaml"
    )]
    pub proxies: Vec<String>,
    #[serde(
        default,
        rename = "use",
        deserialize_with = "crate::config_compat::common::deserialize_null_default_yaml"
    )]
    pub use_providers: Vec<String>,
    #[serde(
        default,
        rename = "disable-udp",
        alias = "disable_udp",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub disable_udp: bool,
    #[serde(
        default,
        rename = "include-all",
        alias = "include_all",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub include_all: bool,
    #[serde(
        default,
        rename = "include-all-proxies",
        alias = "include_all_proxies",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub include_all_proxies: bool,
    #[serde(
        default,
        rename = "include-all-providers",
        alias = "include_all_providers",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub include_all_providers: bool,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default, rename = "exclude-filter", alias = "exclude_filter")]
    pub exclude_filter: Option<String>,
    #[serde(default, rename = "exclude-type", alias = "exclude_type")]
    pub exclude_type: Option<String>,
    #[serde(default, rename = "interface-name", alias = "interface_name")]
    pub interface_name: Option<Value>,
    #[serde(default, rename = "routing-mark", alias = "routing_mark")]
    pub routing_mark: Option<Value>,
    #[serde(default)]
    pub url: Option<Value>,
    #[serde(default)]
    pub interval: Option<Value>,
    #[serde(default)]
    pub tolerance: Option<Value>,
    #[serde(default)]
    pub strategy: Option<Value>,
    #[serde(default)]
    pub lazy: Option<Value>,
    #[serde(default)]
    pub timeout: Option<Value>,
    #[serde(default, rename = "max-failed-times", alias = "max_failed_times")]
    pub max_failed_times: Option<Value>,
    #[serde(default, rename = "expected-status", alias = "expected_status")]
    pub expected_status: Option<Value>,
    #[serde(default)]
    pub hidden: Option<Value>,
    #[serde(default)]
    pub icon: Option<Value>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoProxyGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("MihomoProxyGroup").finish_non_exhaustive()
    }
}

fn decode_known_mihomo_proxy<T, E, F>(
    value: &Value,
    mapping: &Mapping,
    kind: &str,
    wrap: F,
) -> std::result::Result<MihomoProxy, E>
where
    T: DeserializeOwned,
    E: de::Error,
    F: FnOnce(T) -> MihomoProxy,
{
    let normalized = normalize_mihomo_proxy_value(value).map_err(de::Error::custom)?;
    // Known-type decode errors are deferred until the proxy is
    // selected (see MihomoUnsupportedProxy::to_client_config,
    // which re-parses and surfaces the real error), so one
    // broken entry does not block using the rest of the file.
    match serde_yaml::from_value(normalized) {
        Ok(proxy) => Ok(wrap(proxy)),
        Err(_) => mihomo_raw_proxy(mapping, kind),
    }
}

fn mihomo_raw_proxy<E>(mapping: &Mapping, kind: &str) -> std::result::Result<MihomoProxy, E>
where
    E: de::Error,
{
    let name = mihomo_mapping_str(mapping, "name")
        .ok_or_else(|| de::Error::custom("unsupported mihomo proxy is missing name"))?
        .to_string();
    Ok(MihomoProxy::Unsupported(MihomoUnsupportedProxy {
        name,
        kind: kind.to_string(),
        fields: mihomo_string_fields(mapping),
    }))
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoShadowsocksProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub cipher: String,
    pub password: String,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub udp: bool,
    #[serde(default)]
    pub plugin: Option<String>,
    #[serde(default, rename = "plugin-opts", alias = "plugin_opts")]
    pub plugin_opts: Option<BTreeMap<String, String>>,
    #[serde(default, rename = "udp-over-tcp", alias = "udp_over_tcp")]
    pub udp_over_tcp: Option<MihomoUdpOverTcpOptions>,
    #[serde(default)]
    pub smux: Option<MihomoSmuxOptions>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoShadowsocksProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoShadowsocksProxy")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoSocksProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub udp: bool,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub tls: bool,
    #[serde(
        default,
        rename = "skip-cert-verify",
        alias = "skip_cert_verify",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub alpn: Option<OneOrManyStrings>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoSocksProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoSocksProxy").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoHttpProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub tls: bool,
    #[serde(default, alias = "server-name", alias = "server_name", alias = "sni")]
    pub servername: Option<String>,
    #[serde(
        default,
        rename = "skip-cert-verify",
        alias = "skip_cert_verify",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub skip_cert_verify: bool,
    #[serde(
        default,
        rename = "client-fingerprint",
        alias = "client_fingerprint",
        deserialize_with = "deserialize_optional_fingerprint"
    )]
    pub client_fingerprint: Option<UtlsFingerprint>,
    #[serde(default)]
    pub alpn: Option<OneOrManyStrings>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoHttpProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoHttpProxy").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoVlessProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    // Upstream mihomo defaults: VLESS is plaintext unless
    // `tls: true` is written (WS+none is a common shape), and
    // UDP is opt-in. Defaulting either to true silently
    // reinterprets a working mihomo config.
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub udp: bool,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub tls: bool,
    #[serde(default = "default_tcp")]
    pub network: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub encryption: Option<String>,
    #[serde(default, rename = "packet-encoding", alias = "packet_encoding")]
    pub packet_encoding: String,
    #[serde(default, alias = "server-name", alias = "server_name", alias = "sni")]
    pub servername: Option<String>,
    #[serde(
        default,
        rename = "client-fingerprint",
        alias = "client_fingerprint",
        deserialize_with = "deserialize_optional_fingerprint"
    )]
    pub client_fingerprint: Option<UtlsFingerprint>,
    #[serde(
        default,
        rename = "skip-cert-verify",
        alias = "skip_cert_verify",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub skip_cert_verify: bool,
    #[serde(default, rename = "reality-opts", alias = "reality_opts")]
    pub reality_opts: Option<MihomoRealityOpts>,
    #[serde(default)]
    pub alpn: Option<OneOrManyStrings>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub mux: bool,
    #[serde(default)]
    pub smux: Option<MihomoSmuxOptions>,
    #[serde(default, rename = "ws-opts", alias = "ws_opts")]
    pub ws_opts: Option<MihomoWsOptions>,
    #[serde(default, rename = "grpc-opts", alias = "grpc_opts")]
    pub grpc_opts: Option<MihomoGrpcOptions>,
    #[serde(default, rename = "http-opts", alias = "http_opts")]
    pub http_opts: Option<MihomoHttpOptions>,
    #[serde(
        default,
        rename = "xhttp-opts",
        alias = "xhttp_opts",
        alias = "splithttp-opts",
        alias = "splithttp_opts"
    )]
    pub xhttp_opts: Option<MihomoXhttpOptions>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoVlessProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoVlessProxy").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoVmessProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    #[serde(
        default,
        rename = "alterId",
        alias = "alter_id",
        deserialize_with = "crate::config_compat::common::deserialize_u16_default"
    )]
    pub alter_id: u16,
    #[serde(default = "default_vmess_cipher")]
    pub cipher: String,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub udp: bool,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub tls: bool,
    #[serde(default = "default_tcp")]
    pub network: String,
    #[serde(default, rename = "packet-encoding", alias = "packet_encoding")]
    pub packet_encoding: String,
    #[serde(default, alias = "server-name", alias = "server_name", alias = "sni")]
    pub servername: Option<String>,
    #[serde(
        default,
        rename = "client-fingerprint",
        alias = "client_fingerprint",
        deserialize_with = "deserialize_optional_fingerprint"
    )]
    pub client_fingerprint: Option<UtlsFingerprint>,
    #[serde(
        default,
        rename = "skip-cert-verify",
        alias = "skip_cert_verify",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub alpn: Option<OneOrManyStrings>,
    #[serde(default, rename = "ws-opts", alias = "ws_opts")]
    pub ws_opts: Option<MihomoWsOptions>,
    #[serde(default, rename = "grpc-opts", alias = "grpc_opts")]
    pub grpc_opts: Option<MihomoGrpcOptions>,
    #[serde(default, rename = "http-opts", alias = "http_opts")]
    pub http_opts: Option<MihomoHttpOptions>,
    #[serde(default)]
    pub smux: Option<MihomoSmuxOptions>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoVmessProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoVmessProxy").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoTrojanProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub udp: bool,
    #[serde(
        default = "default_true",
        deserialize_with = "crate::config_compat::common::deserialize_bool_true"
    )]
    pub tls: bool,
    #[serde(default = "default_tcp")]
    pub network: String,
    #[serde(
        default,
        alias = "servername",
        alias = "server-name",
        alias = "server_name"
    )]
    pub sni: Option<String>,
    #[serde(
        default,
        rename = "client-fingerprint",
        alias = "client_fingerprint",
        deserialize_with = "deserialize_optional_fingerprint"
    )]
    pub client_fingerprint: Option<UtlsFingerprint>,
    #[serde(
        default,
        rename = "skip-cert-verify",
        alias = "skip_cert_verify",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub alpn: Option<OneOrManyStrings>,
    #[serde(default, rename = "reality-opts", alias = "reality_opts")]
    pub reality_opts: Option<MihomoRealityOpts>,
    #[serde(default, rename = "ws-opts", alias = "ws_opts")]
    pub ws_opts: Option<MihomoWsOptions>,
    #[serde(default, rename = "grpc-opts", alias = "grpc_opts")]
    pub grpc_opts: Option<MihomoGrpcOptions>,
    #[serde(default, rename = "http-opts", alias = "http_opts")]
    pub http_opts: Option<MihomoHttpOptions>,
    #[serde(default)]
    pub smux: Option<MihomoSmuxOptions>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoTrojanProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoTrojanProxy").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoHysteria2Proxy {
    pub name: String,
    pub server: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub ports: Option<String>,
    #[serde(default, rename = "hop-interval", alias = "hop_interval")]
    pub hop_interval: Option<Value>,
    pub password: String,
    #[serde(
        default = "default_true",
        deserialize_with = "crate::config_compat::common::deserialize_bool_true"
    )]
    pub tls: bool,
    #[serde(
        default,
        alias = "servername",
        alias = "server-name",
        alias = "server_name"
    )]
    pub sni: Option<String>,
    #[serde(
        default,
        rename = "skip-cert-verify",
        alias = "skip_cert_verify",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub skip_cert_verify: bool,
    #[serde(
        default,
        rename = "client-fingerprint",
        alias = "client_fingerprint",
        deserialize_with = "deserialize_optional_fingerprint"
    )]
    pub client_fingerprint: Option<UtlsFingerprint>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub obfs: Option<String>,
    #[serde(default, rename = "obfs-password", alias = "obfs_password")]
    pub obfs_password: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_bandwidth_mbps")]
    pub up: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_optional_bandwidth_mbps")]
    pub down: Option<u64>,
    #[serde(default, rename = "bbr-profile", alias = "bbr_profile")]
    pub bbr_profile: Option<String>,
    #[serde(default, rename = "realm-opts", alias = "realm_opts")]
    pub realm_opts: Option<Value>,
    #[serde(
        default,
        rename = "initial-stream-receive-window",
        alias = "initial_stream_receive_window"
    )]
    pub initial_stream_receive_window: Option<Value>,
    #[serde(
        default,
        rename = "max-stream-receive-window",
        alias = "max_stream_receive_window"
    )]
    pub max_stream_receive_window: Option<Value>,
    #[serde(
        default,
        rename = "initial-connection-receive-window",
        alias = "initial_connection_receive_window"
    )]
    pub initial_connection_receive_window: Option<Value>,
    #[serde(
        default,
        rename = "max-connection-receive-window",
        alias = "max_connection_receive_window"
    )]
    pub max_connection_receive_window: Option<Value>,
    #[serde(
        default = "default_hy2_congestion_control",
        rename = "congestion-control",
        alias = "congestion_control",
        alias = "congestion-controller"
    )]
    pub congestion_control: String,
    #[serde(
        default = "default_true",
        deserialize_with = "crate::config_compat::common::deserialize_bool_true"
    )]
    pub udp: bool,
    #[serde(default)]
    pub alpn: Option<OneOrManyStrings>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoHysteria2Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoHysteria2Proxy")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoFluxProxy {
    pub name: String,
    pub server: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default, alias = "password", alias = "uuid")]
    pub key: String,
    #[serde(
        default = "default_true",
        deserialize_with = "crate::config_compat::common::deserialize_bool_true"
    )]
    pub udp: bool,
    #[serde(
        default,
        alias = "sni",
        alias = "server_name",
        alias = "server-name",
        alias = "serverName"
    )]
    pub servername: Option<String>,
    #[serde(
        default,
        rename = "client-fingerprint",
        alias = "client_fingerprint",
        alias = "clientFingerprint",
        alias = "fingerprint",
        deserialize_with = "deserialize_optional_fingerprint"
    )]
    pub client_fingerprint: Option<UtlsFingerprint>,
    #[serde(
        default,
        rename = "skip-cert-verify",
        alias = "skip_cert_verify",
        alias = "skipCertVerify",
        alias = "insecure",
        alias = "allow_insecure",
        alias = "allowInsecure",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub alpn: Option<OneOrManyStrings>,
    #[serde(
        default,
        rename = "resolved-v4",
        alias = "resolved_v4",
        alias = "resolvedV4"
    )]
    pub resolved_v4: Vec<Ipv4Addr>,
    #[serde(
        default,
        rename = "resolved-v6",
        alias = "resolved_v6",
        alias = "resolvedV6"
    )]
    pub resolved_v6: Vec<Ipv6Addr>,
    // audit23 M5: Option distinguishes absent channels
    // (synthesize defaults) from explicit channels: [].
    #[serde(
        default,
        deserialize_with = "crate::flux::config::deserialize_flux_wire_channels"
    )]
    pub channels: Option<Vec<FluxChannelWireConfig>>,
    #[serde(flatten)]
    pub options: FluxOptions,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoFluxProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoFluxProxy").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoSudokuProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub key: String,
    // UDP is always exposed by the client; defaulting to true
    // keeps configs that omit `udp` working while an explicit
    // `udp: false` is rejected at conversion.
    #[serde(
        default = "default_true",
        deserialize_with = "crate::config_compat::common::deserialize_bool_true"
    )]
    pub udp: bool,
    #[serde(flatten)]
    pub options: SudokuOptions,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoSudokuProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoSudokuProxy").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoMieruProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    pub password: String,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub udp: bool,
    #[serde(default = "default_tcp")]
    pub transport: String,
    #[serde(default)]
    pub multiplexing: Option<String>,
    #[serde(default, rename = "handshake-mode", alias = "handshake_mode")]
    pub handshake_mode: Option<String>,
    #[serde(default, rename = "traffic-pattern", alias = "traffic_pattern")]
    pub traffic_pattern: Option<String>,
    #[serde(default, rename = "nonce-pattern", alias = "nonce_pattern")]
    pub nonce_pattern: Option<String>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoMieruProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoMieruProxy").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoAnyTlsProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub udp: bool,
    #[serde(
        default = "default_true",
        deserialize_with = "crate::config_compat::common::deserialize_bool_true"
    )]
    pub tls: bool,
    #[serde(default, alias = "server-name", alias = "server_name", alias = "sni")]
    pub servername: Option<String>,
    #[serde(
        default,
        rename = "skip-cert-verify",
        alias = "skip_cert_verify",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub skip_cert_verify: bool,
    #[serde(
        default,
        rename = "client-fingerprint",
        alias = "client_fingerprint",
        deserialize_with = "deserialize_optional_fingerprint"
    )]
    pub client_fingerprint: Option<UtlsFingerprint>,
    #[serde(default)]
    pub alpn: Option<OneOrManyStrings>,
    #[serde(default, rename = "padding-scheme", alias = "padding_scheme")]
    pub padding_scheme: Vec<String>,
    /// Panel multiplex switch in mihomo shape: pack
    /// concurrent sessions onto shared AnyTLS connections.
    #[serde(default)]
    pub smux: Option<MihomoSmuxOptions>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoAnyTlsProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoAnyTlsProxy").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoNaiveProxy {
    pub name: String,
    pub server: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub udp: bool,
    #[serde(
        default = "default_true",
        deserialize_with = "crate::config_compat::common::deserialize_bool_true"
    )]
    pub tls: bool,
    #[serde(default, alias = "server-name", alias = "server_name", alias = "sni")]
    pub servername: Option<String>,
    #[serde(
        default,
        rename = "skip-cert-verify",
        alias = "skip_cert_verify",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub skip_cert_verify: bool,
    #[serde(
        default,
        rename = "client-fingerprint",
        alias = "client_fingerprint",
        deserialize_with = "deserialize_optional_fingerprint"
    )]
    pub client_fingerprint: Option<UtlsFingerprint>,
    #[serde(default)]
    pub alpn: Option<OneOrManyStrings>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub quic: bool,
    #[serde(
        default,
        rename = "quic-congestion-control",
        alias = "quic_congestion_control"
    )]
    pub quic_congestion_control: Option<String>,
    #[serde(default, rename = "udp-over-tcp", alias = "udp_over_tcp")]
    pub udp_over_tcp: Option<MihomoUdpOverTcpOptions>,
    #[serde(default, rename = "extra-headers", alias = "extra_headers")]
    pub extra_headers: BTreeMap<String, String>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoNaiveProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoNaiveProxy").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoTuicProxy {
    pub name: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(
        default = "default_true",
        deserialize_with = "crate::config_compat::common::deserialize_bool_true"
    )]
    pub udp: bool,
    #[serde(
        default = "default_true",
        deserialize_with = "crate::config_compat::common::deserialize_bool_true"
    )]
    pub tls: bool,
    #[serde(default, alias = "server-name", alias = "server_name", alias = "sni")]
    pub servername: Option<String>,
    #[serde(
        default,
        rename = "skip-cert-verify",
        alias = "skip_cert_verify",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub skip_cert_verify: bool,
    #[serde(
        default,
        rename = "client-fingerprint",
        alias = "client_fingerprint",
        deserialize_with = "deserialize_optional_fingerprint"
    )]
    pub client_fingerprint: Option<UtlsFingerprint>,
    #[serde(
        default,
        rename = "disable-sni",
        alias = "disable_sni",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub disable_sni: bool,
    #[serde(
        default,
        rename = "reduce-rtt",
        alias = "reduce_rtt",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub reduce_rtt: bool,
    #[serde(
        default,
        rename = "fast-open",
        alias = "fast_open",
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub fast_open: bool,
    #[serde(default)]
    pub alpn: Option<OneOrManyStrings>,
    #[serde(default, rename = "heartbeat-interval", alias = "heartbeat_interval")]
    pub heartbeat_interval: Option<u64>,
    #[serde(default, rename = "max-open-streams", alias = "max_open_streams")]
    pub max_open_streams: Option<Value>,
    #[serde(
        default,
        rename = "max-udp-relay-packet-size",
        alias = "max_udp_relay_packet_size"
    )]
    pub max_udp_relay_packet_size: Option<Value>,
    #[serde(default, rename = "request-timeout", alias = "request_timeout")]
    pub request_timeout: Option<Value>,
    #[serde(default, rename = "bbr-profile", alias = "bbr_profile")]
    pub bbr_profile: Option<String>,
    #[serde(
        default = "default_tuic_congestion_control",
        rename = "congestion-controller",
        alias = "congestion_control",
        alias = "congestion-control"
    )]
    pub congestion_control: String,
    #[serde(
        default = "default_tuic_udp_relay_mode",
        rename = "udp-relay-mode",
        alias = "udp_relay_mode"
    )]
    pub udp_relay_mode: String,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoTuicProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoTuicProxy").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct MihomoRealityOpts {
    #[serde(rename = "public-key", alias = "public_key")]
    pub public_key: String,
    #[serde(default, rename = "short-id", alias = "short_id")]
    pub short_id: String,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoRealityOpts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoRealityOpts").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct MihomoSmuxOptions {
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_default"
    )]
    pub enabled: bool,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default, rename = "max-connections", alias = "max_connections")]
    pub max_connections: Option<u32>,
    #[serde(default, rename = "min-streams", alias = "min_streams")]
    pub min_streams: Option<u32>,
    #[serde(default, rename = "max-streams", alias = "max_streams")]
    pub max_streams: Option<u32>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoSmuxOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("MihomoSmuxOptions").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct MihomoWsOptions {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoWsOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoWsOptions").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct MihomoGrpcOptions {
    #[serde(default, rename = "grpc-service-name", alias = "grpc_service_name")]
    pub grpc_service_name: Option<String>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoGrpcOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("MihomoGrpcOptions").finish_non_exhaustive()
    }
}

/// mihomo `http-opts`: TCP HTTP header camouflage options for
/// `network: http` (method/path/headers of the fake request head).
#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct MihomoHttpOptions {
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path: Option<OneOrManyStrings>,
    #[serde(default)]
    pub headers: BTreeMap<String, OneOrManyStrings>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoHttpOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoHttpOptions").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct MihomoXhttpOptions {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(flatten)]
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoXhttpOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("MihomoXhttpOptions").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct MihomoUdpOverTcpOptions {
    pub enabled: bool,
    pub version: Option<Value>,
    pub fields: BTreeMap<String, Value>,
}
impl std::fmt::Debug for MihomoUdpOverTcpOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("MihomoUdpOverTcpOptions")
            .finish_non_exhaustive()
    }
}

impl<'de> Deserialize<'de> for MihomoUdpOverTcpOptions {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Bool(bool),
            Object {
                #[serde(
                    default,
                    deserialize_with = "crate::config_compat::common::deserialize_bool_default"
                )]
                enabled: bool,
                #[serde(default)]
                version: Option<Value>,
                #[serde(flatten)]
                fields: BTreeMap<String, Value>,
            },
        }

        match Raw::deserialize(deserializer)? {
            Raw::Bool(enabled) => Ok(Self {
                enabled,
                version: None,
                fields: BTreeMap::new(),
            }),
            Raw::Object {
                enabled,
                version,
                fields,
            } => Ok(Self {
                enabled,
                version,
                fields,
            }),
        }
    }
}

impl MihomoUdpOverTcpOptions {
    fn enabled_for(&self, protocol: &str, name: &str) -> Result<bool> {
        ensure_no_extra_fields(
            &format!("mihomo {protocol} proxy {name} udp-over-tcp"),
            &self.fields,
        )?;
        if !self.enabled {
            ensure!(
                self.version
                    .as_ref()
                    .is_none_or(|value| !value_has_data(value)),
                "mihomo {protocol} proxy {name} sets udp-over-tcp version while udp-over-tcp is disabled"
            );
            return Ok(false);
        }
        if let Some(version) = &self.version {
            let is_v2 = match version {
                Value::Number(number) => number.as_u64() == Some(2),
                Value::String(text) => text.trim() == "2",
                _ => false,
            };
            ensure!(
                is_v2,
                "mihomo {protocol} proxy {name} sets udp-over-tcp version {:?}; Aerion UDP-over-TCP uses version 2 framing",
                version
            );
        }
        Ok(true)
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum OneOrManyStrings {
    One(String),
    Many(Vec<String>),
}
impl std::fmt::Debug for OneOrManyStrings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: may carry credential-bearing strings in some fields.
        f.debug_struct("OneOrManyStrings").finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub enum MihomoClientConfig {
    Route(RouteClientConfig),
    Shadowsocks(ShadowsocksClientConfig),
    SocksProxy(SocksProxyClientConfig),
    HttpProxy(HttpProxyClientConfig),
    Vless(VlessClientConfig),
    Vmess(VmessClientConfig),
    Trojan(TrojanClientConfig),
    Hysteria2(Hysteria2ClientConfig),
    AnyTls(ClientConfig),
    Mieru(MieruClientConfig),
    Sudoku(SudokuClientConfig),
    Flux(FluxClientConfig),
    Naive(NaiveClientConfig),
    Tuic(TuicClientConfig),
}
impl std::fmt::Debug for MihomoClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MihomoClientConfig").finish_non_exhaustive()
    }
}

enum MihomoResolvedProxy<'a> {
    Proxy(&'a MihomoProxy),
    Route(RouteDecision),
}

impl MihomoConfig {
    pub fn reject_unsupported_top_level_fields(&self) -> Result<()> {
        // Upstream-default spellings carry no behaviour to
        // honour (`mode: rule`, `log-level: info`, empty
        // placeholders); rejecting them only breaks configs
        // that are already at the default.
        let unsupported: BTreeMap<String, Value> = self
            .extra
            .iter()
            .filter(|(key, value)| !mihomo_top_level_default(key, value))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        ensure_no_extra_fields("mihomo config", &unsupported)?;
        crate::config_compat::common::warn_all_duplicate_names(
            "mihomo proxy/proxy-group",
            self.proxies
                .iter()
                .map(|proxy| proxy.name())
                .chain(self.proxy_groups.iter().map(|group| group.name.as_str())),
        );
        self.dns.reject_unsupported_fields()?;
        // audit16 L12: validate enhanced-mode even when TUN is
        // absent/disabled (was only checked on the TUN path, so
        // a garbage value silently meant no fake-ip).
        match self
            .dns
            .enhanced_mode
            .as_deref()
            .map(str::trim)
            .filter(|mode| !mode.is_empty())
        {
            None => {}
            Some(mode)
                if mode.eq_ignore_ascii_case("fake-ip")
                    || mode.eq_ignore_ascii_case("redir-host")
                    || mode.eq_ignore_ascii_case("normal") => {}
            Some(mode) => {
                anyhow::bail!("mihomo dns.enhanced-mode {mode:?} is not supported");
            }
        }
        if let Some(range) = &self.dns.fake_ip_range
            && !range.trim().is_empty()
        {
            // audit17 L05: real CIDR validation (was slash-only,
            // so foo/bar and 999.0.0.0/99 passed until TUN start).
            let range = range.trim();
            // audit18 L08: bare IP (no /prefix), signed prefix
            // (+24), IPv6 in the v4 field, and host-bits-set
            // ranges are all rejected loudly instead of
            // reaching the TUN pool in an unknown shape.
            let valid = match range.split_once('/') {
                Some((ip, prefix)) => {
                    let prefix = prefix.trim();
                    let prefix_ok = !prefix.is_empty()
                        && prefix.bytes().all(|b| b.is_ascii_digit())
                        && prefix.parse::<u32>().is_ok_and(|p| p <= 32);
                    match (ip.trim().parse::<std::net::Ipv4Addr>(), prefix_ok) {
                        (Ok(ip), true) => {
                            let prefix = prefix.parse::<u32>().unwrap_or(33);
                            let host_mask = if prefix == 32 { 0 } else { u32::MAX >> prefix };
                            u32::from(ip) & host_mask == 0
                        }
                        _ => false,
                    }
                }
                None => false,
            };
            if !valid {
                anyhow::bail!("mihomo dns.fake-ip-range {range:?} is not a CIDR range");
            }
            let fake_ip_mode = self
                .dns
                .enhanced_mode
                .as_deref()
                .is_some_and(|mode| mode.trim().eq_ignore_ascii_case("fake-ip"));
            if !fake_ip_mode {
                tracing::warn!(
                    "mihomo dns.fake-ip-range is set without enhanced-mode fake-ip; ignoring it"
                );
            }
        }
        if let Some(tun) = &self.tun {
            tun.reject_unsupported_fields()?;
        }
        Ok(())
    }

    pub fn proxy(&self, name: &str) -> Option<&MihomoProxy> {
        crate::config_compat::common::warn_if_duplicate_name(
            "mihomo proxy",
            name,
            self.proxies
                .iter()
                .filter(|proxy| proxy.name() == name)
                .count(),
        );
        self.proxies.iter().find(|proxy| proxy.name() == name)
    }

    pub fn proxy_group(&self, name: &str) -> Option<&MihomoProxyGroup> {
        crate::config_compat::common::warn_if_duplicate_name(
            "mihomo proxy-group",
            name,
            self.proxy_groups
                .iter()
                .filter(|group| group.name.as_str() == name)
                .count(),
        );
        self.proxy_groups
            .iter()
            .find(|group| group.name.as_str() == name)
    }

    pub fn profile_names(&self) -> Vec<&str> {
        self.proxies
            .iter()
            .map(MihomoProxy::name)
            .chain(self.proxy_groups.iter().map(|group| group.name.as_str()))
            .collect()
    }

    pub fn resolved_proxy_config(
        &self,
        name: &str,
        listen: SocketAddr,
    ) -> Result<MihomoClientConfig> {
        self.reject_unsupported_top_level_fields()?;
        self.reject_unsupported_local_listener_options()?;
        match self.resolve_proxy_target(name)? {
            MihomoResolvedProxy::Proxy(proxy) => proxy.to_client_config(listen),
            MihomoResolvedProxy::Route(default) => {
                Ok(MihomoClientConfig::Route(RouteClientConfig {
                    listen,
                    default,
                    private_block: false,
                }))
            }
        }
    }

    fn resolve_proxy_target<'a>(&'a self, name: &str) -> Result<MihomoResolvedProxy<'a>> {
        let mut current = name.trim().to_string();
        ensure!(!current.is_empty(), "mihomo proxy name is empty");
        let mut seen = BTreeSet::new();
        loop {
            match RouteDecision::from_outbound(&current)? {
                RouteDecision::Direct => {
                    return Ok(MihomoResolvedProxy::Route(RouteDecision::Direct));
                }
                RouteDecision::Block => {
                    return Ok(MihomoResolvedProxy::Route(RouteDecision::Block));
                }
                RouteDecision::Proxy(tag) => current = tag,
            }
            if let Some(proxy) = self.proxy(&current) {
                return Ok(MihomoResolvedProxy::Proxy(proxy));
            }
            ensure!(
                seen.insert(current.clone()),
                "mihomo proxy-group cycle includes {current}"
            );
            let group = self
                .proxy_group(&current)
                .with_context(|| format!("mihomo proxy {current} was not found"))?;
            current = group.static_target()?;
        }
    }

    pub fn local_socks_listen(&self) -> Result<Option<SocketAddr>> {
        self.reject_unsupported_top_level_fields()?;
        self.reject_unsupported_local_listener_options()?;
        // audit15 L-19: mixed+socks on different ports used to
        // silently open only mixed. Aerion exposes one local
        // listener; fail loudly (same port is fine: mixed
        // already speaks SOCKS).
        if let (Some(mixed), Some(socks)) = (self.mixed_port, self.socks_port)
            && mixed != 0
            && socks != 0
            && mixed != socks
        {
            anyhow::bail!(
                "mihomo mixed-port {mixed} and socks-port {socks} are two listeners; Aerion config runner exposes one local SOCKS listener"
            );
        }
        // Port 0 disables the listener in mihomo semantics; it
        // must not become a random ephemeral listen.
        let Some(port) = self
            .mixed_port
            .filter(|port| *port != 0)
            .or_else(|| self.socks_port.filter(|port| *port != 0))
        else {
            return Ok(None);
        };
        let ip = match self.bind_address.as_deref().map(str::trim) {
            Some("") | None if self.allow_lan => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Some("") | None => IpAddr::V4(Ipv4Addr::LOCALHOST),
            Some("*") => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            Some(value) => value
                .parse()
                .with_context(|| format!("parse mihomo bind-address {value}"))?,
        };
        if !self.allow_lan && !ip.is_loopback() {
            tracing::warn!(
                "mihomo bind-address {ip} exposes the local listener beyond loopback despite allow-lan: false; bind-address wins"
            );
        }
        Ok(Some(SocketAddr::new(ip, port)))
    }

    fn reject_unsupported_local_listener_options(&self) -> Result<()> {
        ensure!(
            self.port.is_none_or(|port| port == 0),
            "mihomo port is an HTTP proxy listener; Aerion config runner exposes a SOCKS listener only"
        );
        for (field, value, reason) in [
            (
                "redir-port",
                &self.redir_port,
                "redirect transparent proxy listener support",
            ),
            (
                "tproxy-port",
                &self.tproxy_port,
                "TPROXY transparent proxy listener support",
            ),
            (
                "authentication",
                &self.authentication,
                "authenticated local proxy listener support",
            ),
            (
                "skip-auth-prefixes",
                &self.skip_auth_prefixes,
                "local authentication bypass prefix support",
            ),
            (
                "lan-allowed-ips",
                &self.lan_allowed_ips,
                "LAN source allow-list enforcement",
            ),
            (
                "lan-disallowed-ips",
                &self.lan_disallowed_ips,
                "LAN source deny-list enforcement",
            ),
        ] {
            ensure!(
                !value
                    .as_ref()
                    .map(|value| !mihomo_value_is_placeholder(value))
                    .unwrap_or(false),
                "mihomo {field} requires {reason}"
            );
        }
        Ok(())
    }

    pub fn route_table(&self) -> Result<RouteTable> {
        self.route_table_with_assets(None)
    }

    pub fn route_table_with_assets(&self, assets_dir: Option<&Path>) -> Result<RouteTable> {
        self.reject_unsupported_top_level_fields()?;
        self.reject_unsupported_local_listener_options()?;
        let mut table = RouteTable::default();
        for (index, rule) in self.rules.iter().enumerate() {
            table
                .rules
                .extend(self.parse_mihomo_route_rules(rule, index)?);
            ensure!(
                table.rules.len() <= 100_000,
                "mihomo rules expand to more than 100000 route rules"
            );
        }
        if let Some(dir) = assets_dir {
            load_mihomo_route_assets(&mut table, dir)?;
        } else {
            ensure_mihomo_route_assets(&table, None)?;
        }
        Ok(table)
    }

    fn parse_mihomo_route_rules(&self, raw: &str, index: usize) -> Result<Vec<RouteRule>> {
        let location = format!("mihomo rules[{index}]");
        self.parse_mihomo_route_expr(raw, &location, None)
    }

    fn parse_mihomo_route_expr(
        &self,
        raw: &str,
        location: &str,
        action: Option<RouteDecision>,
    ) -> Result<Vec<RouteRule>> {
        let parts = split_mihomo_rule(raw);
        ensure!(
            !parts.is_empty() && !parts[0].is_empty(),
            "{location} is empty"
        );
        let kind = parts[0].to_ascii_uppercase();
        if kind == "DOMAIN-REGEX" {
            return Ok(vec![parse_mihomo_domain_regex_rule(raw, location, action)?]);
        }
        match kind.as_str() {
            "RULE-SET" => self.parse_mihomo_rule_set_expr(&parts, location, action),
            "OR" | "AND" | "NOT" => self.parse_mihomo_logical_expr(raw, location, action),
            _ => Ok(vec![parse_mihomo_route_rule_parts(
                &parts, location, action,
            )?]),
        }
    }

    fn parse_mihomo_rule_set_expr(
        &self,
        parts: &[&str],
        location: &str,
        action: Option<RouteDecision>,
    ) -> Result<Vec<RouteRule>> {
        ensure!(
            parts.len() > 1 && !parts[1].is_empty(),
            "{location} RULE-SET is missing provider"
        );
        let action = match action {
            Some(action) => {
                ensure!(
                    parts.len() == 2,
                    "{location} RULE-SET child rule sets its own action"
                );
                action
            }
            None => {
                ensure!(parts.len() > 2, "{location} RULE-SET is missing outbound");
                RouteDecision::from_outbound(parts[2])?
            }
        };
        let provider = self
            .rule_providers
            .get(parts[1])
            .with_context(|| format!("{location} RULE-SET provider {} was not found", parts[1]))?;
        provider.to_route_rules(parts[1], self.source_dir.as_deref(), action)
    }

    fn parse_mihomo_logical_expr(
        &self,
        raw: &str,
        location: &str,
        action: Option<RouteDecision>,
    ) -> Result<Vec<RouteRule>> {
        let (kind, payload, action) = split_mihomo_logical_rule(raw, location, action)?;
        parse_mihomo_logical_rules(
            &kind,
            payload,
            location,
            action,
            |child, location, action| self.parse_mihomo_route_expr(child, location, Some(action)),
        )
    }

    pub fn tun_enabled(&self) -> bool {
        self.tun.as_ref().map(|tun| tun.enable).unwrap_or(false)
    }

    pub fn tun_config(&self, proxy_listen: SocketAddr) -> Result<Option<TunConfig>> {
        self.reject_unsupported_top_level_fields()?;
        self.reject_unsupported_local_listener_options()?;
        let Some(tun) = &self.tun else {
            return Ok(None);
        };
        if !tun.enable {
            return Ok(None);
        }
        ensure!(
            tun.route_exclude_address_set
                .as_ref()
                .is_none_or(|set| set.to_vec().iter().all(|v| v.trim().is_empty())),
            "mihomo tun route-exclude-address-set requires rule-set data"
        );
        let mut config = TunConfig::new(socks_proxy_url(proxy_listen));
        config.tun_name = tun.device.as_ref().map(|value| value.trim().to_string());
        if let Some(auto_route) = tun.auto_route {
            config.setup = auto_route;
        }
        if let Some(mtu) = tun.mtu {
            ensure!(
                (576..=9000).contains(&mtu),
                "mihomo tun mtu {mtu} is outside 576..=9000"
            );
            config.mtu = mtu;
        }
        config.ipv6 = self.ipv6;
        match self
            .dns
            .enhanced_mode
            .as_deref()
            .map(str::trim)
            .filter(|mode| !mode.is_empty())
        {
            None => {}
            Some(mode) if mode.eq_ignore_ascii_case("fake-ip") => {
                config.dns = TunDnsStrategy::Virtual;
            }
            Some(mode)
                if mode.eq_ignore_ascii_case("redir-host")
                    || mode.eq_ignore_ascii_case("normal") =>
            {
                tracing::warn!(
                    "mihomo dns.enhanced-mode {mode} is not fake-ip; using direct DNS in TUN"
                );
            }
            Some(mode) => {
                anyhow::bail!("mihomo dns.enhanced-mode {mode:?} is not supported");
            }
        }
        if let Some(fake_ip_range) = &self.dns.fake_ip_range {
            if config.dns == TunDnsStrategy::Virtual {
                config.virtual_dns_pool = fake_ip_range.trim().to_string();
            } else if !fake_ip_range.trim().is_empty() {
                tracing::warn!(
                    "mihomo dns.fake-ip-range is set without enhanced-mode fake-ip; ignoring it"
                );
            }
        }
        if let Some(dns_hijack) = &tun.dns_hijack {
            let entries = dns_hijack.to_vec();
            for entry in &entries {
                let entry = entry.trim().to_ascii_lowercase();
                ensure!(
                    matches!(
                        entry.as_str(),
                        "any:53" | "tcp://any:53" | "udp://any:53" | "any" | "0.0.0.0:53"
                    ),
                    "mihomo tun dns-hijack entry {entry:?} is not supported; Aerion hijacks DNS on port 53 only"
                );
            }
            // An empty dns-hijack list hijacks nothing; it must
            // not switch the DNS strategy.
            if !entries.is_empty() && config.dns == TunDnsStrategy::Direct {
                config.dns = TunDnsStrategy::OverTcp;
            }
        }
        if let Some(bypass) = &tun.route_exclude_address {
            config.bypass = bypass.to_vec();
        }
        Ok(Some(config))
    }
}

impl MihomoDnsConfig {
    fn reject_unsupported_fields(&self) -> Result<()> {
        ensure_no_extra_fields("mihomo dns", &self.extra)
    }
}

impl MihomoTunConfig {
    fn reject_unsupported_fields(&self) -> Result<()> {
        ensure_no_extra_fields("mihomo tun", &self.extra)
    }
}

mod proxy;
mod route;

pub use route::load_mihomo_route_assets;
use route::*;

/// Empty/default placeholder: null, false, 0, empty string,
/// or containers of placeholders (`redir-port: 0` disables the
/// listener upstream; `authentication: false` is no auth).
fn mihomo_value_is_placeholder(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => true,
        Value::Bool(true) => false,
        Value::Number(number) => {
            number.as_i64() == Some(0) || number.as_u64() == Some(0) || number.as_f64() == Some(0.0)
        }
        Value::String(value) => value.trim().is_empty(),
        Value::Sequence(value) => value.iter().all(mihomo_value_is_placeholder),
        Value::Mapping(value) => value.values().all(mihomo_value_is_placeholder),
        Value::Tagged(value) => mihomo_value_is_placeholder(&value.value),
    }
}

fn mihomo_top_level_default(key: &str, value: &Value) -> bool {
    if mihomo_value_is_placeholder(value) {
        return true;
    }
    let text = value.as_str().map(str::trim).unwrap_or_default();
    match key {
        "mode" => text.eq_ignore_ascii_case("rule"),
        "log-level" | "log_level" => text.eq_ignore_ascii_case("info"),
        _ => false,
    }
}

fn value_has_data(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(_) => true,
        Value::Number(_) => true,
        Value::String(value) => !value.trim().is_empty(),
        Value::Sequence(value) => value.iter().any(value_has_data),
        Value::Mapping(value) => value.values().any(value_has_data),
        Value::Tagged(value) => value_has_data(&value.value),
    }
}

fn option_text_has_data(value: Option<&String>) -> bool {
    value.is_some_and(|value| !value.trim().is_empty())
}

fn ensure_no_extra_fields(owner: &str, fields: &BTreeMap<String, Value>) -> Result<()> {
    // Placeholder-aware like the other surfaces (audit13
    // L-10): null/empty-string/empty-container unknown fields
    // are absent; false/0 are data.
    let unsupported: Vec<&String> = fields
        .iter()
        .filter(|(_, value)| value_has_data(value))
        .map(|(key, _)| key)
        .collect();
    ensure!(
        unsupported.is_empty(),
        "{owner} has unsupported fields {}",
        crate::config_compat::common::bounded_field_list(unsupported.iter().map(|s| s.as_str()))
    );
    Ok(())
}

fn ensure_no_proxy_extra_fields(owner: &str, fields: &BTreeMap<String, Value>) -> Result<()> {
    let unsupported = fields
        .iter()
        .filter(|(key, value)| !key.eq_ignore_ascii_case("type") && value_has_data(value))
        .map(|(key, _)| key)
        .collect::<Vec<_>>();
    ensure!(
        unsupported.is_empty(),
        "{owner} has unsupported fields {}",
        crate::config_compat::common::bounded_field_list(unsupported.iter().map(|s| s.as_str()))
    );
    Ok(())
}

fn mihomo_mapping_str<'a>(mapping: &'a Mapping, key: &str) -> Option<&'a str> {
    mapping
        .get(Value::String(key.to_string()))
        .and_then(Value::as_str)
}

fn mihomo_string_fields(mapping: &Mapping) -> BTreeMap<String, Value> {
    mapping
        .iter()
        .map(|(key, value)| {
            // Non-string keys must not vanish: they would bypass
            // the unknown-field guard. Render them visibly so
            // the guard rejects them by name.
            let key = match key {
                Value::String(key) => key.clone(),
                other => format!("<non-string key {other:?}>"),
            };
            (key, value.clone())
        })
        .collect()
}

pub(super) fn normalize_mihomo_proxy_value(value: &Value) -> Result<Value> {
    let Value::Mapping(mapping) = value else {
        return Ok(value.clone());
    };
    let mut out = mapping.clone();
    // audit20 L07: placeholder/scalar cleaning (nulls, alias
    // placeholder twins, numeric password/name, yes/on bools)
    // before coalesce/decode, same as the top-level loader.
    {
        let mut wrapped = Value::Mapping(std::mem::take(&mut out));
        crate::config::clean_yaml_placeholders(&mut wrapped);
        if let Value::Mapping(cleaned) = wrapped {
            out = cleaned;
        }
    }
    let kind = mihomo_mapping_str(&out, "type")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    coalesce_sni_keys(
        &mut out,
        "servername",
        &[
            "servername",
            "sni",
            "server-name",
            "server_name",
            "serverName",
        ],
    )?;
    if let (Some(server), Some(host)) = (
        out.get(Value::String("server".into())).cloned(),
        out.get(Value::String("host".into())).cloned(),
    ) {
        // audit20 L07: placeholder server/host does not conflict;
        // equivalent representations agree.
        if !value_has_data(&server) && value_has_data(&host) {
            out.remove(Value::String("server".into()));
            out.insert(Value::String("server".into()), host);
        } else {
            ensure!(
                !value_has_data(&host) || yaml_values_agree_mode(&server, &host, "server"),
                "mihomo proxy sets conflicting server and host values; keep one"
            );
        }
        out.remove(Value::String("host".into()));
    }
    if kind == "flux" {
        coalesce_alias_keys(&mut out, "key", &["key", "password", "uuid"])?;
        // audit33 M6: camel spellings join the coalesce
        // groups (struct aliases alone left double
        // spellings / merge-base + explicit camel as
        // duplicate-field at decode).
        coalesce_alias_keys(
            &mut out,
            "skip-cert-verify",
            &[
                "skip-cert-verify",
                "skip_cert_verify",
                "skipCertVerify",
                "insecure",
                "allow_insecure",
                "allowInsecure",
            ],
        )?;
        coalesce_alias_keys(
            &mut out,
            "client-fingerprint",
            &[
                "client-fingerprint",
                "client_fingerprint",
                "clientFingerprint",
                "fingerprint",
            ],
        )?;
        // FluxOptions five fields: snake/kebab/camel
        // double spellings coalesce like channel fields.
        for (canonical, group) in [
            (
                "ip_strategy",
                &["ip_strategy", "ip-strategy", "ipStrategy"][..],
            ),
            (
                "standby_channels",
                &["standby_channels", "standby-channels", "standbyChannels"][..],
            ),
            (
                "channel_max_mbps",
                &["channel_max_mbps", "channel-max-mbps", "channelMaxMbps"][..],
            ),
            (
                "rotation_interval_sec",
                &[
                    "rotation_interval_sec",
                    "rotation-interval-sec",
                    "rotation-interval",
                    "rotationIntervalSec",
                ][..],
            ),
            (
                "rotation_bytes_mb",
                &[
                    "rotation_bytes_mb",
                    "rotation-bytes-mb",
                    "rotation-bytes",
                    "rotationBytesMb",
                ][..],
            ),
        ] {
            coalesce_alias_keys(&mut out, canonical, group)?;
        }
    } else {
        coalesce_alias_keys(
            &mut out,
            "skip-cert-verify",
            &[
                "skip-cert-verify",
                "skip_cert_verify",
                "skipCertVerify",
                "insecure",
                "allow_insecure",
                "allowInsecure",
            ],
        )?;
        coalesce_alias_keys(
            &mut out,
            "client-fingerprint",
            &[
                "client-fingerprint",
                "client_fingerprint",
                "clientFingerprint",
            ],
        )?;
        coalesce_alias_keys(
            &mut out,
            "obfs-password",
            &["obfs-password", "obfs_password"],
        )?;
    }
    for (canonical, group) in [
        ("plugin-opts", &["plugin-opts", "plugin_opts"][..]),
        ("udp-over-tcp", &["udp-over-tcp", "udp_over_tcp"][..]),
        (
            "packet-encoding",
            &["packet-encoding", "packet_encoding"][..],
        ),
        ("reality-opts", &["reality-opts", "reality_opts"][..]),
        ("ws-opts", &["ws-opts", "ws_opts"][..]),
        ("grpc-opts", &["grpc-opts", "grpc_opts"][..]),
        ("http-opts", &["http-opts", "http_opts"][..]),
        (
            "xhttp-opts",
            &[
                "xhttp-opts",
                "xhttp_opts",
                "splithttp-opts",
                "splithttp_opts",
            ][..],
        ),
        ("alterId", &["alterId", "alter_id"][..]),
        ("hop-interval", &["hop-interval", "hop_interval"][..]),
        ("bbr-profile", &["bbr-profile", "bbr_profile"][..]),
        ("realm-opts", &["realm-opts", "realm_opts"][..]),
        (
            "congestion-control",
            &[
                "congestion-control",
                "congestion_control",
                "congestion-controller",
            ][..],
        ),
        ("public-key", &["public-key", "public_key"][..]),
        ("short-id", &["short-id", "short_id"][..]),
        (
            "resolved-v4",
            &["resolved-v4", "resolved_v4", "resolvedV4"][..],
        ),
        (
            "resolved-v6",
            &["resolved-v6", "resolved_v6", "resolvedV6"][..],
        ),
        ("handshake-mode", &["handshake-mode", "handshake_mode"][..]),
        (
            "traffic-pattern",
            &["traffic-pattern", "traffic_pattern"][..],
        ),
        ("nonce-pattern", &["nonce-pattern", "nonce_pattern"][..]),
        ("padding-scheme", &["padding-scheme", "padding_scheme"][..]),
        ("extra-headers", &["extra-headers", "extra_headers"][..]),
        (
            "quic-congestion-control",
            &["quic-congestion-control", "quic_congestion_control"][..],
        ),
        ("disable-sni", &["disable-sni", "disable_sni"][..]),
        ("reduce-rtt", &["reduce-rtt", "reduce_rtt"][..]),
        ("fast-open", &["fast-open", "fast_open"][..]),
        (
            "heartbeat-interval",
            &["heartbeat-interval", "heartbeat_interval"][..],
        ),
        ("udp-relay-mode", &["udp-relay-mode", "udp_relay_mode"][..]),
    ] {
        coalesce_alias_keys(&mut out, canonical, group)?;
    }
    if let Some(Value::Sequence(channels)) = out.get_mut(Value::String("channels".into())) {
        for ch in channels.iter_mut() {
            if let Value::Mapping(ch_map) = ch {
                // audit33 M6: a disabled channel (or one
                // whose state arrives via a merge key the
                // wire layer expands) must not reject the
                // proxy here on alias garbage; the wire
                // deserializer short-circuits disabled
                // channels and coalesces the rest with
                // explicit/merged order normalize cannot see.
                let (state, conflict) = crate::flux::config::flux_explicit_state(ch_map);
                if ch_map.contains_key(Value::String("<<".into()))
                    || (state == Some(false) && !conflict)
                {
                    continue;
                }
                coalesce_sni_keys(
                    ch_map,
                    "sni",
                    &[
                        "sni",
                        "servername",
                        "server_name",
                        "server-name",
                        "serverName",
                    ],
                )?;
                coalesce_alias_keys(
                    ch_map,
                    "server",
                    &[
                        "server",
                        "connect_host",
                        "connect-host",
                        "connectHost",
                        "host",
                    ],
                )?;
                coalesce_alias_keys(
                    ch_map,
                    "ports",
                    &[
                        "ports",
                        "connect_ports",
                        "connect-ports",
                        "connectPorts",
                        "port",
                    ],
                )?;
                coalesce_alias_keys(
                    ch_map,
                    "fingerprint",
                    &[
                        "fingerprint",
                        "client-fingerprint",
                        "client_fingerprint",
                        "clientFingerprint",
                    ],
                )?;
                coalesce_alias_keys(
                    ch_map,
                    "insecure",
                    &[
                        "insecure",
                        "skip-cert-verify",
                        "skip_cert_verify",
                        "skipCertVerify",
                        "allow_insecure",
                        "allowInsecure",
                    ],
                )?;
                coalesce_alias_keys(
                    ch_map,
                    "public_key",
                    &["public_key", "public-key", "publicKey"],
                )?;
                coalesce_alias_keys(
                    ch_map,
                    "tls_binding",
                    &["tls_binding", "tls-binding", "tlsBinding"],
                )?;
            }
        }
    }
    Ok(Value::Mapping(out))
}

fn coalesce_sni_keys(mapping: &mut Mapping, canonical: &str, keys: &[&str]) -> Result<()> {
    let mut values: Vec<String> = Vec::new();
    for key in keys {
        if let Some(v) = mapping.remove(Value::String((*key).to_string())) {
            if v.is_null() {
                continue;
            }
            // A non-string SNI (number/bool/mapping) was silently
            // deleted, falling back to the server name for cert
            // verification. Reject it instead.
            let text = v
                .as_str()
                .map(str::trim)
                .with_context(|| format!("mihomo proxy {key} must be a string SNI, got {v:?}"))?;
            if !text.is_empty() && !values.iter().any(|existing| existing == text) {
                values.push(text.to_string());
            }
        }
    }
    // Distinct SNI aliases are a configuration conflict, not a
    // preference order: silently picking one changes the
    // certificate name being verified.
    ensure!(
        values.len() <= 1,
        "mihomo proxy sets conflicting SNI aliases {values:?}; keep one of {keys:?}"
    );
    if let Some(chosen) = values.into_iter().next() {
        mapping.insert(Value::String(canonical.to_string()), Value::String(chosen));
    }
    Ok(())
}

/// audit20 L07 + audit21 L06: representation-only differences
/// agree only where the field type allows it. Strict
/// (credential/string) fields compare exactly; numeric/bool
/// fields accept canonical representations only ("51820" vs
/// 51820, "true" vs true -- not "0123"/"yes"/trimmed secrets).
fn yaml_values_agree_mode(a: &Value, b: &Value, canonical: &str) -> bool {
    let strict = alias_field_is_strict(canonical);
    if strict {
        if a == b {
            return true;
        }
        // audit24 L04: single-element array vs scalar agrees
        // even strict (inner value exact), like the panel.
        return match (a, b) {
            (Value::Sequence(items), other) | (other, Value::Sequence(items)) => {
                items.len() == 1 && &items[0] == other
            }
            _ => false,
        };
    }
    // audit24 L04: yes/on/no/off only bool-agree against an
    // actual bool counterpart; a string-semantics field
    // (mode/type) written "yes" vs true must not merge.
    match (a, b) {
        (Value::String(t), Value::Bool(flag)) | (Value::Bool(flag), Value::String(t)) => {
            // audit26 L02: string-semantics canonicals (enum
            // fields) must not merge "true" with true.
            const BOOL_ONLY: &[&str] = &[
                "skip-cert-verify",
                "insecure",
                "udp-over-tcp",
                "disable-sni",
                "reduce-rtt",
                "fast-open",
                "tls_binding",
                "resolved-v4",
                "resolved-v6",
                "udp",
                "enabled",
            ];
            return BOOL_ONLY.contains(&canonical)
                && matches!(
                    (t.trim().to_ascii_lowercase().as_str(), flag),
                    ("true" | "yes" | "on" | "1", true) | ("false" | "no" | "off" | "0", false)
                );
        }
        _ => {}
    }
    // audit25 L02: bool spellings double-written agree on
    // bool canonicals; enum canonicals agree case-insensitively.
    const BOOL_CANONICALS: &[&str] = &[
        "skip-cert-verify",
        "insecure",
        "udp-over-tcp",
        "disable-sni",
        "reduce-rtt",
        "fast-open",
        "tls_binding",
        "resolved-v4",
        "resolved-v6",
        "udp",
        "enabled",
    ];
    const ENUM_CANONICALS: &[&str] = &[
        "packet-encoding",
        "bbr-profile",
        "congestion-control",
        "handshake-mode",
        "udp-relay-mode",
        "quic-congestion-control",
        "transport",
        "network",
        "ip-version",
        "ip_version",
        "mode",
        "type",
    ];
    if let (Value::String(x), Value::String(y)) = (a, b) {
        let (x, y) = (x.trim().to_ascii_lowercase(), y.trim().to_ascii_lowercase());
        if BOOL_CANONICALS.contains(&canonical) {
            let polarity = |s: &str| match s {
                "true" | "yes" | "on" | "1" => Some(true),
                "false" | "no" | "off" | "0" => Some(false),
                _ => None,
            };
            if let (Some(px), Some(py)) = (polarity(&x), polarity(&y)) {
                return px == py;
            }
        }
        if ENUM_CANONICALS.contains(&canonical) && x == y {
            return true;
        }
    }
    fn norm(v: &Value, canonical: &str) -> Value {
        match v {
            Value::String(t) => {
                let t = t.trim();
                // audit22 L06: bool spellings single-write
                // accepts must also agree when double-written.
                // audit26 L02: only bool canonicals fold
                // "true"->true; enum/string-semantics fields
                // keep the literal string (and numeric string).
                let bool_canonical = matches!(
                    canonical,
                    "skip-cert-verify"
                        | "insecure"
                        | "udp-over-tcp"
                        | "disable-sni"
                        | "reduce-rtt"
                        | "fast-open"
                        | "tls_binding"
                        | "resolved-v4"
                        | "resolved-v6"
                        | "udp"
                        | "enabled"
                );
                let string_semantics = matches!(
                    canonical,
                    "packet-encoding"
                        | "bbr-profile"
                        | "congestion-control"
                        | "handshake-mode"
                        | "udp-relay-mode"
                        | "quic-congestion-control"
                        | "transport"
                        | "network"
                        | "ip-version"
                        | "ip_version"
                        | "mode"
                        | "type"
                );
                if bool_canonical {
                    match t.to_ascii_lowercase().as_str() {
                        "true" => return Value::Bool(true),
                        "false" => return Value::Bool(false),
                        _ => {}
                    }
                }
                if !string_semantics
                    && let Ok(n) = t.parse::<i64>()
                    && n.to_string() == t
                {
                    return Value::Number(n.into());
                }
                // audit24 L04: float-string equivalence like
                // the panel surface ("1.5" vs 1.5).
                if !string_semantics
                    && (t.contains('.') || t.contains(['e', 'E']))
                    && let Ok(f) = t.parse::<f64>()
                    && f.is_finite()
                {
                    return Value::Number(serde_yaml::Number::from(f));
                }
                Value::String(t.to_string())
            }
            Value::Sequence(items) => {
                Value::Sequence(items.iter().map(|i| norm(i, canonical)).collect())
            }
            Value::Mapping(map) => Value::Mapping(
                map.iter()
                    .map(|(k, v)| {
                        // audit24 L04: known opts subkeys agree
                        // across hyphen/underscore spellings
                        // (max-early-data vs max_early_data,
                        // public-key vs public_key).
                        let k = match k.as_str() {
                            Some(key) => {
                                let norm_key = key.replace(['-', '_'], "").to_ascii_lowercase();
                                const KNOWN_SUBKEYS: &[&str] = &[
                                    "maxearlydata",
                                    "earlydataheadername",
                                    "publickey",
                                    "shortid",
                                    "servername",
                                    "skipcertverify",
                                    "clientfingerprint",
                                    "path",
                                    "host",
                                    "headers",
                                    "password",
                                    "privatekey",
                                    "presharedkey",
                                    "obfspassword",
                                    "fingerprint",
                                    "sni",
                                    "key",
                                    "uuid",
                                    "token",
                                    "secret",
                                    "extraheaders",
                                ];
                                if KNOWN_SUBKEYS.contains(&norm_key.as_str()) {
                                    Value::String(norm_key)
                                } else {
                                    k.clone()
                                }
                            }
                            None => k.clone(),
                        };
                        let k = &k;
                        // Credential/header values inside a
                        // mapping stay exact (audit21 L06).
                        let strict_child = k.as_str().is_some_and(|key| {
                            matches!(
                                key.replace(['-', '_'], "").to_ascii_lowercase().as_str(),
                                "password"
                                    | "key"
                                    | "uuid"
                                    | "token"
                                    | "secret"
                                    | "headers"
                                    | "extraheaders"
                                    | "publickey"
                                    | "shortid"
                                    | "path"
                                    | "host"
                                    | "sni"
                                    | "servername"
                                    | "fingerprint"
                                    | "obfspassword"
                                    | "privatekey"
                                    | "presharedkey"
                            )
                        });
                        let v = if strict_child {
                            // audit23 L06: header maps: number/
                            // bool values read as their string
                            // form, string values stay exact.
                            match v {
                                Value::Mapping(headers)
                                    if {
                                        // audit26 L02: normalized
                                        // header-name collision in
                                        // one map must not drop a value.
                                        let mut seen = std::collections::HashSet::new();
                                        headers.keys().all(|hk| {
                                            hk.as_str().is_none_or(|name| {
                                                seen.insert(
                                                    name.to_ascii_lowercase().replace('_', "-"),
                                                )
                                            })
                                        })
                                    } =>
                                {
                                    Value::Mapping(
                                        headers
                                            .iter()
                                            .map(|(hk, hv)| {
                                                let hv = match hv {
                                                    Value::Number(n) => {
                                                        Value::String(n.to_string())
                                                    }
                                                    Value::Bool(b) => Value::String(b.to_string()),
                                                    Value::Sequence(items) => Value::Sequence(
                                                        items
                                                            .iter()
                                                            .map(|item| match item {
                                                                Value::Number(n) => {
                                                                    Value::String(n.to_string())
                                                                }
                                                                Value::Bool(b) => {
                                                                    Value::String(b.to_string())
                                                                }
                                                                other => other.clone(),
                                                            })
                                                            .collect(),
                                                    ),
                                                    other => other.clone(),
                                                };
                                                (
                                                    // audit25 L02: header
                                                    // names agree across
                                                    // case/-/_ spellings.
                                                    match hk.as_str() {
                                                        Some(name) => Value::String(
                                                            name.to_ascii_lowercase()
                                                                .replace('_', "-"),
                                                        ),
                                                        None => hk.clone(),
                                                    },
                                                    hv,
                                                )
                                            })
                                            .collect(),
                                    )
                                }
                                other => other.clone(),
                            }
                        } else {
                            norm(v, canonical)
                        };
                        (k.clone(), v)
                    })
                    .collect(),
            ),
            other => other.clone(),
        }
    }
    let (a, b) = (norm(a, canonical), norm(b, canonical));
    if a == b {
        return true;
    }
    match (&a, &b) {
        (Value::Sequence(items), other) | (other, Value::Sequence(items)) => {
            items.len() == 1 && &items[0] == other
        }
        (Value::Number(x), Value::Number(y)) => {
            // audit26 L02: integers compare exactly, not via f64
            // (2^53 neighbours must not agree).
            if let (Some(a), Some(b)) = (x.as_i64(), y.as_i64()) {
                a == b
            } else if let (Some(a), Some(b)) = (x.as_u64(), y.as_u64()) {
                a == b
            } else {
                x.as_f64().is_some_and(|v| y.as_f64() == Some(v))
            }
        }
        // "1"/1 vs true only on bool canonicals (audit25 L02:
        // string-semantics fields must not merge 1 with true).
        (Value::Bool(flag), Value::Number(n)) | (Value::Number(n), Value::Bool(flag)) => {
            BOOL_CANONICALS.contains(&canonical) && n.as_i64() == Some(i64::from(*flag))
        }
        _ => false,
    }
}

fn alias_field_is_strict(canonical: &str) -> bool {
    matches!(
        canonical,
        "key"
            | "password"
            | "uuid"
            | "obfs-password"
            | "public-key"
            | "short-id"
            | "client-fingerprint"
            | "fingerprint"
            | "server"
            | "sni"
            // audit22 L06 + audit23 L06: string-semantics lists
            // stay strict; mapping opts (ws-opts etc.) compare
            // per child -- credential/path/host children exact,
            // numeric/bool children representation-normalized.
            | "public_key"
            | "traffic-pattern"
            | "nonce-pattern"
            | "padding-scheme"
    )
}

fn coalesce_alias_keys(mapping: &mut Mapping, canonical: &str, keys: &[&str]) -> Result<()> {
    let mut chosen: Option<Value> = None;
    for key in keys {
        if let Some(v) = mapping.remove(Value::String((*key).to_string()))
            // false/0 are data, not placeholders (audit20 L07).
            && value_has_data(&v)
        {
            if let Some(existing) = &chosen {
                ensure!(
                    yaml_values_agree_mode(existing, &v, canonical),
                    "mihomo proxy sets conflicting values for {canonical} aliases {keys:?}; keep one"
                );
                // audit25 L02: keep the scalar twin, not the
                // single-element array, regardless of order.
                if matches!(existing, Value::Sequence(items) if items.len() == 1)
                    && !matches!(v, Value::Sequence(_))
                {
                    chosen = Some(v);
                }
            } else {
                chosen = Some(v);
            }
        }
    }
    if let Some(chosen) = chosen {
        mapping.insert(Value::String(canonical.to_string()), chosen);
    }
    Ok(())
}

fn mihomo_transport_config(
    protocol: &str,
    name: &str,
    network: &str,
    ws_opts: Option<&MihomoWsOptions>,
    grpc_opts: Option<&MihomoGrpcOptions>,
    xhttp_opts: Option<&MihomoXhttpOptions>,
    http_opts: Option<&MihomoHttpOptions>,
) -> Result<VlessTransportConfig> {
    let normalized = network.trim().to_ascii_lowercase().replace(['-', '_'], "");
    match normalized.as_str() {
        "grpc" => {
            ensure_unused_ws_opts(protocol, name, ws_opts)?;
            ensure_unused_xhttp_opts(protocol, name, xhttp_opts)?;
            ensure_unused_http_opts(protocol, name, http_opts)?;
            if let Some(opts) = grpc_opts {
                opts.ensure_supported(&format!("mihomo {protocol} proxy {name} grpc-opts"))?;
            }
            VlessTransportConfig::from_network(
                network,
                grpc_opts.and_then(|opts| opts.grpc_service_name.clone()),
                None,
                Vec::new(),
            )
        }
        "xhttp" | "splithttp" => {
            ensure!(
                protocol.eq_ignore_ascii_case("VLESS"),
                "mihomo {protocol} proxy {name} uses {network}; Aerion only wires XHTTP transport for VLESS"
            );
            ensure_unused_ws_opts(protocol, name, ws_opts)?;
            ensure_unused_grpc_opts(protocol, name, grpc_opts)?;
            if let Some(opts) = xhttp_opts {
                opts.ensure_supported(&format!("mihomo {protocol} proxy {name} xhttp-opts"))?;
            }
            VlessTransportConfig::xhttp(
                xhttp_opts.and_then(|opts| opts.path.clone()),
                xhttp_opts.and_then(|opts| opts.host.clone()),
                xhttp_opts
                    .map(|opts| opts.headers.clone().into_iter().collect())
                    .unwrap_or_default(),
                xhttp_opts.and_then(|opts| opts.mode.clone()),
            )
        }
        "ws" | "websocket" => {
            ensure_unused_grpc_opts(protocol, name, grpc_opts)?;
            ensure_unused_xhttp_opts(protocol, name, xhttp_opts)?;
            ensure_unused_http_opts(protocol, name, http_opts)?;
            if let Some(opts) = ws_opts {
                opts.ensure_supported(&format!("mihomo {protocol} proxy {name} ws-opts"))?;
            }
            VlessTransportConfig::from_headers(
                network,
                ws_opts.and_then(|opts| opts.path.clone()),
                ws_opts.map(|opts| opts.headers.clone()).unwrap_or_default(),
            )
        }
        "http" => {
            ensure_unused_ws_opts(protocol, name, ws_opts)?;
            ensure_unused_grpc_opts(protocol, name, grpc_opts)?;
            ensure_unused_xhttp_opts(protocol, name, xhttp_opts)?;
            let mut options = TcpHttpHeaderOptions::default();
            if let Some(opts) = http_opts {
                opts.ensure_supported(&format!("mihomo {protocol} proxy {name} http-opts"))?;
                if let Some(method) = opts
                    .method
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                {
                    options.request_method = method.to_string();
                }
                if let Some(path) = &opts.path {
                    let paths = path
                        .to_vec()
                        .into_iter()
                        .map(|value| value.trim().to_string())
                        .filter(|value| !value.is_empty())
                        .collect::<Vec<_>>();
                    if !paths.is_empty() {
                        options.request_paths = paths;
                    }
                }
                options.request_headers = opts
                    .headers
                    .iter()
                    .map(|(name, values)| (name.clone(), values.to_vec()))
                    .collect();
            }
            VlessTransportConfig::tcp_http_header(options)
        }
        _ => {
            ensure_unused_ws_opts(protocol, name, ws_opts)?;
            ensure_unused_grpc_opts(protocol, name, grpc_opts)?;
            ensure_unused_xhttp_opts(protocol, name, xhttp_opts)?;
            ensure_unused_http_opts(protocol, name, http_opts)?;
            VlessTransportConfig::from_network(network, None, None, Vec::new())
        }
    }
}

fn ensure_unused_ws_opts(protocol: &str, name: &str, opts: Option<&MihomoWsOptions>) -> Result<()> {
    if let Some(opts) = opts {
        opts.ensure_supported(&format!("mihomo {protocol} proxy {name} ws-opts"))?;
        ensure!(
            !opts.has_settings(),
            "mihomo {protocol} proxy {name} sets ws-opts while network is not WebSocket"
        );
    }
    Ok(())
}

fn ensure_unused_grpc_opts(
    protocol: &str,
    name: &str,
    opts: Option<&MihomoGrpcOptions>,
) -> Result<()> {
    if let Some(opts) = opts {
        opts.ensure_supported(&format!("mihomo {protocol} proxy {name} grpc-opts"))?;
        ensure!(
            !opts.has_settings(),
            "mihomo {protocol} proxy {name} sets grpc-opts while network is not gRPC"
        );
    }
    Ok(())
}

fn ensure_unused_xhttp_opts(
    protocol: &str,
    name: &str,
    opts: Option<&MihomoXhttpOptions>,
) -> Result<()> {
    if let Some(opts) = opts {
        opts.ensure_supported(&format!("mihomo {protocol} proxy {name} xhttp-opts"))?;
        ensure!(
            !opts.has_settings(),
            "mihomo {protocol} proxy {name} sets xhttp-opts while network is not XHTTP"
        );
    }
    Ok(())
}

fn ensure_unused_http_opts(
    protocol: &str,
    name: &str,
    opts: Option<&MihomoHttpOptions>,
) -> Result<()> {
    if let Some(opts) = opts {
        opts.ensure_supported(&format!("mihomo {protocol} proxy {name} http-opts"))?;
        ensure!(
            !opts.has_settings(),
            "mihomo {protocol} proxy {name} sets http-opts while network is not http"
        );
    }
    Ok(())
}

fn smux_client_options(
    name: &str,
    smux: Option<&MihomoSmuxOptions>,
) -> Result<crate::sing_mux::MultiplexClientOptions> {
    let Some(smux) = smux else {
        return Ok(Default::default());
    };
    ensure_no_extra_fields(&format!("mihomo proxy {name} smux"), &smux.fields)?;
    ensure!(
        smux.enabled || !smux.has_settings(),
        "mihomo proxy {name} sets smux options while smux is disabled"
    );
    let options = crate::sing_mux::MultiplexClientOptions {
        enabled: smux.enabled,
        // mihomo upstream smux protocol defaults to h2mux
        // (sing-box multiplex defaults to smux; the two faces
        // must not share the empty-string default).
        protocol: crate::sing_mux::MuxProtocol::parse(
            smux.protocol
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("h2mux"),
        )
        .with_context(|| format!("mihomo proxy {name} smux"))?,
        max_connections: smux.max_connections.unwrap_or(0),
        min_streams: smux.min_streams.unwrap_or(0),
        max_streams: smux.max_streams.unwrap_or(0),
        padding: false,
        brutal_enabled: false,
    };
    options
        .validate()
        .with_context(|| format!("mihomo proxy {name} smux"))?;
    Ok(options)
}

/// Map mihomo smux options onto AnyTLS native multiplexing
/// (protocol/min-streams are sing-mux tuning; validated, then
/// named in a warning instead of silently dropped).
fn smux_anytls_options(
    name: &str,
    smux: Option<&MihomoSmuxOptions>,
) -> Result<crate::client::AnyTlsMultiplexOptions> {
    let options = smux_client_options(name, smux)?;
    if options.enabled && (smux.is_some_and(|s| s.protocol.is_some()) || options.min_streams > 0) {
        tracing::warn!(
            "mihomo AnyTLS proxy {name}: smux protocol/min-streams do not apply to AnyTLS native multiplexing; enabled/max-connections/max-streams honoured"
        );
    }
    let anytls = crate::client::AnyTlsMultiplexOptions {
        enabled: options.enabled,
        max_connections: options.max_connections,
        max_streams: options.max_streams,
    };
    anytls.validate()?;
    Ok(anytls)
}

fn ensure_no_alpn(name: &str, alpn: Option<&OneOrManyStrings>) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    ensure!(
        alpn_values(alpn).is_empty(),
        "mihomo proxy {name} sets ALPN, but this Aerion transport does not expose ALPN override"
    );
    Ok(())
}

fn ensure_vless_alpn(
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
        let values = alpn_values(alpn);
        ensure!(
            values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("h2")),
            "mihomo VLESS proxy {name} sets ALPN {:?}; {:?} transport requires h2",
            values,
            transport.kind
        );
        return Ok(());
    }
    if matches!(transport.kind, VlessTransportKind::Xhttp) {
        let values = alpn_values(alpn);
        ensure!(
            values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("http/1.1")),
            "mihomo VLESS proxy {name} sets ALPN {:?}; XHTTP stream-one transport requires http/1.1",
            values
        );
        return Ok(());
    }
    ensure_no_alpn(name, alpn)
}

fn ensure_hy2_alpn(name: &str, alpn: Option<&OneOrManyStrings>) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    let values = alpn_values(alpn);
    ensure!(
        values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("h3")),
        "mihomo Hysteria2 proxy {name} sets ALPN {:?}; Aerion Hysteria2 uses h3",
        values
    );
    Ok(())
}

fn ensure_tuic_alpn(name: &str, alpn: Option<&OneOrManyStrings>) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    let values = alpn_values(alpn);
    ensure!(
        values.is_empty() || values.iter().any(|value| value.eq_ignore_ascii_case("h3")),
        "mihomo TUIC proxy {name} sets ALPN {:?}; TUIC over QUIC requires h3-compatible ALPN",
        values
    );
    Ok(())
}

fn ensure_http_alpn(name: &str, alpn: Option<&OneOrManyStrings>) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    let values = alpn_values(alpn);
    ensure!(
        values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("http/1.1")),
        "mihomo HTTP proxy {name} sets ALPN {:?}; Aerion HTTP proxy outbound uses HTTP/1.1 CONNECT",
        values
    );
    Ok(())
}

fn sni_or_server(value: Option<&str>, server: &str) -> String {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(server)
        .to_string()
}

fn default_true() -> bool {
    true
}

fn default_tcp() -> String {
    "tcp".to_string()
}

fn default_vmess_cipher() -> String {
    "auto".to_string()
}

fn default_hy2_congestion_control() -> String {
    "bbr".to_string()
}

fn default_tuic_congestion_control() -> String {
    "cubic".to_string()
}

fn default_tuic_udp_relay_mode() -> String {
    "native".to_string()
}

fn deserialize_optional_bandwidth_mbps<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Bandwidth {
        Number(u64),
        Text(String),
    }

    let value = Option::<Bandwidth>::deserialize(deserializer)?;
    match value {
        Some(Bandwidth::Number(value)) => Ok(Some(value)),
        Some(Bandwidth::Text(value)) => {
            let value = value.trim();
            if value.is_empty() {
                return Ok(None);
            }
            // Parse the unit instead of ignoring it: "512 Kbps"
            // used to become 512 Mbps (1000x the limit) and
            // "1.5 Gbps" became 1. Stored value is whole Mbps;
            // sub-Mbps/fractional limits are explicit errors
            // rather than rounded up.
            // Allow scientific notation ("1e3", "1.5e2 Mbps"):
            // the exponent is part of the number, not the unit.
            let bytes = value.as_bytes();
            let mut split = value.len();
            for (i, ch) in value.char_indices() {
                if ch.is_ascii_digit() || ch == '.' {
                    continue;
                }
                if (ch == 'e' || ch == 'E')
                    && i > 0
                    && bytes
                        .get(i + 1)
                        .is_some_and(|next| next.is_ascii_digit() || *next == b'+' || *next == b'-')
                {
                    continue;
                }
                if (ch == '+' || ch == '-') && i > 0 && matches!(bytes[i - 1], b'e' | b'E') {
                    continue;
                }
                split = i;
                break;
            }
            let (number, unit) = value.split_at(split);
            let number: f64 = number.parse().map_err(|_| {
                de::Error::custom(format!("invalid mihomo bandwidth value: {value}"))
            })?;
            let mbps = match unit.trim().to_ascii_lowercase().as_str() {
                "" | "m" | "mb" | "mbps" => number,
                "b" | "bps" => number / 1_000_000.0,
                "k" | "kb" | "kbps" => number / 1_000.0,
                "g" | "gb" | "gbps" => number * 1_000.0,
                "t" | "tb" | "tbps" => number * 1_000_000.0,
                other => {
                    return Err(de::Error::custom(format!(
                        "unsupported mihomo bandwidth unit: {other}"
                    )));
                }
            };
            if mbps <= 0.0 {
                return Ok(None);
            }
            if !mbps.is_finite() || mbps.fract() != 0.0 || mbps > 1_000_000.0 {
                return Err(de::Error::custom(format!(
                    "mihomo bandwidth {value:?} is not a whole number of Mbps; Aerion bandwidth limits are whole Mbps"
                )));
            }
            Ok(Some(mbps as u64))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests;
