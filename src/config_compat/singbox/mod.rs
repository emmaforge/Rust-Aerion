use crate::client::ClientConfig;
use crate::config_compat::mihomo::OneOrManyStrings;
use crate::http_connect::HttpProxyClientConfig;
use crate::hysteria2::{Hysteria2ClientConfig, Hysteria2ServerConfig};
use crate::mieru::{
    MieruClientConfig, MieruServerConfig, MieruTrafficPattern, MieruTransport, MieruUser,
};
use crate::naive::{NaiveClientConfig, NaiveServerConfig, default_naive_quic_congestion_control};
use crate::padding::PaddingScheme;
use crate::reality::{RealityClientConfig, RealityServerConfig};
use crate::router::RouteClientConfig;
use crate::routing::{
    DomainMatcher, HeadlessRule, IpCidr, PortRange, RouteDecision, RouteNetwork, RouteRule,
    RouteTable,
};
use crate::server::ServerConfig;
use crate::shadowsocks::{ShadowsocksClientConfig, ShadowsocksServerConfig};
use crate::socks::SocksProxyClientConfig;
use crate::tls_ech::tls_ech_from_singbox_value;
use crate::trojan::{TrojanClientConfig, TrojanServerConfig};
use crate::tuic::{TuicClientConfig, TuicServerConfig};
use crate::tun::{TunConfig, socks_proxy_url};
use crate::utls::{UtlsFingerprint, deserialize_optional_fingerprint};
use crate::vless::{VlessClientConfig, VlessServerConfig};
use crate::vless_transport::{VlessTransportConfig, VlessTransportKind};
use crate::vmess::{VmessClientConfig, VmessServerConfig, ensure_vmess_packet_encoding};
use anyhow::{Context, Result, bail, ensure};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::config_compat::common::{
    alpn_explicit_empty, alpn_values, deserialize_bool_default, deserialize_optional_u16,
    ensure_no_extra_fields, parse_listen_ip, value_has_data,
};

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxConfig {
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default"
    )]
    pub inbounds: Vec<SingBoxInbound>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default"
    )]
    pub outbounds: Vec<SingBoxOutbound>,
    #[serde(default)]
    pub route: Option<SingBoxRouteConfig>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
    #[serde(skip)]
    pub source_dir: Option<PathBuf>,
}
impl std::fmt::Debug for SingBoxConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxConfig").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxRouteConfig {
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default"
    )]
    pub rules: Vec<SingBoxRouteRule>,
    #[serde(
        default,
        rename = "rule_set",
        deserialize_with = "crate::config_compat::common::deserialize_null_default"
    )]
    pub rule_sets: Vec<SingBoxRuleSet>,
    #[serde(default, rename = "final")]
    pub final_outbound: Option<String>,
    #[serde(default, rename = "auto_detect_interface")]
    pub auto_detect_interface: Option<Value>,
    #[serde(default, rename = "override_android_vpn")]
    pub override_android_vpn: Option<Value>,
    #[serde(default, rename = "default_interface")]
    pub default_interface: Option<Value>,
    #[serde(default, rename = "default_mark")]
    pub default_mark: Option<Value>,
    #[serde(default, rename = "default_domain_resolver")]
    pub default_domain_resolver: Option<Value>,
    #[serde(default, rename = "default_network_strategy")]
    pub default_network_strategy: Option<Value>,
    #[serde(default, rename = "default_network_type")]
    pub default_network_type: Option<Value>,
    #[serde(default, rename = "default_fallback_network_type")]
    pub default_fallback_network_type: Option<Value>,
    #[serde(default, rename = "default_fallback_delay")]
    pub default_fallback_delay: Option<Value>,
    #[serde(default, rename = "find_process")]
    pub find_process: Option<Value>,
    #[serde(default, rename = "find_neighbor")]
    pub find_neighbor: Option<Value>,
    #[serde(default, rename = "dhcp_lease_files")]
    pub dhcp_lease_files: Option<Value>,
    #[serde(default, rename = "default_http_client")]
    pub default_http_client: Option<Value>,
    #[serde(default, rename = "default_transport")]
    pub default_transport: Option<Value>,
    #[serde(default, rename = "default_udp_timeout")]
    pub default_udp_timeout: Option<Value>,
    #[serde(default, rename = "geoip")]
    pub geoip: Option<Value>,
    #[serde(default, rename = "geosite")]
    pub geosite: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxRouteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxRouteConfig").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxRouteRule {
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    #[serde(default)]
    pub outbound: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_bool_strict_default"
    )]
    pub invert: bool,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default"
    )]
    pub rules: Vec<SingBoxRouteRule>,
    #[serde(default)]
    pub network: Option<Value>,
    #[serde(default)]
    pub domain: Option<Value>,
    #[serde(default, rename = "domain_suffix")]
    pub domain_suffix: Option<Value>,
    #[serde(default, rename = "domain_keyword")]
    pub domain_keyword: Option<Value>,
    #[serde(default, rename = "domain_regex")]
    pub domain_regex: Option<Value>,
    #[serde(default)]
    pub geosite: Option<Value>,
    #[serde(default)]
    pub inbound: Option<Value>,
    #[serde(default, rename = "ip_version")]
    pub ip_version: Option<Value>,
    #[serde(default, rename = "auth_user")]
    pub auth_user: Option<Value>,
    #[serde(default)]
    pub protocol: Option<Value>,
    #[serde(default)]
    pub client: Option<Value>,
    #[serde(default, rename = "ip_cidr")]
    pub ip_cidr: Option<Value>,
    #[serde(default)]
    pub geoip: Option<Value>,
    #[serde(
        default,
        rename = "ip_is_private",
        deserialize_with = "crate::config_compat::common::deserialize_bool_condition"
    )]
    pub ip_is_private: Option<bool>,
    #[serde(default, rename = "source_geoip")]
    pub source_geoip: Option<Value>,
    #[serde(default, rename = "source_ip_cidr")]
    pub source_ip_cidr: Option<Value>,
    #[serde(default, rename = "source_ip_is_private")]
    pub source_ip_is_private: Option<Value>,
    #[serde(default)]
    pub port: Option<Value>,
    #[serde(default, rename = "port_range")]
    pub port_range: Option<Value>,
    #[serde(default, rename = "source_port")]
    pub source_port: Option<Value>,
    #[serde(default, rename = "source_port_range")]
    pub source_port_range: Option<Value>,
    #[serde(default, rename = "process_name")]
    pub process_name: Option<Value>,
    #[serde(default, rename = "process_path")]
    pub process_path: Option<Value>,
    #[serde(default, rename = "process_path_regex")]
    pub process_path_regex: Option<Value>,
    #[serde(default, rename = "package_name")]
    pub package_name: Option<Value>,
    #[serde(default, rename = "package_name_regex")]
    pub package_name_regex: Option<Value>,
    #[serde(default)]
    pub user: Option<Value>,
    #[serde(default, rename = "user_id")]
    pub user_id: Option<Value>,
    #[serde(default, rename = "clash_mode")]
    pub clash_mode: Option<Value>,
    #[serde(default, rename = "network_type")]
    pub network_type: Option<Value>,
    #[serde(default, rename = "network_is_expensive")]
    pub network_is_expensive: Option<Value>,
    #[serde(default, rename = "network_is_constrained")]
    pub network_is_constrained: Option<Value>,
    #[serde(default, rename = "interface_address")]
    pub interface_address: Option<Value>,
    #[serde(default, rename = "network_interface_address")]
    pub network_interface_address: Option<Value>,
    #[serde(default, rename = "default_interface_address")]
    pub default_interface_address: Option<Value>,
    #[serde(default, rename = "wifi_ssid")]
    pub wifi_ssid: Option<Value>,
    #[serde(default, rename = "wifi_bssid")]
    pub wifi_bssid: Option<Value>,
    #[serde(default, rename = "preferred_by")]
    pub preferred_by: Option<Value>,
    #[serde(default, rename = "source_mac_address")]
    pub source_mac_address: Option<Value>,
    #[serde(default, rename = "source_hostname")]
    pub source_hostname: Option<Value>,
    #[serde(default, rename = "rule_set")]
    pub rule_set: Option<Value>,
    #[serde(
        default,
        rename = "rule_set_ip_cidr_match_source",
        alias = "rule_set_ipcidr_match_source",
        deserialize_with = "crate::config_compat::common::deserialize_bool_condition"
    )]
    pub rule_set_ip_cidr_match_source: Option<bool>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxRouteRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxRouteRule").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxRuleSet {
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    pub tag: String,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_null_default"
    )]
    pub rules: Vec<SingBoxRouteRule>,
    #[serde(default)]
    pub format: Option<Value>,
    #[serde(default)]
    pub path: Option<Value>,
    #[serde(default)]
    pub url: Option<Value>,
    #[serde(default, rename = "http_client")]
    pub http_client: Option<Value>,
    #[serde(default, rename = "update_interval")]
    pub update_interval: Option<Value>,
    #[serde(default, rename = "download_detour")]
    pub download_detour: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxRuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxRuleSet").finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct SingBoxSourceRuleSet {
    pub version: u64,
    pub rules: Vec<SingBoxRouteRule>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxSourceRuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxSourceRuleSet")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxInbound {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(
        default,
        rename = "listen_port",
        deserialize_with = "deserialize_optional_u16"
    )]
    pub listen_port: Option<u16>,
    #[serde(flatten)]
    pub fields: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxInbound").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxTunInbound {
    #[serde(default, rename = "interface_name")]
    pub interface_name: Option<String>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default, rename = "auto_route")]
    pub auto_route: Option<bool>,
    #[serde(default, rename = "route_exclude_address")]
    pub route_exclude_address: Option<Value>,
    #[serde(default, rename = "route_exclude_address_set")]
    pub route_exclude_address_set: Option<Value>,
    #[serde(default)]
    pub address: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxTunInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxTunInbound").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxNaiveInbound {
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_explicit_users"
    )]
    pub users: Vec<SingBoxNaiveUser>,
    pub tls: SingBoxTlsOptions,
    #[serde(default, rename = "quic_congestion_control")]
    pub quic_congestion_control: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxNaiveInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxNaiveInbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxNaiveUser {
    #[serde(default)]
    pub name: Option<String>,
    pub username: String,
    pub password: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxNaiveUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxNaiveUser").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxVlessInbound {
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_explicit_users"
    )]
    pub users: Vec<SingBoxVlessUser>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub tls: Option<SingBoxTlsOptions>,
    #[serde(default)]
    pub multiplex: Option<SingBoxMultiplexOptions>,
    #[serde(default)]
    pub transport: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxVlessInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxVlessInbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxVlessUser {
    #[serde(default)]
    pub name: Option<String>,
    pub uuid: String,
    #[serde(default)]
    pub flow: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxVlessUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxVlessUser").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxShadowsocksInbound {
    #[serde(default)]
    pub network: Option<String>,
    pub method: String,
    pub password: String,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_explicit_users"
    )]
    pub users: Vec<SingBoxShadowsocksUser>,
    #[serde(default, deserialize_with = "deserialize_bool_default")]
    pub managed: bool,
    #[serde(default)]
    pub multiplex: Option<SingBoxMultiplexOptions>,
    #[serde(default)]
    pub destinations: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxShadowsocksInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxShadowsocksInbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxShadowsocksUser {
    pub name: String,
    pub password: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxShadowsocksUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxShadowsocksUser")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxVmessInbound {
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_explicit_users"
    )]
    pub users: Vec<SingBoxVmessUser>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub tls: Option<SingBoxTlsOptions>,
    #[serde(default)]
    pub multiplex: Option<SingBoxMultiplexOptions>,
    #[serde(default)]
    pub transport: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxVmessInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxVmessInbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxVmessUser {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(
        default,
        rename = "alterId",
        alias = "alter_id",
        deserialize_with = "crate::config_compat::common::deserialize_u16_default"
    )]
    pub alter_id: u16,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxVmessUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxVmessUser").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxTrojanInbound {
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_explicit_users"
    )]
    pub users: Vec<SingBoxTrojanUser>,
    #[serde(default)]
    pub network: Option<String>,
    pub tls: SingBoxTlsOptions,
    #[serde(default)]
    pub multiplex: Option<SingBoxMultiplexOptions>,
    #[serde(default)]
    pub transport: Option<Value>,
    #[serde(default)]
    pub fallback: Option<Value>,
    #[serde(default, rename = "fallback_for_alpn")]
    pub fallback_for_alpn: BTreeMap<String, Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxTrojanInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxTrojanInbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxTrojanUser {
    #[serde(default)]
    pub name: Option<String>,
    pub password: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxTrojanUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxTrojanUser").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxAnyTlsInbound {
    #[serde(default)]
    pub network: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_explicit_users"
    )]
    pub users: Vec<SingBoxAnyTlsUser>,
    pub tls: SingBoxTlsOptions,
    #[serde(default)]
    pub padding_scheme: Vec<String>,
    /// Panel multiplex switch carried into the inbound:
    /// AnyTLS frames multiplex natively, so this maps to the
    /// native per-connection stream cap instead of sing-mux.
    #[serde(default)]
    pub multiplex: Option<SingBoxMultiplexOptions>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxAnyTlsInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxAnyTlsInbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxAnyTlsUser {
    #[serde(default)]
    pub name: Option<String>,
    pub password: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxAnyTlsUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxAnyTlsUser").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxMieruInbound {
    #[serde(default)]
    pub network: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_explicit_users"
    )]
    pub users: Vec<SingBoxMieruUser>,
    #[serde(default = "default_tcp")]
    pub transport: String,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_usize_default"
    )]
    pub mtu: usize,
    #[serde(
        default,
        rename = "user_hint_mandatory",
        deserialize_with = "deserialize_bool_default"
    )]
    pub user_hint_mandatory: bool,
    #[serde(default, rename = "traffic_pattern")]
    pub traffic_pattern: Option<String>,
    #[serde(default, rename = "nonce_pattern")]
    pub nonce_pattern: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxMieruInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxMieruInbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxMieruUser {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    pub password: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxMieruUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxMieruUser").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxHysteria2Inbound {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_explicit_users"
    )]
    pub users: Vec<SingBoxHysteria2User>,
    pub tls: SingBoxTlsOptions,
    #[serde(default)]
    pub obfs: Option<SingBoxHysteria2Obfs>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, rename = "down_mbps")]
    pub down_mbps: Option<u64>,
    #[serde(default, rename = "down")]
    pub down: Option<u64>,
    #[serde(default, rename = "up_mbps")]
    pub up_mbps: Option<u64>,
    #[serde(default)]
    pub masquerade: Option<Value>,
    #[serde(default, rename = "bbr_profile")]
    pub bbr_profile: Option<String>,
    #[serde(
        default,
        rename = "brutal_debug",
        deserialize_with = "deserialize_bool_default"
    )]
    pub brutal_debug: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxHysteria2Inbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxHysteria2Inbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxHysteria2User {
    #[serde(default)]
    pub name: Option<String>,
    pub password: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxHysteria2User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxHysteria2User")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxSocksInbound {
    // audit23 M5: Option distinguishes absent users (J1
    // open-proxy semantics, retained) from explicit
    // users: [] / [{}] placeholder containers (loud).
    #[serde(default)]
    pub users: Option<Vec<SingBoxProxyUser>>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxSocksInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxSocksInbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxHttpInbound {
    #[serde(default)]
    pub users: Option<Vec<SingBoxProxyUser>>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub tls: Option<SingBoxTlsOptions>,
    #[serde(
        default,
        rename = "set_system_proxy",
        deserialize_with = "deserialize_bool_default"
    )]
    pub set_system_proxy: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxHttpInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxHttpInbound").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxProxyUser {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxProxyUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxProxyUser").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxHysteriaInbound {
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_explicit_users"
    )]
    pub users: Vec<SingBoxHysteriaUser>,
    pub tls: SingBoxTlsOptions,
    /// xplus obfuscation password (plain string in sing-box v1).
    #[serde(default)]
    pub obfs: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, rename = "up_mbps")]
    pub up_mbps: Option<u64>,
    #[serde(default, rename = "down_mbps")]
    pub down_mbps: Option<u64>,
    #[serde(default, rename = "recv_window_conn")]
    pub recv_window_conn: Option<u64>,
    #[serde(default, rename = "recv_window_client")]
    pub recv_window_client: Option<u64>,
    #[serde(default, rename = "max_conn_client")]
    pub max_conn_client: Option<u64>,
    #[serde(
        default,
        rename = "disable_mtu_discovery",
        deserialize_with = "deserialize_bool_default"
    )]
    pub disable_mtu_discovery: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxHysteriaInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxHysteriaInbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxHysteriaUser {
    #[serde(default)]
    pub name: String,
    #[serde(default, rename = "auth_str")]
    pub auth_str: String,
    #[serde(default)]
    pub auth: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxHysteriaUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxHysteriaUser")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxTuicInbound {
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_explicit_users"
    )]
    pub users: Vec<SingBoxTuicUser>,
    pub tls: SingBoxTlsOptions,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, rename = "congestion_control")]
    pub congestion_control: Option<String>,
    #[serde(
        default,
        rename = "zero_rtt_handshake",
        deserialize_with = "deserialize_bool_default"
    )]
    pub zero_rtt_handshake: bool,
    #[serde(default)]
    pub heartbeat: Option<String>,
    #[serde(default, rename = "udp_relay_mode")]
    pub udp_relay_mode: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxTuicInbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxTuicInbound").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxTuicUser {
    #[serde(default)]
    pub name: Option<String>,
    pub uuid: String,
    pub password: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxTuicUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxTuicUser").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxOutbound {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(flatten)]
    pub fields: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxOutbound").finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxVlessOutbound {
    pub server: String,
    #[serde(rename = "server_port")]
    pub server_port: u16,
    pub uuid: String,
    #[serde(default)]
    pub flow: String,
    /// VLESS Encryption string (ML-KEM/X25519), panel shape.
    #[serde(default)]
    pub encryption: Option<String>,
    /// Xray mux.cool client (panel/xray shape carried through
    /// RsNode conversion); distinct from sing-mux `multiplex`.
    #[serde(default, deserialize_with = "deserialize_bool_default")]
    pub mux: bool,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, rename = "packet_encoding")]
    pub packet_encoding: Option<String>,
    #[serde(default)]
    pub tls: Option<SingBoxTlsOptions>,
    #[serde(default)]
    pub multiplex: Option<SingBoxMultiplexOptions>,
    #[serde(default)]
    pub transport: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxVlessOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxVlessOutbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxVmessOutbound {
    pub server: String,
    #[serde(rename = "server_port")]
    pub server_port: u16,
    pub uuid: String,
    #[serde(default = "default_vmess_security")]
    pub security: String,
    #[serde(
        default,
        rename = "alter_id",
        deserialize_with = "crate::config_compat::common::deserialize_u16_default"
    )]
    pub alter_id: u16,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, rename = "packet_encoding")]
    pub packet_encoding: Option<String>,
    #[serde(default)]
    pub tls: Option<SingBoxTlsOptions>,
    #[serde(default)]
    pub multiplex: Option<SingBoxMultiplexOptions>,
    #[serde(default)]
    pub transport: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxVmessOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxVmessOutbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxTrojanOutbound {
    pub server: String,
    #[serde(rename = "server_port")]
    pub server_port: u16,
    pub password: String,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub tls: Option<SingBoxTlsOptions>,
    #[serde(default)]
    pub multiplex: Option<SingBoxMultiplexOptions>,
    #[serde(default)]
    pub transport: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxTrojanOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxTrojanOutbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxShadowsocksOutbound {
    pub server: String,
    #[serde(rename = "server_port")]
    pub server_port: u16,
    pub method: String,
    pub password: String,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub plugin: Option<Value>,
    #[serde(default, rename = "plugin_opts")]
    pub plugin_opts: Option<Value>,
    #[serde(default)]
    pub multiplex: Option<SingBoxMultiplexOptions>,
    #[serde(default, rename = "udp_over_tcp")]
    pub udp_over_tcp: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxShadowsocksOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxShadowsocksOutbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxSocksOutbound {
    pub server: String,
    #[serde(rename = "server_port")]
    pub server_port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxSocksOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxSocksOutbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxHttpOutbound {
    pub server: String,
    #[serde(rename = "server_port")]
    pub server_port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub tls: Option<SingBoxTlsOptions>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxHttpOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxHttpOutbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxHysteria2Outbound {
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default, rename = "server_port")]
    pub server_port: Option<u16>,
    #[serde(default, rename = "server_ports")]
    pub server_ports: Option<Value>,
    pub password: String,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, rename = "up_mbps")]
    pub up_mbps: Option<u64>,
    #[serde(default)]
    pub tls: Option<SingBoxTlsOptions>,
    #[serde(default)]
    pub obfs: Option<SingBoxHysteria2Obfs>,
    #[serde(default, rename = "down_mbps")]
    pub down_mbps: Option<u64>,
    #[serde(default, rename = "down")]
    pub down: Option<u64>,
    #[serde(default)]
    pub realm: Option<Value>,
    #[serde(default, rename = "hop_interval")]
    pub hop_interval: Option<String>,
    #[serde(default, rename = "hop_interval_max")]
    pub hop_interval_max: Option<String>,
    #[serde(default, rename = "bbr_profile")]
    pub bbr_profile: Option<String>,
    #[serde(
        default,
        rename = "brutal_debug",
        deserialize_with = "deserialize_bool_default"
    )]
    pub brutal_debug: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxHysteria2Outbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxHysteria2Outbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxAnyTlsOutbound {
    #[serde(default)]
    pub network: Option<String>,
    pub server: String,
    #[serde(rename = "server_port")]
    pub server_port: u16,
    pub password: String,
    #[serde(default)]
    pub tls: Option<SingBoxTlsOptions>,
    /// Panel multiplex switch: pack concurrent sessions onto
    /// shared AnyTLS TLS connections (native frame mux).
    #[serde(default)]
    pub multiplex: Option<SingBoxMultiplexOptions>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxAnyTlsOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxAnyTlsOutbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxMieruOutbound {
    #[serde(default)]
    pub network: Option<String>,
    pub server: String,
    #[serde(rename = "server_port")]
    pub server_port: u16,
    #[serde(default)]
    pub username: Option<String>,
    pub password: String,
    #[serde(default = "default_tcp")]
    pub transport: String,
    #[serde(
        default,
        deserialize_with = "crate::config_compat::common::deserialize_usize_default"
    )]
    pub mtu: usize,
    #[serde(default, rename = "traffic_pattern")]
    pub traffic_pattern: Option<String>,
    #[serde(default, rename = "nonce_pattern")]
    pub nonce_pattern: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxMieruOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxMieruOutbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxNaiveOutbound {
    pub server: String,
    #[serde(rename = "server_port")]
    pub server_port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub tls: Option<SingBoxTlsOptions>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default, rename = "extra_headers")]
    pub extra_headers: BTreeMap<String, String>,
    #[serde(default, rename = "udp_over_tcp")]
    pub udp_over_tcp: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_bool_default")]
    pub quic: bool,
    #[serde(default, rename = "insecure_concurrency")]
    pub insecure_concurrency: Option<u16>,
    #[serde(default, rename = "quic_congestion_control")]
    pub quic_congestion_control: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxNaiveOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxNaiveOutbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxTuicOutbound {
    pub server: String,
    #[serde(rename = "server_port")]
    pub server_port: u16,
    pub uuid: String,
    pub password: String,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub tls: Option<SingBoxTlsOptions>,
    #[serde(default, rename = "congestion_control")]
    pub congestion_control: Option<String>,
    #[serde(default, rename = "udp_relay_mode")]
    pub udp_relay_mode: Option<String>,
    #[serde(default)]
    pub heartbeat: Option<String>,
    #[serde(
        default,
        rename = "zero_rtt_handshake",
        deserialize_with = "deserialize_bool_default"
    )]
    pub zero_rtt_handshake: bool,
    #[serde(default, rename = "udp_over_stream")]
    pub udp_over_stream: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxTuicOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxTuicOutbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxSelectorOutbound {
    #[serde(default)]
    pub outbounds: Vec<String>,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default, rename = "interrupt_exist_connections")]
    pub interrupt_exist_connections: Option<bool>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxSelectorOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxSelectorOutbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxUrlTestOutbound {
    #[serde(default)]
    pub outbounds: Vec<String>,
    #[serde(default)]
    pub url: Option<Value>,
    #[serde(default)]
    pub interval: Option<Value>,
    #[serde(default)]
    pub tolerance: Option<Value>,
    #[serde(default, rename = "idle_timeout")]
    pub idle_timeout: Option<Value>,
    #[serde(default, rename = "interrupt_exist_connections")]
    pub interrupt_exist_connections: Option<bool>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxUrlTestOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxUrlTestOutbound")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxTlsOptions {
    #[serde(default, deserialize_with = "deserialize_bool_default")]
    pub enabled: bool,
    #[serde(default)]
    pub engine: Option<Value>,
    #[serde(default, rename = "server_name")]
    pub server_name: Option<String>,
    #[serde(default, rename = "disable_sni")]
    pub disable_sni: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_bool_default")]
    pub insecure: bool,
    #[serde(
        default,
        rename = "disable_system_root",
        deserialize_with = "deserialize_bool_default"
    )]
    pub disable_system_root: bool,
    #[serde(default, rename = "min_version")]
    pub min_version: Option<Value>,
    #[serde(default, rename = "max_version")]
    pub max_version: Option<Value>,
    #[serde(default, rename = "cipher_suites")]
    pub cipher_suites: Option<Value>,
    #[serde(default, rename = "curve_preferences")]
    pub curve_preferences: Option<Value>,
    #[serde(default)]
    pub alpn: Option<OneOrManyStrings>,
    #[serde(default)]
    pub utls: Option<SingBoxUtlsOptions>,
    #[serde(default)]
    pub reality: Option<SingBoxRealityOptions>,
    #[serde(default, rename = "certificate_public_key_sha256")]
    pub certificate_public_key_sha256: Option<Value>,
    #[serde(default)]
    pub certificate: Option<Value>,
    #[serde(default)]
    pub key: Option<Value>,
    #[serde(default, rename = "certificate_path")]
    pub certificate_path: Option<Value>,
    #[serde(default, rename = "key_path")]
    pub key_path: Option<Value>,
    #[serde(default, rename = "client_certificate")]
    pub client_certificate: Option<Value>,
    #[serde(default, rename = "client_certificate_path")]
    pub client_certificate_path: Option<Value>,
    #[serde(default, rename = "client_key")]
    pub client_key: Option<Value>,
    #[serde(default, rename = "client_key_path")]
    pub client_key_path: Option<Value>,
    #[serde(default, rename = "client_authentication")]
    pub client_authentication: Option<Value>,
    #[serde(default, rename = "client_certificate_public_key_sha256")]
    pub client_certificate_public_key_sha256: Option<Value>,
    #[serde(default, rename = "kernel_tx")]
    pub kernel_tx: Option<Value>,
    #[serde(default, rename = "kernel_rx")]
    pub kernel_rx: Option<Value>,
    #[serde(default, rename = "handshake_timeout")]
    pub handshake_timeout: Option<Value>,
    #[serde(default, rename = "certificate_provider")]
    pub certificate_provider: Option<Value>,
    #[serde(default)]
    pub ech: Option<Value>,
    #[serde(default)]
    pub fragment: Option<Value>,
    #[serde(default, rename = "fragment_fallback_delay")]
    pub fragment_fallback_delay: Option<Value>,
    #[serde(default, rename = "record_fragment")]
    pub record_fragment: Option<Value>,
    #[serde(default)]
    pub spoof: Option<Value>,
    #[serde(default, rename = "spoof_method")]
    pub spoof_method: Option<Value>,
    #[serde(default)]
    pub acme: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxTlsOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxTlsOptions").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxUtlsOptions {
    #[serde(default, deserialize_with = "deserialize_bool_default")]
    pub enabled: bool,
    #[serde(
        default,
        deserialize_with = "deserialize_optional_fingerprint",
        alias = "client_fingerprint"
    )]
    pub fingerprint: Option<UtlsFingerprint>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxUtlsOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxUtlsOptions").finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxRealityOptions {
    #[serde(default, deserialize_with = "deserialize_bool_default")]
    pub enabled: bool,
    #[serde(default, rename = "public_key")]
    pub public_key: Option<String>,
    #[serde(default, rename = "short_id")]
    pub short_id: Option<OneOrManyStrings>,
    #[serde(default)]
    pub handshake: Option<SingBoxRealityHandshake>,
    #[serde(default, rename = "private_key")]
    pub private_key: Option<String>,
    /// sing-box REALITY `max_time_difference` (duration string
    /// such as "1m", or whole seconds as a number).
    #[serde(default, rename = "max_time_difference")]
    pub max_time_difference: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxRealityOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxRealityOptions")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxRealityHandshake {
    pub server: String,
    #[serde(rename = "server_port")]
    pub server_port: u16,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxRealityHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxRealityHandshake")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxMultiplexOptions {
    #[serde(default, deserialize_with = "deserialize_bool_default")]
    pub enabled: bool,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub max_connections: Option<i64>,
    #[serde(default)]
    pub min_streams: Option<i64>,
    #[serde(default)]
    pub max_streams: Option<i64>,
    #[serde(default, deserialize_with = "deserialize_bool_default")]
    pub padding: bool,
    #[serde(default)]
    pub brutal: Option<SingBoxBrutalOptions>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxMultiplexOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxMultiplexOptions")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxBrutalOptions {
    #[serde(default, deserialize_with = "deserialize_bool_default")]
    pub enabled: bool,
    #[serde(default)]
    pub up_mbps: Option<i64>,
    #[serde(default)]
    pub down_mbps: Option<i64>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxBrutalOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxBrutalOptions")
            .finish_non_exhaustive()
    }
}

impl SingBoxMultiplexOptions {
    /// Convert inbound multiplex options to server options. The
    /// protocol/max_connections/min_streams/max_streams fields are
    /// client-side tuning in sing-box (the server auto-negotiates the
    /// mux protocol), so they are validated but not forwarded.
    pub fn to_server_options(
        &self,
        format: &str,
        name: &str,
    ) -> Result<crate::sing_mux::MultiplexServerOptions> {
        ensure_no_extra_fields(&format!("{format} profile {name} multiplex"), &self.extra)?;
        if let Some(protocol) = self.protocol.as_deref() {
            let protocol = protocol.trim().to_ascii_lowercase();
            ensure!(
                matches!(protocol.as_str(), "" | "smux" | "yamux" | "h2mux"),
                "{format} profile {name} multiplex protocol {protocol} is not supported"
            );
        }
        for (field, value) in [
            ("max_connections", self.max_connections),
            ("min_streams", self.min_streams),
            ("max_streams", self.max_streams),
        ] {
            if let Some(value) = value {
                ensure!(
                    value >= 0,
                    "{format} profile {name} multiplex {field} must not be negative"
                );
            }
        }
        let mut options = crate::sing_mux::MultiplexServerOptions {
            enabled: self.enabled,
            padding: self.padding,
            ..Default::default()
        };
        if let Some(brutal) = &self.brutal {
            ensure_no_extra_fields(
                &format!("{format} profile {name} multiplex brutal"),
                &brutal.extra,
            )?;
            for (field, value) in [("up_mbps", brutal.up_mbps), ("down_mbps", brutal.down_mbps)] {
                if let Some(value) = value {
                    ensure!(
                        value >= 0,
                        "{format} profile {name} multiplex brutal {field} must not be negative"
                    );
                }
            }
            ensure!(
                brutal.enabled || (brutal.up_mbps.is_none() && brutal.down_mbps.is_none()),
                "{format} profile {name} sets multiplex brutal rates while brutal is disabled"
            );
            options.brutal_enabled = brutal.enabled;
            options.brutal_up_mbps = u32::try_from(brutal.up_mbps.unwrap_or(0)).map_err(|_| {
                anyhow::anyhow!("{format} profile {name} multiplex brutal up_mbps is out of range")
            })?;
            options.brutal_down_mbps =
                u32::try_from(brutal.down_mbps.unwrap_or(0)).map_err(|_| {
                    anyhow::anyhow!(
                        "{format} profile {name} multiplex brutal down_mbps is out of range"
                    )
                })?;
        }
        if options.enabled {
            options
                .validate()
                .with_context(|| format!("{format} profile {name} multiplex"))?;
        } else {
            ensure!(
                !options.padding
                    && !options.brutal_enabled
                    && self.protocol.as_deref().is_none_or(|p| p.trim().is_empty())
                    && self.max_connections.is_none_or(|v| v == 0)
                    && self.min_streams.is_none_or(|v| v == 0)
                    && self.max_streams.is_none_or(|v| v == 0),
                "{format} profile {name} sets multiplex options while multiplex is disabled"
            );
        }
        Ok(options)
    }

    /// Convert outbound multiplex options to mux client options.
    pub fn to_client_options(
        &self,
        format: &str,
        name: &str,
    ) -> Result<crate::sing_mux::MultiplexClientOptions> {
        ensure_no_extra_fields(&format!("{format} outbound {name} multiplex"), &self.extra)?;
        let protocol =
            crate::sing_mux::MuxProtocol::parse(self.protocol.as_deref().unwrap_or_default())
                .with_context(|| format!("{format} outbound {name} multiplex"))?;
        let mut options = crate::sing_mux::MultiplexClientOptions {
            enabled: self.enabled,
            protocol,
            padding: self.padding,
            ..Default::default()
        };
        for (field, value, slot) in [
            (
                "max_connections",
                self.max_connections,
                &mut options.max_connections,
            ),
            ("min_streams", self.min_streams, &mut options.min_streams),
            ("max_streams", self.max_streams, &mut options.max_streams),
        ] {
            if let Some(value) = value {
                *slot = u32::try_from(value).map_err(|_| {
                    anyhow::anyhow!("{format} outbound {name} multiplex {field} is out of range")
                })?;
            }
        }
        if let Some(brutal) = &self.brutal {
            ensure_no_extra_fields(
                &format!("{format} outbound {name} multiplex brutal"),
                &brutal.extra,
            )?;
            ensure!(
                brutal.enabled || (brutal.up_mbps.is_none() && brutal.down_mbps.is_none()),
                "{format} outbound {name} sets multiplex brutal rates while brutal is disabled"
            );
            // Client options carry no rate fields; rates with
            // brutal enabled are rejected by validate() below
            // via brutal_enabled, so nothing is silently lost.
            options.brutal_enabled = brutal.enabled;
        }
        if options.enabled {
            options
                .validate()
                .with_context(|| format!("{format} outbound {name} multiplex"))?;
        } else {
            ensure!(
                !options.padding
                    && !options.brutal_enabled
                    && self.protocol.as_deref().is_none_or(|p| p.trim().is_empty())
                    && self.max_connections.is_none_or(|v| v == 0)
                    && self.min_streams.is_none_or(|v| v == 0)
                    && self.max_streams.is_none_or(|v| v == 0),
                "{format} outbound {name} sets multiplex options while multiplex is disabled"
            );
        }
        Ok(options)
    }
}

impl SingBoxMultiplexOptions {
    /// Map panel multiplex options onto AnyTLS native frame
    /// multiplexing. `protocol`/`padding`/`min_streams` are
    /// sing-mux tuning with no AnyTLS counterpart (AnyTLS has
    /// its own padding scheme and always packs onto the
    /// least-loaded connection); they are validated by the
    /// sing-mux conversion and then named in a warning rather
    /// than silently dropped. Brutal still fails validation.
    pub fn to_anytls_client_options(
        &self,
        format: &str,
        name: &str,
    ) -> Result<crate::client::AnyTlsMultiplexOptions> {
        let options = self.to_client_options(format, name)?;
        if options.enabled
            && (self.protocol.is_some() || options.padding || options.min_streams > 0)
        {
            tracing::warn!(
                "{format} AnyTLS outbound {name}: multiplex protocol/padding/min_streams are sing-mux tuning and do not apply to AnyTLS native multiplexing; enabled/max_connections/max_streams honoured"
            );
        }
        // Panel values are sing-mux sized; clamp to the
        // AnyTLS pool caps instead of refusing the profile.
        let anytls = crate::client::AnyTlsMultiplexOptions {
            enabled: options.enabled,
            max_connections: options.max_connections.min(16),
            max_streams: options.max_streams.min(1024),
        };
        anytls.validate()?;
        Ok(anytls)
    }

    pub fn to_anytls_server_options(
        &self,
        format: &str,
        name: &str,
    ) -> Result<crate::client::AnyTlsMultiplexOptions> {
        let options = self.to_server_options(format, name)?;
        if options.enabled
            && (self.protocol.is_some()
                || options.padding
                || self.max_connections.is_some()
                || self.min_streams.is_some())
        {
            tracing::warn!(
                "{format} AnyTLS inbound {name}: multiplex protocol/padding/max_connections/min_streams are sing-mux tuning and do not apply to AnyTLS native multiplexing; enabled/max_streams honoured"
            );
        }
        let anytls = crate::client::AnyTlsMultiplexOptions {
            enabled: options.enabled,
            max_connections: 0,
            max_streams: u32::try_from(self.max_streams.unwrap_or(0)).map_err(|_| {
                anyhow::anyhow!(
                    "{format} AnyTLS inbound {name} multiplex max_streams is out of range"
                )
            })?,
        };
        anytls.validate()?;
        Ok(anytls)
    }
}

/// Outbound multiplex options or disabled defaults.
pub fn multiplex_client_options(
    format: &str,
    name: &str,
    multiplex: Option<&SingBoxMultiplexOptions>,
) -> Result<crate::sing_mux::MultiplexClientOptions> {
    match multiplex {
        Some(multiplex) => multiplex.to_client_options(format, name),
        None => Ok(Default::default()),
    }
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SingBoxTransportOptions {
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default, rename = "service_name", alias = "serviceName")]
    pub service_name: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// XHTTP `extra` options object (panel/xray shape carried in
    /// sing-box-shaped transport JSON by RsNode conversion).
    #[serde(default, rename = "extra")]
    pub xhttp_extra: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxTransportOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxTransportOptions")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
pub struct SingBoxHysteria2Obfs {
    #[serde(rename = "type")]
    pub kind: String,
    pub password: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
impl std::fmt::Debug for SingBoxHysteria2Obfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("SingBoxHysteria2Obfs")
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub enum SingBoxClientConfig {
    Route(RouteClientConfig),
    Shadowsocks(ShadowsocksClientConfig),
    SocksProxy(SocksProxyClientConfig),
    HttpProxy(HttpProxyClientConfig),
    Vless(VlessClientConfig),
    Vmess(VmessClientConfig),
    Trojan(TrojanClientConfig),
    Hysteria2(Hysteria2ClientConfig),
    Mieru(MieruClientConfig),
    AnyTls(ClientConfig),
    Naive(NaiveClientConfig),
    Tuic(TuicClientConfig),
}
impl std::fmt::Debug for SingBoxClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxClientConfig")
            .finish_non_exhaustive()
    }
}

pub enum SingBoxServerConfig {
    AnyTls(ServerConfig),
    Hysteria(crate::hysteria::HysteriaServerConfig),
    Hysteria2(Hysteria2ServerConfig),
    Http(crate::proxy_inbound::HttpServerConfig),
    Socks(crate::proxy_inbound::SocksServerConfig),
    Mieru(MieruServerConfig),
    Naive(NaiveServerConfig),
    Shadowsocks(ShadowsocksServerConfig),
    Trojan(TrojanServerConfig),
    Tuic(TuicServerConfig),
    Vless(VlessServerConfig),
    Vmess(VmessServerConfig),
}
impl std::fmt::Debug for SingBoxServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: raw compat/config types may carry credentials in
        // named or flattened fields; never print their values.
        f.debug_struct("SingBoxServerConfig")
            .finish_non_exhaustive()
    }
}

impl SingBoxConfig {
    pub fn reject_unsupported_top_level_fields(&self) -> Result<()> {
        // audit19 L11: only tagged entries are addressed by
        // name; tagless same-type outbounds are not duplicates.
        crate::config_compat::common::warn_all_duplicate_names(
            "sing-box outbound",
            self.outbounds
                .iter()
                .filter_map(|outbound| outbound.tag.as_deref()),
        );
        crate::config_compat::common::warn_all_duplicate_names(
            "sing-box inbound",
            self.inbounds
                .iter()
                .filter_map(|inbound| inbound.tag.as_deref()),
        );
        ensure_no_extra_fields("sing-box config", &self.extra)
    }

    pub fn outbound(&self, tag: &str) -> Option<&SingBoxOutbound> {
        crate::config_compat::common::warn_if_duplicate_name(
            "sing-box outbound",
            tag,
            self.outbounds
                .iter()
                .filter(|outbound| outbound.tag.as_deref() == Some(tag))
                .count(),
        );
        self.outbounds
            .iter()
            .find(|outbound| outbound.tag.as_deref() == Some(tag))
    }

    pub fn resolved_outbound(&self, tag: &str) -> Result<&SingBoxOutbound> {
        let outbound = self
            .outbound(tag)
            .with_context(|| format!("sing-box outbound {tag} was not found"))?;
        self.resolve_policy_outbound(outbound)
    }

    pub fn resolved_outbound_profile(&self, profile: &str) -> Result<&SingBoxOutbound> {
        crate::config_compat::common::warn_if_duplicate_name(
            "sing-box outbound",
            profile,
            self.outbounds
                .iter()
                .filter(|outbound| outbound.name() == profile)
                .count(),
        );
        let outbound = self
            .outbounds
            .iter()
            .find(|outbound| outbound.name() == profile)
            .with_context(|| format!("sing-box outbound {profile} was not found"))?;
        self.resolve_policy_outbound(outbound)
    }

    fn resolve_policy_outbound<'a>(
        &'a self,
        mut outbound: &'a SingBoxOutbound,
    ) -> Result<&'a SingBoxOutbound> {
        let mut seen = BTreeSet::new();
        loop {
            ensure!(
                seen.insert(outbound.name().to_string()),
                "sing-box selector outbound cycle includes {}",
                outbound.name()
            );
            let Some(target) = outbound.static_policy_target()? else {
                return Ok(outbound);
            };
            outbound = self
                .outbound(&target)
                .with_context(|| format!("sing-box outbound {target} was not found"))?;
        }
    }

    pub fn local_socks_listen(&self) -> Result<Option<SocketAddr>> {
        self.reject_unsupported_top_level_fields()?;
        for inbound in &self.inbounds {
            ensure!(
                inbound.kind.eq_ignore_ascii_case("socks")
                    || inbound.kind.eq_ignore_ascii_case("mixed")
                    || inbound.kind.eq_ignore_ascii_case("tun"),
                "sing-box inbound {} type {} is not a local SOCKS/mixed/TUN listener; Aerion config runner exposes SOCKS and TUN listeners only",
                inbound.name(),
                inbound.kind
            );
        }
        let local_inbounds: Vec<_> = self
            .inbounds
            .iter()
            .filter(|inbound| {
                inbound.kind.eq_ignore_ascii_case("socks")
                    || inbound.kind.eq_ignore_ascii_case("mixed")
            })
            .collect();
        ensure!(
            local_inbounds.len() <= 1,
            "sing-box config has {} local socks/mixed inbounds; only one local SOCKS listener is supported",
            local_inbounds.len()
        );
        let Some(inbound) = local_inbounds.first() else {
            return Ok(None);
        };
        if inbound.kind.eq_ignore_ascii_case("mixed") {
            tracing::warn!(
                "sing-box mixed inbound {}: Aerion exposes the SOCKS half only; HTTP proxy requests on this port will fail",
                inbound.name()
            );
        }
        ensure_no_extra_fields(
            &format!("sing-box local SOCKS inbound {}", inbound.name()),
            &inbound.fields,
        )?;
        let port = inbound.listen_port.with_context(|| {
            format!("sing-box inbound {} is missing listen_port", inbound.name())
        })?;
        // R1: local SOCKS/mixed without listen defaults to
        // loopback, not all interfaces; explicit listen unchanged.
        let host = inbound.listen.as_deref().unwrap_or("127.0.0.1");
        Ok(Some(SocketAddr::new(
            parse_listen_ip("sing-box", host)?,
            port,
        )))
    }

    pub fn route_table(&self) -> Result<RouteTable> {
        self.reject_unsupported_top_level_fields()?;
        match &self.route {
            Some(route) => route.to_route_table(self.source_dir.as_deref(), &self.outbounds),
            None => Ok(RouteTable::default()),
        }
    }

    pub fn tun_enabled(&self) -> bool {
        self.inbounds
            .iter()
            .any(|inbound| inbound.kind.eq_ignore_ascii_case("tun"))
    }

    pub fn tun_config(&self, proxy_listen: SocketAddr) -> Result<Option<TunConfig>> {
        self.reject_unsupported_top_level_fields()?;
        let tun_inbounds: Vec<_> = self
            .inbounds
            .iter()
            .filter(|inbound| inbound.kind.eq_ignore_ascii_case("tun"))
            .collect();
        ensure!(
            tun_inbounds.len() <= 1,
            "sing-box config has {} TUN inbounds; Aerion runs one TUN",
            tun_inbounds.len()
        );
        let Some(inbound) = tun_inbounds.first().copied() else {
            return Ok(None);
        };
        let tun = inbound.decode::<SingBoxTunInbound>()?;
        ensure_no_extra_fields(
            &format!("sing-box TUN inbound {}", inbound.name()),
            &tun.extra,
        )?;
        ensure!(
            tun.route_exclude_address_set
                .as_ref()
                .is_none_or(|value| !crate::config_compat::common::value_has_data(value)),
            "sing-box TUN inbound {} route_exclude_address_set requires rule-set data",
            inbound.name()
        );
        let mut config = TunConfig::new(socks_proxy_url(proxy_listen));
        config.tun_name = tun
            .interface_name
            .as_ref()
            .map(|value| value.trim().to_string());
        if let Some(auto_route) = tun.auto_route {
            config.setup = auto_route;
        }
        if let Some(mtu) = tun.mtu {
            config.mtu = mtu;
        }
        config.bypass = route_value_strings(tun.route_exclude_address.as_ref())?;
        for value in &config.bypass {
            validate_cidr(value).with_context(|| {
                format!(
                    "sing-box TUN inbound {} route_exclude_address",
                    inbound.name()
                )
            })?;
        }
        let addresses = route_value_strings(tun.address.as_ref())?;
        for value in &addresses {
            validate_cidr(value)
                .with_context(|| format!("sing-box TUN inbound {} address", inbound.name()))?;
            if value.contains(':') {
                config.ipv6 = true;
            }
        }
        if !addresses.is_empty() {
            // tun2proxy assigns the interface address itself and
            // exposes no address knob; say so instead of silently
            // pretending the configured address was applied.
            tracing::warn!(
                "sing-box TUN inbound {} address {:?} cannot be applied (tun2proxy assigns the TUN address); only IPv6 enablement was honoured",
                inbound.name(),
                addresses
            );
        }
        Ok(Some(config))
    }
}

mod inbound;
mod outbound;
mod route;
mod tls;

fn ensure_disabled_utls(name: &str, tls: &SingBoxTlsOptions) -> Result<()> {
    if let Some(utls) = &tls.utls {
        utls.reject_unsupported_fields(&format!("sing-box profile {name} tls.utls"))?;
    }
    ensure!(
        tls.utls
            .as_ref()
            .is_none_or(|utls| !utls.enabled && utls.fingerprint.is_none()),
        "sing-box profile {name} sets uTLS but this Aerion transport does not implement uTLS"
    );
    Ok(())
}

fn ensure_disabled_reality(name: &str, tls: &SingBoxTlsOptions) -> Result<()> {
    if let Some(reality) = &tls.reality {
        reality.reject_unsupported_fields(&format!("sing-box profile {name} tls.reality"))?;
    }
    ensure!(
        tls.reality.as_ref().is_none_or(|reality| {
            !reality.enabled
                && reality.public_key.is_none()
                && reality.short_id.is_none()
                && reality.handshake.is_none()
                && reality.private_key.is_none()
                && reality.max_time_difference.is_none()
        }),
        "sing-box profile {name} sets REALITY but TLS is disabled"
    );
    Ok(())
}

fn ensure_supported_network(format: &str, name: &str, network: Option<&str>) -> Result<()> {
    // Same spelling set as tcp_udp_network (audit14 L-14):
    // both/tcp+udp/tcp,udp/tcp_and_udp are accepted everywhere
    // or nowhere, never protocol-dependent.
    tcp_udp_network(format, name, network)?;
    Ok(())
}

/// Mieru network vs transport consistency (audit14 L-15).
/// `network` selects relayed traffic, `transport` is the
/// underlay. Returns the UDP-relay toggle for outbound use.
/// network:"udp" + transport:"udp" is a legal UDP-only
/// service; network:"tcp" + transport:"udp" contradicts
/// itself and fails loudly instead of silently widening.
fn mieru_network_udp(name: &str, network: Option<&str>, transport: &str) -> Result<bool> {
    let underlay_udp = crate::mieru::MieruTransport::parse(transport)
        .map(|t| t == crate::mieru::MieruTransport::Udp)
        .unwrap_or(false);
    let (tcp, udp) = tcp_udp_network("sing-box Mieru", name, network)?;
    ensure!(
        udp || !underlay_udp,
        "sing-box Mieru {name} sets network tcp with transport udp; the UDP underlay contradicts tcp-only network selection"
    );
    ensure!(
        tcp || underlay_udp,
        "sing-box Mieru {name} sets network udp (UDP-only) with transport tcp; Aerion cannot disable TCP relay for this protocol, remove network or set transport udp"
    );
    Ok(udp)
}

fn tcp_udp_network(format: &str, name: &str, network: Option<&str>) -> Result<(bool, bool)> {
    match network
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" => Ok((true, true)),
        "tcp" => Ok((true, false)),
        "udp" => Ok((false, true)),
        "both" | "tcp+udp" | "tcp,udp" | "tcp_and_udp" => Ok((true, true)),
        other => bail!("{format} {name} uses network {other}; Aerion supports tcp or udp"),
    }
}

/// sing-box `network` is a tcp/udp selection, never a
/// transport kind (audit13 M-F). Protocols whose Aerion config
/// has only a `udp` toggle cannot honour udp-only (TCP off):
/// reject it loudly instead of silently serving both, and
/// reject illegal values instead of treating them as dual.
fn network_allows_udp(format: &str, name: &str, network: Option<&str>) -> Result<bool> {
    let (tcp, udp) = tcp_udp_network(format, name, network)?;
    ensure!(
        tcp,
        "{format} {name} sets network udp (UDP-only); Aerion cannot disable TCP for this protocol, remove network or set it to tcp"
    );
    Ok(udp)
}

/// QUIC-native protocols (Hysteria/Hysteria2/TUIC): the
/// transport is UDP-only by construction, so network:"udp"
/// is honoured as-is and network:"tcp" disables UDP relay.
fn network_udp_native(format: &str, name: &str, network: Option<&str>) -> Result<bool> {
    let (_tcp, udp) = tcp_udp_network(format, name, network)?;
    Ok(udp)
}

fn naive_inbound_network(name: &str, network: Option<&str>) -> Result<(bool, bool)> {
    match network
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "" | "tcp" | "raw" | "http" | "https" | "h2" => Ok((true, false)),
        "udp" | "quic" | "h3" | "http3" => Ok((false, true)),
        "both" | "tcp+udp" | "tcp,udp" | "tcp_and_udp" => Ok((true, true)),
        other => bail!(
            "sing-box Naive inbound {name} uses network {other}; Aerion supports tcp or udp Naive inbound networks"
        ),
    }
}

fn vless_transport_config(
    format: &str,
    name: &str,
    network: Option<&str>,
    transport: Option<&Value>,
    // Whether the caller's config has a real UDP toggle that
    // honours network:"tcp" (clients do, servers do not).
    udp_toggle: bool,
) -> Result<VlessTransportConfig> {
    // `network` selects tcp/udp only (audit13 M-F): it must
    // never be fed to the transport-kind parser, where
    // network:"udp" failed the whole config and
    // network:"ws" silently widened UDP. Transport kind
    // comes from transport.type alone.
    if !network_allows_udp(format, name, network)? && !udp_toggle {
        tracing::warn!(
            profile = name,
            "{format} profile sets network tcp; this server has no UDP toggle, UDP relay stays available"
        );
    }
    if let Some(Value::Object(map)) = transport {
        if map.is_empty() {
            return VlessTransportConfig::from_network("tcp", None, None, Vec::new());
        }
        let options: SingBoxTransportOptions =
            serde_json::from_value(Value::Object(map.clone()))
                .with_context(|| format!("parse {format} VLESS {name} transport"))?;
        ensure_no_extra_fields(&format!("{format} VLESS {name} transport"), &options.extra)?;
        let kind = if options.kind.trim().is_empty() {
            "tcp"
        } else {
            options.kind.as_str()
        };
        // Fields that belong to a different transport kind must
        // not be silently dropped (a ws path written under
        // service_name, headers on a tcp transport, ...).
        let kind_lower = kind.trim().to_ascii_lowercase();
        let non_empty = |value: &Option<String>| {
            value
                .as_deref()
                .is_some_and(|value| !value.trim().is_empty())
        };
        match kind_lower.as_str() {
            "" | "tcp" | "raw" => ensure!(
                !non_empty(&options.path)
                    && !non_empty(&options.service_name)
                    && !non_empty(&options.host)
                    && !non_empty(&options.mode)
                    && options.headers.is_empty(),
                "{format} VLESS {name} transport sets path/service_name/host/mode/headers on a tcp transport"
            ),
            "grpc" => {
                ensure!(
                    !non_empty(&options.mode),
                    "{format} VLESS {name} transport sets mode on a grpc transport"
                );
                ensure!(
                    !(non_empty(&options.service_name)
                        && non_empty(&options.path)
                        && options.service_name != options.path),
                    "{format} VLESS {name} transport sets both service_name and a different path"
                );
            }
            "xhttp" | "splithttp" => ensure!(
                !non_empty(&options.service_name),
                "{format} VLESS {name} transport sets service_name on an xhttp transport"
            ),
            "ws" | "websocket" | "httpupgrade" | "h2" | "http" | "http2" => ensure!(
                !non_empty(&options.service_name) && !non_empty(&options.mode),
                "{format} VLESS {name} transport sets service_name/mode on a {kind_lower} transport"
            ),
            _ => {}
        }
        // audit17 L16: empty host/service_name are placeholders
        // (fall back), and a headers Host conflicting with
        // transport.host must not be sent alongside it.
        let mut headers = options.headers;
        let header_host = headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("host"))
            .map(|(_, value)| value.clone())
            .filter(|value| !value.trim().is_empty());
        let host = options
            .host
            .filter(|value| !value.trim().is_empty())
            .or(header_host.clone());
        if let (Some(host), Some(header_host)) = (&host, &header_host)
            && !host.eq_ignore_ascii_case(header_host)
        {
            tracing::warn!(
                "{format} VLESS {name} transport host {host:?} conflicts with headers Host {header_host:?}; using transport host"
            );
            headers.retain(|key, _| !key.eq_ignore_ascii_case("host"));
        }
        let path = if kind.eq_ignore_ascii_case("grpc") {
            options
                .service_name
                .filter(|value| !value.trim().is_empty())
                .or(options.path)
        } else {
            options.path
        };
        if kind.eq_ignore_ascii_case("xhttp") || kind.eq_ignore_ascii_case("splithttp") {
            return VlessTransportConfig::xhttp_with_extra(
                path,
                host,
                headers.into_iter().collect(),
                options.mode,
                options.xhttp_extra.as_ref(),
            );
        }
        ensure!(
            options.xhttp_extra.is_none(),
            "{format} VLESS {name} transport sets XHTTP extra on a non-XHTTP transport"
        );
        return VlessTransportConfig::from_network(kind, path, host, headers.into_iter().collect());
    } else if transport.is_some() {
        bail!("{format} VLESS {name} transport must be an object");
    }
    VlessTransportConfig::from_network("tcp", None, None, Vec::new())
}

fn ensure_multiplex_disabled(
    format: &str,
    name: &str,
    multiplex: Option<&SingBoxMultiplexOptions>,
) -> Result<()> {
    if let Some(multiplex) = multiplex {
        ensure_no_extra_fields(
            &format!("{format} profile {name} multiplex"),
            &multiplex.extra,
        )?;
        ensure!(
            !multiplex.enabled
                && multiplex
                    .protocol
                    .as_deref()
                    .is_none_or(|protocol| protocol.trim().is_empty())
                && multiplex.max_connections.is_none_or(|v| v == 0)
                && multiplex.min_streams.is_none_or(|v| v == 0)
                && multiplex.max_streams.is_none_or(|v| v == 0)
                && !multiplex.padding
                && multiplex.brutal.is_none(),
            "{format} profile {name} sets multiplex options that this inbound does not support"
        );
    }
    ensure!(
        !multiplex
            .map(|multiplex| multiplex.enabled)
            .unwrap_or(false),
        "{format} profile {name} enables multiplex on an inbound that does not support it"
    );
    Ok(())
}

fn ensure_no_alpn(format: &str, name: &str, alpn: Option<&OneOrManyStrings>) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    let values = alpn_values(alpn);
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
        let values = alpn_values(alpn);
        ensure!(
            values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("h2")),
            "{format} VLESS outbound {name} sets ALPN {:?}; {:?} transport requires h2",
            values,
            transport.kind
        );
        return Ok(());
    }
    if matches!(transport.kind, VlessTransportKind::Xhttp) {
        let values = alpn_values(alpn);
        ensure!(
            values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("http/1.1")),
            "{format} VLESS outbound {name} sets ALPN {:?}; XHTTP stream-one transport requires http/1.1",
            values
        );
        return Ok(());
    }
    ensure_no_alpn(format, name, alpn)
}

fn ensure_hy2_alpn(format: &str, name: &str, alpn: Option<&OneOrManyStrings>) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    let values = alpn_values(alpn);
    ensure!(
        values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("h3")),
        "{format} Hysteria2 outbound {name} sets ALPN {:?}; Aerion Hysteria2 uses h3",
        values
    );
    Ok(())
}

fn ensure_tuic_alpn(format: &str, name: &str, alpn: Option<&OneOrManyStrings>) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    let values = alpn_values(alpn);
    ensure!(
        values.is_empty() || values.iter().any(|value| value.eq_ignore_ascii_case("h3")),
        "{format} TUIC outbound {name} sets ALPN {:?}; TUIC over QUIC requires h3-compatible ALPN",
        values
    );
    Ok(())
}

fn ensure_http_alpn(format: &str, name: &str, alpn: Option<&OneOrManyStrings>) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    let values = alpn_values(alpn);
    ensure!(
        values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("http/1.1")),
        "{format} HTTP outbound {name} sets ALPN {:?}; Aerion HTTP proxy outbound uses HTTP/1.1 CONNECT",
        values
    );
    Ok(())
}

fn ensure_anytls_alpn(format: &str, name: &str, alpn: Option<&OneOrManyStrings>) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    let values = alpn_values(alpn);
    ensure!(
        values.iter().all(|v| v.eq_ignore_ascii_case("h2")),
        "{format} AnyTLS {name} sets ALPN {values:?}; Aerion AnyTLS uses h2"
    );
    Ok(())
}

fn ensure_hysteria1_alpn(format: &str, name: &str, alpn: Option<&OneOrManyStrings>) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    let values = alpn_values(alpn);
    ensure!(
        values.is_empty() || (values.len() == 1 && values[0].eq_ignore_ascii_case("h3")),
        "{format} Hysteria {name} sets ALPN {values:?}; Aerion Hysteria uses h3"
    );
    Ok(())
}

fn ensure_naive_outbound_alpn(
    name: &str,
    alpn: Option<&OneOrManyStrings>,
    quic: bool,
) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    for value in alpn_values(alpn) {
        let lower = value.to_ascii_lowercase();
        ensure!(
            (quic && lower == "h3") || (!quic && matches!(lower.as_str(), "h2" | "http/1.1")),
            "sing-box Naive outbound {name} sets ALPN {value}; Aerion Naive client uses h2/http/1.1 on TCP and h3 on QUIC"
        );
    }
    Ok(())
}

fn ensure_naive_inbound_alpn(
    name: &str,
    alpn: Option<&OneOrManyStrings>,
    tcp: bool,
    quic: bool,
) -> Result<()> {
    ensure!(
        !alpn_explicit_empty(alpn),
        "explicit empty alpn placeholder container is not absent; remove alpn or list a protocol"
    );
    for value in alpn_values(alpn) {
        let lower = value.to_ascii_lowercase();
        ensure!(
            (tcp && matches!(lower.as_str(), "h2" | "http/1.1")) || (quic && lower == "h3"),
            "sing-box Naive inbound {name} sets ALPN {value}; Aerion Naive server exposes h2/http/1.1 on TCP and h3 on QUIC"
        );
    }
    Ok(())
}

fn reality_short_ids(short_id: Option<&OneOrManyStrings>) -> Vec<String> {
    short_id.map(OneOrManyStrings::to_vec).unwrap_or_default()
}

fn parse_reality_max_time_difference(value: Option<&Value>, owner: &str) -> Result<u64> {
    match value {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(number)) => number.as_u64().with_context(|| {
            format!("{owner} tls.reality.max_time_difference must be whole seconds")
        }),
        Some(Value::String(text)) => {
            let text = text.trim();
            if text.is_empty() {
                return Ok(0);
            }
            // Go-style compound durations ("1m30s", "500ms") as
            // sing-box parses them; a bare integer is seconds.
            // Sub-second totals round up: the wire timestamp has
            // one-second granularity.
            let invalid = || {
                anyhow::anyhow!(
                    "{owner} tls.reality.max_time_difference {text:?} is not a duration like \"60s\" or \"1m30s\""
                )
            };
            if let Ok(seconds) = text.parse::<u64>() {
                return Ok(seconds);
            }
            let mut rest = text;
            let mut total_nanos: u128 = 0;
            while !rest.is_empty() {
                let digit_len = rest
                    .bytes()
                    .take_while(|byte| byte.is_ascii_digit() || *byte == b'.')
                    .count();
                ensure!(digit_len > 0, "{}", invalid());
                let (amount, tail) = rest.split_at(digit_len);
                let (unit_nanos, tail): (u128, &str) = if let Some(tail) = tail.strip_prefix("ns") {
                    (1, tail)
                } else if let Some(tail) = tail.strip_prefix("us").or(tail.strip_prefix("µs")) {
                    (1_000, tail)
                } else if let Some(tail) = tail.strip_prefix("ms") {
                    (1_000_000, tail)
                } else if let Some(tail) = tail.strip_prefix('s') {
                    (1_000_000_000, tail)
                } else if let Some(tail) = tail.strip_prefix('m') {
                    (60_000_000_000, tail)
                } else if let Some(tail) = tail.strip_prefix('h') {
                    (3_600_000_000_000, tail)
                } else {
                    bail!("{}", invalid());
                };
                let amount: f64 = amount.parse().map_err(|_| invalid())?;
                ensure!(amount.is_finite() && amount >= 0.0, "{}", invalid());
                total_nanos += (amount * unit_nanos as f64) as u128;
                rest = tail;
            }
            let seconds = total_nanos.div_ceil(1_000_000_000);
            u64::try_from(seconds)
                .with_context(|| format!("{owner} tls.reality.max_time_difference overflows"))
        }
        Some(other) => {
            bail!("{owner} tls.reality.max_time_difference must be a duration string, got {other}")
        }
    }
}

/// Build a REALITY server config from sing-box `tls.reality`
/// (shared by VLESS and Trojan inbounds). Returns `Ok(None)` when
/// REALITY is not enabled; a disabled-but-populated reality block
/// is an explicit error.
fn singbox_reality_server_config(
    protocol: &str,
    name: &str,
    tls: &SingBoxTlsOptions,
    transport: &VlessTransportConfig,
) -> Result<Option<RealityServerConfig>> {
    let Some(reality) = &tls.reality else {
        return Ok(None);
    };
    reality
        .reject_unsupported_fields(&format!("sing-box {protocol} inbound {name} tls.reality"))?;
    if !reality.enabled {
        ensure!(
            reality.public_key.is_none()
                && reality.short_id.is_none()
                && reality.handshake.is_none()
                && reality.private_key.is_none()
                && reality.max_time_difference.is_none(),
            "sing-box {protocol} inbound {name} sets REALITY fields while reality.enabled is false"
        );
        return Ok(None);
    }
    ensure!(
        tls.enabled,
        "sing-box {protocol} inbound {name} enables REALITY while TLS is disabled"
    );
    ensure!(
        reality
            .public_key
            .as_deref()
            .is_none_or(|value| value.trim().is_empty()),
        "sing-box {protocol} inbound {name} REALITY sets client-side public_key; Aerion server expects private_key"
    );
    let handshake = reality.handshake.as_ref().with_context(|| {
        format!("sing-box {protocol} inbound {name} REALITY is missing handshake")
    })?;
    let server_names = tls
        .server_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| vec![value.to_string()])
        .unwrap_or_default();
    let mut config = RealityServerConfig::from_strings(
        handshake.server.clone(),
        handshake.server_port,
        server_names,
        reality.private_key.as_deref().with_context(|| {
            format!("sing-box {protocol} inbound {name} REALITY is missing private_key")
        })?,
        &reality_short_ids(reality.short_id.as_ref()),
        transport.alpn_protocols(),
    )?;
    config.max_time_diff_secs = parse_reality_max_time_difference(
        reality.max_time_difference.as_ref(),
        &format!("sing-box {protocol} inbound {name}"),
    )?;
    config.validate()?;
    Ok(Some(config))
}

fn singbox_enabled_option(
    protocol: &str,
    name: &str,
    field: &str,
    value: Option<&Value>,
) -> Result<bool> {
    match value {
        Some(Value::Bool(value)) => Ok(*value),
        Some(Value::Object(map)) => match map.get("enabled") {
            Some(Value::Bool(value)) => Ok(*value),
            Some(other) => {
                bail!(
                    "sing-box {protocol} outbound {name} sets {field}.enabled to {other}; expected boolean"
                )
            }
            None => Ok(true),
        },
        Some(other) => {
            bail!(
                "sing-box {protocol} outbound {name} sets {field} to {other}; expected boolean or object"
            )
        }
        None => Ok(false),
    }
}

fn singbox_uot_enabled(protocol: &str, name: &str, value: Option<&Value>) -> Result<bool> {
    let enabled = singbox_enabled_option(protocol, name, "udp_over_tcp", value)?;
    if !enabled {
        return Ok(false);
    }
    if let Some(Value::Object(map)) = value
        && let Some(version) = map.get("version")
    {
        let is_v2 = match version {
            Value::Number(number) => number.as_u64() == Some(2),
            Value::String(text) => text.trim() == "2",
            _ => false,
        };
        ensure!(
            is_v2,
            "sing-box {protocol} outbound {name} sets udp_over_tcp version {version}; Aerion UDP-over-TCP uses version 2 framing"
        );
    }
    Ok(true)
}

fn json_value_non_empty(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(value) => !value.trim().is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
        _ => true,
    }
}

fn json_value_non_empty_option(value: Option<&Value>) -> bool {
    value.map(json_value_non_empty).unwrap_or(false)
}

fn value_path(value: Option<&Value>) -> Result<Option<PathBuf>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if !value.trim().is_empty() => Ok(Some(PathBuf::from(value))),
        Some(Value::String(_)) => Ok(None),
        Some(Value::Array(values)) if values.len() == 1 => value_path(values.first()),
        Some(Value::Array(values)) if values.is_empty() => Ok(None),
        // More than one path where exactly one identity file is
        // expected: previously this silently became None and a
        // co-configured inline certificate took over.
        Some(other) => bail!("sing-box TLS path must be a single string path, got {other}"),
    }
}

fn validate_cidr(value: &str) -> Result<()> {
    let (address, prefix) = match value.trim().split_once('/') {
        Some((address, prefix)) => (
            address
                .trim()
                .parse::<IpAddr>()
                .with_context(|| format!("invalid CIDR address {value}"))?,
            Some(
                prefix
                    .trim()
                    .parse::<u8>()
                    .with_context(|| format!("invalid CIDR prefix {value}"))?,
            ),
        ),
        None => (
            value
                .trim()
                .parse::<IpAddr>()
                .with_context(|| format!("invalid CIDR address {value}"))?,
            None,
        ),
    };
    if let Some(prefix) = prefix {
        let max = if address.is_ipv4() { 32 } else { 128 };
        ensure!(
            prefix <= max,
            "CIDR prefix {prefix} exceeds /{max} in {value}"
        );
    }
    Ok(())
}

/// Like `route_value_strings` but never comma-splits: domain
/// regexes legitimately contain commas (`a{1,3}`).
fn route_value_strings_no_split(value: Option<&Value>) -> Result<Vec<String>> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(value)) if !value.trim().is_empty() => {
            Ok(vec![value.trim().to_string()])
        }
        Some(Value::String(_)) => Ok(Vec::new()),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
                    .context("sing-box route array value must contain strings")
            })
            .collect(),
        Some(_) => bail!("sing-box route value must be a string or array"),
    }
}

fn value_paths(value: Option<&Value>) -> Result<Vec<PathBuf>> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(value)) if !value.trim().is_empty() => Ok(vec![PathBuf::from(value)]),
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
                    .context("sing-box TLS certificate_path array contains a non-string path")
            })
            .collect(),
        Some(_) => bail!("sing-box TLS certificate_path must be a string or string array"),
    }
}

fn value_strings(value: Option<&Value>) -> Result<Vec<String>> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(value)) if !value.trim().is_empty() => {
            Ok(vec![value.trim().to_string()])
        }
        Some(Value::Array(values)) => {
            let lines = values
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .map(str::to_string)
                        .context("sing-box TLS certificate array contains a non-string certificate")
                })
                .collect::<Result<Vec<_>>>()?;
            if lines.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![lines.join("\n")])
            }
        }
        Some(_) => bail!("sing-box TLS certificate must be a string or string array"),
    }
}

fn route_value_strings(value: Option<&Value>) -> Result<Vec<String>> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(value)) if !value.trim().is_empty() => Ok(value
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
                    _ => bail!("sing-box route array value must contain strings or numbers"),
                }
            }
            Ok(result)
        }
        Some(_) => bail!("sing-box route value must be a string, number, or array"),
    }
}

fn singbox_tls_server_identity(
    tls: &SingBoxTlsOptions,
    protocol: &str,
    name: &str,
) -> Result<(PathBuf, PathBuf, Vec<String>, Option<String>)> {
    let cert_path = value_path(tls.certificate_path.as_ref())?;
    let key_path = value_path(tls.key_path.as_ref())?;
    let certificates = value_strings(tls.certificate.as_ref())?;
    let key = value_strings(tls.key.as_ref())?.into_iter().next();
    ensure!(
        cert_path.is_some() || !certificates.is_empty(),
        "sing-box {protocol} inbound {name} is missing certificate_path or certificate"
    );
    ensure!(
        key_path.is_some() || key.is_some(),
        "sing-box {protocol} inbound {name} is missing key_path or key"
    );
    ensure!(
        cert_path.is_none() || certificates.is_empty(),
        "sing-box {protocol} inbound {name} sets both certificate_path and certificate"
    );
    ensure!(
        key_path.is_none() || key.is_none(),
        "sing-box {protocol} inbound {name} sets both key_path and key"
    );
    Ok((
        cert_path.unwrap_or_default(),
        key_path.unwrap_or_default(),
        certificates,
        key,
    ))
}

fn parse_duration_secs(value: &str) -> Result<u64> {
    let value = value.trim();
    let seconds = value.strip_suffix('s').unwrap_or(value).trim();
    seconds
        .parse::<u64>()
        .with_context(|| format!("parse duration seconds {value}"))
}

fn sni_or_server(value: Option<&str>, server: &str) -> String {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(server)
        .to_string()
}

fn default_vmess_security() -> String {
    "auto".to_string()
}

fn default_tcp() -> String {
    "tcp".to_string()
}

pub fn deserialize_optional_u64_string<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumberOrText {
        Number(u64),
        Text(String),
    }

    match Option::<NumberOrText>::deserialize(deserializer)? {
        Some(NumberOrText::Number(value)) => Ok(Some(value)),
        Some(NumberOrText::Text(value)) => value
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(serde::de::Error::custom),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests;
