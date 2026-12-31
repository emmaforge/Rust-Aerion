/// Aerion kernel version (Rust-Aerion, versioned independently of
/// Rust-RsNode; rsnode pins a specific core version).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod admission;
pub mod client;
pub mod client_hello;
pub mod client_tasks;
pub mod config;
pub mod config_compat;
pub mod core;
pub mod flux;
pub mod http_connect;
pub mod hysteria;
pub mod hysteria2;
mod io_util;
pub mod ios_packet_flow;
pub mod listener;
pub mod log_bridge;
pub mod mieru;
pub mod naive;
pub mod padding;
pub mod protocol;
pub mod proxy_inbound;
mod quic;
#[cfg(feature = "server-ech")]
pub mod quic_boring;
pub mod reality;
mod reality_tls_client;
mod relay;
mod replay_cache;
pub mod router;
pub mod routing;
pub mod server;
pub mod server_routing;
pub mod shadowsocks;
pub mod sing_mux;
pub mod sniff;
pub mod socket_protect;
pub mod socks;
pub mod srs;
pub mod sudoku;
mod task_abort;
pub mod tcp_http_header;
pub mod tls;
pub mod tls_ech;
pub mod trojan;
pub mod tuic;
pub mod tun;
mod udp_fragments;
pub mod uot;
pub mod utls;
pub mod vless;
pub mod vless_encryption;
mod vless_h2;
mod vless_http;
mod vless_mux;
pub mod vless_transport;
mod vless_vision;
mod vless_websocket;
mod vless_xhttp;
mod vless_xudp;
pub mod vmess;
mod vmess_body;
pub mod wireguard;

pub use client::{
    AnyTlsMultiplexOptions, ClientConfig, run_client, run_client_listener,
    run_client_listener_until, run_client_until, run_client_with_core_until,
};
pub use client_hello::{BuiltClientHello, ClientHelloParams, build_client_hello};
pub use config_compat::mihomo::{
    MihomoClientConfig, MihomoConfig, MihomoProxy, load_mihomo_route_assets,
};
pub use config_compat::singbox::{
    SingBoxClientConfig, SingBoxConfig, SingBoxOutbound, SingBoxServerConfig,
};
pub use config_compat::xray::{XrayClientConfig, XrayConfig, XrayOutbound, XrayServerConfig};
pub use core::{
    CoreEvent, CoreSession, CoreUser, CoreUserLimits, ProxyCore, TrafficDirection, TrafficSnapshot,
};
pub use flux::{
    FluxCertMode, FluxChannelClientConfig, FluxChannelRole, FluxChannelServerConfig,
    FluxChannelWireConfig, FluxClientConfig, FluxClientPool, FluxHttpMode, FluxIpStrategy,
    FluxOptions, FluxSecurityMode, FluxServerConfig, FluxServerState, FluxTransportKind,
    MAX_FLUX_EXPANDED_PORTS, PortSpecInput, RunningFluxServer, parse_port_spec, run_flux_client,
    run_flux_client_listener, run_flux_client_listener_with_core,
    run_flux_client_listener_with_core_until, run_flux_server, run_flux_server_with_core,
    run_flux_server_with_core_until, start_flux_server_with_core,
    start_flux_server_with_core_and_stop, start_flux_server_with_state,
};
pub use http_connect::{
    HttpConnectInboundConfig, HttpProxyClientConfig, handle_http_connect,
    run_http_connect_listener, run_http_connect_listener_until, run_http_proxy_client,
    run_http_proxy_client_listener,
};
pub use hysteria::{
    HysteriaServerConfig, run_hysteria_server, run_hysteria_server_socket_with_core,
    run_hysteria_server_with_core,
};
pub use hysteria2::{
    Hysteria2ClientConfig, Hysteria2ServerConfig, MasqueradeConfig, parse_masquerade_value,
    run_hysteria2_client, run_hysteria2_client_listener, run_hysteria2_client_listener_with_core,
    run_hysteria2_server, run_hysteria2_server_socket_with_core, run_hysteria2_server_with_core,
};
pub use ios_packet_flow::{
    IOS_PACKET_FLOW_IPV4_PROTOCOL, IOS_PACKET_FLOW_IPV6_PROTOCOL, IosPacketFlowPacket,
    IosPacketFlowProtocol, packet_flow_address_families, packet_flow_packets_from_ip_packets,
    packet_flow_packets_from_parts, packet_flow_payloads,
};
pub use listener::ListenerStopToken;
pub use log_bridge::{LogBridge, LogBridgeLayer, LogEntry};
pub use mieru::{
    MIERU_DEFAULT_MTU, MieruClientConfig, MieruNoncePattern, MieruNonceType, MieruPaddingPattern,
    MieruServerConfig, MieruTcpFragment, MieruTrafficPattern, MieruTransport, MieruUser,
    parse_mieru_user, run_mieru_client, run_mieru_client_listener,
    run_mieru_client_listener_with_core, run_mieru_packet_server_socket_with_core,
    run_mieru_server, run_mieru_server_listener_with_core, run_mieru_server_with_core,
};
pub use naive::{
    NaiveClientConfig, NaiveServerConfig, run_naive_client, run_naive_client_listener,
    run_naive_client_listener_with_core, run_naive_server, run_naive_server_with_core,
};
pub use proxy_inbound::{
    HttpServerConfig, SocksServerConfig, run_http_server, run_http_server_listener_with_core,
    run_http_server_with_core, run_socks_server, run_socks_server_listener_with_core,
    run_socks_server_with_core,
};
pub use reality::{
    BuiltRealityClientHello, RealityClientConfig, RealityFallbackLimit, RealityServerAcceptor,
    RealityServerConfig, build_reality_client_hello, build_reality_client_hello_with_alpn,
    parse_reality_client_version,
};
pub use router::{
    RouteClientConfig, RouteProxyConfig, RouteProxyState, run_route_client,
    run_route_client_listener, run_route_proxy, run_route_proxy_until, run_route_proxy_with_state,
    run_route_proxy_with_state_until,
};
pub use routing::{
    DomainMatcher, IpCidr, PortRange, RouteDecision, RouteNetwork, RouteRule, RouteTable,
    SharedRouteTable,
};
pub use server::{
    ServerConfig, run_server, run_server_listener, run_server_listener_with_core,
    run_server_with_core,
};
pub use shadowsocks::{
    ShadowsocksClientConfig, ShadowsocksServerConfig, run_shadowsocks_client,
    run_shadowsocks_client_listener, run_shadowsocks_client_listener_with_core,
    run_shadowsocks_server, run_shadowsocks_server_with_core,
};
pub use sing_mux::MultiplexServerOptions;
pub use socket_protect::{
    OutboundInterface, clear_outbound_interface, clear_protected_dns_servers,
    detect_default_outbound_interface, disable_windows_udp_connreset, is_fake_ip,
    resolve_host_non_fakeip, set_outbound_interface, set_protected_dns_servers,
    set_public_dns_fallback_allowed,
};
pub use socks::{SocksProxyClientConfig, run_socks_proxy_client, run_socks_proxy_client_listener};
pub use sudoku::{
    SudokuClientConfig, SudokuOptions, SudokuServerConfig, run_sudoku_client,
    run_sudoku_client_listener, run_sudoku_client_listener_with_core, run_sudoku_server,
    run_sudoku_server_listener_with_core, run_sudoku_server_with_core, sudoku_key_seed,
};
pub use tcp_http_header::TcpHttpHeaderOptions;
pub use tls::TlsEchServerKeys;
pub use tls_ech::{tls_ech_from_compat_reference, tls_ech_from_inline, tls_ech_from_path};
pub use trojan::{
    TrojanClientConfig, TrojanServerConfig, run_trojan_client, run_trojan_client_listener,
    run_trojan_server, run_trojan_server_with_core,
};
pub use tuic::{
    TuicClientConfig, TuicServerConfig, TuicUdpRelayMode, TuicUser, parse_tuic_user,
    run_tuic_client, run_tuic_client_listener, run_tuic_client_listener_with_core, run_tuic_server,
    run_tuic_server_with_core,
};
pub use tun::{
    DEFAULT_TUN_MTU, TunCancellationToken, TunConfig, TunDnsStrategy, TunRuntime, TunVerbosity,
    run_tun, socks_proxy_url, spawn_tun,
};
pub use utls::UtlsFingerprint;
pub use vless::{
    VlessClientConfig, VlessServerConfig, run_vless_client, run_vless_client_listener,
    run_vless_server, run_vless_server_with_core,
};
pub use vmess::{
    VmessClientConfig, VmessServerConfig, ensure_vmess_packet_encoding, run_vmess_client,
    run_vmess_client_listener, run_vmess_client_listener_with_core, run_vmess_server,
    run_vmess_server_with_core,
};
pub use wireguard::{
    WireGuardClientConfig, WireGuardPeer, run_wireguard_client, run_wireguard_client_listener,
};
