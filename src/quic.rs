use anyhow::{Context, Result, bail};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QuicCongestion {
    Bbr,
    Cubic,
    NewReno,
}

pub(crate) const BBR_RENO_CONGESTION_CONTROLS: &[(&str, QuicCongestion)] = &[
    ("bbr", QuicCongestion::Bbr),
    ("reno", QuicCongestion::NewReno),
    ("newreno", QuicCongestion::NewReno),
];

pub(crate) const BBR_CUBIC_RENO_CONGESTION_CONTROLS: &[(&str, QuicCongestion)] = &[
    ("bbr", QuicCongestion::Bbr),
    ("cubic", QuicCongestion::Cubic),
    ("reno", QuicCongestion::NewReno),
    ("newreno", QuicCongestion::NewReno),
    ("new_reno", QuicCongestion::NewReno),
];

pub(crate) fn transport_config_with_idle_timeout(
    timeout: Duration,
    context: &str,
) -> Result<quinn::TransportConfig> {
    let idle_timeout = quinn::IdleTimeout::try_from(timeout).context(context.to_string())?;
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(idle_timeout));
    // Start datagrams at the QUIC minimum MTU: on paths that drop
    // fragmented or oversized UDP (mobile hotspots, some VPS
    // virtio/GSO setups) a larger handshake flight silently never
    // reaches the client, which then never answers and the
    // handshake dies as an idle TimedOut. 1200 is what quic-go
    // clients start with, so interop is unaffected.
    transport.initial_mtu(1200);
    // After the handshake, DPLPMTUD probing may grow datagrams up
    // to 1400 (safe under PPPoE/VPN encapsulation): probes are
    // padded ACK-eliciting packets, so a black-holed path simply
    // never confirms a larger MTU and stays at 1200 instead of
    // breaking the connection. Larger datagrams cut per-packet
    // overhead ~14% on bulk Hy2/TUIC transfers.
    // Kill switch for paths where probing misbehaves in the
    // field: AERION_QUIC_MTU_DISCOVERY=0 pins datagrams at 1200.
    static MTU_DISCOVERY_ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let enabled = *MTU_DISCOVERY_ENABLED.get_or_init(|| {
        std::env::var("AERION_QUIC_MTU_DISCOVERY")
            .map(|value| value != "0")
            .unwrap_or(true)
    });
    if enabled {
        let mut mtu_discovery = quinn::MtuDiscoveryConfig::default();
        // 1400 leaves room for salamander's 8-byte salt and
        // PPPoE/VPN encapsulation under a 1500 path MTU.
        mtu_discovery.upper_bound(1400);
        transport.mtu_discovery_config(Some(mtu_discovery));
    } else {
        transport.mtu_discovery_config(None);
    }
    Ok(transport)
}

/// Server endpoint config. Deliberately NOT capped at the QUIC
/// minimum MTU: quinn sizes its receive buffers from
/// `max_udp_payload_size`, and clients may send datagrams larger
/// than 1200 before learning our transport parameters
/// (quic-go pads Initial datagrams to 1280, plus 8 bytes of
/// salamander salt on Hy2 nodes). Capping at 1200 truncated
/// those datagrams in the receive buffer and made the handshake
/// impossible for such clients. Send-side datagram size is
/// pinned separately via `initial_mtu` in
/// `transport_config_with_idle_timeout`.
pub(crate) fn server_endpoint_config() -> quinn::EndpointConfig {
    quinn::EndpointConfig::default()
}

pub(crate) fn apply_congestion_controller(
    transport: &mut quinn::TransportConfig,
    value: &str,
    default: QuicCongestion,
    supported: &[(&str, QuicCongestion)],
    protocol: &str,
    field: &str,
) -> Result<()> {
    let normalized = value.trim().to_ascii_lowercase();
    if matches!(normalized.as_str(), "gecko" | "brutal") {
        bail!("Hysteria2 {normalized} congestion control is not implemented");
    }
    let selected = if normalized.is_empty() {
        default
    } else if let Some((_, selected)) = supported.iter().find(|(name, _)| *name == normalized) {
        *selected
    } else {
        bail!("unsupported {protocol} {field} {normalized}");
    };

    transport.congestion_controller_factory(match selected {
        QuicCongestion::Bbr => Arc::new(quinn::congestion::BbrConfig::default()),
        QuicCongestion::Cubic => Arc::new(quinn::congestion::CubicConfig::default()),
        QuicCongestion::NewReno => Arc::new(quinn::congestion::NewRenoConfig::default()),
    });
    Ok(())
}

/// Build quinn server crypto: BoringSSL when ECH keys are
/// configured (rustls has no server ECH), rustls otherwise.
#[allow(clippy::too_many_arguments)]
pub(crate) fn server_crypto(
    cert_path: Option<&std::path::Path>,
    key_path: Option<&std::path::Path>,
    certificates: &[String],
    key: Option<&str>,
    label: &str,
    alpn_protocols: Vec<Vec<u8>>,
    ech: &Option<crate::tls_ech::TlsEchServerKeys>,
) -> Result<Arc<dyn quinn::crypto::ServerConfig>> {
    if let Some(ech) = ech.as_ref().filter(|ech| ech.is_configured()) {
        #[cfg(feature = "server-ech")]
        {
            return crate::quic_boring::build_boring_quic_server_config(
                cert_path,
                key_path,
                certificates,
                key,
                label,
                &alpn_protocols,
                ech,
            );
        }
        #[cfg(not(feature = "server-ech"))]
        {
            let _ = ech;
            bail!(
                "TLS ECH server keys are configured for {label} but Aerion was built without the `server-ech` feature"
            );
        }
    }
    let (certs, key) = crate::tls::server_identity(cert_path, key_path, certificates, key, label)?;
    let mut tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .with_context(|| format!("build {label} TLS server config"))?;
    tls_config.alpn_protocols = alpn_protocols;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
        .with_context(|| format!("build {label} QUIC TLS server config"))?;
    Ok(Arc::new(crypto))
}

#[cfg(test)]
mod tests;
