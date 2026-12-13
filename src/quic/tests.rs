use super::*;

#[test]
fn applies_only_protocol_supported_congestion_controls() -> Result<()> {
    let mut transport = quinn::TransportConfig::default();
    apply_congestion_controller(
        &mut transport,
        "",
        QuicCongestion::Bbr,
        BBR_RENO_CONGESTION_CONTROLS,
        "Hysteria2",
        "congestion_control",
    )?;

    let error = apply_congestion_controller(
        &mut transport,
        "new_reno",
        QuicCongestion::Bbr,
        BBR_RENO_CONGESTION_CONTROLS,
        "Hysteria2",
        "congestion_control",
    )
    .expect_err("Hysteria2 does not accept the new_reno alias");
    assert!(
        error
            .to_string()
            .contains("unsupported Hysteria2 congestion_control new_reno")
    );
    Ok(())
}

#[test]
fn server_endpoint_recv_capacity_covers_quic_go_initial() {
    // quic-go pads Initial datagrams to 1280 bytes (plus 8 bytes
    // of salamander salt on Hy2 nodes) before learning our
    // transport parameters. quinn sizes receive buffers from
    // max_udp_payload_size, so capping it at 1200 truncated
    // those datagrams and broke the handshake.
    assert!(
        server_endpoint_config().get_max_udp_payload_size() >= 1280,
        "endpoint receive capacity must cover 1280-byte Initial datagrams"
    );
}
