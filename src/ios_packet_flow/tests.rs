use super::*;

#[test]
fn maps_ip_packets_to_packet_flow_protocols() -> Result<()> {
    let mut ipv4 = vec![0u8; 20];
    ipv4[0] = 0x45;
    ipv4[3] = 20;
    let mut ipv6 = vec![0u8; 40];
    ipv6[0] = 0x60;
    let packets = packet_flow_packets_from_ip_packets([ipv4.clone(), ipv6.clone()])?;

    assert_eq!(
        packet_flow_address_families(&packets),
        vec![IOS_PACKET_FLOW_IPV4_PROTOCOL, IOS_PACKET_FLOW_IPV6_PROTOCOL]
    );
    assert_eq!(
        packet_flow_payloads(&packets),
        vec![ipv4.as_slice(), ipv6.as_slice()]
    );
    Ok(())
}

#[test]
fn validates_packet_flow_protocol_matches_payload() -> Result<()> {
    let mut valid = vec![0u8; 20];
    valid[0] = 0x45;
    valid[3] = 20;
    let packet = IosPacketFlowPacket::from_parts(
        IosPacketFlowProtocol::from_address_family(IOS_PACKET_FLOW_IPV4_PROTOCOL)?,
        valid,
    )?;
    assert_eq!(packet.protocol, IosPacketFlowProtocol::Ipv4);

    let error = IosPacketFlowPacket::from_parts(IosPacketFlowProtocol::Ipv4, vec![0x60, 0])
        .expect_err("mismatched PacketFlow protocol must fail");
    assert!(error.to_string().contains("does not match"));
    Ok(())
}

#[test]
fn truncated_packets_are_rejected() {
    // IPv4 total length beyond the buffer.
    let mut packet = vec![0u8; 20];
    packet[0] = 0x45;
    packet[2] = 0x05;
    packet[3] = 0xdc;
    assert!(IosPacketFlowPacket::from_ip_packet(packet).is_err());
    // IPv6 payload length beyond the buffer.
    let mut packet = vec![0u8; 40];
    packet[0] = 0x60;
    packet[5] = 100;
    assert!(IosPacketFlowPacket::from_ip_packet(packet).is_err());
}
