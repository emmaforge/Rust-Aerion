//! iOS PacketFlow bridge helpers (pure packet validation; no
//! FFI in this crate). The embedding app owns the
//! `NEPacketTunnelFlow`: it reads packets + address families,
//! validates/converts them here, and writes the resulting IP
//! packets to the TUN fd (`TunConfig::ios_packet_flow_socket_fd`)
//! or its own stack. Address-family numbers are Darwin
//! `AF_INET` (2) / `AF_INET6` (30).

use anyhow::{Result, bail, ensure};

pub const IOS_PACKET_FLOW_IPV4_PROTOCOL: u32 = 2;
pub const IOS_PACKET_FLOW_IPV6_PROTOCOL: u32 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IosPacketFlowProtocol {
    Ipv4,
    Ipv6,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IosPacketFlowPacket {
    pub protocol: IosPacketFlowProtocol,
    pub packet: Vec<u8>,
}

impl IosPacketFlowProtocol {
    pub fn address_family(self) -> u32 {
        match self {
            Self::Ipv4 => IOS_PACKET_FLOW_IPV4_PROTOCOL,
            Self::Ipv6 => IOS_PACKET_FLOW_IPV6_PROTOCOL,
        }
    }

    pub fn from_address_family(value: u32) -> Result<Self> {
        match value {
            IOS_PACKET_FLOW_IPV4_PROTOCOL => Ok(Self::Ipv4),
            IOS_PACKET_FLOW_IPV6_PROTOCOL => Ok(Self::Ipv6),
            other => bail!("unsupported iOS PacketFlow protocol {other}"),
        }
    }

    pub fn from_ip_packet(packet: &[u8]) -> Result<Self> {
        ensure!(!packet.is_empty(), "iOS PacketFlow packet is empty");
        match packet[0] >> 4 {
            4 => Ok(Self::Ipv4),
            6 => Ok(Self::Ipv6),
            other => bail!("unsupported iOS PacketFlow IP version {other}"),
        }
    }

    pub fn validate_ip_packet(self, packet: &[u8]) -> Result<()> {
        let actual = Self::from_ip_packet(packet)?;
        ensure!(
            actual == self,
            "iOS PacketFlow protocol {:?} does not match packet {:?}",
            self,
            actual
        );
        // Length fields must agree with the buffer: truncated
        // packets handed to the stack cause out-of-bounds reads
        // or silent misparsing downstream. Trailing padding
        // beyond the IP total length is tolerated.
        match self {
            Self::Ipv4 => {
                ensure!(packet.len() >= 20, "IPv4 packet is truncated");
                let ihl = usize::from(packet[0] & 0x0f) * 4;
                ensure!(
                    ihl >= 20 && ihl <= packet.len(),
                    "IPv4 header length is invalid"
                );
                let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
                ensure!(
                    total >= ihl && total <= packet.len(),
                    "IPv4 total length does not match packet"
                );
            }
            Self::Ipv6 => {
                ensure!(packet.len() >= 40, "IPv6 packet is truncated");
                let payload = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
                // Payload length 0 with bytes beyond the header
                // is a jumbogram (RFC 2675) or corruption; the
                // stack here does not handle jumbograms.
                ensure!(
                    payload > 0 || packet.len() == 40,
                    "IPv6 jumbogram / zero payload length with trailing bytes is unsupported"
                );
                ensure!(
                    40 + payload <= packet.len(),
                    "IPv6 payload length exceeds packet"
                );
            }
        }
        // Trailing padding is tolerated only in small amounts
        // (link-layer minimum-frame padding); a large excess
        // means the length fields lied.
        let declared = match self {
            Self::Ipv4 => usize::from(u16::from_be_bytes([packet[2], packet[3]])),
            Self::Ipv6 => 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]])),
        };
        ensure!(
            packet.len() - declared <= 64,
            "packet has {} trailing bytes beyond IP length",
            packet.len() - declared
        );
        Ok(())
    }

    pub fn validate_ip_packet_mtu(self, packet: &[u8], mtu: usize) -> Result<()> {
        self.validate_ip_packet(packet)?;
        ensure!(
            packet.len() <= mtu,
            "packet of {} bytes exceeds TUN MTU {mtu}",
            packet.len()
        );
        Ok(())
    }
}

impl IosPacketFlowPacket {
    pub fn from_ip_packet(packet: impl Into<Vec<u8>>) -> Result<Self> {
        let packet = packet.into();
        let protocol = IosPacketFlowProtocol::from_ip_packet(&packet)?;
        protocol.validate_ip_packet(&packet)?;
        Ok(Self { protocol, packet })
    }

    pub fn from_parts(protocol: IosPacketFlowProtocol, packet: impl Into<Vec<u8>>) -> Result<Self> {
        let packet = packet.into();
        protocol.validate_ip_packet(&packet)?;
        Ok(Self { protocol, packet })
    }

    pub fn address_family(&self) -> u32 {
        self.protocol.address_family()
    }
}

/// Batch conversion is all-or-nothing: one invalid packet
/// fails the whole batch (PacketFlow delivers batches that
/// must be written together). Use
/// `packet_flow_packets_from_ip_packets_partial` to keep the
/// valid packets and inspect per-packet errors.
pub fn packet_flow_packets_from_ip_packets<I, P>(packets: I) -> Result<Vec<IosPacketFlowPacket>>
where
    I: IntoIterator<Item = P>,
    P: Into<Vec<u8>>,
{
    packets
        .into_iter()
        .map(IosPacketFlowPacket::from_ip_packet)
        .collect()
}

pub fn packet_flow_packets_from_parts<I, P>(packets: I) -> Result<Vec<IosPacketFlowPacket>>
where
    I: IntoIterator<Item = (u32, P)>,
    P: Into<Vec<u8>>,
{
    packets
        .into_iter()
        .map(|(protocol, packet)| {
            IosPacketFlowPacket::from_parts(
                IosPacketFlowProtocol::from_address_family(protocol)?,
                packet,
            )
        })
        .collect()
}

pub fn packet_flow_address_families(packets: &[IosPacketFlowPacket]) -> Vec<u32> {
    packets
        .iter()
        .map(IosPacketFlowPacket::address_family)
        .collect()
}

pub fn packet_flow_payloads(packets: &[IosPacketFlowPacket]) -> Vec<&[u8]> {
    packets
        .iter()
        .map(|packet| packet.packet.as_slice())
        .collect()
}

#[cfg(test)]
mod tests;

pub fn packet_flow_packets_from_ip_packets_partial<I, P>(
    packets: I,
) -> Vec<Result<IosPacketFlowPacket>>
where
    I: IntoIterator<Item = P>,
    P: Into<Vec<u8>>,
{
    packets
        .into_iter()
        .map(IosPacketFlowPacket::from_ip_packet)
        .collect()
}
