use crate::protocol::{ProxyTarget, decode_target};
use anyhow::{Result, bail, ensure};
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(super) const SOCKS_VERSION: u8 = 0x05;
pub(super) const SOCKS_NO_AUTH: u8 = 0x00;
pub(super) const SOCKS_NO_ACCEPTABLE: u8 = 0xff;
pub(super) const SOCKS_CMD_CONNECT: u8 = 0x01;
pub(super) const SOCKS_CMD_UDP_ASSOCIATE: u8 = 0x03;
const SOCKS_ATYP_IPV4: u8 = 0x01;
const SOCKS_ATYP_DOMAIN: u8 = 0x03;
const SOCKS_ATYP_IPV6: u8 = 0x04;

pub(super) enum SocksRequest {
    Connect(ProxyTarget),
    UdpAssociate,
}

pub(super) async fn read_socks_greeting<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 2];
    reader.read_exact(&mut header).await?;
    ensure!(header[0] == SOCKS_VERSION, "unsupported SOCKS version");
    let mut methods = vec![0u8; header[1] as usize];
    reader.read_exact(&mut methods).await?;
    let mut out = header.to_vec();
    out.extend_from_slice(&methods);
    Ok(out)
}

pub(super) async fn read_socks_request<S>(stream: &mut S) -> Result<SocksRequest>
where
    S: AsyncRead + Unpin,
{
    let request = read_socks_request_raw(stream).await?;
    parse_socks_request(request)
}

pub(super) async fn read_socks_request_raw<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    ensure!(header[0] == SOCKS_VERSION, "invalid SOCKS request version");
    let mut out = header.to_vec();
    read_socks_address_raw(reader, header[3], &mut out).await?;
    Ok(out)
}

pub(super) async fn read_socks_response_raw<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    ensure!(header[0] == SOCKS_VERSION, "invalid SOCKS response version");
    let mut out = header.to_vec();
    read_socks_address_raw(reader, header[3], &mut out).await?;
    Ok(out)
}

pub(super) async fn write_socks_reply_with_bind<W>(
    writer: &mut W,
    code: u8,
    bind: SocketAddr,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut response = vec![SOCKS_VERSION, code, 0];
    match bind {
        SocketAddr::V4(addr) => {
            response.push(SOCKS_ATYP_IPV4);
            response.extend_from_slice(&addr.ip().octets());
            response.extend_from_slice(&addr.port().to_be_bytes());
        }
        SocketAddr::V6(addr) => {
            response.push(SOCKS_ATYP_IPV6);
            response.extend_from_slice(&addr.ip().octets());
            response.extend_from_slice(&addr.port().to_be_bytes());
        }
    }
    writer.write_all(&response).await?;
    Ok(())
}

pub(super) async fn read_packet_over_stream<R>(reader: &mut R, payload: &mut [u8]) -> Result<usize>
where
    R: AsyncRead + Unpin,
{
    let mut prefix = [0u8; 1];
    reader.read_exact(&mut prefix).await?;
    ensure!(prefix[0] == 0x00, "invalid packet-over-stream prefix");
    let mut length = [0u8; 2];
    reader.read_exact(&mut length).await?;
    let length = u16::from_be_bytes(length) as usize;
    ensure!(
        payload.len() >= length,
        "packet-over-stream output buffer is too small"
    );
    reader.read_exact(&mut payload[..length]).await?;
    let mut suffix = [0u8; 1];
    reader.read_exact(&mut suffix).await?;
    ensure!(suffix[0] == 0xff, "invalid packet-over-stream suffix");
    Ok(length)
}

/// Reports payload bytes that reached the writer before any
/// failure (frame is [0x00][len u16][payload][0xff]), so UDP
/// billing refunds exactly the undelivered remainder. A flush
/// failure after the whole frame was written reports full
/// delivery (relay flush semantics).
pub(super) async fn write_packet_over_stream_counted<W>(
    writer: &mut W,
    payload: &[u8],
) -> (usize, Result<()>)
where
    W: AsyncWrite + Unpin,
{
    if payload.len() > u16::MAX as usize {
        return (
            0,
            Err(anyhow::anyhow!("packet-over-stream payload is too large")),
        );
    }
    let mut packet = Vec::with_capacity(4 + payload.len());
    packet.push(0x00);
    packet.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    packet.extend_from_slice(payload);
    packet.push(0xff);
    let mut written = 0usize;
    while written < packet.len() {
        match writer.write(&packet[written..]).await {
            Ok(0) => {
                return (
                    written.saturating_sub(3).min(payload.len()),
                    Err(anyhow::anyhow!("write packet-over-stream returned zero")),
                );
            }
            Ok(n) => written += n.min(packet.len() - written),
            Err(error) => {
                return (
                    written.saturating_sub(3).min(payload.len()),
                    Err(error.into()),
                );
            }
        }
    }
    match writer.flush().await {
        Ok(()) => (payload.len(), Ok(())),
        Err(error) => (payload.len(), Err(error.into())),
    }
}

fn parse_socks_request(request: Vec<u8>) -> Result<SocksRequest> {
    let target = parse_socks_target_from_request(&request)?;
    match request[1] {
        SOCKS_CMD_CONNECT => Ok(SocksRequest::Connect(target)),
        SOCKS_CMD_UDP_ASSOCIATE => Ok(SocksRequest::UdpAssociate),
        other => bail!("unsupported SOCKS command {other:#x}"),
    }
}

fn parse_socks_target_from_request(request: &[u8]) -> Result<ProxyTarget> {
    ensure!(request.len() >= 4, "SOCKS request is too short");
    let (target, rest) = decode_target(&request[3..])?;
    ensure!(rest.is_empty(), "SOCKS request has trailing bytes");
    Ok(target)
}

async fn read_socks_address_raw<R>(reader: &mut R, atyp: u8, out: &mut Vec<u8>) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    match atyp {
        SOCKS_ATYP_IPV4 => {
            let mut rest = [0u8; 6];
            reader.read_exact(&mut rest).await?;
            out.extend_from_slice(&rest);
        }
        SOCKS_ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            out.push(len[0]);
            let mut rest = vec![0u8; len[0] as usize + 2];
            reader.read_exact(&mut rest).await?;
            out.extend_from_slice(&rest);
        }
        SOCKS_ATYP_IPV6 => {
            let mut rest = [0u8; 18];
            reader.read_exact(&mut rest).await?;
            out.extend_from_slice(&rest);
        }
        other => bail!("unsupported SOCKS address type {other:#x}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod trailing_tests {
    use super::*;

    #[test]
    fn trailing_bytes_after_target_are_rejected() {
        // VER CMD RSV ATYP=ipv4 127.0.0.1:80 + junk
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1, 0, 80];
        assert!(parse_socks_target_from_request(&request).is_ok());
        request.push(0xaa);
        assert!(parse_socks_target_from_request(&request).is_err());
    }
}
