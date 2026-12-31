use crate::protocol::{ProxyTarget, decode_target, encode_target};
use anyhow::{Context, Result, bail, ensure};
use bytes::{BufMut, Bytes, BytesMut};
use std::collections::VecDeque;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const FLUX_WIRE_VERSION: u8 = 2;
pub const MAX_FLUX_FRAME_LEN: usize = 128 * 1024;
pub const MAX_FLUX_CHUNK_LEN: usize = 60 * 1024;
/// Ping/Pong padding cap, enforced on decode as well as encode:
/// without it a peer could put 64 KiB of padding in every Ping
/// and have it echoed through the bounded priority queue.
pub const MAX_FLUX_PING_PADDING: usize = 4096;
/// Largest epoch jump accepted from a peer. Epochs increment by
/// one per channel migration, so a huge jump is never legitimate
/// and would permanently lock out the real epoch sequence.
pub(crate) const MAX_EPOCH_JUMP: u32 = 4096;
pub const DEFAULT_STREAM_WINDOW_BYTES: usize = 1024 * 1024;
const MAX_STREAM_WINDOW_BYTES: usize = 4 * 1024 * 1024;

pub const RST_CLIENT_ABORT: u8 = 0x00;
pub const RST_REMOTE_RESET: u8 = 0x10;
pub const RST_STREAM_CLOSED: u8 = 0x11;
pub const RST_MIGRATE_UNKNOWN: u8 = 0x12;

const FRAME_SESSION_HELLO: u8 = 0x01;
const FRAME_SESSION_OK: u8 = 0x02;
const FRAME_PING: u8 = 0x03;
const FRAME_PONG: u8 = 0x04;
const FRAME_STREAM_OPEN: u8 = 0x10;
const FRAME_STREAM_DATA: u8 = 0x11;
const FRAME_STREAM_ACK: u8 = 0x12;
const FRAME_STREAM_MIGRATE: u8 = 0x13;
const FRAME_STREAM_FIN: u8 = 0x14;
const FRAME_STREAM_RST: u8 = 0x15;
const FRAME_UDP_DATAGRAM: u8 = 0x20;

#[derive(Clone, PartialEq, Eq)]
pub enum FluxFrame {
    SessionHello {
        session_id: [u8; 16],
        client_ephemeral_pub: [u8; 32],
        timestamp_secs: u64,
        channel_id: String,
        blinded_credential: [u8; 32],
        client_proof: [u8; 32],
    },
    SessionOk {
        status: u8,
        server_proof: [u8; 32],
        udp_enabled: bool,
    },
    Ping {
        seq: u64,
        sent_micros: u64,
        padding: Bytes,
    },
    Pong {
        seq: u64,
        echo_micros: u64,
        padding: Bytes,
    },
    StreamOpen {
        stream_id: u32,
        epoch: u32,
        target: ProxyTarget,
        initial_payload: Bytes,
    },
    StreamData {
        stream_id: u32,
        epoch: u32,
        offset: u64,
        payload: Bytes,
    },
    StreamAck {
        stream_id: u32,
        ack_offset: u64,
    },
    StreamMigrate {
        stream_id: u32,
        epoch: u32,
        resume_offset: u64,
        target: ProxyTarget,
    },
    StreamFin {
        stream_id: u32,
        epoch: u32,
        final_offset: u64,
    },
    StreamRst {
        stream_id: u32,
        code: u8,
    },
    UdpDatagram {
        assoc_id: u32,
        packet_id: u32,
        frag_index: u8,
        frag_total: u8,
        target: ProxyTarget,
        payload: Bytes,
    },
}
impl std::fmt::Debug for FluxFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted: this type carries credentials/keys; never print them.
        f.debug_struct("FluxFrame").finish_non_exhaustive()
    }
}

fn frame_encoded_hint(frame: &FluxFrame) -> usize {
    match frame {
        FluxFrame::StreamData { payload, .. } => 24 + payload.len(),
        FluxFrame::StreamOpen {
            initial_payload, ..
        } => 64 + initial_payload.len(),
        FluxFrame::UdpDatagram { payload, .. } => 64 + payload.len(),
        FluxFrame::Ping { padding, .. } | FluxFrame::Pong { padding, .. } => 24 + padding.len(),
        _ => 160,
    }
}

pub fn encode_frame_body(frame: &FluxFrame) -> Result<Bytes> {
    let mut buf = BytesMut::with_capacity(frame_encoded_hint(frame));
    encode_frame_body_into(frame, &mut buf)?;
    Ok(buf.freeze())
}

pub fn encode_length_prefixed_frame_into(frame: &FluxFrame, out: &mut BytesMut) -> Result<()> {
    let start = out.len();
    // On any error truncate back to `start`: a reused buffer
    // must never carry a partial/bad frame into the next write.
    let result = (|| -> Result<()> {
        out.reserve(4 + frame_encoded_hint(frame));
        out.put_u32(0);
        encode_frame_body_into(frame, out)?;
        let body_len = out.len() - start - 4;
        ensure!(
            (1..=MAX_FLUX_FRAME_LEN).contains(&body_len),
            "Flux frame exceeds limit"
        );
        let len_bytes = (body_len as u32).to_be_bytes();
        out[start..start + 4].copy_from_slice(&len_bytes);
        Ok(())
    })();
    if result.is_err() {
        out.truncate(start);
    }
    result
}

pub fn encode_frame_body_into(frame: &FluxFrame, buf: &mut BytesMut) -> Result<()> {
    let start = buf.len();
    let result = encode_frame_body_inner(frame, buf);
    if result.is_err() {
        buf.truncate(start);
    }
    result
}

fn encode_frame_body_inner(frame: &FluxFrame, buf: &mut BytesMut) -> Result<()> {
    let start = buf.len();
    match frame {
        FluxFrame::SessionHello {
            session_id,
            client_ephemeral_pub,
            timestamp_secs,
            channel_id,
            blinded_credential,
            client_proof,
        } => {
            let id_bytes = channel_id.as_bytes();
            ensure!(
                id_bytes.len() <= u8::MAX as usize,
                "Flux channel_id too long"
            );
            buf.put_u8(FRAME_SESSION_HELLO);
            buf.put_u8(FLUX_WIRE_VERSION);
            buf.put_slice(session_id);
            buf.put_slice(client_ephemeral_pub);
            buf.put_u64(*timestamp_secs);
            buf.put_u8(id_bytes.len() as u8);
            buf.put_slice(id_bytes);
            buf.put_slice(blinded_credential);
            buf.put_slice(client_proof);
        }
        FluxFrame::SessionOk {
            status,
            server_proof,
            udp_enabled,
        } => {
            buf.put_u8(FRAME_SESSION_OK);
            buf.put_u8(*status);
            buf.put_slice(server_proof);
            buf.put_u8(u8::from(*udp_enabled));
        }
        FluxFrame::Ping {
            seq,
            sent_micros,
            padding,
        } => {
            ensure!(
                padding.len() <= MAX_FLUX_PING_PADDING,
                "Flux ping padding too large"
            );
            buf.put_u8(FRAME_PING);
            buf.put_u64(*seq);
            buf.put_u64(*sent_micros);
            buf.put_u16(padding.len() as u16);
            buf.put_slice(padding);
        }
        FluxFrame::Pong {
            seq,
            echo_micros,
            padding,
        } => {
            ensure!(
                padding.len() <= MAX_FLUX_PING_PADDING,
                "Flux pong padding too large"
            );
            buf.put_u8(FRAME_PONG);
            buf.put_u64(*seq);
            buf.put_u64(*echo_micros);
            buf.put_u16(padding.len() as u16);
            buf.put_slice(padding);
        }
        FluxFrame::StreamOpen {
            stream_id,
            epoch,
            target,
            initial_payload,
        } => {
            ensure!(
                initial_payload.len() <= u16::MAX as usize,
                "Flux initial payload too large"
            );
            let target_bytes = encode_target(target)?;
            buf.put_u8(FRAME_STREAM_OPEN);
            buf.put_u32(*stream_id);
            buf.put_u32(*epoch);
            buf.put_slice(&target_bytes);
            buf.put_u16(initial_payload.len() as u16);
            buf.put_slice(initial_payload);
        }
        FluxFrame::StreamData {
            stream_id,
            epoch,
            offset,
            payload,
        } => {
            ensure!(
                payload.len() <= u16::MAX as usize,
                "Flux stream data chunk too large"
            );
            buf.put_u8(FRAME_STREAM_DATA);
            buf.put_u32(*stream_id);
            buf.put_u32(*epoch);
            buf.put_u64(*offset);
            buf.put_u16(payload.len() as u16);
            buf.put_slice(payload);
        }
        FluxFrame::StreamAck {
            stream_id,
            ack_offset,
        } => {
            buf.put_u8(FRAME_STREAM_ACK);
            buf.put_u32(*stream_id);
            buf.put_u64(*ack_offset);
        }
        FluxFrame::StreamMigrate {
            stream_id,
            epoch,
            resume_offset,
            target,
        } => {
            let target_bytes = encode_target(target)?;
            buf.put_u8(FRAME_STREAM_MIGRATE);
            buf.put_u32(*stream_id);
            buf.put_u32(*epoch);
            buf.put_u64(*resume_offset);
            buf.put_slice(&target_bytes);
        }
        FluxFrame::StreamFin {
            stream_id,
            epoch,
            final_offset,
        } => {
            buf.put_u8(FRAME_STREAM_FIN);
            buf.put_u32(*stream_id);
            buf.put_u32(*epoch);
            buf.put_u64(*final_offset);
        }
        FluxFrame::StreamRst { stream_id, code } => {
            buf.put_u8(FRAME_STREAM_RST);
            buf.put_u32(*stream_id);
            buf.put_u8(*code);
        }
        FluxFrame::UdpDatagram {
            assoc_id,
            packet_id,
            frag_index,
            frag_total,
            target,
            payload,
        } => {
            ensure!(
                *frag_total >= 1 && frag_index < frag_total,
                "invalid Flux UDP fragment header"
            );
            ensure!(
                payload.len() <= u16::MAX as usize,
                "Flux UDP datagram fragment too large"
            );
            let target_bytes = encode_target(target)?;
            buf.put_u8(FRAME_UDP_DATAGRAM);
            buf.put_u32(*assoc_id);
            buf.put_u32(*packet_id);
            buf.put_u8(*frag_index);
            buf.put_u8(*frag_total);
            buf.put_slice(&target_bytes);
            buf.put_u16(payload.len() as u16);
            buf.put_slice(payload);
        }
    }
    ensure!(
        buf.len() - start <= MAX_FLUX_FRAME_LEN,
        "Flux frame exceeds limit"
    );
    Ok(())
}

pub fn decode_frame_body(body: &[u8]) -> Result<FluxFrame> {
    decode_frame_body_bytes(Bytes::copy_from_slice(body))
}

pub fn decode_frame_body_bytes(body: Bytes) -> Result<FluxFrame> {
    ensure!(!body.is_empty(), "empty Flux frame");
    let kind = body[0];
    let rest = &body[1..];
    match kind {
        FRAME_SESSION_HELLO => {
            ensure!(
                rest.len() >= 1 + 16 + 32 + 8 + 1 + 32,
                "short Flux SessionHello"
            );
            ensure!(
                rest[0] == FLUX_WIRE_VERSION,
                "unsupported Flux wire version {}",
                rest[0]
            );
            let mut session_id = [0u8; 16];
            session_id.copy_from_slice(&rest[1..17]);
            let mut client_ephemeral_pub = [0u8; 32];
            client_ephemeral_pub.copy_from_slice(&rest[17..49]);
            let timestamp_secs = u64::from_be_bytes(rest[49..57].try_into().unwrap());
            let id_len = usize::from(rest[57]);
            ensure!(
                rest.len() == 58 + id_len + 64,
                "invalid Flux SessionHello length"
            );
            let channel_id = std::str::from_utf8(&rest[58..58 + id_len])
                .context("decode Flux channel_id")?
                .to_string();
            let mut blinded_credential = [0u8; 32];
            blinded_credential.copy_from_slice(&rest[58 + id_len..90 + id_len]);
            let mut client_proof = [0u8; 32];
            client_proof.copy_from_slice(&rest[90 + id_len..]);
            Ok(FluxFrame::SessionHello {
                session_id,
                client_ephemeral_pub,
                timestamp_secs,
                channel_id,
                blinded_credential,
                client_proof,
            })
        }
        FRAME_SESSION_OK => {
            ensure!(rest.len() == 34, "invalid Flux SessionOk length");
            let status = rest[0];
            let mut server_proof = [0u8; 32];
            server_proof.copy_from_slice(&rest[1..33]);
            ensure!(rest[33] <= 1, "invalid Flux SessionOk udp_enabled");
            let udp_enabled = rest[33] != 0;
            Ok(FluxFrame::SessionOk {
                status,
                server_proof,
                udp_enabled,
            })
        }
        FRAME_PING | FRAME_PONG => {
            ensure!(rest.len() >= 18, "short Flux Ping/Pong");
            let seq = u64::from_be_bytes(rest[..8].try_into().unwrap());
            let ts = u64::from_be_bytes(rest[8..16].try_into().unwrap());
            let pad_len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
            ensure!(
                pad_len <= MAX_FLUX_PING_PADDING,
                "Flux Ping/Pong padding exceeds limit"
            );
            ensure!(rest.len() == 18 + pad_len, "invalid Flux Ping/Pong padding");
            let padding = body.slice(body.len() - pad_len..);
            if kind == FRAME_PING {
                Ok(FluxFrame::Ping {
                    seq,
                    sent_micros: ts,
                    padding,
                })
            } else {
                Ok(FluxFrame::Pong {
                    seq,
                    echo_micros: ts,
                    padding,
                })
            }
        }
        FRAME_STREAM_OPEN => {
            ensure!(rest.len() >= 10, "short Flux StreamOpen");
            let stream_id = u32::from_be_bytes(rest[..4].try_into().unwrap());
            let epoch = u32::from_be_bytes(rest[4..8].try_into().unwrap());
            let (target, tail) = decode_target(&rest[8..])?;
            ensure!(tail.len() >= 2, "short Flux StreamOpen initial length");
            let init_len = usize::from(u16::from_be_bytes([tail[0], tail[1]]));
            ensure!(
                tail.len() == 2 + init_len,
                "invalid Flux StreamOpen payload"
            );
            Ok(FluxFrame::StreamOpen {
                stream_id,
                epoch,
                target,
                initial_payload: body.slice(body.len() - init_len..),
            })
        }
        FRAME_STREAM_DATA => {
            ensure!(rest.len() >= 18, "short Flux StreamData");
            let stream_id = u32::from_be_bytes(rest[..4].try_into().unwrap());
            let epoch = u32::from_be_bytes(rest[4..8].try_into().unwrap());
            let offset = u64::from_be_bytes(rest[8..16].try_into().unwrap());
            let len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
            ensure!(rest.len() == 18 + len, "invalid Flux StreamData length");
            Ok(FluxFrame::StreamData {
                stream_id,
                epoch,
                offset,
                payload: body.slice(body.len() - len..),
            })
        }
        FRAME_STREAM_ACK => {
            ensure!(rest.len() == 12, "invalid Flux StreamAck length");
            Ok(FluxFrame::StreamAck {
                stream_id: u32::from_be_bytes(rest[..4].try_into().unwrap()),
                ack_offset: u64::from_be_bytes(rest[4..12].try_into().unwrap()),
            })
        }
        FRAME_STREAM_MIGRATE => {
            ensure!(rest.len() > 16, "short Flux StreamMigrate");
            let stream_id = u32::from_be_bytes(rest[..4].try_into().unwrap());
            let epoch = u32::from_be_bytes(rest[4..8].try_into().unwrap());
            let resume_offset = u64::from_be_bytes(rest[8..16].try_into().unwrap());
            let (target, tail) = decode_target(&rest[16..])?;
            ensure!(tail.is_empty(), "trailing bytes in Flux StreamMigrate");
            Ok(FluxFrame::StreamMigrate {
                stream_id,
                epoch,
                resume_offset,
                target,
            })
        }
        FRAME_STREAM_FIN => {
            ensure!(rest.len() == 16, "invalid Flux StreamFin length");
            Ok(FluxFrame::StreamFin {
                stream_id: u32::from_be_bytes(rest[..4].try_into().unwrap()),
                epoch: u32::from_be_bytes(rest[4..8].try_into().unwrap()),
                final_offset: u64::from_be_bytes(rest[8..16].try_into().unwrap()),
            })
        }
        FRAME_STREAM_RST => {
            ensure!(rest.len() == 5, "invalid Flux StreamRst length");
            Ok(FluxFrame::StreamRst {
                stream_id: u32::from_be_bytes(rest[..4].try_into().unwrap()),
                code: rest[4],
            })
        }
        FRAME_UDP_DATAGRAM => {
            ensure!(rest.len() >= 12, "short Flux UdpDatagram");
            let assoc_id = u32::from_be_bytes(rest[..4].try_into().unwrap());
            let packet_id = u32::from_be_bytes(rest[4..8].try_into().unwrap());
            let frag_index = rest[8];
            let frag_total = rest[9];
            ensure!(
                frag_total >= 1 && frag_index < frag_total,
                "invalid Flux UDP fragment header"
            );
            let (target, tail) = decode_target(&rest[10..])?;
            ensure!(tail.len() >= 2, "short Flux UdpDatagram length");
            let len = usize::from(u16::from_be_bytes([tail[0], tail[1]]));
            ensure!(tail.len() == 2 + len, "invalid Flux UdpDatagram payload");
            Ok(FluxFrame::UdpDatagram {
                assoc_id,
                packet_id,
                frag_index,
                frag_total,
                target,
                payload: body.slice(body.len() - len..),
            })
        }
        other => bail!("unknown Flux frame type {other:#x}"),
    }
}

pub async fn write_length_prefixed_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &FluxFrame,
) -> Result<()> {
    let mut buf = BytesMut::with_capacity(4 + frame_encoded_hint(frame));
    encode_length_prefixed_frame_into(frame, &mut buf)?;
    writer.write_all(&buf).await.context("write Flux frame")?;
    Ok(())
}

pub async fn read_length_prefixed_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<FluxFrame>> {
    // Count the prefix bytes: only EOF before the FIRST byte is
    // a clean close. read_exact's UnexpectedEof also fires after
    // 1-3 prefix bytes, and treating that truncation as clean
    // EOF misclassified a torn frame as a graceful shutdown.
    let mut len_buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < len_buf.len() {
        match reader.read(&mut len_buf[filled..]).await {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("truncated Flux frame length prefix ({filled}/4 bytes)"),
                ))
                .context("read Flux frame length");
            }
            Ok(read) => filled += read,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err).context("read Flux frame length"),
        }
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    ensure!(
        (1..=MAX_FLUX_FRAME_LEN).contains(&len),
        "invalid Flux frame length {len}"
    );
    // Grow with bytes actually received; a peer declaring the
    // 128 KiB max must not force that allocation up front.
    let mut body = BytesMut::with_capacity(len.min(16 * 1024));
    while body.len() < len {
        let want = (len - body.len()).min(16 * 1024);
        body.reserve(want);
        let spare = body.spare_capacity_mut();
        let mut read_buf = tokio::io::ReadBuf::uninit(&mut spare[..want]);
        reader
            .read_buf(&mut read_buf)
            .await
            .context("read Flux frame body")?;
        let read = read_buf.filled().len();
        ensure!(read > 0, "truncated Flux frame body");
        // SAFETY: read_buf filled `read` bytes of spare capacity.
        unsafe { body.advance_mut(read) };
    }
    Ok(Some(decode_frame_body_bytes(body.freeze())?))
}

#[derive(Debug)]
pub struct SendWindowBuffer {
    acked_offset: u64,
    next_offset: u64,
    buffered_bytes: usize,
    max_bytes: usize,
    chunks: VecDeque<(u64, Bytes)>,
    // audit23 M3: resident mutable tail. Coalescing into an
    // immutable Bytes re-copied the whole tail on every push
    // (1-byte drip: ~134MB memcpy per 16KiB). Appending to a
    // BytesMut is amortized; freeze only when full/acked past.
    tail: Option<(u64, BytesMut)>,
}

impl SendWindowBuffer {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            acked_offset: 0,
            next_offset: 0,
            buffered_bytes: 0,
            max_bytes,
            chunks: VecDeque::new(),
            tail: None,
        }
    }

    pub fn available_window(&self) -> usize {
        self.max_bytes.saturating_sub(self.buffered_bytes)
    }

    pub fn next_offset(&self) -> u64 {
        self.next_offset
    }

    pub fn window_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn acked_offset(&self) -> u64 {
        self.acked_offset
    }

    pub fn chunk_count(&self) -> usize {
        self.chunks.len() + usize::from(self.tail.is_some())
    }

    #[cfg(test)]
    fn tail_capacity(&self) -> usize {
        self.tail.as_ref().map(|(_, t)| t.capacity()).unwrap_or(0)
    }

    fn freeze_tail(&mut self) {
        if let Some((offset, tail)) = self.tail.take()
            && !tail.is_empty()
        {
            self.chunks.push_back((offset, tail.freeze()));
        }
    }

    pub fn has_unacked(&self) -> bool {
        self.buffered_bytes > 0
    }

    pub fn push(&mut self, data: Bytes) -> u64 {
        // Callers cap reads by available_window(); push itself
        // must accept migration replay of already-buffered data.
        // Hard bound in release too: callers cap by
        // available_window(), so exceeding the stream cap is a
        // bug; clamp retained accounting by refusing to grow
        // past the cap is not possible without losing data, so
        // surface it loudly in logs and keep the data (bounded
        // by the caller's chunk size).
        if self.buffered_bytes + data.len() > MAX_STREAM_WINDOW_BYTES {
            tracing::error!(
                buffered = self.buffered_bytes,
                chunk = data.len(),
                "SendWindowBuffer push exceeds hard window cap"
            );
        }
        let offset = self.next_offset;
        if !data.is_empty() {
            self.next_offset += data.len() as u64;
            self.buffered_bytes += data.len();
            // audit22 M4 + audit23 M3: coalesce small contiguous
            // chunks into a resident BytesMut tail (amortized
            // append, no per-push whole-tail copy), freezing at
            // 16KiB. Chunk count stays window/16KiB + large.
            const COALESCE_MAX: usize = 16 * 1024;
            const COALESCE_START_MAX: usize = 4 * 1024;
            let tail_contiguous = matches!(
                &self.tail,
                Some((tail_offset, tail)) if *tail_offset + tail.len() as u64 == offset
            );
            if self.tail.is_some() && !tail_contiguous {
                self.freeze_tail();
            }
            match &mut self.tail {
                // audit24 L28: a large chunk on a resident
                // tail freezes the tail and stores zero-copy
                // instead of extend-copying 4-16KiB.
                Some((_, tail))
                    if data.len() < COALESCE_START_MAX
                        && tail.len() + data.len() <= COALESCE_MAX =>
                {
                    tail.extend_from_slice(&data);
                }
                Some(_) => {
                    self.freeze_tail();
                    if data.len() < COALESCE_START_MAX {
                        let mut tail =
                            BytesMut::with_capacity(data.len().next_power_of_two().clamp(64, 4096));
                        tail.extend_from_slice(&data);
                        self.tail = Some((offset, tail));
                    } else {
                        self.chunks.push_back((offset, data));
                    }
                }
                None => {
                    if data.len() < COALESCE_START_MAX {
                        let mut tail =
                            BytesMut::with_capacity(data.len().next_power_of_two().clamp(64, 4096));
                        tail.extend_from_slice(&data);
                        self.tail = Some((offset, tail));
                    } else {
                        self.chunks.push_back((offset, data));
                    }
                }
            }
        }
        offset
    }

    pub fn ack(&mut self, ack_offset: u64) -> usize {
        if ack_offset <= self.acked_offset {
            return 0;
        }
        let target = ack_offset.min(self.next_offset);
        let mut freed = 0usize;
        while let Some((chunk_offset, chunk)) = self.chunks.front() {
            let end = *chunk_offset + chunk.len() as u64;
            if end <= target {
                freed += chunk.len();
                self.buffered_bytes -= chunk.len();
                self.chunks.pop_front();
            } else if *chunk_offset < target {
                let trim = (target - *chunk_offset) as usize;
                let (_, old) = self.chunks.pop_front().unwrap();
                freed += trim;
                self.buffered_bytes -= trim;
                self.chunks.push_front((target, old.slice(trim..)));
                break;
            } else {
                break;
            }
        }
        if let Some((tail_offset, tail)) = &mut self.tail {
            let end = *tail_offset + tail.len() as u64;
            if end <= target {
                freed += tail.len();
                self.buffered_bytes -= tail.len();
                self.tail = None;
            } else if *tail_offset < target {
                let trim = (target - *tail_offset) as usize;
                let _ = tail.split_to(trim);
                freed += trim;
                self.buffered_bytes -= trim;
                *tail_offset = target;
            }
        }
        self.acked_offset = target;
        // Grow only when this ACK actually drained a substantial
        // share of the window. Growing on any ACK that arrives
        // while the buffer is merely full let a peer inflate the
        // retained window to the cap with 1-byte ACKs.
        if freed >= self.max_bytes / 4 {
            self.max_bytes = self
                .max_bytes
                .saturating_mul(2)
                .min(MAX_STREAM_WINDOW_BYTES);
        }
        freed
    }

    /// Ranges (offset, end) at/after resume_offset without
    /// materializing chunk Bytes (audit25 M4 gap checks).
    /// audit26 L08: cheap gap-nonempty check (early exit).
    pub fn has_unacked_from(&self, resume_offset: u64) -> bool {
        // audit28: chunks are offset-ordered; the back chunk
        // decides. Tail is after chunks.
        self.tail
            .as_ref()
            .is_some_and(|(offset, tail)| offset + tail.len() as u64 > resume_offset)
            || self
                .chunks
                .back()
                .is_some_and(|(offset, chunk)| offset + chunk.len() as u64 > resume_offset)
    }

    pub fn unacked_ranges_from(&self, resume_offset: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for (offset, chunk) in &self.chunks {
            let end = *offset + chunk.len() as u64;
            if end > resume_offset {
                out.push(((*offset).max(resume_offset), end));
            }
        }
        if let Some((offset, tail)) = &self.tail {
            let end = *offset + tail.len() as u64;
            if end > resume_offset {
                out.push(((*offset).max(resume_offset), end));
            }
        }
        out
    }

    pub fn unacked_from(&mut self, resume_offset: u64) -> Vec<(u64, Bytes)> {
        // audit25 M4: only freeze a substantial tail. Freezing a
        // 1-byte drip tail on every Migrate query shattered the
        // coalescing invariant into per-byte chunks; a small
        // tail is copied (bounded by the threshold) instead.
        if self
            .tail
            .as_ref()
            .is_some_and(|(_, tail)| tail.len() >= 4 * 1024)
        {
            self.freeze_tail();
        }
        let mut out = Vec::new();
        for (offset, chunk) in &self.chunks {
            let end = *offset + chunk.len() as u64;
            if end <= resume_offset {
                continue;
            }
            if *offset < resume_offset {
                let skip = (resume_offset - *offset) as usize;
                out.push((resume_offset, chunk.slice(skip..)));
            } else {
                out.push((*offset, chunk.clone()));
            }
        }
        if let Some((offset, tail)) = &self.tail {
            let end = *offset + tail.len() as u64;
            if end > resume_offset {
                if *offset < resume_offset {
                    let skip = (resume_offset - *offset) as usize;
                    out.push((resume_offset, Bytes::copy_from_slice(&tail[skip..])));
                } else {
                    out.push((*offset, Bytes::copy_from_slice(tail)));
                }
            }
        }
        out
    }
}

#[derive(Debug, Default)]
pub struct RecvOffsetAssembler {
    active_epoch: u32,
    next_offset: u64,
    fin_offset: Option<u64>,
}

impl RecvOffsetAssembler {
    pub fn next_offset(&self) -> u64 {
        self.next_offset
    }

    pub fn active_epoch(&self) -> u32 {
        self.active_epoch
    }

    /// Whether `epoch` is inside the accepted window (not
    /// behind the active epoch, not a jump over the cap).
    /// Callers must check this before adopting an epoch for
    /// the reverse direction: adopting a rejected epoch
    /// poisons every later frame in that direction.
    pub fn epoch_acceptable(&self, epoch: u32) -> bool {
        epoch >= self.active_epoch && epoch - self.active_epoch <= MAX_EPOCH_JUMP
    }

    /// Fresh bytes under an epoch jumping past the accepted
    /// window: the peer believes they were delivered while
    /// every later frame at that epoch is also rejected, so
    /// the caller must RST instead of silently blackholing
    /// (audit12 M-13). Behind-epoch and duplicate/empty data
    /// are normal migration retransmits and stay silent.
    pub fn data_rejected(&self, epoch: u32, offset: u64, payload_len: usize) -> bool {
        epoch > self.active_epoch
            && epoch - self.active_epoch > MAX_EPOCH_JUMP
            && payload_len > 0
            && offset
                .checked_add(payload_len as u64)
                // Offset overflow is fresh data that can never
                // be honoured: rejected, not silently dropped
                // (audit13 L-26).
                .is_none_or(|end| end > self.next_offset)
    }

    /// FIN that can never be honoured: epoch jump past the
    /// window, final offset behind bytes already received, or
    /// a second FIN moving the final offset. Caller RSTs;
    /// a merely pending FIN (bytes still in flight) and
    /// same-offset repeats are not rejected.
    pub fn fin_rejected(&self, epoch: u32, final_offset: u64) -> bool {
        (epoch > self.active_epoch && epoch - self.active_epoch > MAX_EPOCH_JUMP)
            || final_offset < self.next_offset
            || self
                .fin_offset
                .is_some_and(|existing| existing != final_offset)
    }

    pub fn accept_migrate(&mut self, epoch: u32) -> bool {
        if !self.epoch_acceptable(epoch) {
            return false;
        }
        self.active_epoch = epoch;
        true
    }

    pub fn accept_data(
        &mut self,
        epoch: u32,
        offset: u64,
        payload: Bytes,
    ) -> Result<Option<Bytes>> {
        if !self.epoch_acceptable(epoch) {
            return Ok(None);
        }
        // Empty/duplicate data must not advance the epoch: a
        // peer could bump it and get legitimate old-epoch data
        // rejected. Epoch advances only on fresh bytes (or an
        // explicit migrate frame).
        if payload.is_empty() {
            return Ok(None);
        }
        let end = offset
            .checked_add(payload.len() as u64)
            .context("Flux stream offset overflow")?;
        if end <= self.next_offset {
            return Ok(None);
        }
        ensure!(
            offset <= self.next_offset,
            "Flux stream gap: expected offset {}, got {offset}",
            self.next_offset
        );
        // Data past a declared FIN contradicts the stream
        // contents; accepting it would resurrect a completed
        // stream (audit9 L-15).
        if let Some(fin_offset) = self.fin_offset {
            ensure!(
                end <= fin_offset,
                "Flux stream data past FIN: end {end} > final offset {fin_offset}"
            );
        }
        let skip = (self.next_offset - offset) as usize;
        let fresh = payload.slice(skip..);
        self.active_epoch = epoch;
        self.next_offset += fresh.len() as u64;
        Ok(Some(fresh))
    }

    pub fn accept_fin(&mut self, epoch: u32, final_offset: u64) -> bool {
        if !self.epoch_acceptable(epoch) {
            return false;
        }
        // A FIN behind bytes already received contradicts the
        // stream contents; do not let it mark the stream complete
        // and truncate data that is already here.
        if final_offset < self.next_offset {
            return false;
        }
        // A second FIN with a different final offset must not
        // move the goalposts (in particular a larger one
        // resurrecting a completed stream); same-offset repeats
        // are idempotent (audit9 L-15).
        if let Some(existing) = self.fin_offset
            && existing != final_offset
        {
            return false;
        }
        // Do not advance epoch until FIN is complete: data
        // still in flight under the old epoch must remain
        // acceptable, otherwise FIN-ahead-of-data truncates it.
        self.fin_offset = Some(final_offset);
        if self.is_complete() {
            self.active_epoch = epoch;
        }
        self.is_complete()
    }

    pub fn is_complete(&self) -> bool {
        self.fin_offset
            .is_some_and(|fin_offset| self.next_offset >= fin_offset)
    }
}

/// Bounded depth of each channel's priority queue (client and
/// server). The queue was unbounded: a peer flooding Ping (each
/// answered with a Pong) or stream data (each answered with a
/// StreamAck) behind a stalled writer pinned frames without
/// limit. 256 small control frames is far above legitimate
/// burst depth; stream data has its own bounded queue.
pub const PRIO_QUEUE_FRAMES: usize = 256;

/// Frames that may be dropped when the priority queue is full:
/// Pong (the peer re-pings; a missing Pong only ages one probe)
/// and StreamAck (cumulative — the next Ack supersedes it).
/// Everything else (StreamOpen/Fin/Rst/Migrate, Ping) is
/// load-bearing: failing to enqueue it must surface to the
/// caller so it can migrate/fail the stream instead of
/// silently blackholing it.
pub fn prio_frame_droppable(frame: &FluxFrame) -> bool {
    matches!(frame, FluxFrame::Pong { .. } | FluxFrame::StreamAck { .. })
}

/// Enqueue on a bounded priority queue. Returns false only
/// when a non-droppable frame could not be queued (full or
/// closed); a droppable frame that finds the queue full is
/// dropped and reported as handled, so callers do not mistake
/// congestion for a dead channel and migrate.
pub fn try_send_prio(tx: &tokio::sync::mpsc::Sender<FluxFrame>, frame: FluxFrame) -> bool {
    let droppable = prio_frame_droppable(&frame);
    match tx.try_send(frame) {
        Ok(()) => true,
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => droppable,
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => false,
    }
}

pub fn push_coalesced_frame(batch: &mut Vec<FluxFrame>, frame: FluxFrame) {
    if let FluxFrame::StreamAck {
        stream_id,
        ack_offset,
    } = &frame
    {
        for item in batch.iter_mut() {
            if let FluxFrame::StreamAck {
                stream_id: prev_id,
                ack_offset: prev_ack,
            } = item
                && *prev_id == *stream_id
            {
                *prev_ack = (*prev_ack).max(*ack_offset);
                return;
            }
        }
    }
    batch.push(frame);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_padding_decode_is_capped() {
        let frame = FluxFrame::Ping {
            seq: 1,
            sent_micros: 2,
            padding: Bytes::from(vec![0u8; MAX_FLUX_PING_PADDING + 1]),
        };
        // Encode rejects it; hand-build the wire form to prove
        // decode rejects it too (a peer is not bound by our encoder).
        assert!(encode_frame_body(&frame).is_err());
        let mut body = vec![FRAME_PING];
        body.extend_from_slice(&1u64.to_be_bytes());
        body.extend_from_slice(&2u64.to_be_bytes());
        body.extend_from_slice(&((MAX_FLUX_PING_PADDING + 1) as u16).to_be_bytes());
        body.resize(body.len() + MAX_FLUX_PING_PADDING + 1, 0);
        assert!(decode_frame_body(&body).is_err());
    }

    #[test]
    fn encode_error_does_not_pollute_reused_buffer() {
        let frame = FluxFrame::Ping {
            seq: 1,
            sent_micros: 2,
            padding: Bytes::from(vec![0u8; MAX_FLUX_PING_PADDING + 1]),
        };
        let mut buf = BytesMut::from(&b"prefix"[..]);
        assert!(encode_length_prefixed_frame_into(&frame, &mut buf).is_err());
        assert_eq!(&buf[..], b"prefix");
        assert!(encode_frame_body_into(&frame, &mut buf).is_err());
        assert_eq!(&buf[..], b"prefix");
    }

    #[test]
    fn send_window_grows_only_on_substantial_ack() {
        let mut window = SendWindowBuffer::new(1024);
        window.push(Bytes::from(vec![0u8; 1024]));
        // 1-byte ACKs must not inflate the retained window.
        for ack in 1..=16u64 {
            window.ack(ack);
        }
        assert_eq!(window.max_bytes, 1024);
        window.ack(1024);
        assert_eq!(window.max_bytes, 2048);
    }

    #[test]
    fn send_window_coalesces_one_byte_drip() {
        // audit22 M4: 100k 1-byte pushes must not make 100k chunks.
        let mut window = SendWindowBuffer::new(1024 * 1024);
        for _ in 0..100_000 {
            window.push(Bytes::from_static(b"x"));
        }
        assert!(
            window.chunk_count() <= 100_000 / (16 * 1024) + 2,
            "{}",
            window.chunk_count()
        );
        assert_eq!(window.next_offset(), 100_000);
        let gap = window.unacked_from(0);
        assert_eq!(gap.iter().map(|(_, c)| c.len()).sum::<usize>(), 100_000);
        window.ack(50_000);
        assert_eq!(window.unacked_from(50_000)[0].0, 50_000);
        // audit23 M3: tail capacity is resident/amortized, not
        // reallocated exact-size per push.
        let mut drip = SendWindowBuffer::new(1024 * 1024);
        for _ in 0..1000 {
            drip.push(Bytes::from_static(b"x"));
        }
        assert!(drip.tail_capacity() >= 1000);
        assert_eq!(drip.chunk_count(), 1);
        // audit25 M4: drip + unacked_from alternating (Migrate
        // spam) must keep chunk count bounded.
        let mut spam = SendWindowBuffer::new(1024 * 1024);
        for _ in 0..10_000 {
            spam.push(Bytes::from_static(b"x"));
            let gap = spam.unacked_from(0);
            assert_eq!(
                gap.iter().map(|(_, c)| c.len()).sum::<usize>(),
                spam.next_offset() as usize
            );
        }
        assert!(spam.chunk_count() <= 4, "{}", spam.chunk_count());
    }

    #[test]
    fn fin_behind_received_data_is_not_complete() {
        let mut recv = RecvOffsetAssembler::default();
        assert!(recv.accept_migrate(1));
        recv.accept_data(1, 0, Bytes::from_static(b"hello"))
            .expect("data");
        assert!(!recv.accept_fin(1, 3));
        assert!(!recv.is_complete());
        assert!(recv.accept_fin(1, 5));
        assert!(recv.is_complete());
        // Absurd epoch jumps are refused.
        assert!(!recv.accept_migrate(1 + MAX_EPOCH_JUMP + 1));
        assert!(!recv.accept_fin(1 + MAX_EPOCH_JUMP + 1, 5));
        // audit12 M-13 classification: fresh jump-ahead data and
        // contradictory FIN are RST-worthy; duplicates are not.
        assert!(recv.data_rejected(1 + MAX_EPOCH_JUMP + 1, 5, 4));
        assert!(!recv.data_rejected(1 + MAX_EPOCH_JUMP + 1, 0, 5));
        assert!(!recv.data_rejected(0, 5, 4));
        assert!(recv.fin_rejected(1 + MAX_EPOCH_JUMP + 1, 5));
        assert!(recv.fin_rejected(1, 3));
        assert!(!recv.fin_rejected(1, 5));
    }
}
