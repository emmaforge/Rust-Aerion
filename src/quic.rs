use anyhow::{Context, Result, bail};
use bytes::Bytes;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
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

/// Pre-decode budget for one HTTP/3 request stream, in bytes.
///
/// The `h3` crate buffers a whole HEADERS frame payload in its
/// `BufList` before QPACK decoding, and `max_field_section_size`
/// is only checked *during* that decode — so a peer could stream
/// an unbounded HEADERS (or unknown/grease) frame and grow server
/// memory far past the QUIC flow-control windows, because every
/// chunk `h3` consumes earns fresh stream credit. This wrapper
/// sits on the bidi receive side below `h3` and enforces the
/// bound before bytes are handed up:
///
/// - cumulative bytes delivered before the first HEADERS frame
///   completes (unknown frames before it included) must fit the
///   budget; a HEADERS/unknown frame *declaring* a payload over
///   the budget is refused as soon as its frame header is parsed,
///   before any of that payload is delivered;
/// - once the first HEADERS frame is fully delivered — exactly
///   when `resolve_request` can complete — the budget releases:
///   DATA payload (the tunnel/body) flows unbounded by this
///   wrapper, still bounded by QUIC windows and app logic;
/// - later HEADERS (trailers) and unknown frames keep the
///   per-frame declared-length bound, since `h3` buffers those
///   whole before decoding too;
/// - over budget: `STOP_SENDING` (H3_FRAME_ERROR) plus a stream
///   error to `h3`, so only this stream dies.
///
/// A chunk that carries the end of HEADERS plus pipelined DATA is
/// delivered whole (it is one already-allocated QUIC chunk,
/// bounded by the stream/connection receive windows); the budget
/// bounds what `h3` can accumulate across chunks pre-decode.
pub(crate) const H3_HEADERS_BUDGET_BYTES: usize = 1024 * 1024;
pub(crate) const H3_FRAME_ERROR: u64 = 0x0106;
pub(crate) const H3_STREAM_CREATION_ERROR: u64 = 0x0103;
const QPACK_ENCODER_STREAM_ERROR: u64 = 0x0201;
const QPACK_DECODER_STREAM_ERROR: u64 = 0x0202;
const H3_FRAME_DATA: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_WEBTRANSPORT_BI: u64 = 0x41;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum H3FrameKind {
    Data,
    Headers,
    Other,
}

#[derive(Clone, Copy, Debug)]
enum H3FrameState {
    Header { buf: [u8; 16], len: usize },
    Payload { remaining: u64, kind: H3FrameKind },
}

/// Pure budget state machine over the delivered byte stream;
/// unit-tested without QUIC.
#[derive(Clone, Debug)]
pub(crate) struct H3RecvBudget {
    pre_headers_delivered: usize,
    headers_resolved: bool,
    frame: H3FrameState,
}

impl Default for H3RecvBudget {
    fn default() -> Self {
        Self {
            pre_headers_delivered: 0,
            headers_resolved: false,
            frame: H3FrameState::Header {
                buf: [0; 16],
                len: 0,
            },
        }
    }
}

fn decode_h3_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &buf[1..len] {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, len))
}

impl H3RecvBudget {
    /// Account one chunk about to be delivered to `h3`.
    /// `Err(())` means over budget: the caller must not deliver
    /// the chunk and must stop the stream.
    pub(crate) fn process(&mut self, chunk: &[u8]) -> Result<(), ()> {
        // Simulate on a clone so a refused chunk leaves the
        // state untouched (the stream is stopped anyway, but
        // tests and repeated polls stay consistent).
        let mut sim = self.clone();
        let mut offset = 0;
        while offset < chunk.len() {
            if sim.headers_resolved {
                sim.advance(&chunk[offset..])?;
                offset = chunk.len();
            } else {
                let allowance = H3_HEADERS_BUDGET_BYTES
                    .checked_sub(sim.pre_headers_delivered)
                    .ok_or(())?;
                if allowance == 0 {
                    return Err(());
                }
                let take = allowance.min(chunk.len() - offset);
                sim.advance(&chunk[offset..offset + take])?;
                offset += take;
                // Headers still incomplete and chunk remains:
                // delivering more would cross the budget. (If
                // headers completed inside `take`, the loop
                // continues on the released path.)
                if !sim.headers_resolved && offset < chunk.len() {
                    return Err(());
                }
            }
        }
        *self = sim;
        Ok(())
    }

    fn advance(&mut self, mut bytes: &[u8]) -> Result<(), ()> {
        while !bytes.is_empty() {
            match self.frame {
                H3FrameState::Header { mut buf, mut len } => {
                    // Frame headers are at most two varints
                    // (16 bytes); consume byte by byte so chunk
                    // boundaries inside a varint are handled.
                    buf[len] = bytes[0];
                    len += 1;
                    bytes = &bytes[1..];
                    if !self.headers_resolved {
                        self.pre_headers_delivered += 1;
                    }
                    let Some((frame_type, type_len)) = decode_h3_varint(&buf[..len]) else {
                        self.frame = H3FrameState::Header { buf, len };
                        continue;
                    };
                    if frame_type == H3_FRAME_WEBTRANSPORT_BI {
                        // No length field; `h3` rejects this as a
                        // request stream. Release and let it own
                        // the rejection instead of desyncing.
                        self.headers_resolved = true;
                        self.frame = H3FrameState::Payload {
                            remaining: u64::MAX,
                            kind: H3FrameKind::Data,
                        };
                        continue;
                    }
                    let Some((payload_len, _)) = decode_h3_varint(&buf[type_len..len]) else {
                        self.frame = H3FrameState::Header { buf, len };
                        continue;
                    };
                    let kind = match frame_type {
                        H3_FRAME_DATA => H3FrameKind::Data,
                        H3_FRAME_HEADERS => H3FrameKind::Headers,
                        _ => H3FrameKind::Other,
                    };
                    if kind != H3FrameKind::Data && payload_len > H3_HEADERS_BUDGET_BYTES as u64 {
                        return Err(());
                    }
                    if kind == H3FrameKind::Data && !self.headers_resolved {
                        // DATA before HEADERS: `resolve_request`
                        // rejects the stream; release so this
                        // wrapper does not mask that error path.
                        self.headers_resolved = true;
                    }
                    if payload_len == 0 {
                        if kind == H3FrameKind::Headers {
                            self.headers_resolved = true;
                        }
                        self.frame = H3FrameState::Header {
                            buf: [0; 16],
                            len: 0,
                        };
                    } else {
                        self.frame = H3FrameState::Payload {
                            remaining: payload_len,
                            kind,
                        };
                    }
                }
                H3FrameState::Payload { remaining, kind } => {
                    let take = (remaining.min(bytes.len() as u64)) as usize;
                    if !self.headers_resolved {
                        self.pre_headers_delivered += take;
                    }
                    bytes = &bytes[take..];
                    let remaining = remaining - take as u64;
                    if remaining == 0 {
                        if kind == H3FrameKind::Headers {
                            self.headers_resolved = true;
                        }
                        self.frame = H3FrameState::Header {
                            buf: [0; 16],
                            len: 0,
                        };
                    } else {
                        self.frame = H3FrameState::Payload { remaining, kind };
                    }
                }
            }
        }
        Ok(())
    }
}

/// Lifetime budget for one peer unidirectional stream, in bytes
/// (stream-type varint and every following byte included).
///
/// The `h3` crate buffers a whole control-stream frame payload
/// in its `BufList` before decoding or skipping it: an unknown
/// or SETTINGS frame declaring a huge length makes it keep
/// consuming chunks (each earning fresh QUIC stream credit)
/// until the declared payload arrives, so one control stream
/// could grow server memory without bound despite the flow
/// control windows. QPACK encoder/decoder and unknown/grease
/// uni streams have the same shape in weaker form (buffered
/// first chunk, then never drained by `h3`, so credit is the
/// only bound). This budget sits below `h3` on every accepted
/// uni stream:
///
/// - control (and push) streams are frame-aware: a frame
///   *declaring* a payload over
///   [`H3_CONTROL_FRAME_BUDGET_BYTES`] is refused as soon as
///   its frame header is parsed, before any of that payload is
///   delivered. Legit control frames are tiny (SETTINGS once,
///   then occasional GOAWAY/CANCEL_PUSH/MAX_PUSH_ID/grease,
///   all far under 64 KiB);
/// - every uni stream kind — control, push, QPACK encoder,
///   QPACK decoder, unknown/grease — also has a cumulative
///   lifetime cap, so a flood of individually-legal small
///   frames/instructions is bounded too. 1 MiB is far above
///   legit use: no QPACK dynamic-table capacity is advertised
///   (capacity 0), so encoder instructions and decoder acks
///   are near-zero, and control traffic is a handful of small
///   frames per connection. Revisit the encoder/decoder cap
///   if a dynamic table is ever enabled;
/// - over budget: `STOP_SENDING` with the kind's error code
///   (H3_FRAME_ERROR / QPACK_*_STREAM_ERROR /
///   H3_STREAM_CREATION_ERROR) plus a stream error to `h3`, so
///   only this stream dies. For the control stream `h3` then
///   surfaces its usual closed-critical-stream connection
///   error, which is the correct fate for a peer flooding it.
pub(crate) const H3_UNI_STREAM_BUDGET_BYTES: usize = 1024 * 1024;
pub(crate) const H3_CONTROL_FRAME_BUDGET_BYTES: usize = 64 * 1024;

const H3_UNI_CONTROL: u64 = 0x00;
const H3_UNI_PUSH: u64 = 0x01;
const H3_UNI_ENCODER: u64 = 0x02;
const H3_UNI_DECODER: u64 = 0x03;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum H3UniKind {
    Unresolved,
    Control,
    Push,
    Encoder,
    Decoder,
    Other,
}

#[derive(Clone, Copy, Debug)]
enum H3UniState {
    /// Stream-type varint (at most 8 bytes).
    StreamType {
        buf: [u8; 8],
        len: usize,
    },
    /// Push ID varint after the push stream type.
    PushId {
        buf: [u8; 8],
        len: usize,
    },
    /// Control/push frame header: two varints, at most 16 bytes.
    FrameHeader {
        buf: [u8; 16],
        len: usize,
    },
    FramePayload {
        remaining: u64,
    },
    /// Encoder/decoder/unknown payload: no framing, cumulative
    /// cap only.
    Raw,
}

/// Pure uni-stream budget state machine over the delivered byte
/// stream; unit-tested without QUIC.
#[derive(Clone, Debug)]
pub(crate) struct H3UniRecvBudget {
    delivered: usize,
    kind: H3UniKind,
    state: H3UniState,
}

impl Default for H3UniRecvBudget {
    fn default() -> Self {
        Self {
            delivered: 0,
            kind: H3UniKind::Unresolved,
            state: H3UniState::StreamType {
                buf: [0; 8],
                len: 0,
            },
        }
    }
}

impl H3UniRecvBudget {
    /// Account one chunk about to be delivered to `h3`.
    /// `Err(code)` means over budget: the caller must not
    /// deliver the chunk and must `STOP_SENDING(code)`.
    pub(crate) fn process(&mut self, chunk: &[u8]) -> Result<(), u64> {
        // Simulate on a clone so a refused chunk leaves the
        // state untouched (the stream is stopped anyway, but
        // tests and repeated polls stay consistent).
        let mut sim = self.clone();
        sim.advance(chunk)?;
        *self = sim;
        Ok(())
    }

    fn error_code(&self) -> u64 {
        match self.kind {
            H3UniKind::Encoder => QPACK_ENCODER_STREAM_ERROR,
            H3UniKind::Decoder => QPACK_DECODER_STREAM_ERROR,
            H3UniKind::Other => H3_STREAM_CREATION_ERROR,
            H3UniKind::Unresolved | H3UniKind::Control | H3UniKind::Push => H3_FRAME_ERROR,
        }
    }

    fn account(&mut self, count: usize) -> Result<(), u64> {
        self.delivered = self
            .delivered
            .checked_add(count)
            .filter(|total| *total <= H3_UNI_STREAM_BUDGET_BYTES)
            .ok_or_else(|| self.error_code())?;
        Ok(())
    }

    fn advance(&mut self, mut bytes: &[u8]) -> Result<(), u64> {
        while !bytes.is_empty() {
            match self.state {
                H3UniState::StreamType { mut buf, mut len }
                | H3UniState::PushId { mut buf, mut len } => {
                    let is_push_id = matches!(self.state, H3UniState::PushId { .. });
                    buf[len] = bytes[0];
                    len += 1;
                    bytes = &bytes[1..];
                    self.account(1)?;
                    let Some((value, _)) = decode_h3_varint(&buf[..len]) else {
                        self.state = if is_push_id {
                            H3UniState::PushId { buf, len }
                        } else {
                            H3UniState::StreamType { buf, len }
                        };
                        continue;
                    };
                    if is_push_id {
                        self.state = H3UniState::FrameHeader {
                            buf: [0; 16],
                            len: 0,
                        };
                        continue;
                    }
                    self.kind = match value {
                        H3_UNI_CONTROL => H3UniKind::Control,
                        H3_UNI_PUSH => H3UniKind::Push,
                        H3_UNI_ENCODER => H3UniKind::Encoder,
                        H3_UNI_DECODER => H3UniKind::Decoder,
                        _ => H3UniKind::Other,
                    };
                    self.state = match self.kind {
                        H3UniKind::Control => H3UniState::FrameHeader {
                            buf: [0; 16],
                            len: 0,
                        },
                        H3UniKind::Push => H3UniState::PushId {
                            buf: [0; 8],
                            len: 0,
                        },
                        _ => H3UniState::Raw,
                    };
                }
                H3UniState::FrameHeader { mut buf, mut len } => {
                    // Frame headers are at most two varints
                    // (16 bytes); consume byte by byte so chunk
                    // boundaries inside a varint are handled.
                    buf[len] = bytes[0];
                    len += 1;
                    bytes = &bytes[1..];
                    self.account(1)?;
                    let Some((_, type_len)) = decode_h3_varint(&buf[..len]) else {
                        self.state = H3UniState::FrameHeader { buf, len };
                        continue;
                    };
                    let Some((payload_len, _)) = decode_h3_varint(&buf[type_len..len]) else {
                        self.state = H3UniState::FrameHeader { buf, len };
                        continue;
                    };
                    // Refuse at declaration time: per-frame cap,
                    // and a payload that would cross the
                    // cumulative cap even if individually legal.
                    if payload_len > H3_CONTROL_FRAME_BUDGET_BYTES as u64
                        || self.delivered as u64 + payload_len > H3_UNI_STREAM_BUDGET_BYTES as u64
                    {
                        return Err(self.error_code());
                    }
                    self.state = if payload_len == 0 {
                        H3UniState::FrameHeader {
                            buf: [0; 16],
                            len: 0,
                        }
                    } else {
                        H3UniState::FramePayload {
                            remaining: payload_len,
                        }
                    };
                }
                H3UniState::FramePayload { remaining } => {
                    let take = (remaining.min(bytes.len() as u64)) as usize;
                    self.account(take)?;
                    bytes = &bytes[take..];
                    let remaining = remaining - take as u64;
                    self.state = if remaining == 0 {
                        H3UniState::FrameHeader {
                            buf: [0; 16],
                            len: 0,
                        }
                    } else {
                        H3UniState::FramePayload { remaining }
                    };
                }
                H3UniState::Raw => {
                    self.account(bytes.len())?;
                    bytes = &[];
                }
            }
        }
        Ok(())
    }
}

/// Uni receive stream with the [`H3UniRecvBudget`].
pub(crate) struct BudgetedUniRecvStream {
    inner: h3_quinn::RecvStream,
    budget: H3UniRecvBudget,
    stopped: Option<u64>,
}

impl BudgetedUniRecvStream {
    pub(crate) fn new(inner: h3_quinn::RecvStream) -> Self {
        Self::with_budget(inner, H3UniRecvBudget::default())
    }

    /// Wrap with a budget that has already accounted a peeked
    /// prefix (Hy2 duplicate-stream filtering): the prefix
    /// bytes count against the same caps as everything after.
    pub(crate) fn with_budget(inner: h3_quinn::RecvStream, budget: H3UniRecvBudget) -> Self {
        Self {
            inner,
            budget,
            stopped: None,
        }
    }
}

impl h3::quic::RecvStream for BudgetedUniRecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Option<Self::Buf>, h3::quic::StreamErrorIncoming>> {
        if let Some(error_code) = self.stopped {
            return Poll::Ready(Err(h3::quic::StreamErrorIncoming::StreamTerminated {
                error_code,
            }));
        }
        match self.inner.poll_data(cx) {
            Poll::Ready(Ok(Some(chunk))) => {
                if let Err(error_code) = self.budget.process(&chunk) {
                    self.stopped = Some(error_code);
                    self.inner.stop_sending(error_code);
                    tracing::debug!(
                        error_code,
                        "HTTP/3 uni stream exceeded receive budget; stopping stream"
                    );
                    return Poll::Ready(Err(h3::quic::StreamErrorIncoming::StreamTerminated {
                        error_code,
                    }));
                }
                Poll::Ready(Ok(Some(chunk)))
            }
            other => other,
        }
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.inner.stop_sending(error_code);
    }

    fn recv_id(&self) -> h3::quic::StreamId {
        self.inner.recv_id()
    }
}

/// Bidi receive half with the pre-decode HEADERS budget.
pub(crate) struct BudgetedRecvStream {
    inner: h3_quinn::RecvStream,
    budget: H3RecvBudget,
    stopped: bool,
}

impl h3::quic::RecvStream for BudgetedRecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Option<Self::Buf>, h3::quic::StreamErrorIncoming>> {
        if self.stopped {
            return Poll::Ready(Err(h3::quic::StreamErrorIncoming::StreamTerminated {
                error_code: H3_FRAME_ERROR,
            }));
        }
        match self.inner.poll_data(cx) {
            Poll::Ready(Ok(Some(chunk))) => {
                if self.budget.process(&chunk).is_err() {
                    self.stopped = true;
                    self.inner.stop_sending(H3_FRAME_ERROR);
                    tracing::debug!(
                        "HTTP/3 request stream exceeded pre-decode HEADERS budget; stopping stream"
                    );
                    return Poll::Ready(Err(h3::quic::StreamErrorIncoming::StreamTerminated {
                        error_code: H3_FRAME_ERROR,
                    }));
                }
                Poll::Ready(Ok(Some(chunk)))
            }
            other => other,
        }
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.inner.stop_sending(error_code);
    }

    fn recv_id(&self) -> h3::quic::StreamId {
        self.inner.recv_id()
    }
}

/// Bidi stream whose receive half carries [`H3RecvBudget`];
/// the send half is the plain h3-quinn stream.
pub(crate) struct BudgetedBidiStream {
    send: h3_quinn::SendStream<Bytes>,
    recv: BudgetedRecvStream,
}

impl BudgetedBidiStream {
    pub(crate) fn new(inner: h3_quinn::BidiStream<Bytes>) -> Self {
        let (send, recv) = h3::quic::BidiStream::split(inner);
        Self {
            send,
            recv: BudgetedRecvStream {
                inner: recv,
                budget: H3RecvBudget::default(),
                stopped: false,
            },
        }
    }
}

impl h3::quic::BidiStream<Bytes> for BudgetedBidiStream {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type RecvStream = BudgetedRecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}

impl h3::quic::RecvStream for BudgetedBidiStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Option<Self::Buf>, h3::quic::StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> h3::quic::StreamId {
        self.recv.recv_id()
    }
}

impl h3::quic::SendStream<Bytes> for BudgetedBidiStream {
    fn poll_ready(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), h3::quic::StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<h3::quic::WriteBuf<Bytes>>>(
        &mut self,
        data: T,
    ) -> Result<(), h3::quic::StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<(), h3::quic::StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_id(&self) -> h3::quic::StreamId {
        self.send.send_id()
    }
}

/// h3-quinn connection whose accepted/opened bidi streams carry
/// the pre-decode HEADERS budget and whose accepted uni streams
/// carry the [`H3UniRecvBudget`] (control/QPACK/unknown; Hy2
/// additionally filters duplicates itself, over the same
/// budget).
pub(crate) struct BudgetedH3Connection {
    inner: h3_quinn::Connection,
}

impl BudgetedH3Connection {
    pub(crate) fn new(connection: quinn::Connection) -> Self {
        Self {
            inner: h3_quinn::Connection::new(connection),
        }
    }
}

pub(crate) struct BudgetedOpenStreams {
    inner: h3_quinn::OpenStreams,
}

impl BudgetedOpenStreams {
    pub(crate) fn new(inner: h3_quinn::OpenStreams) -> Self {
        Self { inner }
    }
}

impl h3::quic::OpenStreams<Bytes> for BudgetedOpenStreams {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type BidiStream = BudgetedBidiStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Self::BidiStream, h3::quic::StreamErrorIncoming>> {
        match <h3_quinn::OpenStreams as h3::quic::OpenStreams<Bytes>>::poll_open_bidi(
            &mut self.inner,
            cx,
        ) {
            Poll::Ready(Ok(stream)) => Poll::Ready(Ok(BudgetedBidiStream::new(stream))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_open_send(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Self::SendStream, h3::quic::StreamErrorIncoming>> {
        <h3_quinn::OpenStreams as h3::quic::OpenStreams<Bytes>>::poll_open_send(&mut self.inner, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        <h3_quinn::OpenStreams as h3::quic::OpenStreams<Bytes>>::close(
            &mut self.inner,
            code,
            reason,
        );
    }
}

impl h3::quic::OpenStreams<Bytes> for BudgetedH3Connection {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type BidiStream = BudgetedBidiStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Self::BidiStream, h3::quic::StreamErrorIncoming>> {
        match <h3_quinn::Connection as h3::quic::OpenStreams<Bytes>>::poll_open_bidi(
            &mut self.inner,
            cx,
        ) {
            Poll::Ready(Ok(stream)) => Poll::Ready(Ok(BudgetedBidiStream::new(stream))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_open_send(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Self::SendStream, h3::quic::StreamErrorIncoming>> {
        <h3_quinn::Connection as h3::quic::OpenStreams<Bytes>>::poll_open_send(&mut self.inner, cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        <h3_quinn::Connection as h3::quic::OpenStreams<Bytes>>::close(
            &mut self.inner,
            code,
            reason,
        );
    }
}

impl h3::quic::Connection<Bytes> for BudgetedH3Connection {
    type RecvStream = BudgetedUniRecvStream;
    type OpenStreams = BudgetedOpenStreams;

    fn poll_accept_bidi(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Self::BidiStream, h3::quic::ConnectionErrorIncoming>> {
        match <h3_quinn::Connection as h3::quic::Connection<Bytes>>::poll_accept_bidi(
            &mut self.inner,
            cx,
        ) {
            Poll::Ready(Ok(stream)) => Poll::Ready(Ok(BudgetedBidiStream::new(stream))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_accept_recv(
        &mut self,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Result<Self::RecvStream, h3::quic::ConnectionErrorIncoming>> {
        match <h3_quinn::Connection as h3::quic::Connection<Bytes>>::poll_accept_recv(
            &mut self.inner,
            cx,
        ) {
            Poll::Ready(Ok(stream)) => Poll::Ready(Ok(BudgetedUniRecvStream::new(stream))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn opener(&self) -> Self::OpenStreams {
        BudgetedOpenStreams::new(
            <h3_quinn::Connection as h3::quic::Connection<Bytes>>::opener(&self.inner),
        )
    }
}

#[cfg(test)]
mod tests;
