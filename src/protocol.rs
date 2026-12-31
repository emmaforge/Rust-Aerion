use crate::padding::{PADDING_CHECKPOINT, PaddingScheme};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha224, Sha256};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Log a peer-supplied AnyTLS ALERT payload truncated and
/// rate-limited (audit14 L-03): payloads can be 64KiB and an
/// authenticated client could otherwise flood logs 1:1 (plus
/// log injection via raw newlines). At most one line per
/// second per side, suppressed count reported on the next.
pub fn log_alert_limited(side: &'static str, payload: &[u8]) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CLIENT_LAST: AtomicU64 = AtomicU64::new(0);
    static CLIENT_SUPPRESSED: AtomicU64 = AtomicU64::new(0);
    static SERVER_LAST: AtomicU64 = AtomicU64::new(0);
    static SERVER_SUPPRESSED: AtomicU64 = AtomicU64::new(0);
    let (last, suppressed) = if side == "client" {
        (&CLIENT_LAST, &CLIENT_SUPPRESSED)
    } else {
        (&SERVER_LAST, &SERVER_SUPPRESSED)
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let prev = last.load(Ordering::Relaxed);
    if now.saturating_sub(prev) < 1
        || last
            .compare_exchange(prev, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        suppressed.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let dropped = suppressed.swap(0, Ordering::Relaxed);
    let text = String::from_utf8_lossy(&payload[..payload.len().min(256)]);
    if dropped > 0 {
        tracing::warn!(
            "AnyTLS {side} alert ({} bytes, {dropped} suppressed): {text:?}",
            payload.len()
        );
    } else {
        tracing::warn!("AnyTLS {side} alert ({} bytes): {text:?}", payload.len());
    }
}
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;
pub const MAX_FRAME_PAYLOAD_LEN: usize = u16::MAX as usize;

const FRAME_HEADER_LEN: usize = 7;
/// audit27: per-writer cumulative WASTE budget across all
/// scheme swaps/resets (one scheme caps at 256 KiB; real
/// schemes total a few KiB).
const MAX_PADDING_WASTE_TOTAL: usize = 1024 * 1024;
const VECTORED_FRAME_MIN_PAYLOAD: usize = 32 * 1024;
const CLIENT_NAME: &str = concat!("aerion/", env!("CARGO_PKG_VERSION"));

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum ProxyTarget {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl ProxyTarget {
    /// IP literal hosts become `Ip`, anything else stays an
    /// unresolved `Domain` (resolution happens at the exit).
    pub fn from_host_port(host: &str, port: u16) -> Self {
        let host = host.trim().trim_matches(['[', ']']);
        match host.parse::<IpAddr>() {
            Ok(ip) => ProxyTarget::Ip(SocketAddr::new(canonical_ip(ip), port)),
            Err(_) => ProxyTarget::Domain(host.to_string(), port),
        }
    }

    pub fn canonicalized(self) -> Self {
        match self {
            ProxyTarget::Ip(addr) => {
                ProxyTarget::Ip(SocketAddr::new(canonical_ip(addr.ip()), addr.port()))
            }
            domain => domain,
        }
    }

    /// Validate a domain target against the egress policy
    /// (see `validate_domain_target`). IP targets always pass.
    /// Enforced at every egress boundary (direct dial, routed
    /// dial/UDP decision, SOCKS encoding, UDP resolution), so a
    /// malformed name from any wire protocol is refused before
    /// it can reach a resolver, an authority-formatted request,
    /// or a log line.
    pub fn validate(&self) -> Result<()> {
        ensure!(self.port() != 0, "target port must not be 0");
        self.validate_host()
    }

    /// Host-only validation for placeholder targets that
    /// legitimately carry port 0 (SOCKS UDP-associate bind
    /// request, UOT magic target).
    pub fn validate_host(&self) -> Result<()> {
        match self {
            ProxyTarget::Ip(_) => Ok(()),
            ProxyTarget::Domain(host, _) => validate_domain_target(host),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            ProxyTarget::Ip(addr) => addr.port(),
            ProxyTarget::Domain(_, port) => *port,
        }
    }
}

/// Shadowrocket sends IPv4 targets as `::ffff:0:a.b.c.d`
/// (extra zero group); canonicalize mapped forms to IPv4 so
/// routing/private checks and dialing see the real address.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    if let IpAddr::V6(v6) = ip {
        let s = v6.segments();
        // ::ffff:a.b.c.d => [0,0,0,0,0,ffff,hi,lo]
        // ::ffff:0:a.b.c.d => [0,0,0,0,ffff,0,hi,lo] (Shadowrocket)
        // ::a.b.c.d (deprecated IPv4-compatible) => [0,0,0,0,0,0,hi,lo],
        // excluding :: and ::1 which keep their v6 identity.
        if (s[..5] == [0, 0, 0, 0, 0] && s[5] == 0xffff)
            || (s[..4] == [0, 0, 0, 0] && s[4] == 0xffff && s[5] == 0)
            || (s[..6] == [0, 0, 0, 0, 0, 0] && (s[6] != 0 || s[7] > 1))
        {
            return IpAddr::V4(Ipv4Addr::new(
                (s[6] >> 8) as u8,
                s[6] as u8,
                (s[7] >> 8) as u8,
                s[7] as u8,
            ));
        }
    }
    ip
}

/// SOCKS UDP associate peer check, unified for every protocol:
/// the sender IP must equal the control connection's peer IP,
/// compared after canonicalisation (v4-mapped and Shadowrocket
/// forms of the same address match). Fail-closed: when the
/// control peer address is unavailable (`None`), no sender is
/// allowed — the old `is_some_and(|ip| ip != peer)` shape
/// skipped the check entirely in that case. Port migration
/// policy (first-sender lock vs same-IP port move) stays
/// per-protocol pending R13; this only gates the IP.
pub fn udp_peer_allowed(control_ip: Option<IpAddr>, peer_ip: IpAddr) -> bool {
    control_ip.is_some_and(|ip| canonical_ip(ip) == canonical_ip(peer_ip))
}

/// Bind address for a SOCKS UDP associate socket derived from
/// the control connection's local address: an unspecified
/// local address (listener on 0.0.0.0 / ::) must not expose the
/// association on every interface, so it becomes loopback of
/// the same family (`::` -> `::1`, not just the v4 case).
/// A specific local address is kept so a LAN-facing control
/// peer can reach the association.
pub fn associate_bind_ip(local_ip: IpAddr) -> IpAddr {
    match local_ip {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    }
}

/// Domain-target policy for proxy destinations.
///
/// Allowed: dot-separated labels of Unicode alphanumerics,
/// `-` and `_` (underscore is explicitly permitted: SRV-style
/// names such as `_dmarc.example.com` and the mux
/// `_BrutalBwExchange` pseudo-host are legitimate targets),
/// one optional trailing dot, total length <= 253, labels
/// 1..=63 bytes, no leading/trailing hyphen per label.
///
/// Rejected: empty names, whitespace/control characters
/// (including CR/LF — log and header injection), and every
/// authority/URL metacharacter (`@ ? # / \\ : [ ] %` and
/// friends) that could make a downstream authority parser see
/// a different host than the router did. Also rejected:
/// IP-lookalike names whose final label is all digits (or a
/// single hex `0x…` label), which some resolvers parse as
/// inet_aton-style addresses (`2130706433`, `0x7f.0.0.1`)
/// bypassing IP-literal private-range checks.
pub fn validate_domain_target(host: &str) -> Result<()> {
    let name = host.strip_suffix('.').unwrap_or(host);
    ensure!(!name.is_empty(), "domain target is empty");
    ensure!(name.len() <= 253, "domain target is too long");
    let mut last_label = "";
    for label in name.split('.') {
        ensure!(!label.is_empty(), "domain target has an empty label");
        ensure!(label.len() <= 63, "domain target label is too long");
        ensure!(
            !label.starts_with('-') && !label.ends_with('-'),
            "domain target label starts or ends with a hyphen"
        );
        for ch in label.chars() {
            ensure!(
                ch.is_alphanumeric() || ch == '-' || ch == '_',
                "domain target contains forbidden character {ch:?}"
            );
        }
        last_label = label;
    }
    ensure!(
        !last_label.bytes().all(|b| b.is_ascii_digit()),
        "domain target looks like an IP address"
    );
    ensure!(
        !(name.len() > 2
            && (name.starts_with("0x") || name.starts_with("0X"))
            && name[2..].bytes().all(|b| b.is_ascii_hexdigit())),
        "domain target looks like a hex IP address"
    );
    Ok(())
}

/// Escape a host for logs/errors: control, whitespace and
/// quote/backslash characters become `\u{…}` so a hostile
/// target cannot forge log lines even before validation runs.
pub fn escape_host_for_log(host: &str) -> String {
    let mut out = String::with_capacity(host.len());
    for ch in host.chars() {
        if ch.is_control() || ch.is_whitespace() || ch == '"' || ch == '\\' {
            out.push_str(&format!("\\u{{{:x}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

#[derive(Debug)]
pub struct Frame {
    pub cmd: u8,
    pub stream_id: u32,
    pub payload: Vec<u8>,
}

pub fn password_hash(password: &str) -> [u8; 32] {
    Sha256::digest(password.as_bytes()).into()
}

/// Trojan wire credential: lowercase hex of SHA224(password),
/// 56 ASCII bytes. Precomputed per credential in the core
/// snapshot so the accept path never re-hashes every user's
/// password per connection.
pub fn trojan_auth_hex(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0u8; 56];
    hex::encode_to_slice(digest, &mut out).expect("56 hex chars for 28 bytes");
    out
}

pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

pub struct PaddedFrameWriter<W> {
    inner: W,
    padding: PaddingScheme,
    packet_counter: u32,
    send_padding: bool,
    padding_resets: u32,
    /// audit27: cumulative WASTE bytes this writer emitted;
    /// scheme swaps must not reset the budget.
    padding_waste_total: usize,
}

impl<W> PaddedFrameWriter<W>
where
    W: AsyncWrite + Unpin,
{
    pub fn new(inner: W, padding: PaddingScheme) -> Self {
        Self {
            inner,
            padding,
            packet_counter: 0,
            send_padding: true,
            padding_resets: 0,
            padding_waste_total: 0,
        }
    }

    pub async fn write_auth_preface(&mut self, password: &str) -> Result<()> {
        let hash = password_hash(password);
        let padding_len = self.padding.preface_padding_len()?;
        self.inner
            .write_all(&hash)
            .await
            .context("write authentication hash")?;
        self.inner
            .write_all(&(padding_len as u16).to_be_bytes())
            .await
            .context("write authentication padding length")?;
        if padding_len > 0 {
            self.inner
                .write_all(&vec![0u8; padding_len])
                .await
                .context("write authentication padding")?;
        }
        Ok(())
    }

    pub async fn write_client_settings(&mut self) -> Result<()> {
        let settings = format!(
            "v=2\nclient={CLIENT_NAME}\npadding-md5={}",
            self.padding.md5()
        );
        self.write_frame_with_flush(CMD_SETTINGS, 0, settings.as_bytes(), false)
            .await
    }

    pub async fn write_frame(&mut self, cmd: u8, stream_id: u32, payload: &[u8]) -> Result<()> {
        self.write_frame_with_flush(cmd, stream_id, payload, true)
            .await
    }

    pub async fn write_frame_with_flush(
        &mut self,
        cmd: u8,
        stream_id: u32,
        payload: &[u8],
        flush: bool,
    ) -> Result<()> {
        ensure!(
            payload.len() <= MAX_FRAME_PAYLOAD_LEN,
            "Aerion frame payload too large"
        );
        if !self.send_padding
            && payload.len() >= VECTORED_FRAME_MIN_PAYLOAD
            && self.inner.is_write_vectored()
        {
            write_vectored_frame_bytes(&mut self.inner, cmd, stream_id, payload).await?;
            if flush {
                self.inner.flush().await.context("flush packet")?;
            }
            return Ok(());
        }
        let frame = encode_frame(cmd, stream_id, payload);
        self.write_packet(&frame, flush)
            .await
            .context("write Aerion frame")
    }

    pub async fn write_payload_chunks(&mut self, stream_id: u32, payload: &[u8]) -> Result<()> {
        self.write_payload_chunks_counted(stream_id, payload)
            .await
            .1
    }

    /// Like `write_payload_chunks`, but reports payload bytes in
    /// fully-written frames before any failure, so billing can
    /// refund exactly the undelivered remainder. A frame whose
    /// write fails part-way counts as undelivered (the peer
    /// cannot reassemble a partial frame).
    pub async fn write_payload_chunks_counted(
        &mut self,
        stream_id: u32,
        payload: &[u8],
    ) -> (usize, Result<()>) {
        let mut delivered = 0usize;
        let mut chunks = payload.chunks(MAX_FRAME_PAYLOAD_LEN).peekable();
        while let Some(chunk) = chunks.next() {
            let flush = chunks.peek().is_none();
            if let Err(error) = self
                .write_frame_with_flush(CMD_PSH, stream_id, chunk, flush)
                .await
            {
                return (delivered, Err(error));
            }
            delivered += chunk.len();
        }
        (delivered, Ok(()))
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        self.inner
            .shutdown()
            .await
            .context("shutdown padded writer")
    }

    pub fn padding_raw_text(&self) -> String {
        self.padding.raw_text()
    }

    pub fn padding_active(&self) -> bool {
        self.send_padding
    }

    /// Returns whether padding is active under the new
    /// scheme (false when the reset quota / WASTE budget is
    /// exhausted, so callers must not record it as applied).
    pub fn update_padding_scheme(&mut self, raw: &str) -> Result<bool> {
        self.padding = PaddingScheme::from_text(raw).context("parse padding scheme update")?;
        // audit24 L24: a writer already past the old stop had
        // send_padding=false forever, so the new scheme was
        // recorded as applied but never used. Restart the
        // packet counter so the new scheme actually applies.
        // audit25 L24: cap counter resets per writer so an
        // alternating-scheme server cannot re-arm WASTE every
        // second; later updates swap scheme without resetting.
        // audit26 L07: only a writer already past stop needs a
        // counter reset; updates during the padding period swap
        // scheme without burning the reset quota.
        // audit27: "past stop" includes a counter already at
        // or beyond the NEW scheme's stop during the padding
        // period; otherwise the new scheme silently never
        // applies while being recorded as applied.
        // audit28: stop<=1 scheme can never pad (packet 1 is
        // not < stop); do not burn a reset or report active.
        if self.padding.stop() <= 1 {
            self.send_padding = false;
            return Ok(false);
        }
        let past_stop = !self.send_padding || self.packet_counter >= self.padding.stop();
        if past_stop {
            if self.padding_resets < 4 && self.padding_waste_total < MAX_PADDING_WASTE_TOTAL {
                self.padding_resets += 1;
                self.packet_counter = 0;
                self.send_padding = true;
            } else {
                self.send_padding = false;
            }
        }
        Ok(self.send_padding)
    }

    async fn write_packet(&mut self, mut payload: &[u8], flush: bool) -> Result<()> {
        if self.send_padding {
            self.packet_counter = self.packet_counter.saturating_add(1);
            let packet = self.packet_counter;
            if packet < self.padding.stop() {
                for size in self.padding.record_payload_sizes(packet)? {
                    if size == PADDING_CHECKPOINT {
                        if payload.is_empty() {
                            break;
                        }
                        continue;
                    }
                    let size = size as usize;
                    if payload.len() > size {
                        self.inner
                            .write_all(&payload[..size])
                            .await
                            .context("write padded payload chunk")?;
                        payload = &payload[size..];
                    } else if !payload.is_empty() {
                        if size > payload.len() + FRAME_HEADER_LEN
                            && self.padding_waste_total + (size - payload.len() - FRAME_HEADER_LEN)
                                <= MAX_PADDING_WASTE_TOTAL
                        {
                            let padding_len = size - payload.len() - FRAME_HEADER_LEN;
                            self.padding_waste_total += padding_len;
                            let padding_frame = encode_frame(CMD_WASTE, 0, &vec![0u8; padding_len]);
                            let mut packet =
                                Vec::with_capacity(payload.len() + padding_frame.len());
                            packet.extend_from_slice(payload);
                            packet.extend_from_slice(&padding_frame);
                            self.inner
                                .write_all(&packet)
                                .await
                                .context("write padded payload")?;
                        } else {
                            self.inner
                                .write_all(payload)
                                .await
                                .context("write payload")?;
                        }
                        payload = &[];
                    } else if self.padding_waste_total + size <= MAX_PADDING_WASTE_TOTAL {
                        self.padding_waste_total += size;
                        let padding_frame = encode_frame(CMD_WASTE, 0, &vec![0u8; size]);
                        self.inner
                            .write_all(&padding_frame)
                            .await
                            .context("write padding frame")?;
                    }
                }
                if payload.is_empty() {
                    if flush {
                        self.inner.flush().await.context("flush padded packet")?;
                    }
                    return Ok(());
                }
            } else {
                self.send_padding = false;
            }
        }
        self.inner
            .write_all(payload)
            .await
            .context("write payload")?;
        if flush {
            self.inner.flush().await.context("flush packet")?;
        }
        Ok(())
    }
}

pub async fn read_auth_preface<R>(reader: &mut R, expected_password: &str) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    read_auth_preface_any(reader, std::slice::from_ref(&expected_password)).await
}

pub async fn read_auth_preface_any<R>(reader: &mut R, expected_passwords: &[&str]) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    read_auth_preface_user(reader, expected_passwords).await?;
    Ok(())
}

pub async fn read_auth_preface_user<R>(
    reader: &mut R,
    expected_passwords: &[&str],
) -> Result<String>
where
    R: AsyncRead + Unpin,
{
    let hash = read_auth_preface_hash(reader).await?;
    let mut found = None;
    for password in expected_passwords {
        if constant_time_eq(&hash, &password_hash(password)) {
            found = Some((*password).to_string());
        }
    }
    found.ok_or_else(|| anyhow::anyhow!("authentication failed"))
}

pub(crate) async fn read_auth_preface_hash<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<[u8; 32]> {
    let mut hash = [0u8; 32];
    reader
        .read_exact(&mut hash)
        .await
        .context("read authentication hash")?;
    let mut padding_len = [0u8; 2];
    reader
        .read_exact(&mut padding_len)
        .await
        .context("read authentication padding length")?;
    let padding_len = u16::from_be_bytes(padding_len) as usize;
    if padding_len > 0 {
        let mut padding = vec![0u8; padding_len];
        reader
            .read_exact(&mut padding)
            .await
            .context("read authentication padding")?;
    }
    Ok(hash)
}

/// Frame-completion bound once the first header byte has
/// arrived. Idle at a frame boundary is governed by the
/// session idle limit (heartbeat-based, up to hours); a peer
/// that sends one byte and stalls must not stretch that into
/// a half-frame pin.
const FRAME_COMPLETION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

pub async fn read_frame<R>(reader: &mut R) -> Result<Frame>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; FRAME_HEADER_LEN];
    // First byte unbounded (idle at a frame boundary).
    reader
        .read_exact(&mut header[..1])
        .await
        .context("read Aerion frame header")?;
    tokio::time::timeout(FRAME_COMPLETION_TIMEOUT, async {
        reader
            .read_exact(&mut header[1..])
            .await
            .context("read Aerion frame header")?;
        let length = u16::from_be_bytes([header[5], header[6]]) as usize;
        let mut payload = vec![0u8; length];
        if length > 0 {
            reader
                .read_exact(&mut payload)
                .await
                .context("read Aerion frame payload")?;
        }
        Ok::<_, anyhow::Error>((header, payload))
    })
    .await
    .map_err(|_| anyhow::anyhow!("Aerion frame completion timed out"))?
    .map(|(header, payload)| Frame {
        cmd: header[0],
        stream_id: u32::from_be_bytes([header[1], header[2], header[3], header[4]]),
        payload,
    })
}

pub async fn write_frame<W>(writer: &mut W, cmd: u8, stream_id: u32, payload: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    ensure!(
        payload.len() <= MAX_FRAME_PAYLOAD_LEN,
        "Aerion frame payload too large"
    );
    if payload.len() >= VECTORED_FRAME_MIN_PAYLOAD && writer.is_write_vectored() {
        write_vectored_frame_bytes(writer, cmd, stream_id, payload).await?;
    } else {
        let frame = encode_frame(cmd, stream_id, payload);
        writer
            .write_all(&frame)
            .await
            .context("write Aerion frame")?;
    }
    writer.flush().await.context("flush Aerion frame")
}

async fn write_vectored_frame_bytes<W>(
    writer: &mut W,
    cmd: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0] = cmd;
    header[1..5].copy_from_slice(&stream_id.to_be_bytes());
    header[5..].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    crate::io_util::write_frame_parts(writer, &header, payload)
        .await
        .context("write Aerion frame")
}

pub async fn write_payload_chunks<W>(writer: &mut W, stream_id: u32, payload: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    for chunk in payload.chunks(MAX_FRAME_PAYLOAD_LEN) {
        write_frame(writer, CMD_PSH, stream_id, chunk).await?;
    }
    Ok(())
}

pub async fn write_client_settings<W>(writer: &mut W) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let settings = format!("v=2\nclient={CLIENT_NAME}");
    write_frame(writer, CMD_SETTINGS, 0, settings.as_bytes()).await
}

pub fn parse_settings(bytes: &[u8]) -> std::collections::HashMap<String, String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

fn encode_frame(cmd: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.push(cmd);
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

pub fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    // Same unwrapping as `canonical_ip` (mapped and Shadowrocket
    // forms), so an address canonicalised here cannot reappear in
    // a form routing/private checks would not recognise. A
    // still-IPv6 address keeps its flowinfo/scope_id.
    match (addr, canonical_ip(addr.ip())) {
        (SocketAddr::V6(_), IpAddr::V4(v4)) => SocketAddr::from((v4, addr.port())),
        _ => addr,
    }
}

pub fn encode_target(target: &ProxyTarget) -> Result<Vec<u8>> {
    let mut encoded = Vec::new();
    match target {
        ProxyTarget::Ip(addr) => match canonicalize_socket_addr(*addr).ip() {
            IpAddr::V4(ip) => {
                encoded.push(0x01);
                encoded.extend_from_slice(&ip.octets());
                encoded.extend_from_slice(&addr.port().to_be_bytes());
            }
            IpAddr::V6(ip) => {
                encoded.push(0x04);
                encoded.extend_from_slice(&ip.octets());
                encoded.extend_from_slice(&addr.port().to_be_bytes());
            }
        },
        ProxyTarget::Domain(host, port) => {
            validate_domain_target(host)?;
            ensure!(host.len() <= u8::MAX as usize, "domain too long");
            encoded.push(0x03);
            encoded.push(host.len() as u8);
            encoded.extend_from_slice(host.as_bytes());
            encoded.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(encoded)
}

pub fn decode_target(payload: &[u8]) -> Result<(ProxyTarget, &[u8])> {
    ensure!(!payload.is_empty(), "target payload is empty");
    // Port 0 is NOT rejected here: UOT magic/associate
    // placeholders legitimately carry it. Egress boundaries
    // call ProxyTarget::validate, which rejects port 0.
    match payload[0] {
        0x01 => {
            ensure!(payload.len() >= 7, "IPv4 target payload is too short");
            let ip = Ipv4Addr::new(payload[1], payload[2], payload[3], payload[4]);
            let port = u16::from_be_bytes([payload[5], payload[6]]);
            Ok((
                ProxyTarget::Ip(SocketAddr::new(IpAddr::V4(ip), port)),
                &payload[7..],
            ))
        }
        0x03 => {
            ensure!(payload.len() >= 2, "domain target payload is too short");
            let length = payload[1] as usize;
            let port_offset = 2 + length;
            ensure!(
                payload.len() >= port_offset + 2,
                "domain target payload missing port"
            );
            let host = String::from_utf8(payload[2..port_offset].to_vec())
                .context("decode domain target")?;
            validate_domain_target(&host)?;
            let port = u16::from_be_bytes([payload[port_offset], payload[port_offset + 1]]);
            Ok((ProxyTarget::Domain(host, port), &payload[port_offset + 2..]))
        }
        0x04 => {
            ensure!(payload.len() >= 19, "IPv6 target payload is too short");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&payload[1..17]);
            let port = u16::from_be_bytes([payload[17], payload[18]]);
            Ok((
                ProxyTarget::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)),
                &payload[19..],
            ))
        }
        other => bail!("unsupported target address type: {other}"),
    }
}

pub fn target_name(target: &ProxyTarget) -> String {
    match target {
        ProxyTarget::Ip(addr) => addr.to_string(),
        ProxyTarget::Domain(host, port) => format!("{}:{port}", escape_host_for_log(host)),
    }
}

pub async fn resolve_target_addr(target: &ProxyTarget) -> Result<SocketAddr> {
    target.validate()?;
    match target {
        ProxyTarget::Ip(addr) => Ok(*addr),
        ProxyTarget::Domain(host, port) => {
            crate::io_util::lookup_host_timeout(host.as_str(), *port)
                .await
                .with_context(|| format!("resolve UDP target {host}:{port}"))?
                .into_iter()
                .next()
                .with_context(|| format!("UDP target resolved to no addresses: {host}:{port}"))
        }
    }
}

pub fn parse_uuid(value: &str) -> Result<[u8; 16]> {
    // Stack-only: this runs per client connection in several
    // protocol handlers; the old form allocated a filtered
    // String first.
    let mut hex_digits = [0u8; 32];
    let mut len = 0usize;
    for ch in value.chars() {
        if ch == '-' {
            continue;
        }
        ensure!(len < 32, "invalid UUID length");
        ensure!(ch.is_ascii(), "decode UUID: non-ASCII character");
        hex_digits[len] = ch as u8;
        len += 1;
    }
    ensure!(len == 32, "invalid UUID length");
    let mut uuid = [0u8; 16];
    hex::decode_to_slice(hex_digits, &mut uuid).context("decode UUID")?;
    Ok(uuid)
}

#[cfg(test)]
mod tests;
