//! Minimal userspace IP stack for the WireGuard outbound: TCP
//! client connections and UDP flows originated from SOCKS, over
//! raw IP packets carried by the tunnel.
//!
//! TCP implementation notes: cumulative ACK with out-of-order
//! receive buffering, window scaling, slow-start/AIMD congestion
//! control, dupACK fast retransmit, Karn RTT estimation with
//! exponential backoff, FIN/RST handling in both directions. No
//! SACK/timestamps are offered (peers that offer them are handled
//! by ignoring the options), which every mainstream stack accepts.

use anyhow::{Context, Result, bail, ensure};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context as TaskContext, Poll, ready};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::protocol::ProxyTarget;
use crate::socks;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMP: u8 = 1;
const PROTO_ICMPV6: u8 = 58;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

const RECV_WINDOW: u32 = 256 * 1024;
const WSCALE: u8 = 4;
const MAX_CONNECTIONS: usize = 1024;
const MAX_UDP_FLOWS: usize = 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const TIME_WAIT: Duration = Duration::from_secs(10);
/// Hard byte cap on unacked + queued application data per TCP
/// connection (channel messages plus `send_buffer`). Without it
/// a fast local writer against a stalled peer grew `send_buffer`
/// without bound (the 64-slot channel alone allowed 4 MiB, and
/// the connection task drained it into an uncapped Vec).
/// `poll_write` applies backpressure once the budget is spent;
/// ACKs release budget and wake the writer.
const MAX_SEND_BUFFER_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FlowKey {
    local: SocketAddr,
    remote: SocketAddr,
}

pub struct Stack {
    local_addresses: Vec<IpAddr>,
    mtu: u16,
    outbound: mpsc::Sender<Vec<u8>>,
    tcp: StdMutex<HashMap<FlowKey, mpsc::Sender<TcpSegment>>>,
    udp: StdMutex<HashMap<FlowKey, mpsc::Sender<(SocketAddr, Vec<u8>)>>>,
    next_port: AtomicU16,
}

struct TcpSegment {
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: Vec<u8>,
    mss: Option<u16>,
    wscale: Option<u8>,
}

impl Stack {
    pub fn new(
        local_addresses: Vec<IpAddr>,
        mtu: u16,
        outbound: mpsc::Sender<Vec<u8>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            local_addresses,
            mtu,
            outbound,
            tcp: StdMutex::new(HashMap::new()),
            udp: StdMutex::new(HashMap::new()),
            next_port: AtomicU16::new(32768),
        })
    }

    fn local_for(&self, remote: IpAddr) -> Result<IpAddr> {
        self.local_addresses
            .iter()
            .copied()
            .find(|local| local.is_ipv4() == remote.is_ipv4())
            .with_context(|| {
                format!(
                    "wireguard has no local {} address for destination {remote}",
                    if remote.is_ipv4() { "IPv4" } else { "IPv6" }
                )
            })
    }

    fn allocate_port(&self) -> u16 {
        loop {
            let port = self.next_port.fetch_add(1, Ordering::Relaxed);
            if port >= 1024 {
                return port;
            }
        }
    }

    /// Register an any-remote UDP associate flow for `local_ip`,
    /// allocating a port whose local address is not already a
    /// UDP flow. Inbound demux matches on the local address
    /// alone, so a collision — possible once the port counter
    /// wraps — would let the insert evict another associate's
    /// flow and steal its replies. Retries with fresh ports
    /// (bounded, so a full table fails instead of spinning);
    /// the flow cap is checked under the same lock as the
    /// insert. `None` means the caller drops the packet.
    fn allocate_udp_flow(
        &self,
        local_ip: IpAddr,
        reply_tx: &mpsc::Sender<(SocketAddr, Vec<u8>)>,
    ) -> Option<FlowKey> {
        let remote = SocketAddr::new(
            if local_ip.is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            },
            0,
        );
        let mut table = self
            .udp
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if table.len() >= MAX_UDP_FLOWS {
            return None;
        }
        for _ in 0..=u16::MAX {
            let key = FlowKey {
                local: SocketAddr::new(local_ip, self.allocate_port()),
                remote,
            };
            if table.keys().all(|existing| existing.local != key.local) {
                table.insert(key, reply_tx.clone());
                return Some(key);
            }
        }
        None
    }

    fn send_packet(&self, packet: Vec<u8>) {
        // IP semantics: drop when the tunnel queue is full; TCP
        // retransmission and UDP applications cope.
        let _ = self.outbound.try_send(packet);
    }

    /// Feed one decrypted IP packet from the tunnel.
    pub fn handle_inbound(&self, packet: &[u8]) {
        let Some(parsed) = parse_ip(packet) else {
            return;
        };
        match parsed.protocol {
            PROTO_TCP => {
                let Some(segment) = parse_tcp(parsed.payload) else {
                    return;
                };
                let key = FlowKey {
                    local: SocketAddr::new(parsed.dst, segment.dst_port),
                    remote: SocketAddr::new(parsed.src, segment.src_port),
                };
                let sender = self
                    .tcp
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .get(&key)
                    .cloned();
                match sender {
                    Some(sender) => {
                        let _ = sender.try_send(segment.inner);
                    }
                    None => {
                        // No connection: RST (unless it already is one).
                        if segment.inner.flags & TCP_RST == 0 {
                            let (seq, ack, flags) = if segment.inner.flags & TCP_ACK != 0 {
                                (segment.inner.ack, 0, TCP_RST)
                            } else {
                                (
                                    0,
                                    segment
                                        .inner
                                        .seq
                                        .wrapping_add(segment.inner.payload.len() as u32)
                                        .wrapping_add(u32::from(
                                            segment.inner.flags & (TCP_SYN | TCP_FIN) != 0,
                                        )),
                                    TCP_RST | TCP_ACK,
                                )
                            };
                            self.send_packet(build_tcp(
                                key.local.ip(),
                                key.remote.ip(),
                                key.local.port(),
                                key.remote.port(),
                                seq,
                                ack,
                                flags,
                                0,
                                &[],
                                None,
                            ));
                        }
                    }
                }
            }
            PROTO_UDP => {
                let Some((src_port, dst_port, payload)) = parse_udp(parsed.payload) else {
                    return;
                };
                let key = FlowKey {
                    local: SocketAddr::new(parsed.dst, dst_port),
                    remote: SocketAddr::new(parsed.src, src_port),
                };
                // Exact flow first, then any-remote flow for the
                // local port (SOCKS associate style).
                let sender = {
                    let table = self
                        .udp
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    table.get(&key).cloned().or_else(|| {
                        table
                            .iter()
                            .find(|(candidate, _)| {
                                candidate.local == key.local
                                    && candidate.remote.port() == 0
                                    && candidate.remote.ip().is_unspecified()
                            })
                            .map(|(_, sender)| sender.clone())
                    })
                };
                if let Some(sender) = sender {
                    let _ = sender.try_send((key.remote, payload.to_vec()));
                }
            }
            PROTO_ICMP | PROTO_ICMPV6 => {
                // SOCKS carries no ICMP; drop.
            }
            _ => {}
        }
    }

    pub async fn connect(self: &Arc<Self>, target: &ProxyTarget) -> Result<WgTcpStream> {
        let remote = resolve_target(target, &self.local_addresses).await?;
        let local_ip = self.local_for(remote.ip())?;
        let (segment_tx, segment_rx) = mpsc::channel(256);
        // Cap check and insertion under the same lock acquisition:
        // checking len() in a separate lock let concurrent connects
        // all pass and overshoot MAX_CONNECTIONS. Port collisions
        // retry with a fresh port instead of failing the connect.
        let key = {
            let mut table = self
                .tcp
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            ensure!(
                table.len() < MAX_CONNECTIONS,
                "wireguard TCP connection limit reached"
            );
            let mut segment_tx = segment_tx;
            loop {
                let key = FlowKey {
                    local: SocketAddr::new(local_ip, self.allocate_port()),
                    remote,
                };
                if !table.contains_key(&key) {
                    table.insert(key, segment_tx);
                    break key;
                }
                // Collision: segment_tx is still ours to retry with
                // (insert only happens on the success path above).
                let _ = &mut segment_tx;
            }
        };
        let (app_tx, app_rx) = mpsc::channel::<Vec<u8>>(64);
        let shared = Arc::new(TcpShared {
            write_space: Notify::new(),
            closed: AtomicBool::new(false),
            write_waker: StdMutex::new(None),
            send_queued_bytes: AtomicUsize::new(0),
        });
        let (write_tx, write_rx) = mpsc::channel::<WriteEvent>(64);
        let (established_tx, established_rx) = oneshot::channel();
        let stack = self.clone();
        let connection_shared = shared.clone();
        tokio::spawn(async move {
            let mut connection = TcpConnection::new(
                stack.clone(),
                key,
                segment_rx,
                write_rx,
                app_tx,
                connection_shared,
                established_tx,
            );
            connection.run().await;
            stack
                .tcp
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&key);
        });
        // SOCKS CONNECT semantics: report success only once the
        // tunnel TCP handshake completes (or fail explicitly).
        match tokio::time::timeout(CONNECT_TIMEOUT + Duration::from_secs(5), established_rx).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(message))) => bail!("{message}"),
            Ok(Err(_)) => bail!("wireguard TCP connection task ended during connect"),
            Err(_) => bail!("wireguard TCP connect timed out"),
        }
        Ok(WgTcpStream {
            read_rx: app_rx,
            read_buffer: Vec::new(),
            read_pos: 0,
            write_tx,
            shared,
            write_closed: false,
        })
    }

    /// SOCKS UDP ASSOCIATE over the tunnel.
    pub async fn udp_associate(self: &Arc<Self>, mut control: TcpStream) -> Result<()> {
        let bind_ip = match control.local_addr()?.ip() {
            ip if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            ip => ip,
        };
        let local = Arc::new(
            UdpSocket::bind(SocketAddr::new(bind_ip, 0))
                .await
                .context("bind wireguard SOCKS UDP associate socket")?,
        );
        ensure!(
            self.udp
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len()
                < MAX_UDP_FLOWS,
            "wireguard UDP flow limit reached"
        );
        socks::write_reply_with_bind(&mut control, socks::REPLY_SUCCEEDED, local.local_addr()?)
            .await?;
        // One tunnel flow per local address family; replies are
        // demultiplexed by source and re-encoded for the client.
        let mut flows: HashMap<IpAddr, FlowKey> = HashMap::new();
        let (reply_tx, mut reply_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(256);
        let mut client: Option<SocketAddr> = None;
        let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 512);
        loop {
            tokio::select! {
                received = local.recv_from(&mut buffer) => {
                    let (read, from) = received.context("receive wireguard SOCKS UDP packet")?;
                    match client {
                        None => client = Some(from),
                        Some(addr) if addr != from => continue,
                        _ => {}
                    }
                    let Ok((target, payload)) =
                        crate::uot::parse_socks_udp_packet(&buffer[..read])
                    else {
                        continue;
                    };
                    let Ok(remote) = resolve_target(&target, &self.local_addresses).await else {
                        continue;
                    };
                    let Ok(local_ip) = self.local_for(remote.ip()) else {
                        continue;
                    };
                    let key = match flows.get(&local_ip) {
                        Some(key) => *key,
                        None => {
                            let Some(key) = self.allocate_udp_flow(local_ip, &reply_tx) else {
                                continue;
                            };
                            flows.insert(local_ip, key);
                            key
                        }
                    };
                    self.send_packet(build_udp(
                        key.local.ip(),
                        remote.ip(),
                        key.local.port(),
                        remote.port(),
                        payload,
                    ));
                }
                reply = reply_rx.recv() => {
                    let Some((source, payload)) = reply else {
                        break;
                    };
                    if let Some(client) = client {
                        let packet = crate::uot::encode_socks_udp_packet(
                            &ProxyTarget::Ip(source),
                            &payload,
                        )?;
                        let _ = local.send_to(&packet, client).await;
                    }
                }
                control_read = async {
                    let mut byte = [0u8; 1];
                    tokio::io::AsyncReadExt::read(&mut control, &mut byte).await
                } => {
                    match control_read {
                        Ok(0) | Err(_) => break,
                        Ok(_) => continue,
                    }
                }
            }
        }
        let mut table = self
            .udp
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for key in flows.values() {
            // Only remove the flow if it is still this
            // associate's channel; never evict a successor that
            // reused the key.
            if table
                .get(key)
                .is_some_and(|sender| sender.same_channel(&reply_tx))
            {
                table.remove(key);
            }
        }
        Ok(())
    }
}

async fn resolve_target(target: &ProxyTarget, local_addresses: &[IpAddr]) -> Result<SocketAddr> {
    match target {
        ProxyTarget::Ip(addr) => Ok(*addr),
        ProxyTarget::Domain(host, port) => {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), *port))
                .await
                .with_context(|| format!("resolve wireguard destination {host}:{port}"))?
                .collect();
            ensure!(
                !addrs.is_empty(),
                "wireguard destination {host}:{port} resolved to no addresses"
            );
            // Prefer a family we have a local address for.
            Ok(addrs
                .iter()
                .copied()
                .find(|addr| {
                    local_addresses
                        .iter()
                        .any(|local| local.is_ipv4() == addr.is_ipv4())
                })
                .unwrap_or(addrs[0]))
        }
    }
}

struct TcpShared {
    write_space: Notify,
    closed: AtomicBool,
    /// Bytes accepted by `poll_write` but not yet ACKed
    /// (in the write channel or in `send_buffer`); capped at
    /// MAX_SEND_BUFFER_BYTES.
    send_queued_bytes: AtomicUsize,
    /// Waker of a writer blocked on the bounded write channel;
    /// woken by the connection task as slots free up.
    write_waker: StdMutex<Option<std::task::Waker>>,
}

impl TcpShared {
    /// Reserve up to `want` bytes of send budget; returns how
    /// many were granted (0 = budget exhausted, backpressure).
    fn try_reserve_send(&self, want: usize) -> usize {
        let mut granted = 0;
        let _ =
            self.send_queued_bytes
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |queued| {
                    granted = want.min(MAX_SEND_BUFFER_BYTES.saturating_sub(queued));
                    if granted == 0 {
                        None
                    } else {
                        Some(queued + granted)
                    }
                });
        granted
    }

    fn release_send(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let _ =
            self.send_queued_bytes
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |queued| {
                    Some(queued.saturating_sub(bytes))
                });
        self.wake_writer();
    }

    fn wake_writer(&self) {
        if let Some(waker) = self
            .write_waker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            waker.wake();
        }
    }
}

enum WriteEvent {
    Data(Vec<u8>),
    Fin,
}

pub struct WgTcpStream {
    read_rx: mpsc::Receiver<Vec<u8>>,
    read_buffer: Vec<u8>,
    read_pos: usize,
    write_tx: mpsc::Sender<WriteEvent>,
    shared: Arc<TcpShared>,
    write_closed: bool,
}

impl AsyncRead for WgTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        loop {
            if self.read_pos < self.read_buffer.len() {
                let len = buf.remaining().min(self.read_buffer.len() - self.read_pos);
                let end = self.read_pos + len;
                buf.put_slice(&self.read_buffer[self.read_pos..end]);
                self.read_pos = end;
                if self.read_pos == self.read_buffer.len() {
                    self.read_buffer.clear();
                    self.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match ready!(self.read_rx.poll_recv(cx)) {
                Some(data) if data.is_empty() => continue,
                Some(data) => {
                    self.read_buffer = data;
                    self.read_pos = 0;
                }
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // Empty write completes immediately; reserving 0 bytes of
        // send budget would otherwise report Pending forever.
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_closed || self.shared.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        // Chunk to keep channel messages bounded; the connection
        // task applies congestion/flow control on the wire. The
        // byte budget is reserved before queueing so total
        // unacked data (channel + send_buffer) stays capped;
        // budget exhaustion is backpressure (Pending), released
        // by ACKs in the connection task.
        let chunk = self.shared.try_reserve_send(buf.len().min(64 * 1024));
        if chunk == 0 {
            *self
                .shared
                .write_waker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(cx.waker().clone());
            return Poll::Pending;
        }
        match self
            .write_tx
            .try_send(WriteEvent::Data(buf[..chunk].to_vec()))
        {
            Ok(()) => Poll::Ready(Ok(chunk)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.shared.release_send(chunk);
                *self
                    .shared
                    .write_waker
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(cx.waker().clone());
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.shared.release_send(chunk);
                Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.write_closed {
            match self.write_tx.try_send(WriteEvent::Fin) {
                Ok(()) => self.write_closed = true,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    *self
                        .shared
                        .write_waker
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.write_closed = true;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------
// TCP connection state machine
// ---------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum TcpState {
    SynSent,
    Established,
    FinWait1,
    FinWait2,
    Closing,
    TimeWait,
    CloseWait,
    LastAck,
    Closed,
}

struct TcpConnection {
    stack: Arc<Stack>,
    key: FlowKey,
    segments: mpsc::Receiver<TcpSegment>,
    writes: mpsc::Receiver<WriteEvent>,
    app_tx: mpsc::Sender<Vec<u8>>,
    shared: Arc<TcpShared>,
    state: TcpState,
    iss: u32,
    snd_una: u32,
    rcv_nxt: u32,
    peer_mss: usize,
    peer_wscale: u8,
    snd_wnd: u32,
    cwnd: usize,
    ssthresh: usize,
    dup_acks: u32,
    /// Unacked + unsent application bytes starting at snd_una
    /// (excluding SYN/FIN sequence space).
    send_buffer: Vec<u8>,
    /// Bytes of send_buffer already transmitted (from snd_una).
    sent_len: usize,
    fin_queued: bool,
    fin_sent: bool,
    out_of_order: BTreeMap<u32, Vec<u8>>,
    srtt: Option<Duration>,
    rttvar: Duration,
    rto: Duration,
    retransmit_deadline: Option<Instant>,
    retransmit_count: u32,
    /// (seq, sent_at) of the oldest unacked segment for RTT.
    rtt_sample: Option<(u32, Instant)>,
    started: Instant,
    time_wait_until: Option<Instant>,
    app_closed: bool,
    established: Option<oneshot::Sender<std::result::Result<(), String>>>,
}

impl TcpConnection {
    fn new(
        stack: Arc<Stack>,
        key: FlowKey,
        segments: mpsc::Receiver<TcpSegment>,
        writes: mpsc::Receiver<WriteEvent>,
        app_tx: mpsc::Sender<Vec<u8>>,
        shared: Arc<TcpShared>,
        established: oneshot::Sender<std::result::Result<(), String>>,
    ) -> Self {
        let mut iss_bytes = [0u8; 4];
        let _ = getrandom::fill(&mut iss_bytes);
        let iss = u32::from_be_bytes(iss_bytes);
        Self {
            stack,
            key,
            segments,
            writes,
            app_tx,
            shared,
            state: TcpState::SynSent,
            iss,
            snd_una: iss,
            rcv_nxt: 0,
            peer_mss: 536,
            peer_wscale: 0,
            snd_wnd: 0,
            cwnd: 10 * 1200,
            ssthresh: 64 * 1024,
            dup_acks: 0,
            send_buffer: Vec::new(),
            sent_len: 0,
            fin_queued: false,
            fin_sent: false,
            out_of_order: BTreeMap::new(),
            srtt: None,
            rttvar: Duration::from_millis(200),
            rto: Duration::from_secs(1),
            retransmit_deadline: None,
            retransmit_count: 0,
            rtt_sample: None,
            started: Instant::now(),
            time_wait_until: None,
            app_closed: false,
            established: Some(established),
        }
    }

    fn mss(&self) -> usize {
        let overhead = if self.key.local.is_ipv4() { 40 } else { 60 };
        let local_mss = (self.stack.mtu as usize).saturating_sub(overhead).max(256);
        self.peer_mss.min(local_mss).max(256)
    }

    fn send_segment(&self, seq: u32, flags: u8, payload: &[u8], options: Option<&[u8]>) {
        let window = (RECV_WINDOW >> WSCALE).min(65535) as u16;
        self.stack.send_packet(build_tcp(
            self.key.local.ip(),
            self.key.remote.ip(),
            self.key.local.port(),
            self.key.remote.port(),
            seq,
            self.rcv_nxt,
            flags,
            window,
            payload,
            options,
        ));
    }

    /// Next sequence number never yet transmitted.
    fn snd_nxt(&self) -> u32 {
        self.snd_una
            .wrapping_add(self.sent_len as u32)
            .wrapping_add(u32::from(self.fin_sent))
    }

    fn send_ack(&self) {
        self.send_segment(self.snd_nxt(), TCP_ACK, &[], None);
    }

    fn send_syn(&mut self) {
        let overhead = if self.key.local.is_ipv4() { 40 } else { 60 };
        let mss = (self.stack.mtu as usize).saturating_sub(overhead).max(256) as u16;
        let mut options = Vec::new();
        options.extend_from_slice(&[2, 4]);
        options.extend_from_slice(&mss.to_be_bytes());
        options.extend_from_slice(&[3, 3, WSCALE, 1]);
        self.send_segment(self.iss, TCP_SYN, &[], Some(&options));
        self.arm_retransmit();
    }

    fn arm_retransmit(&mut self) {
        self.retransmit_deadline = Some(Instant::now() + self.rto);
    }

    async fn run(&mut self) {
        self.send_syn();
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        loop {
            tokio::select! {
                segment = self.segments.recv() => {
                    match segment {
                        Some(segment) => {
                            if self.handle_segment(segment).await {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                write = self.writes.recv(), if !self.app_closed => {
                    self.shared.wake_writer();
                    match write {
                        Some(WriteEvent::Data(data)) => {
                            self.send_buffer.extend_from_slice(&data);
                            self.flush_send();
                        }
                        Some(WriteEvent::Fin) => {
                            self.fin_queued = true;
                            self.flush_send();
                            if matches!(self.state, TcpState::Established) && self.fin_sent {
                                self.state = TcpState::FinWait1;
                            }
                        }
                        None => {
                            self.app_closed = true;
                            self.fin_queued = true;
                            if self.state == TcpState::SynSent {
                                // App gave up during connect.
                                self.state = TcpState::Closed;
                            }
                            self.flush_send();
                        }
                    }
                }
                _ = tick.tick() => {
                    if self.on_tick() {
                        break;
                    }
                }
            }
            if self.state == TcpState::Closed {
                break;
            }
        }
        if let Some(signal) = self.established.take() {
            let _ = signal.send(Err(
                "wireguard TCP connection failed before establishment".into()
            ));
        }
        self.shared.send_queued_bytes.store(0, Ordering::Relaxed);
        self.shared.closed.store(true, Ordering::Relaxed);
        self.shared.write_space.notify_waiters();
        self.shared.wake_writer();
    }

    /// Returns true when the connection task should end.
    fn on_tick(&mut self) -> bool {
        let now = Instant::now();
        if self.state == TcpState::SynSent && now.duration_since(self.started) > CONNECT_TIMEOUT {
            return true;
        }
        if self.state == TcpState::TimeWait {
            if self.time_wait_until.is_some_and(|until| now >= until) {
                self.state = TcpState::Closed;
                return true;
            }
            return false;
        }
        if let Some(deadline) = self.retransmit_deadline
            && now >= deadline
        {
            self.retransmit_count += 1;
            if self.retransmit_count > 15 {
                // Give up: RST so the peer does not hang.
                self.send_segment(self.snd_nxt(), TCP_RST | TCP_ACK, &[], None);
                return true;
            }
            self.rto = (self.rto * 2).min(Duration::from_secs(60));
            self.ssthresh = (self.cwnd / 2).max(2 * self.mss());
            self.cwnd = self.mss();
            self.dup_acks = 0;
            self.rtt_sample = None;
            if self.state == TcpState::SynSent {
                self.send_syn();
            } else {
                // Retransmit oldest unacked data (or FIN).
                self.sent_len = 0;
                if self.fin_sent && self.send_buffer.is_empty() {
                    self.fin_sent = false;
                }
                self.flush_send();
                if self.sent_len == 0 && !self.fin_sent {
                    self.arm_retransmit();
                }
            }
        }
        false
    }

    fn flush_send(&mut self) {
        if !matches!(
            self.state,
            TcpState::Established
                | TcpState::CloseWait
                | TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::Closing
                | TcpState::LastAck
        ) {
            return;
        }
        loop {
            let in_flight = self.sent_len;
            let allowed = self.cwnd.min(self.snd_wnd.max(1) as usize);
            if in_flight >= allowed {
                break;
            }
            let unsent = self.send_buffer.len() - self.sent_len;
            if unsent == 0 {
                break;
            }
            let chunk = unsent.min(self.mss()).min(allowed - in_flight);
            // Post-handshake snd_una is the sequence of
            // send_buffer[0]; unsent data starts at sent_len.
            let seq = self.snd_una.wrapping_add(self.sent_len as u32);
            let payload: Vec<u8> = self.send_buffer[self.sent_len..self.sent_len + chunk].to_vec();
            let mut flags = TCP_ACK;
            if self.sent_len + chunk == self.send_buffer.len() {
                flags |= TCP_PSH;
            }
            self.send_segment(seq, flags, &payload, None);
            if self.rtt_sample.is_none() {
                self.rtt_sample = Some((seq.wrapping_add(chunk as u32), Instant::now()));
            }
            self.sent_len += chunk;
            self.arm_retransmit();
        }
        // FIN after all data is transmitted.
        if self.fin_queued
            && !self.fin_sent
            && self.sent_len == self.send_buffer.len()
            && matches!(self.state, TcpState::Established | TcpState::CloseWait)
        {
            let seq = self.snd_una.wrapping_add(self.send_buffer.len() as u32);
            self.send_segment(seq, TCP_FIN | TCP_ACK, &[], None);
            self.fin_sent = true;
            self.arm_retransmit();
            self.state = if self.state == TcpState::Established {
                TcpState::FinWait1
            } else {
                TcpState::LastAck
            };
        }
    }

    /// Returns true when the connection task should end.
    async fn handle_segment(&mut self, segment: TcpSegment) -> bool {
        if segment.flags & TCP_RST != 0 {
            self.state = TcpState::Closed;
            return true;
        }
        match self.state {
            TcpState::SynSent => {
                if segment.flags & (TCP_SYN | TCP_ACK) == (TCP_SYN | TCP_ACK)
                    && segment.ack == self.iss.wrapping_add(1)
                {
                    self.rcv_nxt = segment.seq.wrapping_add(1);
                    self.snd_una = segment.ack;
                    self.snd_wnd = u32::from(segment.window) << segment.wscale.unwrap_or(0);
                    self.peer_wscale = segment.wscale.unwrap_or(0);
                    if let Some(mss) = segment.mss {
                        self.peer_mss = mss as usize;
                    }
                    self.state = TcpState::Established;
                    if let Some(signal) = self.established.take() {
                        let _ = signal.send(Ok(()));
                    }
                    self.retransmit_deadline = None;
                    self.retransmit_count = 0;
                    self.send_ack();
                    self.flush_send();
                } else if segment.flags & TCP_SYN != 0 {
                    // Simultaneous open is not supported; RST.
                    self.send_segment(segment.ack, TCP_RST, &[], None);
                    return true;
                }
                false
            }
            TcpState::Closed => true,
            _ => {
                // ACK processing.
                if segment.flags & TCP_ACK != 0 {
                    self.process_ack(segment.ack);
                    self.snd_wnd = u32::from(segment.window) << self.peer_wscale;
                }
                let mut ack_needed = false;
                let payload_len = segment.payload.len() as u32;
                if !segment.payload.is_empty() {
                    ack_needed = self.process_data(segment.seq, segment.payload).await;
                }
                if segment.flags & TCP_FIN != 0 {
                    ack_needed = true;
                    // FIN is in-order iff its sequence equals
                    // rcv_nxt after data processing; an
                    // out-of-order FIN is re-ACKed and the peer
                    // retransmits it with the missing data.
                    if segment.seq.wrapping_add(payload_len) == self.rcv_nxt
                        && !matches!(
                            self.state,
                            TcpState::CloseWait
                                | TcpState::Closing
                                | TcpState::TimeWait
                                | TcpState::LastAck
                        )
                    {
                        self.handle_fin().await;
                    }
                }
                if ack_needed {
                    self.send_ack();
                }
                self.flush_send();
                self.state == TcpState::Closed
            }
        }
    }

    fn process_ack(&mut self, ack: u32) {
        let acked = ack.wrapping_sub(self.snd_una);
        let max_ackable = self.sent_len as u32 + u32::from(self.fin_sent);
        if acked == 0 {
            // Duplicate ACK (only counts with data in flight).
            if self.sent_len > 0 {
                self.dup_acks += 1;
                if self.dup_acks == 3 {
                    self.ssthresh = (self.cwnd / 2).max(2 * self.mss());
                    self.cwnd = self.ssthresh + 3 * self.mss();
                    // Fast retransmit oldest unacked segment.
                    let saved = self.sent_len;
                    self.sent_len = 0;
                    self.flush_send();
                    self.sent_len = self.sent_len.max(saved);
                } else if self.dup_acks > 3 {
                    self.cwnd += self.mss();
                    self.flush_send();
                }
            }
            return;
        }
        if acked > max_ackable {
            return; // ACK for unsent data; ignore.
        }
        self.dup_acks = 0;
        self.retransmit_count = 0;
        // RTT sample (Karn: only segments never retransmitted are
        // tracked; rtt_sample is cleared on timeout).
        if let Some((sample_seq, sent_at)) = self.rtt_sample
            && ack.wrapping_sub(sample_seq) < (1 << 31)
        {
            let rtt = sent_at.elapsed().max(Duration::from_millis(1));
            match self.srtt {
                None => {
                    self.srtt = Some(rtt);
                    self.rttvar = rtt / 2;
                }
                Some(srtt) => {
                    let err = srtt.abs_diff(rtt);
                    self.rttvar = self.rttvar * 3 / 4 + err / 4;
                    self.srtt = Some(srtt * 7 / 8 + rtt / 8);
                }
            }
            self.rto = (self.srtt.unwrap() + self.rttvar * 4)
                .clamp(Duration::from_millis(200), Duration::from_secs(60));
            self.rtt_sample = None;
        }
        // Congestion control.
        if self.cwnd < self.ssthresh {
            self.cwnd += self.mss();
        } else {
            self.cwnd += (self.mss() * self.mss()) / self.cwnd.max(1);
        }
        // Advance snd_una; drop acked bytes from the buffer (the
        // SYN was acked at handshake, so acked counts data + FIN).
        let fin_acked = self.fin_sent && acked as usize == self.sent_len + 1;
        let data_acked = (acked as usize).min(self.send_buffer.len());
        self.send_buffer.drain(..data_acked);
        self.shared.release_send(data_acked);
        self.sent_len = self.sent_len.saturating_sub(data_acked);
        self.snd_una = ack;
        if self.send_buffer.is_empty() && !self.fin_sent {
            self.retransmit_deadline = None;
        } else if self.sent_len > 0 || self.fin_sent {
            self.arm_retransmit();
        }
        // FIN acked only when the ACK covers the FIN sequence
        // itself (acked == sent data + 1), not merely all data.
        if fin_acked && self.send_buffer.is_empty() {
            match self.state {
                TcpState::FinWait1 => self.state = TcpState::FinWait2,
                TcpState::Closing => {
                    self.state = TcpState::TimeWait;
                    self.time_wait_until = Some(Instant::now() + TIME_WAIT);
                }
                TcpState::LastAck => {
                    self.state = TcpState::Closed;
                }
                _ => {}
            }
            if matches!(
                self.state,
                TcpState::FinWait2 | TcpState::TimeWait | TcpState::Closed
            ) {
                self.retransmit_deadline = None;
            }
        }
    }

    /// Returns whether an ACK should be sent.
    async fn process_data(&mut self, seq: u32, payload: Vec<u8>) -> bool {
        let offset = seq.wrapping_sub(self.rcv_nxt);
        if offset >= (1 << 31) {
            // Segment starts before rcv_nxt: trim the old prefix,
            // keep any new tail.
            let old = self.rcv_nxt.wrapping_sub(seq) as usize;
            if old >= payload.len() {
                return true;
            }
            let payload = payload[old..].to_vec();
            self.deliver(payload).await;
            loop {
                let next = self.out_of_order.remove(&self.rcv_nxt);
                match next {
                    Some(data) => self.deliver(data).await,
                    None => break,
                }
            }
            return true;
        }
        let offset = offset as usize;
        if offset > RECV_WINDOW as usize {
            return true;
        }
        if offset == 0 {
            self.deliver(payload).await;
            // Drain buffered contiguous segments.
            loop {
                let next = self.out_of_order.remove(&self.rcv_nxt);
                match next {
                    Some(data) => self.deliver(data).await,
                    None => break,
                }
            }
        } else {
            let total: usize = self.out_of_order.values().map(Vec::len).sum();
            if total + payload.len() <= RECV_WINDOW as usize {
                self.out_of_order.entry(seq).or_insert(payload);
            }
        }
        true
    }

    async fn deliver(&mut self, data: Vec<u8>) {
        self.rcv_nxt = self.rcv_nxt.wrapping_add(data.len() as u32);
        // Bounded channel applies backpressure; if the app is gone
        // the connection is torn down by the write side / RST.
        let _ = self.app_tx.send(data).await;
    }

    async fn handle_fin(&mut self) {
        self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        // Signal EOF to the application by closing the channel:
        // replace sender with a dead one.
        let (dead_tx, _dead_rx) = mpsc::channel(1);
        let old = std::mem::replace(&mut self.app_tx, dead_tx);
        drop(old);
        match self.state {
            TcpState::Established => {
                self.state = TcpState::CloseWait;
                // Half-close: if the app already finished writing,
                // send our FIN now.
                if self.fin_queued {
                    self.flush_send();
                }
            }
            TcpState::FinWait1 => {
                self.state = TcpState::Closing;
            }
            TcpState::FinWait2 => {
                self.state = TcpState::TimeWait;
                self.time_wait_until = Some(Instant::now() + TIME_WAIT);
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------
// IP / TCP / UDP packet construction and parsing
// ---------------------------------------------------------------------

struct ParsedIp<'a> {
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    payload: &'a [u8],
}

fn parse_ip(packet: &[u8]) -> Option<ParsedIp<'_>> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = (packet[0] & 0x0f) as usize * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total < ihl || total > packet.len() {
                return None;
            }
            // Fragmented packets are not reassembled; drop.
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if frag & 0x3fff != 0 {
                return None;
            }
            Some(ParsedIp {
                src: IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                dst: IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                protocol: packet[9],
                payload: &packet[ihl..total],
            })
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            if 40 + payload_len > packet.len() {
                return None;
            }
            let mut src = [0u8; 16];
            src.copy_from_slice(&packet[8..24]);
            let mut dst = [0u8; 16];
            dst.copy_from_slice(&packet[24..40]);
            // Extension headers are not walked; only plain
            // TCP/UDP next-header packets are accepted.
            Some(ParsedIp {
                src: IpAddr::V6(Ipv6Addr::from(src)),
                dst: IpAddr::V6(Ipv6Addr::from(dst)),
                protocol: packet[6],
                payload: &packet[40..40 + payload_len],
            })
        }
        _ => None,
    }
}

fn build_ip(src: IpAddr, dst: IpAddr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total = 20 + payload.len();
            let mut packet = vec![0u8; total];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            packet[6] = 0x40; // DF
            packet[8] = 64;
            packet[9] = protocol;
            packet[12..16].copy_from_slice(&src.octets());
            packet[16..20].copy_from_slice(&dst.octets());
            let checksum = checksum(&packet[..20]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            packet[20..].copy_from_slice(payload);
            packet
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let mut packet = vec![0u8; 40 + payload.len()];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
            packet[6] = protocol;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&src.octets());
            packet[24..40].copy_from_slice(&dst.octets());
            packet[40..].copy_from_slice(payload);
            packet
        }
        _ => Vec::new(),
    }
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_checksum(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    let mut data = Vec::with_capacity(40 + segment.len());
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            data.extend_from_slice(&src.octets());
            data.extend_from_slice(&dst.octets());
            data.push(0);
            data.push(protocol);
            data.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            data.extend_from_slice(&src.octets());
            data.extend_from_slice(&dst.octets());
            data.extend_from_slice(&(segment.len() as u32).to_be_bytes());
            data.extend_from_slice(&[0, 0, 0, protocol]);
        }
        _ => return 0,
    }
    data.extend_from_slice(segment);
    checksum(&data)
}

#[allow(clippy::too_many_arguments)]
fn build_tcp(
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
    options: Option<&[u8]>,
) -> Vec<u8> {
    let options = options.unwrap_or(&[]);
    let header_len = 20 + options.len().div_ceil(4) * 4;
    let mut segment = vec![0u8; header_len + payload.len()];
    segment[0..2].copy_from_slice(&src_port.to_be_bytes());
    segment[2..4].copy_from_slice(&dst_port.to_be_bytes());
    segment[4..8].copy_from_slice(&seq.to_be_bytes());
    segment[8..12].copy_from_slice(&ack.to_be_bytes());
    segment[12] = ((header_len / 4) as u8) << 4;
    segment[13] = flags;
    segment[14..16].copy_from_slice(&window.to_be_bytes());
    segment[20..20 + options.len()].copy_from_slice(options);
    segment[header_len..].copy_from_slice(payload);
    let sum = pseudo_checksum(src, dst, PROTO_TCP, &segment);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    build_ip(src, dst, PROTO_TCP, &segment)
}

struct ParsedTcp {
    src_port: u16,
    dst_port: u16,
    inner: TcpSegment,
}

fn parse_tcp(segment: &[u8]) -> Option<ParsedTcp> {
    if segment.len() < 20 {
        return None;
    }
    let header_len = (segment[12] >> 4) as usize * 4;
    if header_len < 20 || segment.len() < header_len {
        return None;
    }
    let mut mss = None;
    let mut wscale = None;
    let mut options = &segment[20..header_len];
    while !options.is_empty() {
        match options[0] {
            0 => break,
            1 => options = &options[1..],
            kind => {
                if options.len() < 2 {
                    break;
                }
                let len = options[1] as usize;
                if len < 2 || options.len() < len {
                    break;
                }
                match kind {
                    2 if len == 4 => {
                        mss = Some(u16::from_be_bytes([options[2], options[3]]));
                    }
                    3 if len == 3 => {
                        wscale = Some(options[2].min(14));
                    }
                    _ => {}
                }
                options = &options[len..];
            }
        }
    }
    Some(ParsedTcp {
        src_port: u16::from_be_bytes([segment[0], segment[1]]),
        dst_port: u16::from_be_bytes([segment[2], segment[3]]),
        inner: TcpSegment {
            seq: u32::from_be_bytes(segment[4..8].try_into().ok()?),
            ack: u32::from_be_bytes(segment[8..12].try_into().ok()?),
            flags: segment[13],
            window: u16::from_be_bytes([segment[14], segment[15]]),
            payload: segment[header_len..].to_vec(),
            mss,
            wscale,
        },
    })
}

fn build_udp(src: IpAddr, dst: IpAddr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut segment = vec![0u8; 8 + payload.len()];
    segment[0..2].copy_from_slice(&src_port.to_be_bytes());
    segment[2..4].copy_from_slice(&dst_port.to_be_bytes());
    segment[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    segment[8..].copy_from_slice(payload);
    let mut sum = pseudo_checksum(src, dst, PROTO_UDP, &segment);
    if sum == 0 {
        sum = 0xffff;
    }
    segment[6..8].copy_from_slice(&sum.to_be_bytes());
    build_ip(src, dst, PROTO_UDP, &segment)
}

fn parse_udp(segment: &[u8]) -> Option<(u16, u16, &[u8])> {
    if segment.len() < 8 {
        return None;
    }
    let len = u16::from_be_bytes([segment[4], segment[5]]) as usize;
    if len < 8 || len > segment.len() {
        return None;
    }
    Some((
        u16::from_be_bytes([segment[0], segment[1]]),
        u16::from_be_bytes([segment[2], segment[3]]),
        &segment[8..len],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared() -> TcpShared {
        TcpShared {
            write_space: Notify::new(),
            closed: AtomicBool::new(false),
            write_waker: StdMutex::new(None),
            send_queued_bytes: AtomicUsize::new(0),
        }
    }

    #[test]
    fn poll_write_empty_is_ready_zero() {
        let (write_tx, _write_rx) = mpsc::channel::<WriteEvent>(1);
        let (_app_tx, app_rx) = mpsc::channel::<Vec<u8>>(1);
        let mut stream = WgTcpStream {
            read_rx: app_rx,
            read_buffer: Vec::new(),
            read_pos: 0,
            write_tx,
            shared: Arc::new(shared()),
            write_closed: false,
        };
        let waker = std::task::Waker::noop();
        let mut cx = TaskContext::from_waker(waker);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, &[]),
            Poll::Ready(Ok(0))
        ));
    }

    #[test]
    fn send_budget_caps_and_releases() {
        let shared = shared();
        // Reserve in 64 KiB chunks until the cap is hit.
        let mut total = 0;
        loop {
            let granted = shared.try_reserve_send(64 * 1024);
            if granted == 0 {
                break;
            }
            total += granted;
        }
        assert_eq!(total, MAX_SEND_BUFFER_BYTES);
        assert_eq!(shared.try_reserve_send(1), 0, "budget exhausted");
        // ACK release reopens exactly that much budget.
        shared.release_send(1000);
        assert_eq!(shared.try_reserve_send(64 * 1024), 1000);
        assert_eq!(shared.try_reserve_send(1), 0);
        // Over-release saturates at zero, never underflows.
        shared.release_send(usize::MAX);
        assert_eq!(
            shared.try_reserve_send(MAX_SEND_BUFFER_BYTES),
            MAX_SEND_BUFFER_BYTES
        );
    }
    #[test]
    fn udp_flow_allocation_skips_colliding_local_port() {
        let (outbound_tx, _outbound_rx) = mpsc::channel::<Vec<u8>>(1);
        let local_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let stack = Stack::new(vec![local_ip], 1280, outbound_tx);
        // Occupy the port the allocator will hand out first
        // (counter starts at 32768), as a wrapped counter
        // colliding with a live associate flow would.
        let (other_tx, _other_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1);
        let existing = FlowKey {
            local: SocketAddr::new(local_ip, 32768),
            remote: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        };
        stack.udp.lock().unwrap().insert(existing, other_tx.clone());
        let (reply_tx, _reply_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(1);
        let key = stack
            .allocate_udp_flow(local_ip, &reply_tx)
            .expect("allocation must retry past the collision");
        assert_ne!(key.local, existing.local);
        // The pre-existing flow was not evicted or stolen.
        let table = stack.udp.lock().unwrap();
        assert!(
            table
                .get(&existing)
                .is_some_and(|sender| sender.same_channel(&other_tx))
        );
        assert!(
            table
                .get(&key)
                .is_some_and(|sender| sender.same_channel(&reply_tx))
        );
        assert_eq!(table.len(), 2);
    }
}
