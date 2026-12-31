use super::auth::{self, derive_blind_key, handshake_key, xor_32};
use super::config::{
    FluxCertMode, FluxSecurityMode, FluxServerConfig, FluxTransportKind, parse_flux_x25519_key,
};
use super::frame::{
    DEFAULT_STREAM_WINDOW_BYTES, FluxFrame, MAX_FLUX_CHUNK_LEN, RST_MIGRATE_UNKNOWN,
    RST_REMOTE_RESET, RST_STREAM_CLOSED, RecvOffsetAssembler, SendWindowBuffer,
    push_coalesced_frame,
};
use super::transport::{
    FluxChannelGuard, FluxFrameReader, FluxFrameWriter, PreparedStreamListener,
    bind_server_tcp_listener, bind_server_udp_socket, build_server_quic_endpoint,
    split_boxed_stream_with_binding, split_quic_channel,
};
use crate::core::{CoreSession, ProxyCore};
use crate::listener::{self, ListenerStopToken};
use crate::protocol::{ProxyTarget, canonicalize_socket_addr, constant_time_eq};
use crate::replay_cache::{ReplayCache, ReplayError};
use crate::socket_protect;
use crate::socks;
use crate::udp_fragments::{FragmentPayload, MAX_PENDING_PACKETS};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use x25519_dalek::{PublicKey, StaticSecret};

const MAX_UDP_SLICE_BYTES: usize = 1100;
const SESSION_ORPHAN_GRACE: Duration = super::config::SESSION_RESUME_TIMEOUT;
const UDP_ASSOC_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const UDP_FRAG_TIMEOUT: Duration = Duration::from_secs(20);
const CLOSED_STREAM_RING_CAP: usize = 512;
const WRITER_BATCH_MAX: usize = 64;
/// Max consecutive prio frames the channel writer takes while
/// stream frames are also queued. Prio-first batch filling let
/// a sustained Ping/Ack flood starve stream data indefinitely;
/// the quota guarantees stream frames a share of every batch.
const WRITER_PRIO_BURST_MAX: usize = 8;
/// Bounded per-channel UDP dispatch queue between the channel
/// reader and its UDP workers. Datagrams beyond the bound are
/// dropped (UDP semantics) instead of stalling the reader or
/// spawning unbounded tasks.
const UDP_DISPATCH_QUEUE: usize = 64;
const UDP_DISPATCH_WORKERS: usize = 4;
const STREAM_EVENT_BURST_MAX: usize = 32;
const MAX_STREAMS_PER_SESSION: usize = 1024;
const MAX_UDP_ASSOCS_PER_SESSION: usize = 256;
const MAX_CHANNELS_PER_SESSION: usize = 32;
/// Sessions are client-chosen ids; without a per-user cap one
/// user could accumulate sessions to multiply every per-session
/// limit (streams/channels/UDP assocs) and the device count.
/// 16 concurrent client instances per user is generous.
const MAX_SESSIONS_PER_USER: usize = 16;
const MAX_SESSIONS_TOTAL: usize = 8192;
/// Byte budget for one channel's stream-frame queue. Frame-count
/// bounds alone allowed 512 x 60 KiB = ~30 MiB queued per channel.
const CHANNEL_STREAM_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const CHANNEL_STREAM_QUEUE_FRAMES: usize = 128;
/// Per-stream queued uplink event budget (bytes + events). The
/// reader dispatches with try_send and resets a stream that
/// exceeds it instead of blocking the whole channel behind one
/// stalled stream (head-of-line blocking for Ping/UDP/other
/// streams).
const STREAM_EVENT_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const STREAM_EVENT_QUEUE_EVENTS: usize = 1024;
/// Uplink bytes buffered while the target dial is in flight.
const MAX_BUFFERED_DIAL_BYTES: usize = 4 * 1024 * 1024;
const HELLO_RATE_WINDOW_SECS: u64 = 60;
const HELLO_RATE_MAX_PER_USER: usize = 256;
/// audit16 L28: a channel with no inbound frame for this long is
/// closed so half-open corpses cannot pin all 32 channel slots.
/// Live clients probe silent active channels with Ping, and an
/// idle pooled channel is cheap to re-open / migrate away from.
const CHANNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
/// audit16 M1: migration retransmit serves allowed in a rolling
/// 1s window. The audit15 single-serve gate stranded a legit
/// double migration whose retransmit had queued into a channel
/// that then died; a small burst (own client retries 3x) plus
/// the download limiter on retransmit bytes bounds replay.
const MIGRATE_SERVE_BURST: usize = 3;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Session state is owned by the node controller and survives listener replacement.
#[derive(Clone)]
pub struct FluxServerState {
    registry: Arc<FluxServerRegistry>,
}

impl FluxServerState {
    pub fn new(core: ProxyCore, udp_enabled: bool) -> Self {
        Self {
            registry: Arc::new(FluxServerRegistry::new(core, udp_enabled)),
        }
    }
}

pub struct RunningFluxServer {
    tcp_addrs: Vec<SocketAddr>,
    udp_addrs: Vec<SocketAddr>,
    stop: ListenerStopToken,
    tasks: JoinSet<Result<()>>,
    registry: Arc<FluxServerRegistry>,
    cancel_on_stop: bool,
}

impl Drop for RunningFluxServer {
    fn drop(&mut self) {
        self.stop.stop();
        if self.cancel_on_stop {
            self.registry.core.cancel_all_sessions();
        }
        self.tasks.abort_all();
    }
}

impl RunningFluxServer {
    pub fn tcp_addrs(&self) -> &[SocketAddr] {
        &self.tcp_addrs
    }

    pub fn udp_addrs(&self) -> &[SocketAddr] {
        &self.udp_addrs
    }

    pub fn stop(&self) {
        self.stop.stop();
    }

    pub async fn wait(mut self) -> Result<()> {
        while let Some(res) = self.tasks.join_next().await {
            match res {
                Ok(Ok(())) => {
                    if self.stop.is_stopped() {
                        continue;
                    }
                }
                Ok(Err(err)) => {
                    self.stop.stop();
                    self.tasks.shutdown().await;
                    return Err(err);
                }
                Err(join_err) if join_err.is_cancelled() => {}
                Err(join_err) => {
                    self.stop.stop();
                    self.tasks.shutdown().await;
                    return Err(anyhow::anyhow!("Flux server listener panicked: {join_err}"));
                }
            }
        }
        Ok(())
    }
}

pub async fn run_flux_server(config: FluxServerConfig) -> Result<()> {
    ensure!(
        !config.key.trim().is_empty() || config.users.iter().any(|user| !user.trim().is_empty()),
        "Flux server requires a key or at least one user"
    );
    let core = ProxyCore::from_credentials(&config.key, &config.users);
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    run_flux_server_with_core(config, core).await
}

pub async fn run_flux_server_with_core(config: FluxServerConfig, core: ProxyCore) -> Result<()> {
    run_flux_server_with_core_until(config, core, ListenerStopToken::new()).await
}

pub async fn run_flux_server_with_core_until(
    config: FluxServerConfig,
    core: ProxyCore,
    stop: ListenerStopToken,
) -> Result<()> {
    let running = start_flux_server_with_core_and_stop(config, core, stop)?;
    running.wait().await
}

pub fn start_flux_server_with_core(
    config: FluxServerConfig,
    core: ProxyCore,
) -> Result<RunningFluxServer> {
    start_flux_server_with_core_and_stop(config, core, ListenerStopToken::new())
}

pub fn start_flux_server_with_core_and_stop(
    config: FluxServerConfig,
    core: ProxyCore,
    stop: ListenerStopToken,
) -> Result<RunningFluxServer> {
    crate::server_routing::attach_standalone_private_block(
        &core,
        config.allow_private_destinations,
    );
    let state = FluxServerState::new(core, config.udp);
    let mut running = start_flux_server_with_state(config, &state, stop)?;
    running.cancel_on_stop = true;
    Ok(running)
}

pub fn start_flux_server_with_state(
    config: FluxServerConfig,
    state: &FluxServerState,
    stop: ListenerStopToken,
) -> Result<RunningFluxServer> {
    config.validate()?;
    let registry = state.registry.clone();
    registry.udp_enabled.store(config.udp, Ordering::Release);

    let mut explicit_v4_ports = HashSet::<(u16, bool)>::new();
    for listener in &config.listeners {
        if listener.listen_ip.is_ipv4() {
            let is_udp = listener.transport == FluxTransportKind::Udp;
            for port in &listener.ports {
                explicit_v4_ports.insert((*port, is_udp));
            }
        }
    }

    let mut tcp_addrs = Vec::new();
    let mut udp_addrs = Vec::new();
    let mut tasks = JoinSet::<Result<()>>::new();

    for listener_cfg in config.listeners {
        match listener_cfg.transport {
            FluxTransportKind::Udp => {
                let private_key = match listener_cfg.security {
                    FluxSecurityMode::Obfs => Some(parse_flux_x25519_key(
                        listener_cfg
                            .private_key
                            .as_deref()
                            .context("missing Flux UDP server private_key")?,
                    )?),
                    // TLS + private_key: DH-masked credential (see
                    // config.rs origin_plain requirement).
                    FluxSecurityMode::Tls => listener_cfg
                        .private_key
                        .as_deref()
                        .map(parse_flux_x25519_key)
                        .transpose()?,
                };
                let require_tls_binding = listener_cfg.security == FluxSecurityMode::Tls;
                for port in &listener_cfg.ports {
                    let bind_addr = SocketAddr::new(listener_cfg.listen_ip, *port);
                    let v6_only = explicit_v4_ports.contains(&(*port, true));
                    let udp_std = bind_server_udp_socket(bind_addr, v6_only)?;
                    let endpoint = build_server_quic_endpoint(&listener_cfg, udp_std)?;
                    let local_addr = endpoint.local_addr()?;
                    udp_addrs.push(local_addr);
                    tracing::info!(
                        "Flux QUIC listener {} bound on {}/udp",
                        listener_cfg.id,
                        local_addr
                    );
                    let reg = registry.clone();
                    let stop_token = stop.clone();
                    tasks.spawn(async move {
                        run_quic_listener_loop(
                            endpoint,
                            private_key,
                            require_tls_binding,
                            reg,
                            stop_token,
                        )
                        .await
                    });
                }
            }
            FluxTransportKind::Tcp | FluxTransportKind::Http => {
                let private_key = match listener_cfg.security {
                    FluxSecurityMode::Obfs => Some(parse_flux_x25519_key(
                        listener_cfg
                            .private_key
                            .as_deref()
                            .context("missing Flux server private_key")?,
                    )?),
                    FluxSecurityMode::Tls => listener_cfg
                        .private_key
                        .as_deref()
                        .map(parse_flux_x25519_key)
                        .transpose()?,
                };
                let require_tls_binding = listener_cfg.security == FluxSecurityMode::Tls
                    && listener_cfg.cert_mode != FluxCertMode::OriginPlain;
                let prepared = PreparedStreamListener::prepare(listener_cfg.clone())?;
                for port in &listener_cfg.ports {
                    let bind_addr = SocketAddr::new(listener_cfg.listen_ip, *port);
                    let v6_only = explicit_v4_ports.contains(&(*port, false));
                    let tcp_listener = bind_server_tcp_listener(bind_addr, v6_only)?;
                    let local_addr = tcp_listener.local_addr()?;
                    tcp_addrs.push(local_addr);
                    tracing::info!(
                        "Flux {:?} listener {} bound on {}/tcp",
                        listener_cfg.transport,
                        listener_cfg.id,
                        local_addr
                    );
                    let reg = registry.clone();
                    let stop_token = stop.clone();
                    let prepared_clone = prepared.clone();
                    tasks.spawn(async move {
                        run_stream_listener_loop(
                            tcp_listener,
                            prepared_clone,
                            private_key,
                            require_tls_binding,
                            reg,
                            stop_token,
                        )
                        .await
                    });
                }
            }
        }
    }

    let reaper_reg = registry.clone();
    let reaper_stop = stop.clone();
    tasks.spawn(async move {
        loop {
            tokio::select! {
                _ = reaper_stop.stopped() => return Ok(()),
                _ = tokio::time::sleep(Duration::from_secs(10)) => {
                    reaper_reg.reap_idle_sessions().await;
                }
            }
        }
    });

    Ok(RunningFluxServer {
        tcp_addrs,
        udp_addrs,
        stop,
        tasks,
        registry,
        cancel_on_stop: false,
    })
}

async fn run_quic_listener_loop(
    endpoint: quinn::Endpoint,
    private_key: Option<[u8; 32]>,
    require_tls_binding: bool,
    registry: Arc<FluxServerRegistry>,
    stop: ListenerStopToken,
) -> Result<()> {
    loop {
        let incoming = tokio::select! {
            _ = stop.stopped() => {
                endpoint.close(quinn::VarInt::from_u32(0), b"flux server stopped");
                let _ = tokio::time::timeout(Duration::from_millis(50), endpoint.wait_idle()).await;
                let dummy_bind: SocketAddr = match endpoint.local_addr() {
                    Ok(addr) if addr.is_ipv6() => "[::1]:0".parse().unwrap(),
                    _ => "127.0.0.1:0".parse().unwrap(),
                };
                if let Ok(eph1) = socket_protect::bind_udp_std(dummy_bind) {
                    let _ = endpoint.rebind(eph1);
                }
                if let Ok(eph2) = socket_protect::bind_udp_std(dummy_bind) {
                    let _ = endpoint.rebind(eph2);
                }
                drop(endpoint);
                tokio::task::yield_now().await;
                return Ok(());
            }
            next = endpoint.accept() => match next {
                Some(inc) => inc,
                None => return Ok(()),
            }
        };
        let Some(admission) = crate::admission::try_admit(incoming.remote_address()) else {
            incoming.refuse();
            continue;
        };
        let reg = registry.clone();
        tokio::spawn(async move {
            let _admission = admission;
            let connection =
                match tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, incoming).await {
                    Ok(Ok(conn)) => conn,
                    Ok(Err(err)) => {
                        tracing::debug!("Flux QUIC handshake failed: {err:#}");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!("Flux QUIC handshake timed out");
                        return;
                    }
                };
            let peer_addr = connection.remote_address();
            let (send, recv) =
                match tokio::time::timeout(Duration::from_secs(10), connection.accept_bi()).await {
                    Ok(Ok(pair)) => pair,
                    _ => return,
                };
            let (reader, writer, guard) = split_quic_channel(send, recv, connection, None);
            if let Err(err) = handle_server_channel(
                reader,
                writer,
                guard,
                peer_addr,
                FluxTransportKind::Udp,
                private_key,
                require_tls_binding,
                reg,
            )
            .await
            {
                tracing::debug!("Flux QUIC channel {peer_addr} ended: {err:#}");
            }
        });
    }
}

async fn run_stream_listener_loop(
    listener: tokio::net::TcpListener,
    prepared: PreparedStreamListener,
    private_key: Option<[u8; 32]>,
    require_tls_binding: bool,
    registry: Arc<FluxServerRegistry>,
    stop: ListenerStopToken,
) -> Result<()> {
    loop {
        let (stream, peer_addr) = tokio::select! {
            _ = stop.stopped() => return Ok(()),
            accepted = listener::accept_client(&listener) => match accepted {
                Ok(pair) => pair,
                Err(listener::AcceptError::Cancelled) => return Ok(()),
                Err(listener::AcceptError::Io(err)) => {
                    return Err(err).context("accept Flux TCP client");
                }
            }
        };
        let Some(admission) = crate::admission::try_admit(peer_addr) else {
            continue;
        };
        let prepared = prepared.clone();
        let reg = registry.clone();
        tokio::spawn(async move {
            let _admission = admission;
            let transport_kind = prepared.config.transport;
            let res = prepared
                .accept_and_serve(stream, move |boxed_stream, static_binding| {
                    let reg = reg.clone();
                    async move {
                        let (reader, writer, guard) =
                            split_boxed_stream_with_binding(boxed_stream, static_binding);
                        handle_server_channel(
                            reader,
                            writer,
                            guard,
                            peer_addr,
                            transport_kind,
                            private_key,
                            require_tls_binding,
                            reg,
                        )
                        .await
                    }
                })
                .await;
            if let Err(err) = res {
                tracing::debug!("Flux stream channel {peer_addr} ended: {err:#}");
            }
        });
    }
}

struct ServerChannelHandle {
    #[allow(dead_code)]
    uid: u64,
    transport: FluxTransportKind,
    prio_tx: mpsc::Sender<FluxFrame>,
    stream_tx: mpsc::Sender<FluxFrame>,
    /// Payload bytes reserved for stream_tx: senders reserve
    /// atomically before queueing (rolling back on failure),
    /// the writer loop decrements as it pops frames and
    /// notifies waiters. Reservation-before-visibility is what
    /// keeps a pop from subtracting unreserved bytes.
    stream_queued_bytes: std::sync::atomic::AtomicUsize,
    stream_space: Arc<tokio::sync::Notify>,
    dead: AtomicBool,
    /// audit18 L04: inserted into the session table before
    /// SessionOk/writer confirmation for cap reservation;
    /// not pickable for downlink until ready.
    ready: AtomicBool,
    guard: Arc<FluxChannelGuard>,
}

fn flux_frame_payload_len(frame: &FluxFrame) -> usize {
    match frame {
        FluxFrame::StreamData { payload, .. } => payload.len(),
        FluxFrame::UdpDatagram { payload, .. } => payload.len(),
        FluxFrame::StreamOpen {
            initial_payload, ..
        } => initial_payload.len(),
        FluxFrame::Ping { padding, .. } | FluxFrame::Pong { padding, .. } => padding.len(),
        _ => 0,
    }
}

impl ServerChannelHandle {
    fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire) && !self.is_dead()
    }

    fn mark_dead(&self) {
        self.dead.store(true, Ordering::Release);
        self.guard.close();
        self.stream_space.notify_waiters();
    }

    fn note_stream_frame_popped(&self, frame: &FluxFrame) {
        let len = flux_frame_payload_len(frame);
        if len > 0 {
            self.stream_queued_bytes.fetch_sub(len, Ordering::AcqRel);
        }
        self.stream_space.notify_waiters();
    }

    fn send_prio(&self, frame: FluxFrame) -> bool {
        // Bounded queue: droppable Pong/StreamAck frames drop
        // under congestion; a non-droppable frame that cannot
        // queue returns false so the caller migrates/fails
        // instead of blackholing. See frame::try_send_prio.
        !self.is_dead() && super::frame::try_send_prio(&self.prio_tx, frame)
    }

    // Err returns the frame itself for migration requeue; boxing it
    // would allocate on every full-queue send.
    #[allow(clippy::result_large_err)]
    fn try_send_stream(&self, frame: FluxFrame) -> std::result::Result<(), Option<FluxFrame>> {
        if self.is_dead() {
            return Err(None);
        }
        let len = flux_frame_payload_len(&frame);
        // Reserve the byte budget atomically BEFORE the frame
        // becomes visible in the channel. The old order
        // (load-check, try_send, then fetch_add) let the writer
        // pop the frame and fetch_sub in note_stream_frame_popped
        // before the sender's fetch_add landed, underflowing the
        // counter to ~usize::MAX and rejecting every later frame
        // for the life of the channel; the load-then-add check
        // also let concurrent senders overshoot the budget.
        // Reserving first makes the budget check atomic (each
        // sender sees every earlier reservation in `prev`) and
        // guarantees a pop only ever subtracts bytes already
        // reserved. A single frame larger than the whole budget
        // is still admitted when nothing is queued (prev == 0)
        // so progress is always possible.
        if len > 0 {
            let prev = self.stream_queued_bytes.fetch_add(len, Ordering::AcqRel);
            if prev > 0 && prev.saturating_add(len) > CHANNEL_STREAM_QUEUE_BYTES {
                self.rollback_stream_reservation(len, false);
                return Err(Some(frame));
            }
        }
        match self.stream_tx.try_send(frame) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(returned)) => {
                self.rollback_stream_reservation(len, false);
                Err(Some(returned))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.rollback_stream_reservation(len, true);
                Err(None)
            }
        }
    }

    /// Undo a byte-budget reservation whose frame never queued.
    ///
    /// Wakeup discipline is the subtle part. send_stream enables
    /// its Notify waiter BEFORE try_send_stream, so a rollback
    /// that unconditionally notify_waiters() wakes the very
    /// sender that just failed: it retries, fails, rolls back,
    /// wakes itself... a 100% CPU spin that never parks and
    /// starves the writer pop that would free space (observed:
    /// channel_queue_tests livelocked at 100% CPU).
    ///
    /// Rollback therefore does not notify, and none is needed:
    /// - Full: the queue holds real frames; the writer's pop
    ///   notifies (note_stream_frame_popped always notifies,
    ///   even for zero-payload frames).
    /// - Budget reject: prev > 0 means other bytes are held by
    ///   queued frames (pop notifies) or in-flight reservations.
    ///   The first reserver against an empty counter is always
    ///   admitted, so at least one in-flight holder resolves by
    ///   queueing (pop notifies), Full (queue full, pop
    ///   notifies), or Closed (notifies below). A parked waiter
    ///   is thus always woken by a real space-freeing event.
    /// - Closed (`wake_waiters`): parked waiters must learn the
    ///   channel is gone; the failing sender exits instead of
    ///   parking, so this notify cannot self-wake-spin.
    fn rollback_stream_reservation(&self, len: usize, wake_waiters: bool) {
        if len > 0 {
            self.stream_queued_bytes.fetch_sub(len, Ordering::AcqRel);
        }
        if wake_waiters {
            self.stream_space.notify_waiters();
        }
    }

    async fn send_stream(&self, frame: FluxFrame) -> bool {
        let mut frame = frame;
        loop {
            if self.is_dead() {
                return false;
            }
            // Register the waiter BEFORE trying to send. The old
            // order (try_send, then build notified()) lost the
            // wakeup when the writer popped a frame and called
            // notify_waiters() in between: notify_waiters has no
            // permit, so this sender parked until some later pop
            // that might never come. Enabling first means any
            // pop after this point wakes us, and a pop before it
            // is visible to the try_send that follows. (The
            // client side avoids the same trap with reserve()
            // permits; the byte budget here needs the Notify.)
            let notified = self.stream_space.clone().notified_owned();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            match self.try_send_stream(frame) {
                Ok(()) => return true,
                Err(None) => return false,
                Err(Some(returned)) => {
                    frame = returned;
                    tokio::select! {
                        _ = self.guard.closed() => return false,
                        _ = &mut notified => {}
                    }
                }
            }
        }
    }
}

enum ServerStreamEvent {
    Data {
        epoch: u32,
        offset: u64,
        payload: Bytes,
        reply_ch: Arc<ServerChannelHandle>,
    },
    Ack {
        ack_offset: u64,
    },
    Migrate {
        epoch: u32,
        client_rx_offset: u64,
        new_ch: Arc<ServerChannelHandle>,
    },
    Fin {
        epoch: u32,
        final_offset: u64,
    },
    /// Duplicate StreamOpen on a newer channel: adopt its
    /// epoch/channel if inside the accepted window (pure
    /// downlink streams otherwise keep replying on a dead
    /// channel). Stale epochs are ignored; over-window jump
    /// epochs RST (audit13 L-01).
    AdoptChannel {
        epoch: u32,
        new_ch: Arc<ServerChannelHandle>,
    },
    Rst,
}

struct ServerUdpFragmentEntry {
    target: ProxyTarget,
    created_at: Instant,
    fragments: FragmentPayload,
}

struct ServerUdpAssoc {
    socket: Arc<crate::server_routing::RoutedUdpSocket>,
    preferred_ch: StdMutex<Arc<ServerChannelHandle>>,
    last_seen: StdMutex<Instant>,
    recv_task: StdMutex<Option<JoinHandle<()>>>,
    /// Set when the recv task exits (error/idle/cancel). A dead
    /// assoc left in the table blackholed downlink forever
    /// because sends kept refreshing last_seen.
    dead: AtomicBool,
    /// Bounds spawned downlink charge/send tasks so a limiter
    /// wait cannot stall the recv loop (M-02) nor spawn without
    /// limit; excess datagrams drop unbilled (UDP semantics).
    downlink_permits: Arc<Semaphore>,
}

impl Drop for ServerUdpAssoc {
    fn drop(&mut self) {
        if let Some(handle) = self
            .recv_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            handle.abort();
        }
    }
}

/// Stream event sender with queued byte/event accounting so the
/// channel reader can bound per-stream queueing without awaiting
/// (which head-of-line blocked the whole channel).
#[derive(Clone)]
struct StreamEventSender {
    tx: mpsc::Sender<ServerStreamEvent>,
    queued_bytes: Arc<std::sync::atomic::AtomicUsize>,
    queued_events: Arc<std::sync::atomic::AtomicUsize>,
    /// Target the stream was opened with; a duplicate
    /// StreamOpen naming a different target is a protocol
    /// error, not a retransmit to silently re-route.
    target: Option<ProxyTarget>,
}

fn stream_event_payload_len(event: &ServerStreamEvent) -> usize {
    match event {
        ServerStreamEvent::Data { payload, .. } => payload.len(),
        _ => 0,
    }
}

impl StreamEventSender {
    fn same_identity(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.queued_bytes, &other.queued_bytes)
    }

    /// Queue without awaiting. Returns false when the stream's
    /// budget is exhausted or the stream task is gone; the
    /// caller resets the stream instead of stalling the channel.
    fn try_dispatch(&self, event: ServerStreamEvent) -> bool {
        let len = stream_event_payload_len(&event);
        // Reserve both budgets atomically before the event
        // becomes visible in the channel, rolling back on
        // rejection/failure. The old load-check / try_send /
        // fetch_add order let the stream task receive the event
        // and note_received-subtract before the adds landed,
        // underflowing both counters (same defect class as the
        // channel stream queue), and let concurrent dispatchers
        // overshoot both budgets.
        let prev_events = self.queued_events.fetch_add(1, Ordering::AcqRel);
        let prev_bytes = self.queued_bytes.fetch_add(len, Ordering::AcqRel);
        if prev_events >= STREAM_EVENT_QUEUE_EVENTS
            || prev_bytes.saturating_add(len) > STREAM_EVENT_QUEUE_BYTES
        {
            self.rollback_dispatch_reservation(len);
            return false;
        }
        match self.tx.try_send(event) {
            Ok(()) => true,
            Err(_) => {
                self.rollback_dispatch_reservation(len);
                false
            }
        }
    }

    fn rollback_dispatch_reservation(&self, len: usize) {
        self.queued_bytes.fetch_sub(len, Ordering::AcqRel);
        self.queued_events.fetch_sub(1, Ordering::AcqRel);
    }

    fn note_received(&self, event: &ServerStreamEvent) {
        self.queued_bytes
            .fetch_sub(stream_event_payload_len(event), Ordering::AcqRel);
        self.queued_events.fetch_sub(1, Ordering::AcqRel);
    }
}

struct FluxServerSession {
    cred_hash: [u8; 32],
    core_session: CoreSession,
    /// Normalized device IPs already accounted for this session:
    /// the primary core session's peer, every aux session's peer,
    /// and migration peers admitted without an aux session (see
    /// `reuse_session`). A channel arriving from an IP outside
    /// this set must re-run the device gate instead of silently
    /// inheriting the first peer's accounting.
    peer_ips: StdMutex<HashSet<String>>,
    /// Extra core sessions kept alive purely so additional peer
    /// IPs of this Flux session count toward the device limit
    /// and the alive IP list. Dropped with the session.
    aux_sessions: StdMutex<Vec<CoreSession>>,
    channels: StdMutex<HashMap<u64, Arc<ServerChannelHandle>>>,
    streams: StdMutex<HashMap<u32, StreamEventSender>>,
    closed_streams: StdMutex<(VecDeque<u32>, HashSet<u32>)>,
    udp_assocs: Mutex<HashMap<u32, Arc<ServerUdpAssoc>>>,
    udp_fragments: Mutex<HashMap<(u32, u32), ServerUdpFragmentEntry>>,
    next_udp_packet_id: AtomicU32,
    last_active_secs: AtomicU64,
    /// audit15 L-32: per-id unknown-RST rate limit plus a
    /// global burst window, so one id's flood cannot starve
    /// other ids' RSTs (was a single session-wide slot).
    last_unknown_rst: StdMutex<(HashMap<u32, Instant>, VecDeque<Instant>)>,
    /// audit18 L30 + audit19 M2: session-level Pong echo
    /// token bucket (burst = one probe round, refill scales
    /// with capacity: max(10, 2*capacity)/s).
    pong_budget: StdMutex<super::PongBudget>,
}

impl FluxServerSession {
    fn touch(&self) {
        self.last_active_secs
            .store(now_unix_secs(), Ordering::Relaxed);
    }

    /// Identity-aware close (audit14 L-02): only remove/mark
    /// when the table entry is still this sender (or already
    /// gone). A late-finishing old task must not delete or
    /// closed-ring a reopened stream reusing the id.
    fn mark_stream_closed_if(&self, stream_id: u32, sender: &StreamEventSender) {
        // audit15 L-04: hold the streams lock across the ring
        // insert (lock order streams -> closed everywhere), so
        // a reopen cannot slip between remove and ring insert
        // and get its live id ringed as closed.
        let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
        match streams.get(&stream_id) {
            Some(current) if !current.same_identity(sender) => return,
            _ => {
                streams.remove(&stream_id);
            }
        }
        let mut closed = self
            .closed_streams
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if closed.1.insert(stream_id) {
            closed.0.push_back(stream_id);
            while closed.0.len() > CLOSED_STREAM_RING_CAP {
                if let Some(evicted) = closed.0.pop_front() {
                    closed.1.remove(&evicted);
                }
            }
        }
    }

    fn is_stream_closed(&self, stream_id: u32) -> bool {
        // A live stream wins over a stale ring entry (audit15
        // L-04): never RST a healthy stream as closed.
        if self
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&stream_id)
        {
            return false;
        }
        self.closed_streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .contains(&stream_id)
    }

    fn pick_downlink_channel(
        &self,
        preferred: &Arc<ServerChannelHandle>,
    ) -> Option<Arc<ServerChannelHandle>> {
        if preferred.is_ready() {
            return Some(preferred.clone());
        }
        let channels = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        channels
            .values()
            .find(|ch| ch.is_ready() && ch.transport == FluxTransportKind::Udp)
            .or_else(|| channels.values().find(|ch| ch.is_ready()))
            .cloned()
    }
}

struct FluxServerRegistry {
    core: ProxyCore,
    udp_enabled: AtomicBool,
    hello_replay: ReplayCache<[u8; 48]>,
    hello_rate: StdMutex<HashMap<[u8; 32], (Instant, usize)>>,
    sessions: Mutex<HashMap<[u8; 16], Arc<FluxServerSession>>>,
    next_channel_uid: AtomicU64,
}

impl FluxServerRegistry {
    fn new(core: ProxyCore, udp_enabled: bool) -> Self {
        Self {
            core,
            udp_enabled: AtomicBool::new(udp_enabled),
            hello_replay: ReplayCache::new(
                Duration::from_secs(auth::HELLO_REPLAY_TTL_SECS),
                65_536,
            ),
            hello_rate: StdMutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            next_channel_uid: AtomicU64::new(1),
        }
    }

    fn check_hello_rate(&self, cred_hash: &[u8; 32]) -> Result<()> {
        let now = Instant::now();
        let mut guard = self.hello_rate.lock().unwrap_or_else(|e| e.into_inner());
        // audit28: full-table retain at most when the table
        // grows past a fresh 1024 boundary, not per hello.
        if guard.len() > 4096 && guard.len().is_multiple_of(1024) {
            guard.retain(|_, (start, _)| {
                now.saturating_duration_since(*start) < Duration::from_secs(HELLO_RATE_WINDOW_SECS)
            });
        }
        let entry = guard.entry(*cred_hash).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= Duration::from_secs(HELLO_RATE_WINDOW_SECS) {
            *entry = (now, 1);
            return Ok(());
        }
        ensure!(
            entry.1 < HELLO_RATE_MAX_PER_USER,
            "Flux SessionHello per-user rate limit exceeded"
        );
        entry.1 += 1;
        Ok(())
    }

    async fn get_or_open_session(
        &self,
        session_id: [u8; 16],
        cred_hash: [u8; 32],
        peer_addr: SocketAddr,
    ) -> Result<Arc<FluxServerSession>> {
        let peer_ip = crate::core::normalize_device_ip(canonicalize_socket_addr(peer_addr).ip());
        // Fast path + cap pre-check under the lock; authentication
        // itself runs unlocked so a slow core cannot stall every
        // other session open or the reaper.
        let existing = {
            let mut guard = self.sessions.lock().await;
            match guard.get(&session_id) {
                Some(existing) if !existing.core_session.is_cancelled() => {
                    ensure!(
                        constant_time_eq(&cred_hash, &existing.cred_hash),
                        "Flux session_id credential mismatch"
                    );
                    Some(existing.clone())
                }
                Some(_) => {
                    guard.remove(&session_id);
                    None
                }
                None => None,
            }
        };
        if let Some(existing) = existing {
            return self
                .reuse_session(existing, &cred_hash, peer_addr, peer_ip)
                .await;
        }
        {
            let guard = self.sessions.lock().await;
            self.ensure_session_caps(&guard, &cred_hash)?;
        }
        let core_session = self
            .core
            .authenticate_password_hash_from(&cred_hash, canonicalize_socket_addr(peer_addr))
            .await?;
        let session = Arc::new(FluxServerSession {
            cred_hash,
            core_session,
            peer_ips: StdMutex::new(HashSet::from([peer_ip.clone()])),
            aux_sessions: StdMutex::new(Vec::new()),
            channels: StdMutex::new(HashMap::new()),
            streams: StdMutex::new(HashMap::new()),
            closed_streams: StdMutex::new((VecDeque::new(), HashSet::new())),
            udp_assocs: Mutex::new(HashMap::new()),
            udp_fragments: Mutex::new(HashMap::new()),
            next_udp_packet_id: AtomicU32::new(1),
            last_active_secs: AtomicU64::new(now_unix_secs()),
            last_unknown_rst: StdMutex::new((HashMap::new(), VecDeque::new())),
            pong_budget: StdMutex::new(super::PongBudget::new(MAX_CHANNELS_PER_SESSION)),
        });
        let raced = {
            let mut guard = self.sessions.lock().await;
            match guard.get(&session_id) {
                Some(existing) if !existing.core_session.is_cancelled() => {
                    ensure!(
                        constant_time_eq(&cred_hash, &existing.cred_hash),
                        "Flux session_id credential mismatch"
                    );
                    Some(existing.clone())
                }
                _ => {
                    guard.remove(&session_id);
                    // Recheck caps at insert: concurrent opens all
                    // passed the pre-check.
                    self.ensure_session_caps(&guard, &cred_hash)?;
                    guard.insert(session_id, session.clone());
                    None
                }
            }
        };
        match raced {
            // Lost the insert race: dropping `session` closes its
            // core session, then the winner goes through the same
            // peer recheck as any other reuse.
            Some(existing) => {
                drop(session);
                self.reuse_session(existing, &cred_hash, peer_addr, peer_ip)
                    .await
            }
            None => Ok(session),
        }
    }

    /// Reuse an existing session for a new channel, rechecking
    /// the peer against the device limit. The primary core
    /// session only ever counted the first peer's IP, so a
    /// second device sharing credential + session_id used to
    /// ride that accounting invisibly (alive reported one IP,
    /// the device gate never saw the second).
    ///
    /// A new IP opens an aux core session — running the full
    /// gate (device/session/quota) — and keeps it alive in the
    /// session so the IP stays counted. If the gate rejects but
    /// the session has no live channel, this is a migration
    /// (network switch with the old channel gone), not a second
    /// device: admit without an aux session, since the primary
    /// session still counts one device and rejecting would break
    /// legit roaming at a device limit of 1. The residual: alive
    /// keeps reporting the primary peer after such a migration,
    /// and a second device arriving in the brief window where
    /// the first has no live channel is treated as a migration.
    async fn reuse_session(
        &self,
        existing: Arc<FluxServerSession>,
        cred_hash: &[u8; 32],
        peer_addr: SocketAddr,
        peer_ip: String,
    ) -> Result<Arc<FluxServerSession>> {
        /// Bound aux accounting per session; past this many
        /// distinct peer IPs the session is being shared beyond
        /// any plausible roaming pattern.
        const MAX_AUX_PEER_IPS: usize = 16;
        if existing
            .peer_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&peer_ip)
        {
            existing.touch();
            return Ok(existing);
        }
        match self
            .core
            .authenticate_password_hash_from(cred_hash, canonicalize_socket_addr(peer_addr))
            .await
        {
            Ok(aux) => {
                let mut peer_ips = existing.peer_ips.lock().unwrap_or_else(|e| e.into_inner());
                if peer_ips.insert(peer_ip.clone()) {
                    let mut aux_sessions = existing
                        .aux_sessions
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if aux_sessions.len() >= MAX_AUX_PEER_IPS {
                        peer_ips.remove(&peer_ip);
                        bail!("Flux session peer IP limit reached");
                    }
                    aux_sessions.push(aux);
                }
                // else: a concurrent channel from the same IP
                // already accounted it; dropping `aux` closes the
                // duplicate core session.
                drop(peer_ips);
                existing.touch();
                Ok(existing)
            }
            Err(error) => {
                let has_live_channel = existing
                    .channels
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .values()
                    .any(|channel| !channel.is_dead());
                if has_live_channel {
                    return Err(error);
                }
                // Migration: remember the peer so its next channel
                // does not re-run the gate, but bound the set —
                // a long-lived session roaming through many IPs
                // resets its accounting instead of growing it.
                let mut peer_ips = existing.peer_ips.lock().unwrap_or_else(|e| e.into_inner());
                if peer_ips.len() >= MAX_AUX_PEER_IPS && !peer_ips.contains(&peer_ip) {
                    // Evict one remembered peer (and the oldest
                    // aux accounting session), never the whole
                    // set: clearing reset device accounting for
                    // every previously gated IP at once.
                    if let Some(oldest) = peer_ips.iter().next().cloned() {
                        peer_ips.remove(&oldest);
                    }
                    let mut aux_sessions = existing
                        .aux_sessions
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if aux_sessions.len() >= MAX_AUX_PEER_IPS {
                        aux_sessions.remove(0);
                    }
                }
                peer_ips.insert(peer_ip);
                drop(peer_ips);
                existing.touch();
                Ok(existing)
            }
        }
    }

    fn ensure_session_caps(
        &self,
        sessions: &HashMap<[u8; 16], Arc<FluxServerSession>>,
        cred_hash: &[u8; 32],
    ) -> Result<()> {
        ensure!(
            sessions.len() < MAX_SESSIONS_TOTAL,
            "Flux server session limit reached"
        );
        let mine = sessions
            .values()
            .filter(|session| constant_time_eq(cred_hash, &session.cred_hash))
            .count();
        ensure!(
            mine < MAX_SESSIONS_PER_USER,
            "Flux per-user session limit reached"
        );
        Ok(())
    }

    async fn reap_idle_sessions(&self) {
        let now_secs = now_unix_secs();
        let mut sessions = self.sessions.lock().await;
        let mut expired_ids = Vec::new();
        for (id, session) in sessions.iter() {
            if session.core_session.is_cancelled() {
                expired_ids.push(*id);
                continue;
            }
            let ch_empty = session
                .channels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty();
            let idle_secs =
                now_secs.saturating_sub(session.last_active_secs.load(Ordering::Relaxed));
            if ch_empty && idle_secs >= SESSION_ORPHAN_GRACE.as_secs() {
                expired_ids.push(*id);
            }
        }
        for id in expired_ids {
            if let Some(removed) = sessions.remove(&id) {
                let streams =
                    std::mem::take(&mut *removed.streams.lock().unwrap_or_else(|e| e.into_inner()));
                for (_, sender) in streams {
                    deliver_rst_bounded(sender.tx.clone());
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_server_channel(
    mut reader: FluxFrameReader,
    mut writer: FluxFrameWriter,
    guard: Arc<FluxChannelGuard>,
    peer_addr: SocketAddr,
    transport: FluxTransportKind,
    private_key: Option<[u8; 32]>,
    require_tls_binding: bool,
    registry: Arc<FluxServerRegistry>,
) -> Result<()> {
    let first_frame = tokio::time::timeout(Duration::from_secs(10), reader.read_frame())
        .await
        .context("Flux SessionHello timed out")??
        .context("Flux channel closed before SessionHello")?;
    let FluxFrame::SessionHello {
        session_id,
        client_ephemeral_pub,
        timestamp_secs,
        channel_id,
        blinded_credential,
        client_proof,
    } = first_frame.clone()
    else {
        bail!("expected Flux SessionHello as first frame");
    };

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    ensure!(
        now_secs.abs_diff(timestamp_secs) <= auth::HELLO_CLOCK_SKEW_SECS,
        "Flux SessionHello timestamp outside allowed window"
    );

    let binding = guard.channel_binding()?;
    if require_tls_binding {
        ensure!(binding != [0; 32], "missing Flux TLS channel binding");
    }
    ensure!(
        private_key.is_some() || binding != [0; 32],
        "Flux hello has no credential-mask secret: this listener needs a          private_key (origin_plain) or a TLS channel binding"
    );
    let secret = if let Some(priv_bytes) = private_key {
        let ss =
            StaticSecret::from(priv_bytes).diffie_hellman(&PublicKey::from(client_ephemeral_pub));
        ensure!(
            ss.was_contributory(),
            "invalid Flux SessionHello X25519 key"
        );
        *ss.as_bytes()
    } else {
        binding
    };
    let blind_key = derive_blind_key(&secret, &session_id, &client_ephemeral_pub)?;
    let cred_hash = xor_32(&blinded_credential, &blind_key);
    let auth_key = handshake_key(&blind_key, &cred_hash, &binding)?;
    ensure!(
        constant_time_eq(&client_proof, &auth::client_proof(&auth_key, &first_frame)?),
        "Flux client proof verification failed"
    );
    registry.core.validate_password_hash(&cred_hash)?;
    registry.check_hello_rate(&cred_hash)?;
    let mut replay_key = [0u8; 48];
    replay_key[..16].copy_from_slice(&session_id);
    replay_key[16..].copy_from_slice(&client_ephemeral_pub);
    match registry.hello_replay.check_and_store(replay_key) {
        Ok(()) => {}
        Err(ReplayError::Replayed) => bail!("replayed Flux SessionHello"),
        Err(ReplayError::Full) => bail!("Flux SessionHello replay cache full"),
    }

    let session = registry
        .get_or_open_session(session_id, cred_hash, peer_addr)
        .await?;
    // Reserve the channel slot atomically before writing
    // SessionOk: checking the cap, writing, and only then
    // inserting let concurrent hellos all pass the check.
    let uid = registry.next_channel_uid.fetch_add(1, Ordering::Relaxed);
    let (prio_tx, mut prio_rx) = mpsc::channel::<FluxFrame>(super::frame::PRIO_QUEUE_FRAMES);
    let (stream_tx, mut stream_rx) = mpsc::channel::<FluxFrame>(CHANNEL_STREAM_QUEUE_FRAMES);
    let ch_handle = Arc::new(ServerChannelHandle {
        uid,
        transport,
        prio_tx,
        stream_tx,
        stream_queued_bytes: std::sync::atomic::AtomicUsize::new(0),
        stream_space: Arc::new(tokio::sync::Notify::new()),
        dead: AtomicBool::new(false),
        ready: AtomicBool::new(false),
        guard,
    });
    {
        let mut channels = session.channels.lock().unwrap_or_else(|e| e.into_inner());
        ensure!(
            channels.len() < MAX_CHANNELS_PER_SESSION,
            "Flux session active channel limit reached"
        );
        channels.insert(uid, ch_handle.clone());
    }
    // audit17 L12 (R-02): abort anywhere below must not leave
    // a pickable corpse in the channel table.
    struct ChannelTableGuard {
        session: Arc<FluxServerSession>,
        uid: u64,
        ch: Arc<ServerChannelHandle>,
    }
    impl Drop for ChannelTableGuard {
        fn drop(&mut self) {
            // audit18 L04: close transport explicitly so an
            // aborted handle cannot orphan writer/reader.
            self.ch.guard.close();
            self.ch.mark_dead();
            self.session
                .channels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.uid);
        }
    }
    let _channel_guard = ChannelTableGuard {
        session: session.clone(),
        uid,
        ch: ch_handle.clone(),
    };
    tracing::debug!(
        channel = %channel_id,
        transport = ?transport,
        peer = %peer_addr,
        "Flux server channel authenticated"
    );

    let udp_enabled = registry.udp_enabled.load(Ordering::Acquire);
    // audit16 L16: proof failure must not leave the reserved
    // channel in the session table (cap slot + pickable corpse).
    let server_proof = match auth::server_proof(&auth_key, &first_frame, udp_enabled) {
        Ok(proof) => proof,
        Err(error) => {
            session
                .channels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&uid);
            return Err(error);
        }
    };
    if let Err(error) = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        writer.write_frame(
            &FluxFrame::SessionOk {
                status: 0,
                server_proof,
                udp_enabled,
            },
            true,
        ),
    )
    .await
    .map_err(|_| anyhow::anyhow!("Flux SessionOk write timed out"))
    .and_then(|result| result)
    {
        session
            .channels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&uid);
        return Err(error);
    }

    let writer_ch = ch_handle.clone();
    let writer_cancel = session.core_session.clone();
    let writer_task = tokio::spawn(async move {
        let res = tokio::select! {
            _ = writer_ch.guard.closed() => Ok(()),
            res = run_channel_writer_loop(&mut writer, &mut prio_rx, &mut stream_rx, &writer_cancel, &writer_ch) => res,
        };
        writer_ch.mark_dead();
        let _ = tokio::time::timeout(Duration::from_secs(5), writer.shutdown()).await;
        res
    });

    ch_handle.ready.store(true, Ordering::Release);
    let read_res =
        run_server_channel_reader(&mut reader, &ch_handle, &session, &registry.udp_enabled).await;
    ch_handle.mark_dead();
    writer_task.abort();
    session
        .channels
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&uid);
    session.touch();
    read_res
}

async fn run_channel_writer_loop(
    writer: &mut FluxFrameWriter,
    prio_rx: &mut mpsc::Receiver<FluxFrame>,
    stream_rx: &mut mpsc::Receiver<FluxFrame>,
    core_session: &CoreSession,
    ch: &Arc<ServerChannelHandle>,
) -> Result<()> {
    let mut batch = Vec::with_capacity(WRITER_BATCH_MAX);
    loop {
        batch.clear();
        let first = tokio::select! {
            _ = core_session.cancelled() => return Ok(()),
            frame = prio_rx.recv() => match frame {
                Some(f) => f,
                None => return Ok(()),
            },
            frame = stream_rx.recv() => match frame {
                Some(f) => {
                    ch.note_stream_frame_popped(&f);
                    f
                }
                None => return Ok(()),
            },
        };
        push_coalesced_frame(&mut batch, first);
        fill_writer_batch(&mut batch, prio_rx, stream_rx, ch);
        let last_idx = batch.len() - 1;
        for (idx, frame) in batch.iter().enumerate() {
            writer.write_frame(frame, idx == last_idx).await?;
        }
    }
}

/// Top up a writer batch from both queues with prio quota
/// fairness: prio frames go first, but after
/// WRITER_PRIO_BURST_MAX consecutive prio frames a queued
/// stream frame is taken next, so a prio flood cannot starve
/// stream data batch after batch.
fn fill_writer_batch(
    batch: &mut Vec<FluxFrame>,
    prio_rx: &mut mpsc::Receiver<FluxFrame>,
    stream_rx: &mut mpsc::Receiver<FluxFrame>,
    ch: &Arc<ServerChannelHandle>,
) {
    let mut prio_streak = 0usize;
    // audit17 L28: Ack coalescing can keep batch.len() flat
    // while frames keep arriving; cap consumed frames so the
    // batch always reaches the write-out.
    let mut consumed = 0usize;
    while batch.len() < WRITER_BATCH_MAX && consumed < 256 {
        consumed += 1;
        if prio_streak >= WRITER_PRIO_BURST_MAX {
            match stream_rx.try_recv() {
                Ok(s) => {
                    ch.note_stream_frame_popped(&s);
                    push_coalesced_frame(batch, s);
                    prio_streak = 0;
                    continue;
                }
                Err(_) => prio_streak = 0,
            }
        }
        if let Ok(p) = prio_rx.try_recv() {
            push_coalesced_frame(batch, p);
            prio_streak += 1;
        } else if let Ok(s) = stream_rx.try_recv() {
            ch.note_stream_frame_popped(&s);
            push_coalesced_frame(batch, s);
            prio_streak = 0;
        } else {
            break;
        }
    }
}

/// Dispatch one stream event without awaiting the stream task.
/// A stream whose queued budget is exhausted is reset (its data
/// can no longer be delivered in order anyway once we would have
/// to drop), but the channel reader keeps serving every other
/// stream, Ping and UDP. ACKs are cumulative and simply drop.
/// Returns false when no live stream has this id (audit14
/// L-25: callers RST Data/Fin instead of blackholing).
fn dispatch_stream_event(
    session: &Arc<FluxServerSession>,
    ch: &Arc<ServerChannelHandle>,
    stream_id: u32,
    event: ServerStreamEvent,
) -> bool {
    let sender = session
        .streams
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&stream_id)
        .cloned();
    let Some(sender) = sender else {
        return false;
    };
    let droppable = matches!(event, ServerStreamEvent::Ack { .. });
    if sender.try_dispatch(event) || droppable {
        return true;
    }
    session.mark_stream_closed_if(stream_id, &sender);
    // The queue is full (that is why dispatch failed), so a
    // try_send Rst would be lost and the stream task would see
    // a clean channel close after draining — truncated data
    // masquerading as EOF. Deliver the Rst once space frees.
    deliver_rst_bounded(sender.tx.clone());
    let _ = ch.send_prio(FluxFrame::StreamRst {
        stream_id,
        code: RST_REMOTE_RESET,
    });
    true
}

/// Deliver a terminal Rst to a stream task even when its event
/// queue is full, bounded so a consumer that neither reads nor
/// drops cannot park the delivery task forever (audit15
/// L-31/L-15; was try_send-and-lose in three places and an
/// unbounded parked spawn in dispatch).
fn deliver_rst_bounded(tx: mpsc::Sender<ServerStreamEvent>) {
    if tx.try_send(ServerStreamEvent::Rst).is_err()
        && let Ok(runtime) = tokio::runtime::Handle::try_current()
    {
        runtime.spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(120), tx.send(ServerStreamEvent::Rst))
                .await;
        });
    }
}

/// Rate-limited RST for Data/Fin on an unknown/closed stream
/// id (audit14 L-25), so the peer learns instead of
/// blackholing until its own timeout; 100ms floor per session
/// keeps an unknown-id flood from amplifying into RSTs.
fn rst_unknown_stream(
    session: &Arc<FluxServerSession>,
    ch: &Arc<ServerChannelHandle>,
    stream_id: u32,
) -> bool {
    rst_unknown_stream_code(session, ch, stream_id, RST_STREAM_CLOSED)
}

/// audit16 L26/L30: every unknown/closed/migrate/epoch RST goes
/// through the same per-id + global limiter. Returns whether the
/// RST was actually queued, so callers can gate their warn too.
fn rst_unknown_stream_code(
    session: &Arc<FluxServerSession>,
    ch: &Arc<ServerChannelHandle>,
    stream_id: u32,
    code: u8,
) -> bool {
    {
        let mut state = session
            .last_unknown_rst
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let (per_id, window) = &mut *state;
        if per_id
            .get(&stream_id)
            .is_some_and(|at| now.duration_since(*at) < Duration::from_millis(100))
        {
            return false;
        }
        while window
            .front()
            .is_some_and(|at| now.duration_since(*at) >= Duration::from_millis(100))
        {
            window.pop_front();
        }
        if window.len() >= 16 {
            return false;
        }
        if per_id.len() >= 256 {
            per_id.retain(|_, at| now.duration_since(*at) < Duration::from_secs(1));
            if per_id.len() >= 256 {
                return false;
            }
        }
        per_id.insert(stream_id, now);
        window.push_back(now);
    }
    ch.send_prio(FluxFrame::StreamRst { stream_id, code })
}

/// One client UDP datagram handed from the channel reader to
/// the UDP workers. Handling (fragment assembly, association
/// creation, DNS, routed send, limiter wait) used to run inline
/// in the reader, so one slow target stalled every stream,
/// Ping and datagram on the channel.
struct ServerUdpJob {
    assoc_id: u32,
    packet_id: u32,
    frag_index: u8,
    frag_total: u8,
    target: ProxyTarget,
    payload: Bytes,
}

async fn run_server_channel_reader(
    reader: &mut FluxFrameReader,
    ch: &Arc<ServerChannelHandle>,
    session: &Arc<FluxServerSession>,
    udp_enabled: &AtomicBool,
) -> Result<()> {
    // UDP workers spawn lazily on the first datagram (see the
    // reader loop) so TCP-only channels carry no extra tasks.
    let mut udp_workers = Vec::new();
    let result =
        run_server_channel_reader_loop(reader, ch, session, udp_enabled, &mut udp_workers).await;
    // Channel is done: queued datagrams are dropped unbilled
    // (billing happens inside the send), and a worker parked in
    // DNS/limiter wait must not outlive the channel.
    for worker in udp_workers {
        worker.abort();
    }
    result
}

fn spawn_udp_dispatch_workers(
    session: &Arc<FluxServerSession>,
    ch: &Arc<ServerChannelHandle>,
    workers: &mut Vec<JoinHandle<()>>,
) -> mpsc::Sender<ServerUdpJob> {
    let (udp_tx, udp_rx) = mpsc::channel::<ServerUdpJob>(UDP_DISPATCH_QUEUE);
    let udp_rx = Arc::new(Mutex::new(udp_rx));
    for _ in 0..UDP_DISPATCH_WORKERS {
        let udp_rx = udp_rx.clone();
        let session = session.clone();
        let ch = ch.clone();
        workers.push(tokio::spawn(async move {
            loop {
                let job = {
                    let mut rx = udp_rx.lock().await;
                    rx.recv().await
                };
                let Some(job) = job else {
                    return;
                };
                if session.core_session.is_cancelled() {
                    return;
                }
                let _ = handle_server_udp_datagram(
                    &session,
                    &ch,
                    job.assoc_id,
                    job.packet_id,
                    job.frag_index,
                    job.frag_total,
                    job.target,
                    job.payload,
                )
                .await;
            }
        }));
    }
    udp_tx
}

async fn run_server_channel_reader_loop(
    reader: &mut FluxFrameReader,
    ch: &Arc<ServerChannelHandle>,
    session: &Arc<FluxServerSession>,
    udp_enabled: &AtomicBool,
    udp_workers: &mut Vec<JoinHandle<()>>,
) -> Result<()> {
    let mut udp_tx: Option<mpsc::Sender<ServerUdpJob>> = None;
    // audit17 L29 + audit18 L30: session-level Pong budget.
    loop {
        let frame = tokio::select! {
            _ = session.core_session.cancelled() => return Ok(()),
            // audit16 L28: idle / half-open channel bound.
            next = tokio::time::timeout(CHANNEL_IDLE_TIMEOUT, reader.read_frame()) => match next {
                Ok(Ok(Some(f))) => f,
                Ok(Ok(None)) => return Ok(()),
                Ok(Err(error)) => return Err(error),
                Err(_) => {
                    tracing::debug!("Flux server channel idle timeout; closing channel");
                    return Ok(());
                }
            }
        };
        session.touch();
        match frame {
            FluxFrame::Ping {
                seq,
                sent_micros,
                padding,
            } => {
                let pong_allowed = session
                    .pong_budget
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .allow(Instant::now());
                if pong_allowed {
                    let _ = ch.send_prio(FluxFrame::Pong {
                        seq,
                        echo_micros: sent_micros,
                        padding,
                    });
                }
            }
            FluxFrame::Pong { .. } => {}
            FluxFrame::StreamOpen {
                stream_id,
                epoch,
                target,
                initial_payload,
            } => {
                if session.is_stream_closed(stream_id) {
                    // audit14 L-25: tell the peer instead of
                    // silently swallowing the reopen.
                    rst_unknown_stream(session, ch, stream_id);
                    continue;
                }
                spawn_or_get_server_stream(session, ch, stream_id, epoch, target, initial_payload)
                    .await;
            }
            FluxFrame::StreamData {
                stream_id,
                epoch,
                offset,
                payload,
            } => {
                if !dispatch_stream_event(
                    session,
                    ch,
                    stream_id,
                    ServerStreamEvent::Data {
                        epoch,
                        offset,
                        payload,
                        reply_ch: ch.clone(),
                    },
                ) {
                    rst_unknown_stream(session, ch, stream_id);
                }
            }
            FluxFrame::StreamAck {
                stream_id,
                ack_offset,
            } => {
                dispatch_stream_event(
                    session,
                    ch,
                    stream_id,
                    ServerStreamEvent::Ack { ack_offset },
                );
            }
            FluxFrame::StreamMigrate {
                stream_id,
                epoch,
                resume_offset,
                target,
            } => {
                if session.is_stream_closed(stream_id) {
                    // audit16 L26: rate-limited like every other
                    // unknown/closed RST; a Migrate flood must
                    // not fill the prio queue 1:1.
                    rst_unknown_stream(session, ch, stream_id);
                    continue;
                }
                let existing = session
                    .streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&stream_id)
                    .cloned();
                if existing.is_some() {
                    dispatch_stream_event(
                        session,
                        ch,
                        stream_id,
                        ServerStreamEvent::Migrate {
                            epoch,
                            client_rx_offset: resume_offset,
                            new_ch: ch.clone(),
                        },
                    );
                } else if resume_offset == 0 {
                    spawn_or_get_server_stream(session, ch, stream_id, epoch, target, Bytes::new())
                        .await;
                } else {
                    rst_unknown_stream_code(session, ch, stream_id, RST_MIGRATE_UNKNOWN);
                }
            }
            FluxFrame::StreamFin {
                stream_id,
                epoch,
                final_offset,
            } => {
                if !dispatch_stream_event(
                    session,
                    ch,
                    stream_id,
                    ServerStreamEvent::Fin {
                        epoch,
                        final_offset,
                    },
                ) {
                    rst_unknown_stream(session, ch, stream_id);
                }
            }
            FluxFrame::StreamRst { stream_id, .. } => {
                let sender = session
                    .streams
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&stream_id);
                if let Some(sender) = sender {
                    deliver_rst_bounded(sender.tx.clone());
                    session.mark_stream_closed_if(stream_id, &sender);
                }
            }
            FluxFrame::UdpDatagram {
                assoc_id,
                packet_id,
                frag_index,
                frag_total,
                target,
                payload,
            } => {
                if udp_enabled.load(Ordering::Acquire) {
                    // Bounded dispatch to the UDP workers; a full
                    // queue drops the datagram (UDP semantics,
                    // unbilled) instead of blocking the reader.
                    let job = ServerUdpJob {
                        assoc_id,
                        packet_id,
                        frag_index,
                        frag_total,
                        target,
                        payload,
                    };
                    let udp_tx = udp_tx.get_or_insert_with(|| {
                        spawn_udp_dispatch_workers(session, ch, udp_workers)
                    });
                    if udp_tx.try_send(job).is_err() {
                        static UDP_FULL_GATE: crate::admission::WarnGate =
                            crate::admission::WarnGate::new();
                        if UDP_FULL_GATE.allow(Duration::from_secs(1)) {
                            tracing::debug!("Flux UDP dispatch queue full, dropping datagram");
                        }
                    }
                }
            }
            FluxFrame::SessionHello { .. } | FluxFrame::SessionOk { .. } => {
                bail!("unexpected Flux handshake frame after session established");
            }
        }
    }
}

async fn spawn_or_get_server_stream(
    session: &Arc<FluxServerSession>,
    ch: &Arc<ServerChannelHandle>,
    stream_id: u32,
    epoch: u32,
    target: ProxyTarget,
    initial_payload: Bytes,
) {
    let (tx, rx) = mpsc::channel::<ServerStreamEvent>(STREAM_EVENT_QUEUE_EVENTS);
    let sender = StreamEventSender {
        tx,
        queued_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        queued_events: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        target: Some(target.clone()),
    };
    let (existing, stream_permit) = {
        let mut streams = session.streams.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = streams.get(&stream_id).cloned() {
            (Some(existing), None)
        } else if session
            .closed_streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .contains(&stream_id)
        {
            // Closed id with no live stream: RST, do not create
            // (checked under the streams lock so mark-closed
            // cannot interleave, audit15 L-04).
            drop(streams);
            rst_unknown_stream(session, ch, stream_id);
            return;
        } else {
            // Per-session cap plus the global stream budget:
            // 1024 streams/session times connection admission
            // otherwise allows millions of logical streams.
            // Acquire only for a genuinely new stream, inside
            // the lock, so duplicate opens never double-count.
            let permit = if streams.len() >= MAX_STREAMS_PER_SESSION {
                None
            } else {
                crate::admission::try_acquire_stream()
            };
            let Some(permit) = permit else {
                drop(streams);
                let _ = ch.send_prio(FluxFrame::StreamRst {
                    stream_id,
                    code: RST_REMOTE_RESET,
                });
                return;
            };
            streams.insert(stream_id, sender.clone());
            // audit16 L31: no clear_closed_ring_locked here --
            // the ring check above already returned for a closed
            // id with no live stream, so the call was dead and
            // its comment claimed semantics that never ran. A
            // closed id stays closed until ring eviction.
            (None, Some(permit))
        }
    };
    if existing.is_none() && epoch > crate::flux::frame::MAX_EPOCH_JUMP {
        // Initial epoch outside the assembler's window: every
        // payload/downlink frame would be silently dropped.
        // RST before dialling instead of blackholing the stream.
        // audit16 L30: warn+RST through the unknown-RST limiter
        // so repeated bad-epoch Opens cannot flood log/prio.
        if rst_unknown_stream_code(session, ch, stream_id, RST_REMOTE_RESET)
            && flux_terminal_warn_allowed()
        {
            tracing::warn!(
                stream_id,
                epoch,
                "Flux StreamOpen initial epoch outside accepted window; resetting stream"
            );
        }
        // Do NOT mark closed (audit13 L-01): the same id
        // retried at a sane epoch must be served, not silently
        // swallowed by the closed ring until eviction.
        // Remove the just-inserted sender so the id is not
        // wedged as a phantom existing stream.
        {
            let mut streams = session.streams.lock().unwrap_or_else(|e| e.into_inner());
            if streams
                .get(&stream_id)
                .is_some_and(|current| current.same_identity(&sender))
            {
                streams.remove(&stream_id);
            }
        }
        return;
    }
    if let Some(existing) = existing {
        if existing
            .target
            .as_ref()
            .is_some_and(|opened| opened != &target)
        {
            // Duplicate open with a different target: reset
            // rather than silently delivering to the first
            // target (or pretending the second was honoured).
            // audit20 L12: frame-rate duplicate opens must not
            // flood the log (1/s process-wide, same as L17).
            static DUP_OPEN_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
            if DUP_OPEN_GATE.allow(std::time::Duration::from_secs(1)) {
                tracing::warn!(
                    stream_id,
                    "Flux duplicate StreamOpen with different target; resetting stream"
                );
            }
            deliver_rst_bounded(existing.tx.clone());
            session.mark_stream_closed_if(stream_id, &existing);
            let _ = ch.send_prio(FluxFrame::StreamRst {
                stream_id,
                code: RST_REMOTE_RESET,
            });
            return;
        }
        dispatch_stream_event(
            session,
            ch,
            stream_id,
            ServerStreamEvent::AdoptChannel {
                epoch,
                new_ch: ch.clone(),
            },
        );
        if !initial_payload.is_empty() {
            dispatch_stream_event(
                session,
                ch,
                stream_id,
                ServerStreamEvent::Data {
                    epoch,
                    offset: 0,
                    payload: initial_payload,
                    reply_ch: ch.clone(),
                },
            );
        }
        return;
    }

    let session_clone = session.clone();
    let ch_clone = ch.clone();
    let sender_identity = sender.clone();
    tokio::spawn(async move {
        let _stream_permit = stream_permit;
        if let Err(err) = run_server_stream(
            session_clone.clone(),
            ch_clone,
            stream_id,
            epoch,
            target,
            initial_payload,
            rx,
            sender,
        )
        .await
        {
            tracing::debug!("Flux server stream {stream_id} closed with error: {err:#}");
        }
        session_clone.mark_stream_closed_if(stream_id, &sender_identity);
    });
}

/// A downlink chunk read from the target whose limiter charge
/// is still in flight. The charge future lives in the stream
/// select loop (M-02): waiting on the download limiter must not
/// stall uplink Ack/Fin/Rst/Migrate handling. If the stream
/// ends while the charge is pending, dropping this refunds a
/// completed charge (the limiter reservation guard refunds an
/// incomplete one), so undelivered bytes are never billed.
struct PendingDownloadCharge {
    chunk: Bytes,
    charge: std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>,
    charged: Arc<AtomicBool>,
    core_session: CoreSession,
}

impl Drop for PendingDownloadCharge {
    fn drop(&mut self) {
        if self.charged.load(Ordering::Acquire) {
            self.core_session.unrecord_download(self.chunk.len());
        }
    }
}

/// One migration retransmit chunk. `recharge` is the overlap
/// with previously refunded ranges, charged again before the
/// frame is queued; if the item is discarded (newer migration,
/// dead channel, stream end) after the charge completed but
/// before the frame queued, Drop refunds it and the caller
/// restores `taken` ranges for the next retransmit.
struct MigrationRetransmit {
    offset: u64,
    chunk: Bytes,
    recharge: usize,
    taken: Vec<(u64, u64)>,
    charge: Option<std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>>,
    charged: Arc<AtomicBool>,
    sent: bool,
    core_session: CoreSession,
}

impl Drop for MigrationRetransmit {
    fn drop(&mut self) {
        if !self.sent && self.charged.load(Ordering::Acquire) {
            self.core_session.unrecord_download(self.recharge);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_server_stream(
    session: Arc<FluxServerSession>,
    mut active_ch: Arc<ServerChannelHandle>,
    stream_id: u32,
    initial_epoch: u32,
    target: ProxyTarget,
    initial_payload: Bytes,
    mut ev_rx: mpsc::Receiver<ServerStreamEvent>,
    event_sender: StreamEventSender,
) -> Result<()> {
    let mut downlink_epoch = initial_epoch;
    let mut buffered_events = Vec::new();
    let mut buffered_bytes = 0usize;
    let dial_res = {
        let dial_fut = crate::server_routing::dial_tcp_routed_prefix(
            &session.core_session,
            &target,
            &initial_payload,
        );
        tokio::pin!(dial_fut);
        loop {
            tokio::select! {
                _ = session.core_session.cancelled() => return Ok(()),
                res = &mut dial_fut => break res,
                ev = ev_rx.recv() => match ev {
                    Some(event) => {
                        event_sender.note_received(&event);
                        match event {
                            ServerStreamEvent::Migrate { epoch, new_ch, .. }
                            | ServerStreamEvent::AdoptChannel { epoch, new_ch } => {
                                // Same epoch-jump cap as the
                                // assembler: adopting a huge
                                // epoch here would poison every
                                // downlink frame (client rejects
                                // the jump) with no RST. A
                                // jump-ahead migrate is rejected
                                // loudly; stale/equal duplicates
                                // are ignored.
                                if epoch > downlink_epoch
                                    && epoch - downlink_epoch
                                        > crate::flux::frame::MAX_EPOCH_JUMP
                                {
                                    if flux_terminal_warn_allowed() {
                                        tracing::warn!(
                                            stream_id,
                                            epoch,
                                            "Flux migrate during dial rejected (epoch jump); resetting stream"
                                        );
                                    }
                                    let _ = active_ch.send_prio(FluxFrame::StreamRst {
                                        stream_id,
                                        code: RST_REMOTE_RESET,
                                    });
                                    return Ok(());
                                }
                                if epoch > downlink_epoch
                                    || (epoch == downlink_epoch
                                        && !Arc::ptr_eq(&active_ch, &new_ch))
                                {
                                    // Same-epoch duplicate open on
                                    // a new channel adopts it
                                    // (audit13 L-21): the old
                                    // channel may be a blackhole
                                    // not yet marked dead.
                                    downlink_epoch = epoch;
                                    active_ch = new_ch;
                                }
                            }
                            ServerStreamEvent::Rst => return Ok(()),
                            other => {
                                buffered_bytes += stream_event_payload_len(&other);
                                if buffered_bytes > MAX_BUFFERED_DIAL_BYTES
                                    || buffered_events.len() >= STREAM_EVENT_QUEUE_EVENTS
                                {
                                    // Flooding uplink into a slow or
                                    // blackhole dial must not grow
                                    // memory without bound; reset
                                    // this stream only.
                                    let _ = active_ch.send_prio(FluxFrame::StreamRst {
                                        stream_id,
                                        code: RST_REMOTE_RESET,
                                    });
                                    return Ok(());
                                }
                                buffered_events.push(other);
                            }
                        }
                    }
                    None => return Ok(()),
                }
            }
        }
    };
    let remote = match dial_res {
        Ok(stream) => stream,
        Err(err) => {
            let code = socks::reply_code_for_error(&err);
            send_server_prio(
                &session,
                &mut active_ch,
                FluxFrame::StreamRst { stream_id, code },
            );
            return Err(err);
        }
    };

    let mut uplink_recv = RecvOffsetAssembler::default();
    let _ = uplink_recv.accept_migrate(downlink_epoch);
    let mut downlink_win = SendWindowBuffer::new(DEFAULT_STREAM_WINDOW_BYTES);
    let mut uplink_done = false;
    let mut downlink_done = false;

    // Uplink charge+write runs as a select branch (audit9 M-F1):
    // the limiter wait and a slow target write must not freeze
    // downlink, Ack/Fin/Rst/Migrate, cancel, or the half-close
    // deadline. Fresh uplink bytes queue here (bounded; the Ack
    // only advances over bytes actually written, so a conforming
    // client's send window is the real bound and the cap only
    // catches a peer ignoring it). The in-flight future owns the
    // write half and returns it on completion; dropping it
    // mid-charge refunds the limiter reservation and dropping it
    // mid-write refunds the unwritten tail via write_counted's
    // guard, so billing semantics are unchanged.
    let (mut remote_read, remote_write) = tokio::io::split(remote);
    let mut write_half: Option<tokio::io::WriteHalf<crate::server_routing::BoxedStream>> =
        Some(remote_write);
    let mut uplink_queue: VecDeque<Bytes> = VecDeque::new();
    let mut uplink_queued_bytes = 0usize;
    let mut uplink_written_offset = 0u64;
    let mut ack_dirty = true;
    type PendingUplink = std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = (
                        tokio::io::WriteHalf<crate::server_routing::BoxedStream>,
                        usize,
                        Result<()>,
                    ),
                > + Send,
        >,
    >;
    let mut pending_uplink: Option<PendingUplink> = None;
    let enqueue_uplink = |queue: &mut VecDeque<Bytes>, queued: &mut usize, fresh: Bytes| -> bool {
        if queued.saturating_add(fresh.len()) > STREAM_EVENT_QUEUE_BYTES {
            return false;
        }
        *queued += fresh.len();
        queue.push_back(fresh);
        true
    };

    let initial_payload_len = initial_payload.len();
    let initial_accepted = if initial_payload.is_empty() {
        None
    } else {
        match uplink_recv.accept_data(initial_epoch, 0, initial_payload) {
            Ok(accepted) => accepted,
            Err(error) => {
                if flux_terminal_warn_allowed() {
                    tracing::warn!(
                        stream_id,
                        "Flux initial payload rejected: {error:#}; resetting stream"
                    );
                }
                send_server_prio(
                    &session,
                    &mut active_ch,
                    FluxFrame::StreamRst {
                        stream_id,
                        code: RST_REMOTE_RESET,
                    },
                );
                return Ok(());
            }
        }
    };
    // audit14 L-27: if buffered retransmit data already covers
    // the initial range at the migrated epoch, the initial
    // payload is superseded but not lost — serve the buffered
    // copy instead of RSTing a conforming migration.
    let initial_covered_by_buffered = initial_accepted.is_none() && initial_payload_len > 0 && {
        let mut covered_to = 0u64;
        let mut ranges: Vec<(u64, u64)> = buffered_events
            .iter()
            .filter_map(|event| match event {
                ServerStreamEvent::Data {
                    epoch,
                    offset,
                    payload,
                    ..
                } if *epoch == downlink_epoch => Some((*offset, offset + payload.len() as u64)),
                _ => None,
            })
            .collect();
        ranges.sort_unstable();
        for (start, end) in ranges {
            if start <= covered_to {
                covered_to = covered_to.max(end);
            }
        }
        covered_to >= initial_payload_len as u64
    };
    if initial_accepted.is_none() && initial_payload_len > 0 && !initial_covered_by_buffered {
        // Dial-period migration raised the epoch past the
        // initial payload's: accept_data dropped fresh bytes
        // silently and the peer believes they were delivered
        // (audit13 L-20). RST instead.
        if flux_terminal_warn_allowed() {
            tracing::warn!(
                stream_id,
                initial_epoch,
                "Flux initial payload superseded by dial-period migration; resetting stream"
            );
        }
        send_server_prio(
            &session,
            &mut active_ch,
            FluxFrame::StreamRst {
                stream_id,
                code: RST_REMOTE_RESET,
            },
        );
        return Ok(());
    }
    if let Some(fresh) = initial_accepted
        && !enqueue_uplink(&mut uplink_queue, &mut uplink_queued_bytes, fresh)
    {
        send_server_prio(
            &session,
            &mut active_ch,
            FluxFrame::StreamRst {
                stream_id,
                code: RST_REMOTE_RESET,
            },
        );
        return Ok(());
    }
    for event in buffered_events {
        match event {
            ServerStreamEvent::Data {
                epoch,
                offset,
                payload,
                reply_ch,
            } => {
                if uplink_recv.data_rejected(epoch, offset, payload.len()) {
                    if flux_terminal_warn_allowed() {
                        tracing::warn!(
                            stream_id,
                            epoch,
                            "Flux uplink data epoch outside accepted window; resetting stream"
                        );
                    }
                    send_server_prio(
                        &session,
                        &mut active_ch,
                        FluxFrame::StreamRst {
                            stream_id,
                            code: RST_REMOTE_RESET,
                        },
                    );
                    return Ok(());
                }
                // Accept first, adopt epoch/channel only on
                // fresh bytes: empty/duplicate data must not
                // move the downlink epoch/channel.
                let accepted = match uplink_recv.accept_data(epoch, offset, payload) {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        if flux_terminal_warn_allowed() {
                            tracing::warn!(
                                stream_id,
                                "Flux uplink data rejected: {error:#}; resetting stream"
                            );
                        }
                        send_server_prio(
                            &session,
                            &mut active_ch,
                            FluxFrame::StreamRst {
                                stream_id,
                                code: RST_REMOTE_RESET,
                            },
                        );
                        return Ok(());
                    }
                };
                if accepted.is_some()
                    && (epoch > downlink_epoch
                        || (epoch == downlink_epoch && !Arc::ptr_eq(&active_ch, &reply_ch)))
                {
                    // Same-epoch fresh data on a new channel
                    // adopts it too (audit14 L-26).
                    downlink_epoch = epoch;
                    active_ch = reply_ch;
                }
                if let Some(fresh) = accepted
                    && !enqueue_uplink(&mut uplink_queue, &mut uplink_queued_bytes, fresh)
                {
                    send_server_prio(
                        &session,
                        &mut active_ch,
                        FluxFrame::StreamRst {
                            stream_id,
                            code: RST_REMOTE_RESET,
                        },
                    );
                    return Ok(());
                }
            }
            ServerStreamEvent::Fin {
                epoch,
                final_offset,
            } => {
                if uplink_recv.fin_rejected(epoch, final_offset) {
                    if flux_terminal_warn_allowed() {
                        tracing::warn!(
                            stream_id,
                            epoch,
                            final_offset,
                            "Flux uplink FIN rejected; resetting stream"
                        );
                    }
                    send_server_prio(
                        &session,
                        &mut active_ch,
                        FluxFrame::StreamRst {
                            stream_id,
                            code: RST_REMOTE_RESET,
                        },
                    );
                    return Ok(());
                }
                let _ = uplink_recv.accept_fin(epoch, final_offset);
            }
            _ => {}
        }
    }

    let mut read_buf = vec![0u8; MAX_FLUX_CHUNK_LEN];
    let mut pending_downlink = PendingDownlink::new(session.core_session.clone());
    // Byte ranges charged at read time but refunded because the
    // frame never queued (dead channel / migration discard).
    // Migration retransmit re-charges only the overlap with
    // these ranges: bytes whose first charge stands are not
    // billed twice when an ack is lost, and refunded bytes are
    // not replayed for free.
    let mut refunded_ranges: Vec<(u64, u64)> = Vec::new();
    let mut half_close_deadline: Option<Instant> = None;
    let mut pending_charge: Option<PendingDownloadCharge> = None;
    // Migration retransmit queue (audit9 M-F1): recharge +
    // requeue also runs through the select loop instead of
    // inline, so a slow limiter or a full channel queue cannot
    // freeze the stream. While it is non-empty, remote reads
    // and the downlink charge completion are gated so newer
    // downlink bytes never overtake the retransmit (the client
    // assembler rejects gaps).
    let mut migration_queue: VecDeque<MigrationRetransmit> = VecDeque::new();
    let mut migration_fin_pending = false;
    // Migration retransmit serve history (audit15 M-A +
    // audit16 M1). Epoch/resume never key the gate (epoch+1 /
    // decreasing resume bypassed the audit14 key), but a single
    // 1s serve stranded legit double migrations whose frames
    // had queued into a channel that then died. Now: in-flight
    // retransmit on a live channel dedupes (preserve queue);
    // otherwise up to MIGRATE_SERVE_BURST serves per rolling 1s,
    // and retransmit bytes pass the download limiter below.
    let mut migrate_serve_history: VecDeque<Instant> = VecDeque::new();
    let mut last_migrate_channel: Option<Arc<ServerChannelHandle>> = None;
    // Set when a queued retransmit is discarded because its
    // channel died: the next Migrate must re-serve immediately
    // regardless of the burst window (audit16 M1).
    let mut migrate_reserve_bypass = false;
    let mut last_migration_charge_warn: Option<Instant> = None;
    // audit17 M2: a deduped / charge-failed retransmit is
    // deferred, not dropped. (deadline, resume offset, attempts)
    // — the stream loop re-serves once the burst window passes
    // even if the client never migrates again. Attempts are
    // capped so a permanently dead channel / congested limiter
    // cannot pin the stream forever.
    let mut deferred_migrate: Option<(Instant, u64, u32)> = None;
    // audit27: last deduped Migrate instant (coverage-skip
    // throttle for dedupe floods).
    let mut last_dedupe_migrate: Option<Instant> = None;
    // audit19 L03: attempt count carried across fresh Migrates
    // so migrate->kill-channel cycles cannot reset the cap.
    // Cleared on full ack.
    let mut deferred_attempts_carry: u32 = 0;
    // audit20 L05: gap-covered re-arms must show progress
    // (ack/queue watermark moves); covered-but-stuck counts
    // attempts again after a grace of covered re-arms.
    let mut covered_watermark: Option<(u64, Option<u64>, usize)> = None;
    // audit21 L04: ack offset at last carry increment; carry
    // only counts zero-ack-progress cycles.
    let mut carry_ack_mark: u64 = 0;
    // audit24 L03: sub-threshold decay credit carries over.
    let mut carry_decay_remainder: u64 = 0;
    let mut covered_stuck_rearms: u32 = 0;
    let mut last_client_rx_offset: u64 = 0;

    loop {
        if ack_dirty {
            ack_dirty = false;
            let _ = active_ch.send_prio(FluxFrame::StreamAck {
                stream_id,
                ack_offset: uplink_written_offset,
            });
        }
        // Uplink FIN takes effect only once every queued byte
        // has been written to the target.
        if !uplink_done
            && uplink_recv.is_complete()
            && uplink_queue.is_empty()
            && pending_uplink.is_none()
        {
            uplink_done = true;
            if let Some(mut wh) = write_half.take() {
                let _ = wh.shutdown().await;
                write_half = Some(wh);
            }
            if downlink_done && half_close_deadline.is_none() {
                half_close_deadline = Some(Instant::now() + Duration::from_secs(5));
            }
        }
        if uplink_done
            && downlink_done
            && pending_downlink.is_none()
            && pending_charge.is_none()
            && migration_queue.is_empty()
            && !migration_fin_pending
            && deferred_migrate.is_none()
            && !downlink_win.has_unacked()
        {
            return Ok(());
        }

        // Start the next uplink chunk's charge+write future.
        if pending_uplink.is_none()
            && let Some(fresh) = uplink_queue.pop_front()
            && let Some(mut wh) = write_half.take()
        {
            uplink_queued_bytes -= fresh.len();
            let len = fresh.len();
            let core_session = session.core_session.clone();
            pending_uplink = Some(Box::pin(async move {
                let res = async {
                    core_session.record_upload(len).await?;
                    crate::relay::write_counted(&mut wh, &fresh, &core_session, true)
                        .await
                        .context("write Flux target TCP")
                }
                .await;
                (wh, len, res)
            }));
        }

        // Drive the migration retransmit head as far as it can
        // go without waiting: start its recharge future, or
        // try to queue the frame.
        while let Some(head) = migration_queue.front_mut() {
            if head.charge.is_some() {
                break;
            }
            if !head.charged.load(Ordering::Acquire) {
                let core_session = session.core_session.clone();
                let charged_flag = head.charged.clone();
                let recharge = head.recharge;
                let throttle = head.chunk.len().saturating_sub(recharge);
                head.charge = Some(Box::pin(async move {
                    // Refunded ranges re-bill; the rest only
                    // passes the limiter (audit14 M-J) so
                    // retransmit cannot bypass the speed cap.
                    if recharge > 0 {
                        core_session.record_download(recharge).await?;
                        // Mark charged immediately: if throttle
                        // then fails, Drop refunds the recharge
                        // instead of billing unsent bytes.
                        charged_flag.store(true, Ordering::Release);
                    }
                    if throttle > 0 {
                        core_session.throttle_download(throttle).await?;
                    }
                    Ok(())
                }));
                break;
            }
            let frame = FluxFrame::StreamData {
                stream_id,
                epoch: downlink_epoch,
                offset: head.offset,
                payload: head.chunk.clone(),
            };
            match active_ch.try_send_stream(frame) {
                Ok(()) => {
                    let mut done = migration_queue.pop_front().expect("migration head");
                    done.sent = true;
                }
                Err(Some(_)) => break,
                Err(None) => {
                    // Dead channel: refund every unsent recharge
                    // (Drop) and restore the taken ranges so a
                    // later migration re-charges them.
                    for item in migration_queue.drain(..) {
                        for _r in item.taken.iter().copied() {
                            push_refunded_range(&mut refunded_ranges, _r);
                        }
                    }
                    // audit19 L04: FIN is still owed if the
                    // downlink already ended.
                    migration_fin_pending = downlink_done;
                    migrate_reserve_bypass = true;
                    // audit17 M2: also defer, in case no further
                    // Migrate ever arrives on a live channel.
                    // audit21 L04: sync attempts into an
                    // already-armed deferred entry too.
                    match &mut deferred_migrate {
                        Some((_, _, attempts)) => {
                            *attempts = (*attempts).max(deferred_attempts_carry);
                        }
                        None => {
                            deferred_migrate = Some((
                                Instant::now() + Duration::from_secs(1),
                                last_client_rx_offset,
                                deferred_attempts_carry,
                            ));
                        }
                    }
                    break;
                }
            }
        }
        if migration_queue.is_empty() && migration_fin_pending {
            let fin_frame = FluxFrame::StreamFin {
                stream_id,
                epoch: downlink_epoch,
                final_offset: downlink_win.next_offset(),
            };
            match active_ch.try_send_stream(fin_frame) {
                Ok(()) => migration_fin_pending = false,
                Err(Some(_)) => {}
                // audit19 L04: FIN-only loss -- keep it pending
                // and arm deferred instead of silently dropping
                // the clean EOF.
                Err(None) => match &mut deferred_migrate {
                    Some((_, _, attempts)) => {
                        *attempts = (*attempts).max(deferred_attempts_carry);
                    }
                    None => {
                        deferred_migrate = Some((
                            Instant::now() + Duration::from_secs(1),
                            last_client_rx_offset,
                            deferred_attempts_carry,
                        ));
                    }
                },
            }
        }

        let remote_read_cap = downlink_win.available_window().min(MAX_FLUX_CHUNK_LEN);
        let drain_sleep = async {
            if let Some(deadline) = half_close_deadline {
                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        // Register the space waiter BEFORE retrying the pending
        // frame, and retry once here: the old code only retried
        // inside the notified() select branch, so a writer pop
        // (notify_waiters, no permit) that happened while this
        // task was processing an event was lost and the charged
        // frame parked until some unrelated later pop. Enabling
        // first means pops after this point wake the select
        // below, and pops before it are visible to the retry.
        // If the retry migrates to another channel (dead active
        // channel), re-register on the new channel and retry
        // again so the waiter always matches the queue holding
        // the pending frame. The pending downlink frame must
        // not overtake a migration retransmit, so it only
        // retries while the migration queue is empty.
        let space_notified = active_ch.stream_space.clone().notified_owned();
        tokio::pin!(space_notified);
        if migration_queue.is_empty() && !migration_fin_pending {
            loop {
                let _ = space_notified.as_mut().enable();
                let before = active_ch.clone();
                if retry_pending_downlink(
                    &session,
                    &mut active_ch,
                    &mut pending_downlink,
                    &mut refunded_ranges,
                ) {
                    // audit19 L04: parked FIN hit a dead channel.
                    migration_fin_pending = true;
                    match &mut deferred_migrate {
                        Some((_, _, attempts)) => {
                            *attempts = (*attempts).max(deferred_attempts_carry);
                        }
                        None => {
                            deferred_migrate = Some((
                                Instant::now() + Duration::from_secs(1),
                                last_client_rx_offset,
                                deferred_attempts_carry,
                            ));
                        }
                    }
                }
                if pending_downlink.is_none() || Arc::ptr_eq(&active_ch, &before) {
                    break;
                }
                space_notified.set(active_ch.stream_space.clone().notified_owned());
            }
        } else {
            let _ = space_notified.as_mut().enable();
        }
        // The retry above may have queued the pending frame;
        // remote reads are allowed again in that case.
        let can_read_remote = !downlink_done
            && pending_downlink.is_none()
            && pending_charge.is_none()
            && migration_queue.is_empty()
            // Only the first deferred serve blocks new reads
            // (gap must not be overtaken); later rechecks don't.
            && deferred_migrate.is_none_or(|(_, _, attempts)| attempts > 0)
            && !migration_fin_pending
            && downlink_win.available_window().min(MAX_FLUX_CHUNK_LEN) > 0;
        let migration_waiting_space = migration_fin_pending
            || migration_queue
                .front()
                .is_some_and(|head| head.charge.is_none());

        tokio::select! {
            _ = session.core_session.cancelled() => {
                return Ok(());
            }
            _ = drain_sleep => {
                // audit18 M2: the 5s half-close drain must not
                // truncate a deferred re-serve (same 5s period):
                // while a gap/FIN is still unacked and deferred
                // attempts remain, extend the drain instead of
                // stranding the gap. Attempts are capped, so
                // this still terminates.
                if deferred_migrate
                    .is_some_and(|(_, _, attempts)| attempts < 12)
                    && (downlink_win.has_unacked() || migration_fin_pending)
                {
                    half_close_deadline =
                        Some(Instant::now() + Duration::from_secs(5));
                } else {
                    return Ok(());
                }
            }
            _ = async {
                match deferred_migrate {
                    Some((deadline, _, _)) => {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                    }
                    None => std::future::pending::<()>().await,
                }
            }, if deferred_migrate.is_some() => {
                // audit17 M2: deferred re-serve. Discard any
                // partial in-flight retransmit (restoring its
                // refunded ranges) and queue the full unacked
                // gap from the recorded resume offset.
                if let Some((_, resume, attempts)) = deferred_migrate.take() {
                    let retransmit = downlink_win.unacked_from(resume);
                    // audit18 L01: if the gap is already fully
                    // covered by the in-flight migration queue /
                    // pending frame on a live channel, re-arm
                    // only -- discarding and re-queueing the
                    // whole window every 5s interrupted limiter
                    // charge waits and duplicated in-flight
                    // frames.
                    // audit22 M4: build+sort coverage ranges once,
                    // not per gap chunk (was O(N^2 log N)).
                    let covered_ranges = merged_coverage_ranges(
                        migration_queue
                            .iter()
                            .map(|item| (item.offset, item.offset + item.chunk.len() as u64))
                            .chain(pending_downlink.range()),
                    );
                    let gap_covered = !retransmit.is_empty()
                        && !active_ch.is_dead()
                        && retransmit.iter().all(|(offset, chunk)| {
                            ranges_cover(&covered_ranges, *offset, *offset + chunk.len() as u64)
                        });
                    if retransmit.is_empty() {
                        // audit18 L01: gap already acked. If FIN
                        // is still owed, send it once more and
                        // stop -- re-arming resent FIN every 5s
                        // for ~60s and pinned the stream task.
                        // audit19 L04: but if the channel is dead
                        // the FIN cannot go out; re-arm counted
                        // so FIN-only loss is bounded, not lost.
                        if downlink_done {
                            migration_fin_pending = true;
                            if active_ch.is_dead() {
                                if attempts >= 12 {
                                    if flux_terminal_warn_allowed() {
                                        tracing::warn!(stream_id, "Flux FIN delivery gave up after {attempts} attempts; resetting stream");
                                    }
                                    send_server_prio(
                                        &session,
                                        &mut active_ch,
                                        FluxFrame::StreamRst {
                                            stream_id,
                                            code: RST_REMOTE_RESET,
                                        },
                                    );
                                    return Ok(());
                                }
                                deferred_attempts_carry = attempts + 1;
                                deferred_migrate = Some((
                                    Instant::now() + Duration::from_secs(5),
                                    resume,
                                    attempts + 1,
                                ));
                            }
                        }
                    } else if gap_covered {
                        // audit19 L03 + audit20 L05: gap in flight
                        // on a live channel re-arms without
                        // consuming attempts ONLY while the
                        // watermark (resume offset, queued bytes)
                        // keeps moving. Covered but zero-progress
                        // (writer wedged, client stop-reading)
                        // counts attempts after 3 stuck re-arms
                        // (~15s grace for a slow limiter), so the
                        // drain still terminates at the cap.
                        // audit21 L04: progress = ack advancing
                        // OR queue head advancing (frames sent)
                        // OR queued+pending shrinking; resume
                        // alone never moves within an episode.
                        let queued: usize = migration_queue
                            .iter()
                            .map(|item| item.chunk.len())
                            .sum::<usize>()
                            + pending_downlink
                                .range()
                                .map(|(s, e)| (e - s) as usize)
                                .unwrap_or(0);
                        let watermark = (
                            last_client_rx_offset.max(resume),
                            migration_queue.front().map(|item| item.offset),
                            queued,
                        );
                        // audit22 L02: progress = ack/head
                        // advancing or queued shrinking; queued
                        // growth alone must not reset stuck.
                        let progressed = match covered_watermark {
                            None => true,
                            Some((prev_ack, prev_head, prev_queued)) => {
                                watermark.0 > prev_ack
                                    || watermark.1 > prev_head
                                    || watermark.2 < prev_queued
                            }
                        };
                        if progressed {
                            covered_watermark = Some(watermark);
                            covered_stuck_rearms = 0;
                        } else {
                            covered_stuck_rearms += 1;
                        }
                        let next_attempts = if covered_stuck_rearms > 3 {
                            attempts + 1
                        } else {
                            attempts
                        };
                        if next_attempts >= 12 && covered_stuck_rearms > 3
                            || attempts >= 12 && covered_stuck_rearms >= 1
                        {
                            if flux_terminal_warn_allowed() {
                                tracing::warn!(stream_id, "Flux covered retransmit made no progress after {attempts} attempts; resetting stream");
                            }
                            send_server_prio(
                                &session,
                                &mut active_ch,
                                FluxFrame::StreamRst {
                                    stream_id,
                                    code: RST_REMOTE_RESET,
                                },
                            );
                            return Ok(());
                        }
                        deferred_attempts_carry =
                            deferred_attempts_carry.max(next_attempts);
                        deferred_migrate = Some((
                            Instant::now() + Duration::from_secs(5),
                            resume,
                            next_attempts,
                        ));
                    } else if attempts >= 12 {
                        // audit18 M2: fail fast with RST instead
                        // of silently releasing new data past a
                        // known-stranded gap.
                        if flux_terminal_warn_allowed() {
                            tracing::warn!(stream_id, "Flux deferred migrate re-serve gave up after {attempts} attempts; resetting stream");
                        }
                        send_server_prio(
                            &session,
                            &mut active_ch,
                            FluxFrame::StreamRst {
                                stream_id,
                                code: RST_REMOTE_RESET,
                            },
                        );
                        return Ok(());
                    } else {
                        covered_watermark = None;
                        covered_stuck_rearms = 0;
                        pending_downlink.discard_recording(&mut refunded_ranges);
                        for item in migration_queue.drain(..) {
                            for _r in item.taken.iter().copied() { push_refunded_range(&mut refunded_ranges, _r); }
                        }
                        migrate_serve_history.push_back(Instant::now());
                        last_migrate_channel = Some(active_ch.clone());
                        // Re-arm with the next attempt count; a
                        // successful queue drive + ack clears it
                        // via the empty-gap check above, and a
                        // fresh Migrate serve clears it directly.
                        deferred_attempts_carry =
                            deferred_attempts_carry.max(attempts + 1);
                        deferred_migrate = Some((
                            Instant::now() + Duration::from_secs(5),
                            resume,
                            deferred_attempts_carry,
                        ));
                        for (offset, chunk) in retransmit {
                            let end = offset + chunk.len() as u64;
                            let (recharge, taken) =
                                take_refunded_overlap(&mut refunded_ranges, offset, end);
                            migration_queue.push_back(MigrationRetransmit {
                                offset,
                                chunk,
                                recharge,
                                taken,
                                charge: None,
                                charged: Arc::new(AtomicBool::new(false)),
                                sent: false,
                                core_session: session.core_session.clone(),
                            });
                        }
                        migration_fin_pending = migration_fin_pending || downlink_done;
                    }
                }
            }
            _ = &mut space_notified, if pending_downlink.is_some() || migration_waiting_space => {
                // Loop top retries the migration head first, then
                // the pending downlink frame.
            }
            uplink_res = async {
                match pending_uplink.as_mut() {
                    Some(pending) => pending.await,
                    None => std::future::pending().await,
                }
            }, if pending_uplink.is_some() => {
                pending_uplink = None;
                let (wh, len, res) = uplink_res;
                write_half = Some(wh);
                if let Err(err) = res {
                    send_server_prio(
                        &session,
                        &mut active_ch,
                        FluxFrame::StreamRst {
                            stream_id,
                            code: RST_REMOTE_RESET,
                        },
                    );
                    return Err(err);
                }
                uplink_written_offset += len as u64;
                ack_dirty = true;
            }
            charge_res = async {
                match pending_charge.as_mut() {
                    Some(pending) => pending.charge.as_mut().await,
                    None => std::future::pending().await,
                }
            }, if pending_charge.is_some() && migration_queue.is_empty() => {
                let pending = pending_charge.take().expect("pending charge");
                if let Err(err) = charge_res {
                    // audit15 L-33: explicit RST instead of the
                    // stream task dying silently; dropping the
                    // chunk and continuing would corrupt offsets.
                    if flux_terminal_warn_allowed() {
                        tracing::warn!(stream_id, "Flux download charge failed: {err:#}; resetting stream");
                    }
                    send_server_prio(
                        &session,
                        &mut active_ch,
                        FluxFrame::StreamRst {
                            stream_id,
                            code: RST_REMOTE_RESET,
                        },
                    );
                    return Ok(());
                }
                // Charge stands; queueing (or the pending-frame
                // guard / refunded-range bookkeeping below) owns
                // refund responsibility from here.
                pending.charged.store(false, Ordering::Release);
                let chunk = pending.chunk.clone();
                let n = chunk.len();
                let offset = downlink_win.push(chunk.clone());
                let data_frame = FluxFrame::StreamData {
                    stream_id,
                    epoch: downlink_epoch,
                    offset,
                    payload: chunk,
                };
                match active_ch.try_send_stream(data_frame) {
                    Ok(()) => {}
                    Err(Some(returned)) => pending_downlink.set(returned),
                    Err(None) => {
                        session.core_session.unrecord_download(n);
                        push_refunded_range(&mut refunded_ranges, (offset, offset + n as u64));
                    }
                }
            }
            migration_charge_res = async {
                match migration_queue.front_mut().and_then(|head| head.charge.as_mut()) {
                    Some(charge) => charge.await,
                    None => std::future::pending().await,
                }
            }, if migration_queue.front().is_some_and(|head| head.charge.is_some()) => {
                if let Some(head) = migration_queue.front_mut() {
                    head.charge = None;
                }
                if let Err(err) = migration_charge_res {
                    // audit15 L-33 + audit16 L27: retransmit is
                    // recoverable; drop it (Drop refunds, taken
                    // ranges restored) and keep the stream. Do
                    // NOT clear the serve gate: that let a
                    // client re-trigger a full-window requeue +
                    // warn at frame rate while the limiter was
                    // congested. The failed serve stays in the
                    // burst history (cooldown), warn is limited
                    // to 1/s, and a later Migrate re-serves.
                    if last_migration_charge_warn
                        .is_none_or(|at| at.elapsed() >= Duration::from_secs(1))
                    {
                        last_migration_charge_warn = Some(Instant::now());
                        if flux_terminal_warn_allowed() {
                            tracing::warn!(stream_id, "Flux migration charge failed: {err:#}; dropping retransmit");
                        }
                    }
                    for item in migration_queue.drain(..) {
                        for _r in item.taken.iter().copied() { push_refunded_range(&mut refunded_ranges, _r); }
                    }
                    // audit20 L05: keep FIN owed (deferred empty-gap
                    // branch also restores it, but do not clear it
                    // here) and carry attempts forward incremented
                    // -- writing 0 let charge-failure loops bypass
                    // the 12-attempt cap forever.
                    migration_fin_pending = migration_fin_pending || downlink_done;
                    deferred_attempts_carry = decay_carry(
                        deferred_attempts_carry,
                        last_client_rx_offset.saturating_sub(carry_ack_mark),
                        downlink_win.window_bytes(),
                        &mut carry_decay_remainder,
                    );
                    carry_ack_mark = carry_ack_mark.max(last_client_rx_offset);
                    deferred_attempts_carry += 1;
                    if deferred_attempts_carry >= 12 {
                        if flux_terminal_warn_allowed() {
                            tracing::warn!(stream_id, "Flux migration charge kept failing; resetting stream");
                        }
                        send_server_prio(
                            &session,
                            &mut active_ch,
                            FluxFrame::StreamRst {
                                stream_id,
                                code: RST_REMOTE_RESET,
                            },
                        );
                        return Ok(());
                    }
                    // audit17 M2: defer the re-serve instead of
                    // hoping a later Migrate arrives.
                    match &mut deferred_migrate {
                        // audit22 L02: write attempts back into an
                        // existing entry; keep its earlier deadline.
                        Some((_, _, attempts)) => {
                            *attempts = (*attempts).max(deferred_attempts_carry);
                        }
                        None => {
                            deferred_migrate = Some((
                                Instant::now() + Duration::from_secs(1),
                                last_client_rx_offset,
                                deferred_attempts_carry,
                            ));
                        }
                    }
                }
                // Loop top queues the now-charged frame.
            }
            ev = ev_rx.recv() => {
                let Some(ev) = ev else {
                    return Ok(());
                };
                event_sender.note_received(&ev);
                let mut cur_ev = Some(ev);
                let mut drained = 0usize;
                while let Some(event) = cur_ev.take() {
                    match event {
                        ServerStreamEvent::Data {
                            epoch,
                            offset,
                            payload,
                            reply_ch,
                        } => {
                            // Accept first, adopt epoch/channel
                            // only inside the accepted window
                            // (see buffered path); a gap /
                            // past-FIN error resets the stream
                            // explicitly instead of killing the
                            // task silently.
                            if uplink_recv.data_rejected(epoch, offset, payload.len()) {
                                if flux_terminal_warn_allowed() {
                                    tracing::warn!(
                                        stream_id,
                                        epoch,
                                        "Flux uplink data epoch outside accepted window; resetting stream"
                                    );
                                }
                                send_server_prio(
                                    &session,
                                    &mut active_ch,
                                    FluxFrame::StreamRst {
                                        stream_id,
                                        code: RST_REMOTE_RESET,
                                    },
                                );
                                return Ok(());
                            }
                            let accepted =
                                match uplink_recv.accept_data(epoch, offset, payload) {
                                    Ok(accepted) => accepted,
                                    Err(error) => {
                                        if flux_terminal_warn_allowed() {
                                            tracing::warn!(
                                                stream_id,
                                                "Flux uplink data rejected: {error:#}; resetting stream"
                                            );
                                        }
                                        send_server_prio(
                                            &session,
                                            &mut active_ch,
                                            FluxFrame::StreamRst {
                                                stream_id,
                                                code: RST_REMOTE_RESET,
                                            },
                                        );
                                        return Ok(());
                                    }
                                };
                            if accepted.is_some()
                                && (epoch > downlink_epoch
                                    || (epoch == downlink_epoch
                                        && !Arc::ptr_eq(&active_ch, &reply_ch)))
                            {
                                downlink_epoch = epoch;
                                active_ch = reply_ch;
                            }
                            if let Some(fresh) = accepted
                                && !enqueue_uplink(
                                    &mut uplink_queue,
                                    &mut uplink_queued_bytes,
                                    fresh,
                                )
                            {
                                // Peer ignored the Ack window:
                                // reset this stream rather than
                                // queue uplink without bound.
                                send_server_prio(
                                    &session,
                                    &mut active_ch,
                                    FluxFrame::StreamRst {
                                        stream_id,
                                        code: RST_REMOTE_RESET,
                                    },
                                );
                                return Ok(());
                            }
                        }
                        ServerStreamEvent::Ack { ack_offset } => {
                            // audit21 L04: clamp over-ack to what
                            // was actually sent; an inflated
                            // offset poisoned deferred re-serve
                            // and cleared refunded ranges.
                            let ack_offset =
                                ack_offset.min(downlink_win.next_offset());
                            last_client_rx_offset = last_client_rx_offset.max(ack_offset);
                            downlink_win.ack(ack_offset);
                            // audit18 L01: full ack clears the
                            // deferred re-serve even after FIN;
                            // FIN delivery is migration_fin_pending's
                            // job, not a 60s FIN resend loop.
                            if !downlink_win.has_unacked() {
                                deferred_migrate = None;
                                deferred_attempts_carry = 0;
                                carry_decay_remainder = 0;
                                carry_ack_mark =
                                    carry_ack_mark.max(last_client_rx_offset);
                                covered_watermark = None;
                                covered_stuck_rearms = 0;
                            }
                            // Confirmed-delivered ranges no longer
                            // need retransmit re-charge bookkeeping.
                            refunded_ranges.retain(|&(_, end)| end > ack_offset);
                        }
                        ServerStreamEvent::Migrate {
                            epoch,
                            client_rx_offset,
                            new_ch,
                        } => {
                            let client_rx_offset =
                                client_rx_offset.min(downlink_win.next_offset());
                            if uplink_recv.accept_migrate(epoch) {
                                // audit16 M1 decision (see state
                                // comment): dedupe only when the
                                // gap is already in flight on a
                                // live channel, or the burst
                                // window is exhausted. A resume
                                // pointing at frames queued into
                                // a now-dead channel re-serves.
                                let now = Instant::now();
                                while migrate_serve_history
                                    .front()
                                    .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(1))
                                {
                                    migrate_serve_history.pop_front();
                                }
                                let in_flight = !migration_queue.is_empty()
                                    || pending_downlink.is_some()
                                    || migration_fin_pending;
                                let prev_channel_dead = last_migrate_channel
                                    .as_ref()
                                    .is_some_and(|ch| ch.is_dead())
                                    || active_ch.is_dead();
                                last_client_rx_offset =
                                    last_client_rx_offset.max(client_rx_offset);
                                // audit17 M2: in_flight only proves
                                // the tail is queued; check the
                                // resume gap is fully covered by
                                // the migration queue + pending
                                // frame before deduping. Known-lost
                                // (dead prev channel, nothing in
                                // flight) always re-serves, burst
                                // or not.
                                // audit26 L08: only pay gap/coverage
                                // when the dedupe first branch can
                                // actually fire; burst-exhausted and
                                // history-empty migrates short-circuit.
                                let gap_nonempty =
                                    downlink_win.has_unacked_from(client_rx_offset);
                                let known_lost = prev_channel_dead && !in_flight;
                                // audit27: a dedupe flood must
                                // not pay O(queue+ranges)
                                // coverage per Migrate. Within
                                // 50ms of the last dedupe, skip
                                // the proof and dedupe anyway;
                                // the deferred re-serve below
                                // still guarantees the gap is
                                // eventually re-served.
                                let dedupe_flood = last_dedupe_migrate.is_some_and(|at| {
                                    now.duration_since(at) < Duration::from_millis(50)
                                });
                                let need_gap_covered = !dedupe_flood
                                    && !migrate_reserve_bypass
                                    && !known_lost
                                    && in_flight
                                    && !prev_channel_dead
                                    && !migrate_serve_history.is_empty()
                                    && migrate_serve_history.len() < MIGRATE_SERVE_BURST;
                                let gap_covered = if need_gap_covered {
                                    let gap =
                                        downlink_win.unacked_ranges_from(client_rx_offset);
                                    let covered_ranges = merged_coverage_ranges(
                                        migration_queue
                                            .iter()
                                            .map(|item| {
                                                (
                                                    item.offset,
                                                    item.offset + item.chunk.len() as u64,
                                                )
                                            })
                                            .chain(pending_downlink.range()),
                                    );
                                    gap.iter().all(|(offset, end)| {
                                        ranges_cover(&covered_ranges, *offset, *end)
                                    })
                                } else {
                                    dedupe_flood
                                        && in_flight
                                        && !prev_channel_dead
                                        && !migrate_serve_history.is_empty()
                                };
                                let dedupe_retransmit = !migrate_reserve_bypass
                                    && !known_lost
                                    && ((in_flight
                                        && gap_covered
                                        && !prev_channel_dead
                                        && !migrate_serve_history.is_empty())
                                        || migrate_serve_history.len() >= MIGRATE_SERVE_BURST);
                                if dedupe_retransmit {
                                    last_dedupe_migrate = Some(now);
                                }
                                if !dedupe_retransmit {
                                    migrate_reserve_bypass = false;
                                    // audit19 L03: a fresh serve
                                    // must not reset the attempt
                                    // cap (migrate->kill cycles
                                    // extended the drain forever).
                                    deferred_attempts_carry = decay_carry(
                                        deferred_attempts_carry,
                                        last_client_rx_offset
                                            .saturating_sub(carry_ack_mark),
                                        downlink_win.window_bytes(),
                                        &mut carry_decay_remainder,
                                    );
                                    carry_ack_mark =
                                        carry_ack_mark.max(last_client_rx_offset);
                                    if let Some((_, _, attempts)) =
                                        deferred_migrate.take()
                                        && (gap_nonempty || downlink_done)
                                    {
                                        deferred_attempts_carry =
                                            deferred_attempts_carry.max(attempts + 1);
                                    } else if gap_nonempty || downlink_done {
                                        deferred_attempts_carry += 1;
                                    }
                                    covered_watermark = None;
                                    covered_stuck_rearms = 0;
                                    // audit21 L04: fresh serves
                                    // count toward the cap too;
                                    // migrate->kill cycles cannot
                                    // renew forever.
                                    if deferred_attempts_carry >= 12
                                        && (gap_nonempty || downlink_done)
                                    {
                                        if flux_terminal_warn_allowed() {
                                            tracing::warn!(stream_id, "Flux migrate re-serve gave up after {deferred_attempts_carry} attempts; resetting stream");
                                        }
                                        send_server_prio(
                                            &session,
                                            &mut active_ch,
                                            FluxFrame::StreamRst {
                                                stream_id,
                                                code: RST_REMOTE_RESET,
                                            },
                                        );
                                        return Ok(());
                                    }
                                } else if gap_nonempty || downlink_done {
                                    // Defer, don't drop: re-serve
                                    // when the burst window passes.
                                    let deadline = migrate_serve_history
                                        .front()
                                        .map(|at| *at + Duration::from_secs(1))
                                        .unwrap_or_else(|| now + Duration::from_secs(1))
                                        .max(now + Duration::from_millis(50));
                                    // audit18 L01: preserve the
                                    // attempt count -- resetting
                                    // it let periodic dedup
                                    // Migrates re-arm forever.
                                    // audit21 L04: deferred None
                                    // must not reset carry.
                                    let prev_attempts = deferred_migrate
                                        .map(|(_, _, attempts)| attempts)
                                        .unwrap_or(0)
                                        .max(deferred_attempts_carry);
                                    // audit22 L02: repeated dedupe
                                    // migrates must not push the
                                    // deadline out forever.
                                    let deadline = deferred_migrate
                                        .map(|(existing, _, _)| existing.min(deadline))
                                        .unwrap_or(deadline);
                                    deferred_migrate = Some((
                                        deadline,
                                        client_rx_offset,
                                        prev_attempts,
                                    ));
                                }
                                if dedupe_retransmit {
                                    // audit15 L-30: do NOT discard
                                    // the in-flight retransmit /
                                    // pending frame and then
                                    // suppress the requeue (that
                                    // stranded the downlink gap).
                                    // Adopt channel/epoch, restamp
                                    // the pending frame, and let
                                    // the queued retransmit drive
                                    // on the new channel.
                                    pending_downlink.restamp_epoch(epoch);
                                } else {
                                    // A charged pending frame
                                    // discarded by migration is
                                    // refunded and its range
                                    // remembered, so the resend
                                    // below re-charges exactly it.
                                    // An unfinished earlier
                                    // retransmit is discarded the
                                    // same way: restore its taken
                                    // ranges, Drop refunds any
                                    // completed recharge.
                                    pending_downlink
                                        .discard_recording(&mut refunded_ranges);
                                    for item in migration_queue.drain(..) {
                                        for _r in item.taken.iter().copied() {
                                            push_refunded_range(&mut refunded_ranges, _r);
                                        }
                                    }
                                }
                                downlink_epoch = epoch;
                                active_ch = new_ch;
                                downlink_win.ack(client_rx_offset);
                                refunded_ranges.retain(|&(_, end)| end > client_rx_offset);
                                let _ = active_ch.send_prio(FluxFrame::StreamAck {
                                    stream_id,
                                    ack_offset: uplink_written_offset,
                                });
                                // Retransmit is not re-billed: the
                                // first charge (at read time)
                                // stands, so a lost ack does not
                                // double-charge delivered bytes.
                                // Only ranges previously refunded
                                // (frame never queued) are charged
                                // again here, so migration cannot
                                // replay the window for free either.
                                // The queue is driven by the select
                                // loop (charge branch + space
                                // waiter), not inline.
                                let retransmit = if dedupe_retransmit {
                                    Vec::new()
                                } else {
                                    downlink_win.unacked_from(client_rx_offset)
                                };
                                // audit16 M1: an empty-window
                                // Migrate must not arm the gate;
                                // data queued later into a dying
                                // channel still needs its serve.
                                if !dedupe_retransmit
                                    && (!retransmit.is_empty() || downlink_done)
                                {
                                    migrate_serve_history.push_back(Instant::now());
                                    last_migrate_channel = Some(active_ch.clone());
                                }
                                for (offset, chunk) in retransmit {
                                    let end = offset + chunk.len() as u64;
                                    let (recharge, taken) =
                                        take_refunded_overlap(&mut refunded_ranges, offset, end);
                                    migration_queue.push_back(MigrationRetransmit {
                                        offset,
                                        chunk,
                                        recharge,
                                        taken,
                                        charge: None,
                                        charged: Arc::new(AtomicBool::new(false)),
                                        sent: false,
                                        core_session: session.core_session.clone(),
                                    });
                                }
                                migration_fin_pending =
                                    migration_fin_pending || downlink_done;
                            } else if epoch < uplink_recv.active_epoch() {
                                // Stale duplicate migrate
                                // retransmit (audit13 L-01):
                                // the stream already migrated
                                // past it; ignoring is correct,
                                // RST would kill a healthy
                                // migrated stream.
                                static STALE_MIGRATE_GATE: crate::admission::WarnGate =
                                    crate::admission::WarnGate::new();
                                if STALE_MIGRATE_GATE.allow(Duration::from_secs(1)) {
                                    tracing::debug!(
                                        stream_id,
                                        epoch,
                                        "Flux stale migrate ignored"
                                    );
                                }
                            } else {
                                // Rejected migration (epoch jump
                                // over the cap): tell
                                // the client instead of leaving
                                // it believing it migrated while
                                // downlink stays on the old
                                // channel.
                                if flux_terminal_warn_allowed() {
                                    tracing::warn!(
                                        stream_id,
                                        epoch,
                                        "Flux migrate rejected (epoch outside accepted window); resetting stream"
                                    );
                                }
                                send_server_prio(
                                    &session,
                                    &mut active_ch,
                                    FluxFrame::StreamRst {
                                        stream_id,
                                        code: RST_REMOTE_RESET,
                                    },
                                );
                                return Ok(());
                            }
                        }
                        ServerStreamEvent::Fin {
                            epoch,
                            final_offset,
                        } => {
                            if uplink_recv.fin_rejected(epoch, final_offset) {
                                if flux_terminal_warn_allowed() {
                                    tracing::warn!(
                                        stream_id,
                                        epoch,
                                        final_offset,
                                        "Flux uplink FIN rejected; resetting stream"
                                    );
                                }
                                send_server_prio(
                                    &session,
                                    &mut active_ch,
                                    FluxFrame::StreamRst {
                                        stream_id,
                                        code: RST_REMOTE_RESET,
                                    },
                                );
                                return Ok(());
                            }
                            let _ = uplink_recv.accept_fin(epoch, final_offset);
                        }
                        ServerStreamEvent::AdoptChannel { epoch, new_ch } => {
                            if epoch > downlink_epoch
                                && epoch - downlink_epoch
                                    > crate::flux::frame::MAX_EPOCH_JUMP
                            {
                                // Over-window adopt used to be
                                // silently ignored while the
                                // client believed the new
                                // channel was adopted
                                // (audit13 L-01).
                                if flux_terminal_warn_allowed() {
                                    tracing::warn!(
                                        stream_id,
                                        epoch,
                                        "Flux adopt-channel epoch outside accepted window; resetting stream"
                                    );
                                }
                                send_server_prio(
                                    &session,
                                    &mut active_ch,
                                    FluxFrame::StreamRst {
                                        stream_id,
                                        code: RST_REMOTE_RESET,
                                    },
                                );
                                return Ok(());
                            }
                            if (epoch > downlink_epoch
                                && uplink_recv.accept_migrate(epoch))
                                || (epoch == downlink_epoch
                                    && !Arc::ptr_eq(&active_ch, &new_ch))
                            {
                                downlink_epoch = epoch;
                                active_ch = new_ch;
                            }
                        }
                        ServerStreamEvent::Rst => {
                            return Ok(());
                        }
                    }
                    drained += 1;
                    if drained < STREAM_EVENT_BURST_MAX {
                        cur_ev = ev_rx.try_recv().ok();
                        if let Some(next) = &cur_ev {
                            event_sender.note_received(next);
                        }
                    }
                }
            }
            read_res = remote_read.read(&mut read_buf[..remote_read_cap]), if can_read_remote => {
                match read_res {
                    Ok(0) => {
                        downlink_done = true;
                        let final_offset = downlink_win.next_offset();
                        let fin_frame = FluxFrame::StreamFin {
                            stream_id,
                            epoch: downlink_epoch,
                            final_offset,
                        };
                        match active_ch.try_send_stream(fin_frame) {
                            Ok(()) => {}
                            Err(Some(returned)) => pending_downlink.set(returned),
                            // audit19 L04: FIN into a dead channel
                            // is owed, not dropped.
                            Err(None) => {
                                migration_fin_pending = true;
                                if deferred_migrate.is_none() {
                                    deferred_migrate = Some((
                                        Instant::now() + Duration::from_secs(1),
                                        last_client_rx_offset,
                                        deferred_attempts_carry,
                                    ));
                                }
                            }
                        }
                        if uplink_done && half_close_deadline.is_none() {
                            half_close_deadline = Some(Instant::now() + Duration::from_secs(5));
                        }
                    }
                    Ok(n) => {
                        // Charge as a select branch, not inline:
                        // limiter wait must not freeze uplink
                        // events (M-02).
                        let chunk = Bytes::copy_from_slice(&read_buf[..n]);
                        let charged = Arc::new(AtomicBool::new(false));
                        let core_session = session.core_session.clone();
                        let charged_flag = charged.clone();
                        pending_charge = Some(PendingDownloadCharge {
                            chunk,
                            charge: Box::pin(async move {
                                core_session.record_download(n).await?;
                                charged_flag.store(true, Ordering::Release);
                                Ok(())
                            }),
                            charged,
                            core_session: session.core_session.clone(),
                        });
                    }
                    Err(err) => {
                        send_server_prio(
                            &session,
                            &mut active_ch,
                            FluxFrame::StreamRst {
                                stream_id,
                                code: RST_REMOTE_RESET,
                            },
                        );
                        return Err(err).context("read Flux target TCP");
                    }
                }
            }
        }
    }
}

/// A downlink frame that was already charged
/// (`record_download`) but could not be queued yet because the
/// channel queue was full. RAII refund guard: queueing the
/// frame disarms it; every other exit — stream RST, core
/// session cancel, half-close drain deadline, event channel
/// close, remote read error, an uplink `?`, task abort, or
/// migration discarding it — refunds the undelivered payload
/// exactly once instead of billing bytes never sent. (Frames
/// already accepted into the channel queue are the writer's
/// responsibility and are not covered here.)
struct PendingDownlink {
    frame: Option<FluxFrame>,
    core_session: CoreSession,
}

impl PendingDownlink {
    fn new(core_session: CoreSession) -> Self {
        Self {
            frame: None,
            core_session,
        }
    }

    fn is_none(&self) -> bool {
        self.frame.is_none()
    }

    fn is_some(&self) -> bool {
        self.frame.is_some()
    }

    /// Byte range of the parked StreamData frame, if any
    /// (audit17 M2 coverage check).
    fn range(&self) -> Option<(u64, u64)> {
        match &self.frame {
            Some(FluxFrame::StreamData {
                offset, payload, ..
            }) if !payload.is_empty() => Some((*offset, *offset + payload.len() as u64)),
            _ => None,
        }
    }

    /// Park a charged frame. Replacing a parked frame refunds
    /// the old one first (defensive: callers only park when
    /// empty, but a leak here would bill undelivered bytes).
    fn set(&mut self, frame: FluxFrame) {
        self.discard();
        self.frame = Some(frame);
    }

    /// Re-stamp a parked StreamData/Fin frame to a new epoch
    /// (deduped migrate adopting a channel, audit15 L-30).
    fn restamp_epoch(&mut self, epoch: u32) {
        match &mut self.frame {
            Some(FluxFrame::StreamData { epoch: e, .. })
            | Some(FluxFrame::StreamFin { epoch: e, .. }) => *e = epoch,
            _ => {}
        }
    }

    /// Take the frame out without refunding: the caller now
    /// owns the charge and must queue it, re-park it, or refund
    /// it explicitly.
    fn take_disarmed(&mut self) -> Option<FluxFrame> {
        self.frame.take()
    }

    /// Drop the parked frame and refund its charge.
    fn discard(&mut self) {
        if let Some(frame) = self.frame.take() {
            self.refund(&frame);
        }
    }

    /// Like `discard`, but record the refunded byte range so a
    /// later migration retransmit re-charges exactly it.
    fn discard_recording(&mut self, refunded_ranges: &mut Vec<(u64, u64)>) {
        if let Some(frame) = self.frame.take() {
            if let FluxFrame::StreamData {
                offset, payload, ..
            } = &frame
                && !payload.is_empty()
            {
                push_refunded_range(refunded_ranges, (*offset, *offset + payload.len() as u64));
            }
            self.refund(&frame);
        }
    }

    fn refund(&self, frame: &FluxFrame) {
        if let FluxFrame::StreamData { payload, .. } = frame
            && !payload.is_empty()
        {
            self.core_session.unrecord_download(payload.len());
        }
    }
}

impl Drop for PendingDownlink {
    fn drop(&mut self) {
        self.discard();
    }
}

/// Remove the overlap of `[start, end)` from the refunded
/// ranges, returning (overlap bytes, removed sub-ranges) so a
/// failed retransmit can put them back. Ranges are disjoint
/// chunk ranges in practice; the split logic keeps it exact
/// for partial overlaps (resume offset inside a chunk).
/// audit22 L02: ack progress decays the attempt carry
/// proportionally instead of clearing it. 1-byte trickle ack
/// earns no decay; acking >= 1/4 window clears it (same
/// substantial-progress bar as window growth).
/// audit24 L27: terminal per-stream warns share one 1/s
/// gate; stream churn must not flood the log (the RST is
/// still sent either way).
fn flux_terminal_warn_allowed() -> bool {
    static GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
    GATE.allow(std::time::Duration::from_secs(1))
}

fn decay_carry(carry: u32, progress_bytes: u64, window_bytes: usize, remainder: &mut u64) -> u32 {
    if progress_bytes == 0 {
        return carry;
    }
    // audit23 L05: cap the denominator at the default window;
    // a grown 4MiB window must not raise the substantial-
    // progress bar so 256KiB/cycle real delivery never decays.
    let window = (window_bytes as u64).clamp(1, DEFAULT_STREAM_WINDOW_BYTES as u64);
    if progress_bytes.saturating_mul(4) >= window {
        *remainder = 0;
        return 0;
    }
    // audit24 L03: integer truncation used to discard
    // sub-threshold progress every cycle (sustained 80KiB/cycle
    // at a 1MiB window decayed 0 forever). Credit accumulates
    // in the remainder so sustained delivery decays in total,
    // while a 1-byte trickle still earns nothing in 12 cycles.
    let credit = remainder.saturating_add(progress_bytes.saturating_mul(12));
    let proportional = (credit / window) as u32;
    let mut decay = proportional;
    // audit25 L27 + audit26 L08: sustained real progress must
    // at least offset the +1 carry increment. Threshold is
    // window/512 (~2KiB at 1MiB) so the cliff below window/64
    // is gone; a 1-byte trickle still earns nothing. Forced
    // decay consumes the accumulated credit (no double count
    // via remainder).
    if progress_bytes.saturating_mul(512) >= window {
        decay = decay.max(1);
    }
    // audit27: forced decay must not zero the accumulated
    // credit remainder (it always did: credit % window <
    // window <= extra * window), or sub-proportional
    // sustained progress lost its credit every cycle.
    *remainder = credit % window;
    carry.saturating_sub(decay)
}

/// audit22 M4: sort+merge coverage ranges once; ranges_cover is
/// then a binary search per query instead of rebuild+sort.
fn merged_coverage_ranges(ranges: impl Iterator<Item = (u64, u64)>) -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = ranges.filter(|(s, e)| e > s).collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match merged.last_mut() {
            Some((_, last_end)) if start <= *last_end => {
                *last_end = (*last_end).max(end);
            }
            _ => merged.push((start, end)),
        }
    }
    merged
}

fn ranges_cover(merged: &[(u64, u64)], start: u64, end: u64) -> bool {
    if start >= end {
        return true;
    }
    // Last range starting at or before `start` is the only one
    // that can cover the head (ranges are merged/disjoint).
    let idx = merged.partition_point(|(range_start, _)| *range_start <= start);
    idx > 0 && merged[idx - 1].1 >= end
}

/// audit22 M4 + audit23 M4: insert a refunded range keeping
/// the list sorted/disjoint/merged regardless of arrival
/// order. The old tail-only merge swallowed disjoint ranges
/// pushed after a higher tail (pending frame first, migration
/// taken ranges second), making refunded bytes free to resend.
fn push_refunded_range(ranges: &mut Vec<(u64, u64)>, mut range: (u64, u64)) {
    if range.1 <= range.0 {
        return;
    }
    // First range that could overlap/touch `range`.
    let start_idx = ranges.partition_point(|&(_, end)| end < range.0);
    let mut end_idx = start_idx;
    while end_idx < ranges.len() && ranges[end_idx].0 <= range.1 {
        range.0 = range.0.min(ranges[end_idx].0);
        range.1 = range.1.max(ranges[end_idx].1);
        end_idx += 1;
    }
    ranges.splice(start_idx..end_idx, [range]);
}

fn take_refunded_overlap(
    ranges: &mut Vec<(u64, u64)>,
    start: u64,
    end: u64,
) -> (usize, Vec<(u64, u64)>) {
    if start >= end || ranges.is_empty() {
        return (0, Vec::new());
    }
    // audit23 M4/L03: ranges are sorted/disjoint; only the
    // overlapping segment is rebuilt, not the whole table.
    let first = ranges.partition_point(|&(_, range_end)| range_end <= start);
    let mut bytes = 0usize;
    let mut taken = Vec::new();
    let mut kept = Vec::new();
    let mut last = first;
    while last < ranges.len() && ranges[last].0 < end {
        let (range_start, range_end) = ranges[last];
        let overlap_start = range_start.max(start);
        let overlap_end = range_end.min(end);
        if overlap_start < overlap_end {
            bytes += (overlap_end - overlap_start) as usize;
            taken.push((overlap_start, overlap_end));
            if range_start < overlap_start {
                kept.push((range_start, overlap_start));
            }
            if overlap_end < range_end {
                kept.push((overlap_end, range_end));
            }
        } else {
            kept.push((range_start, range_end));
        }
        last += 1;
    }
    ranges.splice(first..last, kept);
    (bytes, taken)
}

/// Try to queue the charged pending downlink frame once.
/// On a dead channel, migrate to another live channel when one
/// exists; otherwise refund the payload, since the frame will
/// never be delivered. Leaves the frame in `pending` when the
/// (possibly new) channel queue is still full.
/// Returns true when a parked StreamFin was lost to a dead
/// channel (audit19 L04) so the caller can re-arm FIN delivery.
fn retry_pending_downlink(
    session: &FluxServerSession,
    active_ch: &mut Arc<ServerChannelHandle>,
    pending: &mut PendingDownlink,
    refunded_ranges: &mut Vec<(u64, u64)>,
) -> bool {
    let Some(frame) = pending.take_disarmed() else {
        return false;
    };
    let is_fin = matches!(frame, FluxFrame::StreamFin { .. });
    let charged = match &frame {
        FluxFrame::StreamData { payload, .. } => payload.len(),
        _ => 0,
    };
    let charged_range = match &frame {
        FluxFrame::StreamData {
            offset, payload, ..
        } if !payload.is_empty() => Some((*offset, *offset + payload.len() as u64)),
        _ => None,
    };
    // Refund + remember the range for retransmit re-charge.
    let refund = |refunded_ranges: &mut Vec<(u64, u64)>| {
        session.core_session.unrecord_download(charged);
        if let Some(range) = charged_range {
            push_refunded_range(refunded_ranges, range);
        }
    };
    if active_ch.is_dead() {
        match session.pick_downlink_channel(active_ch) {
            Some(next) if !Arc::ptr_eq(&next, active_ch) => {
                *active_ch = next;
                match active_ch.try_send_stream(frame) {
                    Ok(()) => false,
                    Err(Some(returned)) => {
                        pending.set(returned);
                        false
                    }
                    Err(None) => {
                        refund(refunded_ranges);
                        is_fin
                    }
                }
            }
            _ => {
                refund(refunded_ranges);
                is_fin
            }
        }
    } else {
        match active_ch.try_send_stream(frame) {
            Ok(()) => false,
            Err(Some(returned)) => {
                pending.set(returned);
                false
            }
            // Died between the is_dead check and the send: the
            // charged frame is gone, so refund it.
            Err(None) => {
                refund(refunded_ranges);
                is_fin
            }
        }
    }
}

fn send_server_prio(
    session: &FluxServerSession,
    active_ch: &mut Arc<ServerChannelHandle>,
    frame: FluxFrame,
) {
    if active_ch.send_prio(frame.clone()) {
        return;
    }
    if let Some(next) = session.pick_downlink_channel(active_ch) {
        *active_ch = next;
        let _ = active_ch.send_prio(frame);
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_server_udp_datagram(
    session: &Arc<FluxServerSession>,
    ch: &Arc<ServerChannelHandle>,
    assoc_id: u32,
    packet_id: u32,
    frag_index: u8,
    frag_total: u8,
    target: ProxyTarget,
    payload: Bytes,
) -> Result<()> {
    ensure!(
        frag_total >= 1 && frag_index < frag_total,
        "invalid Flux UDP fragment header"
    );
    let complete = if frag_total == 1 {
        (target, payload.to_vec())
    } else {
        let mut frags = session.udp_fragments.lock().await;
        frags.retain(|_, entry| entry.created_at.elapsed() < UDP_FRAG_TIMEOUT);
        if frags.len() >= MAX_PENDING_PACKETS && !frags.contains_key(&(assoc_id, packet_id)) {
            return Ok(());
        }
        let entry = frags
            .entry((assoc_id, packet_id))
            .or_insert_with(|| ServerUdpFragmentEntry {
                target: target.clone(),
                created_at: Instant::now(),
                fragments: FragmentPayload::new(frag_total),
            });
        if entry.fragments.count() != usize::from(frag_total) || entry.target != target {
            // Later fragments naming a different target than
            // the first are a protocol error, not a re-route.
            frags.remove(&(assoc_id, packet_id));
            return Ok(());
        }
        match entry.fragments.insert(frag_index, payload.to_vec()) {
            Ok(Some(assembled)) => {
                let tgt = entry.target.clone();
                frags.remove(&(assoc_id, packet_id));
                (tgt, assembled)
            }
            Ok(None) => return Ok(()),
            Err(_) => {
                frags.remove(&(assoc_id, packet_id));
                return Ok(());
            }
        }
    };

    let (resolved_target, data) = complete;
    let assoc = get_or_create_server_udp_assoc(session, ch, assoc_id).await?;
    *assoc.preferred_ch.lock().unwrap_or_else(|e| e.into_inner()) = ch.clone();
    *assoc.last_seen.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    assoc
        .socket
        .send_routed_counted(&session.core_session, &resolved_target, &data)
        .await
        .context("send Flux outbound UDP")?;
    Ok(())
}

async fn get_or_create_server_udp_assoc(
    session: &Arc<FluxServerSession>,
    ch: &Arc<ServerChannelHandle>,
    assoc_id: u32,
) -> Result<Arc<ServerUdpAssoc>> {
    // Check under the lock, bind outside it (a slow bind must not
    // stall every other assoc), then recheck at insert.
    {
        let mut assocs = session.udp_assocs.lock().await;
        assocs.retain(|_, item| {
            !item.dead.load(Ordering::Acquire)
                && item
                    .last_seen
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .elapsed()
                    < UDP_ASSOC_IDLE_TIMEOUT
        });
        if let Some(existing) = assocs.get(&assoc_id) {
            return Ok(existing.clone());
        }
        ensure!(
            assocs.len() < MAX_UDP_ASSOCS_PER_SESSION,
            "Flux session UDP association limit reached"
        );
    }
    let socket = Arc::new(crate::server_routing::RoutedUdpSocket::bind_dual_stack().await?);
    let assoc = Arc::new(ServerUdpAssoc {
        socket: socket.clone(),
        preferred_ch: StdMutex::new(ch.clone()),
        last_seen: StdMutex::new(Instant::now()),
        recv_task: StdMutex::new(None),
        dead: AtomicBool::new(false),
        downlink_permits: Arc::new(Semaphore::new(8)),
    });
    {
        let mut assocs = session.udp_assocs.lock().await;
        if let Some(existing) = assocs.get(&assoc_id)
            && !existing.dead.load(Ordering::Acquire)
        {
            return Ok(existing.clone());
        }
        ensure!(
            assocs.len() < MAX_UDP_ASSOCS_PER_SESSION,
            "Flux session UDP association limit reached"
        );
        assocs.insert(assoc_id, assoc.clone());
    }

    let session_weak = Arc::downgrade(session);
    let assoc_weak = Arc::downgrade(&assoc);
    let cancel = session.core_session.clone();
    let task = tokio::spawn(async move {
        let run = async {
            loop {
                // Idle deadline follows last_seen, which uplink
                // datagrams also refresh: a send-only association
                // must not be evicted (and its source port
                // changed) every idle period.
                let Some(assoc_ref) = assoc_weak.upgrade() else {
                    return;
                };
                let idle_for = assoc_ref
                    .last_seen
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .elapsed();
                let Some(remaining) = UDP_ASSOC_IDLE_TIMEOUT.checked_sub(idle_for) else {
                    return;
                };
                drop(assoc_ref);
                let received = tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(remaining) => continue,
                    res = socket.recv() => res,
                };
                let Ok((src_target, payload)) = received else {
                    return;
                };
                let read = payload.len();
                let buf = payload;
                let (Some(sess), Some(assoc_ref)) = (session_weak.upgrade(), assoc_weak.upgrade())
                else {
                    return;
                };
                *assoc_ref
                    .last_seen
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Instant::now();
                let pref = assoc_ref
                    .preferred_ch
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                // Resolve the delivery channel and fragmentation
                // before charging: a packet with nowhere to go must
                // not be billed.
                let Some(out_ch) = sess.pick_downlink_channel(&pref) else {
                    continue;
                };
                let pkt_id = sess.next_udp_packet_id.fetch_add(1, Ordering::Relaxed);
                let source = match src_target {
                    ProxyTarget::Ip(addr) => ProxyTarget::Ip(canonicalize_socket_addr(addr)),
                    domain => domain,
                };
                let slices: Vec<Bytes> = if read == 0 {
                    vec![Bytes::new()]
                } else {
                    buf[..read]
                        .chunks(MAX_UDP_SLICE_BYTES)
                        .map(Bytes::copy_from_slice)
                        .collect()
                };
                if slices.len() > u8::MAX as usize {
                    continue;
                }
                let Ok(permit) = assoc_ref.downlink_permits.clone().try_acquire_owned() else {
                    continue;
                };
                let sess = sess.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if sess.core_session.record_download(read).await.is_err() {
                        return;
                    }
                    let total = slices.len() as u8;
                    let mut unsent = read;
                    for (idx, slice) in slices.into_iter().enumerate() {
                        let slice_len = slice.len();
                        let frame = FluxFrame::UdpDatagram {
                            assoc_id,
                            packet_id: pkt_id,
                            frag_index: idx as u8,
                            frag_total: total,
                            target: source.clone(),
                            payload: slice,
                        };
                        if !out_ch.send_stream(frame).await {
                            sess.core_session.unrecord_download(unsent);
                            break;
                        }
                        unsent -= slice_len;
                    }
                });
            }
        };
        run.await;
        // Mark dead and evict ourselves so the next datagram
        // recreates the association instead of blackholing.
        if let Some(assoc_ref) = assoc_weak.upgrade() {
            assoc_ref.dead.store(true, Ordering::Release);
        }
        if let Some(sess) = session_weak.upgrade() {
            let mut assocs = sess.udp_assocs.lock().await;
            if assocs
                .get(&assoc_id)
                .is_some_and(|item| item.dead.load(Ordering::Acquire))
            {
                assocs.remove(&assoc_id);
            }
        }
    });
    *assoc.recv_task.lock().unwrap_or_else(|e| e.into_inner()) = Some(task);
    Ok(assoc)
}

#[cfg(test)]
mod authentication_tests {
    use super::*;

    #[tokio::test]
    async fn rejected_credentials_do_not_consume_replay_capacity() -> Result<()> {
        let core = ProxyCore::new(vec![crate::core::CoreUser::password("u", "valid")])?;
        let registry = Arc::new(FluxServerRegistry {
            core,
            udp_enabled: AtomicBool::new(true),
            hello_replay: ReplayCache::new(Duration::from_secs(auth::HELLO_REPLAY_TTL_SECS), 1),
            hello_rate: StdMutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            next_channel_uid: AtomicU64::new(1),
        });
        for (nonce, password, accepted) in
            [(1, "wrong", false), (2, "wrong", false), (3, "valid", true)]
        {
            let (client, server) = tokio::io::duplex(4096);
            let (mut reader, mut writer, _) =
                split_boxed_stream_with_binding(Box::new(client), None);
            let (server_reader, server_writer, guard) =
                split_boxed_stream_with_binding(Box::new(server), None);
            let registry = registry.clone();
            let server_task = tokio::spawn(async move {
                handle_server_channel(
                    server_reader,
                    server_writer,
                    guard,
                    "127.0.0.1:1234".parse().unwrap(),
                    FluxTransportKind::Tcp,
                    Some([7; 32]),
                    false,
                    registry,
                )
                .await
            });
            let session_id = [nonce; 16];
            let ephemeral_secret = StaticSecret::from([nonce; 32]);
            let ephemeral = PublicKey::from(&ephemeral_secret).to_bytes();
            let server_pub = PublicKey::from(&StaticSecret::from([7; 32]));
            let secret = *ephemeral_secret.diffie_hellman(&server_pub).as_bytes();
            let credential = crate::protocol::password_hash(password);
            let blind = derive_blind_key(&secret, &session_id, &ephemeral)?;
            let key = handshake_key(&blind, &credential, &[0; 32])?;
            let mut hello = FluxFrame::SessionHello {
                session_id,
                client_ephemeral_pub: ephemeral,
                timestamp_secs: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
                channel_id: "test".into(),
                blinded_credential: xor_32(&blind, &credential),
                client_proof: [0; 32],
            };
            let proof = auth::client_proof(&key, &hello)?;
            if let FluxFrame::SessionHello { client_proof, .. } = &mut hello {
                *client_proof = proof;
            }
            writer.write_frame(&hello, true).await?;
            let response = reader.read_frame().await?;
            assert_eq!(response.is_some(), accepted);
            drop(reader);
            drop(writer);
            assert_eq!(server_task.await?.is_ok(), accepted);
        }
        Ok(())
    }
    #[tokio::test]
    async fn zero_secret_hello_is_rejected() -> Result<()> {
        // OriginPlain without a private_key used to accept a
        // hello whose credential mask key anyone could derive.
        let core = ProxyCore::new(vec![crate::core::CoreUser::password("u", "valid")])?;
        let registry = Arc::new(FluxServerRegistry::new(core, true));
        let (client, server) = tokio::io::duplex(4096);
        let (mut reader, mut writer, _) = split_boxed_stream_with_binding(Box::new(client), None);
        let (server_reader, server_writer, guard) =
            split_boxed_stream_with_binding(Box::new(server), None);
        let server_task = tokio::spawn(async move {
            handle_server_channel(
                server_reader,
                server_writer,
                guard,
                "127.0.0.1:1234".parse().unwrap(),
                FluxTransportKind::Tcp,
                None,
                false,
                registry,
            )
            .await
        });
        let session_id = [9u8; 16];
        let ephemeral = [9u8; 32];
        let credential = crate::protocol::password_hash("valid");
        let blind = derive_blind_key(&[0; 32], &session_id, &ephemeral)?;
        let key = handshake_key(&blind, &credential, &[0; 32])?;
        let mut hello = FluxFrame::SessionHello {
            session_id,
            client_ephemeral_pub: ephemeral,
            timestamp_secs: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            channel_id: "test".into(),
            blinded_credential: xor_32(&blind, &credential),
            client_proof: [0; 32],
        };
        let proof = auth::client_proof(&key, &hello)?;
        if let FluxFrame::SessionHello { client_proof, .. } = &mut hello {
            *client_proof = proof;
        }
        writer.write_frame(&hello, true).await?;
        assert!(reader.read_frame().await?.is_none());
        drop(reader);
        drop(writer);
        assert!(server_task.await?.is_err());
        Ok(())
    }
}

#[cfg(test)]
mod channel_queue_tests {
    use super::*;

    fn test_channel(
        stream_frames: usize,
    ) -> (
        Arc<ServerChannelHandle>,
        mpsc::Receiver<FluxFrame>,
        mpsc::Receiver<FluxFrame>,
    ) {
        let (_client, server) = tokio::io::duplex(4096);
        let (_reader, _writer, guard) = split_boxed_stream_with_binding(Box::new(server), None);
        let (prio_tx, prio_rx) = mpsc::channel(super::super::frame::PRIO_QUEUE_FRAMES);
        let (stream_tx, stream_rx) = mpsc::channel(stream_frames);
        let ch = Arc::new(ServerChannelHandle {
            uid: 1,
            transport: FluxTransportKind::Tcp,
            prio_tx,
            stream_tx,
            stream_queued_bytes: std::sync::atomic::AtomicUsize::new(0),
            stream_space: Arc::new(tokio::sync::Notify::new()),
            dead: AtomicBool::new(false),
            ready: AtomicBool::new(true),
            guard,
        });
        (ch, prio_rx, stream_rx)
    }

    fn data_frame(payload_len: usize) -> FluxFrame {
        FluxFrame::StreamData {
            stream_id: 1,
            epoch: 0,
            offset: 0,
            payload: Bytes::from(vec![7u8; payload_len]),
        }
    }

    #[tokio::test]
    async fn send_stream_wakes_when_writer_pops() {
        let (ch, _prio_rx, mut stream_rx) = test_channel(1);
        // Fill the single stream slot.
        assert!(ch.try_send_stream(data_frame(16)).is_ok());
        let sender = {
            let ch = ch.clone();
            tokio::spawn(async move { ch.send_stream(data_frame(16)).await })
        };
        // Let the sender park on the space Notify, then pop like
        // the writer loop does (accounting + notify_waiters).
        tokio::time::sleep(Duration::from_millis(50)).await;
        let popped = stream_rx.recv().await.expect("queued frame");
        ch.note_stream_frame_popped(&popped);
        let sent = tokio::time::timeout(Duration::from_secs(2), sender)
            .await
            .expect("send_stream lost its wakeup")
            .expect("sender task");
        assert!(sent);
        assert!(stream_rx.try_recv().is_ok());
    }

    #[tokio::test]
    async fn send_stream_after_pop_before_wait_still_sends() {
        // Pop + notify_waiters with no waiter registered, then
        // send: the try_send after enabling must see the space
        // instead of parking on a wakeup that already happened.
        let (ch, _prio_rx, mut stream_rx) = test_channel(1);
        assert!(ch.try_send_stream(data_frame(16)).is_ok());
        let popped = stream_rx.recv().await.expect("queued frame");
        ch.note_stream_frame_popped(&popped);
        let sent = tokio::time::timeout(Duration::from_secs(2), ch.send_stream(data_frame(16)))
            .await
            .expect("send_stream parked after space freed");
        assert!(sent);
    }

    #[tokio::test]
    async fn writer_batch_quota_lets_stream_frames_through_prio_flood() {
        let (ch, mut prio_rx, mut stream_rx) = test_channel(64);
        for seq in 0..64u64 {
            assert!(ch.send_prio(FluxFrame::Pong {
                seq,
                echo_micros: 0,
                padding: Bytes::new(),
            }));
        }
        for _ in 0..16 {
            assert!(ch.try_send_stream(data_frame(8)).is_ok());
        }
        let mut batch = Vec::new();
        fill_writer_batch(&mut batch, &mut prio_rx, &mut stream_rx, &ch);
        let stream_in_batch = batch
            .iter()
            .filter(|frame| matches!(frame, FluxFrame::StreamData { .. }))
            .count();
        assert_eq!(batch.len(), WRITER_BATCH_MAX);
        assert!(
            stream_in_batch >= 4,
            "prio flood starved stream frames: {stream_in_batch} in batch"
        );
    }

    #[tokio::test]
    async fn stream_budget_reservation_rolls_back_on_reject_and_full() {
        let (ch, _prio_rx, mut stream_rx) = test_channel(128);
        let queued = || ch.stream_queued_bytes.load(Ordering::Acquire);
        // 3 MiB queued; a further 2 MiB would exceed the 4 MiB
        // budget and must be rejected with its reservation
        // rolled back (counter unchanged, frame returned).
        assert!(ch.try_send_stream(data_frame(3 * 1024 * 1024)).is_ok());
        assert_eq!(queued(), 3 * 1024 * 1024);
        assert!(matches!(
            ch.try_send_stream(data_frame(2 * 1024 * 1024)),
            Err(Some(_))
        ));
        assert_eq!(queued(), 3 * 1024 * 1024);
        // After the writer pops, the same frame fits.
        let popped = stream_rx.recv().await.expect("queued frame");
        ch.note_stream_frame_popped(&popped);
        assert_eq!(queued(), 0);
        assert!(ch.try_send_stream(data_frame(2 * 1024 * 1024)).is_ok());
        assert_eq!(queued(), 2 * 1024 * 1024);

        // Full channel: reservation rolls back too.
        let (ch, _prio_rx, mut stream_rx) = test_channel(1);
        let queued = || ch.stream_queued_bytes.load(Ordering::Acquire);
        assert!(ch.try_send_stream(data_frame(16)).is_ok());
        assert!(matches!(ch.try_send_stream(data_frame(16)), Err(Some(_))));
        assert_eq!(queued(), 16);
        let popped = stream_rx.recv().await.expect("queued frame");
        ch.note_stream_frame_popped(&popped);
        assert_eq!(queued(), 0);

        // A single frame larger than the whole budget is still
        // admitted into an empty queue (progress guarantee), but
        // nothing else queues behind it.
        let (ch, _prio_rx, mut stream_rx) = test_channel(128);
        let queued = || ch.stream_queued_bytes.load(Ordering::Acquire);
        let oversize = CHANNEL_STREAM_QUEUE_BYTES + 1024;
        assert!(ch.try_send_stream(data_frame(oversize)).is_ok());
        assert_eq!(queued(), oversize);
        assert!(matches!(ch.try_send_stream(data_frame(1)), Err(Some(_))));
        assert_eq!(queued(), oversize);
        let popped = stream_rx.recv().await.expect("queued frame");
        ch.note_stream_frame_popped(&popped);
        assert_eq!(queued(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_senders_and_writer_pops_never_underflow_budget() {
        // Regression for the pop-before-add underflow: many
        // senders push 32 MiB through the 4 MiB budget while the
        // writer pops concurrently. With reservation-before-
        // visibility the counter can never wrap, every frame is
        // delivered, and the counter returns exactly to zero.
        let (ch, _prio_rx, mut stream_rx) = test_channel(CHANNEL_STREAM_QUEUE_FRAMES);
        const SENDERS: usize = 8;
        const FRAMES_PER_SENDER: usize = 64;
        const PAYLOAD: usize = 64 * 1024;
        let writer = {
            let ch = ch.clone();
            tokio::spawn(async move {
                let mut received = 0usize;
                let mut bytes = 0usize;
                while received < SENDERS * FRAMES_PER_SENDER {
                    let frame = stream_rx.recv().await.expect("stream frame");
                    ch.note_stream_frame_popped(&frame);
                    bytes += flux_frame_payload_len(&frame);
                    received += 1;
                    if received.is_multiple_of(7) {
                        tokio::task::yield_now().await;
                    }
                }
                bytes
            })
        };
        let mut senders = Vec::new();
        for _ in 0..SENDERS {
            let ch = ch.clone();
            senders.push(tokio::spawn(async move {
                for _ in 0..FRAMES_PER_SENDER {
                    assert!(ch.send_stream(data_frame(PAYLOAD)).await);
                    tokio::task::yield_now().await;
                }
            }));
        }
        for sender in senders {
            tokio::time::timeout(Duration::from_secs(10), sender)
                .await
                .expect("sender stuck: budget wedged")
                .expect("sender task");
        }
        let bytes = tokio::time::timeout(Duration::from_secs(10), writer)
            .await
            .expect("writer stuck")
            .expect("writer task");
        assert_eq!(bytes, SENDERS * FRAMES_PER_SENDER * PAYLOAD);
        assert_eq!(ch.stream_queued_bytes.load(Ordering::Acquire), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_dispatch_and_receive_never_underflow_event_budget() {
        // Same defect class in StreamEventSender: dispatchers
        // reserve before queueing, the receiver subtracts on
        // receipt; counters must end exactly at zero.
        let (tx, mut rx) = mpsc::channel::<ServerStreamEvent>(STREAM_EVENT_QUEUE_EVENTS);
        let sender = StreamEventSender {
            tx,
            queued_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            queued_events: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            target: None,
        };
        const DISPATCHERS: usize = 4;
        const EVENTS_PER_DISPATCHER: usize = 250;
        let receiver = {
            let sender = sender.clone();
            tokio::spawn(async move {
                let mut received = 0usize;
                while received < DISPATCHERS * EVENTS_PER_DISPATCHER {
                    let event = rx.recv().await.expect("stream event");
                    sender.note_received(&event);
                    received += 1;
                }
                received
            })
        };
        let mut dispatchers = Vec::new();
        for _ in 0..DISPATCHERS {
            let sender = sender.clone();
            dispatchers.push(tokio::spawn(async move {
                let mut dispatched = 0usize;
                while dispatched < EVENTS_PER_DISPATCHER {
                    let event = ServerStreamEvent::Data {
                        epoch: 0,
                        offset: 0,
                        payload: Bytes::from(vec![7u8; 1024]),
                        reply_ch: test_channel(1).0,
                    };
                    if sender.try_dispatch(event) {
                        dispatched += 1;
                    } else {
                        tokio::task::yield_now().await;
                    }
                }
            }));
        }
        for dispatcher in dispatchers {
            tokio::time::timeout(Duration::from_secs(30), dispatcher)
                .await
                .expect("dispatcher stuck: budget wedged")
                .expect("dispatcher task");
        }
        let received = tokio::time::timeout(Duration::from_secs(30), receiver)
            .await
            .expect("receiver stuck")
            .expect("receiver task");
        assert_eq!(received, DISPATCHERS * EVENTS_PER_DISPATCHER);
        assert_eq!(sender.queued_bytes.load(Ordering::Acquire), 0);
        assert_eq!(sender.queued_events.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn migrate_rst_via_prio_does_not_wait_for_stream_space() {
        // Stream queue completely full: the RST path used by
        // StreamMigrate must still enqueue immediately on prio.
        let (ch, mut prio_rx, _stream_rx) = test_channel(1);
        assert!(ch.try_send_stream(data_frame(16)).is_ok());
        assert!(ch.send_prio(FluxFrame::StreamRst {
            stream_id: 9,
            code: RST_MIGRATE_UNKNOWN,
        }));
        assert!(matches!(
            prio_rx.try_recv(),
            Ok(FluxFrame::StreamRst { stream_id: 9, .. })
        ));
    }
}

#[cfg(test)]
mod pending_downlink_tests {
    use super::*;

    fn data_frame(payload_len: usize) -> FluxFrame {
        FluxFrame::StreamData {
            stream_id: 1,
            epoch: 0,
            offset: 0,
            payload: Bytes::from(vec![7u8; payload_len]),
        }
    }

    #[tokio::test]
    async fn pending_downlink_refunds_on_drop_discard_and_replace_only() -> Result<()> {
        // M7: a charged pending frame must refund on every
        // undelivered exit (drop = RST/cancel/drain/error/abort,
        // discard = migration) and must not refund once taken
        // disarmed for queueing.
        let core = ProxyCore::new(vec![crate::core::CoreUser::password("u", "p")])?;
        let session = core.authenticate("p").await?;

        session.record_download(100).await?;
        let mut pending = PendingDownlink::new(session.clone());
        pending.set(data_frame(100));
        drop(pending);
        assert_eq!(core.snapshot().await[0].download_bytes, 0, "drop refunds");

        session.record_download(50).await?;
        let mut pending = PendingDownlink::new(session.clone());
        pending.set(data_frame(50));
        pending.discard();
        assert_eq!(
            core.snapshot().await[0].download_bytes,
            0,
            "discard refunds"
        );
        drop(pending);
        assert_eq!(
            core.snapshot().await[0].download_bytes,
            0,
            "no double refund after discard"
        );

        session.record_download(30).await?;
        let mut pending = PendingDownlink::new(session.clone());
        pending.set(data_frame(30));
        let frame = pending.take_disarmed().expect("parked frame");
        drop(pending);
        drop(frame);
        assert_eq!(
            core.snapshot().await[0].download_bytes,
            30,
            "disarmed frame stays billed (queued/delivered path)"
        );

        // Replacing a parked frame refunds the old charge.
        session.record_download(10).await?;
        let mut pending = PendingDownlink::new(session.clone());
        pending.set(data_frame(10));
        pending.set(data_frame(10));
        assert_eq!(
            core.snapshot().await[0].download_bytes,
            30,
            "replace refunds the replaced frame"
        );
        drop(pending);
        assert_eq!(core.snapshot().await[0].download_bytes, 20);
        Ok(())
    }

    #[test]
    fn refunded_overlap_only_recharges_refunded_bytes() {
        // Full overlap: retransmit of a refunded chunk re-charges
        // it exactly once and consumes the range.
        let mut ranges = vec![(100u64, 200u64)];
        let (overlap, taken) = take_refunded_overlap(&mut ranges, 100, 200);
        assert_eq!(overlap, 100);
        assert_eq!(taken, vec![(100, 200)]);
        assert!(ranges.is_empty());
        // Second retransmit of the same bytes: already billed,
        // no overlap left to charge.
        let (overlap, _) = take_refunded_overlap(&mut ranges, 100, 200);
        assert_eq!(overlap, 0);

        // Partial overlap (resume offset inside the chunk):
        // only the refunded tail re-charges, the head stays.
        let mut ranges = vec![(100u64, 200u64)];
        let (overlap, taken) = take_refunded_overlap(&mut ranges, 150, 250);
        assert_eq!(overlap, 50);
        assert_eq!(taken, vec![(150, 200)]);
        assert_eq!(ranges, vec![(100, 150)]);

        // No overlap: never-refunded bytes stay billed once.
        let mut ranges = vec![(0u64, 50u64)];
        let (overlap, taken) = take_refunded_overlap(&mut ranges, 50, 100);
        assert_eq!(overlap, 0);
        assert!(taken.is_empty());
        assert_eq!(ranges, vec![(0, 50)]);
    }

    #[test]
    fn refunded_range_out_of_order_push_keeps_both() {
        // audit23 M4: pending high range first, migration low
        // range second -- neither may be swallowed.
        let mut ranges = Vec::new();
        push_refunded_range(&mut ranges, (900_000, 960_000));
        push_refunded_range(&mut ranges, (0, 60_000));
        assert_eq!(ranges, vec![(0, 60_000), (900_000, 960_000)]);
        let (overlap, _) = take_refunded_overlap(&mut ranges, 0, 60_000);
        assert_eq!(overlap, 60_000);
        // Overlapping/adjacent inserts merge across neighbours.
        push_refunded_range(&mut ranges, (50, 150));
        push_refunded_range(&mut ranges, (100, 200));
        push_refunded_range(&mut ranges, (200, 300));
        assert_eq!(ranges, vec![(50, 300), (900_000, 960_000)]);
    }

    #[test]
    fn decay_carry_trickle_ack_earns_nothing() {
        // audit22 L02: 1-byte ack per cycle still hits the cap.
        let mut carry = 0;
        let mut remainder = 0;
        for _ in 0..12 {
            carry = decay_carry(carry, 1, 1024 * 1024, &mut remainder) + 1;
        }
        assert_eq!(carry, 12);
        // audit24 L03: sustained 80KiB/cycle decays in total.
        let mut carry = 0;
        let mut remainder = 0;
        for _ in 0..12 {
            carry = decay_carry(carry, 80 * 1024, 1024 * 1024, &mut remainder) + 1;
        }
        assert!(carry < 12, "sustained progress carry {carry}");
        // audit25 L27: 300 cycles of sustained progress never RST.
        let mut carry = 0;
        let mut remainder = 0;
        for _ in 0..300 {
            carry = decay_carry(carry, 80 * 1024, 1024 * 1024, &mut remainder) + 1;
            assert!(carry < 12);
        }
        // >= 1/4 window ack clears; half that decays partially.
        assert_eq!(decay_carry(11, 256 * 1024, 1024 * 1024, &mut 0), 0);
        assert!(decay_carry(11, 128 * 1024, 1024 * 1024, &mut 0) < 11);
        assert_eq!(decay_carry(11, 0, 1024 * 1024, &mut 0), 11);
        // audit23 L05: grown 4MiB window, 256KiB progress clears.
        assert_eq!(decay_carry(11, 256 * 1024, 4 * 1024 * 1024, &mut 0), 0);
    }
}
