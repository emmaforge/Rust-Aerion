use crate::core::{CoreSession, ProxyCore};
use crate::listener::{self, ListenerStopToken};
use crate::padding::PaddingScheme;
use crate::protocol::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, Frame,
    PaddedFrameWriter, ProxyTarget, encode_target, read_frame, target_name,
};
use crate::socket_protect;
use crate::socks::{self, SocksRequest};
use crate::task_abort::TaskAbort;
use crate::tls;
use crate::uot;
use crate::utls::UtlsFingerprint;
use anyhow::{Context, Result, bail, ensure};
use rustls::pki_types::ServerName;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf, split};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, Notify, mpsc};
use tokio::time::{Duration, interval};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

/// AnyTLS native frame multiplexing policy (panel `multiplex`
/// switch). The AnyTLS wire protocol is inherently multiplexed
/// (stream ids on one TLS connection); this switch controls
/// whether the client packs concurrent sessions onto shared TLS
/// connections or keeps the historical exclusive-session pool
/// (one in-flight session per TLS connection, returned to the
/// idle pool afterwards). On the server it caps streams per
/// connection when enabled; disabled keeps the historical
/// behaviour (multi-stream accepted for standard AnyTLS
/// clients, capped at the protocol table limit).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AnyTlsMultiplexOptions {
    pub enabled: bool,
    /// Client pool cap on shared TLS connections. 0 = default
    /// (4); hard-capped at 16. Ignored on the server.
    pub max_connections: u32,
    /// Client: max concurrent streams packed onto one TLS
    /// connection (0 = default 64). Server: per-connection
    /// stream cap when enabled (0 = protocol limit 1024).
    pub max_streams: u32,
}

impl AnyTlsMultiplexOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.max_connections <= 16,
            "AnyTLS multiplex max_connections must not exceed 16"
        );
        ensure!(
            self.max_streams <= 1024,
            "AnyTLS multiplex max_streams must not exceed 1024"
        );
        Ok(())
    }

    pub fn effective_max_connections(&self) -> usize {
        if self.max_connections == 0 {
            4
        } else {
            self.max_connections as usize
        }
    }

    pub fn effective_client_max_streams(&self) -> usize {
        if self.max_streams == 0 {
            64
        } else {
            self.max_streams as usize
        }
    }
}

#[derive(Clone)]
pub struct ClientConfig {
    pub listen: SocketAddr,
    pub server_host: String,
    pub server_port: u16,
    pub password: String,
    pub sni: String,
    pub insecure: bool,
    pub client_fingerprint: Option<UtlsFingerprint>,
    pub ca_cert_paths: Vec<PathBuf>,
    pub ca_certificates: Vec<String>,
    pub disable_system_roots: bool,
    pub pinned_cert_sha256: Vec<String>,
    pub padding_scheme: Vec<String>,
    pub heartbeat_interval_secs: u64,
    /// SOCKS UDP associate (UOT) gate; mihomo `udp` maps here.
    pub udp: bool,
    pub multiplex: AnyTlsMultiplexOptions,
}

// Manual Debug: never print the password or CA material.
impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("listen", &self.listen)
            .field("server_host", &self.server_host)
            .field("server_port", &self.server_port)
            .field("password", &"***")
            .field("sni", &self.sni)
            .field("insecure", &self.insecure)
            .field("ca_certificates", &self.ca_certificates.len())
            .field("pinned_cert_sha256", &self.pinned_cert_sha256.len())
            .finish_non_exhaustive()
    }
}

impl ClientConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.server_port != 0, "AnyTLS server_port must not be 0");
        ensure!(
            !self.server_host.trim().is_empty(),
            "AnyTLS server_host is empty"
        );
        ensure!(!self.sni.trim().is_empty(), "AnyTLS sni is empty");
        ensure!(!self.password.is_empty(), "AnyTLS password is empty");
        ensure!(
            (1..=3600).contains(&self.heartbeat_interval_secs),
            "AnyTLS heartbeat interval must be between 1 and 3600 seconds"
        );
        self.multiplex.validate()
    }
}

pub async fn run_client(config: ClientConfig) -> Result<()> {
    run_client_with_core(config, None).await
}

pub async fn run_client_until(config: ClientConfig, stop: ListenerStopToken) -> Result<()> {
    run_client_with_core_until(config, None, stop).await
}

pub async fn run_client_with_core(config: ClientConfig, core: Option<ProxyCore>) -> Result<()> {
    run_client_with_core_until(config, core, ListenerStopToken::new()).await
}

pub async fn run_client_with_core_until(
    config: ClientConfig,
    core: Option<ProxyCore>,
    stop: ListenerStopToken,
) -> Result<()> {
    // Validate before binding: a bad config must not leave a
    // listening socket behind.
    config.validate()?;
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind local SOCKS listener on {}", config.listen))?;
    run_client_listener_until(listener, config, core, stop).await
}

pub async fn run_client_listener(
    listener: TcpListener,
    config: ClientConfig,
    core: Option<ProxyCore>,
) -> Result<()> {
    run_client_listener_until(listener, config, core, ListenerStopToken::new()).await
}

pub async fn run_client_listener_until(
    listener: TcpListener,
    config: ClientConfig,
    core: Option<ProxyCore>,
    stop: ListenerStopToken,
) -> Result<()> {
    config.validate()?;
    let padding = PaddingScheme::from_lines(config.padding_scheme.clone())?;
    let tls_config = tls::client_config_with_fingerprint_and_custom_root_material_options(
        config.insecure,
        config.client_fingerprint,
        &config.ca_cert_paths,
        &config.ca_certificates,
        config.disable_system_roots,
        &config.pinned_cert_sha256,
    )?;
    let shared = Arc::new(SharedClientSession::new(config, tls_config, padding));
    let sweeper =
        crate::client_tasks::spawn_client_task(sweep_idle_client_sessions(Arc::downgrade(&shared)));
    tracing::info!("client listening on socks5://{}", listener.local_addr()?);
    if let Ok(addr) = listener.local_addr() {
        listener::warn_if_non_loopback_client_listener("AnyTLS", addr);
    }
    let admission = listener::LocalClientAdmission::new();
    // Handlers register in the client-task tree (audit14 M-D),
    // not a local JoinSet: router drain aborts this listener
    // but established handlers must live out the drain grace
    // like every other outbound client. Handles are kept only
    // so the graceful stop path can abort them deterministically;
    // dropping them (drain abort) detaches, by design.
    let mut handlers: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let result = loop {
        let (stream, peer) = tokio::select! {
            _ = stop.stopped() => break Ok(()),
            accepted = listener::accept_client(&listener) => match accepted {
                Ok(pair) => pair,
                Err(listener::AcceptError::Cancelled) => break Ok(()),
                Err(listener::AcceptError::Io(error)) => {
                    break Err(error).context("accept SOCKS client");
                }
            }
        };
        let Some(permit) = admission.try_admit() else {
            continue;
        };
        let shared = shared.clone();
        let config = shared.config.clone();
        let core = core.clone();
        handlers.retain(|handle| !handle.is_finished());
        handlers.push(crate::client_tasks::spawn_client_task(async move {
            let _permit = permit;
            if let Err(error) = handle_socks_client(stream, shared, config, core, peer).await {
                crate::gated_warn!("SOCKS client {peer} failed: {error:?}");
            }
        }));
    };
    // Deterministic shutdown for embedders (iOS stopTunnel):
    // stop accepting, abort handlers, close pooled TLS
    // sessions (close_notify) instead of relying on Drop.
    sweeper.abort();
    for handle in &handlers {
        handle.abort();
    }
    shared.close_all().await;
    result
}

const MAX_IDLE_SESSIONS: usize = 16;
const IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(30);
const SESSION_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

type StreamRegistry = Arc<std::sync::Mutex<HashMap<u32, StreamSender>>>;

/// audit21 L05: pool padding identity is a generation counter
/// (full-scheme compare, not md5-only), and restore goes to
/// the last scheme actually applied to a writer -- two failed
/// updates in a row used to restore a scheme no writer ever
/// ran, and one session's failure could roll back a scheme
/// another session had already applied.
/// audit22 L05: spawn from Drop / side-task paths must never
/// panic during runtime shutdown (double-panic aborts).
fn spawn_best_effort<F>(future: F) -> bool
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return false;
    };
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        runtime.spawn(future);
    }))
    .is_ok()
}

struct SharedPaddingState {
    current: PaddingScheme,
    generation: u64,
    last_applied: PaddingScheme,
    applied_generation: u64,
}
type SharedPadding = Arc<Mutex<SharedPaddingState>>;

impl SharedPaddingState {
    fn new(padding: PaddingScheme) -> Self {
        Self {
            last_applied: padding.clone(),
            current: padding,
            generation: 0,
            applied_generation: 0,
        }
    }
}

struct SharedClientSession {
    config: ClientConfig,
    tls_config: Arc<rustls::ClientConfig>,
    padding: SharedPadding,
    /// Exclusive mode (multiplex off): idle TLS sessions, one
    /// in-flight SOCKS session each — historical behaviour.
    idle: Mutex<VecDeque<(ClientSession, Instant)>>,
    /// Multiplex mode: shared TLS sessions with their last-use
    /// instant. A session stays in the pool while leases are
    /// outstanding (`active_leases` on the session); zero-lease
    /// sessions expire like idle ones.
    mux_pool: Mutex<Vec<(ClientSession, Instant)>>,
    /// Serializes new shared-session creation so a burst of
    /// concurrent acquires packs onto one TLS connection
    /// instead of racing to dial several.
    mux_connect_lock: Mutex<()>,
    /// Wakes acquires waiting for a stream slot when a lease
    /// is released or a session dies.
    mux_slot_freed: Notify,
}

impl Drop for SharedClientSession {
    fn drop(&mut self) {
        let mut sessions: Vec<ClientSession> =
            self.idle.get_mut().drain(..).map(|(s, _)| s).collect();
        sessions.extend(self.mux_pool.get_mut().drain(..).map(|(s, _)| s));
        for session in sessions {
            session.abort.trigger();
            spawn_best_effort(async move { session.close("listener closed").await });
        }
    }
}

/// How long a multiplex acquire waits for a stream slot when
/// every pooled connection is at its stream cap and the pool
/// is at its connection cap. Bounded: the SOCKS client gets
/// an error instead of queueing forever behind long-lived
/// streams.
const MUX_ACQUIRE_WAIT: Duration = Duration::from_secs(30);

/// RAII lease on an acquired session. Dropping without an
/// explicit async `release` (handler cancellation, early
/// return) still returns the multiplex slot synchronously:
/// the lease count is decremented and waiters are woken, so a
/// cancelled handler can never permanently leak a pool slot.
/// The explicit release path additionally refreshes pool
/// bookkeeping (idle timestamp / dead-session pruning); the
/// drop path leaves that to the idle sweeper, which prunes
/// zero-lease expired/dead sessions.
struct SessionLease {
    shared: Arc<SharedClientSession>,
    session: Option<ClientSession>,
}

impl SessionLease {
    fn session(&self) -> &ClientSession {
        self.session.as_ref().expect("lease session present")
    }
    async fn release(mut self) {
        if let Some(session) = self.session.take() {
            self.shared.release(session).await;
        }
    }
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            if self.shared.config.multiplex.enabled {
                session
                    .active_leases
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                        Some(n.saturating_sub(1))
                    })
                    .ok();
                self.shared.mux_slot_freed.notify_waiters();
            }
            // Exclusive mode: an unreturned session must be
            // closed, or its reader/heartbeat tasks keep the
            // TLS connection alive forever (they hold clones).
            if !self.shared.config.multiplex.enabled {
                session.abort.trigger();
                spawn_best_effort(
                    async move { session.close("lease dropped without release").await },
                );
            }
        }
    }
}

enum MuxPick {
    Leased(ClientSession),
    Dial,
    Wait,
}

impl SharedClientSession {
    fn new(
        config: ClientConfig,
        tls_config: Arc<rustls::ClientConfig>,
        padding: PaddingScheme,
    ) -> Self {
        Self {
            config,
            tls_config,
            padding: Arc::new(Mutex::new(SharedPaddingState::new(padding))),
            idle: Mutex::new(VecDeque::new()),
            mux_pool: Mutex::new(Vec::new()),
            mux_connect_lock: Mutex::new(()),
            mux_slot_freed: Notify::new(),
        }
    }

    async fn close_all(&self) {
        let mut sessions: Vec<ClientSession> =
            self.idle.lock().await.drain(..).map(|(s, _)| s).collect();
        sessions.extend(self.mux_pool.lock().await.drain(..).map(|(s, _)| s));
        close_idle_sessions(sessions, "listener closed").await;
    }

    async fn connect_session(&self) -> Result<ClientSession> {
        let (padding, generation) = {
            let state = self.padding.lock().await;
            (state.current.clone(), state.generation)
        };
        let session = ClientSession::connect(
            &self.config,
            self.tls_config.clone(),
            padding.clone(),
            self.padding.clone(),
        )
        .await?;
        // audit22 L03: only a writer that actually connected
        // counts as applied; pre-marking let a failed connect
        // claim a scheme no writer ever ran.
        {
            let mut state = self.padding.lock().await;
            // audit23 L03: a slow connect on an old scheme must
            // not pull last_applied back over a newer applied
            // generation.
            if generation >= state.applied_generation {
                state.last_applied = padding;
                state.applied_generation = generation;
            }
        }
        Ok(session)
    }

    async fn acquire(self: &Arc<Self>) -> Result<SessionLease> {
        if self.config.multiplex.enabled {
            let session = self.acquire_mux().await?;
            return Ok(SessionLease {
                shared: self.clone(),
                session: Some(session),
            });
        }
        let mut to_close = Vec::new();
        let reused = {
            let mut idle = self.idle.lock().await;
            to_close.extend(take_expired_idle_sessions(&mut idle));
            let mut found = None;
            while let Some((session, _)) = idle.pop_front() {
                if session.is_alive() {
                    found = Some(session);
                    break;
                }
                to_close.push(session);
            }
            found
        };
        close_idle_sessions(to_close, "idle timeout").await;
        let session = match reused {
            Some(session) => session,
            None => self.connect_session().await?,
        };
        Ok(SessionLease {
            shared: self.clone(),
            session: Some(session),
        })
    }

    /// Multiplex acquire: lease a stream slot on the
    /// least-loaded live pooled TLS session, dial a new shared
    /// session if the pool is below its connection cap, or
    /// wait (bounded) for a slot to free. Every successful
    /// acquire must be paired with exactly one `release`.
    async fn acquire_mux(&self) -> Result<ClientSession> {
        let max_connections = self.config.multiplex.effective_max_connections();
        let max_streams = self.config.multiplex.effective_client_max_streams();
        let deadline = tokio::time::Instant::now() + MUX_ACQUIRE_WAIT;
        loop {
            // Register for wakeup before checking, so a release
            // racing the check is not missed.
            let notified = self.mux_slot_freed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let mut to_close = Vec::new();
            let picked = {
                let mut pool = self.mux_pool.lock().await;
                prune_mux_pool(&mut pool, &mut to_close);
                pick_mux_session(&mut pool, max_streams)
            };
            close_idle_sessions(to_close, "idle timeout").await;
            if let Some(session) = picked {
                return Ok(session);
            }
            // No slot on existing sessions: dial if allowed.
            // The connect lock + re-pick keeps a concurrent
            // burst from dialing one connection per waiter.
            let pool_len = self.mux_pool.lock().await.len();
            if pool_len < max_connections {
                // The 30s acquire deadline covers the connect
                // lock queue and the dial itself, not just the
                // slot wait: a burst behind slow handshakes must
                // fail bounded instead of serially dialing past
                // the deadline.
                let _connect_guard = match tokio::time::timeout_at(
                    deadline,
                    self.mux_connect_lock.lock(),
                )
                .await
                {
                    Ok(guard) => guard,
                    Err(_) => {
                        bail!(
                            "AnyTLS multiplex acquire timed out waiting to dial within {MUX_ACQUIRE_WAIT:?}"
                        )
                    }
                };
                let mut to_close = Vec::new();
                let picked = {
                    let mut pool = self.mux_pool.lock().await;
                    prune_mux_pool(&mut pool, &mut to_close);
                    // Pool filled while we waited for the
                    // connect lock: fall through to waiting
                    // for a slot instead of over-dialing.
                    match pick_mux_session(&mut pool, max_streams) {
                        Some(session) => MuxPick::Leased(session),
                        None if pool.len() < max_connections => MuxPick::Dial,
                        None => MuxPick::Wait,
                    }
                };
                close_idle_sessions(to_close, "idle timeout").await;
                match picked {
                    MuxPick::Leased(session) => return Ok(session),
                    MuxPick::Wait => {}
                    MuxPick::Dial => {
                        let session = match tokio::time::timeout_at(
                            deadline,
                            self.connect_session(),
                        )
                        .await
                        {
                            Ok(result) => result?,
                            Err(_) => bail!(
                                "AnyTLS multiplex acquire timed out dialing within {MUX_ACQUIRE_WAIT:?}"
                            ),
                        };
                        session.active_leases.store(1, Ordering::SeqCst);
                        // audit16 L02/R-01: if this future is
                        // cancelled while waiting for the pool
                        // lock, trigger the session abort so
                        // reader/heartbeat do not orphan a live
                        // session outside pool accounting.
                        struct PoolGuard(Option<ClientSession>);
                        impl Drop for PoolGuard {
                            fn drop(&mut self) {
                                if let Some(session) = &self.0 {
                                    session.abort.trigger();
                                }
                            }
                        }
                        let mut guard = PoolGuard(Some(session.clone()));
                        self.mux_pool
                            .lock()
                            .await
                            .push((session.clone(), Instant::now()));
                        guard.0 = None;
                        return Ok(session);
                    }
                }
            }
            // Pool at connection cap and every session at its
            // stream cap: wait for a release, bounded.
            tokio::time::timeout_at(deadline, notified)
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "AnyTLS multiplex pool exhausted ({max_connections} connections x {max_streams} streams); no slot freed within {MUX_ACQUIRE_WAIT:?}"
                    )
                })?;
        }
    }

    async fn release(&self, session: ClientSession) {
        if self.config.multiplex.enabled {
            // Exactly one release per acquire_mux lease.
            session
                .active_leases
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                    Some(n.saturating_sub(1))
                })
                .ok();
            let mut orphan = None;
            {
                let mut pool = self.mux_pool.lock().await;
                if session.is_alive() {
                    if let Some(entry) = pool
                        .iter_mut()
                        .find(|(s, _)| Arc::ptr_eq(&s.abort, &session.abort))
                    {
                        entry.1 = Instant::now();
                    } else {
                        // Alive but no longer pooled (pruned while
                        // leased): do not silently orphan a live
                        // TLS session outside pool accounting.
                        orphan = Some(session.clone());
                    }
                } else {
                    pool.retain(|(s, _)| !Arc::ptr_eq(&s.abort, &session.abort));
                }
            }
            self.mux_slot_freed.notify_waiters();
            if let Some(session) = orphan {
                session.close("released outside multiplex pool").await;
            }
            return;
        }
        if !session.is_alive() {
            return;
        }
        let overflow;
        let expired;
        {
            let mut idle = self.idle.lock().await;
            expired = take_expired_idle_sessions(&mut idle);
            if idle.len() < MAX_IDLE_SESSIONS {
                idle.push_back((session, Instant::now()));
                overflow = None;
            } else {
                overflow = Some(session);
            }
        }
        close_idle_sessions(expired, "idle timeout").await;
        if let Some(session) = overflow {
            session.close("idle pool full").await;
        }
    }
}

/// Drop dead sessions and zero-lease sessions idle past the
/// timeout from the multiplex pool, collecting them for
/// closing outside the lock. Sessions with outstanding
/// leases are never pruned here.
fn prune_mux_pool(pool: &mut Vec<(ClientSession, Instant)>, to_close: &mut Vec<ClientSession>) {
    let now = Instant::now();
    pool.retain(|(session, since)| {
        let keep = session.is_alive()
            && (session.active_leases.load(Ordering::SeqCst) > 0
                || now.saturating_duration_since(*since) < IDLE_SESSION_TIMEOUT);
        if !keep {
            to_close.push(session.clone());
        }
        keep
    });
}

/// Lease a slot on the least-loaded live session below its
/// stream cap, if any.
fn pick_mux_session(
    pool: &mut [(ClientSession, Instant)],
    max_streams: usize,
) -> Option<ClientSession> {
    let mut best: Option<usize> = None;
    let mut best_load = usize::MAX;
    for (index, (session, _)) in pool.iter().enumerate() {
        if !session.is_alive() {
            continue;
        }
        let load = session.active_leases.load(Ordering::SeqCst);
        if load < max_streams && load < best_load {
            best = Some(index);
            best_load = load;
        }
    }
    let index = best?;
    let (session, since) = &mut pool[index];
    session.active_leases.fetch_add(1, Ordering::SeqCst);
    *since = Instant::now();
    Some(session.clone())
}

fn take_expired_idle_sessions(idle: &mut VecDeque<(ClientSession, Instant)>) -> Vec<ClientSession> {
    let now = Instant::now();
    let mut keep = VecDeque::new();
    let mut expired = Vec::new();
    while let Some((session, since)) = idle.pop_front() {
        if now.saturating_duration_since(since) < IDLE_SESSION_TIMEOUT {
            keep.push_back((session, since));
        } else {
            expired.push(session);
        }
    }
    *idle = keep;
    expired
}

async fn close_idle_sessions(sessions: Vec<ClientSession>, reason: &str) {
    // Parallel: serial closes cost up to 5s each.
    let mut set = tokio::task::JoinSet::new();
    for session in sessions {
        let reason = reason.to_string();
        set.spawn(async move { session.close(&reason).await });
    }
    while set.join_next().await.is_some() {}
}

/// Bounded spawn for per-frame side tasks (heartbeat reply,
/// FIN, padding update, error delivery): a flooding server
/// must not create unbounded tasks. Past the bound the side
/// task drops (all are best-effort/advisory).
/// Returns false when the task was dropped (permit cap or no
/// runtime) so callers whose work is not purely advisory can
/// log the divergence (audit14 L-29).
/// audit18 L03: per-process rate gates for server-driven
/// side work (padding updates, heartbeat replies, unknown
/// stream FINs) so a flooding/compromised server cannot eat
/// the shared spawn_bounded permits or flood the log.
/// audit19 L06: per-session side-work gates. The audit18
/// process-wide statics let one flooding/compromised server
/// starve every other session's heartbeat replies, padding
/// updates and truncation FINs.
struct SessionSideGates {
    heart_reply: std::sync::Mutex<Option<Instant>>,
    padding_update: std::sync::Mutex<Option<Instant>>,
    fin_window: std::sync::Mutex<VecDeque<Instant>>,
    unknown_cmd_debug: crate::admission::WarnGate,
    /// audit20 L06: per-session side-task quota (8) under the
    /// process pool, so one wedged session cannot eat all 64
    /// permits and starve other sessions' heartbeat/FIN.
    permits: Arc<tokio::sync::Semaphore>,
    /// audit21 L05: heartbeat/FIN get their own per-session
    /// quota + process pool, so padding/advisory floods from
    /// 8 sessions cannot fill the whole process pool and
    /// starve a 9th session's heartbeat.
    critical_permits: Arc<tokio::sync::Semaphore>,
}
impl Default for SessionSideGates {
    fn default() -> Self {
        Self {
            heart_reply: Default::default(),
            padding_update: Default::default(),
            fin_window: Default::default(),
            unknown_cmd_debug: crate::admission::WarnGate::new(),
            permits: Arc::new(tokio::sync::Semaphore::new(4)),
            critical_permits: Arc::new(tokio::sync::Semaphore::new(4)),
        }
    }
}

fn side_work_allowed(slot: &std::sync::Mutex<Option<Instant>>, min_interval: Duration) -> bool {
    let now = Instant::now();
    let mut last = slot.lock().unwrap_or_else(|e| e.into_inner());
    if last.is_none_or(|at| now.duration_since(at) >= min_interval) {
        *last = Some(now);
        true
    } else {
        false
    }
}

fn spawn_bounded_session<F>(gates: &SessionSideGates, future: F) -> bool
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let Ok(session_permit) = gates.permits.clone().try_acquire_owned() else {
        return false;
    };
    spawn_bounded(async move {
        let _session_permit = session_permit;
        future.await;
    })
}

fn spawn_bounded_session_critical<F>(gates: &SessionSideGates, future: F) -> bool
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let Ok(session_permit) = gates.critical_permits.clone().try_acquire_owned() else {
        return false;
    };
    spawn_bounded_pool(true, async move {
        let _session_permit = session_permit;
        future.await;
    })
}

fn spawn_bounded<F>(future: F) -> bool
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    spawn_bounded_pool(false, future)
}

fn spawn_bounded_pool<F>(critical: bool, future: F) -> bool
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    static PERMITS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    static CRITICAL_PERMITS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    // audit21 L05: split 64 into advisory 32 + critical 32.
    let permits = if critical {
        CRITICAL_PERMITS.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(32)))
    } else {
        PERMITS.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(32)))
    };
    let Ok(permit) = permits.clone().try_acquire_owned() else {
        return false;
    };
    spawn_best_effort(async move {
        let _permit = permit;
        future.await;
    })
}

/// Terminal event (Fin/Error) that could not fit the stream
/// queue. Stored instead of parked in a spawned send
/// (audit14 L-12): parked sends exhausted the global
/// spawn_bounded permits, and permit exhaustion dropped the
/// Error entirely, presenting truncation as a clean EOF.
/// The receiver checks this slot when the channel closes
/// after draining queued payloads. Error wins over Fin.
type TerminalSlot = Arc<std::sync::Mutex<Option<StreamEvent>>>;

#[derive(Clone)]
struct StreamSender {
    tx: mpsc::Sender<StreamEvent>,
    terminal: TerminalSlot,
}

impl StreamSender {
    fn deliver_terminal(&self, event: StreamEvent) {
        if self.tx.try_send(event.clone()).is_ok() {
            return;
        }
        let mut slot = self.terminal.lock().unwrap_or_else(|e| e.into_inner());
        match (&*slot, &event) {
            (Some(StreamEvent::Error(_)), _) => {}
            _ => *slot = Some(event),
        }
    }
}

fn monotonic_secs() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs()
}

async fn sweep_idle_client_sessions(shared: std::sync::Weak<SharedClientSession>) {
    let mut ticker = interval(Duration::from_secs(5));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let Some(shared) = shared.upgrade() else {
            return;
        };
        let mut expired = {
            let mut idle = shared.idle.lock().await;
            take_expired_idle_sessions(&mut idle)
        };
        {
            let mut pool = shared.mux_pool.lock().await;
            prune_mux_pool(&mut pool, &mut expired);
        }
        if !expired.is_empty() {
            shared.mux_slot_freed.notify_waiters();
        }
        close_idle_sessions(expired, "idle timeout").await;
    }
}

#[derive(Clone)]
struct ClientSession {
    writer: Arc<Mutex<PaddedFrameWriter<WriteHalf<TlsStream<TcpStream>>>>>,
    streams: StreamRegistry,
    next_stream_id: Arc<AtomicU32>,
    closed: Arc<Mutex<Option<String>>>,
    abort: Arc<TaskAbort>,
    first_packet: Arc<AtomicBool>,
    server_v2: Arc<AtomicBool>,
    /// Outstanding multiplex pool leases on this session
    /// (0 in exclusive mode).
    active_leases: Arc<AtomicUsize>,
}

#[derive(Clone)]
enum StreamEvent {
    SynAck(Vec<u8>),
    Payload(Vec<u8>),
    Fin,
    Error(String),
}

struct ClientStream {
    stream_id: u32,
    writer: Arc<Mutex<PaddedFrameWriter<WriteHalf<TlsStream<TcpStream>>>>>,
    events: mpsc::Receiver<StreamEvent>,
    terminal: TerminalSlot,
    pending: VecDeque<Vec<u8>>,
    registration: StreamRegistration,
}

struct StreamRegistration {
    session: ClientSession,
    stream_id: u32,
    finished: bool,
}

impl StreamRegistration {
    async fn finish(&mut self) {
        self.unregister();
        let result = tokio::time::timeout(SESSION_CLOSE_TIMEOUT, async {
            self.session
                .writer
                .lock()
                .await
                .write_frame(CMD_FIN, self.stream_id, &[])
                .await
        })
        .await;
        if !matches!(result, Ok(Ok(()))) {
            self.session.close("write stream FIN failed").await;
        }
        self.finished = true;
    }

    fn unregister(&self) {
        self.session
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.stream_id);
    }
}

impl Drop for StreamRegistration {
    fn drop(&mut self) {
        self.unregister();
        if !self.finished {
            // Dropping a partially written frame cannot safely reuse this TLS session.
            self.session.abort.trigger();
            let session = self.session.clone();
            spawn_best_effort(async move { session.close("stream task cancelled").await });
        }
    }
}

impl ClientSession {
    fn is_alive(&self) -> bool {
        !self.abort.is_triggered()
    }

    async fn close(&self, reason: &str) {
        let already = {
            let mut closed = self.closed.lock().await;
            if closed.is_some() {
                true
            } else {
                *closed = Some(reason.to_string());
                false
            }
        };
        self.abort.trigger();
        if already {
            return;
        }
        self.fail_open_streams(reason).await;
        let _ = tokio::time::timeout(SESSION_CLOSE_TIMEOUT, async {
            self.writer.lock().await.shutdown().await
        })
        .await;
    }

    async fn fail_open_streams(&self, reason: &str) {
        let senders = {
            let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
            streams
                .drain()
                .map(|(_, sender)| sender)
                .collect::<Vec<_>>()
        };
        for sender in senders {
            // Full queue: terminal slot stores the Error so
            // truncation never presents as clean EOF, without
            // parking a spawned send (audit14 L-12).
            sender.deliver_terminal(StreamEvent::Error(reason.to_string()));
        }
    }

    async fn connect(
        config: &ClientConfig,
        tls_config: Arc<rustls::ClientConfig>,
        padding: PaddingScheme,
        shared_padding: SharedPadding,
    ) -> Result<Self> {
        // Bound the whole establishment sequence (TCP connect,
        // TLS handshake, auth preface): a peer that accepts and
        // then never speaks must not pin the SOCKS task and the
        // session slot forever. Matches the server-side
        // handshake bound.
        let establish = async {
            let tcp = socket_protect::connect_tcp_host_port(
                config.server_host.as_str(),
                config.server_port,
            )
            .await
            .with_context(|| {
                format!(
                    "connect Aerion server {}:{}",
                    config.server_host, config.server_port
                )
            })?;
            let connector = TlsConnector::from(tls_config);
            let server_name = ServerName::try_from(config.sni.clone())
                .with_context(|| format!("invalid SNI: {}", config.sni))?;
            let tls_stream = connector
                .connect(server_name, tcp)
                .await
                .context("TLS connect to Aerion server")?;
            let (reader, writer) = split(tls_stream);
            let mut writer = PaddedFrameWriter::new(writer, padding);
            writer.write_auth_preface(&config.password).await?;
            writer.write_client_settings().await?;
            Ok::<_, anyhow::Error>((reader, writer))
        };
        let (reader, writer) = tokio::time::timeout(crate::io_util::HANDSHAKE_TIMEOUT, establish)
            .await
            .context("timed out connecting to Aerion server")??;

        let session = Self {
            writer: Arc::new(Mutex::new(writer)),
            streams: Arc::new(std::sync::Mutex::new(HashMap::new())),
            next_stream_id: Arc::new(AtomicU32::new(1)),
            closed: Arc::new(Mutex::new(None)),
            abort: Arc::new(TaskAbort::new()),
            first_packet: Arc::new(AtomicBool::new(true)),
            server_v2: Arc::new(AtomicBool::new(false)),
            active_leases: Arc::new(AtomicUsize::new(0)),
        };
        // audit17 L12 (R-01): cancellation while awaiting
        // started signals must not orphan reader/heartbeat.
        struct ConnectGuard(Option<Arc<TaskAbort>>);
        impl Drop for ConnectGuard {
            fn drop(&mut self) {
                if let Some(abort) = &self.0 {
                    abort.trigger();
                }
            }
        }
        let mut connect_guard = ConnectGuard(Some(session.abort.clone()));
        // audit15 L-16 + audit16 L02: spawn in order, confirming
        // each started before spawning the next, so a refused
        // second task cannot orphan the first. A draining tree
        // fails the connect fast instead of a 30s SYNACK wait.
        let (_reader_task, reader_started) = crate::client_tasks::spawn_client_task_started(
            read_session_frames(reader, session.clone(), shared_padding),
        );
        if reader_started.await.is_err() {
            session.close("client task tree draining").await;
            bail!("Aerion client session refused: task tree is draining");
        }
        let (_heartbeat_task, heartbeat_started) = crate::client_tasks::spawn_client_task_started(
            run_heartbeat(session.clone(), config.heartbeat_interval_secs),
        );
        if heartbeat_started.await.is_err() {
            session.close("client task tree draining").await;
            bail!("Aerion client session refused: task tree is draining");
        }
        connect_guard.0 = None;
        Ok(session)
    }

    async fn open_stream(
        &self,
        target: ProxyTarget,
        initial_payload: Vec<u8>,
    ) -> Result<ClientStream> {
        if let Some(error) = self.closed.lock().await.clone() {
            bail!("Aerion client session is closed: {error}");
        }
        let mut first_payload = encode_target(&target)?;
        first_payload.extend_from_slice(&initial_payload);
        let stream_id =
            match self
                .next_stream_id
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |id| id.checked_add(1))
            {
                Ok(id) => id,
                Err(_) => {
                    self.close("stream id exhausted").await;
                    bail!("Aerion stream id exhausted");
                }
            };
        let (events_tx, mut events_rx) = mpsc::channel(32);
        let terminal: TerminalSlot = Arc::new(std::sync::Mutex::new(None));
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                stream_id,
                StreamSender {
                    tx: events_tx,
                    terminal: terminal.clone(),
                },
            );
        let mut registration = StreamRegistration {
            session: self.clone(),
            stream_id,
            finished: false,
        };

        let first = self.first_packet.swap(false, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(30), async {
            let mut writer = self.writer.lock().await;
            writer
                .write_frame_with_flush(CMD_SYN, stream_id, &[], !first)
                .await?;
            writer.write_payload_chunks(stream_id, &first_payload).await
        })
        .await
        .context("timed out writing SYN to Aerion server")??;

        // Wait phase: a SYNACK error/timeout/FIN for THIS stream
        // must not abort the shared session (other streams are
        // healthy). Only the SYN write above can poison the
        // session (partial frame); failures below close just
        // this stream with a FIN. Cancellation of open_stream
        // itself still drops the registration unfinished, which
        // closes the session — a cancelled write/wait cannot be
        // distinguished from a partial frame at drop time.
        let mut pending_payload: VecDeque<Vec<u8>> = VecDeque::new();
        let mut pending_bytes = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let wait_result: Result<(mpsc::Receiver<StreamEvent>, VecDeque<Vec<u8>>)> = async {
            loop {
                let event = match tokio::time::timeout_at(deadline, events_rx.recv()).await {
                    Ok(Some(event)) => event,
                    Ok(None) => {
                        // Queue drained and closed: a stored
                        // terminal Error/Fin explains why
                        // (audit14 L-12).
                        match terminal.lock().unwrap_or_else(|e| e.into_inner()).take() {
                            Some(StreamEvent::Error(error)) => bail!("{error}"),
                            _ => bail!("Aerion stream closed before SYNACK"),
                        }
                    }
                    Err(_) => bail!("timed out waiting for SYNACK from Aerion server"),
                };
                match event {
                    StreamEvent::SynAck(payload) if payload.is_empty() => {
                        return Ok((events_rx, pending_payload));
                    }
                    StreamEvent::SynAck(payload) => {
                        bail!("stream open failed: {}", String::from_utf8_lossy(&payload));
                    }
                    StreamEvent::Error(error) => {
                        bail!("{error}");
                    }
                    StreamEvent::Fin => {
                        bail!("stream closed before SYNACK");
                    }
                    StreamEvent::Payload(payload) => {
                        pending_bytes += payload.len();
                        ensure!(
                            pending_bytes <= 1024 * 1024,
                            "too much pre-SYNACK payload for one stream"
                        );
                        if self.server_v2.load(Ordering::SeqCst) {
                            // Queue every pre-SYNACK payload; overwriting
                            // would silently drop downlink data.
                            pending_payload.push_back(payload);
                            continue;
                        }
                        pending_payload.push_back(payload);
                        return Ok((events_rx, pending_payload));
                    }
                }
            }
        }
        .await;
        match wait_result {
            Ok((events, pending)) => Ok(ClientStream {
                stream_id,
                writer: self.writer.clone(),
                events,
                terminal,
                pending,
                registration,
            }),
            Err(error) => {
                registration.finish().await;
                Err(error)
            }
        }
    }
}

impl ClientStream {
    async fn read_payload(&mut self) -> Result<Option<Vec<u8>>> {
        if let Some(payload) = self.pending.pop_front() {
            return Ok(Some(payload));
        }
        loop {
            let Some(event) = self.events.recv().await else {
                // Channel closed after draining: surface a
                // stored terminal Error instead of clean EOF
                // (audit14 L-12).
                return match self
                    .terminal
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                {
                    Some(StreamEvent::Error(error)) => bail!("{error}"),
                    _ => Ok(None),
                };
            };
            match event {
                StreamEvent::Payload(payload) => return Ok(Some(payload)),
                StreamEvent::Fin => return Ok(None),
                StreamEvent::Error(error) => bail!("{error}"),
                StreamEvent::SynAck(payload) if !payload.is_empty() => {
                    bail!("stream error: {}", String::from_utf8_lossy(&payload));
                }
                StreamEvent::SynAck(_) => {}
            }
        }
    }
}

async fn handle_socks_client(
    mut local: TcpStream,
    shared: Arc<SharedClientSession>,
    config: ClientConfig,
    core: Option<ProxyCore>,
    peer: SocketAddr,
) -> Result<()> {
    match socks::read_request(&mut local).await? {
        SocksRequest::Connect(target) => {
            let lease = match shared.acquire().await {
                Ok(session) => session,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut local, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            let core_session = if let Some(core) = core.as_ref() {
                match core.authenticate_from(&config.password, peer).await {
                    Ok(session) => session,
                    Err(error) => {
                        let _ = socks::write_reply(&mut local, socks::reply_code_for_error(&error))
                            .await;
                        lease.release().await;
                        return Err(error);
                    }
                }
            } else {
                CoreSession::disabled()
            };
            let mut stream = match lease
                .session()
                .open_stream(target.clone(), Vec::new())
                .await
            {
                Ok(stream) => stream,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut local, socks::reply_code_for_error(&error)).await;
                    lease.release().await;
                    return Err(error);
                }
            };
            if let Err(error) = socks::write_reply(&mut local, socks::REPLY_SUCCEEDED).await {
                // Finish just this stream before releasing the
                // lease: dropping an unfinished registration
                // would abort the whole shared TLS session and
                // kill sibling streams.
                stream.registration.finish().await;
                lease.release().await;
                return Err(error);
            }
            tracing::debug!("proxying {}", target_name(&target));
            let result = relay_tcp_counted(local, stream, core_session).await;
            lease.release().await;
            result
        }
        SocksRequest::UdpAssociate => {
            if !config.udp {
                let _ = socks::write_reply(&mut local, socks::REPLY_COMMAND_NOT_SUPPORTED).await;
                bail!("AnyTLS UDP is disabled by client config");
            }
            let lease = match shared.acquire().await {
                Ok(session) => session,
                Err(error) => {
                    let _ =
                        socks::write_reply(&mut local, socks::reply_code_for_proxy_error(&error))
                            .await;
                    return Err(error);
                }
            };
            let result =
                handle_udp_associate_counted(local, lease.session().clone(), config, core, peer)
                    .await;
            lease.release().await;
            result
        }
    }
}

async fn relay_tcp_counted(
    local: TcpStream,
    mut stream: ClientStream,
    session: crate::core::CoreSession,
) -> Result<()> {
    let stream_id = stream.stream_id;
    let writer = stream.writer.clone();
    let tls_session = stream.registration.session.clone();
    let (mut local_reader, mut local_writer) = local.into_split();
    let uplink_session = session.clone();
    // DrainGate pair: each direction's reads are unbounded
    // while the peer is alive (active long connections are
    // never hard-killed) and 120s no-progress bounded once
    // the peer EOFs.
    let (uplink_gate, downlink_gate) = crate::relay::DrainGate::pair();
    let uplink = {
        let gate = &uplink_gate;
        let peer_gate = &downlink_gate;
        async {
            let mut buffer = crate::relay::RelayBuffer::acquire_sized(32 * 1024);
            loop {
                let read = gate
                    .gated(async {
                        local_reader
                            .read(&mut buffer)
                            .await
                            .context("read local payload")
                    })
                    .await?;
                if read == 0 {
                    // Half-close: signal FIN upstream, keep downlink.
                    let _ = tokio::time::timeout(SESSION_CLOSE_TIMEOUT, async {
                        writer
                            .lock()
                            .await
                            .write_frame(CMD_FIN, stream_id, &[])
                            .await
                    })
                    .await;
                    peer_gate.mark_done();
                    return Ok::<(), anyhow::Error>(());
                }
                uplink_session.record_upload(read).await?;
                // Bounded write: the writer lock is shared by every
                // stream on this TLS connection, so one stalled
                // write must not park all of them (and the
                // heartbeat) forever. A timeout or write error may
                // leave a partial frame on the wire — the session
                // is poisoned and closed; other streams fail with
                // it rather than parsing garbage. On timeout the
                // delivered split is unmeasurable, so the charge
                // stands (bounded to one 32 KiB chunk).
                let write = tokio::time::timeout(Duration::from_secs(30), async {
                    writer
                        .lock()
                        .await
                        .write_payload_chunks_counted(stream_id, &buffer[..read])
                        .await
                })
                .await;
                match write {
                    Ok((_, Ok(()))) => {}
                    Ok((delivered, Err(error))) => {
                        uplink_session.unrecord_upload(read - delivered.min(read));
                        tls_session.close("stream write failed").await;
                        return Err(error);
                    }
                    Err(_) => {
                        tls_session.close("stream write timed out").await;
                        return Err(anyhow::anyhow!("AnyTLS stream write timed out"));
                    }
                }
            }
        }
    };
    let downlink = {
        let gate = &downlink_gate;
        let peer_gate = &uplink_gate;
        async {
            loop {
                let payload = gate.gated(stream.read_payload()).await?;
                let Some(payload) = payload else {
                    // Target FIN: half-close the local socket now
                    // so the SOCKS client sees EOF; waiting for
                    // the uplink to finish first deadlocks
                    // against a client reading to EOF.
                    let _ = local_writer.shutdown().await;
                    peer_gate.mark_done();
                    return Ok::<(), anyhow::Error>(());
                };
                session.record_download(payload.len()).await?;
                crate::relay::write_counted(&mut local_writer, &payload, &session, false)
                    .await
                    .context("write local payload")?;
            }
        }
    };
    // Half-close: one direction finishing must not truncate the
    // other; the survivor drains under the DrainGate 120s
    // no-progress bound. No total-duration cap: an actively
    // transferring connection is never hard-killed.
    let result = tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = async {
            tokio::try_join!(uplink, downlink).map(|_| ())
        } => result,
    };
    stream.registration.finish().await;
    let _ = local_writer.shutdown().await;
    result
}

async fn handle_udp_associate_counted(
    mut control: TcpStream,
    session: ClientSession,
    config: ClientConfig,
    core: Option<ProxyCore>,
    peer: SocketAddr,
) -> Result<()> {
    let bind_ip = match control.local_addr()?.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .with_context(|| format!("bind SOCKS UDP associate socket on {bind_ip}:0"))?;
    let udp_addr = udp.local_addr()?;
    // Authenticate and open upstream before telling the client the
    // association succeeded.
    let core_session = if let Some(core) = core.as_ref() {
        core.authenticate_from(&config.password, peer).await?
    } else {
        CoreSession::disabled()
    };
    let mut stream = session
        .open_stream(uot::magic_target(), uot::encode_v2_associate_request()?)
        .await?;
    if let Err(error) = socks::write_reply_with_bind(&mut control, 0x00, udp_addr).await {
        // Finish just this stream; an unfinished drop would
        // abort the whole shared TLS session.
        stream.registration.finish().await;
        return Err(error);
    }
    let udp = Arc::new(udp);
    let client_peer = Arc::new(std::sync::Mutex::new(None::<SocketAddr>));
    // Idle bound (180s, aligned with the other UDP associate
    // paths): a hung local client must not pin the mux lease,
    // server stream/permit and UOT socket forever. Any packet
    // in either direction refreshes activity.
    // Monotonic clock: wall-clock jumps must not kill or
    // immortalize the association.
    let activity = Arc::new(std::sync::atomic::AtomicU64::new(monotonic_secs()));
    let touch = |activity: &Arc<std::sync::atomic::AtomicU64>| {
        activity.store(monotonic_secs(), Ordering::SeqCst);
    };

    let udp_to_stream = {
        let udp = udp.clone();
        let stream_id = stream.stream_id;
        let writer = stream.writer.clone();
        let tls_session = stream.registration.session.clone();
        let core_session = core_session.clone();
        let activity = activity.clone();
        let client_peer = client_peer.clone();
        async move {
            let mut buffer = crate::relay::UdpBuffer::acquire(u16::MAX as usize + 32);
            loop {
                let (read, from) = udp
                    .recv_from(&mut buffer)
                    .await
                    .context("receive SOCKS UDP packet")?;
                // Only the control connection's peer may inject or
                // move the reply target.
                if !crate::protocol::udp_peer_allowed(Some(peer.ip()), from.ip()) {
                    continue;
                }
                let Ok((target, payload)) = uot::parse_socks_udp_packet(&buffer[..read]) else {
                    continue;
                };
                *client_peer.lock().unwrap_or_else(|e| e.into_inner()) = Some(from);
                touch(&activity);
                core_session.record_upload(payload.len()).await?;
                let packet = match uot::encode_associate_packet(&target, payload) {
                    Ok(packet) => packet,
                    Err(error) => {
                        core_session.unrecord_upload(payload.len());
                        tracing::debug!(%error, "encode UOT packet failed; dropping");
                        continue;
                    }
                };
                let write = tokio::time::timeout(Duration::from_secs(30), async {
                    writer
                        .lock()
                        .await
                        .write_payload_chunks_counted(stream_id, &packet)
                        .await
                })
                .await;
                match write {
                    Ok((_, Ok(()))) => {}
                    Ok((delivered, Err(error))) => {
                        let delivered_payload = delivered
                            .saturating_sub(packet.len() - payload.len())
                            .min(payload.len());
                        core_session.unrecord_upload(payload.len() - delivered_payload);
                        tls_session.close("UOT stream write failed").await;
                        return Err(error);
                    }
                    Err(_) => {
                        // Delivered split is unmeasurable on
                        // timeout; refund the packet rather than
                        // billing possibly-undelivered bytes.
                        core_session.unrecord_upload(payload.len());
                        tls_session.close("UOT stream write timed out").await;
                        return Err(anyhow::anyhow!("AnyTLS UOT stream write timed out"));
                    }
                }
            }
        }
    };

    let stream_to_udp = {
        let udp = udp.clone();
        let core_session = core_session.clone();
        let activity = activity.clone();
        let client_peer = client_peer.clone();
        let stream = &mut stream;
        async move {
            // Buffer and split by UOT packet length: a
            // third-party server may split one packet across
            // PSH frames or coalesce several into one, so
            // one-PSH-one-packet would drop datagrams.
            let request = uot::legacy_associate_request();
            let mut pending = bytes::BytesMut::new();
            loop {
                tokio::select! {
                    payload = stream.read_payload() => {
                        let Some(payload) = payload? else {
                            return Ok::<(), anyhow::Error>(());
                        };
                        touch(&activity);
                        pending.extend_from_slice(&payload);
                        loop {
                            let packet = match uot::take_stream_packet(&request, &mut pending) {
                                Ok(Some((source, packet, _))) => (source, packet),
                                Ok(None) => break,
                                Err(error) => {
                                    tracing::debug!(%error, "invalid UOT stream packet; closing association");
                                    return Ok::<(), anyhow::Error>(());
                                }
                            };
                            let (source, packet) = packet;
                            let Some(peer) =
                                *client_peer.lock().unwrap_or_else(|e| e.into_inner())
                            else {
                                continue;
                            };
                            core_session.record_download(packet.len()).await?;
                            let response = match uot::encode_socks_udp_packet(&source, &packet) {
                                Ok(response) => response,
                                Err(_) => {
                                    core_session.unrecord_download(packet.len());
                                    continue;
                                }
                            };
                            if udp.send_to(&response, peer).await.is_err() {
                                core_session.unrecord_download(packet.len());
                            }
                        }
                    }
                }
            }
        }
    };

    let control_closed = async {
        let mut buffer = [0u8; 1];
        loop {
            let read = control
                .read(&mut buffer)
                .await
                .context("read SOCKS UDP control connection")?;
            if read == 0 {
                return Ok::<(), anyhow::Error>(());
            }
        }
    };

    let idle_watchdog = {
        let activity = activity.clone();
        async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                if monotonic_secs().saturating_sub(activity.load(Ordering::SeqCst)) >= 180 {
                    return Ok::<(), anyhow::Error>(());
                }
            }
        }
    };
    let result = tokio::select! {
        _ = core_session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = udp_to_stream => result,
        result = stream_to_udp => result,
        result = control_closed => result,
        result = idle_watchdog => result,
    };
    stream.registration.finish().await;
    result
}

async fn read_session_frames(
    mut reader: ReadHalf<TlsStream<TcpStream>>,
    session: ClientSession,
    shared_padding: SharedPadding,
) {
    let gates = SessionSideGates::default();
    let frames = async {
        loop {
            let frame = match read_frame(&mut reader).await {
                Ok(frame) => frame,
                Err(error) => break Err(error),
            };
            if let Err(error) = handle_session_frame(
                frame,
                &session.writer,
                &session.streams,
                &shared_padding,
                &session.server_v2,
                &gates,
            )
            .await
            {
                break Err(error);
            }
        }
    };
    let result = tokio::select! {
        _ = session.abort.cancelled() => Ok(()),
        result = frames => result,
    };
    if let Err(error) = result {
        session.close(&format!("{error:?}")).await;
    }
}

async fn restore_unapplied_padding(shared: &SharedPadding, generation: u64) {
    let mut state = shared.lock().await;
    if state.generation == generation && state.applied_generation < generation {
        state.current = state.last_applied.clone();
        state.generation += 1;
        state.applied_generation = state.generation;
    }
}

async fn handle_session_frame(
    frame: Frame,
    writer: &Arc<Mutex<PaddedFrameWriter<WriteHalf<TlsStream<TcpStream>>>>>,
    streams: &StreamRegistry,
    shared_padding: &SharedPadding,
    server_v2: &Arc<AtomicBool>,
    gates: &SessionSideGates,
) -> Result<()> {
    match frame.cmd {
        CMD_PSH => {
            if send_stream_event(
                streams,
                frame.stream_id,
                StreamEvent::Payload(frame.payload),
            )
            .await
            {
                fin_stream_upstream(writer, frame.stream_id, gates);
            }
        }
        CMD_FIN => {
            let sender = streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&frame.stream_id);
            if let Some(sender) = sender {
                // Full queue: terminal slot delivers Fin after
                // queued payloads drain (audit14 L-12).
                sender.deliver_terminal(StreamEvent::Fin);
            }
        }
        CMD_SYNACK => {
            if send_stream_event(streams, frame.stream_id, StreamEvent::SynAck(frame.payload)).await
            {
                fin_stream_upstream(writer, frame.stream_id, gates);
            }
        }
        CMD_ALERT => {
            // Alert is a notification, not fatal (audit13
            // L-28): our server sends one for oversized
            // settings and keeps serving; bailing here killed
            // the whole shared session and every mux stream.
            crate::protocol::log_alert_limited("server", &frame.payload);
        }
        CMD_HEART_REQUEST => {
            // audit18 L03 + audit19 L06: heartbeat replies at
            // most 10/s per session.
            if !side_work_allowed(&gates.heart_reply, Duration::from_millis(100)) {
                return Ok(());
            }
            // Spawned + bounded: never stall the frame reader
            // (every stream's downlink) behind the writer lock.
            // A failed/timed-out heartbeat response closes the
            // session via the writer-poisoning rule only if a
            // partial frame may have been written; a lock-wait
            // timeout writes nothing and is simply dropped
            // (next heartbeat retries).
            let writer = writer.clone();
            let stream_id = frame.stream_id;
            spawn_bounded_session_critical(gates, async move {
                let _ = tokio::time::timeout(SESSION_CLOSE_TIMEOUT, async {
                    writer
                        .lock()
                        .await
                        .write_frame(CMD_HEART_RESPONSE, stream_id, &[])
                        .await
                })
                .await;
            });
        }
        CMD_UPDATE_PADDING_SCHEME => {
            // audit18 L03 + audit19 L06: at most one scheme
            // parse/apply per second per session (also bounds
            // parse-failure warn rate); legit servers push once
            // per session.
            if !side_work_allowed(&gates.padding_update, Duration::from_secs(1)) {
                return Ok(());
            }
            // Parse failure must not kill the shared session
            // (audit14 L-29, same口径 as CMD_ALERT): a future
            // server pushing a scheme we do not understand
            // leaves the old scheme in place.
            let parsed = std::str::from_utf8(&frame.payload)
                .map_err(anyhow::Error::from)
                .and_then(|raw| {
                    PaddingScheme::from_text(raw)
                        .map(|padding| (raw.to_string(), padding))
                        .context("parse server padding scheme update")
                });
            match parsed {
                Ok((raw, padding)) => {
                    // audit21 L05: generation identity (full
                    // scheme), restore to last-applied only,
                    // never roll back a generation another
                    // session already applied.
                    // audit22 L03: pool-current equality must
                    // not skip this writer: a second stock
                    // session receiving the same scheme still
                    // needs it applied to its own writer.
                    let generation = {
                        let mut shared = shared_padding.lock().await;
                        if shared.current.raw_text() != padding.raw_text() {
                            shared.current = padding.clone();
                            shared.generation += 1;
                        }
                        shared.generation
                    };
                    let writer = writer.clone();
                    let shared = shared_padding.clone();
                    let applied = spawn_bounded_session(gates, async move {
                        for attempt in 0..3 {
                            if shared.lock().await.generation != generation {
                                return;
                            }
                            if attempt > 0 {
                                tokio::time::sleep(Duration::from_millis(200)).await;
                                if shared.lock().await.generation != generation {
                                    return;
                                }
                            }
                            // audit22 L03: 1s/attempt, not 5s --
                            // retries must not hold the advisory
                            // permit for ~15s.
                            let result = tokio::time::timeout(Duration::from_secs(1), async {
                                let mut guard = writer.lock().await;
                                if shared.lock().await.generation != generation {
                                    // audit23 L03: superseded
                                    // before applying -- report
                                    // not-applied so the caller
                                    // does not record this scheme
                                    // as last_applied.
                                    return Ok::<bool, anyhow::Error>(false);
                                }
                                // audit26 L07: raw-equal but past
                                // stop still needs re-arming.
                                if guard.padding_raw_text() == raw && guard.padding_active() {
                                    return Ok::<bool, anyhow::Error>(true);
                                }
                                let active = guard.update_padding_scheme(&raw)?;
                                Ok::<bool, anyhow::Error>(active)
                            })
                            .await;
                            match result {
                                Ok(Ok(applied)) => {
                                    if applied {
                                        let mut shared = shared.lock().await;
                                        // audit23 L03: only a
                                        // truly-applied scheme, and
                                        // never over a newer
                                        // applied generation.
                                        if generation >= shared.applied_generation {
                                            shared.last_applied = padding.clone();
                                            shared.applied_generation = generation;
                                        }
                                    }
                                    return;
                                }
                                Ok(Err(error)) => {
                                    tracing::warn!("AnyTLS padding scheme apply failed: {error:?}");
                                    restore_unapplied_padding(&shared, generation).await;
                                    return;
                                }
                                Err(_) if attempt == 2 => {
                                    tracing::warn!(
                                        "AnyTLS padding scheme apply timed out after retries"
                                    );
                                    restore_unapplied_padding(&shared, generation).await;
                                }
                                Err(_) => {}
                            }
                        }
                    });
                    if !applied {
                        restore_unapplied_padding(shared_padding, generation).await;
                        tracing::warn!(
                            "AnyTLS padding scheme update dropped (side-task cap); keeping previous scheme"
                        );
                    }
                }
                Err(error) => {
                    // audit19 L08: the error embeds the whole
                    // scheme line (up to 64KiB); log bounded.
                    let bounded: String = format!("{error:?}").chars().take(256).collect();
                    tracing::warn!(
                        error = ?bounded,
                        "ignoring unparseable AnyTLS padding scheme update, keeping old scheme"
                    );
                }
            }
        }
        CMD_SERVER_SETTINGS => {
            server_v2.store(true, Ordering::SeqCst);
        }
        CMD_WASTE | CMD_SETTINGS | CMD_HEART_RESPONSE => {}
        other => {
            // Forward compatibility: ignore unknown commands,
            // but never silently. audit19 L17: debug gated so
            // a flooding server cannot flood the log at frame rate.
            static UNKNOWN_CMD_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
            if gates.unknown_cmd_debug.allow(Duration::from_secs(1))
                && UNKNOWN_CMD_GATE.allow(Duration::from_secs(1))
            {
                tracing::debug!(
                    cmd = other,
                    stream_id = frame.stream_id,
                    "ignoring unknown AnyTLS frame command"
                );
            }
        }
    }
    Ok(())
}

/// Best-effort FIN for one stream, spawned so a congested
/// writer lock never stalls the session frame reader.
fn fin_stream_upstream(
    writer: &Arc<Mutex<PaddedFrameWriter<WriteHalf<TlsStream<TcpStream>>>>>,
    stream_id: u32,
    gates: &SessionSideGates,
) {
    // audit18 L03 + audit19 L06: unknown/truncated-stream FINs
    // share a per-session 16/100ms budget like the server side.
    {
        let now = Instant::now();
        let mut window = gates.fin_window.lock().unwrap_or_else(|e| e.into_inner());
        while window
            .front()
            .is_some_and(|at| now.duration_since(*at) >= Duration::from_millis(100))
        {
            window.pop_front();
        }
        if window.len() >= 16 {
            return;
        }
        window.push_back(now);
    }
    let writer = writer.clone();
    spawn_bounded_session_critical(gates, async move {
        let _ = tokio::time::timeout(SESSION_CLOSE_TIMEOUT, async {
            writer
                .lock()
                .await
                .write_frame(CMD_FIN, stream_id, &[])
                .await
        })
        .await;
    });
}

/// Returns true when the stream was truncated (queue full):
/// the caller FINs it upstream so the server stops sending
/// (and billing) a stream nobody is consuming.
async fn send_stream_event(streams: &StreamRegistry, stream_id: u32, event: StreamEvent) -> bool {
    let sender = streams
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&stream_id)
        .cloned();
    if let Some(sender) = sender {
        // Never let one slow stream head-of-line block the whole
        // session reader. A full queue means that stream's
        // consumer is stuck: unregister just that stream instead
        // of stalling every stream and heartbeat response. The
        // truncation must surface as an Error after the queued
        // payloads drain — silently closing the channel would
        // present truncated data as a clean EOF.
        if sender.tx.try_send(event).is_err() {
            streams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&stream_id);
            static QUEUE_FULL_GATE: crate::admission::WarnGate = crate::admission::WarnGate::new();
            if QUEUE_FULL_GATE.allow(Duration::from_secs(1)) {
                tracing::warn!(
                    "AnyTLS client stream {stream_id} event queue full; truncating that stream"
                );
            }
            // Terminal slot, not a parked spawn (audit14 L-12).
            sender.deliver_terminal(StreamEvent::Error(
                "stream truncated: consumer too slow".to_string(),
            ));
            return true;
        }
        false
    } else {
        // Unknown/finished stream: caller FINs upstream so the
        // server stops sending (and billing) a stream nobody
        // consumes instead of silently black-holing payload.
        true
    }
}

async fn run_heartbeat(session: ClientSession, heartbeat_interval_secs: u64) {
    let mut ticker = interval(Duration::from_secs(heartbeat_interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = session.abort.cancelled() => return,
            _ = ticker.tick() => {}
        }
        let result = tokio::select! {
            _ = session.abort.cancelled() => return,
            result = tokio::time::timeout(Duration::from_secs(30), async {
                session.writer.lock().await.write_frame(CMD_HEART_REQUEST, 0, &[]).await
            }) => match result {
                Ok(result) => result,
                Err(_) => Err(anyhow::anyhow!("heartbeat write timed out")),
            },
        };
        if let Err(error) = result {
            session.close(&format!("write heartbeat: {error:?}")).await;
            return;
        }
    }
}

#[cfg(test)]
mod tests;
