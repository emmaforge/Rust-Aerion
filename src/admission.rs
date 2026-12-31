//! Process-wide admission control for server listeners.
//!
//! Every server accept loop used to spawn a connection task
//! unconditionally, so a scanner / slow-handshake flood could grow
//! task count (and with it buffers, TLS state and file descriptors)
//! without bound until the process ran out of memory or FDs. This
//! module caps *concurrent* server connections, globally and per
//! source IP, and rejects excess connections immediately at accept
//! time (drop the stream / refuse the QUIC incoming) instead of
//! queueing them: queueing only moves the tail latency onto us.
//!
//! The defaults are deliberately generous — they are a flood
//! backstop, not a capacity policy, and must never trip for a
//! legitimately busy node (a NAT-heavy user base shares source IPs,
//! and one user may hold many connections). Operators can tune or
//! disable them without a rebuild:
//!
//! - `AERION_MAX_CONNECTIONS` — global concurrent server
//!   connections (default 8192, `0` = unlimited).
//! - `AERION_MAX_CONNECTIONS_PER_IP` — concurrent server
//!   connections from one source IP (default 1024, `0` = unlimited).
//!
//! Only server-side accept loops take permits from this pool.
//! Local client listeners (SOCKS/router/outbound loopback) have
//! their own flat concurrency cap (`LocalClientAdmission` in
//! listener.rs, no per-IP dimension): they serve the operator's
//! own applications, but an unbounded spawn per connection was
//! still a slow-greeting flood away from pinning tasks and FDs,
//! especially when bound beyond loopback for LAN sharing.
//! A permit is held for the whole connection lifetime and released
//! by RAII when the connection task ends, however it ends.
//!
//! Per-IP bucketing note: IPv6 sources bucket by /64 (see
//! `canonical_ip`), matching the device-limit identity. A whole
//! CGNAT/campus /64 sharing the 1024 default is the known
//! trade-off — the alternative (/128) lets one subscriber rotate
//! interface IDs straight past the cap. Operators behind such
//! sharing raise `AERION_MAX_CONNECTIONS_PER_IP`; rejections warn
//! (first and every 1024th) so the cap tripping is visible.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

pub const DEFAULT_MAX_CONNECTIONS: usize = 8192;
pub const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionLimits {
    /// 0 = unlimited.
    pub global: usize,
    /// 0 = unlimited.
    pub per_ip: usize,
}

impl Default for AdmissionLimits {
    fn default() -> Self {
        Self {
            global: DEFAULT_MAX_CONNECTIONS,
            per_ip: DEFAULT_MAX_CONNECTIONS_PER_IP,
        }
    }
}

impl AdmissionLimits {
    fn from_env() -> Self {
        Self {
            global: env_limit("AERION_MAX_CONNECTIONS", DEFAULT_MAX_CONNECTIONS),
            per_ip: env_limit(
                "AERION_MAX_CONNECTIONS_PER_IP",
                DEFAULT_MAX_CONNECTIONS_PER_IP,
            ),
        }
    }
}

fn env_limit(name: &str, default: usize) -> usize {
    match std::env::var(name) {
        // audit20 L09: empty placeholder (systemd FOO=) is unset,
        // same as bool env; garbage still panics loud.
        Ok(raw) if raw.trim().is_empty() => default,
        Ok(raw) => match raw.trim().parse::<usize>() {
            Ok(value) => {
                if value > 4_194_304 {
                    // Honored, but loud: a typo'd extra digit
                    // here effectively disables the flood cap.
                    tracing::error!(
                        "{name}={value} is implausibly large; admission cap is effectively disabled"
                    );
                }
                value
            }
            // Fail loud at startup: silently falling back to the
            // default hid operator typos (and the raw value is
            // not echoed — env contents do not belong in logs).
            Err(_) => panic!("{name} is not a non-negative integer"),
        },
        // Only an absent variable falls back to the default; a
        // non-Unicode value is an operator error and must fail
        // loud like an unparsable one, not silently default.
        Err(std::env::VarError::NotPresent) => default,
        Err(std::env::VarError::NotUnicode(_)) => {
            panic!("{name} is not valid Unicode")
        }
    }
}

struct Inner {
    limits: AdmissionLimits,
    state: Mutex<State>,
    rejected: AtomicU64,
}

#[derive(Default)]
struct State {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

/// One admitted connection. Dropping it frees the slot.
pub struct AdmissionPermit {
    inner: Arc<Inner>,
    ip: IpAddr,
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        state.total = state.total.saturating_sub(1);
        if let Some(count) = state.per_ip.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.per_ip.remove(&self.ip);
            }
        }
    }
}

/// Instance form, so tests (and embedders wanting isolated pools)
/// do not share the process-wide counters.
#[derive(Clone)]
pub struct AdmissionControl {
    inner: Arc<Inner>,
}

impl AdmissionControl {
    pub fn new(limits: AdmissionLimits) -> Self {
        Self {
            inner: Arc::new(Inner {
                limits,
                state: Mutex::new(State::default()),
                rejected: AtomicU64::new(0),
            }),
        }
    }

    /// Try to admit one connection from `peer`. `None` means the
    /// caller must drop/refuse it immediately.
    pub fn try_admit(&self, peer: SocketAddr) -> Option<AdmissionPermit> {
        let ip = canonical_ip(peer.ip());
        let limits = self.inner.limits;
        {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let over_global = limits.global != 0 && state.total >= limits.global;
            let ip_count = state.per_ip.get(&ip).copied().unwrap_or(0);
            let over_ip = limits.per_ip != 0 && ip_count >= limits.per_ip;
            if over_global || over_ip {
                let rejected = self.inner.rejected.fetch_add(1, Ordering::Relaxed) + 1;
                let total = state.total;
                // audit18 L21: log after dropping the state
                // lock -- under a connection flood every
                // accept loop serialized on log I/O in-lock.
                drop(state);
                if rejected == 1 || rejected.is_multiple_of(1024) {
                    tracing::warn!(
                        %peer,
                        rejected,
                        total,
                        ip_count,
                        global_limit = limits.global,
                        per_ip_limit = limits.per_ip,
                        "admission control rejecting connections (per-IP cap buckets IPv6 by /64; raise AERION_MAX_CONNECTIONS_PER_IP for shared NAT/relay exits)"
                    );
                }
                // audit19 L17: debug sampled like the warn;
                // per-reject debug flooded at accept rate.
                if rejected == 1 || rejected.is_multiple_of(1024) {
                    tracing::debug!(
                        %peer,
                        total,
                        ip_count,
                        global_limit = limits.global,
                        per_ip_limit = limits.per_ip,
                        "admission control rejected connection"
                    );
                }
                return None;
            }
            state.total += 1;
            if limits.per_ip != 0 {
                *state.per_ip.entry(ip).or_insert(0) += 1;
            }
        }
        Some(AdmissionPermit {
            inner: self.inner.clone(),
            ip,
        })
    }

    pub fn active(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total
    }

    pub fn rejected(&self) -> u64 {
        self.inner.rejected.load(Ordering::Relaxed)
    }
}

/// IPv4-mapped IPv6 peers (`::ffff:a.b.c.d`, what a dual-stack
/// listener reports for IPv4 clients) must count against the same
/// bucket as the plain IPv4 form, or the per-IP cap is trivially
/// doubled by alternating address families. Other IPv6 peers are
/// bucketed by /64 — the allocation unit a single subscriber
/// controls — matching the device-limit identity in core; bucketing
/// by full /128 let one /64 rotate source addresses past the cap.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let mut octets = v6.octets();
                octets[8..].fill(0);
                IpAddr::V6(std::net::Ipv6Addr::from(octets))
            }
        },
        IpAddr::V4(_) => ip,
    }
}

fn global_control() -> &'static AdmissionControl {
    static CONTROL: OnceLock<AdmissionControl> = OnceLock::new();
    CONTROL.get_or_init(|| {
        let limits = AdmissionLimits::from_env();
        tracing::info!(
            global = limits.global,
            per_ip = limits.per_ip,
            "admission control limits (0 = unlimited)"
        );
        AdmissionControl::new(limits)
    })
}

/// Admit one server connection against the process-wide limits.
/// Server accept loops call this right after accept and move the
/// permit into the connection task; on `None` they drop the
/// connection without spawning.
pub fn try_admit(peer: SocketAddr) -> Option<AdmissionPermit> {
    global_control().try_admit(peer)
}

/// Total connections rejected by the process-wide limits so far.
pub fn rejected_count() -> u64 {
    global_control().rejected()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(ip: &str) -> SocketAddr {
        format!("{ip}:12345").parse().expect("peer addr")
    }

    #[test]
    fn global_limit_rejects_and_permit_drop_frees_slot() {
        let control = AdmissionControl::new(AdmissionLimits {
            global: 2,
            per_ip: 0,
        });
        let first = control.try_admit(peer("10.0.0.1")).expect("first admitted");
        let _second = control
            .try_admit(peer("10.0.0.2"))
            .expect("second admitted");
        assert!(control.try_admit(peer("10.0.0.3")).is_none());
        assert_eq!(control.rejected(), 1);
        assert_eq!(control.active(), 2);
        drop(first);
        assert_eq!(control.active(), 1);
        assert!(control.try_admit(peer("10.0.0.3")).is_some());
    }

    #[test]
    fn per_ip_limit_is_per_source_and_cleans_up() {
        let control = AdmissionControl::new(AdmissionLimits {
            global: 0,
            per_ip: 1,
        });
        let held = control.try_admit(peer("10.0.0.1")).expect("first admitted");
        assert!(control.try_admit(peer("10.0.0.1")).is_none());
        // A different source IP is unaffected.
        assert!(control.try_admit(peer("10.0.0.2")).is_some());
        drop(held);
        assert!(control.try_admit(peer("10.0.0.1")).is_some());
    }

    #[test]
    fn ipv4_mapped_ipv6_shares_the_ipv4_bucket() {
        let control = AdmissionControl::new(AdmissionLimits {
            global: 0,
            per_ip: 1,
        });
        let _held = control.try_admit(peer("10.0.0.1")).expect("v4 admitted");
        let mapped: SocketAddr = "[::ffff:10.0.0.1]:12345".parse().expect("mapped addr");
        assert!(control.try_admit(mapped).is_none());
    }

    #[test]
    fn ipv6_sources_share_the_slash64_bucket() {
        let control = AdmissionControl::new(AdmissionLimits {
            global: 0,
            per_ip: 1,
        });
        let _held = control
            .try_admit(peer("[2001:db8:1:2::1]"))
            .expect("first v6 admitted");
        // Same /64, different interface id: same bucket.
        assert!(control.try_admit(peer("[2001:db8:1:2::99]")).is_none());
        // Different /64: unaffected.
        assert!(control.try_admit(peer("[2001:db8:1:3::1]")).is_some());
    }

    #[test]
    fn zero_limits_mean_unlimited() {
        let control = AdmissionControl::new(AdmissionLimits {
            global: 0,
            per_ip: 0,
        });
        let permits: Vec<_> = (0..100)
            .map(|_| control.try_admit(peer("10.0.0.1")).expect("unlimited"))
            .collect();
        assert_eq!(control.active(), 100);
        drop(permits);
        assert_eq!(control.active(), 0);
    }
}

/// Global concurrent server stream budget. Per-connection caps
/// (1024 bidi) times connection admission (8192) otherwise allow
/// a theoretical multi-million stream/task count from
/// authenticated-but-abusive clients. Default 32768 streams
/// process-wide; `AERION_MAX_STREAMS=0` disables. The budget
/// covers every server-side stream entry point that spawns a
/// task or registers a logical stream: QUIC bidi/uni (Hy2,
/// TUIC, Hysteria v1), Naive H1/H2/H3 requests, AnyTLS mux
/// streams (from SYN), sing-mux (smux/yamux/h2mux), VLESS mux
/// substreams, VLESS H2/gRPC requests, XHTTP sessions,
/// stream-one handlers and H2 legs, Sudoku mux streams, and
/// Flux logical streams. Single-stream-per-connection inbounds
/// (plain VLESS/VMess/Trojan/SS/Sudoku/Mieru connections) are
/// bounded by connection admission instead. Client-side stream
/// creation is bounded by the local client admission and the
/// per-pool caps, not by this server budget.
pub struct StreamPermit {
    // Private on purpose: a permit is proof that
    // `try_acquire_stream` incremented the counter. When this
    // was a public unit struct, any embedder could construct
    // one and its drop decremented (and could underflow) the
    // global counter, permanently exhausting the budget.
    budget: Option<Arc<StreamBudget>>,
}

struct StreamBudget {
    active: AtomicUsize,
    max: usize,
}

impl StreamBudget {
    fn try_acquire(self: &Arc<Self>) -> Option<StreamPermit> {
        if self.max == 0 {
            return Some(StreamPermit { budget: None });
        }
        let mut current = self.active.load(Ordering::Relaxed);
        loop {
            if current >= self.max {
                return None;
            }
            match self.active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(StreamPermit {
                        budget: Some(self.clone()),
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }

    fn release(&self) {
        // Saturating: even if a future bug double-releases, the
        // counter must degrade to "budget fully available", not
        // wrap to a huge value that rejects every new stream.
        let _ = self
            .active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_sub(1))
            });
    }
}

fn global_stream_budget() -> &'static Arc<StreamBudget> {
    static BUDGET: OnceLock<Arc<StreamBudget>> = OnceLock::new();
    BUDGET.get_or_init(|| {
        Arc::new(StreamBudget {
            active: AtomicUsize::new(0),
            max: env_limit("AERION_MAX_STREAMS", 32768),
        })
    })
}

/// Try to admit one server stream against the global budget.
/// `None` means the caller must refuse/reset that stream only;
/// the connection and its other streams stay up.
pub fn try_acquire_stream() -> Option<StreamPermit> {
    global_stream_budget().try_acquire()
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        if let Some(budget) = &self.budget {
            budget.release();
        }
    }
}

#[cfg(test)]
mod stream_budget_tests {
    use super::*;

    fn budget(max: usize) -> Arc<StreamBudget> {
        Arc::new(StreamBudget {
            active: AtomicUsize::new(0),
            max,
        })
    }

    #[test]
    fn stream_budget_caps_and_drop_frees_slot() {
        let budget = budget(2);
        let first = budget.try_acquire().expect("first stream admitted");
        let _second = budget.try_acquire().expect("second stream admitted");
        assert!(budget.try_acquire().is_none());
        assert_eq!(budget.active.load(Ordering::Relaxed), 2);
        drop(first);
        assert_eq!(budget.active.load(Ordering::Relaxed), 1);
        assert!(budget.try_acquire().is_some());
    }

    #[test]
    fn stream_budget_zero_means_unlimited_and_uncounted() {
        let budget = budget(0);
        let permits: Vec<_> = (0..100)
            .map(|_| budget.try_acquire().expect("unlimited"))
            .collect();
        assert_eq!(budget.active.load(Ordering::Relaxed), 0);
        drop(permits);
        assert_eq!(budget.active.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn stream_permit_drop_never_underflows() {
        let budget = budget(4);
        let permit = budget.try_acquire().expect("admitted");
        // Simulate a counter already at zero (the old forged-
        // permit scenario): drop must saturate, not wrap.
        budget.active.store(0, Ordering::Relaxed);
        drop(permit);
        assert_eq!(budget.active.load(Ordering::Relaxed), 0);
        // And the budget still admits afterwards.
        assert!(budget.try_acquire().is_some());
    }

    #[test]
    #[should_panic(expected = "is not a non-negative integer")]
    fn env_limit_invalid_value_fails_loud() {
        // Unique name: no other test reads it.
        unsafe { std::env::set_var("AERION_TEST_ENV_LIMIT_INVALID", "lots") };
        let _ = env_limit("AERION_TEST_ENV_LIMIT_INVALID", 7);
    }
}

/// audit19 L05/L06/L17: process-wide monotonic log gate.
/// Per-session/per-connection 1/s warn limits aggregate to a
/// flood exactly when the global budget is exhausted, and a
/// wall-clock CAS gate is suppressed by clock rollback.
pub struct WarnGate {
    last: std::sync::Mutex<Option<std::time::Instant>>,
}

impl WarnGate {
    pub const fn new() -> Self {
        Self {
            last: std::sync::Mutex::new(None),
        }
    }

    pub fn allow(&self, interval: std::time::Duration) -> bool {
        let now = std::time::Instant::now();
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_none_or(|at| now.duration_since(at) >= interval) {
            *last = Some(now);
            true
        } else {
            false
        }
    }
}

impl Default for WarnGate {
    fn default() -> Self {
        Self::new()
    }
}

/// audit28 L10: per-connection failure warns are attacker-paced;
/// gate each call site to 1/s process-wide.
#[macro_export]
macro_rules! gated_warn {
    ($($t:tt)*) => {{
        static GATE: $crate::admission::WarnGate = $crate::admission::WarnGate::new();
        if GATE.allow(std::time::Duration::from_secs(1)) {
            tracing::warn!($($t)*);
        }
    }};
}
