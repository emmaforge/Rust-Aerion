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
//! Only server-side accept loops take permits. Local client
//! listeners (SOCKS/router/outbound loopback) are never limited:
//! they serve the operator's own applications, not the network.
//! A permit is held for the whole connection lifetime and released
//! by RAII when the connection task ends, however it ends.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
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
        Ok(raw) => match raw.trim().parse::<usize>() {
            Ok(value) => value,
            Err(_) => {
                tracing::warn!(
                    "{name}={raw:?} is not a non-negative integer; using default {default}"
                );
                default
            }
        },
        Err(_) => default,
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
        let mut state = self.inner.state.lock().expect("admission state poisoned");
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
            let mut state = self.inner.state.lock().expect("admission state poisoned");
            let over_global = limits.global != 0 && state.total >= limits.global;
            let ip_count = state.per_ip.get(&ip).copied().unwrap_or(0);
            let over_ip = limits.per_ip != 0 && ip_count >= limits.per_ip;
            if over_global || over_ip {
                self.inner.rejected.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    %peer,
                    total = state.total,
                    ip_count,
                    global_limit = limits.global,
                    per_ip_limit = limits.per_ip,
                    "admission control rejected connection"
                );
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
            .expect("admission state poisoned")
            .total
    }

    pub fn rejected(&self) -> u64 {
        self.inner.rejected.load(Ordering::Relaxed)
    }
}

/// IPv4-mapped IPv6 peers (`::ffff:a.b.c.d`, what a dual-stack
/// listener reports for IPv4 clients) must count against the same
/// bucket as the plain IPv4 form, or the per-IP cap is trivially
/// doubled by alternating address families.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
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
