mod auth;
mod client;
pub mod config;
pub mod frame;
pub mod obfs;
mod server;
pub mod transport;

pub use client::{
    FluxClientPool, run_flux_client, run_flux_client_listener, run_flux_client_listener_with_core,
    run_flux_client_listener_with_core_until,
};
pub use config::{
    DEFAULT_CHANNEL_MAX_MBPS, DEFAULT_ROTATION_BYTES_MB, DEFAULT_ROTATION_INTERVAL_SEC,
    DEFAULT_STANDBY_CHANNELS, FluxCertMode, FluxChannelClientConfig, FluxChannelRole,
    FluxChannelServerConfig, FluxChannelWireConfig, FluxClientConfig, FluxHttpMode, FluxIpStrategy,
    FluxOptions, FluxSecurityMode, FluxServerConfig, FluxTransportKind, MAX_FLUX_EXPANDED_PORTS,
    PortSpecInput, derive_flux_x25519_public_key, generate_flux_x25519_keypair,
    normalize_ip_version, parse_flux_x25519_key, parse_port_spec, parse_transport_and_mode,
};
pub use server::{
    FluxServerState, RunningFluxServer, run_flux_server, run_flux_server_with_core,
    run_flux_server_with_core_until, start_flux_server_with_core,
    start_flux_server_with_core_and_stop, start_flux_server_with_state,
};

#[cfg(test)]
mod regressions;
#[cfg(test)]
mod tests;

/// audit19 M2: Pong echo budget as a token bucket. The audit18
/// session/pool-level 100ms single slot starved the client's
/// own probe round (one Ping per warm channel, sent together):
/// only the first channel got a Pong and idle standbys were
/// declared dead every few seconds. Capacity covers one full
/// probe round; refill scales with capacity (audit20 L02:
/// fixed 10/s starved >20 channels and quiet-active silent
/// probes at ~600ms/channel; 2/s per channel covers both
/// while a sustained echo flood stays bounded at 2*capacity/s).
pub(crate) struct PongBudget {
    tokens: f64,
    capacity: f64,
    last_refill: std::time::Instant,
}

impl PongBudget {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            tokens: capacity as f64,
            capacity: capacity as f64,
            last_refill: std::time::Instant::now(),
        }
    }

    pub(crate) fn allow(&mut self, now: std::time::Instant) -> bool {
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * (self.capacity * 2.0).max(10.0)).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod pong_budget_tests {
    use super::PongBudget;
    use std::time::{Duration, Instant};

    #[test]
    fn audit19_pong_budget_allows_probe_round_but_caps_flood() {
        let start = Instant::now();
        let mut budget = PongBudget::new(32);
        // One simultaneous probe round across every channel.
        for _ in 0..32 {
            assert!(budget.allow(start));
        }
        // Sustained flood at the same instant is capped.
        assert!(!budget.allow(start));
        // audit20 L02: refill scales with capacity (64/s at
        // capacity 32): 100ms refills ~6 tokens, so a full
        // 24-channel quiet-active probe round every 600ms and
        // a 32-channel round every 2s both stay fed, while an
        // instant flood is still capped by capacity.
        for _ in 0..6 {
            assert!(budget.allow(start + Duration::from_millis(100)));
        }
        assert!(!budget.allow(start + Duration::from_millis(100)));
    }
}
