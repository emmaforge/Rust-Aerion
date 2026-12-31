use anyhow::{Result, bail};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::Notify;
use tokio::time::{Duration, Instant};

use super::SessionControl;

/// Minimum token-bucket burst, matching xbnode's `burstFor`: one
/// second of traffic at the configured rate, floored at 64 KiB so
/// small limits still admit a normal TCP segment burst instead of
/// serialising every chunk.
pub(super) const MIN_BURST_BYTES: u64 = 64 * 1024;

pub(super) fn burst_for(bytes_per_second: u64) -> u64 {
    bytes_per_second.max(MIN_BURST_BYTES)
}

/// Longest a single reservation may queue behind earlier debt.
/// The reservation model itself is unbounded: a low-limit user
/// opening hundreds of sessions could push later chunks' waits
/// to hours, pinning tasks, buffers, FDs and admission permits
/// the whole time (cancellation refunds, so it is resource
/// pinning, not a leak). Past this bound the chunk is rejected
/// instead of reserved — the session tears down and the user
/// reconnects against a drained bucket. 60s of debt at any
/// panel-plausible limit (>= 1 Mbps) is hundreds of chunks deep,
/// so legitimate bursts never reach it; it only trips when the
/// queue is already hopeless.
pub(super) const MAX_RESERVATION_WAIT: Duration = Duration::from_secs(60);

#[derive(Debug)]
struct Bucket {
    /// Authoritative rate, only read/written under the bucket
    /// lock so every refill/reservation/refund/set_rate observes
    /// one consistent (rate, tokens, last_refill) snapshot. The
    /// atomic mirror on the limiter is advisory (`is_enabled`)
    /// and must never drive token math: reading it outside the
    /// lock raced set_rate and could mint tokens (refund capped
    /// at a stale higher burst), confiscate them (refund skipped
    /// on a stale 0), or rescale a wait by a stale rate ratio.
    rate: u64,
    /// Current token balance. Negative means reservations are queued
    /// ahead of the refill clock (debt), exactly like Go's
    /// `rate.Limiter` reservation model.
    tokens: f64,
    last_refill: Instant,
}

/// Per-user token bucket shared by every session (and, for the
/// shared speed limit, by both directions). The bucket object lives
/// in `UserState`, which survives `replace_users`, so cancelling a
/// limit retires the bucket in place: existing sessions stop being
/// throttled immediately instead of holding a stale limiter.
#[derive(Debug)]
pub(super) struct ByteRateLimiter {
    bytes_per_second: AtomicU64,
    bucket: Mutex<Bucket>,
    /// Wakes in-flight `wait` sleepers when the rate changes so a
    /// cancelled/raised limit releases them promptly instead of
    /// sleeping out the wait computed under the old rate.
    rate_changed: Notify,
}

impl ByteRateLimiter {
    pub(super) fn new(bytes_per_second: Option<u64>) -> Self {
        let rate = rate_value(bytes_per_second);
        Self {
            bytes_per_second: AtomicU64::new(rate),
            bucket: Mutex::new(Bucket {
                rate,
                // A fresh bucket starts full: the first burst is
                // admitted instantly, like xbnode's rate.NewLimiter.
                tokens: burst_for(rate) as f64,
                last_refill: Instant::now(),
            }),
            rate_changed: Notify::new(),
        }
    }

    pub(super) fn set_rate(&self, bytes_per_second: Option<u64>) {
        let new_rate = rate_value(bytes_per_second);
        // Lock the bucket before swapping the rate so a
        // concurrent wait() cannot refill elapsed time at the
        // new rate (retroactive mint/confiscation).
        let mut bucket = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
        let previous = bucket.rate;
        if previous == new_rate {
            return;
        }
        bucket.rate = new_rate;
        self.bytes_per_second.store(new_rate, Ordering::Relaxed);
        // Settle the balance under the old rate before re-arming so a
        // rate change neither mints nor confiscates tokens beyond
        // the new burst cap.
        refill(&mut bucket, previous, Instant::now());
        if new_rate == 0 {
            // Limit cancelled: retire in place. wait() short-circuits
            // on rate 0, and a later re-imposed limit starts from a
            // full (capped) burst rather than inherited debt.
            bucket.tokens = burst_for(previous) as f64;
        } else {
            bucket.tokens = bucket.tokens.min(burst_for(new_rate) as f64);
        }
        bucket.last_refill = Instant::now();
        drop(bucket);
        self.rate_changed.notify_waiters();
    }

    /// Returns whether this limiter was enabled (and so took the
    /// refund); callers selecting between shared/directional
    /// limiters use it instead of a racy is_enabled pre-check.
    pub(super) fn refund(&self, bytes: u64) -> bool {
        let mut bucket = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
        let rate = bucket.rate;
        if rate == 0 {
            // Limit cancelled: set_rate already forgave the debt
            // and parked the balance at the old burst. Refunding
            // on top would mint tokens, and clamping to
            // burst_for(0) (the 64 KiB floor) would confiscate
            // the parked burst a re-imposed limit should start
            // from. Nothing to do either way.
            return false;
        }
        let cap = burst_for(rate) as f64;
        // A refund must never reduce the balance: if the balance
        // somehow sits above the cap (rate lowered around an
        // in-flight reservation), keep it rather than clamp down.
        bucket.tokens = (bucket.tokens + bytes as f64).min(cap.max(bucket.tokens));
        true
    }

    fn rate_snapshot(&self) -> u64 {
        self.bucket.lock().unwrap_or_else(|e| e.into_inner()).rate
    }

    pub(super) fn is_enabled(&self) -> bool {
        self.bytes_per_second.load(Ordering::Relaxed) > 0
    }

    /// Returns whether this limiter charged the chunk (enabled
    /// at the reservation snapshot). Callers selecting between
    /// shared/directional limiters must use this, not an
    /// is_enabled pre-check that set_rate can invalidate.
    pub(super) async fn wait(&self, bytes: u64, control: &SessionControl) -> Result<bool> {
        if bytes == 0 {
            return Ok(false);
        }
        // Advisory fast path only: seeing 0 linearizes before a
        // concurrent set_rate that enables the limit. Seeing a
        // nonzero rate proves nothing; the bucket lock snapshot
        // below is authoritative for all token math.
        if self.bytes_per_second.load(Ordering::Relaxed) == 0 {
            return Ok(false);
        }
        let (wait, rate) = {
            let mut bucket = self.bucket.lock().unwrap_or_else(|e| e.into_inner());
            let rate = bucket.rate;
            if rate == 0 {
                return Ok(false);
            }
            refill(&mut bucket, rate, Instant::now());
            // Bound the debt BEFORE reserving: if this chunk would
            // queue past MAX_RESERVATION_WAIT behind earlier
            // reservations, reject it without taking a reservation
            // (no debt left behind for other sessions). Checking
            // in byte space also keeps the wait computation away
            // from Duration::from_secs_f64 overflow / non-finite
            // panic territory at extreme debt or tiny rates.
            let debt_after = bytes as f64 - bucket.tokens;
            // One chunk always fits, however low the rate: at
            // 1 KiB/s a single 64 KiB chunk legitimately waits
            // ~64s behind the burst, and rejecting it would make
            // very low limits unusable rather than slow. The
            // bound bites only on queueing behind other
            // reservations (debt beyond this chunk itself).
            let max_debt = (rate as f64 * MAX_RESERVATION_WAIT.as_secs_f64()).max(bytes as f64);
            if !debt_after.is_finite() || debt_after > max_debt {
                bail!(
                    "rate limit queue full: reservation would wait over {}s",
                    MAX_RESERVATION_WAIT.as_secs()
                );
            }
            bucket.tokens -= bytes as f64;
            let wait = if bucket.tokens >= 0.0 {
                Duration::ZERO
            } else {
                // debt_after <= max_debt, so this is finite and
                // <= MAX_RESERVATION_WAIT by construction.
                Duration::from_secs_f64(-bucket.tokens / rate as f64)
            };
            (wait, rate)
        };
        if wait.is_zero() {
            return Ok(true);
        }
        // The reservation is refunded if this future is dropped
        // before the wait completes (an outer select cancelling
        // the pump, a stream abort): debt left behind would keep
        // throttling the user's other sessions for a chunk that
        // was never forwarded. Disarmed only on normal completion
        // or when a rate cancellation already forgave the debt.
        struct ReservationGuard<'a> {
            limiter: &'a ByteRateLimiter,
            bytes: u64,
            armed: bool,
        }
        impl Drop for ReservationGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let _ = self.limiter.refund(self.bytes);
                }
            }
        }
        let mut guard = ReservationGuard {
            limiter: self,
            bytes,
            armed: true,
        };
        let mut remaining = wait;
        // A rate cut may not stretch this wait past the bound —
        // or past its originally computed wait, for the
        // single-chunk-at-a-tiny-rate case above.
        let max_wait = MAX_RESERVATION_WAIT.max(wait);
        let mut last_rate = rate;
        loop {
            // Register for the rate-change wakeup before checking
            // the rate, so a change landing between the check and
            // the sleep cannot be missed.
            let notified = self.rate_changed.notified();
            tokio::pin!(notified);
            let _ = notified.as_mut().enable();
            let current_rate = self.rate_snapshot();
            if current_rate == 0 {
                // Limit cancelled: set_rate already retired the
                // bucket (debt forgiven), release immediately.
                guard.armed = false;
                return Ok(true);
            }
            if current_rate != last_rate {
                // Rescale the unslept remainder to the new rate:
                // the debt is denominated in bytes, so the time
                // to clear it scales inversely with the rate. A
                // drastic rate cut can rescale a bounded wait into
                // hours (and mul_f64 can overflow at extreme
                // ratios): past the same bound as a fresh
                // reservation, reject instead of pinning the task
                // — the guard drop refunds the reservation.
                let scaled_secs =
                    remaining.as_secs_f64() * (last_rate as f64 / current_rate as f64);
                if !scaled_secs.is_finite() || scaled_secs > max_wait.as_secs_f64() {
                    bail!(
                        "rate limit queue full: reservation would wait over {}s",
                        MAX_RESERVATION_WAIT.as_secs()
                    );
                }
                remaining = Duration::from_secs_f64(scaled_secs);
                last_rate = current_rate;
            }
            let segment_start = Instant::now();
            // Cap each sleep segment: rate flip-flops inside one
            // long sleep coalesce into a single notify, and the
            // rescale would ignore intermediate rates. Short
            // segments bound that error to ~25ms of debt.
            let segment = remaining.min(Duration::from_millis(25));
            tokio::select! {
                _ = control.cancelled() => {
                    // Guard drop refunds the reservation.
                    bail!("core session cancelled")
                }
                _ = &mut notified => {
                    remaining = remaining
                        .saturating_sub(segment_start.elapsed());
                }
                _ = tokio::time::sleep(segment) => {
                    remaining = remaining
                        .saturating_sub(segment_start.elapsed());
                    if remaining.is_zero() {
                        guard.armed = false;
                        return Ok(true);
                    }
                }
            }
        }
    }
}

fn refill(bucket: &mut Bucket, rate: u64, now: Instant) {
    if rate == 0 {
        bucket.last_refill = now;
        return;
    }
    let elapsed = now.saturating_duration_since(bucket.last_refill);
    if !elapsed.is_zero() {
        bucket.tokens =
            (bucket.tokens + elapsed.as_secs_f64() * rate as f64).min(burst_for(rate) as f64);
        bucket.last_refill = now;
    }
}

fn rate_value(bytes_per_second: Option<u64>) -> u64 {
    bytes_per_second.filter(|rate| *rate > 0).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dropping_a_wait_refunds_the_reservation() {
        // 64 KiB/s: burst covers the first chunk, the second
        // reserves ~1s of debt. Dropping that wait (outer select
        // cancelling the pump) must refund it, so a following
        // chunk is not throttled by the abandoned reservation.
        let limiter = ByteRateLimiter::new(Some(64 * 1024));
        let control = SessionControl::new();
        limiter.wait(64 * 1024, &control).await.expect("burst");
        {
            let pending = limiter.wait(64 * 1024, &control);
            tokio::pin!(pending);
            // Poll once so the reservation is taken, then drop.
            assert!(futures_poll_once(&mut pending).is_none());
        }
        // Refunded: a small next chunk waits only for itself
        // (~16ms), not for the abandoned 64 KiB debt (~1s).
        tokio::time::timeout(Duration::from_millis(200), limiter.wait(1024, &control))
            .await
            .expect("refunded reservation must not throttle")
            .expect("wait ok");
    }

    #[tokio::test]
    async fn cancelling_the_limit_releases_in_flight_waits() {
        let limiter = std::sync::Arc::new(ByteRateLimiter::new(Some(1024)));
        let control = std::sync::Arc::new(SessionControl::new());
        limiter.wait(64 * 1024, &control).await.expect("burst");
        let waiting = {
            let limiter = limiter.clone();
            let control = control.clone();
            tokio::spawn(async move { limiter.wait(64 * 1024, &control).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        limiter.set_rate(None);
        tokio::time::timeout(Duration::from_millis(200), waiting)
            .await
            .expect("in-flight wait released on limit cancel")
            .expect("task joined")
            .expect("wait ok");
    }

    fn futures_poll_once<F: std::future::Future>(
        future: &mut std::pin::Pin<&mut F>,
    ) -> Option<F::Output> {
        use std::task::{Context, Poll};
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => Some(output),
            Poll::Pending => None,
        }
    }

    #[tokio::test]
    async fn reservation_debt_is_bounded_and_rejection_takes_no_debt() {
        // 64 KiB/s: burst 64 KiB, max debt 60s * 64 KiB = 3.75 MiB.
        // Queue reservations (poll once each so the debt is taken,
        // keep the futures alive) until the next chunk would wait
        // past the bound: it must be rejected immediately, and the
        // rejection must not add debt of its own.
        let limiter = ByteRateLimiter::new(Some(64 * 1024));
        let control = SessionControl::new();
        limiter.wait(64 * 1024, &control).await.expect("burst");
        let mut queued = Vec::new();
        for _ in 0..60 {
            let mut pending = Box::pin(limiter.wait(64 * 1024, &control));
            assert!(futures_poll_once(&mut pending.as_mut()).is_none());
            queued.push(pending);
        }
        // Debt is now exactly 60s of wait; one more chunk crosses.
        let rejected = tokio::time::timeout(
            Duration::from_millis(200),
            limiter.wait(64 * 1024, &control),
        )
        .await
        .expect("over-bound reservation rejected, not queued");
        assert!(rejected.is_err());
        // Dropping the queued waits refunds them; the rejected
        // chunk left nothing behind, so a fresh chunk is admitted
        // against the refilled burst without a long wait.
        drop(queued);
        tokio::time::timeout(Duration::from_millis(500), limiter.wait(1024, &control))
            .await
            .expect("no residual debt after refunds")
            .expect("wait ok");
    }

    #[tokio::test]
    async fn refund_after_limit_cancel_keeps_parked_burst() {
        // Rate 1 MiB/s (burst 1 MiB), drain it, queue a wait, then
        // cancel the limit: the balance parks at the old burst.
        // Dropping the in-flight wait afterwards must not clamp
        // the parked burst down to the 64 KiB floor.
        let limiter = ByteRateLimiter::new(Some(1024 * 1024));
        let control = SessionControl::new();
        limiter.wait(1024 * 1024, &control).await.expect("burst");
        {
            let pending = limiter.wait(64 * 1024, &control);
            tokio::pin!(pending);
            assert!(futures_poll_once(&mut pending).is_none());
            limiter.set_rate(None);
            // pending drops here, after the cancel.
        }
        // Re-impose the same limit: the parked burst survives, so
        // a full-burst chunk is admitted instantly.
        limiter.set_rate(Some(1024 * 1024));
        tokio::time::timeout(
            Duration::from_millis(200),
            limiter.wait(1024 * 1024, &control),
        )
        .await
        .expect("parked burst not confiscated by refund")
        .expect("wait ok");
    }

    #[tokio::test]
    async fn refund_is_capped_at_current_rate_not_stale_rate() {
        // Drain a 1 MiB burst, cut the rate to 64 KiB/s, then
        // refund the whole chunk: the refund must cap at the
        // CURRENT burst (64 KiB), not mint back a 1 MiB burst
        // under the stale rate.
        let limiter = ByteRateLimiter::new(Some(1024 * 1024));
        let control = SessionControl::new();
        assert!(limiter.wait(1024 * 1024, &control).await.expect("burst"));
        limiter.set_rate(Some(64 * 1024));
        assert!(limiter.refund(1024 * 1024));
        tokio::time::timeout(
            Duration::from_millis(200),
            limiter.wait(64 * 1024, &control),
        )
        .await
        .expect("capped burst admitted")
        .expect("wait ok");
        // Next chunk owes ~1s at 64 KiB/s: no minted tokens left.
        let pending = limiter.wait(64 * 1024, &control);
        tokio::pin!(pending);
        assert!(futures_poll_once(&mut pending).is_none());
    }

    #[tokio::test]
    async fn rate_change_rescales_wait_from_reservation_snapshot() {
        // Raise: 64 KiB/s queue (~1s) raised to 1 MiB/s must
        // complete promptly (remaining scaled by snapshot ratio).
        let limiter = std::sync::Arc::new(ByteRateLimiter::new(Some(64 * 1024)));
        let control = std::sync::Arc::new(SessionControl::new());
        limiter.wait(64 * 1024, &control).await.expect("burst");
        let waiting = {
            let limiter = limiter.clone();
            let control = control.clone();
            tokio::spawn(async move { limiter.wait(64 * 1024, &control).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        limiter.set_rate(Some(1024 * 1024));
        tokio::time::timeout(Duration::from_millis(500), waiting)
            .await
            .expect("raised rate releases wait early")
            .expect("task joined")
            .expect("wait ok");
        // Cut: 1 MiB/s queue (~64ms) cut to 64 KiB/s must NOT
        // complete on the old schedule.
        let limiter = std::sync::Arc::new(ByteRateLimiter::new(Some(1024 * 1024)));
        limiter.wait(1024 * 1024, &control).await.expect("burst");
        let waiting = {
            let limiter = limiter.clone();
            let control = control.clone();
            tokio::spawn(async move { limiter.wait(64 * 1024, &control).await })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        limiter.set_rate(Some(64 * 1024));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!waiting.is_finished(), "cut rate must stretch the wait");
        limiter.set_rate(None);
        tokio::time::timeout(Duration::from_millis(500), waiting)
            .await
            .expect("cancel releases")
            .expect("task joined")
            .expect("wait ok");
    }

    #[test]
    fn concurrent_set_rate_and_refund_never_mint_past_max_burst() {
        // Hammer set_rate (raise/cut/cancel/re-impose) against
        // refunds from other threads: the balance must never
        // exceed the largest burst ever configured, and never
        // go negative from refund/set_rate alone.
        let limiter = std::sync::Arc::new(ByteRateLimiter::new(Some(1024 * 1024)));
        let mut handles = Vec::new();
        for i in 0..4 {
            let limiter = limiter.clone();
            handles.push(std::thread::spawn(move || {
                for n in 0..2000 {
                    match (n + i) % 4 {
                        0 => limiter.set_rate(Some(1024 * 1024)),
                        1 => limiter.set_rate(Some(64 * 1024)),
                        2 => limiter.set_rate(None),
                        _ => {
                            limiter.refund(64 * 1024);
                        }
                    }
                }
            }));
        }
        for handle in handles {
            handle.join().expect("hammer thread");
        }
        let bucket = limiter.bucket.lock().unwrap();
        assert!(
            bucket.tokens <= burst_for(1024 * 1024) as f64,
            "minted past max burst: {}",
            bucket.tokens
        );
        assert!(
            bucket.tokens >= 0.0,
            "confiscated below zero: {}",
            bucket.tokens
        );
    }

    #[test]
    fn burst_is_one_second_floored_at_64kib() {
        assert_eq!(burst_for(1), 64 * 1024);
        assert_eq!(burst_for(64 * 1024), 64 * 1024);
        assert_eq!(burst_for(1_250_000), 1_250_000);
    }
}
