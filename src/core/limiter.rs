use anyhow::{Result, bail};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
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

#[derive(Debug)]
struct Bucket {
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
}

impl ByteRateLimiter {
    pub(super) fn new(bytes_per_second: Option<u64>) -> Self {
        let rate = rate_value(bytes_per_second);
        Self {
            bytes_per_second: AtomicU64::new(rate),
            bucket: Mutex::new(Bucket {
                // A fresh bucket starts full: the first burst is
                // admitted instantly, like xbnode's rate.NewLimiter.
                tokens: burst_for(rate) as f64,
                last_refill: Instant::now(),
            }),
        }
    }

    pub(super) fn set_rate(&self, bytes_per_second: Option<u64>) {
        let new_rate = rate_value(bytes_per_second);
        let previous = self.bytes_per_second.swap(new_rate, Ordering::Relaxed);
        if previous == new_rate {
            return;
        }
        let mut bucket = self.bucket.lock().expect("core limiter lock poisoned");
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
    }

    pub(super) fn is_enabled(&self) -> bool {
        self.bytes_per_second.load(Ordering::Relaxed) > 0
    }

    pub(super) async fn wait(&self, bytes: u64, control: &SessionControl) -> Result<()> {
        let rate = self.bytes_per_second.load(Ordering::Relaxed);
        if bytes == 0 || rate == 0 {
            return Ok(());
        }
        let wait = {
            let mut bucket = self.bucket.lock().expect("core limiter lock poisoned");
            refill(&mut bucket, rate, Instant::now());
            bucket.tokens -= bytes as f64;
            if bucket.tokens >= 0.0 {
                Duration::ZERO
            } else {
                Duration::from_secs_f64(-bucket.tokens / rate as f64)
            }
        };
        if wait.is_zero() {
            return Ok(());
        }
        tokio::select! {
            _ = control.cancelled() => {
                // Refund the reservation so a cancelled session does
                // not leave debt that throttles the user's other
                // sessions (Go's Reservation.Cancel semantics).
                let mut bucket = self.bucket.lock().expect("core limiter lock poisoned");
                let cap = burst_for(self.bytes_per_second.load(Ordering::Relaxed)) as f64;
                bucket.tokens = (bucket.tokens + bytes as f64).min(cap);
                bail!("core session cancelled")
            }
            _ = tokio::time::sleep(wait) => Ok(()),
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

    #[test]
    fn burst_is_one_second_floored_at_64kib() {
        assert_eq!(burst_for(1), 64 * 1024);
        assert_eq!(burst_for(64 * 1024), 64 * 1024);
        assert_eq!(burst_for(1_250_000), 1_250_000);
    }
}
