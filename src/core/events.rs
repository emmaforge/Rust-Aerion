use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use tokio::sync::mpsc;

use super::CoreEvent;

/// Per-subscriber queue depth, mirroring `log_bridge`. Events
/// are emitted on hot paths (`TrafficRecorded` per relay chunk,
/// `SessionOpened` per Shadowsocks UDP packet), so an unbounded
/// queue lets one slow or stuck subscriber pin memory without
/// limit at traffic rate.
pub(super) const CORE_EVENT_QUEUE: usize = 1024;

#[derive(Default)]
pub(super) struct CoreEventBus {
    subscribers: Mutex<Vec<mpsc::Sender<CoreEvent>>>,
    /// Cached subscriber count so hot-path callers can skip event construction
    /// (and the subscribers lock) entirely when nobody is listening.
    subscriber_count: AtomicUsize,
    /// Subscribers evicted for falling a full queue behind.
    evicted: AtomicU64,
}

impl CoreEventBus {
    pub(super) fn subscribe(&self) -> mpsc::Receiver<CoreEvent> {
        let (tx, rx) = mpsc::channel(CORE_EVENT_QUEUE);
        let mut subscribers = self
            .subscribers
            .lock()
            .expect("core event subscribers lock poisoned");
        subscribers.push(tx);
        self.subscriber_count
            .store(subscribers.len(), Ordering::Relaxed);
        rx
    }

    pub(super) fn send(&self, event: CoreEvent) {
        let mut subscribers = self
            .subscribers
            .lock()
            .expect("core event subscribers lock poisoned");
        subscribers.retain(|subscriber| match subscriber.try_send(event.clone()) {
            Ok(()) => true,
            // Unlike log entries, core events are not droppable
            // data: silently skipping one (a session open/close,
            // a traffic record) would leave the subscriber's
            // view permanently inconsistent with no signal.
            // Evict the laggard instead — its receiver drains
            // what was queued and then sees the channel close,
            // which is the fail-visible signal to resync from a
            // snapshot and resubscribe. Other subscribers are
            // unaffected and keep receiving every event.
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.evicted.fetch_add(1, Ordering::Relaxed);
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        });
        self.subscriber_count
            .store(subscribers.len(), Ordering::Relaxed);
    }

    /// Subscribers evicted so far for falling behind.
    pub(super) fn evicted(&self) -> u64 {
        self.evicted.load(Ordering::Relaxed)
    }

    /// Deliver an event only when at least one subscriber is attached, building
    /// it lazily. On the per-chunk traffic hot path this avoids cloning the
    /// user id and locking the subscribers mutex when no one is listening.
    pub(super) fn has_subscribers(&self) -> bool {
        self.subscriber_count.load(Ordering::Relaxed) > 0
    }

    pub(super) fn dispatch(&self, make: impl FnOnce() -> CoreEvent) {
        if self.subscriber_count.load(Ordering::Relaxed) == 0 {
            return;
        }
        self.send(make());
    }
}

impl std::fmt::Debug for CoreEventBus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let subscribers = self
            .subscribers
            .lock()
            .expect("core event subscribers lock poisoned")
            .len();
        formatter
            .debug_struct("CoreEventBus")
            .field("subscribers", &subscribers)
            .field("evicted", &self.evicted.load(Ordering::Relaxed))
            .finish()
    }
}
