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
const MAX_CORE_EVENT_SUBSCRIBERS: usize = 256;

/// Event-kind filter bits for `subscribe_filtered`. A subscriber
/// that only cares about session lifecycle must not be evicted by
/// the per-chunk `TrafficRecorded` stream filling its queue.
pub const EVENT_FILTER_USERS: u8 = 1;
pub const EVENT_FILTER_SESSIONS: u8 = 2;
pub const EVENT_FILTER_TRAFFIC: u8 = 4;
pub const EVENT_FILTER_ALL: u8 = EVENT_FILTER_USERS | EVENT_FILTER_SESSIONS | EVENT_FILTER_TRAFFIC;

fn event_filter_bit(event: &CoreEvent) -> u8 {
    match event {
        CoreEvent::UsersReplaced { .. } => EVENT_FILTER_USERS,
        CoreEvent::SessionOpened { .. }
        | CoreEvent::SessionClosed { .. }
        | CoreEvent::SessionCancelled { .. } => EVENT_FILTER_SESSIONS,
        CoreEvent::TrafficRecorded { .. } => EVENT_FILTER_TRAFFIC,
    }
}

#[derive(Default)]
pub(super) struct CoreEventBus {
    subscribers: Mutex<Vec<(mpsc::Sender<CoreEvent>, u8)>>,
    /// Cached subscriber count so hot-path callers can skip event construction
    /// (and the subscribers lock) entirely when nobody is listening.
    subscriber_count: AtomicUsize,
    /// Cached count of subscribers wanting traffic events, so the
    /// per-chunk path can skip construction when only session
    /// subscribers are attached.
    traffic_subscriber_count: AtomicUsize,
    /// Subscribers evicted for falling a full queue behind.
    evicted: AtomicU64,
}

impl CoreEventBus {
    pub(super) fn subscribe(&self) -> mpsc::Receiver<CoreEvent> {
        self.subscribe_filtered(EVENT_FILTER_ALL)
    }

    pub(super) fn subscribe_filtered(&self, filter: u8) -> mpsc::Receiver<CoreEvent> {
        let (tx, rx) = mpsc::channel(CORE_EVENT_QUEUE);
        let filter = filter & EVENT_FILTER_ALL;
        if filter == 0 {
            // Nothing can ever match: return a closed receiver
            // instead of a counted, never-fed subscriber.
            drop(tx);
            return rx;
        }
        let mut subscribers = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        subscribers.retain(|(subscriber, _)| !subscriber.is_closed());
        if subscribers.len() >= MAX_CORE_EVENT_SUBSCRIBERS {
            // Fail visible (closed receiver) rather than growing
            // the subscriber table without bound.
            drop(tx);
            self.refresh_counts(&subscribers);
            return rx;
        }
        subscribers.push((tx, filter));
        self.refresh_counts(&subscribers);
        rx
    }

    fn refresh_counts(&self, subscribers: &[(mpsc::Sender<CoreEvent>, u8)]) {
        self.subscriber_count
            .store(subscribers.len(), Ordering::Relaxed);
        self.traffic_subscriber_count.store(
            subscribers
                .iter()
                .filter(|(_, filter)| filter & EVENT_FILTER_TRAFFIC != 0)
                .count(),
            Ordering::Relaxed,
        );
    }

    pub(super) fn send(&self, event: CoreEvent) {
        let mut subscribers = self.subscribers.lock().unwrap_or_else(|e| e.into_inner());
        let bit = event_filter_bit(&event);
        subscribers.retain(|(subscriber, filter)| {
            if subscriber.is_closed() {
                return false;
            }
            if filter & bit == 0 {
                return true;
            }
            match subscriber.try_send(event.clone()) {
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
            }
        });
        self.refresh_counts(&subscribers);
    }

    /// Subscribers evicted so far for falling behind.
    pub(super) fn evicted(&self) -> u64 {
        self.evicted.load(Ordering::Relaxed)
    }

    pub(super) fn dispatch(&self, make: impl FnOnce() -> CoreEvent) {
        if self.subscriber_count.load(Ordering::Relaxed) == 0 {
            return;
        }
        self.send(make());
    }

    /// Whether any subscriber wants per-chunk traffic events.
    pub(super) fn has_traffic_subscribers(&self) -> bool {
        self.traffic_subscriber_count.load(Ordering::Relaxed) > 0
    }
}

impl std::fmt::Debug for CoreEventBus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let subscribers = self
            .subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        formatter
            .debug_struct("CoreEventBus")
            .field("subscribers", &subscribers)
            .field("evicted", &self.evicted.load(Ordering::Relaxed))
            .finish()
    }
}
