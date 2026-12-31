use super::*;
use tracing_subscriber::prelude::*;

#[tokio::test]
async fn bridges_tracing_events_to_receiver() {
    let bridge = LogBridge::new();
    let mut rx = bridge.subscribe();
    let subscriber = tracing_subscriber::registry().with(bridge.layer());
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(user = "u1", bytes = 42_u64, "connected");
    });

    let entry = rx.recv().await.expect("log bridge event");
    assert_eq!(entry.level, "INFO");
    assert_eq!(entry.message, "connected");
    assert_eq!(entry.fields.get("user").map(String::as_str), Some("u1"));
    assert_eq!(entry.fields.get("bytes").map(String::as_str), Some("42"));
}

#[tokio::test]
async fn full_subscriber_queue_drops_and_counts() {
    let bridge = LogBridge::new();
    let _rx = bridge.subscribe();
    let subscriber = tracing_subscriber::registry().with(bridge.layer());
    tracing::subscriber::with_default(subscriber, || {
        for _ in 0..(LOG_BRIDGE_QUEUE + 5) {
            tracing::info!("flood");
        }
    });
    assert_eq!(bridge.dropped(), 5);
}

#[tokio::test]
async fn closed_subscriber_is_pruned() {
    let bridge = LogBridge::new();
    let rx = bridge.subscribe();
    drop(rx);
    let subscriber = tracing_subscriber::registry().with(bridge.layer());
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!("nobody listening");
    });
    assert!(!bridge.has_subscribers());
    assert_eq!(bridge.dropped(), 0);
}

#[tokio::test]
async fn subscriber_count_and_entry_size_are_capped() {
    let bridge = LogBridge::new();
    let mut receivers = Vec::new();
    for _ in 0..(MAX_LOG_SUBSCRIBERS + 4) {
        receivers.push(bridge.subscribe());
    }
    // Over-cap subscribers get an already-closed receiver.
    assert!(receivers[MAX_LOG_SUBSCRIBERS].recv().await.is_none());

    let subscriber = tracing_subscriber::registry().with(bridge.layer());
    let big = "x".repeat(MAX_LOG_MESSAGE_BYTES * 2);
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(payload = %big, "big event");
    });
    let entry = receivers[0].recv().await.expect("log bridge event");
    assert!(entry.fields["payload"].len() <= MAX_LOG_MESSAGE_BYTES + 16);
    assert!(entry.fields["payload"].ends_with("<truncated>"));
}
