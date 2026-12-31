use super::*;

#[tokio::test]
async fn stop_token_notifies_waiters() {
    let token = ListenerStopToken::new();
    let waiter = token.clone();
    let task = tokio::spawn(async move {
        waiter.stopped().await;
        waiter.is_stopped()
    });
    token.stop();
    assert!(task.await.expect("join stop waiter"));
}

#[test]
fn transient_accept_errors_are_not_cancellation() {
    // EINTR / ECONNABORTED used to be classified as shutdown and
    // stopped whole listeners; they must be retried instead.
    for kind in [
        std::io::ErrorKind::Interrupted,
        std::io::ErrorKind::ConnectionAborted,
        std::io::ErrorKind::WouldBlock,
    ] {
        let error = std::io::Error::from(kind);
        assert!(is_transient_accept_error(&error), "{kind:?}");
        assert!(!is_accept_cancelled(&error), "{kind:?}");
    }
    #[cfg(unix)]
    for errno in [23, 24, 105, 12] {
        let error = std::io::Error::from_raw_os_error(errno);
        assert!(is_transient_accept_error(&error), "errno {errno}");
        assert!(!is_accept_cancelled(&error), "errno {errno}");
    }
    let fatal = std::io::Error::from(std::io::ErrorKind::InvalidInput);
    assert!(!is_transient_accept_error(&fatal));
    assert!(!is_accept_cancelled(&fatal));
}

#[test]
fn local_client_admission_caps_concurrency() {
    let admission = LocalClientAdmission::new();
    let mut permits = Vec::new();
    for _ in 0..LocalClientAdmission::MAX_CONCURRENT {
        permits.push(admission.try_admit().expect("permit below cap"));
    }
    assert!(admission.try_admit().is_none());
    permits.pop();
    assert!(admission.try_admit().is_some());
}
