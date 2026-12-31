use crate::task_abort::TaskAbort;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[derive(Clone, Debug, Default)]
pub struct ListenerStopToken {
    abort: Arc<TaskAbort>,
}

impl ListenerStopToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stop(&self) {
        self.abort.trigger();
    }

    pub fn is_stopped(&self) -> bool {
        self.abort.is_triggered()
    }

    pub async fn stopped(&self) {
        self.abort.cancelled().await;
    }
}

#[derive(Debug)]
pub enum AcceptError {
    Cancelled,
    Io(std::io::Error),
}

impl From<std::io::Error> for AcceptError {
    fn from(error: std::io::Error) -> Self {
        if is_accept_cancelled(&error) {
            Self::Cancelled
        } else {
            Self::Io(error)
        }
    }
}

/// Returns `AcceptError::Cancelled` only for genuine shutdown
/// cancellation of the accept operation.
///
/// `Interrupted` (EINTR) and `ConnectionAborted` (ECONNABORTED,
/// whose message contains "aborted") are transient per-connection
/// accept failures, not shutdown: classifying them as cancelled
/// used to stop whole listeners on a single aborted handshake.
/// They are retried inside [`accept_tcp`] and never surface here.
pub fn is_accept_cancelled(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        std::io::ErrorKind::Interrupted | std::io::ErrorKind::ConnectionAborted
    ) {
        return false;
    }
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(995) | Some(10004)) {
        return true;
    }
    // Exact cancellation messages only: a substring match
    // misclassifies unrelated OS errors mentioning "cancel".
    let message = error.to_string().trim().to_ascii_lowercase();
    matches!(
        message.as_str(),
        "operation canceled"
            | "operation cancelled"
            | "the operation was canceled"
            | "the operation was cancelled"
            | "cancelled"
            | "canceled"
    )
}

/// Accept failures that must not kill a listener: the pending
/// connection died before accept (ECONNABORTED), a signal
/// interrupted the call (EINTR), or the process is momentarily
/// out of file descriptors / buffers (EMFILE/ENFILE/ENOBUFS/
/// ENOMEM). The fd/buffer cases clear as existing connections
/// close, so backing off and retrying is strictly better than
/// stopping the inbound until restart.
/// Crate-visible so the one listener that cannot go through
/// [`accept_tcp`] (the shadowsocks crate's `ProxyListener`,
/// whose accept yields a decrypted stream, not a `TcpStream`)
/// applies the identical transient classification instead of
/// dying on the first aborted handshake.
pub(crate) fn is_transient_accept_error(error: &std::io::Error) -> bool {
    if matches!(
        error.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::WouldBlock
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(
        error.raw_os_error(),
        Some(23) | Some(24) | Some(105) | Some(12)
    ) {
        // ENFILE, EMFILE, ENOBUFS, ENOMEM
        return true;
    }
    #[cfg(windows)]
    if matches!(error.raw_os_error(), Some(10024) | Some(10055)) {
        // WSAEMFILE, WSAENOBUFS
        return true;
    }
    false
}

pub async fn accept_tcp(listener: &TcpListener) -> std::io::Result<(TcpStream, SocketAddr)> {
    let mut backoff = Duration::from_millis(5);
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                crate::socket_protect::configure_tcp_socket(&stream);
                return Ok((stream, peer));
            }
            Err(error) if is_transient_accept_error(&error) => {
                tracing::debug!("transient accept error, retrying: {error}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(1));
            }
            Err(error) => return Err(error),
        }
    }
}

pub async fn accept_client(listener: &TcpListener) -> Result<(TcpStream, SocketAddr), AcceptError> {
    accept_tcp(listener).await.map_err(AcceptError::from)
}

/// Concurrency cap for local client listeners (SOCKS/HTTP
/// front-ends of outbound clients). These serve the operator's
/// own applications and have no authentication, so they are not
/// put through server admission control; but an unbounded spawn
/// per accepted connection still lets a slow-greeting flood pin
/// tasks and file descriptors. Excess connections are dropped
/// at accept time instead of queueing.
#[derive(Clone)]
pub struct LocalClientAdmission {
    semaphore: Arc<Semaphore>,
}

impl LocalClientAdmission {
    pub const MAX_CONCURRENT: usize = 1024;

    pub fn new() -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(Self::MAX_CONCURRENT)),
        }
    }

    pub fn try_admit(&self) -> Option<OwnedSemaphorePermit> {
        self.semaphore.clone().try_acquire_owned().ok()
    }
}

impl Default for LocalClientAdmission {
    fn default() -> Self {
        Self::new()
    }
}

/// Local client listeners are unauthenticated by design; binding
/// one beyond loopback turns it into an open proxy for the LAN.
/// That is sometimes intended (sharing to other devices), so it
/// warns loudly instead of refusing.
pub fn warn_if_non_loopback_client_listener(name: &str, addr: SocketAddr) {
    if !addr.ip().is_loopback() {
        tracing::warn!(
            "{name} client listener on {addr} is unauthenticated and reachable beyond loopback; \
             anyone who can reach it can proxy through this client"
        );
    }
}

#[cfg(test)]
mod tests;
