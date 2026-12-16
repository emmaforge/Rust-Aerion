use crate::core::CoreSession;
use anyhow::{Context, Result};
use std::sync::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Relay buffers start small and grow only when a direction actually
/// fills them: most connections are idle or trickling, so a fixed
/// 32 KiB per direction (64 KiB/connection) wastes memory at scale.
/// Bulk transfers grow to the full size after the first full read,
/// keeping throughput unchanged. Returned buffers are pooled (capped)
/// to avoid alloc/free churn fragmenting the allocator arenas.
const RELAY_BUFFER_INITIAL: usize = 8 * 1024;
const RELAY_BUFFER_MAX: usize = 32 * 1024;
const RELAY_BUFFER_POOL_CAP: usize = 64;

static RELAY_BUFFER_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

pub(crate) struct RelayBuffer(Vec<u8>);

impl RelayBuffer {
    fn acquire() -> Self {
        Self::acquire_sized(RELAY_BUFFER_INITIAL)
    }

    /// Pooled fixed-size buffer for protocol pumps whose chunk size
    /// is part of their framing behaviour (VMess/Vision): same
    /// alloc/free churn saving as the relay, without the adaptive
    /// resize changing frame sizes.
    pub(crate) fn acquire_sized(size: usize) -> Self {
        let pooled = RELAY_BUFFER_POOL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop();
        match pooled {
            Some(mut buffer) => {
                buffer.resize(size, 0);
                Self(buffer)
            }
            None => Self(vec![0u8; size]),
        }
    }

    /// Grow after a completely full read; no-op at max size.
    fn grow_if_full(&mut self, read: usize) {
        if read == self.0.len() && self.0.len() < RELAY_BUFFER_MAX {
            let next = (self.0.len() * 2).min(RELAY_BUFFER_MAX);
            self.0.resize(next, 0);
        }
    }
}

impl std::ops::Deref for RelayBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::DerefMut for RelayBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for RelayBuffer {
    fn drop(&mut self) {
        let buffer = std::mem::take(&mut self.0);
        if buffer.capacity() > RELAY_BUFFER_MAX {
            return;
        }
        let mut pool = RELAY_BUFFER_POOL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pool.len() < RELAY_BUFFER_POOL_CAP {
            pool.push(buffer);
        }
    }
}

pub async fn relay_bidirectional_counted<A, B>(
    left: &mut A,
    right: &mut B,
    session: CoreSession,
    label: &str,
) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (left_reader, left_writer) = tokio::io::split(left);
    let (right_reader, right_writer) = tokio::io::split(right);
    relay_split_counted(
        left_reader,
        left_writer,
        right_reader,
        right_writer,
        session,
        label,
    )
    .await
}

pub async fn relay_split_counted<LR, LW, RR, RW>(
    left_reader: LR,
    left_writer: LW,
    right_reader: RR,
    right_writer: RW,
    session: CoreSession,
    label: &str,
) -> Result<()>
where
    LR: AsyncRead + Unpin,
    LW: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    RW: AsyncWrite + Unpin,
{
    relay_split_with_close_mode(
        left_reader,
        left_writer,
        right_reader,
        right_writer,
        session,
        label,
        false,
    )
    .await
}

// Sudoku's record and mux transports expose directional FIN. Drain the other
// direction after FIN, while retaining cancellation, limits and accounting.
pub(crate) async fn relay_bidirectional_half_closed_counted<A, B>(
    left: &mut A,
    right: &mut B,
    session: CoreSession,
    label: &str,
) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (left_reader, left_writer) = tokio::io::split(left);
    let (right_reader, right_writer) = tokio::io::split(right);
    relay_split_with_close_mode(
        left_reader,
        left_writer,
        right_reader,
        right_writer,
        session,
        label,
        true,
    )
    .await
}

async fn relay_split_with_close_mode<LR, LW, RR, RW>(
    mut left_reader: LR,
    mut left_writer: LW,
    mut right_reader: RR,
    mut right_writer: RW,
    session: CoreSession,
    label: &str,
    half_close: bool,
) -> Result<()>
where
    LR: AsyncRead + Unpin,
    LW: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    RW: AsyncWrite + Unpin,
{
    let uplink_session = session.clone();
    let uplink = async {
        let mut buffer = RelayBuffer::acquire();
        loop {
            let read = left_reader
                .read(&mut buffer.0)
                .await
                .with_context(|| format!("read {label} uplink"))?;
            if read == 0 {
                if half_close {
                    right_writer.shutdown().await?;
                }
                return Ok::<(), anyhow::Error>(());
            }
            uplink_session.record_upload(read).await?;
            write_counted(&mut right_writer, &buffer.0[..read], &uplink_session, true)
                .await
                .with_context(|| format!("write {label} uplink"))?;
            right_writer
                .flush()
                .await
                .with_context(|| format!("flush {label} uplink"))?;
            buffer.grow_if_full(read);
        }
    };
    let downlink = async {
        let mut buffer = RelayBuffer::acquire();
        loop {
            let read = right_reader
                .read(&mut buffer.0)
                .await
                .with_context(|| format!("read {label} downlink"))?;
            if read == 0 {
                if half_close {
                    left_writer.shutdown().await?;
                }
                return Ok::<(), anyhow::Error>(());
            }
            session.record_download(read).await?;
            write_counted(&mut left_writer, &buffer.0[..read], &session, false)
                .await
                .with_context(|| format!("write {label} downlink"))?;
            left_writer
                .flush()
                .await
                .with_context(|| format!("flush {label} downlink"))?;
            buffer.grow_if_full(read);
        }
    };
    let forwarding = async {
        if half_close {
            tokio::try_join!(uplink, downlink).map(|_| ())
        } else {
            tokio::select! {
                result = uplink => result,
                result = downlink => result,
            }
        }
    };
    let result = tokio::select! {
        _ = session.cancelled() => Err(anyhow::anyhow!("core session cancelled")),
        result = forwarding => result,
    };
    let reset = result
        .as_ref()
        .is_err_and(crate::socket_protect::is_connection_reset_error);
    if !reset {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let _ = tokio::join!(right_writer.shutdown(), left_writer.shutdown());
        })
        .await;
    }
    result
}

/// Write all bytes, refunding the unwritten remainder on failure
/// so billing counts delivered payload exactly. The chunk was
/// recorded before writing (limiter/quota gate); a failed or
/// partial write must not bill bytes the peer never received.
async fn write_counted<W>(
    writer: &mut W,
    buffer: &[u8],
    session: &CoreSession,
    upload: bool,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut written = 0;
    while written < buffer.len() {
        match writer.write(&buffer[written..]).await {
            Ok(0) => {
                refund(session, upload, buffer.len() - written);
                anyhow::bail!("write returned zero");
            }
            Ok(n) => written += n,
            Err(error) => {
                refund(session, upload, buffer.len() - written);
                return Err(error.into());
            }
        }
    }
    Ok(())
}

fn refund(session: &CoreSession, upload: bool, bytes: usize) {
    if upload {
        session.unrecord_upload(bytes);
    } else {
        session.unrecord_download(bytes);
    }
}

#[cfg(test)]
mod tests;
