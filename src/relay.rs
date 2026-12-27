use crate::core::CoreSession;
use anyhow::{Context, Result};
use std::sync::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Relay buffers start small and grow only when a direction actually
/// fills them: most connections are idle or trickling, so a fixed
/// large buffer per direction wastes memory at scale. Bulk transfers
/// grow (8 -> 16 -> 32 -> 64 -> 128 KiB) only after repeated full
/// reads. The 128 KiB ceiling quarters the per-chunk cost
/// (read + accounting + write + flush) versus the old 32 KiB cap,
/// which plain (unframed, unencrypted) VLESS exposes directly:
/// at ~5.9 Gbps a 32 KiB chunk means ~22k chunks/s per relay leg.
/// Returned buffers are pooled to avoid alloc/free churn
/// fragmenting the allocator arenas; the pool cap shrinks with the
/// larger ceiling so retained pool memory stays <= 2 MiB.
const RELAY_BUFFER_INITIAL: usize = 8 * 1024;
const RELAY_BUFFER_MAX: usize = 128 * 1024;
const RELAY_BUFFER_POOL_CAP: usize = 16;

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

    /// Take the allocation out as a Vec of `len` bytes (for
    /// read-into-owned APIs); the buffer does not return to the
    /// pool in this case.
    pub(crate) fn into_vec(self, len: usize) -> Vec<u8> {
        let mut buffer = std::mem::ManuallyDrop::new(self);
        let mut vec = std::mem::take(&mut buffer.0);
        vec.truncate(len);
        vec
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

/// Pooled 64 KiB-class UDP receive scratch. A UDP session that
/// parks in `recv_from` necessarily holds one buffer, but it
/// should not *own* a fresh zero-filled allocation for its whole
/// life, and thousands of sessions ending together should not
/// dump thousands of 64 KiB blocks into the allocator arenas at
/// once (fragmentation / RSS retention, the jemalloc/mimalloc
/// arena problem in miniature). Buffers are borrowed from a
/// capped pool and returned on drop; the pool retains at most
/// `UDP_BUFFER_POOL_CAP` blocks (2 MiB) however many sessions
/// churn through it.
const UDP_BUFFER_POOL_CAP: usize = 32;
const UDP_BUFFER_MAX_CAPACITY: usize = 128 * 1024;

static UDP_BUFFER_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

pub(crate) struct UdpBuffer(Vec<u8>);

impl UdpBuffer {
    pub(crate) fn acquire(size: usize) -> Self {
        let pooled = UDP_BUFFER_POOL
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
}

impl std::ops::Deref for UdpBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::DerefMut for UdpBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for UdpBuffer {
    fn drop(&mut self) {
        let buffer = std::mem::take(&mut self.0);
        if buffer.capacity() > UDP_BUFFER_MAX_CAPACITY {
            return;
        }
        let mut pool = UDP_BUFFER_POOL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pool.len() < UDP_BUFFER_POOL_CAP {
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
    let uplink = pump(
        &mut left_reader,
        &mut right_writer,
        &uplink_session,
        true,
        label,
        half_close,
    );
    let downlink = pump(
        &mut right_reader,
        &mut left_writer,
        &session,
        false,
        label,
        half_close,
    );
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

/// One relay direction. After a completely full chunk the flush is
/// deferred and raced against the next read (biased to the read):
/// in bulk flow the next read is already ready, so the flush poll
/// is skipped entirely; the moment the read would block, the flush
/// runs, so an exact-full interactive request can never sit in a
/// buffered writer. Partial chunks flush immediately, as does any
/// chunk for a rate-limited session (deferred bytes must not wait
/// behind the next chunk's token wait). Cancelling a pending flush
/// when a read wins is safe for AsyncWrite implementations: their
/// buffered state stays consistent and the next flush resumes it.
async fn pump<R, W>(
    reader: &mut R,
    writer: &mut W,
    session: &CoreSession,
    upload: bool,
    label: &str,
    half_close: bool,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let direction = if upload { "uplink" } else { "downlink" };
    let mut buffer = RelayBuffer::acquire();
    let mut pending_flush = false;
    loop {
        let read = if pending_flush {
            tokio::select! {
                biased;
                read = reader.read(&mut buffer.0) => {
                    read.with_context(|| format!("read {label} {direction}"))?
                }
                flushed = writer.flush() => {
                    flushed.with_context(|| format!("flush {label} {direction}"))?;
                    pending_flush = false;
                    continue;
                }
            }
        } else {
            reader
                .read(&mut buffer.0)
                .await
                .with_context(|| format!("read {label} {direction}"))?
        };
        if read == 0 {
            if pending_flush {
                writer
                    .flush()
                    .await
                    .with_context(|| format!("flush {label} {direction}"))?;
            }
            if half_close {
                writer.shutdown().await?;
            }
            return Ok(());
        }
        if upload {
            session.record_upload(read).await?;
        } else {
            session.record_download(read).await?;
        }
        write_counted(writer, &buffer.0[..read], session, upload)
            .await
            .with_context(|| format!("write {label} {direction}"))?;
        // Flush-failure billing semantics (accepted, exact):
        // once `write_counted` succeeds the chunk is billed in
        // full, even if the following flush fails or is still
        // pending when the sibling direction ends. The bytes
        // were handed to the writer; a buffered writer may have
        // delivered some or all of them before erroring, and
        // that split is not measurable from here. Refunding on
        // flush failure would let delivered bytes go unbilled,
        // so the bounded over-bill is at most the one chunk
        // sitting in the writer's buffer at failure time.
        pending_flush = read == buffer.0.len() && !session.rate_limited(upload);
        if !pending_flush {
            writer
                .flush()
                .await
                .with_context(|| format!("flush {label} {direction}"))?;
        }
        buffer.grow_if_full(read);
    }
}

/// Write all bytes, refunding the unwritten remainder on failure
/// so billing counts delivered payload exactly. The chunk was
/// recorded before writing (limiter/quota gate); a failed or
/// partial write must not bill bytes the peer never received.
/// Cancellation-safe: if the future is dropped mid-write (sibling
/// direction finished, session cancelled), the guard refunds
/// exactly the bytes not yet handed to the writer.
pub(crate) async fn write_counted<W>(
    writer: &mut W,
    buffer: &[u8],
    session: &CoreSession,
    upload: bool,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    struct RefundGuard<'a> {
        session: &'a CoreSession,
        upload: bool,
        remaining: usize,
    }
    impl Drop for RefundGuard<'_> {
        fn drop(&mut self) {
            if self.remaining > 0 {
                refund(self.session, self.upload, self.remaining);
            }
        }
    }
    let mut guard = RefundGuard {
        session,
        upload,
        remaining: buffer.len(),
    };
    let mut written = 0;
    while written < buffer.len() {
        match writer.write(&buffer[written..]).await {
            Ok(0) => anyhow::bail!("write returned zero"),
            Ok(n) => {
                written += n;
                guard.remaining = buffer.len() - written;
            }
            Err(error) => return Err(error.into()),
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
