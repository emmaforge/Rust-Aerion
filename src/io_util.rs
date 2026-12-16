use std::io::{self, IoSlice};
use tokio::io::{AsyncWrite, AsyncWriteExt};

pub(crate) const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

// Callers retain their writer lock for the whole frame and decide when to flush.
// Handles partial writes and writers whose default write_vectored is scalar.
pub(crate) async fn write_all_vectored<W: AsyncWrite + Unpin>(
    writer: &mut W,
    buffers: &mut [IoSlice<'_>],
) -> io::Result<()> {
    let mut remaining = buffers;
    while !remaining.is_empty() {
        // Empty payload/padding must not turn a valid empty frame into WriteZero.
        IoSlice::advance_slices(&mut remaining, 0);
        if remaining.is_empty() {
            break;
        }
        let written = writer.write_vectored(remaining).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        IoSlice::advance_slices(&mut remaining, written);
    }
    Ok(())
}

pub(crate) async fn write_frame_parts<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &[u8],
    payload: &[u8],
) -> io::Result<()> {
    write_parts(writer, &[header, payload]).await
}

/// Write several parts as one frame: vectored when the writer
/// supports it (zero copy), otherwise coalesced into a single
/// buffer so record/mux writers do not encode each part as a
/// separate record.
pub(crate) async fn write_parts<W: AsyncWrite + Unpin>(
    writer: &mut W,
    parts: &[&[u8]],
) -> io::Result<()> {
    if writer.is_write_vectored() {
        let mut slices: Vec<IoSlice<'_>> = parts.iter().map(|part| IoSlice::new(part)).collect();
        write_all_vectored(writer, &mut slices).await
    } else {
        let total: usize = parts.iter().map(|part| part.len()).sum();
        let mut frame = Vec::with_capacity(total);
        for part in parts {
            frame.extend_from_slice(part);
        }
        writer.write_all(&frame).await
    }
}

#[cfg(test)]
mod tests;
