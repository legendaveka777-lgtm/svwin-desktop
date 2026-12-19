//! `streamSettings.finalmask` TCP masks (Xray FinalMask).
//!
//! Xray wraps the raw socket with these masks below TLS/REALITY: the mask
//! dialog runs before the TLS ClientHello and its answer arrives before the
//! TLS ServerHello, so the exchange stays outside the encrypted session.
//! `header-custom` is a scripted dialog ([`HeaderCustomMask`]): the client
//! writes `clients[0]`, reads `servers[0]`, writes `clients[1]`, ... and then
//! reads the remaining server sequences. Items are fixed bytes, random bytes
//! (matched by length only) or a variable captured earlier in the dialog.
//!
//! Only the client side is implemented: SvWin is the VLESS client. A mask
//! SvWin cannot speak fails with a typed [`MaskError`] instead of stalling.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::time::Duration;

use svwin_proto::config::{FinalMask, HeaderCustomMask, MaskItemKind, MaskSequence, TcpMask};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// How long the peer may take to answer one mask sequence.
///
/// A server that speaks the mask answers immediately after our header; one
/// that does not stays silent or closes. Bounding the read turns that into a
/// clear error instead of a connect that waits for the whole deadline. The
/// caller may pass a shorter budget (tests do).
pub const DEFAULT_MASK_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a `header-custom` dialog could not be completed.
#[derive(Debug, thiserror::Error)]
pub enum MaskError {
    /// Socket failure while writing or reading the header.
    #[error("finalmask I/O error: {0}")]
    Io(#[from] io::Error),
    /// A `reuse`/`capture` variable was referenced before it was set.
    #[error("finalmask header reuses unknown variable {0:?}")]
    UnknownVariable(String),
    /// The peer did not send the expected header in time.
    #[error(
        "finalmask header timed out after {after:?}: the server sent no answer of {expected} bytes"
    )]
    Timeout { expected: usize, after: Duration },
    /// The peer sent bytes that do not match the configured header.
    #[error("finalmask header mismatch: expected {expected}, got {got}")]
    Mismatch { expected: String, got: String },
    /// The OS random source failed, or a `rand` item exceeds the mask limit.
    #[error("finalmask random item failed: {0}")]
    Random(String),
}

/// Runs every configured TCP mask on a freshly dialed stream.
///
/// `header-custom` layers run their dialog from the innermost to the
/// outermost: Xray nests them (the first entry is the outermost), so the
/// innermost dialog is what the server sees first. With eager dialogs the
/// same byte order is obtained by walking the list in reverse. `fragment`
/// only shapes the DPI view of the stream, so it has no wire format and is
/// skipped.
pub async fn apply_client_mask<S>(
    stream: &mut S,
    mask: &FinalMask,
    read_timeout: Duration,
) -> Result<(), MaskError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    for layer in mask.tcp.iter().rev() {
        match layer {
            TcpMask::HeaderCustom(custom) => {
                client_dialog(stream, custom, read_timeout).await?;
            }
            TcpMask::Fragment => {}
        }
    }
    Ok(())
}

/// Client half of Xray's `header-custom` dialog over `stream`.
///
/// Mirrors `tcpCustomClientConn.Write` of Xray: per client sequence, write it
/// and then read one server sequence; afterwards read the remaining server
/// sequences. Variables captured by an item are visible to the items after it
/// in the same dialog.
pub async fn client_dialog<S>(
    stream: &mut S,
    mask: &HeaderCustomMask,
    read_timeout: Duration,
) -> Result<(), MaskError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut vars: HashMap<String, Vec<u8>> = HashMap::new();
    let mut server = 0usize;
    for sequence in &mask.clients {
        write_sequence(stream, sequence, &mut vars).await?;
        if let Some(expected) = mask.servers.get(server) {
            read_sequence(stream, expected, &mut vars, read_timeout).await?;
            server += 1;
        }
    }
    while let Some(expected) = mask.servers.get(server) {
        read_sequence(stream, expected, &mut vars, read_timeout).await?;
        server += 1;
    }
    Ok(())
}

/// Writes one sequence, merging consecutive items into single writes like
/// Xray: an item with a non-zero delay range flushes what came before it,
/// sleeps a random delay and starts a new write.
async fn write_sequence<S>(
    stream: &mut S,
    sequence: &MaskSequence,
    vars: &mut HashMap<String, Vec<u8>>,
) -> Result<(), MaskError>
where
    S: AsyncWrite + Unpin,
{
    let mut merged: Vec<u8> = Vec::new();
    for item in &sequence.items {
        let (min, max) = item.delay_ms;
        if max > 0 {
            if !merged.is_empty() {
                stream.write_all(&merged).await?;
                merged.clear();
            }
            tokio::time::sleep(Duration::from_millis(random_between(min, max))).await;
        }
        let value = evaluate(&item.kind, vars)?;
        merged.extend_from_slice(&value);
        if let Some(save) = &item.save {
            let saved = value.to_vec();
            vars.insert(save.clone(), saved);
        }
    }
    if !merged.is_empty() {
        stream.write_all(&merged).await?;
    }
    Ok(())
}

/// Reads and verifies one sequence. Random items are matched by length only,
/// fixed bytes byte-for-byte and `reuse` items against the captured value.
async fn read_sequence<S>(
    stream: &mut S,
    sequence: &MaskSequence,
    vars: &mut HashMap<String, Vec<u8>>,
    read_timeout: Duration,
) -> Result<(), MaskError>
where
    S: AsyncRead + Unpin,
{
    // One buffer for the whole sequence: items are checked in place, only a
    // captured value is copied out.
    let mut buf = Vec::new();
    for item in &sequence.items {
        let length = measure(&item.kind, vars)?;
        buf.clear();
        buf.resize(length, 0);
        match tokio::time::timeout(read_timeout, stream.read_exact(&mut buf)).await {
            Ok(result) => {
                result?;
            }
            Err(_) => {
                return Err(MaskError::Timeout {
                    expected: length,
                    after: read_timeout,
                });
            }
        }
        match &item.kind {
            MaskItemKind::Random { .. } => {}
            MaskItemKind::Bytes(expected) => {
                if buf != *expected {
                    return Err(MaskError::Mismatch {
                        expected: preview(expected),
                        got: preview(&buf),
                    });
                }
            }
            MaskItemKind::Reuse(name) => {
                let expected = vars
                    .get(name)
                    .ok_or_else(|| MaskError::UnknownVariable(name.clone()))?;
                if buf != *expected {
                    return Err(MaskError::Mismatch {
                        expected: preview(expected),
                        got: preview(&buf),
                    });
                }
            }
        }
        if let Some(save) = &item.save {
            vars.insert(save.clone(), buf.clone());
        }
    }
    Ok(())
}

/// Bytes an item occupies on the wire: fixed length for `packet`/`rand`, the
/// captured length for `reuse`.
fn measure(kind: &MaskItemKind, vars: &HashMap<String, Vec<u8>>) -> Result<usize, MaskError> {
    match kind {
        MaskItemKind::Bytes(bytes) => Ok(bytes.len()),
        // `rand` is a config-driven `u32` on the read path too: this length is
        // the size of the buffer `read_sequence` allocates, so the same
        // MAX_RANDOM_LEN bound as the write path must apply, or one number
        // allocates up to 4 GiB.
        MaskItemKind::Random { len, .. } => {
            if *len > MAX_RANDOM_LEN {
                return Err(MaskError::Random(format!(
                    "rand length {len} exceeds the {MAX_RANDOM_LEN}-byte limit"
                )));
            }
            Ok(*len as usize)
        }
        MaskItemKind::Reuse(name) => vars
            .get(name)
            .map(Vec::len)
            .ok_or_else(|| MaskError::UnknownVariable(name.clone())),
    }
}

/// Value an item contributes when written: fixed and captured bytes are
/// borrowed from the config or the variable table, only random bytes are
/// generated.
fn evaluate<'a>(
    kind: &'a MaskItemKind,
    vars: &'a HashMap<String, Vec<u8>>,
) -> Result<Cow<'a, [u8]>, MaskError> {
    match kind {
        MaskItemKind::Bytes(bytes) => Ok(Cow::Borrowed(bytes)),
        MaskItemKind::Random { len, min, max } => Ok(Cow::Owned(random_bytes(*len, *min, *max)?)),
        MaskItemKind::Reuse(name) => vars
            .get(name)
            .map(|value| Cow::Borrowed(value.as_slice()))
            .ok_or_else(|| MaskError::UnknownVariable(name.clone())),
    }
}

/// Largest random header field accepted from a config.
///
/// `rand` is a `u32` in the config, so without a bound one number would
/// allocate up to 4 GiB. Xray's masks use tens of bytes; 64 KiB is the same
/// budget as one HTTP head and leaves four orders of magnitude of headroom.
const MAX_RANDOM_LEN: u32 = 64 * 1024;

fn random_bytes(len: u32, min: u8, max: u8) -> Result<Vec<u8>, MaskError> {
    if len > MAX_RANDOM_LEN {
        return Err(MaskError::Random(format!(
            "rand length {len} exceeds the {MAX_RANDOM_LEN}-byte limit"
        )));
    }
    let mut buf = vec![0u8; len as usize];
    getrandom::fill(&mut buf).map_err(|error| MaskError::Random(error.to_string()))?;
    if (min, max) != (0, 255) {
        let span = u32::from(max) - u32::from(min) + 1;
        for byte in &mut buf {
            *byte = (u32::from(min) + u32::from(*byte) % span) as u8;
        }
    }
    Ok(buf)
}

fn random_between(min: u32, max: u32) -> u64 {
    if min >= max {
        return u64::from(min);
    }
    let mut raw = [0u8; 4];
    if getrandom::fill(&mut raw).is_err() {
        return u64::from(min);
    }
    // The span needs 33 bits when max = u32::MAX: in u32 arithmetic
    // `max - min + 1` overflows (debug panic) and wraps to zero (release:
    // modulo by zero, which panics too).
    let span = u64::from(max) - u64::from(min) + 1;
    u64::from(min) + u64::from(u32::from_le_bytes(raw)) % span
}

/// Hex preview of a header, short enough for one log line.
fn preview(bytes: &[u8]) -> String {
    const MAX: usize = 32;
    use std::fmt::Write as _;
    let mut out = String::with_capacity(MAX * 2 + 16);
    for byte in bytes.iter().take(MAX) {
        let _ = write!(out, "{byte:02x}");
    }
    if bytes.len() > MAX {
        let _ = write!(out, "… ({} bytes)", bytes.len());
    }
    out
}

#[cfg(test)]
mod tests;
