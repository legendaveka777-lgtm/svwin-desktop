//! AnyTLS padding scheme (`anytls-go/docs/protocol.md`).
//!
//! The scheme is a line-oriented text document:
//!
//! ```text
//! stop=8
//! 0=30-30
//! 1=100-400
//! 2=400-500,c,500-1000
//! ```
//!
//! `stop` is the number of TLS writes that are padded at all; every other
//! line maps a write index to a comma-separated list of size ranges and `c`
//! check marks. A size range is a TLS plaintext target: user data plus a
//! `cmdWaste` frame when the user data does not fill it. `c` stops the list
//! early once the user data is exhausted.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::{AnyTlsError, FRAME_HEADER};

/// Default scheme shipped by anytls-go and anytls-rs.
pub const DEFAULT_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

/// Cap on the bytes one padded write may expand to.
///
/// The scheme is peer-controlled (`cmdUpdatePaddingScheme`) and every `Size`
/// target can be a full `u16`, so an uncapped plan of thousands of
/// maximum-size spans turned one 16 KiB write into hundreds of MiB. The
/// default scheme's largest plan is ~4.5 KiB; 64 KiB still allows four
/// maximum-size records per write, and anything beyond it is shape abuse,
/// not shaping.
const MAX_PADDED_WRITE: usize = 64 * 1024;

/// One element of a per-write plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanItem {
    /// Target TLS plaintext size.
    Size(u16),
    /// Stop when no user data remains.
    Check,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Segment {
    Span { min: u16, max: u16 },
    Check,
}

/// Parsed AnyTLS padding scheme.
#[derive(Clone, Debug)]
pub struct PaddingScheme {
    raw: Vec<u8>,
    md5: String,
    stop: u32,
    entries: BTreeMap<u32, Vec<Segment>>,
}

impl Default for PaddingScheme {
    fn default() -> Self {
        // The built-in scheme is a valid constant; the fallback only exists so
        // the default constructor can never panic if it is edited badly.
        Self::parse(DEFAULT_PADDING_SCHEME.as_bytes()).unwrap_or_else(|_| Self::disabled())
    }
}

impl PaddingScheme {
    /// Scheme without padding: every write is passed through.
    pub fn disabled() -> Self {
        Self {
            raw: Vec::new(),
            md5: md5_hex(&[]),
            stop: 0,
            entries: BTreeMap::new(),
        }
    }

    /// Parses a scheme received from configuration or from
    /// `cmdUpdatePaddingScheme`.
    pub fn parse(raw: &[u8]) -> Result<Self, AnyTlsError> {
        let text = std::str::from_utf8(raw)
            .map_err(|_| AnyTlsError::PaddingScheme("scheme is not UTF-8".to_string()))?;
        let mut stop = None;
        let mut entries = BTreeMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let value = value.trim();
            if key == "stop" {
                stop = value.parse::<u32>().ok();
                continue;
            }
            let Ok(index) = key.parse::<u32>() else {
                continue;
            };
            let mut segments = Vec::new();
            for part in value.split(',') {
                let part = part.trim();
                if part == "c" {
                    segments.push(Segment::Check);
                    continue;
                }
                let Some((min, max)) = part.split_once('-') else {
                    continue;
                };
                let (Ok(min), Ok(max)) = (min.trim().parse::<i64>(), max.trim().parse::<i64>())
                else {
                    continue;
                };
                let min = min.clamp(0, i64::from(u16::MAX)) as u16;
                let max = max.clamp(0, i64::from(u16::MAX)) as u16;
                if min == 0 || max == 0 {
                    continue;
                }
                segments.push(Segment::Span {
                    min: min.min(max),
                    max: min.max(max),
                });
            }
            if !segments.is_empty() {
                entries.insert(index, segments);
            }
        }
        let stop = stop.ok_or_else(|| AnyTlsError::PaddingScheme("missing stop".to_string()))?;
        Ok(Self {
            raw: raw.to_vec(),
            md5: md5_hex(raw),
            stop,
            entries,
        })
    }

    /// Raw scheme bytes, echoed back in `cmdSettings` via [`Self::md5`].
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Lowercase hex MD5 of the raw scheme.
    pub fn md5(&self) -> &str {
        &self.md5
    }

    /// Number of writes that are padded.
    pub fn stop(&self) -> u32 {
        self.stop
    }

    /// `padding0` length: the first size of write 0, if any.
    pub fn padding0_len(&self) -> u16 {
        self.plan(0)
            .into_iter()
            .find_map(|item| match item {
                PlanItem::Size(size) => Some(size),
                PlanItem::Check => None,
            })
            .unwrap_or(0)
    }

    /// Materializes the plan for write `pkt` (random sizes are drawn here).
    pub fn plan(&self, pkt: u32) -> Vec<PlanItem> {
        let Some(segments) = self.entries.get(&pkt) else {
            return Vec::new();
        };
        segments
            .iter()
            .map(|segment| match *segment {
                Segment::Check => PlanItem::Check,
                Segment::Span { min, max } => PlanItem::Size(random_in(min, max)),
            })
            .collect()
    }

    /// [`Self::apply_chunks`] on an owned buffer: when the write index is past
    /// `stop` (or has no plan) the buffer is returned as the single chunk
    /// instead of being copied into one.
    pub fn apply_chunks_owned(&self, pkt: u32, data: Vec<u8>) -> Vec<Vec<u8>> {
        if pkt >= self.stop || !self.entries.contains_key(&pkt) {
            return vec![data];
        }
        self.apply_chunks(pkt, &data)
    }

    /// Applies the scheme to one TLS write, returning one chunk per TLS
    /// record.
    ///
    /// This mirrors `Session.writeConn` of anytls-go: every `Size` consumes
    /// that many plaintext bytes, filling the rest of the target with a
    /// `cmdWaste` frame; `Check` stops the plan when no user data is left.
    /// Each element must be written as its own TLS record, otherwise the
    /// size shaping the scheme exists for disappears.
    pub fn apply_chunks(&self, pkt: u32, data: &[u8]) -> Vec<Vec<u8>> {
        if pkt >= self.stop {
            return vec![data.to_vec()];
        }
        let plan = self.plan(pkt);
        if plan.is_empty() {
            return vec![data.to_vec()];
        }

        let mut chunks = Vec::new();
        let mut rest = data;
        let mut emitted = 0usize;
        for item in plan {
            match item {
                PlanItem::Check => {
                    if rest.is_empty() {
                        break;
                    }
                }
                PlanItem::Size(size) => {
                    // Bound the expansion of one write (see MAX_PADDED_WRITE):
                    // dropping the rest of the plan only loses the shape of an
                    // abusive scheme, the data below is still written whole.
                    if emitted >= MAX_PADDED_WRITE {
                        break;
                    }
                    let size = usize::from(size);
                    let chunk = if rest.len() > size {
                        let chunk = rest[..size].to_vec();
                        rest = &rest[size..];
                        chunk
                    } else if rest.is_empty() {
                        let mut chunk = Vec::new();
                        push_waste(&mut chunk, size);
                        chunk
                    } else {
                        let padding = size.saturating_sub(rest.len() + FRAME_HEADER);
                        let mut chunk = rest.to_vec();
                        if padding > 0 {
                            push_waste(&mut chunk, padding);
                        }
                        rest = &[];
                        chunk
                    };
                    emitted += chunk.len();
                    chunks.push(chunk);
                }
            }
        }
        if !rest.is_empty() {
            chunks.push(rest.to_vec());
        }
        chunks
    }
}

/// Appends a `cmdWaste` frame carrying `len` zero bytes.
fn push_waste(out: &mut Vec<u8>, len: usize) {
    let len = len.min(usize::from(u16::MAX));
    out.push(super::CMD_WASTE);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.resize(out.len() + len, 0);
}

/// Uniform value in `[min, max]`; falls back to `min` when randomness is
/// unavailable instead of failing the connection.
fn random_in(min: u16, max: u16) -> u16 {
    if min >= max {
        return min;
    }
    let span = u64::from(max - min) + 1;
    let mut raw = [0u8; 8];
    if getrandom::fill(&mut raw).is_err() {
        return min;
    }
    min + (u64::from_be_bytes(raw) % span) as u16
}

fn md5_hex(raw: &[u8]) -> String {
    use md5::{Digest as _, Md5};
    let digest = Md5::digest(raw);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        // Writing into a String is infallible; production code still must not
        // panic, so the result is ignored rather than unwrapped.
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}
