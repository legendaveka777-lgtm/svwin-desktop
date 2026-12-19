//! Minimal XTLS Vision downlink unpadding for VLESS `xtls-rprx-vision`.
//!
//! With the Vision flow the Xray server prefixes its first downlink writes
//! with a padding block:
//!
//! ```text
//! user_uuid[16] || command[1] || content_len[2] || padding_len[2]
//!               || content || padding
//! ```
//!
//! `command == 0` means another block follows, any other value ends the
//! padding phase and the rest of the stream is passed through. Only the first
//! block carries the user UUID (`proxy/proxy.go`, `XtlsPadding`/`XtlsUnpadding`
//! in Xray-core).
//!
//! The uplink needs no framing: the server's unpadder passes bytes through
//! unchanged when they do not start with the UUID.

use bytes::{Buf, BytesMut};
use tokio::io::ReadBuf;
use uuid::Uuid;

/// Where unpadded content goes: the caller's [`ReadBuf`] on the wire path, a
/// `Vec` in tests.
///
/// The unpadder writes straight into the destination instead of staging the
/// content in an intermediate buffer and copying it a second time (T412).
pub(crate) trait ContentSink {
    /// Appends as much of `data` as fits and returns the accepted length.
    fn write(&mut self, data: &[u8]) -> usize;
}

impl ContentSink for Vec<u8> {
    fn write(&mut self, data: &[u8]) -> usize {
        self.extend_from_slice(data);
        data.len()
    }
}

impl ContentSink for ReadBuf<'_> {
    fn write(&mut self, data: &[u8]) -> usize {
        let take = self.remaining().min(data.len());
        self.put_slice(&data[..take]);
        take
    }
}

/// Removes Vision padding blocks from the server-to-client stream.
pub(crate) struct VisionUnpadder {
    uuid: [u8; 16],
    state: State,
    command: u8,
    remaining_content: usize,
    remaining_padding: usize,
    /// A `command = 2` block ended: Xray now copies the downlink raw.
    direct: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Waiting for the 16-byte user id that opens the first padding block.
    Uuid,
    /// Reading a 5-byte block header.
    Header,
    /// Forwarding content bytes.
    Content,
    /// Discarding padding bytes.
    Padding,
    /// Padding phase finished: bytes pass through untouched.
    Passthrough,
}

impl VisionUnpadder {
    pub(crate) fn new(uuid: Uuid) -> Self {
        Self {
            uuid: *uuid.as_bytes(),
            state: State::Uuid,
            command: 0,
            remaining_content: 0,
            remaining_padding: 0,
            direct: false,
        }
    }

    /// Takes the direct-copy request of a finished `command = 2` block.
    ///
    /// Xray switches the downlink to raw copy after this command: the TLS
    /// session is abandoned and the inner TLS records arrive unwrapped.
    pub(crate) fn take_direct(&mut self) -> bool {
        std::mem::take(&mut self.direct)
    }

    /// Whether the padding phase is over and no buffered payload is pending.
    pub(crate) fn is_passthrough(&self) -> bool {
        self.state == State::Passthrough
    }

    /// Whether EOF now is a clean end of stream: no padding block is
    /// partially received.
    ///
    /// The 5-byte block header is only consumed as a whole, so the `Header`
    /// state with an empty buffer means the last block ended exactly at the
    /// stream boundary. Xray closes the connection without a final block when
    /// the padding phase never saw an end command (a plain HTTP response
    /// inside the tunnel, for example), and its own unpadder treats that as a
    /// normal end.
    pub(crate) fn is_clean_eof(&self) -> bool {
        matches!(self.state, State::Uuid | State::Header)
    }

    /// Consumes as much of `input` as the current state allows, writing
    /// unpadded content straight into `out`.
    ///
    /// `out` may accept only a prefix of the content (a full caller buffer):
    /// the rest stays accounted for in `remaining_content` and in `input`, so
    /// the next call resumes exactly where this one stopped. In the
    /// passthrough state the bytes are copied to `out` and only the accepted
    /// prefix is consumed.
    pub(crate) fn push_sink<S: ContentSink + ?Sized>(&mut self, input: &mut BytesMut, out: &mut S) {
        loop {
            match self.state {
                State::Uuid => {
                    // Decide as early as possible: a payload that does not
                    // even start with the user id is not Vision padding.
                    let available = input.len().min(16);
                    if input[..available] != self.uuid[..available] {
                        self.state = State::Passthrough;
                        continue;
                    }
                    // The full decision needs the UUID and a block header.
                    if input.len() < 21 {
                        return;
                    }
                    input.advance(16);
                    self.state = State::Header;
                }
                State::Header => {
                    if input.len() < 5 {
                        return;
                    }
                    self.command = input[0];
                    self.remaining_content = usize::from(u16::from_be_bytes([input[1], input[2]]));
                    self.remaining_padding = usize::from(u16::from_be_bytes([input[3], input[4]]));
                    input.advance(5);
                    self.state = if self.remaining_content > 0 {
                        State::Content
                    } else if self.remaining_padding > 0 {
                        State::Padding
                    } else {
                        self.next_block()
                    };
                }
                State::Content => {
                    if input.is_empty() {
                        return;
                    }
                    let take = self.remaining_content.min(input.len());
                    let written = out.write(&input[..take]);
                    input.advance(written);
                    self.remaining_content -= written;
                    if written < take {
                        // The sink is full: resume from the same block.
                        return;
                    }
                    if self.remaining_content == 0 {
                        self.state = if self.remaining_padding > 0 {
                            State::Padding
                        } else {
                            self.next_block()
                        };
                    }
                }
                State::Padding => {
                    if input.is_empty() {
                        return;
                    }
                    let skip = self.remaining_padding.min(input.len());
                    input.advance(skip);
                    self.remaining_padding -= skip;
                    if self.remaining_padding == 0 {
                        self.state = self.next_block();
                    }
                }
                State::Passthrough => {
                    let written = out.write(input);
                    input.advance(written);
                    return;
                }
            }
        }
    }

    fn next_block(&mut self) -> State {
        if self.command == 0 {
            State::Header
        } else {
            if self.command == 2 {
                // Direct copy: the server stops wrapping the downlink.
                self.direct = true;
            }
            State::Passthrough
        }
    }
}

/// Xray's default padding seeds when the account carries none
/// (`testseed []uint32{900, 500, 900, 256}`).
const DEFAULT_TESTSEED: [u32; 4] = [900, 500, 900, 256];
/// Xray's `buf.Size`: the largest buffer the padding arithmetic assumes.
const XRAY_BUF_SIZE: usize = 2048;
/// Largest content that fits one padding block (`buf.Size - 21`).
const MAX_CONTENT: usize = XRAY_BUF_SIZE - 21;
/// Start of a TLS application-data record.
const TLS_APPLICATION_DATA: [u8; 3] = [0x17, 0x03, 0x03];
/// `supported_versions` with TLS 1.3 in a ServerHello.
const TLS13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
/// TLS 1.3 cipher suites Xray knows (`Tls13CipherSuiteDic`): only these can
/// enable XTLS, and CCM_8 never does (`XtlsFilterTls`).
const TLS13_CIPHERS: [u16; 5] = [0x1301, 0x1302, 0x1303, 0x1304, 0x1305];
const TLS_AES_128_CCM_8_SHA256: u16 = 0x1305;

/// XTLS Vision uplink padder: Xray's `VisionWriter` for the client side.
///
/// Every write is framed as one or more blocks
///
/// ```text
/// [user_uuid[16]] || command[1] || content_len[2] || padding_len[2]
///                 || content || padding
/// ```
///
/// where the UUID opens only the first block, `command` is 0 (continue),
/// 1 (end) or 2 (direct copy), and padding is random. Like Xray, the padding
/// phase ends once the inner TLS handshake is recognised (or after a few
/// packets for non-TLS traffic). The random lengths are Xray's distributions,
/// not its exact values: padding is randomised by design.
pub(crate) struct VisionPadder {
    uuid: [u8; 16],
    /// The user UUID still has to open the next block.
    write_once: bool,
    /// Still inside the padding phase.
    is_padding: bool,
    /// Packets left in the TLS detection window (`NumberOfPacketToFilter`).
    packets_to_filter: i32,
    is_tls: bool,
    is_tls12_or_above: bool,
    remaining_server_hello: i32,
    testseed: [u32; 4],
    /// Inner TLS 1.3 with a cipher XTLS supports: Xray's `EnableXtls`. Only
    /// then may the padding phase end with `command = 2`.
    enable_xtls: bool,
    /// Cipher suite of the inner TLS ServerHello.
    cipher: u16,
    /// The transport can carry a raw uplink after the direct-copy command
    /// (it owns a socket below the outer TLS). Without it the padder always
    /// ends with `command = 1`, exactly as before T437.
    raw_uplink: bool,
    /// A `command = 2` block was just encoded: the caller must switch the
    /// uplink to raw once the block has left the outer TLS.
    direct: bool,
    /// Batched OS randomness for the padding lengths: one 32-byte draw serves
    /// eight blocks instead of one `getrandom` syscall per block.
    random: [u8; 32],
    random_pos: usize,
}

impl VisionPadder {
    pub(crate) fn new(uuid: Uuid) -> Self {
        Self {
            uuid: *uuid.as_bytes(),
            write_once: true,
            is_padding: true,
            packets_to_filter: 8,
            is_tls: false,
            is_tls12_or_above: false,
            remaining_server_hello: -1,
            testseed: DEFAULT_TESTSEED,
            enable_xtls: false,
            cipher: 0,
            raw_uplink: false,
            direct: false,
            random: [0; 32],
            random_pos: 32,
        }
    }

    /// Enables the uplink direct-copy handshake (XTLS `command = 2`).
    ///
    /// Only a transport that can switch its uplink to raw copy after the
    /// command may enable this: the peer stops decrypting the uplink, so a
    /// client that kept writing through the outer TLS would corrupt the
    /// session. Plain TCP, XHTTP/gRPC and mux carriers keep the default.
    pub(crate) fn with_raw_uplink(mut self, raw: bool) -> Self {
        self.raw_uplink = raw;
        self
    }

    /// Takes the direct-copy request of the `command = 2` block just encoded.
    pub(crate) fn take_direct(&mut self) -> bool {
        std::mem::take(&mut self.direct)
    }

    /// Whether writes are still framed into padding blocks.
    ///
    /// Once the phase ends every write is passed through unchanged, so the
    /// caller can hand its buffer straight to the inner writer instead of
    /// copying it into the pending block first.
    pub(crate) fn is_padding(&self) -> bool {
        self.is_padding
    }

    /// Inspects traffic in either direction for the inner TLS handshake,
    /// mirroring Xray's `XtlsFilterTls` closely enough to make the same
    /// padding-phase decisions.
    pub(crate) fn observe(&mut self, data: &[u8]) {
        if self.packets_to_filter <= 0 || data.is_empty() {
            return;
        }
        self.packets_to_filter -= 1;
        if data.len() >= 6 {
            if data[..3] == [0x16, 0x03, 0x03] && data[5] == 0x02 {
                // ServerHello: remember its length to find supported_versions
                // and its cipher suite, which decides whether XTLS can run
                // (Xray reads it at the same fixed offset).
                self.is_tls = true;
                self.is_tls12_or_above = true;
                self.remaining_server_hello = i32::from(u16::from_be_bytes([data[3], data[4]])) + 5;
                if data.len() >= 79 && self.remaining_server_hello >= 79 {
                    let session_id_len = usize::from(data[43]);
                    let cipher_at = 43 + session_id_len + 1;
                    if data.len() >= cipher_at + 2 {
                        self.cipher = u16::from_be_bytes([data[cipher_at], data[cipher_at + 1]]);
                    }
                }
            } else if data.starts_with(&[0x16, 0x03]) && data[5] == 0x01 {
                // ClientHello.
                self.is_tls = true;
            }
        }
        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(data.len());
            let tls13 = data[..end]
                .windows(TLS13_SUPPORTED_VERSIONS.len())
                .any(|window| window == TLS13_SUPPORTED_VERSIONS);
            self.remaining_server_hello -= data.len() as i32;
            if tls13 || self.remaining_server_hello <= 0 {
                self.packets_to_filter = 0;
            }
            // Xray's EnableXtls: TLS 1.3 negotiated and the cipher suite is one
            // it knows and can copy raw (everything but CCM_8).
            if tls13
                && TLS13_CIPHERS.contains(&self.cipher)
                && self.cipher != TLS_AES_128_CCM_8_SHA256
            {
                self.enable_xtls = true;
            }
        }
    }

    /// Frames one application write into padding blocks.
    #[allow(dead_code)] // kept for tests / callers outside the write path
    pub(crate) fn encode(&mut self, data: &[u8]) -> BytesMut {
        let mut out = BytesMut::with_capacity(data.len() + 64);
        self.encode_into(data, &mut out);
        out
    }

    /// [`Self::encode`] appending into a caller-owned buffer (T176): the
    /// write path reuses `VlessResponse::pending_write` capacity instead of
    /// allocating a fresh `BytesMut` (plus a `Vec` of chunks) per write.
    pub(crate) fn encode_into(&mut self, data: &[u8], out: &mut BytesMut) {
        if !self.is_padding {
            out.extend_from_slice(data);
            return;
        }
        // Static fast path for plain traffic while the detection window is
        // open: neither phase-ending branch can fire here (the TLS branch
        // needs `is_tls`, the compatibility branch `packets_to_filter <= 1`),
        // so every part is one command-0 block and the per-part decisions of
        // the general loop are dead. This is the bulk of a padded upload.
        if !self.is_tls && self.packets_to_filter > 1 {
            self.encode_plain(data, out);
            return;
        }
        // Chunk count arithmetic instead of collecting `Vec<&[u8]>`.
        let n_parts = if data.is_empty() {
            1
        } else {
            data.len().div_ceil(MAX_CONTENT)
        };
        // The record scan only matters once the inner TLS handshake was seen
        // and a part looks like application data: computing it for every
        // padded write was a full pass over plain traffic for nothing (T412).
        let mut complete_record: Option<bool> = None;
        let mut long_padding = self.is_tls;
        let mut raw_rest = false;
        // Last block of the padding phase: 2 asks the peer for direct copy,
        // but only when the inner TLS is one XTLS may copy raw and this
        // transport can actually switch its uplink (Xray's EnableXtls).
        let end_command = if self.enable_xtls && self.raw_uplink {
            2
        } else {
            1
        };
        for index in 0..n_parts {
            let part: &[u8] = if data.is_empty() {
                data
            } else {
                let start = index * MAX_CONTENT;
                &data[start..(start + MAX_CONTENT).min(data.len())]
            };
            if raw_rest {
                out.extend_from_slice(part);
                continue;
            }
            let last = index + 1 == n_parts;
            if self.is_tls
                && part.len() >= 6
                && part[..3] == TLS_APPLICATION_DATA
                && *complete_record.get_or_insert_with(|| is_complete_record(data))
            {
                // The inner TLS handshake is complete: Xray ends the padding
                // phase here with command 2 (direct copy) when XTLS is enabled.
                // The peer then stops decrypting the uplink, so the caller has
                // to switch its writer to raw once this block is flushed.
                let mut command = 0;
                if last {
                    command = end_command;
                    self.direct |= command == 2;
                }
                self.write_block(out, part, command, true);
                self.is_padding = false;
                long_padding = false;
                continue;
            } else if !self.is_tls12_or_above && self.packets_to_filter <= 1 {
                // Compatibility with earlier Vision receivers: finish one
                // packet early, the rest of this write stays raw.
                self.is_padding = false;
                self.write_block(out, part, 1, long_padding);
                raw_rest = true;
                continue;
            }
            let mut command = 0;
            if last && !self.is_padding {
                command = end_command;
                self.direct |= command == 2;
            }
            self.write_block(out, part, command, long_padding);
        }
    }

    /// Emits `data` as command-0 blocks with short padding, without any
    /// padding-phase decision: the phase state cannot change inside this
    /// stretch (see the fast-path condition in [`Self::encode_into`]).
    fn encode_plain(&mut self, data: &[u8], out: &mut BytesMut) {
        if data.is_empty() {
            // The general loop still frames an empty write as one empty block.
            self.write_block(out, data, 0, false);
            return;
        }
        let mut rest = data;
        while !rest.is_empty() {
            let take = rest.len().min(MAX_CONTENT);
            let (part, tail) = rest.split_at(take);
            self.write_block(out, part, 0, false);
            rest = tail;
        }
    }

    fn write_block(&mut self, out: &mut BytesMut, content: &[u8], command: u8, long: bool) {
        let padding = self.padding_len(content.len(), long);
        let content_len = content.len() as u16;
        let header = [
            command,
            (content_len >> 8) as u8,
            content_len as u8,
            (padding >> 8) as u8,
            padding as u8,
        ];
        if self.write_once {
            // UUID and first header in one extend: one capacity check and one
            // 21-byte copy instead of two.
            let mut opening = [0u8; 21];
            opening[..16].copy_from_slice(&self.uuid);
            opening[16..].copy_from_slice(&header);
            out.extend_from_slice(&opening);
            self.write_once = false;
        } else {
            out.extend_from_slice(&header);
        }
        out.extend_from_slice(content);
        if padding > 0 {
            out.resize(out.len() + usize::from(padding), 0);
        }
    }

    /// Xray's `XtlsPadding` length distribution, capped to one buffer.
    fn padding_len(&mut self, content: usize, long: bool) -> u16 {
        let seed = self.testseed;
        // A full block leaves no room for padding: the cap below forces zero
        // whatever is drawn, so the draw is skipped instead of consuming
        // randomness (and a modulo) for a value that cannot survive.
        let max = XRAY_BUF_SIZE - 21 - content;
        if max == 0 {
            return 0;
        }
        let mut padding = if content < seed[0] as usize && long {
            self.random_below(seed[1]) as usize + seed[2] as usize - content
        } else {
            self.random_below(seed[3]) as usize
        };
        if padding > max {
            padding = max;
        }
        padding as u16
    }

    /// Uniform-ish value in `0..bound` from a batched draw of the OS generator.
    fn random_below(&mut self, bound: u32) -> u32 {
        if bound == 0 {
            return 0;
        }
        if self.random_pos + 4 > self.random.len() {
            getrandom::fill(&mut self.random).expect("OS random generator");
            self.random_pos = 0;
        }
        let bytes = [
            self.random[self.random_pos],
            self.random[self.random_pos + 1],
            self.random[self.random_pos + 2],
            self.random[self.random_pos + 3],
        ];
        self.random_pos += 4;
        u32::from_le_bytes(bytes) % bound
    }
}

/// Xray's `IsCompleteRecord`: the buffer is a whole sequence of TLS
/// application-data records.
fn is_complete_record(data: &[u8]) -> bool {
    let mut header_len = 5;
    let mut record_len = 0usize;
    let mut index = 0;
    while index < data.len() {
        if header_len > 0 {
            let byte = data[index];
            index += 1;
            match header_len {
                5 if byte != 0x17 => return false,
                4 | 3 if byte != 0x03 => return false,
                2 => record_len = usize::from(byte) << 8,
                1 => record_len |= usize::from(byte),
                _ => {}
            }
            header_len -= 1;
        } else if record_len > 0 {
            let remaining = data.len() - index;
            if remaining < record_len {
                return false;
            }
            index += record_len;
            record_len = 0;
            header_len = 5;
        } else {
            return false;
        }
    }
    header_len == 5 && record_len == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: Uuid = Uuid::from_bytes([
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ]);

    fn block(uuid: Option<[u8; 16]>, command: u8, content: &[u8], padding: usize) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(uuid) = uuid {
            out.extend_from_slice(&uuid);
        }
        out.push(command);
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        out.extend_from_slice(&(padding as u16).to_be_bytes());
        out.extend_from_slice(content);
        out.extend(std::iter::repeat_n(0xa5u8, padding));
        out
    }

    /// Drives the unpadder with the collecting sink and returns the content.
    fn push(unpadder: &mut VisionUnpadder, input: &mut BytesMut) -> Vec<u8> {
        let mut out = Vec::new();
        unpadder.push_sink(input, &mut out);
        out
    }

    fn run(chunks: &[&[u8]]) -> (Vec<u8>, VisionUnpadder) {
        let mut unpadder = VisionUnpadder::new(UUID);
        let mut out = Vec::new();
        let mut pending = BytesMut::new();
        for chunk in chunks {
            pending.extend_from_slice(chunk);
            out.extend_from_slice(&push(&mut unpadder, &mut pending));
        }
        assert!(pending.is_empty(), "all bytes eventually consumed");
        (out, unpadder)
    }

    #[test]
    fn strips_a_padding_block_and_passes_the_rest_through() {
        let mut wire = block(Some(*UUID.as_bytes()), 1, b"ping", 4);
        wire.extend_from_slice(b"pong");
        let (out, unpadder) = run(&[&wire]);
        assert_eq!(out, b"pingpong");
        assert!(unpadder.is_passthrough());
    }

    #[test]
    fn continues_while_the_command_is_zero() {
        let mut wire = block(Some(*UUID.as_bytes()), 0, b"pi", 2);
        wire.extend_from_slice(&block(None, 1, b"ng", 0));
        let (out, unpadder) = run(&[&wire]);
        assert_eq!(out, b"ping");
        assert!(unpadder.is_passthrough());
    }

    #[test]
    fn handles_byte_by_byte_reads() {
        let wire = block(Some(*UUID.as_bytes()), 1, b"hello", 3);
        let chunks: Vec<&[u8]> = wire.chunks(1).collect();
        let (out, unpadder) = run(&chunks);
        assert_eq!(out, b"hello");
        assert!(unpadder.is_passthrough());
    }

    #[test]
    fn passes_through_when_the_stream_does_not_start_with_the_uuid() {
        let (out, unpadder) = run(&[b"plain bytes, no vision framing"]);
        assert_eq!(out, b"plain bytes, no vision framing");
        assert!(unpadder.is_passthrough());
    }

    #[test]
    fn direct_command_requests_raw_copy() {
        let mut wire = block(Some(*UUID.as_bytes()), 2, b"inner tls", 3);
        wire.extend_from_slice(b"raw bytes after the switch");
        let mut unpadder = VisionUnpadder::new(UUID);
        let mut pending = BytesMut::from(&wire[..]);
        let out = push(&mut unpadder, &mut pending);
        // The block content and the bytes after it are still plaintext that
        // arrives before the server's raw copy starts.
        assert_eq!(out, b"inner tlsraw bytes after the switch".to_vec());
        assert!(unpadder.take_direct(), "command 2 requests direct copy");
        assert!(!unpadder.take_direct(), "the request is taken once");
    }

    #[test]
    fn end_command_does_not_request_raw_copy() {
        let mut wire = block(Some(*UUID.as_bytes()), 1, b"body", 0);
        wire.extend_from_slice(b"tail");
        let mut unpadder = VisionUnpadder::new(UUID);
        let mut pending = BytesMut::from(&wire[..]);
        assert_eq!(push(&mut unpadder, &mut pending), b"bodytail".to_vec());
        assert!(!unpadder.take_direct());
    }

    #[test]
    fn eof_after_a_continue_block_is_clean() {
        // Xray writes command 0 on the last block it had in the buffer and
        // may close before the next block: the stream ends at a block
        // boundary, which is a normal end, not a truncated block.
        let mut unpadder = VisionUnpadder::new(UUID);
        let mut wire = BytesMut::from(&block(Some(*UUID.as_bytes()), 0, b"body", 3)[..]);
        let _ = push(&mut unpadder, &mut wire); // content delivered to the caller
        assert!(wire.is_empty(), "the whole block is consumed");
        assert!(unpadder.is_clean_eof());
    }

    #[test]
    fn eof_mid_content_is_not_clean() {
        let mut unpadder = VisionUnpadder::new(UUID);
        // Header promises 10 content bytes, only 4 arrive (16 uuid + 5 header + 4).
        let full = block(Some(*UUID.as_bytes()), 1, b"0123456789", 0);
        let mut wire = BytesMut::from(&full[..25]);
        let _ = push(&mut unpadder, &mut wire);
        assert!(!unpadder.is_clean_eof());
    }

    fn drain(unpadder: &mut VisionUnpadder, wire: &mut BytesMut) -> Vec<u8> {
        push(unpadder, wire)
    }

    #[test]
    fn padder_opens_with_the_uuid_and_round_trips() {
        let mut padder = VisionPadder::new(UUID);
        let mut unpadder = VisionUnpadder::new(UUID);
        let mut wire = padder.encode(b"hello vision");
        assert_eq!(
            &wire[..16],
            UUID.as_bytes(),
            "first block opens with the id"
        );
        assert_eq!(wire[16], 0, "command 0 while padding");
        let content = u16::from_be_bytes([wire[17], wire[18]]) as usize;
        let padding = u16::from_be_bytes([wire[19], wire[20]]) as usize;
        assert_eq!(content, b"hello vision".len());
        assert!(
            padding < 256,
            "short content, short random padding: {padding}"
        );
        assert_eq!(wire.len(), 16 + 5 + content + padding);
        let mut out = drain(&mut unpadder, &mut wire);
        out.extend(drain(&mut unpadder, &mut padder.encode(b"second")));
        assert_eq!(out, b"hello visionsecond");
    }

    #[test]
    fn padding_ends_after_the_filter_window_for_plain_traffic() {
        let mut padder = VisionPadder::new(UUID);
        let mut unpadder = VisionUnpadder::new(UUID);
        let mut out = Vec::new();
        for index in 0..12u8 {
            let payload = [index; 64];
            padder.observe(&payload);
            let mut wire = padder.encode(&payload);
            out.extend(drain(&mut unpadder, &mut wire));
        }
        assert_eq!(
            out,
            (0..12u8).flat_map(|index| [index; 64]).collect::<Vec<_>>()
        );
    }

    #[test]
    fn tls13_server_hello_ends_padding() {
        let mut padder = VisionPadder::new(UUID);
        // A minimal TLS 1.3 ServerHello: record header, handshake header,
        // legacy version and random, session id length 0, cipher suite
        // TLS_AES_128_GCM_SHA256, then supported_versions with TLS 1.3.
        let mut hello = vec![0x16, 0x03, 0x03, 0x00, 0x50, 0x02, 0x00, 0x00, 0x4c];
        hello.extend_from_slice(&[0u8; 34]); // version + random
        hello.push(0); // session id length
        hello.extend_from_slice(&0x1301u16.to_be_bytes());
        hello.push(0); // compression
        hello.extend_from_slice(&[0x00, 0x1a]); // extensions length
        hello.extend_from_slice(&TLS13_SUPPORTED_VERSIONS);
        hello.extend_from_slice(&[0x00, 0x04, 0x00, 0x00, 0x00, 0x00]);
        hello.extend_from_slice(&[0u8; 20]); // filler keeps the hello over 79 bytes
        padder.observe(&hello);
        assert!(padder.is_tls && padder.is_tls12_or_above);

        // A complete application-data record then ends the padding.
        let app = [0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
        let mut wire = padder.encode(&app);
        assert_eq!(&wire[16..16 + 5], &[1, 0x00, 0x09, wire[19], wire[20]]);
        let mut unpadder = VisionUnpadder::new(UUID);
        assert_eq!(drain(&mut unpadder, &mut wire), app);
        assert!(!unpadder.take_direct(), "uplink padding never goes direct");
        // Further writes are raw: no UUID, no block header.
        assert_eq!(&padder.encode(b"raw")[..], b"raw");
    }

    /// A minimal inner-TLS ServerHello record with the given cipher suite;
    /// `tls13` adds the supported_versions extension (otherwise it reads as
    /// TLS 1.2 and XTLS stays off, exactly like Xray's filter).
    fn server_hello(cipher: u16, tls13: bool) -> Vec<u8> {
        let extensions: &[u8] = if tls13 {
            &TLS13_SUPPORTED_VERSIONS
        } else {
            &[]
        };
        // 28 filler bytes keep the record over 79 bytes, the length Xray
        // requires before it reads the cipher suite.
        let body_len = 34 + 1 + 2 + 1 + 2 + extensions.len() + 28;
        let mut hello = vec![
            0x16,
            0x03,
            0x03,
            ((body_len + 4) >> 8) as u8,
            (body_len + 4) as u8,
            0x02,
            0x00,
            0x00,
            body_len as u8,
        ];
        hello.extend_from_slice(&[0u8; 34]); // version + random
        hello.push(0); // session id length
        hello.extend_from_slice(&cipher.to_be_bytes());
        hello.push(0); // compression
        hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        hello.extend_from_slice(extensions);
        hello.extend_from_slice(&[0u8; 28]);
        hello
    }

    /// A complete inner-TLS application-data record.
    const APP_RECORD: [u8; 9] = [0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];

    #[test]
    fn direct_copy_needs_tls13_and_a_raw_uplink() {
        // TLS 1.3 + a raw-capable transport: the padder ends with command 2.
        let mut padder = VisionPadder::new(UUID).with_raw_uplink(true);
        padder.observe(&server_hello(0x1301, true));
        assert!(padder.enable_xtls);
        let wire = padder.encode(&APP_RECORD);
        assert_eq!(wire[16], 2, "direct-copy command");
        assert!(padder.take_direct(), "the switch is requested");
        assert!(!padder.take_direct(), "the request is taken once");
        // Everything after the command is raw, byte for byte.
        assert_eq!(&padder.encode(b"next record")[..], b"next record");

        // Without a raw-capable transport the same traffic keeps command 1.
        let mut padder = VisionPadder::new(UUID);
        padder.observe(&server_hello(0x1301, true));
        assert!(padder.enable_xtls, "the TLS decision is independent");
        let wire = padder.encode(&APP_RECORD);
        assert_eq!(wire[16], 1, "fallback to the ordinary end command");
        assert!(!padder.take_direct());
    }

    #[test]
    fn direct_copy_falls_back_for_tls12() {
        let mut padder = VisionPadder::new(UUID).with_raw_uplink(true);
        padder.observe(&server_hello(0x1301, false));
        assert!(!padder.enable_xtls, "TLS 1.2 never enables XTLS");
        let wire = padder.encode(&APP_RECORD);
        assert_eq!(wire[16], 1);
        assert!(!padder.take_direct());
    }

    #[test]
    fn direct_copy_falls_back_for_ccm8() {
        // Xray refuses TLS_AES_128_CCM_8_SHA256 for XTLS.
        let mut padder = VisionPadder::new(UUID).with_raw_uplink(true);
        padder.observe(&server_hello(0x1305, true));
        assert!(!padder.enable_xtls);
        let wire = padder.encode(&APP_RECORD);
        assert_eq!(wire[16], 1);
        assert!(!padder.take_direct());
    }

    #[test]
    fn direct_copy_waits_for_a_complete_record() {
        let mut padder = VisionPadder::new(UUID).with_raw_uplink(true);
        padder.observe(&server_hello(0x1301, true));
        // A prefix of a record is not a complete record: keep padding.
        let partial = [0x17, 0x03, 0x03, 0x00, 0x10, 1, 2, 3];
        let wire = padder.encode(&partial);
        assert_eq!(wire[16], 0, "still in the padding phase");
        assert!(!padder.take_direct());
        assert!(padder.is_padding());
    }

    /// Property: a sink that accepts only a few bytes per call (a caller's
    /// nearly full buffer) gets exactly the same stream as one that takes
    /// everything, and no byte is duplicated or lost at the resume points.
    #[test]
    fn partial_sink_resumes_where_it_stopped() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut wire = Vec::new();
        let mut expected = Vec::new();
        let mut first = true;
        for index in 0..500 {
            let content: Vec<u8> = (0..(next() % 3000) as usize)
                .map(|_| (next() % 251) as u8)
                .collect();
            let padding = (next() % 301) as usize;
            let command = if index == 499 { 1 } else { 0 };
            let uuid = first.then_some(&UUID);
            first = false;
            wire.extend_from_slice(&block(
                uuid.map(|u| *u.as_bytes()),
                command,
                &content,
                padding,
            ));
            expected.extend_from_slice(&content);
        }

        let mut whole = VisionUnpadder::new(UUID);
        let mut input = BytesMut::from(&wire[..]);
        let mut all = Vec::new();
        whole.push_sink(&mut input, &mut all);
        assert_eq!(all, expected, "whole-buffer delivery");

        let mut piecewise = VisionUnpadder::new(UUID);
        let mut input = BytesMut::from(&wire[..]);
        let mut out = Vec::new();
        let mut scratch = [0u8; 13];
        while !input.is_empty() {
            let mut sink = ReadBuf::new(&mut scratch);
            piecewise.push_sink(&mut input, &mut sink);
            out.extend_from_slice(sink.filled());
        }
        assert_eq!(out, expected, "13-byte delivery");
    }

    /// Property: whatever the chunking of the wire, the unpadder returns the
    /// concatenated content of a long run of padding blocks unchanged.
    #[test]
    fn unpadder_keeps_long_block_sequences_intact() {
        // Deterministic pseudo-random generator: no extra dependency.
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut wire = BytesMut::new();
        let mut expected = Vec::new();
        let mut first = true;
        for index in 0..2000 {
            let content: Vec<u8> = (0..(next() % 4800) as usize)
                .map(|_| (next() % 251) as u8)
                .collect();
            let padding = (next() % 901) as usize;
            let command = if index == 1999 { 1 } else { 0 };
            let uuid = first.then_some(&UUID);
            first = false;
            wire.extend_from_slice(&block(
                uuid.map(|u| *u.as_bytes()),
                command,
                &content,
                padding,
            ));
            expected.extend_from_slice(&content);
        }
        let mut unpadder = VisionUnpadder::new(UUID);
        let mut out = Vec::new();
        let mut pending = BytesMut::new();
        while !wire.is_empty() {
            let take = (next() % 2000) as usize + 1;
            let take = take.min(wire.len());
            pending.extend_from_slice(&wire.split_to(take));
            out.extend_from_slice(&push(&mut unpadder, &mut pending));
        }
        assert_eq!(out.len(), expected.len());
        assert!(out == expected, "content differs");
    }

    /// Process CPU time (utime+stime) at nanosecond resolution: the 10 ms
    /// clock ticks of `/proc` are too coarse for one bench layer.
    fn process_cpu() -> std::time::Duration {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid timespec and the clock id is a constant.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
        assert_eq!(rc, 0, "clock_gettime");
        std::time::Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
    }

    fn bench_mib() -> usize {
        std::env::var("T433_MIB")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(64)
    }

    /// Runs one layer seven times and prints median CPU and wall µs/MiB.
    fn measure(name: &str, mib: usize, mut layer: impl FnMut() -> u64) {
        use std::time::Instant;

        let mut cpu = Vec::new();
        let mut wall = Vec::new();
        for _ in 0..7 {
            let before = process_cpu();
            let started = Instant::now();
            let checksum = layer();
            let elapsed = started.elapsed();
            let after = process_cpu();
            std::hint::black_box(checksum);
            cpu.push(after - before);
            wall.push(elapsed);
        }
        cpu.sort();
        wall.sort();
        let mib = mib as f64;
        println!(
            "{name:<34} CPU {:>8.1} µs/MiB (min {:>8.1}, max {:>8.1})  wall {:>8.1} µs/MiB",
            cpu[3].as_secs_f64() * 1e6 / mib,
            cpu[0].as_secs_f64() * 1e6 / mib,
            cpu[6].as_secs_f64() * 1e6 / mib,
            wall[3].as_secs_f64() * 1e6 / mib,
        );
    }

    /// Inner writer that accepts everything (a fast TLS record layer) and
    /// counts the calls, so a layer can show write amplification.
    #[derive(Default)]
    struct BenchSink {
        calls: u64,
        bytes: u64,
    }

    impl tokio::io::AsyncRead for BenchSink {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for BenchSink {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.calls += 1;
            self.bytes += buf.len() as u64;
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// Measurement, not an assertion: decomposes the Vision uplink padder by
    /// layer (padding draw, block build, full encode, encode+drain, the whole
    /// `VlessResponse` write path) with the padding phase pinned open, i.e.
    /// the worst case where every byte is framed. Release only:
    /// `cargo test --release -p svwin-core --lib vision_padder_cost -- --ignored --nocapture`
    #[test]
    #[ignore = "measurement, run manually in release"]
    fn vision_padder_cost() {
        use std::task::{Context, Poll, Waker};
        use tokio::io::AsyncWrite as _;

        let mib = bench_mib();
        let total = mib * 1024 * 1024;
        let chunk = vec![0x5Au8; 64 * 1024];
        let writes = total / chunk.len();
        let blocks = total.div_ceil(MAX_CONTENT);
        let noop = Waker::noop();

        // L1: the padding length draw alone (batched OS random + modulo),
        // with a non-full block so the draw is not skipped by the cap.
        measure("L1 padding draw", mib, || {
            let mut padder = VisionPadder::new(UUID);
            let mut sum = 0u64;
            for _ in 0..blocks {
                sum += u64::from(padder.padding_len(2000, true));
            }
            sum
        });

        // L2: block formation into a reused buffer (headers, content copy,
        // zero fill), without the inner writer.
        measure("L2 encode only", mib, || {
            let mut padder = VisionPadder::new(UUID);
            let mut out = BytesMut::with_capacity(96 * 1024);
            let mut written = 0u64;
            for _ in 0..writes {
                padder.encode_into(&chunk, &mut out);
                written += out.len() as u64;
                out.clear();
            }
            written
        });

        // L3: encode plus the drain of the staged blocks into an inner writer
        // that accepts everything: the copy into `pending_write` and back out.
        measure("L3 encode + drain", mib, || {
            let mut padder = VisionPadder::new(UUID);
            let mut out = BytesMut::with_capacity(96 * 1024);
            let mut sink = BenchSink::default();
            let mut cx = Context::from_waker(noop);
            for _ in 0..writes {
                padder.encode_into(&chunk, &mut out);
                while !out.is_empty() {
                    match std::pin::Pin::new(&mut sink).poll_write(&mut cx, &out) {
                        Poll::Ready(Ok(0)) => panic!("write zero"),
                        Poll::Ready(Ok(written)) => {
                            bytes::Buf::advance(&mut out, written);
                        }
                        Poll::Ready(Err(err)) => panic!("{err}"),
                        Poll::Pending => panic!("the bench sink never pends"),
                    }
                }
            }
            sink.bytes
        });

        // L4: the whole adapter write path (waker bookkeeping, lazy header,
        // encode, drain, flush) with the padding phase pinned open.
        measure("L4 VlessResponse::poll_write", mib, || {
            let mut padder = VisionPadder::new(UUID);
            // Keep the padding phase open for the whole run: observe() would
            // otherwise end it after the filter window.
            padder.packets_to_filter = i32::MAX;
            let inner = BenchSink::default();
            let mut response =
                super::super::VlessResponse::new(inner, Some(VisionUnpadder::new(UUID)))
                    .with_header(super::super::encoding::RequestHeader::from_slice(
                        b"request header",
                    ))
                    .with_padder(Some(padder));
            let mut cx = Context::from_waker(noop);
            let mut written = 0u64;
            for _ in 0..writes {
                match std::pin::Pin::new(&mut response).poll_write(&mut cx, &chunk) {
                    Poll::Ready(Ok(count)) => written += count as u64,
                    other => panic!("unexpected poll: {other:?}"),
                }
            }
            written
        });

        // L5: reference of the steady state after the padding phase: one
        // plain copy into the staged buffer, no block framing.
        measure("L5 passthrough encode", mib, || {
            let mut padder = VisionPadder::new(UUID);
            padder.is_padding = false;
            let mut out = BytesMut::with_capacity(96 * 1024);
            let mut written = 0u64;
            for _ in 0..writes {
                padder.encode_into(&chunk, &mut out);
                written += out.len() as u64;
                out.clear();
            }
            written
        });

        // L6: small interactive writes (1500 B: below one block but above the
        // long-padding threshold), the per-request shape of a short flow.
        let small = vec![0x5Au8; 1500];
        measure("L6 small writes (1500 B)", mib, || {
            let mut padder = VisionPadder::new(UUID);
            let mut out = BytesMut::with_capacity(96 * 1024);
            let mut written = 0u64;
            for _ in 0..total / small.len() {
                padder.encode_into(&small, &mut out);
                written += out.len() as u64;
                out.clear();
            }
            written
        });

        // Allocation probe of the real path: pending_write is reused across
        // writes. `advance` lowers `capacity()` by the drained length, so the
        // allocation size is tracked through the high-water mark: a fresh
        // allocation per write would raise it every time.
        let mut padder = VisionPadder::new(UUID);
        padder.packets_to_filter = i32::MAX;
        let mut response =
            super::super::VlessResponse::new(BenchSink::default(), None).with_padder(Some(padder));
        let mut cx = Context::from_waker(noop);
        let mut max_capacity = 0usize;
        let mut growths = 0usize;
        for _ in 0..writes {
            match std::pin::Pin::new(&mut response).poll_write(&mut cx, &chunk) {
                Poll::Ready(Ok(_)) => {}
                other => panic!("unexpected poll: {other:?}"),
            }
            let capacity = response.pending_write.capacity();
            if capacity > max_capacity {
                max_capacity = capacity;
                growths += 1;
            }
        }
        println!(
            "allocation probe: {growths} allocation growths over {writes} writes, high-water capacity {} KiB",
            max_capacity / 1024
        );
    }

    /// Parses a padded uplink stream into `(command, content, padding_len)`
    /// per block and checks the framing invariants: the UUID only opens the
    /// first block, content never exceeds [`MAX_CONTENT`], content plus
    /// padding never exceeds one Xray buffer, and padding bytes are zero.
    fn parse_blocks(wire: &[u8]) -> Vec<(u8, Vec<u8>, usize)> {
        let mut rest = wire;
        let mut blocks = Vec::new();
        let mut first = true;
        while !rest.is_empty() {
            if first {
                assert_eq!(&rest[..16], UUID.as_bytes(), "the id opens the stream");
                rest = &rest[16..];
                first = false;
            }
            assert!(rest.len() >= 5, "a block header is complete");
            let command = rest[0];
            let content = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
            let padding = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
            assert!(content <= MAX_CONTENT, "content {content} over one block");
            assert!(
                content + padding <= XRAY_BUF_SIZE - 21,
                "content {content} + padding {padding} over one buffer"
            );
            assert!(rest.len() >= 5 + content + padding, "the block is complete");
            let body = rest[5..5 + content].to_vec();
            assert!(
                rest[5 + content..5 + content + padding]
                    .iter()
                    .all(|byte| *byte == 0),
                "padding bytes are zero"
            );
            blocks.push((command, body, padding));
            rest = &rest[5 + content + padding..];
        }
        blocks
    }

    /// Oracle of the block layout: with a constant random fill every draw is
    /// the same value, so the padding of each block is predictable by hand
    /// and a full block is always capped to zero.
    #[test]
    fn padded_write_frames_every_part_as_a_capped_block() {
        let mut padder = VisionPadder::new(UUID);
        padder.random = [0x11; 32];
        padder.random_pos = 0;
        let payload: Vec<u8> = (0..5000).map(|index| (index % 251) as u8).collect();
        let mut wire = BytesMut::new();
        padder.encode_into(&payload, &mut wire);

        let blocks = parse_blocks(&wire);
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0].1.len(), MAX_CONTENT);
        assert_eq!(blocks[1].1.len(), MAX_CONTENT);
        assert_eq!(blocks[2].1.len(), 5000 - 2 * MAX_CONTENT);
        let content: Vec<u8> = blocks
            .iter()
            .flat_map(|(_, body, _)| body.clone())
            .collect();
        assert_eq!(content, payload);
        // `0x1111_1111 % 256 == 17`, but the first two blocks have no room
        // for padding at all: the cap wins over the draw.
        assert_eq!(blocks[0].2, 0);
        assert_eq!(blocks[1].2, 0);
        assert_eq!(blocks[2].2, 17);
        assert!(blocks.iter().all(|(command, _, _)| *command == 0));
    }

    /// The static fast path and the general loop must produce the same bytes
    /// for the same seeded randomness: here both frame plain data, the
    /// general one with `is_tls` set (so it takes the long-padding branch)
    /// and a TLS record state that never matches.
    #[test]
    fn fast_path_matches_the_general_loop() {
        let pattern: Vec<u8> = (0..32u8).map(|index| index.wrapping_mul(37)).collect();

        let mut fast = VisionPadder::new(UUID);
        fast.random.copy_from_slice(&pattern);
        fast.random_pos = 0;
        let mut fast_wire = BytesMut::new();
        fast.encode_into(&[7u8; 5000], &mut fast_wire);

        let mut general = VisionPadder::new(UUID);
        general.random.copy_from_slice(&pattern);
        general.random_pos = 0;
        general.is_tls = true;
        general.is_tls12_or_above = true;
        general.packets_to_filter = 2;
        let mut general_wire = BytesMut::new();
        general.encode_into(&[7u8; 5000], &mut general_wire);

        assert_eq!(fast_wire, general_wire);
        assert!(fast.is_padding && general.is_padding, "no phase change");
        assert_eq!(
            fast.random_pos, general.random_pos,
            "the same draws were consumed"
        );
    }

    /// A full block cannot carry padding: the length is capped to zero, so
    /// the draw is skipped and later blocks keep the randomness position.
    #[test]
    fn full_blocks_do_not_draw_randomness() {
        let mut padder = VisionPadder::new(UUID);
        padder.random = [0x11; 32];
        padder.random_pos = 0;
        let mut wire = BytesMut::new();
        padder.encode_into(&[0x5a; MAX_CONTENT], &mut wire);
        let blocks = parse_blocks(&wire);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].2, 0);
        assert_eq!(padder.random_pos, 0, "a full block consumed no randomness");

        padder.encode_into(&[0x5a; 100], &mut wire);
        assert_eq!(padder.random_pos, 4, "a short block draws once");
    }

    /// Property: whatever the write sizes and the chunking of the padded
    /// stream, the unpadder returns the concatenated content. The padding
    /// phase is pinned open so every byte is framed.
    #[test]
    fn padded_stream_round_trips_across_write_sizes() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for size in [
            0usize,
            1,
            899,
            900,
            MAX_CONTENT,
            MAX_CONTENT + 1,
            4096,
            65536,
        ] {
            let payload: Vec<u8> = (0..size).map(|_| (next() % 251) as u8).collect();
            let mut padder = VisionPadder::new(UUID);
            padder.packets_to_filter = i32::MAX; // keep framing every write
            let mut unpadder = VisionUnpadder::new(UUID);
            let mut wire = BytesMut::new();
            let mut out = Vec::new();
            let mut rest = &payload[..];
            loop {
                let take = (rest.len()).min(1 + (next() as usize % 10_000));
                let (chunk, tail) = rest.split_at(take);
                padder.encode_into(chunk, &mut wire);
                unpadder.push_sink(&mut wire, &mut out);
                rest = tail;
                if rest.is_empty() {
                    break;
                }
            }
            assert_eq!(out, payload, "size {size}");
        }
    }

    #[test]
    fn complete_record_detects_whole_tls_records() {
        assert!(is_complete_record(&[0x17, 0x03, 0x03, 0x00, 0x03, 1, 2, 3]));
        assert!(is_complete_record(&[
            0x17, 0x03, 0x03, 0x00, 0x02, 1, 2, 0x17, 0x03, 0x03, 0x00, 0x01, 3
        ]));
        assert!(!is_complete_record(&[0x17, 0x03, 0x03, 0x00, 0x03, 1, 2]));
        assert!(!is_complete_record(&[0x16, 0x03, 0x03, 0x00, 0x01, 1]));
        assert!(!is_complete_record(b"not tls"));
        // Same as Xray: an empty buffer trivially contains only whole records.
        assert!(is_complete_record(&[]));
    }
}
