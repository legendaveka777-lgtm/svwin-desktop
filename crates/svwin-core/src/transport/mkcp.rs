//! mKCP: KCP ARQ over UDP with Xray-style header obfuscation and AEAD
//! (design §3.12, §4.7).
//!
//! One UDP datagram carries one or more KCP segments:
//!
//! ```text
//! [header obfuscation] [AEAD nonce] [AEAD ciphertext of KCP segments]
//! ```
//!
//! The segment layout is Xray's rewritten KCP
//! (`transport/internet/kcp/segment.go`, shared by Xray and v2fly), not the
//! classic 24-byte ikcp header:
//!
//! - 4-byte common header: `conv` (u16, big-endian), command, option;
//! - data (command 1, 18-byte overhead): `ts`, `sn`, `una`, u16 payload
//!   length, payload;
//! - ACK (command 0, 17 bytes plus the number list): absolute receive
//!   window, `rnext`, timestamp and the list of acknowledged sequence
//!   numbers;
//! - ping/terminate (commands 3/2, 16 bytes): `snext`, `rnext`, peer RTO.
//!
//! The obfuscation and AEAD layout follows Xray/v2ray mKCP: an optional fake
//! header in front (`srtp` is the supported one) and, when a `seed` is
//! configured, AES-128-GCM with a random nonce prepended and a key derived
//! from `SHA-256(seed)[..16]`.
//!
//! Reliability (ARQ, ACK, retransmission, windows) is KCP's job; the UDP
//! socket is only a datagram pipe. The async stream owns a task that runs the
//! KCP state machine on a fixed tick, reads and writes the socket, and moves
//! payload between KCP and the bounded front-end channels. Those channels
//! provide backpressure: when the peer stops acknowledging, the write side
//! stops accepting new bytes instead of growing memory.
//!
//! KCP here is a byte stream: Xray data segments carry no fragment index, so
//! a message is simply split into MSS-sized chunks and reassembled in
//! sequence order. Without a seed Xray applies a legacy FNV authenticator
//! (finalmask `mkcp-legacy` / `original`) that this module does not
//! implement; plaintext mKCP is only usable against our own peers.
//!
//! Xray 26.10.31 still accepts `kcpSettings.header` and `kcpSettings.seed`
//! but no longer applies them: the header and AEAD are `mkcp-legacy` masks in
//! `streamSettings.finalmask.udp` (and the mask order in that JSON is
//! outermost-last). `svwin-proto` keeps parsing the legacy `kcpSettings`
//! fields for compatibility with existing subscriptions; a peer running a
//! current Xray must configure the equivalent finalmask explicitly.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use bytes::Bytes;
use sha2::{Digest, Sha256};
use svwin_proto::config::{Endpoint, MkcpHeader, MkcpOptions};
use svwin_transport::protect::{ProtectError, SocketProtector};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UdpSocket, lookup_host};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors of the mKCP transport.
#[derive(Debug, thiserror::Error)]
pub enum MkcpError {
    /// UDP socket or stream I/O failure.
    #[error("mKCP I/O error: {0}")]
    Io(#[from] io::Error),
    /// The UDP socket could not be excluded from the VPN tunnel.
    #[error("mKCP socket protection failed: {0}")]
    Protect(#[from] ProtectError),
    /// The configured header obfuscation is known but not implemented.
    #[error("mKCP header obfuscation {0:?} is not supported")]
    UnsupportedHeader(&'static str),
    /// The configured packet security is known but not implemented.
    #[error("mKCP security {0:?} is not supported")]
    UnsupportedSecurity(&'static str),
    /// The configuration cannot be applied.
    #[error("mKCP configuration error: {0}")]
    Config(&'static str),
    /// AEAD decryption or encryption failed.
    #[error("mKCP authentication failed")]
    Auth,
    /// No acknowledgement arrived for too long.
    #[error("mKCP session timed out")]
    Timeout,
    /// The session was shut down.
    #[error("mKCP session closed")]
    Closed,
}

impl MkcpError {
    /// Converts into an [`io::Error`] preserving the useful [`io::ErrorKind`].
    pub fn into_io(self) -> io::Error {
        let kind = match &self {
            Self::Timeout => io::ErrorKind::TimedOut,
            Self::Closed => io::ErrorKind::BrokenPipe,
            Self::Io(err) => err.kind(),
            Self::Protect(_) => io::ErrorKind::PermissionDenied,
            Self::Auth => io::ErrorKind::InvalidData,
            Self::UnsupportedHeader(_) | Self::UnsupportedSecurity(_) | Self::Config(_) => {
                io::ErrorKind::InvalidInput
            }
        };
        io::Error::new(kind, self)
    }
}

/// Errors of the KCP state machine.
///
/// A malformed segment is a property of the network input, never a panic: the
/// session drops the datagram and keeps going.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum KcpError {
    #[error("KCP packet is shorter than one segment")]
    ShortPacket,
    #[error("KCP conversation mismatch")]
    ConvMismatch,
}

// ---------------------------------------------------------------------------
// Segment format (Xray's rewritten KCP)
// ---------------------------------------------------------------------------

/// ACK segment: acknowledges a list of received sequence numbers.
const CMD_ACK: u8 = 0;
/// Data segment: payload with sequence and acknowledgement numbers.
const CMD_DATA: u8 = 1;
/// Terminate segment: the peer is closing the connection.
const CMD_TERMINATE: u8 = 2;
/// Ping segment: keepalive carrying both directions' next numbers.
const CMD_PING: u8 = 3;

/// Option bit set on segments sent while the sender is closing.
const OPTION_CLOSE: u8 = 1;

/// Fixed bytes of a data segment: conv(2) cmd(1) option(1) ts(4) sn(4)
/// una(4) len(2).
const DATA_OVERHEAD: usize = 18;
/// Fixed bytes of an ACK segment, before the acknowledged number list.
const ACK_OVERHEAD: usize = 17;
/// Maximum acknowledged numbers in one ACK segment: the count field is a u8
/// and Xray's own `ackNumberLimit` is 128.
const ACK_NUMBER_LIMIT: usize = 128;
/// Bytes of a command-only (ping/terminate) segment.
const CMD_OVERHEAD: usize = 16;

const RTO_NDL: u32 = 30;
const RTO_MIN: u32 = 100;
const RTO_DEF: u32 = 200;
const RTO_MAX: u32 = 60_000;
const ASK_SEND: u32 = 1;
const WND_SND: u32 = 32;
const WND_RCV: u32 = 128;
const MTU_DEF: usize = 1400;
const INTERVAL: u32 = 100;
const DEADLINK: u32 = 20;
const THRESH_INIT: u32 = 2;
const THRESH_MIN: u32 = 2;
const PROBE_INIT: u32 = 5_000;
const PROBE_LIMIT: u32 = 120_000;
const FASTACK_LIMIT: i32 = 5;

/// `later - earlier` in wrapping 32-bit milliseconds, as a signed distance.
fn timediff(later: u32, earlier: u32) -> i32 {
    later.wrapping_sub(earlier) as i32
}

fn imin(a: u32, b: u32) -> u32 {
    if a <= b { a } else { b }
}

fn imax(a: u32, b: u32) -> u32 {
    if a >= b { a } else { b }
}

fn ibound(lower: u32, middle: u32, upper: u32) -> u32 {
    imin(imax(lower, middle), upper)
}

/// Bounds-checked big-endian reader over one datagram.
struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn u8(&mut self) -> Option<u8> {
        let value = *self.data.get(self.position)?;
        self.position += 1;
        Some(value)
    }

    fn u16(&mut self) -> Option<u16> {
        let bytes = self.data.get(self.position..self.position + 2)?;
        self.position += 2;
        bytes.try_into().ok().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.data.get(self.position..self.position + 4)?;
        self.position += 4;
        bytes.try_into().ok().map(u32::from_be_bytes)
    }

    fn bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        let bytes = self
            .data
            .get(self.position..self.position.checked_add(length)?)?;
        self.position += length;
        Some(bytes)
    }

    fn rest(&self) -> &'a [u8] {
        self.data.get(self.position..).unwrap_or_default()
    }
}

/// One decoded KCP segment.
#[derive(Debug, Clone, PartialEq, Eq)]
enum WireSegment {
    Data(DataSegment),
    Ack(AckSegment),
    Cmd(CmdSegment),
}

/// Data segment: `ts`, `sn`, `una` and a u16-length payload.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DataSegment {
    conv: u16,
    option: u8,
    ts: u32,
    sn: u32,
    una: u32,
    data: Vec<u8>,
}

/// Writes one data segment without copying the payload.
fn encode_data(out: &mut Vec<u8>, conv: u16, option: u8, ts: u32, sn: u32, una: u32, data: &[u8]) {
    out.extend_from_slice(&conv.to_be_bytes());
    out.push(CMD_DATA);
    out.push(option);
    out.extend_from_slice(&ts.to_be_bytes());
    out.extend_from_slice(&sn.to_be_bytes());
    out.extend_from_slice(&una.to_be_bytes());
    let length = u16::try_from(data.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(data.get(..usize::from(length)).unwrap_or_default());
}

/// ACK segment: absolute receive window, `rnext`, timestamp, number list.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AckSegment {
    conv: u16,
    option: u8,
    wnd: u32,
    rnext: u32,
    ts: u32,
    numbers: Vec<u32>,
}

impl AckSegment {
    /// Numbers that fit into the u8 count field.
    fn count(&self) -> usize {
        self.numbers.len().min(usize::from(u8::MAX))
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.conv.to_be_bytes());
        out.push(CMD_ACK);
        out.push(self.option);
        out.extend_from_slice(&self.wnd.to_be_bytes());
        out.extend_from_slice(&self.rnext.to_be_bytes());
        out.extend_from_slice(&self.ts.to_be_bytes());
        let count = self.count();
        out.push(u8::try_from(count).unwrap_or(u8::MAX));
        for number in self.numbers.iter().take(count) {
            out.extend_from_slice(&number.to_be_bytes());
        }
    }

    fn wire_len(&self) -> usize {
        ACK_OVERHEAD + 4 * self.count()
    }
}

/// Ping or terminate segment.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CmdSegment {
    conv: u16,
    cmd: u8,
    option: u8,
    snext: u32,
    rnext: u32,
    rto: u32,
}

impl CmdSegment {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.conv.to_be_bytes());
        out.push(self.cmd);
        out.push(self.option);
        out.extend_from_slice(&self.snext.to_be_bytes());
        out.extend_from_slice(&self.rnext.to_be_bytes());
        out.extend_from_slice(&self.rto.to_be_bytes());
    }
}

/// Splits one datagram into `(segment, rest)`; `None` on a truncated or
/// unknown segment.
fn decode_segment(data: &[u8]) -> Option<(WireSegment, &[u8])> {
    let mut reader = Reader::new(data);
    let conv = reader.u16()?;
    let cmd = reader.u8()?;
    let option = reader.u8()?;
    let segment = match cmd {
        CMD_DATA => {
            let ts = reader.u32()?;
            let sn = reader.u32()?;
            let una = reader.u32()?;
            let length = usize::from(reader.u16()?);
            let payload = reader.bytes(length)?;
            WireSegment::Data(DataSegment {
                conv,
                option,
                ts,
                sn,
                una,
                data: payload.to_vec(),
            })
        }
        CMD_ACK => {
            let wnd = reader.u32()?;
            let rnext = reader.u32()?;
            let ts = reader.u32()?;
            let count = usize::from(reader.u8()?);
            let mut numbers = Vec::with_capacity(count);
            for _ in 0..count {
                numbers.push(reader.u32()?);
            }
            WireSegment::Ack(AckSegment {
                conv,
                option,
                wnd,
                rnext,
                ts,
                numbers,
            })
        }
        CMD_TERMINATE | CMD_PING => {
            let snext = reader.u32()?;
            let rnext = reader.u32()?;
            let rto = reader.u32()?;
            WireSegment::Cmd(CmdSegment {
                conv,
                cmd,
                option,
                snext,
                rnext,
                rto,
            })
        }
        _ => return None,
    };
    Some((segment, reader.rest()))
}

/// One payload segment plus the ARQ bookkeeping kept per segment.
#[derive(Debug, Clone)]
struct Segment {
    sn: u32,
    data: Vec<u8>,
    ts: u32,
    resendts: u32,
    rto: u32,
    fastack: u32,
    xmit: u32,
}

// ---------------------------------------------------------------------------
// KCP state machine (port of skywind3000/ikcp semantics)
// ---------------------------------------------------------------------------

/// Knobs of one KCP endpoint.
#[derive(Debug, Clone, Copy)]
struct KcpParams {
    conv: u16,
    mtu: usize,
    interval: u32,
    snd_wnd: u32,
    rcv_wnd: u32,
    nodelay: bool,
    fast_resend: i32,
    congestion: bool,
}

/// One side of a KCP session.
///
/// The state machine is pure (no I/O): [`Kcp::input`] consumes received
/// segments, [`Kcp::send`] queues payload, [`Kcp::update`] drives timers and
/// retransmission, and [`Kcp::take_output`] drains the segments that must be
/// written to the peer.
struct Kcp {
    conv: u16,
    mtu: usize,
    mss: usize,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    ts_probe: u32,
    probe_wait: u32,
    snd_wnd: u32,
    rcv_wnd: u32,
    /// Absolute upper edge of the peer's receive window (`ReceivingWindow` in
    /// an ACK); the usable window is `rmt_next - snd_una`.
    rmt_next: u32,
    cwnd: u32,
    incr: u32,
    probe: u32,
    snd_queue: VecDeque<Segment>,
    rcv_queue: VecDeque<Segment>,
    snd_buf: VecDeque<Segment>,
    rcv_buf: VecDeque<Segment>,
    acklist: Vec<(u32, u32)>,
    rx_srtt: i32,
    rx_rttval: i32,
    rx_rto: i32,
    rx_minrto: i32,
    current: u32,
    interval: u32,
    ts_flush: u32,
    nodelay: bool,
    updated: bool,
    ssthresh: u32,
    fastresend: i32,
    fastlimit: i32,
    nocwnd: bool,
    dead_link: u32,
    dead: bool,
    /// The peer sent a terminate segment or the close option.
    peer_closed: bool,
    /// We are closing: outgoing segments carry the close option.
    closing: bool,
    /// A terminate segment is queued for the next flush.
    terminate_pending: bool,
    output: Vec<Vec<u8>>,
}

impl Kcp {
    fn new(params: KcpParams) -> Self {
        let mtu = params.mtu.max(50);
        let interval = params.interval.clamp(10, 5000);
        Self {
            conv: params.conv,
            mtu,
            mss: mtu.saturating_sub(DATA_OVERHEAD).max(1),
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            ts_probe: 0,
            probe_wait: 0,
            snd_wnd: params.snd_wnd.max(1),
            rcv_wnd: params.rcv_wnd.max(8),
            // Xray starts its peer window at 32 and raises it from ACKs.
            rmt_next: 32,
            cwnd: 0,
            incr: 0,
            probe: 0,
            snd_queue: VecDeque::new(),
            rcv_queue: VecDeque::new(),
            snd_buf: VecDeque::new(),
            rcv_buf: VecDeque::new(),
            acklist: Vec::new(),
            rx_srtt: 0,
            rx_rttval: 0,
            rx_rto: RTO_DEF as i32,
            rx_minrto: if params.nodelay {
                RTO_NDL as i32
            } else {
                RTO_MIN as i32
            },
            current: 0,
            interval,
            ts_flush: interval,
            nodelay: params.nodelay,
            updated: false,
            ssthresh: THRESH_INIT,
            fastresend: params.fast_resend,
            fastlimit: FASTACK_LIMIT,
            nocwnd: !params.congestion,
            dead_link: DEADLINK,
            dead: false,
            peer_closed: false,
            closing: false,
            terminate_pending: false,
            output: Vec::new(),
        }
    }

    /// Whether another payload chunk fits into the send queues.
    fn can_accept(&self, limit: usize) -> bool {
        self.snd_queue.len().saturating_add(self.snd_buf.len()) < limit
    }

    /// Number of payload segments not yet acknowledged.
    fn wait_snd(&self) -> usize {
        self.snd_queue.len().saturating_add(self.snd_buf.len())
    }

    fn is_dead(&self) -> bool {
        self.dead
    }

    /// The peer asked to close; the session should drain and stop.
    fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// Marks the connection as closing: every outgoing segment carries the
    /// close option so the peer stops sending.
    fn begin_close(&mut self) {
        self.closing = true;
    }

    /// Queues a terminate segment for the next flush.
    fn request_terminate(&mut self) {
        self.terminate_pending = true;
    }

    /// Usable send window advertised by the peer.
    fn remote_window(&self) -> u32 {
        self.rmt_next.wrapping_sub(self.snd_una)
    }

    /// Asks the next flush to send a window probe (also used as a keepalive).
    fn request_probe(&mut self) {
        self.probe |= ASK_SEND;
    }

    fn take_output(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.output)
    }

    /// Queues payload, splitting it into MSS-sized stream chunks.
    fn send(&mut self, data: &[u8]) {
        for chunk in data.chunks(self.mss) {
            self.snd_queue.push_back(Segment {
                sn: 0,
                data: chunk.to_vec(),
                ts: 0,
                resendts: 0,
                rto: 0,
                fastack: 0,
                xmit: 0,
            });
        }
    }

    /// Takes the next in-order chunk out of the receive queue.
    fn recv(&mut self) -> Option<Vec<u8>> {
        let segment = self.rcv_queue.pop_front()?;
        self.move_rcv_buf();
        Some(segment.data)
    }

    /// Whether reassembled data is still waiting for the reader.
    fn has_recv_data(&self) -> bool {
        !self.rcv_queue.is_empty()
    }

    fn move_rcv_buf(&mut self) {
        while let Some(front) = self.rcv_buf.front() {
            if front.sn != self.rcv_nxt
                || u32::try_from(self.rcv_queue.len()).unwrap_or(u32::MAX) >= self.rcv_wnd
            {
                break;
            }
            let Some(segment) = self.rcv_buf.pop_front() else {
                break;
            };
            self.rcv_queue.push_back(segment);
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
        }
    }

    /// Consumes one UDP payload that may contain several segments.
    fn input(&mut self, mut data: &[u8]) -> Result<(), KcpError> {
        let prev_una = self.snd_una;
        let mut maxack = 0u32;
        let mut latest_ts = 0u32;
        let mut acked = false;

        loop {
            if data.is_empty() {
                break;
            }
            let Some((segment, rest)) = decode_segment(data) else {
                return Err(KcpError::ShortPacket);
            };
            match segment {
                WireSegment::Data(segment) => {
                    if segment.conv != self.conv {
                        return Err(KcpError::ConvMismatch);
                    }
                    if segment.option & OPTION_CLOSE != 0 {
                        self.peer_closed = true;
                    }
                    // SendingNext is the peer's first unacknowledged *sent*
                    // segment: the ACKs below it reached the peer and can be
                    // dropped. It says nothing about our own send buffer.
                    self.acklist
                        .retain(|(sn, _)| timediff(*sn, segment.una) >= 0);
                    if timediff(segment.sn, self.rcv_nxt.wrapping_add(self.rcv_wnd)) < 0 {
                        self.acklist.push((segment.sn, segment.ts));
                        if timediff(segment.sn, self.rcv_nxt) >= 0 {
                            let buffered = Segment {
                                sn: segment.sn,
                                data: segment.data,
                                ts: segment.ts,
                                resendts: 0,
                                rto: 0,
                                fastack: 0,
                                xmit: 0,
                            };
                            self.parse_data(buffered);
                        }
                    }
                }
                WireSegment::Ack(segment) => {
                    if segment.conv != self.conv {
                        return Err(KcpError::ConvMismatch);
                    }
                    if segment.option & OPTION_CLOSE != 0 {
                        self.peer_closed = true;
                    }
                    // An ACK without numbers only carries the cumulative
                    // ReceivingNext and window; a timestamp of 0 is not an
                    // RTT sample.
                    let rtt = timediff(self.current, segment.ts);
                    if !segment.numbers.is_empty() && (0..10_000).contains(&rtt) {
                        self.update_ack(rtt);
                    }
                    if timediff(segment.wnd, self.rmt_next) > 0 {
                        self.rmt_next = segment.wnd;
                    }
                    self.parse_una(segment.rnext);
                    for number in &segment.numbers {
                        self.parse_ack(*number);
                        if !acked || timediff(*number, maxack) > 0 {
                            acked = true;
                            maxack = *number;
                            latest_ts = segment.ts;
                        }
                    }
                    self.shrink_buf();
                }
                WireSegment::Cmd(segment) => {
                    if segment.conv != self.conv {
                        return Err(KcpError::ConvMismatch);
                    }
                    if segment.cmd == CMD_TERMINATE || segment.option & OPTION_CLOSE != 0 {
                        self.peer_closed = true;
                    }
                    // ReceivingNext is the peer's next expected number from
                    // us (cumulative ACK of our sent segments); SendingNext is
                    // its first unacknowledged sent segment (drops our ACKs).
                    self.parse_una(segment.rnext);
                    self.acklist
                        .retain(|(sn, _)| timediff(*sn, segment.snext) >= 0);
                    self.shrink_buf();
                }
            }
            data = rest;
        }

        if acked {
            self.parse_fastack(maxack, latest_ts);
        }

        let rmt_wnd = self.remote_window();
        if timediff(self.snd_una, prev_una) > 0 && self.cwnd < rmt_wnd {
            let mss = u32::try_from(self.mss).unwrap_or(u32::MAX);
            if self.cwnd < self.ssthresh {
                self.cwnd = self.cwnd.saturating_add(1);
                self.incr = self.incr.wrapping_add(mss);
            } else {
                if self.incr < mss {
                    self.incr = mss;
                }
                self.incr = self
                    .incr
                    .wrapping_add(mss.wrapping_mul(mss) / self.incr.max(1) + mss / 16);
                if self.cwnd.saturating_add(1).wrapping_mul(mss) <= self.incr {
                    self.cwnd = self.incr.wrapping_add(mss.saturating_sub(1)) / mss.max(1);
                }
            }
            if self.cwnd > rmt_wnd {
                self.cwnd = rmt_wnd;
                self.incr = rmt_wnd.wrapping_mul(mss);
            }
        }
        Ok(())
    }

    fn parse_una(&mut self, una: u32) {
        while let Some(front) = self.snd_buf.front() {
            if timediff(una, front.sn) <= 0 {
                break;
            }
            self.snd_buf.pop_front();
        }
    }

    fn parse_ack(&mut self, sn: u32) {
        if timediff(sn, self.snd_una) < 0 || timediff(sn, self.snd_nxt) >= 0 {
            return;
        }
        if let Some(position) = self.snd_buf.iter().position(|segment| segment.sn == sn) {
            self.snd_buf.remove(position);
        }
    }

    fn parse_fastack(&mut self, sn: u32, ts: u32) {
        if timediff(sn, self.snd_una) < 0 || timediff(sn, self.snd_nxt) >= 0 {
            return;
        }
        for segment in &mut self.snd_buf {
            if timediff(sn, segment.sn) < 0 {
                break;
            }
            if sn != segment.sn && timediff(ts, segment.ts) >= 0 {
                segment.fastack = segment.fastack.saturating_add(1);
            }
        }
    }

    fn parse_data(&mut self, segment: Segment) {
        let sn = segment.sn;
        if timediff(sn, self.rcv_nxt.wrapping_add(self.rcv_wnd)) >= 0
            || timediff(sn, self.rcv_nxt) < 0
        {
            return;
        }
        let mut repeat = false;
        let mut insert_at = self.rcv_buf.len();
        for (index, buffered) in self.rcv_buf.iter().enumerate().rev() {
            if buffered.sn == sn {
                repeat = true;
                break;
            }
            if timediff(sn, buffered.sn) > 0 {
                insert_at = index + 1;
                break;
            }
            insert_at = index;
        }
        if !repeat {
            self.rcv_buf.insert(insert_at, segment);
        }
        self.move_rcv_buf();
    }

    fn shrink_buf(&mut self) {
        self.snd_una = match self.snd_buf.front() {
            Some(segment) => segment.sn,
            None => self.snd_nxt,
        };
    }

    /// RFC 6298 estimator.
    ///
    /// `rtt` comes from the `ts` field of an ACK, i.e. from the network, so it
    /// can be any `i32`. Every product is computed in `i64` and clamped: a
    /// hostile timestamp must not overflow (debug panic, release wrap).
    fn update_ack(&mut self, rtt: i32) {
        let rtt = i64::from(rtt.max(0));
        if self.rx_srtt == 0 {
            self.rx_srtt = i32::try_from(rtt).unwrap_or(i32::MAX);
            self.rx_rttval = i32::try_from(rtt / 2).unwrap_or(i32::MAX);
        } else {
            let srtt = i64::from(self.rx_srtt);
            let rttval = i64::from(self.rx_rttval);
            let delta = (rtt - srtt).abs();
            self.rx_rttval = i32::try_from((3 * rttval + delta) / 4).unwrap_or(i32::MAX);
            self.rx_srtt = i32::try_from((7 * srtt + rtt) / 8).unwrap_or(i32::MAX);
            if self.rx_srtt < 1 {
                self.rx_srtt = 1;
            }
        }
        let interval = i64::from(self.interval);
        let rto = i64::from(self.rx_srtt) + interval.max(4 * i64::from(self.rx_rttval));
        let rto = u32::try_from(rto.clamp(0, i64::from(u32::MAX))).unwrap_or(u32::MAX);
        self.rx_rto = i32::try_from(ibound(self.rx_minrto.max(0) as u32, rto, RTO_MAX))
            .unwrap_or(RTO_MAX as i32);
    }

    /// Advances timers; flushes every `interval` milliseconds or on demand.
    fn update(&mut self, current: u32) {
        self.current = current;
        if !self.updated {
            self.updated = true;
            self.ts_flush = current;
        }
        let mut slap = timediff(current, self.ts_flush);
        if !(-10_000..10_000).contains(&slap) {
            self.ts_flush = current;
            slap = 0;
        }
        if slap >= 0 {
            self.ts_flush = self.ts_flush.wrapping_add(self.interval);
            if timediff(current, self.ts_flush) >= 0 {
                self.ts_flush = current.wrapping_add(self.interval);
            }
            self.flush();
        }
    }

    fn flush(&mut self) {
        if !self.updated {
            return;
        }
        let current = self.current;
        let prior_cwnd = self.cwnd;
        let mtu = self.mtu;
        let conv = self.conv;
        let una = self.snd_una;
        let rnext = self.rcv_nxt;
        let option = if self.closing { OPTION_CLOSE } else { 0 };
        let mut packet: Vec<u8> = Vec::with_capacity(mtu);
        let mut packets: Vec<Vec<u8>> = Vec::new();

        // ACKs first: they unblock the peer's send window. One ACK segment
        // carries as many acknowledged numbers as fit into the MTU.
        let acks = std::mem::take(&mut self.acklist);
        let per_ack = (mtu.saturating_sub(ACK_OVERHEAD) / 4).clamp(1, ACK_NUMBER_LIMIT);
        for chunk in acks.chunks(per_ack) {
            let mut ts = 0u32;
            let mut numbers = Vec::with_capacity(chunk.len());
            for (sn, ats) in chunk {
                numbers.push(*sn);
                if timediff(*ats, ts) > 0 {
                    ts = *ats;
                }
            }
            let ack = AckSegment {
                conv,
                option,
                // Xray's ACK window is absolute: next acceptable number.
                wnd: rnext.wrapping_add(self.rcv_wnd),
                rnext,
                ts,
                numbers,
            };
            let need = ack.wire_len();
            if !packet.is_empty() && packet.len().saturating_add(need) > mtu {
                packets.push(std::mem::take(&mut packet));
            }
            ack.encode(&mut packet);
        }

        // Window probes when the peer advertised a zero window.
        if self.remote_window() == 0 {
            if self.probe_wait == 0 {
                self.probe_wait = PROBE_INIT;
                self.ts_probe = current.wrapping_add(self.probe_wait);
            } else if timediff(current, self.ts_probe) >= 0 {
                if self.probe_wait < PROBE_INIT {
                    self.probe_wait = PROBE_INIT;
                }
                self.probe_wait = self.probe_wait.saturating_add(self.probe_wait / 2);
                if self.probe_wait > PROBE_LIMIT {
                    self.probe_wait = PROBE_LIMIT;
                }
                self.ts_probe = current.wrapping_add(self.probe_wait);
                self.probe |= ASK_SEND;
            }
        } else {
            self.ts_probe = 0;
            self.probe_wait = 0;
        }

        if self.probe != 0 || self.terminate_pending {
            let cmd = if self.terminate_pending {
                CMD_TERMINATE
            } else {
                CMD_PING
            };
            if !packet.is_empty() && packet.len().saturating_add(CMD_OVERHEAD) > mtu {
                packets.push(std::mem::take(&mut packet));
            }
            CmdSegment {
                conv,
                cmd,
                option,
                snext: una,
                rnext,
                rto: u32::try_from(self.rx_rto.max(0)).unwrap_or(RTO_DEF),
            }
            .encode(&mut packet);
            self.probe = 0;
            self.terminate_pending = false;
        }

        // Effective send window: our own limit, the peer's advertised window
        // and (unless disabled) the congestion window.
        let mut cwnd = imin(self.snd_wnd, self.remote_window());
        if !self.nocwnd {
            cwnd = imin(self.cwnd, cwnd);
        }

        // Move payload from the application queue into the ARQ buffer.
        while timediff(self.snd_nxt, self.snd_una.wrapping_add(cwnd)) < 0 {
            let Some(mut segment) = self.snd_queue.pop_front() else {
                break;
            };
            segment.sn = self.snd_nxt;
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            segment.ts = current;
            segment.resendts = current;
            segment.rto = u32::try_from(self.rx_rto.max(0)).unwrap_or(RTO_DEF);
            segment.fastack = 0;
            segment.xmit = 0;
            self.snd_buf.push_back(segment);
        }

        let resent = if self.fastresend > 0 {
            u32::try_from(self.fastresend).unwrap_or(0)
        } else {
            u32::MAX
        };
        let rtomin = if self.nodelay {
            0
        } else {
            u32::try_from(self.rx_rto.max(0)).unwrap_or(0) >> 3
        };
        let rx_rto = u32::try_from(self.rx_rto.max(0)).unwrap_or(RTO_DEF);
        let nodelay = self.nodelay;
        let fastlimit = self.fastlimit;
        let dead_link = self.dead_link;
        let mut change = 0u32;
        let mut lost = false;
        let mut dead = false;

        for segment in &mut self.snd_buf {
            let mut needsend = false;
            if segment.xmit == 0 {
                needsend = true;
                segment.xmit = 1;
                segment.rto = rx_rto;
                segment.resendts = current.wrapping_add(segment.rto).wrapping_add(rtomin);
            } else if timediff(current, segment.resendts) >= 0 {
                needsend = true;
                segment.xmit = segment.xmit.saturating_add(1);
                if nodelay {
                    let step = segment.rto;
                    segment.rto = segment.rto.saturating_add(step / 2);
                } else {
                    segment.rto = segment.rto.saturating_add(imax(segment.rto, rx_rto));
                }
                segment.resendts = current.wrapping_add(segment.rto);
                lost = true;
            } else if segment.fastack >= resent
                && (i32::try_from(segment.xmit).unwrap_or(i32::MAX) <= fastlimit || fastlimit <= 0)
            {
                needsend = true;
                segment.xmit = segment.xmit.saturating_add(1);
                segment.fastack = 0;
                segment.resendts = current.wrapping_add(segment.rto);
                change = change.saturating_add(1);
            }

            if !needsend {
                continue;
            }
            segment.ts = current;
            let need = DATA_OVERHEAD.saturating_add(segment.data.len());
            if !packet.is_empty() && packet.len().saturating_add(need) > mtu {
                packets.push(std::mem::take(&mut packet));
            }
            encode_data(
                &mut packet,
                conv,
                option,
                segment.ts,
                segment.sn,
                una,
                &segment.data,
            );
            if segment.xmit >= dead_link {
                dead = true;
            }
        }
        if dead {
            self.dead = true;
        }
        if !packet.is_empty() {
            packets.push(packet);
        }
        self.output.extend(packets);

        if change > 0 {
            let inflight = self.snd_nxt.wrapping_sub(self.snd_una);
            self.ssthresh = imax(inflight / 2, THRESH_MIN);
            self.cwnd = self.ssthresh.saturating_add(resent);
            self.incr = self
                .cwnd
                .wrapping_mul(u32::try_from(self.mss).unwrap_or(u32::MAX));
        }
        if lost {
            self.ssthresh = imax(prior_cwnd / 2, THRESH_MIN);
            self.cwnd = 1;
            self.incr = u32::try_from(self.mss).unwrap_or(u32::MAX);
        }
        if self.cwnd < 1 {
            self.cwnd = 1;
            self.incr = u32::try_from(self.mss).unwrap_or(u32::MAX);
        }
    }
}

// ---------------------------------------------------------------------------
// Packet obfuscation + AEAD
// ---------------------------------------------------------------------------

/// Magic of Xray's SRTP header.
///
/// The finalmask SRTP header of Xray 26.10.31 serializes a zero magic and a
/// per-packet counter (`transport/internet/finalmask/mkcp/header/header_srtp.go`);
/// older v2fly builds used `0xB5E8` there. The receiver ignores these bytes,
/// so the value only matters for golden-vector tests.
const SRTP_MAGIC: u16 = 0;
/// AES-GCM nonce length.
const NONCE_LEN: usize = 12;

/// Header obfuscation and AEAD of mKCP packets.
struct PacketCodec {
    header: MkcpHeader,
    srtp_number: u16,
    cipher: Option<Aes128Gcm>,
}

impl PacketCodec {
    fn new(header: MkcpHeader, key: Option<[u8; 16]>) -> Self {
        let cipher = key.map(|key| Aes128Gcm::new(&key.into()));
        Self {
            header,
            srtp_number: 0,
            cipher,
        }
    }

    fn seal(&mut self, payload: &[u8]) -> Result<Vec<u8>, MkcpError> {
        let mut out = Vec::with_capacity(
            payload
                .len()
                .saturating_add(NONCE_LEN)
                .saturating_add(16)
                .saturating_add(4),
        );
        match self.header {
            MkcpHeader::None => {}
            MkcpHeader::Srtp => {
                self.srtp_number = self.srtp_number.wrapping_add(1);
                out.extend_from_slice(&SRTP_MAGIC.to_be_bytes());
                out.extend_from_slice(&self.srtp_number.to_be_bytes());
            }
            ref other => return Err(MkcpError::UnsupportedHeader(other.name())),
        }
        match &self.cipher {
            Some(cipher) => {
                let mut nonce = [0u8; NONCE_LEN];
                getrandom::fill(&mut nonce).map_err(|_| MkcpError::Config("random nonce"))?;
                let ciphertext = cipher
                    .encrypt(&Nonce::from(nonce), payload)
                    .map_err(|_| MkcpError::Auth)?;
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&ciphertext);
            }
            None => out.extend_from_slice(payload),
        }
        Ok(out)
    }

    fn open(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let body = match self.header {
            MkcpHeader::None => packet,
            MkcpHeader::Srtp => packet.get(4..)?,
            _ => return None,
        };
        match &self.cipher {
            Some(cipher) => {
                let nonce: [u8; NONCE_LEN] = body.get(..NONCE_LEN)?.try_into().ok()?;
                let ciphertext = body.get(NONCE_LEN..)?;
                cipher.decrypt(&Nonce::from(nonce), ciphertext).ok()
            }
            None => Some(body.to_vec()),
        }
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Runtime configuration of one mKCP stream.
///
/// [`MkcpConfig::from_options`] converts the parsed Xray configuration into
/// this shape; tests and the server-side mock build it directly.
#[derive(Debug, Clone)]
pub struct MkcpConfig {
    /// KCP conversation id (u16 on the wire); both peers must agree or every
    /// segment is dropped.
    pub conv: u16,
    /// KCP MTU (plaintext segment buffer size, without obfuscation/AEAD).
    pub mtu: usize,
    /// KCP update interval.
    pub interval: Duration,
    /// Send window in segments.
    pub snd_wnd: u32,
    /// Receive window in segments.
    pub rcv_wnd: u32,
    /// KCP nodelay mode (fast RTO).
    pub nodelay: bool,
    /// Fast-resend threshold; `0` disables it.
    pub fast_resend: i32,
    /// Enable KCP congestion control.
    pub congestion: bool,
    /// Header obfuscation.
    pub header: MkcpHeader,
    /// AES-128-GCM key; `None` sends plaintext KCP.
    pub key: Option<[u8; 16]>,
    /// Send a window probe when nothing went out for this long, so an idle
    /// session keeps its NAT mapping and can notice a dead peer.
    pub keepalive: Duration,
    /// Close the session when the peer stays silent this long while data or a
    /// keepalive probe is waiting for an answer.
    pub idle_timeout: Duration,
    /// Maximum segments queued in KCP before writes stall.
    pub snd_queue_limit: usize,
    /// Capacity of the write channel in segments.
    pub snd_channel: usize,
    /// Capacity of the read channel in messages.
    pub rcv_channel: usize,
}

impl Default for MkcpConfig {
    fn default() -> Self {
        Self {
            conv: 0,
            mtu: MTU_DEF,
            interval: Duration::from_millis(u64::from(INTERVAL)),
            snd_wnd: WND_SND,
            rcv_wnd: WND_RCV,
            nodelay: true,
            fast_resend: 2,
            congestion: false,
            header: MkcpHeader::None,
            key: None,
            keepalive: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(30),
            snd_queue_limit: 256,
            snd_channel: 32,
            rcv_channel: 32,
        }
    }
}

impl MkcpConfig {
    /// Converts the parsed Xray `kcpSettings`.
    ///
    /// # Errors
    ///
    /// [`MkcpError::UnsupportedHeader`] for a header type the transport does
    /// not implement.
    pub fn from_options(options: &MkcpOptions) -> Result<Self, MkcpError> {
        if !matches!(options.header, MkcpHeader::None | MkcpHeader::Srtp) {
            return Err(MkcpError::UnsupportedHeader(options.header.name()));
        }
        let key = match &options.seed {
            Some(seed) => Some(derive_key(seed.expose())?),
            None => None,
        };
        let mut conv = [0u8; 2];
        getrandom::fill(&mut conv).map_err(|_| MkcpError::Config("random conversation id"))?;

        let mtu = usize::from(options.mtu).max(50);
        let mtu_u32 = u32::try_from(mtu).unwrap_or(u32::MAX);
        let tti = options.tti.clamp(10, 5000);
        let ticks = 1000 / tti;
        let snd_wnd =
            (options.uplink_capacity.saturating_mul(1024 * 1024) / mtu_u32.max(1) / ticks.max(1))
                .clamp(8, 1024);
        let rcv_wnd =
            (options.downlink_capacity.saturating_mul(1024 * 1024) / mtu_u32.max(1) / ticks.max(1))
                .clamp(WND_RCV, 4096);
        let snd_queue_limit =
            usize::try_from(options.write_buffer_size.saturating_mul(1024 * 1024) / mtu_u32.max(1))
                .unwrap_or(256)
                .clamp(8, 4096);
        let rcv_channel =
            usize::try_from(options.read_buffer_size.saturating_mul(1024 * 1024) / mtu_u32.max(1))
                .unwrap_or(32)
                .clamp(8, 4096);

        Ok(Self {
            conv: u16::from_le_bytes(conv),
            mtu,
            interval: Duration::from_millis(u64::from(tti)),
            snd_wnd,
            rcv_wnd,
            nodelay: true,
            fast_resend: 2,
            congestion: options.congestion,
            header: options.header.clone(),
            key,
            keepalive: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(30),
            snd_queue_limit,
            snd_channel: 32,
            rcv_channel,
        })
    }

    fn validate(&self) -> Result<(), MkcpError> {
        if self.mtu < 50 {
            return Err(MkcpError::Config("MTU must be at least 50"));
        }
        if self.snd_queue_limit == 0 || self.snd_channel == 0 || self.rcv_channel == 0 {
            return Err(MkcpError::Config("queues must not be empty"));
        }
        if !matches!(self.header, MkcpHeader::None | MkcpHeader::Srtp) {
            return Err(MkcpError::UnsupportedHeader(self.header.name()));
        }
        Ok(())
    }
}

/// `SHA-256(seed)` truncated to an AES-128 key (Xray's `NewAEADAESGCMBasedOnSeed`).
fn derive_key(seed: &str) -> Result<[u8; 16], MkcpError> {
    let digest = Sha256::digest(seed.as_bytes());
    digest
        .get(..16)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(MkcpError::Config("seed digest"))
}

// ---------------------------------------------------------------------------
// Async stream
// ---------------------------------------------------------------------------

/// Entry point of the mKCP transport.
pub struct MkcpTransport;

impl MkcpTransport {
    /// Dials `endpoint` over UDP and starts a KCP session.
    ///
    /// # Errors
    ///
    /// Configuration, socket protection, resolution or bind failures.
    pub async fn connect(
        endpoint: &Endpoint,
        options: &MkcpOptions,
        protector: &dyn SocketProtector,
    ) -> Result<MkcpStream, MkcpError> {
        let config = MkcpConfig::from_options(options)?;
        MkcpStream::connect(endpoint, config, protector).await
    }
}

/// A reliable, ordered byte stream over UDP (KCP) with mKCP packet
/// obfuscation and AEAD.
pub struct MkcpStream {
    writer: Option<mpsc::Sender<Bytes>>,
    reader: mpsc::Receiver<Bytes>,
    /// Terminal error of the session, delivered after the data channel ends.
    /// A separate slot cannot be lost when the channel is full.
    error: Arc<Mutex<Option<MkcpError>>>,
    wake_slot: Arc<Mutex<Option<Waker>>>,
    close_notify: Arc<Notify>,
    /// Session loop iterations; a diagnostic for busy-loop regressions.
    rounds: Arc<AtomicU64>,
    shutdown: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
    leftover: Option<Bytes>,
    mss: usize,
    local: SocketAddr,
    peer: Option<SocketAddr>,
}

impl MkcpStream {
    /// Connects to `endpoint` and starts the KCP session.
    ///
    /// # Errors
    ///
    /// Configuration, resolution, socket protection or bind failures.
    pub async fn connect(
        endpoint: &Endpoint,
        config: MkcpConfig,
        protector: &dyn SocketProtector,
    ) -> Result<Self, MkcpError> {
        let socket = dial_udp(&endpoint.host, endpoint.port, protector).await?;
        Self::start(socket, config)
    }

    /// Connects to a resolved address; the host-side entry point for tests and
    /// non-Android callers.
    ///
    /// # Errors
    ///
    /// Configuration, bind or connect failures.
    pub async fn connect_addr(addr: SocketAddr, config: MkcpConfig) -> Result<Self, MkcpError> {
        let bind = match addr.ip() {
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = UdpSocket::bind(bind).await?;
        socket.connect(addr).await?;
        Self::start(socket, config)
    }

    /// Starts a session on an already-bound socket (the server side of the
    /// tests). The peer is learned from the first datagram.
    ///
    /// # Errors
    ///
    /// Configuration failures.
    pub fn from_socket(socket: UdpSocket, config: MkcpConfig) -> Result<Self, MkcpError> {
        Self::start(socket, config)
    }

    fn start(socket: UdpSocket, config: MkcpConfig) -> Result<Self, MkcpError> {
        config.validate()?;
        let local = socket.local_addr()?;
        let peer = socket.peer_addr().ok();
        let mss = config.mtu.saturating_sub(DATA_OVERHEAD).max(1);
        let kcp = Kcp::new(KcpParams {
            conv: config.conv,
            mtu: config.mtu,
            interval: u32::try_from(config.interval.as_millis()).unwrap_or(INTERVAL),
            snd_wnd: config.snd_wnd,
            rcv_wnd: config.rcv_wnd,
            nodelay: config.nodelay,
            fast_resend: config.fast_resend,
            congestion: config.congestion,
        });
        let (write_tx, write_rx) = mpsc::channel::<Bytes>(config.snd_channel);
        let (read_tx, read_rx) = mpsc::channel::<Bytes>(config.rcv_channel);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let wake_slot = Arc::new(Mutex::new(None::<Waker>));
        let error = Arc::new(Mutex::new(None::<MkcpError>));
        let close_notify = Arc::new(Notify::new());
        let rounds = Arc::new(AtomicU64::new(0));
        let task = tokio::spawn(run_session(
            socket,
            kcp,
            config,
            write_rx,
            read_tx,
            Arc::clone(&wake_slot),
            Arc::clone(&error),
            Arc::clone(&close_notify),
            Arc::clone(&rounds),
            shutdown_rx,
        ));
        Ok(Self {
            writer: Some(write_tx),
            reader: read_rx,
            error,
            wake_slot,
            close_notify,
            rounds,
            shutdown: Some(shutdown_tx),
            task: Some(task),
            leftover: None,
            mss,
            local,
            peer,
        })
    }

    /// Local UDP address of the session.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Peer UDP address when the socket was connected (the client side);
    /// `None` for a server socket, where the peer is learned by the session
    /// task from the first datagram.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer
    }

    /// Session loop iterations so far; a diagnostic for busy-loop
    /// regressions (a well-behaved session advances it once per timer tick).
    pub fn rounds(&self) -> u64 {
        self.rounds.load(Ordering::Relaxed)
    }
}

impl AsyncRead for MkcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(leftover) = this.leftover.take() {
            let n = leftover.len().min(buf.remaining());
            buf.put_slice(&leftover[..n]);
            if n < leftover.len() {
                this.leftover = Some(leftover.slice(n..));
            }
            return Poll::Ready(Ok(()));
        }
        match this.reader.poll_recv(cx) {
            Poll::Ready(Some(data)) => {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    this.leftover = Some(data.slice(n..));
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => {
                // The data channel is closed: report the terminal error once,
                // then EOF. The slot survives a full data channel.
                let error = this
                    .error
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                match error {
                    Some(error) => Poll::Ready(Err(error.into_io())),
                    None => Poll::Ready(Ok(())),
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for MkcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let len = buf.len().min(this.mss);
        let Some(writer) = this.writer.as_mut() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        match writer.try_send(Bytes::copy_from_slice(&buf[..len])) {
            Ok(()) => Poll::Ready(Ok(len)),
            Err(mpsc::error::TrySendError::Full(item)) => {
                // Register before retrying: the task may free a slot between
                // the first attempt and the registration.
                {
                    let mut slot = this
                        .wake_slot
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    *slot = Some(cx.waker().clone());
                }
                match writer.try_send(item) {
                    Ok(()) => {
                        let mut slot = this
                            .wake_slot
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        *slot = None;
                        Poll::Ready(Ok(len))
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
                    }
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Closing the write channel and notifying the task start a bounded
        // drain: pending segments are acknowledged or the close deadline
        // expires, it never waits for the full idle timeout.
        this.writer = None;
        this.close_notify.notify_one();
        let Some(mut task) = this.task.take() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(&mut task).poll(cx) {
            Poll::Ready(_) => {
                if let Some(shutdown) = &this.shutdown {
                    let _ = shutdown.send(true);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Pending => {
                this.task = Some(task);
                Poll::Pending
            }
        }
    }
}

impl Drop for MkcpStream {
    fn drop(&mut self) {
        if let Some(shutdown) = &self.shutdown {
            let _ = shutdown.send(true);
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

fn wake_writer(slot: &Mutex<Option<Waker>>) {
    let waker = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(waker) = waker {
        waker.wake();
    }
}

/// Resolves and dials a protected UDP socket.
async fn dial_udp(
    host: &str,
    port: u16,
    protector: &dyn SocketProtector,
) -> Result<UdpSocket, MkcpError> {
    let mut last_error = None;
    for address in lookup_host((host, port)).await? {
        let bind = match address {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let socket = UdpSocket::bind(bind).await?;
        protector.protect(socket.as_raw_fd())?;
        match socket.connect(address).await {
            Ok(()) => return Ok(socket),
            Err(error) => last_error = Some(error),
        }
    }
    match last_error {
        Some(error) => Err(MkcpError::Io(error)),
        None => Err(MkcpError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{host}:{port} resolved to no addresses"),
        ))),
    }
}

/// Receives one datagram; `None` address means a connected socket.
async fn recv_packet(
    socket: &UdpSocket,
    connected: bool,
    buf: &mut [u8],
) -> io::Result<(usize, Option<SocketAddr>)> {
    if connected {
        socket.recv(buf).await.map(|len| (len, None))
    } else {
        socket
            .recv_from(buf)
            .await
            .map(|(len, addr)| (len, Some(addr)))
    }
}

/// Sends one datagram to a learned or connected peer.
async fn send_packet(
    socket: &UdpSocket,
    connected: bool,
    peer: Option<SocketAddr>,
    packet: &[u8],
) -> io::Result<()> {
    if connected {
        socket.send(packet).await.map(|_| ())
    } else if let Some(peer) = peer {
        socket.send_to(packet, peer).await.map(|_| ())
    } else {
        Ok(())
    }
}

/// The KCP session task: socket I/O, timers and the front-end channels.
#[allow(clippy::too_many_arguments)]
async fn run_session(
    socket: UdpSocket,
    mut kcp: Kcp,
    config: MkcpConfig,
    mut write_rx: mpsc::Receiver<Bytes>,
    read_tx: mpsc::Sender<Bytes>,
    wake_slot: Arc<Mutex<Option<Waker>>>,
    error_slot: Arc<Mutex<Option<MkcpError>>>,
    close_notify: Arc<Notify>,
    rounds: Arc<AtomicU64>,
    mut shutdown: watch::Receiver<bool>,
) {
    let start = Instant::now();
    let elapsed = move |start: Instant| -> u32 {
        u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX)
    };
    let connected = socket.peer_addr().is_ok();
    let mut peer = socket.peer_addr().ok();
    let mut codec = PacketCodec::new(config.header.clone(), config.key);
    let mut last_recv = Instant::now();
    let mut last_send = Instant::now();
    let mut recv_buf = vec![0u8; config.mtu.saturating_add(64)];
    // The driver tick is chosen per iteration (below): while anything
    // is unacknowledged, flushing, or waiting for a reader, the
    // original `config.interval` ticker drives the loop and retransmit
    // pacing is bit-for-bit unchanged; an idle session — nothing to
    // send, nothing to retransmit — does not poll the ticker at all and
    // only re-checks its keepalive/idle deadlines, at most once a
    // second (T226). Before this, every open mKCP session woke its
    // driver 100 times a second even in complete silence.
    let active_tick = config.interval.max(Duration::from_millis(10));
    let mut ticker = tokio::time::interval(active_tick);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut closing_since: Option<Instant> = None;
    // Once the write channel reports EOF it stays ready with `None` forever;
    // polling it again would spin the select at 100% CPU during the close.
    let mut write_closed = false;
    // A graceful close drains acknowledged data, but never for the whole idle
    // timeout: a silent peer must not hold `poll_shutdown` for 30 seconds.
    let close_deadline = config.idle_timeout.min(Duration::from_secs(3));
    let mut error: Option<MkcpError> = None;

    loop {
        rounds.fetch_add(1, Ordering::Relaxed);
        // The peer sent a terminate segment or the close option: drain and
        // stop.
        if closing_since.is_none() && kcp.peer_closed() {
            kcp.begin_close();
            closing_since = Some(Instant::now());
        }
        // Keepalive: an idle session still sends a window probe so the NAT
        // mapping stays open and a silent peer is noticed.
        if closing_since.is_none() && last_send.elapsed() >= config.keepalive {
            kcp.request_probe();
        }
        let now = elapsed(start);
        kcp.update(now);
        let packets = kcp.take_output();
        if !packets.is_empty() {
            last_send = Instant::now();
        }
        let mut send_failed = false;
        for packet in packets {
            match codec.seal(&packet) {
                Ok(wire) => {
                    if let Err(err) = send_packet(&socket, connected, peer, &wire).await {
                        error = Some(MkcpError::Io(err));
                        send_failed = true;
                        break;
                    }
                }
                Err(err) => {
                    error = Some(err);
                    send_failed = true;
                    break;
                }
            }
        }
        if send_failed {
            break;
        }

        // Hand complete messages to the reader while it has room. Not reading
        // KCP shrinks the advertised window and backpressures the peer.
        while read_tx.capacity() > 0 {
            let Some(message) = kcp.recv() else {
                break;
            };
            if read_tx.try_send(Bytes::from(message)).is_err() {
                break;
            }
        }

        match closing_since {
            Some(since) => {
                // Keep draining until both directions are empty: pending
                // received data must reach a slow reader, not be dropped.
                if (kcp.wait_snd() == 0 && !kcp.has_recv_data())
                    || since.elapsed() >= close_deadline
                {
                    break;
                }
            }
            None => {
                if kcp.is_dead() {
                    error = Some(MkcpError::Timeout);
                    break;
                }
                // The peer answered nothing while data or a keepalive probe
                // waits for it: the session is gone.
                let unanswered = kcp.wait_snd() > 0 || last_send > last_recv;
                if unanswered && last_recv.elapsed() >= config.idle_timeout {
                    error = Some(MkcpError::Timeout);
                    break;
                }
            }
        }

        // Tick cadence for this iteration: active-path interval while
        // there is work the timer drives (unacked segments to
        // retransmit, ACKs to flush, a pending window probe, data
        // waiting for a slow reader, a closing drain); otherwise sleep
        // until the nearest long deadline (keepalive probe due, idle
        // timeout due), capped at one wakeup per second. Traffic events
        // (recv/write/shutdown) wake the select immediately either way,
        // so active latency does not depend on this value.
        let idle_delay = if closing_since.is_some()
            || kcp.wait_snd() > 0
            || !kcp.acklist.is_empty()
            || kcp.probe != 0
            || kcp.has_recv_data()
        {
            None
        } else {
            let mut next = config.keepalive.saturating_sub(last_send.elapsed());
            if last_send > last_recv {
                next = next.min(config.idle_timeout.saturating_sub(last_recv.elapsed()));
            }
            Some(svwin_transport::timers::idle_tick_delay(&[next]))
        };
        let use_ticker = idle_delay.is_none();
        let idle_sleep = async move {
            match idle_delay {
                Some(delay) => tokio::time::sleep(delay).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = close_notify.notified(), if closing_since.is_none() => {
                kcp.begin_close();
                closing_since.get_or_insert_with(Instant::now);
            }
            result = recv_packet(&socket, connected, &mut recv_buf) => {
                match result {
                    Ok((len, from)) => {
                        // Only an authenticated packet may move the peer
                        // address or the idle timer: junk must not redirect
                        // replies or keep a dead session alive.
                        if let Some(payload) = codec.open(&recv_buf[..len]) {
                            if let Some(from) = from {
                                peer = Some(from);
                            }
                            last_recv = Instant::now();
                            // Malformed segments are network input: drop them.
                            let _ = kcp.input(&payload);
                        }
                    }
                    Err(err) => {
                        error = Some(MkcpError::Io(err));
                        break;
                    }
                }
            }
            item = write_rx.recv(), if !write_closed && kcp.can_accept(config.snd_queue_limit) => {
                wake_writer(&wake_slot);
                match item {
                    Some(bytes) => kcp.send(&bytes),
                    None => {
                        write_closed = true;
                        kcp.begin_close();
                        closing_since.get_or_insert_with(Instant::now);
                    }
                }
            }
            _ = ticker.tick(), if use_ticker => {}
            _ = idle_sleep => {}
        }
    }

    // Last chance to send queued ACKs/data after a shutdown request, then a
    // terminate segment so the peer stops its session immediately.
    kcp.update(elapsed(start));
    kcp.request_terminate();
    kcp.flush();
    for packet in kcp.take_output() {
        if let Ok(wire) = codec.seal(&packet) {
            let _ = send_packet(&socket, connected, peer, &wire).await;
        }
    }
    // Deliver the tail even when the reader is slow, but never hold the
    // shutdown longer than the close deadline.
    let drain_deadline = tokio::time::Instant::now() + close_deadline;
    while let Some(message) = kcp.recv() {
        match tokio::time::timeout_at(drain_deadline, read_tx.send(Bytes::from(message))).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => break,
        }
    }
    if let Some(error) = error {
        // The slot is checked when the data channel closes, so the error is
        // delivered even if the channel is full right now.
        let mut slot = error_slot.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(error);
        }
    }
    wake_writer(&wake_slot);
    drop(read_tx);
}

#[cfg(test)]
mod tests;
