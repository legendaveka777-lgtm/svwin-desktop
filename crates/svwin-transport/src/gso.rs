//! virtio-net header GSO/GRO batching for a TUN device.
//!
//! A Linux TUN created with `IFF_VNET_HDR` prefixes every read and write with a
//! 10-byte [`VirtioNetHdr`] (the `virtio_net_hdr` of the kernel UAPI). With
//! `TUNSETOFFLOAD` the kernel then
//!
//! * coalesces locally generated TCP/UDP segments into one GSO read (up to
//!   64 KiB), and
//! * accepts one GSO write and segments it itself instead of making userspace
//!   issue one syscall per packet.
//!
//! smoltcp speaks single IP packets, so [`GsoDevice`] sits between it and the
//! descriptor: it splits GSO reads into normal packets and coalesces adjacent
//! packets of one TCP/UDP flow into GSO writes. [`enable_vnet_header`] does the
//! ioctl negotiation and reports the accepted offload mask; the caller keeps
//! the old per-packet path when it fails.
//!
//! Wire format (all integers little-endian):
//!
//! ```text
//! flags u8      NEEDS_CSUM = 1: the L4 checksum field holds a partial sum
//! gso_type u8   NONE/TCPV4/TCPV6/UDP_L4
//! hdr_len u16   IP + transport header length
//! gso_size u16  payload bytes per segment
//! csum_start u16 offset of the transport header (== IP header length)
//! csum_offset u16 offset of the checksum field inside the transport header
//! ```

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Size of `struct virtio_net_hdr` without the optional `num_buffers` field.
pub const VNET_HDR_LEN: usize = 10;
/// Largest GSO buffer the kernel accepts on a TUN (`GSO_MAX_SIZE`).
pub const MAX_GSO_BUFFER: usize = 65_535;
/// Largest number of segments in one GSO packet (`GSO_MAX_SEGS`).
pub const MAX_GSO_SEGMENTS: usize = 64;
/// Read buffer: a full GSO packet plus its virtio header.
const RX_BUFFER: usize = MAX_GSO_BUFFER + VNET_HDR_LEN;
/// Buffers waiting for the descriptor; the stack writes one packet at a time,
/// so more than a couple can only appear when the flows change rapidly.
const TX_PENDING_MAX: usize = 8;
/// Largest coalescable header: IPv6 (40) + TCP with options (60). The flow
/// key lives inline in this fixed array so parsing a packet never allocates.
const MAX_PARSED_HDR: usize = 100;
/// Max simultaneously open TX groups: one per (flow, segment size). A stack
/// flush round holds at most 64 packets, so 32 groups cover the interleavings
/// that actually occur (a window of 64 packets across >32 flows cannot merge
/// anyway: different flows need different headers) while bounding the staged
/// memory to 32 super-packets.
const MAX_TX_GROUPS: usize = 32;

/// A reader whose destination buffer outlives the device.
///
/// The default implementation is the plain [`AsyncRead`] contract (the buffer
/// only has to live until the returned future completes). A device that
/// overrides it may keep a kernel request pointed at the buffer across a
/// `Pending` return - which a plain `AsyncRead` caller does not allow, since
/// it may reuse or free the buffer as soon as the poll returns.
///
/// # Contract for overriding implementations
///
/// The caller guarantees that the buffer passed to
/// [`StableRead::poll_read_stable`] stays allocated, unmoved and untouched by
/// anyone else until the device is dropped (not just until the future
/// completes). `GsoDevice` satisfies this by reading only into its own
/// `rx_in` field, which is dropped after the inner device.
pub trait StableRead: AsyncRead {
    /// Reads into a buffer that the caller keeps alive until the device is
    /// dropped.
    fn poll_read_stable(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_read(cx, buf)
    }
}

/// A writer that can take ownership of a buffer for one write.
///
/// The default implementation refuses every buffer, so `GsoDevice` keeps its
/// copy path; a device with its own buffer pool (the io_uring rings) accepts
/// the coalesced GSO super-packet and writes it without copying it into a
/// staging buffer.
pub trait OwnedWrite: AsyncWrite {
    /// Whether [`OwnedWrite::try_write_owned`] can ever accept a buffer.
    /// A `false` constant is compiled out of the drain loop.
    const OWNED_WRITES: bool = false;

    /// Takes `buf` for one write.
    ///
    /// `Ok(n)` means the device owns the buffer now and accepted `n` bytes
    /// (the whole buffer: a device that cannot accept all of it must refuse
    /// instead). `Err((error, buf))` returns the buffer unchanged; a
    /// `WouldBlock` error means "retry after the device drained", any other
    /// error is a real failure of the write path.
    fn try_write_owned(&mut self, buf: Vec<u8>) -> Result<usize, (io::Error, Vec<u8>)> {
        Err((io::Error::from(io::ErrorKind::Unsupported), buf))
    }
}

/// `flags` bit: the checksum field holds a partial (pseudo-header) sum.
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
/// `gso_type`: not a GSO packet.
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
/// `gso_type`: TCP over IPv4.
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
/// `gso_type`: TCP over IPv6.
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
/// `gso_type`: UDP over IPv4/IPv6 with the L4 header once (UDP_SEGMENT).
pub const VIRTIO_NET_HDR_GSO_UDP_L4: u8 = 5;
/// `gso_type` bit: ECN is in use.
pub const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

/// `TUNSETOFFLOAD` bits (Linux UAPI `if_tun.h`).
pub const TUN_F_CSUM: u32 = 0x01;
/// TSO for IPv4.
pub const TUN_F_TSO4: u32 = 0x02;
/// TSO for IPv6.
pub const TUN_F_TSO6: u32 = 0x04;
/// TSO with ECN.
pub const TUN_F_TSO_ECN: u32 = 0x08;
/// Legacy UDP fragmentation offload.
pub const TUN_F_UFO: u32 = 0x10;
/// UDP segmentation offload for IPv4.
pub const TUN_F_USO4: u32 = 0x20;
/// UDP segmentation offload for IPv6.
pub const TUN_F_USO6: u32 = 0x40;

/// Preferred offload sets, most capable first. The first one the kernel
/// accepts is used; kernels that predate USO reject the newer bits with
/// `EINVAL` (the documented way to probe for them). The legacy `TUN_F_UFO`
/// bit is deliberately absent: it selects the pre-USO UDP fragmentation
/// format (`VIRTIO_NET_HDR_GSO_UDP`, type 2), which this build rejects on
/// RX; UDP here is `UDP_L4` (type 5) only.
#[cfg(target_os = "linux")]
const OFFLOAD_ATTEMPTS: [u32; 3] = [
    TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 | TUN_F_USO6,
    TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6,
    TUN_F_CSUM | TUN_F_TSO4,
];

/// Requested GSO mode from configuration (`tun_gso`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GsoMode {
    /// Negotiate GSO and fall back to the per-packet path on any failure.
    #[default]
    Auto,
    /// Require GSO; a failure to negotiate is an error.
    On,
    /// Never negotiate GSO (the historical per-packet path).
    Off,
}

impl GsoMode {
    /// Parses `auto`, `on` or `off` (case-insensitive).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// Configuration name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

/// The 10-byte virtio-net header in front of a TUN packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioNetHdr {
    /// See [`VIRTIO_NET_HDR_F_NEEDS_CSUM`].
    pub flags: u8,
    /// One of the `VIRTIO_NET_HDR_GSO_*` values.
    pub gso_type: u8,
    /// IP header plus transport header length.
    pub hdr_len: u16,
    /// Payload bytes per segment; zero when `gso_type` is NONE.
    pub gso_size: u16,
    /// Offset of the transport header from the start of the packet.
    pub csum_start: u16,
    /// Offset of the checksum field inside the transport header.
    pub csum_offset: u16,
}

impl VirtioNetHdr {
    /// Parses and validates a header generously: a non-GSO header may carry
    /// any `csum_start` value (the kernel only fills it with `NEEDS_CSUM`).
    pub fn parse(buf: &[u8]) -> Result<Self, VnetError> {
        if buf.len() < VNET_HDR_LEN {
            return Err(VnetError::TruncatedHeader(buf.len()));
        }
        let hdr = Self {
            flags: buf[0],
            gso_type: buf[1],
            hdr_len: u16::from_le_bytes([buf[2], buf[3]]),
            gso_size: u16::from_le_bytes([buf[4], buf[5]]),
            csum_start: u16::from_le_bytes([buf[6], buf[7]]),
            csum_offset: u16::from_le_bytes([buf[8], buf[9]]),
        };
        hdr.validate()?;
        Ok(hdr)
    }

    /// Checks the combination of fields, independent of the packet.
    pub fn validate(&self) -> Result<(), VnetError> {
        let gso = self.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
        match gso {
            VIRTIO_NET_HDR_GSO_NONE => {
                if self.gso_size != 0 {
                    return Err(VnetError::UnexpectedGsoSize(self.gso_size));
                }
                if self.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
                    // `hdr_len` is meaningless without GSO; keep the offset
                    // bound loose but reject an impossible transport header.
                    if self.csum_start as usize + 8 > MAX_GSO_BUFFER {
                        return Err(VnetError::BadCsumOffset);
                    }
                }
                Ok(())
            }
            VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_TCPV6 | VIRTIO_NET_HDR_GSO_UDP_L4 => {
                if self.gso_size == 0 {
                    return Err(VnetError::ZeroGsoSize);
                }
                // At least an 8-byte transport header (UDP) must follow the
                // IP header; TCP requires more and is checked per packet.
                if self.hdr_len < self.csum_start.saturating_add(8) {
                    return Err(VnetError::BadHeaderLen {
                        hdr_len: self.hdr_len,
                        csum_start: self.csum_start,
                    });
                }
                // The checksum field must lie inside the header the packet
                // declares. On the read side `hdr_len` is the kernel's linear
                // length hint, which always covers the headers, so a valid
                // packet passes; a bogus `csum_offset` is rejected here
                // instead of in the splitter, after half a packet was built.
                let field = usize::from(self.csum_start) + usize::from(self.csum_offset) + 2;
                if field > usize::from(self.hdr_len) {
                    return Err(VnetError::BadCsumOffset);
                }
                Ok(())
            }
            other => Err(VnetError::UnsupportedGsoType(other)),
        }
    }

    /// Serializes the header.
    pub fn encode(&self) -> [u8; VNET_HDR_LEN] {
        let mut out = [0u8; VNET_HDR_LEN];
        out[0] = self.flags;
        out[1] = self.gso_type;
        out[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        out[4..6].copy_from_slice(&self.gso_size.to_le_bytes());
        out[6..8].copy_from_slice(&self.csum_start.to_le_bytes());
        out[8..10].copy_from_slice(&self.csum_offset.to_le_bytes());
        out
    }

    /// Whether this packet carries several segments.
    pub fn is_gso(&self) -> bool {
        self.gso_type & !VIRTIO_NET_HDR_GSO_ECN != VIRTIO_NET_HDR_GSO_NONE
    }
}

/// Errors of the virtio-net header codec and the GSO splitter.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VnetError {
    /// Fewer than [`VNET_HDR_LEN`] bytes.
    #[error("virtio-net header truncated: {0} bytes")]
    TruncatedHeader(usize),
    /// A `gso_type` this build does not know: dropping is safer than feeding
    /// a super-packet to smoltcp.
    #[error("unsupported GSO type {0}")]
    UnsupportedGsoType(u8),
    /// GSO with `gso_size == 0`, which the kernel rejects as well.
    #[error("GSO packet with zero gso_size")]
    ZeroGsoSize,
    /// `gso_size` set on a non-GSO packet.
    #[error("non-GSO packet with gso_size {0}")]
    UnexpectedGsoSize(u16),
    /// `hdr_len` points before the transport header.
    #[error("bad virtio header length: hdr_len {hdr_len}, csum_start {csum_start}")]
    BadHeaderLen {
        /// `hdr_len` from the header.
        hdr_len: u16,
        /// `csum_start` from the header.
        csum_start: u16,
    },
    /// Checksum offsets outside the packet or behind the buffer.
    #[error("bad checksum offset")]
    BadCsumOffset,
    /// The packet is shorter than its own header.
    #[error("packet truncated: {0} bytes for a {1}-byte header")]
    TruncatedPacket(usize, usize),
    /// The GSO type does not match the IP version or transport protocol.
    #[error("GSO type {gso_type} does not match the packet (version {version}, proto {proto})")]
    TypeMismatch {
        /// `gso_type` from the header.
        gso_type: u8,
        /// IP version nibble.
        version: u8,
        /// IP protocol number.
        proto: u8,
    },
    /// IPv4 options, IPv6 extension headers or a transport header this build
    /// does not split.
    #[error("unsupported header layout")]
    UnsupportedLayout,
    /// A segment would exceed the stack buffer.
    #[error("GSO segment of {0} bytes exceeds the MTU")]
    SegmentTooLarge(usize),
    /// More than [`MAX_GSO_SEGMENTS`] segments.
    #[error("GSO packet has more than {MAX_GSO_SEGMENTS} segments")]
    TooManySegments,
}

/// The result of the negotiation against one descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offload {
    /// Accepted `TUNSETOFFLOAD` mask, always at least `TUN_F_CSUM`.
    pub mask: u32,
}

impl Offload {
    /// Whether TCP segmentation offload (IPv4) was accepted.
    pub fn tso4(self) -> bool {
        self.mask & TUN_F_TSO4 != 0
    }

    /// Whether TCP segmentation offload (IPv6) was accepted.
    pub fn tso6(self) -> bool {
        self.mask & TUN_F_TSO6 != 0
    }

    /// Whether UDP segmentation offload was accepted.
    pub fn uso(self) -> bool {
        self.mask & (TUN_F_USO4 | TUN_F_USO6) != 0
    }
}

// ---------------------------------------------------------------------------
// Checksums
// ---------------------------------------------------------------------------

/// Folds a 32-bit checksum accumulator to 16 bits.
fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Folds a `u64` accumulator to 32 bits preserving the value modulo
/// 2^32−1 (end-around carry; a wrapping `u32` add would lose 1 per carry).
fn fold64to32(mut sum: u64) -> u32 {
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum as u32
}

/// Minimum input length for the SIMD kernels. Below this the scalar path
/// wins: detection, the horizontal reduction and the scalar tail cost more
/// than the few 32-byte iterations saved.
const SIMD_MIN_LEN: usize = 128;

/// Adds `data` (big-endian 16-bit words) to `sum`.
///
/// The returned representative only has to satisfy two properties, which
/// every path below maintains: it is congruent to the exact word sum
/// modulo 2^16−1, and it is zero iff that sum is zero. `fold` then yields
/// the same 16-bit result whichever representative was produced, and
/// callers that add several results (`pseudo_base`, `pseudo_v4`) preserve
/// both properties through `fold64to32`.
fn sum_words(data: &[u8], initial: u32) -> u32 {
    #[cfg(target_arch = "x86_64")]
    if data.len() >= SIMD_MIN_LEN && std::is_x86_feature_detected!("avx2") {
        // SAFETY: AVX2 was just detected at runtime.
        return fold64to32(u64::from(initial) + unsafe { sum_words_avx2(data) });
    }
    #[cfg(target_arch = "aarch64")]
    if data.len() >= SIMD_MIN_LEN && std::arch::is_aarch64_feature_detected!("neon") {
        // SAFETY: NEON was just detected at runtime.
        return fold64to32(u64::from(initial) + unsafe { sum_words_neon(data) });
    }
    sum_words_scalar(data, initial)
}

/// Exact big-endian word sum of `data` added to `sum` (scalar).
///
/// Used for the <32-byte tail after a SIMD prefix (which is 32-byte
/// aligned, so word parity is preserved) and by the tests as a reference.
fn sum_words_exact(data: &[u8], mut sum: u64) -> u64 {
    let (chunks, rest) = data.as_chunks::<8>();
    for c in chunks {
        let w = u64::from_be_bytes(*c);
        sum += (w >> 48) + ((w >> 32) & 0xffff) + ((w >> 16) & 0xffff) + (w & 0xffff);
    }
    let (words, rest) = rest.as_chunks::<2>();
    for w in words {
        sum += u64::from(u16::from_be_bytes(*w));
    }
    if let [last] = rest {
        sum += u64::from(*last) << 8;
    }
    sum
}

/// AVX2 exact word sum of `data`: 32 bytes per iteration.
///
/// A `PSHUFB` gathers the even-position bytes of each input half into the
/// low 8 bytes of a 128-bit lane and the odd-position bytes into the high
/// 8, so one `PSADBW` against zero yields four exact `u64` byte sums
/// (even/odd × first/second half). The word sum is `256*even + odd`.
/// Per-lane sums stay below 2^22 for any GSO-sized input, so nothing
/// overflows.
///
/// # Safety
///
/// The caller must have runtime-detected AVX2.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn sum_words_avx2(data: &[u8]) -> u64 {
    use std::arch::x86_64::*;
    // SAFETY: AVX2 is enabled by the caller contract; every pointer below
    // is a full 32-byte chunk of `data` (or the output lane array).
    unsafe {
        let gather = _mm256_setr_epi8(
            0, 2, 4, 6, 8, 10, 12, 14, 1, 3, 5, 7, 9, 11, 13, 15, 0, 2, 4, 6, 8, 10, 12, 14, 1, 3,
            5, 7, 9, 11, 13, 15,
        );
        let zero = _mm256_setzero_si256();
        let mut acc = zero;
        let (chunks, rest) = data.as_chunks::<32>();
        for chunk in chunks {
            let v = _mm256_loadu_si256(chunk.as_ptr().cast());
            let v = _mm256_shuffle_epi8(v, gather);
            acc = _mm256_add_epi64(acc, _mm256_sad_epu8(v, zero));
        }
        let mut lanes = [0u64; 4];
        _mm256_storeu_si256(lanes.as_mut_ptr().cast(), acc);
        // Lanes: even bytes of the first half, odd bytes of the first
        // half, even bytes of the second half, odd bytes of the second.
        let even = lanes[0] + lanes[2];
        let odd = lanes[1] + lanes[3];
        sum_words_exact(rest, even * 256 + odd)
    }
}

/// NEON exact word sum of `data`: 32 bytes per iteration.
///
/// Each 16-byte half is byte-swapped within its 16-bit words (`VREV16`),
/// widened to `u32` lanes and accumulated exactly: a lane sees at most
/// two words per iteration, each ≤ 0xFFFF, so even a 64 KiB GSO buffer
/// stays far below `u32::MAX`.
///
/// # Safety
///
/// The caller must have runtime-detected NEON.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn sum_words_neon(data: &[u8]) -> u64 {
    use std::arch::aarch64::*;
    // SAFETY: NEON is enabled by the caller contract; every pointer below
    // is a full 16-byte half of a 32-byte chunk of `data`.
    unsafe {
        let mut acc0 = vdupq_n_u32(0);
        let mut acc1 = vdupq_n_u32(0);
        let (chunks, rest) = data.as_chunks::<32>();
        for chunk in chunks {
            for half in [0, 16] {
                let swapped = vreinterpretq_u16_u8(vrev16q_u8(vld1q_u8(chunk[half..].as_ptr())));
                acc0 = vaddq_u32(acc0, vmovl_u16(vget_low_u16(swapped)));
                acc1 = vaddq_u32(acc1, vmovl_u16(vget_high_u16(swapped)));
            }
        }
        let words = u64::from(vaddvq_u32(acc0)) + u64::from(vaddvq_u32(acc1));
        sum_words_exact(rest, words)
    }
}

/// Adds `data` (big-endian 16-bit words) to `sum` (portable scalar path).
///
/// Processes 32 bytes per iteration into four independent `u64`
/// accumulators (each 8-byte word contributes its two 32-bit halves,
/// which is congruent to adding the four 16-bit words modulo 2^16−1),
/// so the serial dependency chain does not bound the throughput.
fn sum_words_scalar(data: &[u8], initial: u32) -> u32 {
    let mut acc = [u64::from(initial), 0, 0, 0];
    let (chunks32, rem) = data.as_chunks::<32>();
    for c in chunks32 {
        let w0 = u64::from_be_bytes(c[0..8].try_into().unwrap());
        let w1 = u64::from_be_bytes(c[8..16].try_into().unwrap());
        let w2 = u64::from_be_bytes(c[16..24].try_into().unwrap());
        let w3 = u64::from_be_bytes(c[24..32].try_into().unwrap());
        acc[0] += (w0 >> 32) + (w0 & 0xffff_ffff);
        acc[1] += (w1 >> 32) + (w1 & 0xffff_ffff);
        acc[2] += (w2 >> 32) + (w2 & 0xffff_ffff);
        acc[3] += (w3 >> 32) + (w3 & 0xffff_ffff);
    }
    let (chunks8, rem) = rem.as_chunks::<8>();
    for c in chunks8 {
        let w = u64::from_be_bytes(*c);
        acc[0] += (w >> 32) + (w & 0xffff_ffff);
    }
    let mut i = 0;
    while rem.len() - i >= 4 {
        acc[0] += u64::from(u32::from_be_bytes([
            rem[i],
            rem[i + 1],
            rem[i + 2],
            rem[i + 3],
        ]));
        i += 4;
    }
    match rem.len() - i {
        3 => {
            acc[0] += u64::from(u16::from_be_bytes([rem[i], rem[i + 1]]));
            acc[0] += u64::from(rem[i + 2]) << 8;
        }
        2 => acc[0] += u64::from(u16::from_be_bytes([rem[i], rem[i + 1]])),
        1 => acc[0] += u64::from(rem[i]) << 8,
        _ => {}
    }
    fold64to32(acc[0] + acc[1] + acc[2] + acc[3])
}

/// One's-complement checksum of `data` with an unfolded `initial` sum.
fn checksum(data: &[u8], initial: u32) -> u16 {
    !fold(sum_words(data, initial))
}

/// Unfolded IPv4 pseudo-header sum.
fn pseudo_v4(src: &[u8], dst: &[u8], proto: u8, len: u16) -> u32 {
    let mut sum = sum_words(src, 0);
    sum = sum_words(dst, sum);
    sum + u32::from(proto) + u32::from(len)
}

/// Unfolded IPv6 pseudo-header sum.
fn pseudo_v6(src: &[u8], dst: &[u8], proto: u8, len: u32) -> u32 {
    let mut sum = sum_words(src, 0);
    sum = sum_words(dst, sum);
    sum + u32::from(proto) + (len >> 16) + (len & 0xffff)
}

/// Pseudo-header sum without the length contribution, computed once per
/// GSO packet. Accumulated in `u64` because `sum_words` results are
/// modulo-(2^32−1) representatives and a wrapping `u32` add would lose
/// the end-around carry.
fn pseudo_base(proto: u8, src: &[u8], dst: &[u8]) -> u32 {
    fold64to32(u64::from(sum_words(src, 0)) + u64::from(sum_words(dst, 0)) + u64::from(proto))
}

/// Length contribution of the pseudo-header for one segment.
fn pseudo_len(version: u8, len: usize) -> u32 {
    if version == 4 {
        len as u32
    } else {
        ((len >> 16) + (len & 0xffff)) as u32
    }
}

/// Completes a `CHECKSUM_PARTIAL` non-GSO packet in place.
///
/// The checksum field holds a partial sum (normally the pseudo-header sum);
/// the rest of the transport header and the payload are added to it.
pub fn complete_checksum(
    packet: &mut [u8],
    csum_start: u16,
    csum_offset: u16,
) -> Result<(), VnetError> {
    let start = csum_start as usize;
    let field = start
        .checked_add(csum_offset as usize)
        .ok_or(VnetError::BadCsumOffset)?;
    if field + 2 > packet.len() {
        return Err(VnetError::BadCsumOffset);
    }
    let initial = u32::from(u16::from_be_bytes([packet[field], packet[field + 1]]));
    packet[field] = 0;
    packet[field + 1] = 0;
    let sum = checksum(&packet[start..], initial);
    packet[field..field + 2].copy_from_slice(&sum.to_be_bytes());
    Ok(())
}

// ---------------------------------------------------------------------------
// RX: split one GSO packet into smoltcp-sized packets
// ---------------------------------------------------------------------------

/// Splits one TUN read (virtio header included) into single IP packets.
///
/// `out` receives the packet bytes back to back, `ranges` one `(offset, len)`
/// per packet. The caller reuses both buffers, so a steady-state batch does
/// not allocate.
pub fn split_read(
    read: &[u8],
    mtu: usize,
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
) -> Result<VirtioNetHdr, VnetError> {
    let hdr = VirtioNetHdr::parse(read)?;
    let packet = &read[VNET_HDR_LEN..];
    out.clear();
    ranges.clear();
    if !hdr.is_gso() {
        let start = out.len();
        if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
            if packet.len() > mtu.saturating_add(64) {
                return Err(VnetError::SegmentTooLarge(packet.len()));
            }
            out.extend_from_slice(packet);
            complete_checksum(&mut out[start..], hdr.csum_start, hdr.csum_offset)?;
        } else {
            out.extend_from_slice(packet);
        }
        ranges.push((start, packet.len()));
        return Ok(hdr);
    }
    let mut split = SplitState::parse(packet, &hdr, mtu)?;
    let mut scratch = [0u8; MAX_PARSED_HDR];
    while let Some((offset, seg_len)) = split.emit(packet, &mut scratch) {
        let start = out.len();
        out.extend_from_slice(&scratch[..split.hdr_len]);
        out.extend_from_slice(&packet[offset..offset + seg_len]);
        ranges.push((start, split.hdr_len + seg_len));
    }
    Ok(hdr)
}

/// Completes one TCP GSO super-packet into a single TCP segment in place.
///
/// smoltcp trims an incoming segment to the advertised receive window and
/// acknowledges what it took, so a whole GRO/TSO block can cross the stack as
/// one segment instead of `gso_size` separate ones: one checksum pass, one
/// ACK, one socket-buffer enqueue. Only used when the caller's read buffer
/// fits the whole packet (a packet ring slot is MTU-sized by default).
///
/// Returns the IP packet length, or an error when the packet cannot be
/// treated as one segment; the header may already be partially patched, which
/// the split path re-derives from scratch.
fn merge_tcp(read: &mut [u8], hdr: &VirtioNetHdr) -> Result<usize, VnetError> {
    let packet = &mut read[VNET_HDR_LEN..];
    if packet.len() < 40 {
        return Err(VnetError::TruncatedPacket(packet.len(), 40));
    }
    let version = packet[0] >> 4;
    let iph_len = hdr.csum_start as usize;
    let expected_iph = match version {
        4 => 20,
        6 => 40,
        _ => return Err(VnetError::UnsupportedLayout),
    };
    if iph_len != expected_iph {
        return Err(VnetError::UnsupportedLayout);
    }
    if packet.len() < iph_len + 20 {
        return Err(VnetError::TruncatedPacket(packet.len(), iph_len + 20));
    }
    let th_len = usize::from(packet[iph_len + 12] >> 4) * 4;
    if th_len < 20 || iph_len + th_len > packet.len() {
        return Err(VnetError::UnsupportedLayout);
    }
    let field = iph_len + hdr.csum_offset as usize;
    if field + 2 > iph_len + th_len {
        return Err(VnetError::BadCsumOffset);
    }
    let total = packet.len();
    let psum = {
        let src = match version {
            4 => &packet[12..16],
            _ => &packet[8..24],
        };
        let dst = match version {
            4 => &packet[16..20],
            _ => &packet[24..40],
        };
        fold64to32(
            u64::from(pseudo_base(6, src, dst)) + u64::from(pseudo_len(version, total - iph_len)),
        )
    };
    match version {
        4 => {
            packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        }
        _ => {
            packet[4..6].copy_from_slice(&((total - expected_iph) as u16).to_be_bytes());
        }
    }
    packet[field] = 0;
    packet[field + 1] = 0;
    let sum = !fold(sum_words(&packet[iph_len..total], psum));
    packet[field..field + 2].copy_from_slice(&sum.to_be_bytes());
    if version == 4 {
        packet[10] = 0;
        packet[11] = 0;
        let sum = checksum(&packet[..iph_len], 0);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
    }
    Ok(total)
}

/// One GSO read being split: validated once, then emitted one segment per
/// call directly from the read buffer (no intermediate super-packet copy).
struct SplitState {
    version: u8,
    iph_len: usize,
    hdr_len: usize,
    proto: u8,
    gso_size: usize,
    /// Sequence number of the first TCP segment (unused for UDP).
    first_seq: u32,
    total_segments: usize,
    /// Segments emitted so far.
    segment: usize,
    /// Offset of the next payload byte inside the IP packet.
    offset: usize,
    udp_zero_checksum: bool,
    /// Pseudo-header sum without the length contribution.
    pseudo0: u32,
    /// Offset of the transport checksum field inside the header.
    field: usize,
}

impl SplitState {
    /// Validates a GSO super-packet (everything a later [`Self::emit`] could
    /// fail on is checked here, so a rejected packet emits nothing).
    fn parse(packet: &[u8], hdr: &VirtioNetHdr, mtu: usize) -> Result<Self, VnetError> {
        if packet.is_empty() {
            return Err(VnetError::TruncatedPacket(0, VNET_HDR_LEN));
        }
        let version = packet[0] >> 4;
        let iph_len = hdr.csum_start as usize;
        let gso = hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
        if iph_len < 20 {
            return Err(VnetError::TruncatedPacket(packet.len(), iph_len));
        }
        let proto = match (gso, version) {
            (VIRTIO_NET_HDR_GSO_TCPV4, 4) | (VIRTIO_NET_HDR_GSO_TCPV6, 6) => 6,
            (VIRTIO_NET_HDR_GSO_UDP_L4, 4) | (VIRTIO_NET_HDR_GSO_UDP_L4, 6) => 17,
            (gso_type, version) => {
                return Err(VnetError::TypeMismatch {
                    gso_type,
                    version,
                    proto: packet.get(9).copied().unwrap_or(0),
                });
            }
        };
        // IPv4 options and IPv6 extension headers are legal but rare on a TUN
        // stack; the plain path stays correct for them.
        let expected_iph = match version {
            4 => {
                if packet[0] & 0x0f != 5 {
                    return Err(VnetError::UnsupportedLayout);
                }
                20
            }
            _ => 40,
        };
        if iph_len != expected_iph {
            return Err(VnetError::UnsupportedLayout);
        }
        // The transport header length comes from the packet, not from
        // `hdr.hdr_len`: on the read side the kernel fills that field with
        // `skb_headlen()` (a "how much is linear" hint), which equals the true
        // header length only when the GRO payload landed in fragments. A GRO
        // super-packet that is fully linear therefore arrives with
        // `hdr_len == packet.len()` and must still split.
        let th_len = if proto == 6 {
            if packet.len() < iph_len + 20 {
                return Err(VnetError::TruncatedPacket(packet.len(), iph_len + 20));
            }
            let data_off = packet[iph_len + 12] >> 4;
            if data_off < 5 {
                return Err(VnetError::UnsupportedLayout);
            }
            usize::from(data_off) * 4
        } else {
            8
        };
        let hdr_len = iph_len + th_len;
        if hdr_len > packet.len() {
            return Err(VnetError::TruncatedPacket(packet.len(), hdr_len));
        }
        let gso_size = hdr.gso_size as usize;
        if gso_size == 0 {
            return Err(VnetError::ZeroGsoSize);
        }
        if hdr_len + gso_size > mtu.saturating_add(64) {
            return Err(VnetError::SegmentTooLarge(hdr_len + gso_size));
        }
        let src = match version {
            4 => &packet[12..16],
            _ => &packet[8..24],
        };
        let dst = match version {
            4 => &packet[16..20],
            _ => &packet[24..40],
        };
        let first_seq = if proto == 6 {
            u32::from_be_bytes([
                packet[iph_len + 4],
                packet[iph_len + 5],
                packet[iph_len + 6],
                packet[iph_len + 7],
            ])
        } else {
            0
        };
        let udp_zero_checksum =
            proto == 17 && version == 4 && packet[iph_len + 6] == 0 && packet[iph_len + 7] == 0;
        let total_segments = (packet.len() - hdr_len).div_ceil(gso_size);
        if total_segments > MAX_GSO_SEGMENTS {
            return Err(VnetError::TooManySegments);
        }
        // The checksum field lives in the transport header: check it once,
        // before anything is emitted.
        let field = iph_len + hdr.csum_offset as usize;
        if field + 2 > hdr_len {
            return Err(VnetError::BadCsumOffset);
        }
        Ok(Self {
            version,
            iph_len,
            hdr_len,
            proto,
            gso_size,
            first_seq,
            total_segments,
            segment: 0,
            offset: hdr_len,
            udp_zero_checksum,
            pseudo0: pseudo_base(proto, src, dst),
            field,
        })
    }

    /// Patches the header of the next segment into `scratch` (its first
    /// `hdr_len` bytes) and returns `(payload_offset, payload_len)` of that
    /// segment inside the packet; `None` once every segment was emitted.
    ///
    /// The payload itself is never copied: the caller hands the two slices
    /// (patched header, payload range) to its destination.
    fn emit(
        &mut self,
        packet: &[u8],
        scratch: &mut [u8; MAX_PARSED_HDR],
    ) -> Option<(usize, usize)> {
        if self.segment >= self.total_segments {
            return None;
        }
        let offset = self.offset;
        let seg_len = self.gso_size.min(packet.len() - offset);
        let total = self.hdr_len + seg_len;
        let iph_len = self.iph_len;
        let field = self.field;
        scratch[..self.hdr_len].copy_from_slice(&packet[..self.hdr_len]);
        {
            let buf = &mut scratch[..self.hdr_len];
            match self.version {
                4 => {
                    // Total length, IPv4 identification and header checksum
                    // are per segment; the checksum is recomputed below.
                    buf[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                    let id = u16::from_be_bytes([buf[4], buf[5]]).wrapping_add(self.segment as u16);
                    buf[4..6].copy_from_slice(&id.to_be_bytes());
                    buf[10] = 0;
                    buf[11] = 0;
                }
                _ => {
                    buf[4..6].copy_from_slice(&((total - iph_len) as u16).to_be_bytes());
                }
            }
            // The virtual header only supplies a partial checksum; every
            // segment must leave with a complete one.
            buf[field] = 0;
            buf[field + 1] = 0;
            if self.proto == 6 {
                let seq = self
                    .first_seq
                    .wrapping_add((self.segment * self.gso_size) as u32);
                buf[iph_len + 4..iph_len + 8].copy_from_slice(&seq.to_be_bytes());
                if self.segment + 1 < self.total_segments {
                    // FIN/PSH/URG belong to the final segment only.
                    let flags = iph_len + 13;
                    buf[flags] &= !(0x01 | 0x08 | 0x20);
                }
            } else {
                buf[iph_len + 4..iph_len + 6]
                    .copy_from_slice(&((8 + seg_len) as u16).to_be_bytes());
            }
        }
        let payload = &packet[offset..offset + seg_len];
        if self.proto == 6 {
            let psum = fold64to32(
                u64::from(self.pseudo0) + u64::from(pseudo_len(self.version, total - iph_len)),
            );
            let mut sum = sum_words(&scratch[iph_len..self.hdr_len], psum);
            sum = sum_words(payload, sum);
            let sum = !fold(sum);
            scratch[field..field + 2].copy_from_slice(&sum.to_be_bytes());
        } else if !self.udp_zero_checksum {
            let psum = fold64to32(
                u64::from(self.pseudo0) + u64::from(pseudo_len(self.version, 8 + seg_len)),
            );
            let mut sum = sum_words(&scratch[iph_len..self.hdr_len], psum);
            sum = sum_words(payload, sum);
            let mut sum = !fold(sum);
            // RFC 768: a computed UDP checksum of zero is transmitted as
            // all-ones, because zero on the wire means "no checksum" (and
            // is outright illegal for IPv6).
            if sum == 0 {
                sum = u16::MAX;
            }
            scratch[field..field + 2].copy_from_slice(&sum.to_be_bytes());
        }
        if self.version == 4 {
            let sum = checksum(&scratch[..iph_len], 0);
            scratch[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        self.offset += seg_len;
        self.segment += 1;
        Some((offset, seg_len))
    }
}

// ---------------------------------------------------------------------------
// TX: coalesce packets of one flow into one GSO write
// ---------------------------------------------------------------------------

/// Header fields of one outgoing packet that the coalescer looks at.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Parsed {
    /// IP version.
    version: u8,
    /// IP header length.
    iph_len: usize,
    /// Transport header length.
    th_len: usize,
    /// IP protocol number.
    proto: u8,
    /// TCP sequence number (unused for UDP).
    seq: u32,
    /// Payload length.
    payload_len: usize,
    /// IP and transport headers with the volatile fields zeroed, used as the
    /// flow key: everything here must match for segments to be mergeable.
    /// Inline (max header is [`MAX_PARSED_HDR`]) so parsing never allocates.
    key: [u8; MAX_PARSED_HDR],
}

impl Parsed {
    fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() < 28 {
            return None;
        }
        let version = packet[0] >> 4;
        let (iph_len, proto) = match version {
            4 => {
                if packet[0] & 0x0f != 5 {
                    return None;
                }
                // DF is fine, but a fragment (MF set or nonzero offset)
                // must never be merged into a GSO super-packet.
                if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
                    return None;
                }
                (20usize, packet[9])
            }
            6 => {
                // Only a bare transport header is coalesced.
                (40usize, packet[6])
            }
            _ => return None,
        };
        if packet.len() <= iph_len {
            return None;
        }
        let (th_len, seq) = match proto {
            6 => {
                // The data offset lives at byte 12 of the TCP header, so that
                // byte must be readable before the header length is known.
                if iph_len + 13 > packet.len() {
                    return None;
                }
                let th_len = usize::from(packet[iph_len + 12] >> 4) * 4;
                if !(20..=60).contains(&th_len) {
                    return None;
                }
                if iph_len + th_len > packet.len() {
                    return None;
                }
                let flags = packet[iph_len + 13];
                // SYN, FIN, RST and URG carry connection state or control that
                // must not be merged into another segment.
                if flags & (0x01 | 0x02 | 0x04 | 0x20) != 0 {
                    return None;
                }
                let seq = u32::from_be_bytes([
                    packet[iph_len + 4],
                    packet[iph_len + 5],
                    packet[iph_len + 6],
                    packet[iph_len + 7],
                ]);
                (th_len, seq)
            }
            17 => {
                if iph_len + 8 > packet.len() {
                    return None;
                }
                (8, 0)
            }
            _ => return None,
        };
        let hdr_len = iph_len + th_len;
        let payload_len = packet.len() - hdr_len;
        if payload_len == 0 || payload_len > u16::MAX as usize {
            return None;
        }
        let mut key = [0u8; MAX_PARSED_HDR];
        key[..hdr_len].copy_from_slice(&packet[..hdr_len]);
        match version {
            4 => {
                key[2] = 0; // total length
                key[3] = 0;
                key[4] = 0; // identification
                key[5] = 0;
                key[10] = 0; // header checksum
                key[11] = 0;
            }
            _ => {
                key[4] = 0; // payload length
                key[5] = 0;
            }
        }
        if proto == 6 {
            key[iph_len + 4..iph_len + 8].fill(0); // sequence
            key[iph_len + 16..iph_len + 18].fill(0); // checksum
            // PSH is per-send and not part of the flow identity.
            key[iph_len + 13] &= !0x08;
        } else {
            key[iph_len + 4..iph_len + 6].fill(0); // UDP length
            key[iph_len + 6..iph_len + 8].fill(0); // UDP checksum
        }
        Some(Self {
            version,
            iph_len,
            th_len,
            proto,
            seq,
            payload_len,
            key,
        })
    }
}

/// One coalescing group: a virtio header, one IP+transport header, payloads.
struct TxGroup {
    buf: Vec<u8>,
    version: u8,
    iph_len: usize,
    hdr_len: usize,
    proto: u8,
    /// Payload bytes of every segment except a possible short final one.
    gso_size: usize,
    segments: usize,
    /// A short (< `gso_size`) final segment was appended: the kernel
    /// segments every segment but the last into exactly `gso_size` bytes,
    /// so nothing may follow the short one in this group.
    tail_closed: bool,
    next_seq: u32,
    csum_offset: usize,
    key: [u8; MAX_PARSED_HDR],
}

impl TxGroup {
    fn new(packet: &[u8], parsed: &Parsed) -> Self {
        let hdr_len = parsed.iph_len + parsed.th_len;
        let mut buf = Vec::with_capacity(VNET_HDR_LEN + packet.len());
        buf.resize(VNET_HDR_LEN, 0);
        buf.extend_from_slice(packet);
        let proto = parsed.proto;
        Self {
            buf,
            version: parsed.version,
            iph_len: parsed.iph_len,
            hdr_len,
            proto,
            gso_size: parsed.payload_len,
            segments: 1,
            tail_closed: false,
            next_seq: parsed.seq.wrapping_add(parsed.payload_len as u32),
            csum_offset: if proto == 6 { 16 } else { 6 },
            key: parsed.key,
        }
    }

    /// Whether `parsed` belongs to the same flow as this group (segment size
    /// and sequence continuity are checked separately in [`Self::can_append`]).
    fn matches_flow(&self, parsed: &Parsed) -> bool {
        parsed.version == self.version
            && parsed.iph_len == self.iph_len
            && parsed.th_len + parsed.iph_len == self.hdr_len
            && parsed.proto == self.proto
            && parsed.key[..self.hdr_len] == self.key[..self.hdr_len]
    }

    fn can_append(&self, packet: &[u8], parsed: &Parsed) -> bool {
        self.segments < MAX_GSO_SEGMENTS
            && !self.tail_closed
            && self.buf.len() + parsed.payload_len <= VNET_HDR_LEN + MAX_GSO_BUFFER
            && self.matches_flow(parsed)
            // Equal to `gso_size`, or shorter as the final segment.
            && parsed.payload_len <= self.gso_size
            && (parsed.proto != 6 || parsed.seq == self.next_seq)
            && packet.len() >= self.hdr_len
    }

    fn append(&mut self, packet: &[u8], parsed: &Parsed) {
        self.buf.extend_from_slice(&packet[self.hdr_len..]);
        self.segments += 1;
        if parsed.payload_len < self.gso_size {
            self.tail_closed = true;
        }
        self.next_seq = self.next_seq.wrapping_add(parsed.payload_len as u32);
    }

    /// Patches the super-packet header and returns the bytes to write.
    fn finish(&mut self) -> Vec<u8> {
        let total = self.buf.len() - VNET_HDR_LEN;
        let field = self.iph_len + self.csum_offset;
        let partial = {
            let packet = &mut self.buf[VNET_HDR_LEN..];
            match self.version {
                4 => {
                    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                    packet[10] = 0;
                    packet[11] = 0;
                    let sum = checksum(&packet[..self.iph_len], 0);
                    packet[10..12].copy_from_slice(&sum.to_be_bytes());
                }
                _ => {
                    packet[4..6].copy_from_slice(&((total - self.iph_len) as u16).to_be_bytes());
                }
            }
            if self.proto == 6 && self.segments > 1 {
                // PSH belongs to the last segment; the kernel segments the flow.
                packet[self.iph_len + 13] &= !(0x01 | 0x08 | 0x20);
            }
            // The kernel's own GSO packets carry the pseudo-header sum of the
            // whole super-packet here (verified against a locally generated
            // UDP_SEGMENT packet), not of one segment.
            let transport_len = (total - self.iph_len) as u16;
            if self.proto == 17 {
                // `__udp_gso_segment` adjusts the checksum field by
                // (new segment length − old UDP length), so the length
                // field must describe the whole super-packet — leaving the
                // first datagram's length there corrupts every segment
                // checksum after the kernel completes them (verified
                // against software segmentation on a real TUN).
                packet[self.iph_len + 4..self.iph_len + 6]
                    .copy_from_slice(&transport_len.to_be_bytes());
            }
            if self.version == 4 {
                fold(pseudo_v4(
                    &packet[12..16],
                    &packet[16..20],
                    self.proto,
                    transport_len,
                ))
            } else {
                fold(pseudo_v6(
                    &packet[8..24],
                    &packet[24..40],
                    self.proto,
                    u32::from(transport_len),
                ))
            }
        };
        self.buf[VNET_HDR_LEN + field..VNET_HDR_LEN + field + 2]
            .copy_from_slice(&partial.to_be_bytes());
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: match (self.proto, self.version) {
                (6, 4) => VIRTIO_NET_HDR_GSO_TCPV4,
                (6, _) => VIRTIO_NET_HDR_GSO_TCPV6,
                _ => VIRTIO_NET_HDR_GSO_UDP_L4,
            },
            hdr_len: self.hdr_len as u16,
            gso_size: self.gso_size as u16,
            csum_start: self.iph_len as u16,
            csum_offset: self.csum_offset as u16,
        };
        self.buf[..VNET_HDR_LEN].copy_from_slice(&hdr.encode());
        std::mem::take(&mut self.buf)
    }
}

/// Coalesces packet writes into GSO buffers, one per (flow, segment size).
///
/// Several groups may be open at once so interleaved flows of one flush
/// round still merge: a packet appends to the newest group of its flow (the
/// only group whose segments all precede it, which keeps same-flow order
/// under the FIFO flush) when the size rule and — for TCP — sequence
/// continuity allow, otherwise it opens a new group with its own size. A
/// packet shorter than the group's segment size is accepted only as the
/// final segment: the kernel slices every earlier segment into exactly
/// `gso_size` bytes. Groups are taken oldest-first, so the descriptor sees
/// the packets in (per-flow) emission order.
pub struct TxBatch {
    /// Open groups in creation order; at most [`MAX_TX_GROUPS`].
    groups: Vec<TxGroup>,
    /// Accepted `TUNSETOFFLOAD` mask; a packet is coalesced only when the
    /// kernel negotiated segmentation for its (protocol, IP version).
    offload: u32,
}

impl Default for TxBatch {
    /// All offloads enabled, as [`TxBatch::with_offload`] with `u32::MAX`:
    /// direct users (tests, benches) opted in by constructing a batch.
    fn default() -> Self {
        Self::with_offload(u32::MAX)
    }
}

impl TxBatch {
    /// Coalescer for a descriptor with the given accepted offload mask.
    pub fn with_offload(offload: u32) -> Self {
        Self {
            groups: Vec::new(),
            offload,
        }
    }

    /// Whether the kernel negotiated segmentation for this packet.
    fn offload_allows(&self, parsed: &Parsed) -> bool {
        let bit = match (parsed.proto, parsed.version) {
            (6, 4) => TUN_F_TSO4,
            (6, _) => TUN_F_TSO6,
            (17, 4) => TUN_F_USO4,
            (_, _) => TUN_F_USO6,
        };
        self.offload & bit != 0
    }

    /// Whether any group is open.
    pub fn is_open(&self) -> bool {
        !self.groups.is_empty()
    }

    /// Number of open groups.
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    /// Bytes currently staged across all groups.
    pub fn len(&self) -> usize {
        self.groups.iter().map(|group| group.buf.len()).sum()
    }

    /// Whether nothing is staged.
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// Stages `packet`, appending it to the newest group of its flow when
    /// possible and opening a new group otherwise.
    ///
    /// Returns `true` when the packet was taken. `false` means the packet
    /// was not modified and can be retried after a flush: either it is not
    /// coalescable (unparseable, or no negotiated offload for its
    /// protocol/version) or all [`MAX_TX_GROUPS`] groups are open.
    pub fn push(&mut self, packet: &[u8]) -> bool {
        let Some(parsed) = Parsed::parse(packet) else {
            return false;
        };
        if !self.offload_allows(&parsed) {
            return false;
        }
        // Only the newest group of a flow may accept the packet: appending
        // to an older group would let a later group holding earlier packets
        // of the same flow overtake it at flush time.
        let newest = self
            .groups
            .iter()
            .rposition(|group| group.matches_flow(&parsed));
        if let Some(index) = newest
            && self.groups[index].can_append(packet, &parsed)
        {
            self.groups[index].append(packet, &parsed);
            return true;
        }
        if self.groups.len() < MAX_TX_GROUPS {
            self.groups.push(TxGroup::new(packet, &parsed));
            true
        } else {
            false
        }
    }

    /// Closes the oldest group and returns it ready for one write.
    pub fn take(&mut self) -> Option<Vec<u8>> {
        if self.groups.is_empty() {
            return None;
        }
        let mut group = self.groups.remove(0);
        Some(group.finish())
    }

    /// Number of segments across all open groups.
    pub fn segments(&self) -> usize {
        self.groups.iter().map(|group| group.segments).sum()
    }

    /// Number of segments in the oldest group (0 when none is open).
    fn oldest_segments(&self) -> usize {
        self.groups.first().map_or(0, |group| group.segments)
    }
}

// ---------------------------------------------------------------------------
// Async device adapter
// ---------------------------------------------------------------------------

/// Counters of [`GsoDevice`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GsoStats {
    /// Reads issued to the descriptor.
    pub rx_reads: u64,
    /// Packets delivered to the stack.
    pub rx_packets: u64,
    /// Bytes delivered to the stack (IP packets, without virtio headers).
    pub rx_bytes: u64,
    /// Reads that carried more than one segment.
    pub rx_gso: u64,
    /// Reads dropped because their header or layout was not understood.
    pub rx_invalid: u64,
    /// Writes issued to the descriptor.
    pub tx_writes: u64,
    /// Packets accepted from the stack.
    pub tx_packets: u64,
    /// Bytes accepted from the stack (IP packets, without virtio headers).
    pub tx_bytes: u64,
    /// Writes that carried more than one segment.
    pub tx_gso: u64,
}

impl GsoStats {
    /// Average segments per descriptor read (1.0 when GSO never fires).
    pub fn rx_segments_per_read(&self) -> f64 {
        if self.rx_reads == 0 {
            0.0
        } else {
            self.rx_packets as f64 / self.rx_reads as f64
        }
    }

    /// Average segments per descriptor write (1.0 when coalescing never fires).
    pub fn tx_segments_per_write(&self) -> f64 {
        if self.tx_writes == 0 {
            0.0
        } else {
            self.tx_packets as f64 / self.tx_writes as f64
        }
    }

    /// Segments coalesced into GSO writes.
    pub fn tx_segments_saved(&self) -> u64 {
        self.tx_packets.saturating_sub(self.tx_writes)
    }
}

/// A packet device over a vnet-hdr TUN that presents single packets to the
/// stack.
///
/// Reads are split into individual packets; writes are coalesced per flow and
/// flushed by [`AsyncWrite::poll_flush`]. The stack flushes once per batch, so
/// a packet never waits for a timer.
pub struct GsoDevice<D> {
    inner: D,
    mtu: usize,
    rx_in: Vec<u8>,
    /// IP packet length of the current read (without the virtio header).
    rx_packet_len: usize,
    /// Segments of the current GSO read still to deliver.
    rx_split: Option<SplitState>,
    /// Scratch header of the segment being delivered.
    rx_hdr: [u8; MAX_PARSED_HDR],
    tx: TxBatch,
    pending: VecDeque<Vec<u8>>,
    pending_offset: usize,
    stats: GsoStats,
}

impl<D> GsoDevice<D> {
    /// Wraps `inner` (a descriptor that exchanges vnet-hdr packets) with
    /// write coalescing enabled.
    pub fn new(inner: D, mtu: usize) -> Self {
        Self::with_offload(inner, mtu, u32::MAX)
    }

    /// Wraps `inner`, coalescing writes only for the (protocol, IP version)
    /// pairs whose TSO/USO bit `offload` carries.
    pub fn with_offload(inner: D, mtu: usize, offload: u32) -> Self {
        Self {
            inner,
            mtu,
            rx_in: vec![0; RX_BUFFER],
            rx_packet_len: 0,
            rx_split: None,
            rx_hdr: [0; MAX_PARSED_HDR],
            tx: TxBatch::with_offload(offload),
            pending: VecDeque::new(),
            pending_offset: 0,
            stats: GsoStats::default(),
        }
    }

    /// Current counters.
    pub fn stats(&self) -> GsoStats {
        self.stats
    }

    /// Underlying device.
    pub fn get_ref(&self) -> &D {
        &self.inner
    }
}

impl<D: AsyncWrite + Unpin + OwnedWrite> GsoDevice<D> {
    /// Writes out everything staged so far.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            // Hand a whole coalesced super-packet to a device that can own it
            // (the io_uring rings): no staging copy. A device that cannot take
            // it right now gets the buffer back and the copy path below runs.
            if D::OWNED_WRITES && self.pending_offset == 0 && !self.pending.is_empty() {
                let front = self.pending.pop_front().expect("checked");
                match self.inner.try_write_owned(front) {
                    Ok(_) => {
                        self.stats.tx_writes += 1;
                        continue;
                    }
                    Err((error, front)) => {
                        self.pending.push_front(front);
                        // Not taken: the copy path below either retries after
                        // a drain (WouldBlock) or uses the plain device (the
                        // ring already fell back). A real write error is the
                        // caller's.
                        if !matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Unsupported
                        ) {
                            return Poll::Ready(Err(error));
                        }
                    }
                }
            }
            let Some(front) = self.pending.front() else {
                // Everything staged reached the inner device. The inner flush
                // belongs to the outer [`AsyncWrite::poll_flush`] only: a
                // drain triggered by a full staging queue must not turn every
                // coalesced group into its own submit (a ring device pays one
                // `io_uring_enter` per inner flush).
                return Poll::Ready(Ok(()));
            };
            let rest = &front[self.pending_offset..];
            match Pin::new(&mut self.inner).poll_write(cx, rest) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(written)) => {
                    self.pending_offset += written;
                    if self.pending_offset >= front.len() {
                        self.pending.pop_front();
                        self.pending_offset = 0;
                        self.stats.tx_writes += 1;
                    }
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// Closes the oldest open group (if any) into the output queue.
    fn close_oldest_group(&mut self) {
        if self.tx.oldest_segments() > 1 {
            self.stats.tx_gso += 1;
        }
        if let Some(buffer) = self.tx.take() {
            self.pending.push_back(buffer);
        }
    }

    /// Closes every open group into the output queue, oldest first.
    fn close_all_groups(&mut self) {
        while !self.tx.is_empty() {
            self.close_oldest_group();
        }
    }
}

impl<D> std::fmt::Debug for GsoDevice<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GsoDevice")
            .field("mtu", &self.mtu)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl<D: AsyncWrite + Unpin + OwnedWrite> AsyncWrite for GsoDevice<D> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if buf.len() > this.mtu + 64 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet exceeds the TUN MTU",
            )));
        }
        // Do not accept a packet into a full queue: a `Pending` return must
        // mean "nothing was taken", otherwise `write_all` would duplicate it.
        while this.pending.len() >= TX_PENDING_MAX {
            match this.poll_drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if this.tx.push(buf) {
            this.stats.tx_packets += 1;
            this.stats.tx_bytes += buf.len() as u64;
            return Poll::Ready(Ok(buf.len()));
        }
        // The packet was not taken. A coalescable packet only fails when all
        // groups are open: flush the oldest group and retry once (the new
        // group is younger than every open one, so order is preserved).
        let coalescable = Parsed::parse(buf).is_some_and(|parsed| this.tx.offload_allows(&parsed));
        if coalescable {
            this.close_oldest_group();
            if this.pending.len() >= TX_PENDING_MAX {
                match this.poll_drain(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if this.tx.push(buf) {
                this.stats.tx_packets += 1;
                this.stats.tx_bytes += buf.len() as u64;
                return Poll::Ready(Ok(buf.len()));
            }
        }
        // Not coalescable (ICMP, fragmented, TCP with control flags, empty
        // UDP datagram, or no negotiated offload for its protocol/version):
        // close every open group first so this packet cannot overtake
        // earlier same-flow segments, then send it with a zero virtio header
        // as one packet.
        this.close_all_groups();
        let mut out = vec![0u8; VNET_HDR_LEN];
        out.extend_from_slice(buf);
        this.pending.push_back(out);
        this.stats.tx_packets += 1;
        this.stats.tx_bytes += buf.len() as u64;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.close_all_groups();
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl<D: AsyncRead + Unpin + StableRead> AsyncRead for GsoDevice<D> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            // Deliver the next segment of the current GSO read straight from
            // the read buffer: only the small header is patched into scratch,
            // the payload is never copied twice.
            if let Some((offset, seg_len)) = this.rx_split.as_mut().and_then(|split| {
                split.emit(
                    &this.rx_in[VNET_HDR_LEN..VNET_HDR_LEN + this.rx_packet_len],
                    &mut this.rx_hdr,
                )
            }) {
                let hdr_len = this.rx_split.as_ref().map_or(0, |split| split.hdr_len);
                if buf.remaining() < hdr_len + seg_len {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "packet of {} bytes does not fit the read buffer",
                            hdr_len + seg_len
                        ),
                    )));
                }
                buf.put_slice(&this.rx_hdr[..hdr_len]);
                buf.put_slice(&this.rx_in[VNET_HDR_LEN + offset..VNET_HDR_LEN + offset + seg_len]);
                this.stats.rx_packets += 1;
                this.stats.rx_bytes += (hdr_len + seg_len) as u64;
                if this
                    .rx_split
                    .as_ref()
                    .is_some_and(|split| split.segment >= split.total_segments)
                {
                    this.rx_split = None;
                }
                return Poll::Ready(Ok(()));
            }
            this.rx_split = None;
            let mut read_buf = ReadBuf::new(&mut this.rx_in);
            match StableRead::poll_read_stable(Pin::new(&mut this.inner), cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled().len();
                    if filled == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    this.stats.rx_reads += 1;
                    let hdr = match VirtioNetHdr::parse(&this.rx_in[..filled]) {
                        Ok(hdr) => hdr,
                        Err(err) => {
                            this.stats.rx_invalid += 1;
                            log::debug!("dropping TUN read with bad virtio header: {err}");
                            continue;
                        }
                    };
                    this.rx_packet_len = filled - VNET_HDR_LEN;
                    if !hdr.is_gso() {
                        let end = filled;
                        if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
                            if this.rx_packet_len > this.mtu.saturating_add(64) {
                                this.stats.rx_invalid += 1;
                                continue;
                            }
                            if let Err(err) = complete_checksum(
                                &mut this.rx_in[VNET_HDR_LEN..end],
                                hdr.csum_start,
                                hdr.csum_offset,
                            ) {
                                this.stats.rx_invalid += 1;
                                log::debug!("dropping TUN read with bad checksum header: {err}");
                                continue;
                            }
                        }
                        if buf.remaining() < this.rx_packet_len {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "packet of {} bytes does not fit the read buffer",
                                    this.rx_packet_len
                                ),
                            )));
                        }
                        buf.put_slice(&this.rx_in[VNET_HDR_LEN..end]);
                        this.stats.rx_packets += 1;
                        this.stats.rx_bytes += this.rx_packet_len as u64;
                        return Poll::Ready(Ok(()));
                    }
                    // A TCP super-packet fits the caller's buffer as one
                    // segment: hand it over whole (smoltcp trims it to its
                    // window) instead of splitting it into `gso_size` pieces.
                    let tcp_gso = matches!(
                        hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN,
                        VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_TCPV6
                    );
                    if tcp_gso
                        && buf.remaining() >= this.rx_packet_len
                        && let Ok(len) = merge_tcp(&mut this.rx_in[..filled], &hdr)
                    {
                        buf.put_slice(&this.rx_in[VNET_HDR_LEN..VNET_HDR_LEN + len]);
                        this.stats.rx_gso += 1;
                        this.stats.rx_packets += 1;
                        this.stats.rx_bytes += len as u64;
                        return Poll::Ready(Ok(()));
                    }
                    match SplitState::parse(
                        &this.rx_in[VNET_HDR_LEN..VNET_HDR_LEN + this.rx_packet_len],
                        &hdr,
                        this.mtu,
                    ) {
                        Ok(split) => {
                            this.stats.rx_gso += 1;
                            this.rx_split = Some(split);
                        }
                        Err(err) => {
                            this.stats.rx_invalid += 1;
                            log::debug!("dropping TUN read with bad virtio header: {err}");
                        }
                    }
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Negotiation
// ---------------------------------------------------------------------------

/// Result of asking a TUN descriptor for vnet headers and offloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VnetSupport {
    /// `IFF_VNET_HDR` is set and the kernel accepted an offload mask.
    Enabled(Offload),
    /// The kernel or the permissions do not allow it; the caller keeps the
    /// per-packet path.
    Unavailable,
}

/// Linux `_IOC` request numbers and flags of the TUN driver.
#[cfg(target_os = "linux")]
mod tun_ioctl {
    /// `TUNGETIFF`.
    pub const TUNGETIFF: libc::c_ulong = 0x800454d2;
    /// `TUNSETVNETHDRSZ`.
    pub const TUNSETVNETHDRSZ: libc::c_ulong = 0x400454d8;
    /// `TUNSETOFFLOAD` (the mask is passed by value, not by pointer).
    pub const TUNSETOFFLOAD: libc::c_ulong = 0x400454d0;
    /// `IFF_VNET_HDR`.
    pub const IFF_VNET_HDR: u16 = 0x4000;
}

/// Whether the descriptor already exchanges virtio-net headed packets.
///
/// The flag is a property of the TUN device and can only be chosen when the
/// device is created: `TUNSETIFF` on an attached single-queue descriptor
/// returns `EEXIST`, and attaching a second descriptor to change the flags
/// returns `EBUSY`. That is why Android's `VpnService` fd cannot be upgraded
/// in place, while the desktop creates its interface with the flag.
#[cfg(target_os = "linux")]
pub fn vnet_header_enabled(fd: std::os::fd::RawFd) -> io::Result<bool> {
    let mut req = [0u8; 40];
    // SAFETY: `req` is a full `ifreq` buffer and the descriptor is live.
    let rc = unsafe { libc::ioctl(fd, tun_ioctl::TUNGETIFF, req.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(u16::from_ne_bytes([req[16], req[17]]) & tun_ioctl::IFF_VNET_HDR != 0)
}

/// Sets the 10-byte header and the largest `TUNSETOFFLOAD` mask the kernel
/// accepts on a descriptor created with `IFF_VNET_HDR`.
#[cfg(target_os = "linux")]
pub fn apply_offload(fd: std::os::fd::RawFd) -> io::Result<Offload> {
    let size: libc::c_int = VNET_HDR_LEN as libc::c_int;
    // SAFETY: `size` is a live `int` and the descriptor is a TUN.
    let rc = unsafe { libc::ioctl(fd, tun_ioctl::TUNSETVNETHDRSZ, &size) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut last = None;
    for mask in OFFLOAD_ATTEMPTS {
        // SAFETY: `TUNSETOFFLOAD` takes the mask by value; the descriptor is a
        // TUN created with `IFF_VNET_HDR`.
        let rc = unsafe { libc::ioctl(fd, tun_ioctl::TUNSETOFFLOAD, mask as libc::c_ulong) };
        if rc >= 0 {
            return Ok(Offload { mask });
        }
        last = Some(io::Error::last_os_error());
    }
    Err(last.unwrap_or_else(|| io::Error::from_raw_os_error(libc::EINVAL)))
}

/// Non-Linux hosts have no vnet-hdr TUN; the caller keeps the plain path.
#[cfg(not(target_os = "linux"))]
pub fn vnet_header_enabled(_fd: std::os::fd::RawFd) -> io::Result<bool> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "vnet-hdr TUN is Linux-only",
    ))
}

/// Non-Linux hosts have no vnet-hdr TUN; the caller keeps the plain path.
#[cfg(not(target_os = "linux"))]
pub fn apply_offload(_fd: std::os::fd::RawFd) -> io::Result<Offload> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "vnet-hdr TUN is Linux-only",
    ))
}

/// Best-effort probe of an inherited descriptor (Android `VpnService`).
///
/// Never assumes success: the flag has to be present already, and the offload
/// mask has to be accepted. A negative result leaves the plain path intact.
pub fn probe_vnet_header(fd: std::os::fd::RawFd) -> VnetSupport {
    match vnet_header_enabled(fd) {
        Ok(true) => match apply_offload(fd) {
            Ok(offload) => VnetSupport::Enabled(offload),
            Err(err) => {
                log::info!(
                    "TUN has a vnet header but no segmentation offload ({err}); per-packet path"
                );
                VnetSupport::Unavailable
            }
        },
        Ok(false) => {
            log::info!(
                "TUN vnet header is not set on the descriptor (only the creating side can set it); per-packet path"
            );
            VnetSupport::Unavailable
        }
        Err(err) => {
            log::info!("TUN vnet header probe failed ({err}); per-packet path");
            VnetSupport::Unavailable
        }
    }
}

// ---------------------------------------------------------------------------
// Tests: header codec, split, coalesce
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn ipv4_tcp_packet(seq: u32, payload: &[u8], last: bool) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&7u16.to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let csum = checksum(&p[..20], 0);
        p[10..12].copy_from_slice(&csum.to_be_bytes());
        p[20..22].copy_from_slice(&1234u16.to_be_bytes());
        p[22..24].copy_from_slice(&80u16.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&1u32.to_be_bytes());
        p[32] = 5 << 4;
        p[33] = 0x10 | if last { 0x08 } else { 0 };
        p[34..36].copy_from_slice(&8192u16.to_be_bytes());
        p[20 + 20..].copy_from_slice(payload);
        let psum = pseudo_v4(&p[12..16], &p[16..20], 6, (20 + payload.len()) as u16);
        let csum = checksum(&p[20..], psum);
        p[36..38].copy_from_slice(&csum.to_be_bytes());
        p
    }

    pub(super) fn ipv4_udp_packet(payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let csum = checksum(&p[..20], 0);
        p[10..12].copy_from_slice(&csum.to_be_bytes());
        p[20..22].copy_from_slice(&5000u16.to_be_bytes());
        p[22..24].copy_from_slice(&53u16.to_be_bytes());
        p[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        let psum = pseudo_v4(&p[12..16], &p[16..20], 17, (8 + payload.len()) as u16);
        let csum = checksum(&p[20..], psum);
        p[26..28].copy_from_slice(&csum.to_be_bytes());
        p
    }

    pub(super) fn ipv6_tcp_packet(seq: u32, payload: &[u8]) -> Vec<u8> {
        let total = 40 + 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p[40..42].copy_from_slice(&1234u16.to_be_bytes());
        p[42..44].copy_from_slice(&80u16.to_be_bytes());
        p[44..48].copy_from_slice(&seq.to_be_bytes());
        p[48..52].copy_from_slice(&1u32.to_be_bytes());
        p[52] = 5 << 4;
        p[53] = 0x10;
        p[54..56].copy_from_slice(&8192u16.to_be_bytes());
        p[60..].copy_from_slice(payload);
        let psum = pseudo_v6(&p[8..24], &p[24..40], 6, (20 + payload.len()) as u32);
        let csum = checksum(&p[40..], psum);
        p[56..58].copy_from_slice(&csum.to_be_bytes());
        p
    }

    pub(super) fn ipv6_udp_packet(payload: &[u8]) -> Vec<u8> {
        let total = 40 + 8 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p[40..42].copy_from_slice(&5000u16.to_be_bytes());
        p[42..44].copy_from_slice(&53u16.to_be_bytes());
        p[44..46].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[48..].copy_from_slice(payload);
        let psum = pseudo_v6(&p[8..24], &p[24..40], 17, (8 + payload.len()) as u32);
        let csum = checksum(&p[40..], psum);
        p[46..48].copy_from_slice(&csum.to_be_bytes());
        p
    }

    fn header_for(hdr: VirtioNetHdr, packet: &[u8]) -> Vec<u8> {
        let mut wire = hdr.encode().to_vec();
        wire.extend_from_slice(packet);
        wire
    }

    fn tcp_gso_header(iph_len: u16, hdr_len: u16, gso_size: u16) -> VirtioNetHdr {
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: if iph_len == 20 {
                VIRTIO_NET_HDR_GSO_TCPV4
            } else {
                VIRTIO_NET_HDR_GSO_TCPV6
            },
            hdr_len,
            gso_size,
            csum_start: iph_len,
            csum_offset: 16,
        }
    }

    #[test]
    fn header_roundtrip() {
        let hdr = VirtioNetHdr {
            flags: 1,
            gso_type: 5,
            hdr_len: 28,
            gso_size: 1400,
            csum_start: 20,
            csum_offset: 6,
        };
        let wire = hdr.encode();
        assert_eq!(VirtioNetHdr::parse(&wire).unwrap(), hdr);
    }

    #[test]
    fn truncated_header_is_rejected() {
        assert_eq!(
            VirtioNetHdr::parse(&[0u8; 9]).unwrap_err(),
            VnetError::TruncatedHeader(9)
        );
    }

    #[test]
    fn wrong_gso_type_is_rejected() {
        let mut wire = [0u8; VNET_HDR_LEN];
        wire[1] = 2; // VIRTIO_NET_HDR_GSO_UDP (legacy UFO), not supported
        wire[4..6].copy_from_slice(&1400u16.to_le_bytes());
        assert_eq!(
            VirtioNetHdr::parse(&wire).unwrap_err(),
            VnetError::UnsupportedGsoType(2)
        );
    }

    #[test]
    fn gso_without_size_is_rejected() {
        let mut wire = [0u8; VNET_HDR_LEN];
        wire[1] = VIRTIO_NET_HDR_GSO_TCPV4;
        wire[2..4].copy_from_slice(&40u16.to_le_bytes());
        wire[6..8].copy_from_slice(&20u16.to_le_bytes());
        assert_eq!(
            VirtioNetHdr::parse(&wire).unwrap_err(),
            VnetError::ZeroGsoSize
        );
    }

    #[test]
    fn gso_with_bad_header_len_is_rejected() {
        let mut wire = [0u8; VNET_HDR_LEN];
        wire[1] = VIRTIO_NET_HDR_GSO_TCPV4;
        wire[2..4].copy_from_slice(&20u16.to_le_bytes());
        wire[4..6].copy_from_slice(&1400u16.to_le_bytes());
        wire[6..8].copy_from_slice(&20u16.to_le_bytes());
        assert!(matches!(
            VirtioNetHdr::parse(&wire).unwrap_err(),
            VnetError::BadHeaderLen { .. }
        ));
    }

    /// One TCP GSO super-packet with two 100-byte segments.
    fn tcp_gso_read() -> Vec<u8> {
        let seg1 = ipv4_tcp_packet(1000, &[0xaa; 100], false);
        let seg2 = ipv4_tcp_packet(1100, &[0xbb; 100], true);
        let mut packet = seg1[..40].to_vec();
        packet.extend_from_slice(&seg1[40..]);
        packet.extend_from_slice(&seg2[40..]);
        header_for(tcp_gso_header(20, 40, 100), &packet)
    }

    #[test]
    fn a_tcp_gso_read_arrives_whole_when_the_buffer_fits() {
        let read = tcp_gso_read();
        let mut device = GsoDevice::new(
            ScriptedReader {
                reads: [read].into(),
            },
            1500,
        );
        let mut storage = [0u8; 4096];
        let mut buf = ReadBuf::new(&mut storage);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            Pin::new(&mut device)
                .poll_read(&mut cx, &mut buf)
                .is_ready()
        );
        let pkt = buf.filled();
        // One segment: 40-byte header + both payloads.
        assert_eq!(pkt.len(), 240);
        assert_eq!(&pkt[40..140], &[0xaa; 100]);
        assert_eq!(&pkt[140..], &[0xbb; 100]);
        assert_eq!(checksum(&pkt[..20], 0), 0, "IPv4 header checksum");
        let psum = pseudo_v4(&pkt[12..16], &pkt[16..20], 6, (pkt.len() - 20) as u16);
        assert_eq!(checksum(&pkt[20..], psum), 0, "TCP checksum");
        // The whole block was delivered by one poll.
        let mut storage = [0u8; 4096];
        let mut buf = ReadBuf::new(&mut storage);
        assert!(
            Pin::new(&mut device)
                .poll_read(&mut cx, &mut buf)
                .is_ready()
                && buf.filled().is_empty(),
            "a second packet was pending"
        );
    }

    #[test]
    fn a_tcp_gso_read_is_split_when_the_buffer_is_mtu_sized() {
        let read = tcp_gso_read();
        let mut device = GsoDevice::new(
            ScriptedReader {
                reads: [read].into(),
            },
            1500,
        );
        let mut storage = [0u8; 140];
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for want in [[0xaa; 100], [0xbb; 100]] {
            let mut buf = ReadBuf::new(&mut storage);
            assert!(
                Pin::new(&mut device)
                    .poll_read(&mut cx, &mut buf)
                    .is_ready()
            );
            let pkt = buf.filled();
            assert_eq!(pkt.len(), 140);
            assert_eq!(&pkt[40..], &want);
            let psum = pseudo_v4(&pkt[12..16], &pkt[16..20], 6, (pkt.len() - 20) as u16);
            assert_eq!(checksum(&pkt[20..], psum), 0, "TCP checksum");
        }
    }

    #[test]
    fn splits_tcp4_gso_into_segments_with_valid_checksums() {
        let seg1 = ipv4_tcp_packet(1000, &[0xaa; 100], false);
        let seg2 = ipv4_tcp_packet(1100, &[0xbb; 100], true);
        // Super-packet: first header, both payloads.
        let mut packet = seg1[..40].to_vec();
        packet.extend_from_slice(&seg1[40..]);
        packet.extend_from_slice(&seg2[40..]);
        let hdr = tcp_gso_header(20, 40, 100);
        let read = header_for(hdr, &packet);
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        let seen = split_read(&read, 1500, &mut out, &mut ranges).unwrap();
        assert_eq!(seen, hdr);
        assert_eq!(ranges.len(), 2);
        let first = &out[ranges[0].0..ranges[0].0 + ranges[0].1];
        let second = &out[ranges[1].0..ranges[1].0 + ranges[1].1];
        assert_eq!(first.len(), 140);
        assert_eq!(second.len(), 140);
        // The split segment must be byte-identical to the original packet
        // apart from the IPv4 ID (the kernel bumps it per segment).
        assert_eq!(first[0], 0x45);
        assert_eq!(u16::from_be_bytes([first[4], first[5]]), 7);
        assert_eq!(u16::from_be_bytes([second[4], second[5]]), 8);
        // The super-packet carries only the first header: flags and the
        // checksum are re-derived per segment, so compare the stable fields.
        for (split, original) in [(first, &seg1), (second, &seg2)] {
            assert_eq!(&split[8..10], &original[8..10]); // TTL, protocol
            assert_eq!(&split[12..20], &original[12..20]); // addresses
            assert_eq!(&split[20..24], &original[20..24]); // ports
            assert_eq!(&split[40..], &original[40..]); // payload
        }
        assert_eq!(
            u32::from_be_bytes([second[24], second[25], second[26], second[27]]),
            1100
        );
        // Recompute both checksums independently.
        for pkt in [first, second] {
            let ip_ok = checksum(&pkt[..20], 0);
            assert_eq!(ip_ok, 0, "IPv4 header checksum");
            let psum = pseudo_v4(&pkt[12..16], &pkt[16..20], 6, (pkt.len() - 20) as u16);
            assert_eq!(checksum(&pkt[20..], psum), 0, "TCP checksum");
        }
    }

    #[test]
    fn splits_tcp6_gso() {
        let seg1 = ipv6_tcp_packet(5, &[1u8; 64]);
        let seg2 = ipv6_tcp_packet(69, &[2u8; 64]);
        let mut packet = seg1[..60].to_vec();
        packet.extend_from_slice(&seg1[60..]);
        packet.extend_from_slice(&seg2[60..]);
        let hdr = tcp_gso_header(40, 60, 64);
        let read = header_for(hdr, &packet);
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        split_read(&read, 1500, &mut out, &mut ranges).unwrap();
        assert_eq!(ranges.len(), 2);
        for &(start, len) in &ranges {
            let pkt = &out[start..start + len];
            assert_eq!(pkt[0] >> 4, 6);
            let psum = pseudo_v6(&pkt[8..24], &pkt[24..40], 6, (len - 40) as u32);
            assert_eq!(checksum(&pkt[40..], psum), 0);
        }
    }

    #[test]
    fn splits_udp_l4_gso_and_keeps_datagram_lengths() {
        let payload = [0x5au8; 120];
        let mut packet = ipv4_udp_packet(&payload)[..28].to_vec();
        packet.extend_from_slice(&payload);
        packet.extend_from_slice(&payload);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
            hdr_len: 28,
            gso_size: 120,
            csum_start: 20,
            csum_offset: 6,
        };
        let read = header_for(hdr, &packet);
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        split_read(&read, 1500, &mut out, &mut ranges).unwrap();
        assert_eq!(ranges.len(), 2);
        for &(start, len) in &ranges {
            let pkt = &out[start..start + len];
            assert_eq!(len, 148);
            assert_eq!(u16::from_be_bytes([pkt[24], pkt[25]]), 128);
            let psum = pseudo_v4(&pkt[12..16], &pkt[16..20], 17, 128);
            assert_eq!(checksum(&pkt[20..], psum), 0);
        }
    }

    #[test]
    fn completes_needs_csum_on_a_plain_packet() {
        let mut packet = ipv4_udp_packet(&[0x42; 32]);
        // Simulate CHECKSUM_PARTIAL: only the pseudo-header sum is present.
        let psum = pseudo_v4(&packet[12..16], &packet[16..20], 17, 40);
        let partial = fold(psum);
        packet[26..28].copy_from_slice(&partial.to_be_bytes());
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 0,
            gso_size: 0,
            csum_start: 20,
            csum_offset: 6,
        };
        let read = header_for(hdr, &packet);
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        split_read(&read, 1500, &mut out, &mut ranges).unwrap();
        let pkt = &out[ranges[0].0..ranges[0].0 + ranges[0].1];
        let psum = pseudo_v4(&pkt[12..16], &pkt[16..20], 17, 40);
        assert_eq!(checksum(&pkt[20..], psum), 0);
    }

    #[test]
    fn split_rejects_gso_type_that_does_not_match_the_packet() {
        let packet = ipv4_tcp_packet(1, &[0u8; 10], true);
        let mut hdr = tcp_gso_header(20, 40, 10);
        hdr.gso_type = VIRTIO_NET_HDR_GSO_TCPV6;
        let read = header_for(hdr, &packet);
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        assert!(matches!(
            split_read(&read, 1500, &mut out, &mut ranges).unwrap_err(),
            VnetError::TypeMismatch { .. }
        ));
    }

    #[test]
    fn split_rejects_truncated_packet() {
        let packet = ipv4_tcp_packet(1, &[0u8; 10], true);
        let hdr = tcp_gso_header(20, 40, 10);
        let full = header_for(hdr, &packet);
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        // Cut into the transport header.
        assert!(matches!(
            split_read(&full[..VNET_HDR_LEN + 30], 1500, &mut out, &mut ranges).unwrap_err(),
            VnetError::TruncatedPacket(..)
        ));
    }

    #[test]
    fn coalesces_two_tcp_packets_into_one_gso_buffer() {
        let p1 = ipv4_tcp_packet(100, &[1u8; 100], false);
        let p2 = ipv4_tcp_packet(200, &[2u8; 100], true);
        let mut batch = TxBatch::default();
        assert!(batch.push(&p1));
        assert!(batch.push(&p2));
        assert_eq!(batch.segments(), 2);
        let wire = batch.take().expect("group");
        let hdr = VirtioNetHdr::parse(&wire).unwrap();
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(hdr.gso_size, 100);
        assert_eq!(hdr.hdr_len, 40);
        assert_eq!(hdr.csum_start, 20);
        assert_eq!(hdr.csum_offset, 16);
        assert_eq!(wire.len(), VNET_HDR_LEN + 40 + 200);
        // The checksum field carries the folded pseudo-header sum of the whole
        // super-packet (the convention the kernel itself emits on GSO reads).
        let packet = &wire[VNET_HDR_LEN..];
        let field = 20 + 16;
        let expected = fold(pseudo_v4(&packet[12..16], &packet[16..20], 6, 220));
        assert_eq!(
            u16::from_be_bytes([packet[field], packet[field + 1]]),
            expected
        );
        // PSH was cleared from the merged header.
        assert_eq!(packet[33] & 0x08, 0);
        assert_eq!(u16::from_be_bytes([packet[2], packet[3]]), 240);
        // The kernel must be able to split what we emit: every segment comes
        // back with its own sequence number and a valid checksum.
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        split_read(&wire, 1500, &mut out, &mut ranges).unwrap();
        assert_eq!(ranges.len(), 2);
        for (index, &(start, len)) in ranges.iter().enumerate() {
            let segment = &out[start..start + len];
            let seq = u32::from_be_bytes([segment[24], segment[25], segment[26], segment[27]]);
            assert_eq!(seq, 100 + index as u32 * 100);
            let psum = pseudo_v4(&segment[12..16], &segment[16..20], 6, (len - 20) as u16);
            assert_eq!(checksum(&segment[20..], psum), 0, "segment checksum");
        }
    }

    #[test]
    fn coalesces_udp_datagrams() {
        let p1 = ipv4_udp_packet(&[7u8; 50]);
        let p2 = ipv4_udp_packet(&[8u8; 50]);
        let mut batch = TxBatch::default();
        assert!(batch.push(&p1));
        assert!(batch.push(&p2));
        let wire = batch.take().expect("group");
        let hdr = VirtioNetHdr::parse(&wire).unwrap();
        assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_UDP_L4);
        assert_eq!(hdr.gso_size, 50);
        assert_eq!(hdr.csum_offset, 6);
        assert_eq!(wire.len(), VNET_HDR_LEN + 28 + 100);
    }

    #[test]
    fn different_flows_open_separate_groups() {
        let p1 = ipv4_tcp_packet(100, &[1u8; 100], false);
        let mut other = ipv4_tcp_packet(200, &[2u8; 100], true);
        other[22..24].copy_from_slice(&443u16.to_be_bytes()); // other port
        let mut batch = TxBatch::default();
        assert!(batch.push(&p1));
        assert!(batch.push(&other));
        assert_eq!(batch.group_count(), 2);
        // Oldest group first: the first flow's single-segment buffer.
        let wire = batch.take().expect("group");
        assert_eq!(wire.len(), VNET_HDR_LEN + p1.len());
        let wire = batch.take().expect("group");
        assert_eq!(wire.len(), VNET_HDR_LEN + other.len());
        // A short first segment pins `gso_size` to its length; a longer
        // continuation opens its own group instead of being merged.
        let mut batch = TxBatch::default();
        assert!(batch.push(&ipv4_tcp_packet(1, &[1u8; 10], false)));
        assert!(batch.push(&ipv4_tcp_packet(11, &[2u8; 100], true)));
        assert_eq!(batch.group_count(), 2);
        assert_eq!(
            VirtioNetHdr::parse(&batch.take().unwrap())
                .unwrap()
                .gso_size,
            10
        );
        assert_eq!(
            VirtioNetHdr::parse(&batch.take().unwrap())
                .unwrap()
                .gso_size,
            100
        );
    }

    #[test]
    fn coalesces_interleaved_udp_flows() {
        // Two flows alternating A B A B...: one group per flow, packets in
        // per-flow emission order, each group a valid UDP_L4 super-packet.
        let mut batch = TxBatch::default();
        for seq in 0..3u8 {
            let mut a = ipv4_udp_packet(&[0xa0 + seq; 60]);
            a[20..22].copy_from_slice(&1111u16.to_be_bytes());
            let mut b = ipv4_udp_packet(&[0xb0 + seq; 60]);
            b[20..22].copy_from_slice(&2222u16.to_be_bytes());
            assert!(batch.push(&a));
            assert!(batch.push(&b));
        }
        assert_eq!(batch.group_count(), 2);
        assert_eq!(batch.segments(), 6);
        for (index, wire) in [batch.take(), batch.take()].into_iter().enumerate() {
            let wire = wire.expect("group");
            let hdr = VirtioNetHdr::parse(&wire).unwrap();
            assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_UDP_L4);
            assert_eq!(hdr.gso_size, 60);
            // Round-trip through the splitter (what the kernel/RX path does).
            let mut out = Vec::new();
            let mut ranges = Vec::new();
            split_read(&wire, 1500, &mut out, &mut ranges).unwrap();
            assert_eq!(ranges.len(), 3);
            for (seq, &(start, len)) in ranges.iter().enumerate() {
                let pkt = &out[start..start + len];
                let want_port = [1111u16, 2222][index];
                assert_eq!(u16::from_be_bytes([pkt[20], pkt[21]]), want_port);
                let want = [0xa0, 0xb0][index] + seq as u8;
                assert_eq!(&pkt[28..], &[want; 60]);
                let psum = pseudo_v4(&pkt[12..16], &pkt[16..20], 17, (len - 20) as u16);
                assert_eq!(checksum(&pkt[20..], psum), 0, "UDP checksum");
            }
        }
    }

    #[test]
    fn udp_short_tail_closes_group_and_keeps_order() {
        // Sizes 200, 200, 80, 200: the 80 merges as the short final segment
        // of the first group; the next 200 opens a second group, and the
        // FIFO flush keeps the emission order 200, 200, 80, 200.
        let mut batch = TxBatch::default();
        for (mark, len) in [(1u8, 200usize), (2, 200), (3, 80), (4, 200)] {
            let mut p = ipv4_udp_packet(&vec![mark; len]);
            p[4..6].copy_from_slice(&(len as u16).to_be_bytes());
            assert!(batch.push(&p));
        }
        assert_eq!(batch.group_count(), 2);
        let first = batch.take().expect("group");
        let hdr = VirtioNetHdr::parse(&first).unwrap();
        assert_eq!(hdr.gso_size, 200);
        assert_eq!(first.len(), VNET_HDR_LEN + 28 + 480);
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        split_read(&first, 1500, &mut out, &mut ranges).unwrap();
        let got: Vec<Vec<u8>> = ranges
            .iter()
            .map(|&(s, l)| out[s + 28..s + l].to_vec())
            .collect();
        assert_eq!(got, vec![vec![1u8; 200], vec![2u8; 200], vec![3u8; 80]]);
        let second = batch.take().expect("group");
        assert_eq!(VirtioNetHdr::parse(&second).unwrap().gso_size, 200);
        assert_eq!(second.len(), VNET_HDR_LEN + 28 + 200);
    }

    #[test]
    fn empty_udp_datagram_is_not_coalesced() {
        // `gso_size` would be 0, which the kernel rejects; the per-packet
        // path must take it instead.
        let p = ipv4_udp_packet(&[]);
        assert!(!TxBatch::default().push(&p));
    }

    #[test]
    fn group_table_full_rejects_until_oldest_is_taken() {
        let mut batch = TxBatch::default();
        for flow in 0..MAX_TX_GROUPS {
            let mut p = ipv4_udp_packet(&[7u8; 40]);
            p[20..22].copy_from_slice(&(4000 + flow as u16).to_be_bytes());
            assert!(batch.push(&p), "flow {flow}");
        }
        let mut extra = ipv4_udp_packet(&[9u8; 40]);
        extra[20..22].copy_from_slice(&4999u16.to_be_bytes());
        assert!(!batch.push(&extra));
        assert!(batch.take().is_some());
        assert!(batch.push(&extra));
        assert_eq!(batch.group_count(), MAX_TX_GROUPS);
    }

    #[test]
    fn coalescing_requires_the_negotiated_offload_bit() {
        // TSO4-only kernel: TCPv4 merges, UDP and TCPv6 take the plain path.
        let mut batch = TxBatch::with_offload(TUN_F_CSUM | TUN_F_TSO4);
        assert!(batch.push(&ipv4_tcp_packet(1, &[1u8; 50], false)));
        assert!(!batch.push(&ipv4_udp_packet(&[2u8; 50])));
        assert!(!batch.push(&ipv6_tcp_packet(51, &[3u8; 50])));
        // USO4-only kernel: the mirror image.
        let mut batch = TxBatch::with_offload(TUN_F_CSUM | TUN_F_USO4);
        assert!(!batch.push(&ipv4_tcp_packet(1, &[1u8; 50], false)));
        assert!(batch.push(&ipv4_udp_packet(&[2u8; 50])));
        assert!(!batch.push(&ipv6_udp_packet(&[4u8; 50])));
        // No offload at all: nothing coalesces.
        assert!(!TxBatch::with_offload(0).push(&ipv4_udp_packet(&[2u8; 50])));
    }

    #[test]
    fn single_udp_datagram_group_roundtrips() {
        let p1 = ipv4_udp_packet(&[5u8; 37]);
        let mut batch = TxBatch::default();
        assert!(batch.push(&p1));
        let wire = batch.take().unwrap();
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        split_read(&wire, 1500, &mut out, &mut ranges).unwrap();
        assert_eq!(ranges, vec![(0, p1.len())]);
        assert_eq!(&out[..], &p1[..]);
    }

    #[test]
    fn split_preserves_ipv4_zero_udp_checksum() {
        // A GRO super-packet whose UDP checksum field is zero (legal for
        // IPv4) must yield zero-checksum segments, not computed ones.
        let mut head = ipv4_udp_packet(&[4u8; 40]);
        head[26] = 0;
        head[27] = 0;
        let mut packet = head[..28].to_vec();
        packet.extend_from_slice(&[4u8; 40]);
        packet.extend_from_slice(&[5u8; 40]);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
            hdr_len: 28,
            gso_size: 40,
            csum_start: 20,
            csum_offset: 6,
        };
        let read = header_for(hdr, &packet);
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        split_read(&read, 1500, &mut out, &mut ranges).unwrap();
        assert_eq!(ranges.len(), 2);
        for &(start, len) in &ranges {
            let pkt = &out[start..start + len];
            assert_eq!(&pkt[26..28], &[0, 0], "zero checksum must stay zero");
            assert_eq!(checksum(&pkt[..20], 0), 0, "IPv4 header checksum");
        }
    }

    #[test]
    fn split_computes_ipv6_udp_checksums() {
        // IPv6 has no zero-checksum option: even a super-packet arriving
        // with a zero field must leave with valid computed checksums.
        let mut head = ipv6_udp_packet(&[6u8; 50]);
        head[46] = 0;
        head[47] = 0;
        let mut packet = head[..48].to_vec();
        packet.extend_from_slice(&[6u8; 50]);
        packet.extend_from_slice(&[7u8; 50]);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
            hdr_len: 48,
            gso_size: 50,
            csum_start: 40,
            csum_offset: 6,
        };
        let read = header_for(hdr, &packet);
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        split_read(&read, 1500, &mut out, &mut ranges).unwrap();
        assert_eq!(ranges.len(), 2);
        for &(start, len) in &ranges {
            let pkt = &out[start..start + len];
            assert_eq!(len, 98);
            assert_eq!(u16::from_be_bytes([pkt[44], pkt[45]]), 58, "UDP length");
            assert_ne!(&pkt[46..48], &[0, 0]);
            let psum = pseudo_v6(&pkt[8..24], &pkt[24..40], 17, (len - 40) as u32);
            assert_eq!(checksum(&pkt[40..], psum), 0, "UDPv6 checksum");
        }
    }

    #[test]
    fn split_maps_computed_zero_udp_checksum_to_all_ones() {
        // Find a payload whose true UDP checksum is exactly 0, then check
        // the segment carries 0xffff (RFC 768), never a bare zero.
        let mut payload = [0u8; 8];
        let found = (0..=u16::MAX).any(|w| {
            payload[6..8].copy_from_slice(&w.to_be_bytes());
            let mut pkt = ipv4_udp_packet(&payload);
            pkt[26] = 0;
            pkt[27] = 0;
            let psum = pseudo_v4(&pkt[12..16], &pkt[16..20], 17, (pkt.len() - 20) as u16);
            checksum(&pkt[20..], psum) == 0
        });
        assert!(found, "payload search must find a zero checksum");
        let mut head = ipv4_udp_packet(&payload);
        // Kernel-style partial sum in the field; split recomputes anyway.
        let partial = fold(pseudo_v4(&head[12..16], &head[16..20], 17, 16));
        head[26..28].copy_from_slice(&partial.to_be_bytes());
        let mut packet = head[..28].to_vec();
        packet.extend_from_slice(&payload);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
            hdr_len: 28,
            gso_size: 8,
            csum_start: 20,
            csum_offset: 6,
        };
        let read = header_for(hdr, &packet);
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        split_read(&read, 1500, &mut out, &mut ranges).unwrap();
        assert_eq!(ranges.len(), 1);
        assert_eq!(&out[26..28], &[0xff, 0xff]);
    }

    fn ref_sum_words(data: &[u8], initial: u32) -> u32 {
        let mut sum = initial;
        let mut rest = data;
        while let [a, b, tail @ ..] = rest {
            sum += u32::from(u16::from_be_bytes([*a, *b]));
            rest = tail;
        }
        if let [last] = rest {
            sum += u32::from(*last) << 8;
        }
        sum
    }

    #[test]
    fn sum_words_matches_byte_reference_for_all_lengths() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        };
        for len in 0..=300usize {
            let data: Vec<u8> = (0..len).map(|_| next()).collect();
            for init in [0u32, 0xabcd, 0x12345] {
                assert_eq!(
                    checksum(&data, init),
                    !fold(ref_sum_words(&data, init)),
                    "len {len} init {init:#x}"
                );
            }
        }
    }

    /// Independent exact reference: `u64` sum of BE words, no folding.
    fn ref_exact_sum(data: &[u8]) -> u64 {
        let mut sum = 0u64;
        let (words, rest) = data.as_chunks::<2>();
        for w in words {
            sum += u64::from(u16::from_be_bytes(*w));
        }
        if let [last] = rest {
            sum += u64::from(*last) << 8;
        }
        sum
    }

    #[test]
    fn checksum_reference_vectors() {
        // RFC 1071 worked example.
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7], 0),
            0x220d
        );
        // Zero sums keep the 0xFFFF representative; a nonzero sum that is
        // congruent to zero modulo 2^16-1 checksums to 0x0000.
        assert_eq!(checksum(&[], 0), 0xffff);
        assert_eq!(checksum(&[0x00], 0), 0xffff);
        assert_eq!(checksum(&[0x00; 64], 0), 0xffff);
        assert_eq!(checksum(&[0x01], 0), 0xfeff);
        assert_eq!(checksum(&[0xff, 0xff], 0), 0x0000);
        assert_eq!(checksum(&[0xff; 4], 0), 0x0000);
        assert_eq!(checksum(&[0xff; 64], 0), 0x0000);
        assert_eq!(checksum(&[], 0xffff), 0x0000);
        // Initial sums above 16 bits (pseudo-header representatives).
        for init in [0x1_0000u32, 0xffff_ffff, 0x1234_5678] {
            assert_eq!(
                checksum(&[0xff; 65], init),
                !fold(fold64to32(u64::from(init) + ref_exact_sum(&[0xff; 65])))
            );
        }
    }

    #[test]
    fn simd_and_scalar_paths_agree_on_all_lengths_and_patterns() {
        let mut lengths: Vec<usize> = (0..=520).collect();
        lengths.extend([1024, 1500, 4095, 4096, 65_535]);
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        };
        for len in lengths {
            let mut patterns: Vec<Vec<u8>> = vec![vec![0xff; len], vec![0u8; len]];
            patterns.push((0..len).map(|i| (i % 256) as u8).collect());
            patterns.push((0..len).map(|_| next()).collect());
            for data in &patterns {
                for init in [0u32, 0xffff, 0x1234_5678, 0xffff_ffff] {
                    // Dispatch (SIMD where available) vs the scalar kernel:
                    // both must fold to the same 16-bit checksum.
                    assert_eq!(
                        checksum(data, init),
                        !fold(sum_words_scalar(data, init)),
                        "len {len} init {init:#x}"
                    );
                    // And both must match the exact reference sum.
                    assert_eq!(
                        checksum(data, init),
                        !fold(fold64to32(u64::from(init) + ref_exact_sum(data))),
                        "len {len} init {init:#x}"
                    );
                }
                // The SIMD kernels themselves must reproduce the exact sum.
                #[cfg(target_arch = "x86_64")]
                if std::is_x86_feature_detected!("avx2") {
                    // SAFETY: AVX2 was just detected.
                    assert_eq!(
                        unsafe { sum_words_avx2(data) },
                        ref_exact_sum(data),
                        "avx2 len {len}"
                    );
                }
                #[cfg(target_arch = "aarch64")]
                if std::arch::is_aarch64_feature_detected!("neon") {
                    // SAFETY: NEON was just detected.
                    assert_eq!(
                        unsafe { sum_words_neon(data) },
                        ref_exact_sum(data),
                        "neon len {len}"
                    );
                }
            }
        }
    }

    #[test]
    fn splits_odd_gso_sizes_with_valid_checksums() {
        // TCPv4 with gso_size 101 and a short 37-byte final segment.
        let s1 = ipv4_tcp_packet(1000, &[0xaa; 101], false);
        let s2 = ipv4_tcp_packet(1101, &[0xbb; 101], false);
        let s3 = ipv4_tcp_packet(1202, &[0xcc; 37], true);
        let mut packet = s1[..40].to_vec();
        packet.extend_from_slice(&s1[40..]);
        packet.extend_from_slice(&s2[40..]);
        packet.extend_from_slice(&s3[40..]);
        let read = header_for(tcp_gso_header(20, 40, 101), &packet);
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        split_read(&read, 1500, &mut out, &mut ranges).unwrap();
        assert_eq!(ranges.len(), 3);
        for (idx, &(start, len)) in ranges.iter().enumerate() {
            let pkt = &out[start..start + len];
            let want_payload: &[u8] = match idx {
                0 => &[0xaa; 101],
                1 => &[0xbb; 101],
                _ => &[0xcc; 37],
            };
            assert_eq!(&pkt[40..], want_payload, "segment {idx} payload");
            let psum = pseudo_v4(&pkt[12..16], &pkt[16..20], 6, (len - 20) as u16);
            assert_eq!(checksum(&pkt[20..], psum), 0, "segment {idx} TCP checksum");
            assert_eq!(checksum(&pkt[..20], 0), 0, "segment {idx} IPv4 checksum");
        }

        // UDPv4 with gso_size 77 and a short 13-byte final segment.
        let mut packet = ipv4_udp_packet(&[7u8; 77])[..28].to_vec();
        packet.extend_from_slice(&[7u8; 77]);
        packet.extend_from_slice(&[8u8; 77]);
        packet.extend_from_slice(&[9u8; 13]);
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
            hdr_len: 28,
            gso_size: 77,
            csum_start: 20,
            csum_offset: 6,
        };
        let read = header_for(hdr, &packet);
        split_read(&read, 1500, &mut out, &mut ranges).unwrap();
        assert_eq!(ranges.len(), 3);
        for (idx, &(start, len)) in ranges.iter().enumerate() {
            let pkt = &out[start..start + len];
            assert_eq!(
                u16::from_be_bytes([pkt[24], pkt[25]]) as usize,
                len - 20,
                "segment {idx} UDP length"
            );
            let psum = pseudo_v4(&pkt[12..16], &pkt[16..20], 17, (len - 20) as u16);
            assert_eq!(checksum(&pkt[20..], psum), 0, "segment {idx} UDP checksum");
        }

        // TCPv6 with gso_size 63 and a short 5-byte final segment.
        let t1 = ipv6_tcp_packet(500, &[0x11; 63]);
        let t2 = ipv6_tcp_packet(563, &[0x22; 63]);
        let t3 = ipv6_tcp_packet(626, &[0x33; 5]);
        let mut packet = t1[..60].to_vec();
        packet.extend_from_slice(&t1[60..]);
        packet.extend_from_slice(&t2[60..]);
        packet.extend_from_slice(&t3[60..]);
        let read = header_for(tcp_gso_header(40, 60, 63), &packet);
        split_read(&read, 1500, &mut out, &mut ranges).unwrap();
        assert_eq!(ranges.len(), 3);
        for &(start, len) in &ranges {
            let pkt = &out[start..start + len];
            let psum = pseudo_v6(&pkt[8..24], &pkt[24..40], 6, (len - 40) as u32);
            assert_eq!(checksum(&pkt[40..], psum), 0, "TCPv6 checksum");
        }
    }

    #[test]
    fn fragmented_packets_are_not_coalesced_but_df_is() {
        let mut frag = ipv4_udp_packet(&[1u8; 50]);
        frag[6] = 0x20; // MF set
        assert!(!TxBatch::default().push(&frag));
        let mut df = ipv4_udp_packet(&[2u8; 50]);
        df[6] = 0x40; // DF set, not a fragment
        assert!(TxBatch::default().push(&df));
    }

    #[test]
    fn transport_control_packets_are_not_coalesced() {
        let mut syn = ipv4_tcp_packet(1, &[0u8; 10], false);
        syn[33] |= 0x02;
        assert!(!TxBatch::default().push(&syn));
    }

    #[test]
    fn short_tcp_packets_are_rejected_without_panicking() {
        // 28-byte IPv4 (20 IP + 8 TCP) and 41-byte IPv6 (40 IP + 1 TCP): the
        // TCP data offset used to be read before the header length was
        // validated, so these indexed past the end of the packet.
        let mut v4 = ipv4_tcp_packet(1, &[7u8; 10], false);
        v4.truncate(28);
        assert!(Parsed::parse(&v4).is_none());
        let mut v6 = ipv6_tcp_packet(1, &[7u8; 10]);
        v6.truncate(41);
        assert!(Parsed::parse(&v6).is_none());
        // Every truncation at or below the IP+TCP header boundary is
        // rejected; the full packet with a payload is still accepted.
        for (packet, hdr_len) in [
            (ipv4_tcp_packet(1, &[7u8; 10], false), 40),
            (ipv6_tcp_packet(1, &[7u8; 10]), 60),
        ] {
            for len in 0..=hdr_len {
                assert!(Parsed::parse(&packet[..len]).is_none(), "len {len}");
            }
            assert!(Parsed::parse(&packet).is_some(), "full packet");
        }
    }

    #[test]
    fn parse_never_panics_on_short_or_malformed_packets() {
        // Mini-fuzz over the short-packet range, biased to the supported IP
        // versions and transport protocols so every branch is reached.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        };
        for len in 0..=64usize {
            for _ in 0..256 {
                let mut packet: Vec<u8> = (0..len).map(|_| next()).collect();
                if len > 0 {
                    packet[0] = match next() % 3 {
                        0 => 0x45, // IPv4, 20-byte header
                        1 => 0x60, // IPv6
                        _ => packet[0],
                    };
                }
                if len > 9 {
                    packet[9] = [6u8, 17, 0, 1][usize::from(next() % 4)];
                }
                if len > 6 {
                    packet[6] = [6u8, 17, 0, 59][usize::from(next() % 4)];
                }
                let mut batch = TxBatch::default();
                if batch.push(&packet) {
                    let _ = batch.take();
                }
            }
        }
    }

    /// AsyncWrite that records every buffer handed to the descriptor.
    #[derive(Debug, Default)]
    struct CaptureWriter {
        writes: Vec<Vec<u8>>,
        flushes: usize,
    }

    impl tokio::io::AsyncWrite for CaptureWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl OwnedWrite for CaptureWriter {}

    #[tokio::test]
    async fn device_coalesces_interleaved_udp_flows() {
        use tokio::io::AsyncWriteExt;

        let flow = |port: u16, mark: u8| {
            let mut p = ipv4_udp_packet(&[mark; 60]);
            p[20..22].copy_from_slice(&port.to_be_bytes());
            p
        };
        let mut device = GsoDevice::new(CaptureWriter::default(), 1500);
        for seq in 0..3u8 {
            device.write_all(&flow(1111, 0xa0 + seq)).await.unwrap();
            device.write_all(&flow(2222, 0xb0 + seq)).await.unwrap();
        }
        device.flush().await.unwrap();
        let stats = device.stats();
        assert_eq!(stats.tx_packets, 6);
        assert_eq!(stats.tx_writes, 2, "one write per flow, not per datagram");
        assert_eq!(stats.tx_gso, 2);
        assert_eq!(device.get_ref().flushes, 1, "one submit per outer flush");
        for write in &device.get_ref().writes {
            let hdr = VirtioNetHdr::parse(write).unwrap();
            assert!(hdr.is_gso());
            assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_UDP_L4);
            assert_eq!(hdr.gso_size, 60);
        }
    }

    #[tokio::test]
    async fn a_full_staging_queue_does_not_flush_the_inner_device() {
        use tokio::io::AsyncWriteExt;

        // Every distinct UDP flow opens a group. Once MAX_TX_GROUPS are open,
        // each further flow closes the oldest into the pending queue; when
        // that queue fills, `poll_write` drains it. A drain must not flush
        // the inner device: the ring behind it pays one submit per flush.
        let mut device = GsoDevice::new(CaptureWriter::default(), 1500);
        for flow in 0..(MAX_TX_GROUPS + TX_PENDING_MAX + 4) {
            let mut p = ipv4_udp_packet(&[7u8; 40]);
            p[20..22].copy_from_slice(&(4000 + flow as u16).to_be_bytes());
            device.write_all(&p).await.unwrap();
        }
        assert_eq!(
            device.get_ref().flushes,
            0,
            "a drain triggered by the staging queue flushed the inner device"
        );
        device.flush().await.unwrap();
        assert_eq!(device.get_ref().flushes, 1);
    }

    #[tokio::test]
    async fn device_without_uso_sends_udp_per_packet() {
        use tokio::io::AsyncWriteExt;

        // A TSO4-only kernel never negotiated USO: UDP must keep the
        // per-packet zero-header path instead of emitting UDP_L4 writes
        // the kernel would reject.
        let mask = TUN_F_CSUM | TUN_F_TSO4;
        let mut device = GsoDevice::with_offload(CaptureWriter::default(), 1500, mask);
        for _ in 0..3 {
            device
                .write_all(&ipv4_udp_packet(&[9u8; 60]))
                .await
                .unwrap();
        }
        device.flush().await.unwrap();
        let stats = device.stats();
        assert_eq!(stats.tx_packets, 3);
        assert_eq!(stats.tx_writes, 3);
        assert_eq!(stats.tx_gso, 0);
        for write in &device.get_ref().writes {
            let hdr = VirtioNetHdr::parse(write).unwrap();
            assert!(!hdr.is_gso());
            assert_eq!(hdr.flags, 0);
            assert_eq!(&write[VNET_HDR_LEN..], &ipv4_udp_packet(&[9u8; 60])[..]);
        }
    }

    #[test]
    fn coalesced_udp_header_carries_superpacket_length() {
        // `__udp_gso_segment` adjusts the checksum field by
        // (segment length − UDP length field), so the length must describe
        // the whole super-packet (8 + 50 + 50 = 108), not the first
        // datagram (58) — otherwise the kernel completes wrong checksums.
        let mut batch = TxBatch::default();
        assert!(batch.push(&ipv4_udp_packet(&[7u8; 50])));
        assert!(batch.push(&ipv4_udp_packet(&[8u8; 50])));
        let wire = batch.take().unwrap();
        let packet = &wire[VNET_HDR_LEN..];
        assert_eq!(u16::from_be_bytes([packet[24], packet[25]]), 108);
    }

    #[test]
    fn split_ignores_kernel_headlen_hint_in_hdr_len() {
        // On the read side the kernel sets `hdr_len = skb_headlen()`: a
        // fully linear GRO super-packet arrives with hdr_len covering the
        // whole packet. The transport header length must be derived from
        // the packet itself or such reads are dropped as bad layouts.
        let mut packet = ipv4_udp_packet(&[4u8; 40])[..28].to_vec();
        packet.extend_from_slice(&[4u8; 40]);
        packet.extend_from_slice(&[5u8; 40]);
        let mut hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_UDP_L4,
            hdr_len: packet.len() as u16, // headlen hint: everything linear
            gso_size: 40,
            csum_start: 20,
            csum_offset: 6,
        };
        let read = header_for(hdr, &packet);
        let mut out = Vec::new();
        let mut ranges = Vec::new();
        split_read(&read, 1500, &mut out, &mut ranges).unwrap();
        assert_eq!(ranges.len(), 2);
        for &(start, len) in &ranges {
            let pkt = &out[start..start + len];
            assert_eq!(len, 68);
            let psum = pseudo_v4(&pkt[12..16], &pkt[16..20], 17, (len - 20) as u16);
            assert_eq!(checksum(&pkt[20..], psum), 0, "UDP checksum");
        }

        // Same for TCP: hdr_len hint larger than IP+TCP headers.
        let s1 = ipv4_tcp_packet(1000, &[0xaa; 100], false);
        let mut packet = s1[..40].to_vec();
        packet.extend_from_slice(&s1[40..]);
        packet.extend_from_slice(&[0xbb; 100]);
        hdr = tcp_gso_header(20, packet.len() as u16, 100);
        let read = header_for(hdr, &packet);
        split_read(&read, 1500, &mut out, &mut ranges).unwrap();
        assert_eq!(ranges.len(), 2);
        for &(start, len) in &ranges {
            let pkt = &out[start..start + len];
            assert_eq!(len, 140);
            let psum = pseudo_v4(&pkt[12..16], &pkt[16..20], 6, (len - 20) as u16);
            assert_eq!(checksum(&pkt[20..], psum), 0, "TCP checksum");
        }
    }

    #[test]
    fn gso_csum_offset_outside_the_header_is_rejected_by_parse() {
        // A GSO header whose checksum field lies beyond the header it
        // declares must not pass `parse`: `split_read` would only notice it
        // per segment, after the first ranges were already appended.
        let mut wire = [0u8; VNET_HDR_LEN];
        wire[1] = VIRTIO_NET_HDR_GSO_TCPV4;
        wire[2..4].copy_from_slice(&40u16.to_le_bytes()); // hdr_len
        wire[4..6].copy_from_slice(&1400u16.to_le_bytes()); // gso_size
        wire[6..8].copy_from_slice(&20u16.to_le_bytes()); // csum_start
        wire[8..10].copy_from_slice(&60_000u16.to_le_bytes()); // csum_offset
        assert_eq!(
            VirtioNetHdr::parse(&wire).unwrap_err(),
            VnetError::BadCsumOffset
        );
    }

    /// AsyncRead that returns the scripted reads in order, then EOF.
    pub(super) struct ScriptedReader {
        pub(super) reads: VecDeque<Vec<u8>>,
    }

    impl AsyncRead for ScriptedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.reads.pop_front() {
                Some(data) => {
                    assert!(data.len() <= buf.remaining());
                    buf.put_slice(&data);
                    Poll::Ready(Ok(()))
                }
                None => Poll::Ready(Ok(())),
            }
        }
    }

    impl StableRead for ScriptedReader {}

    #[test]
    fn a_rejected_read_never_serves_its_partial_segments() {
        // The last segment is shorter than `csum_offset`, so the split fails
        // only after the first segments were appended to `out`/`ranges`.
        let seg = ipv4_tcp_packet(1000, &[0xaa; 237], false);
        let mut packet = seg[..40].to_vec();
        packet.extend_from_slice(&seg[40..]);
        let mut hdr = tcp_gso_header(20, 40, 100);
        hdr.csum_offset = 100;
        let bad = header_for(hdr, &packet);
        let good_packet = ipv4_udp_packet(&[7u8; 50]);
        let good = header_for(VirtioNetHdr::default(), &good_packet);
        let mut device = GsoDevice::new(
            ScriptedReader {
                reads: [bad, good].into(),
            },
            1500,
        );
        let mut storage = [0u8; 4096];
        let mut buf = ReadBuf::new(&mut storage);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            Pin::new(&mut device)
                .poll_read(&mut cx, &mut buf)
                .is_ready()
        );
        assert_eq!(
            buf.filled(),
            &good_packet[..],
            "a rejected read leaked its partial segments"
        );
    }
}

/// T503 stress oracles: randomized round-trips through the coalescer and the
/// splitter, plus a randomized GSO read fed through the device.
#[cfg(test)]
mod stress_tests {
    use super::tests::{
        ScriptedReader, ipv4_tcp_packet, ipv4_udp_packet, ipv6_tcp_packet, ipv6_udp_packet,
    };
    use super::*;

    /// Deterministic xorshift: reproducible failures, no dependency.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    /// Randomized TCP/UDP flows coalesced into GSO super-packets, then split
    /// back: per flow, the segment payloads must come out in emission order,
    /// every checksum must validate, and every length field must match.
    #[test]
    fn stress_random_coalescing_roundtrips_through_the_splitter() {
        let mut rng = Rng(0x1234_5678_9abc_def1);
        for iteration in 0..200 {
            let flows = 2 + rng.below(3) as usize; // 2..=4
            let mut batch = TxBatch::default();
            let mut expected: Vec<Vec<Vec<u8>>> = vec![Vec::new(); flows];
            let mut seqs = vec![1000u32; flows];
            // One protocol per flow: TCP and UDP of the same 5-tuple are
            // different flows to the coalescer (and to the kernel).
            let tcp_flows: Vec<bool> = (0..flows).map(|_| rng.next().is_multiple_of(2)).collect();
            let mut wires: Vec<Vec<u8>> = Vec::new();
            for _ in 0..(20 + rng.below(40)) {
                let flow = rng.below(flows as u64) as usize;
                let len = 1 + rng.below(200) as usize;
                let payload: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
                let tcp = tcp_flows[flow];
                let mut packet = if tcp {
                    let p = ipv4_tcp_packet(seqs[flow], &payload, false);
                    seqs[flow] = seqs[flow].wrapping_add(len as u32);
                    p
                } else {
                    ipv4_udp_packet(&payload)
                };
                packet[22..24].copy_from_slice(&(4000 + flow as u16).to_be_bytes());
                expected[flow].push(payload.clone());
                if !batch.push(&packet) {
                    wires.push(batch.take().expect("groups were open"));
                    assert!(batch.push(&packet), "iteration {iteration}: rejected twice");
                }
            }
            while let Some(wire) = batch.take() {
                wires.push(wire);
            }
            let mut got: Vec<Vec<Vec<u8>>> = vec![Vec::new(); flows];
            for wire in &wires {
                let hdr = VirtioNetHdr::parse(wire).expect("virtio header");
                let mut out = Vec::new();
                let mut ranges = Vec::new();
                split_read(wire, 1500, &mut out, &mut ranges).expect("split");
                for &(start, len) in &ranges {
                    let pkt = &out[start..start + len];
                    let version = pkt[0] >> 4;
                    assert_eq!(version, 4);
                    let iph = 20;
                    let proto = pkt[9];
                    assert_eq!(checksum(&pkt[..iph], 0), 0, "IPv4 header checksum");
                    let port = u16::from_be_bytes([pkt[iph + 2], pkt[iph + 3]]);
                    let flow = usize::from(port).checked_sub(4000).expect("flow port");
                    let transport_len = pkt.len() - iph;
                    match proto {
                        6 => {
                            let psum =
                                pseudo_v4(&pkt[12..16], &pkt[16..20], 6, transport_len as u16);
                            assert_eq!(checksum(&pkt[iph..], psum), 0, "TCP checksum");
                        }
                        17 => {
                            let psum =
                                pseudo_v4(&pkt[12..16], &pkt[16..20], 17, transport_len as u16);
                            assert_eq!(checksum(&pkt[iph..], psum), 0, "UDP checksum");
                            assert_eq!(
                                u16::from_be_bytes([pkt[iph + 4], pkt[iph + 5]]) as usize,
                                transport_len,
                                "UDP length"
                            );
                        }
                        other => panic!("unexpected protocol {other}"),
                    }
                    let th_len = if proto == 6 {
                        usize::from(pkt[iph + 12] >> 4) * 4
                    } else {
                        8
                    };
                    assert_eq!(
                        u16::from_be_bytes([pkt[2], pkt[3]]) as usize,
                        pkt.len(),
                        "IPv4 total length"
                    );
                    got[flow].push(pkt[iph + th_len..].to_vec());
                }
                assert!(hdr.is_gso());
            }
            assert_eq!(got, expected, "iteration {iteration}: payload order/loss");
        }
    }

    /// Mutated GSO reads: random byte flips, truncations and zero lengths
    /// must be rejected (or split), never panic the header parser or the
    /// splitter's index arithmetic.
    #[test]
    fn stress_mutated_gso_reads_never_panic() {
        let mut rng = Rng(0x0bad_f00d_dead_beef);
        for iteration in 0..2_000 {
            let version = if rng.next().is_multiple_of(2) { 4 } else { 6 };
            let proto = if rng.next().is_multiple_of(2) { 6 } else { 17 };
            let segments = 2 + rng.below(4) as usize;
            let seg_len = 8 + rng.below(120) as usize;
            let payloads: Vec<Vec<u8>> = (0..segments)
                .map(|_| (0..seg_len).map(|_| rng.next() as u8).collect())
                .collect();
            let mut read = gso_read(version, proto, &payloads, None);
            for _ in 0..(1 + rng.below(8)) {
                let at = rng.below(read.len() as u64) as usize;
                read[at] ^= 1 + (rng.next() % 255) as u8;
            }
            let mut out = Vec::new();
            let mut ranges = Vec::new();
            let result = split_read(&read, 1500, &mut out, &mut ranges);
            if let Ok(hdr) = result {
                // Whatever it accepted must describe a consistent buffer.
                assert!(hdr.is_gso() || ranges.len() == 1);
                for &(start, len) in &ranges {
                    assert!(start + len <= out.len(), "iteration {iteration}");
                }
            }
            // Truncations must not index past the end either.
            let cut = rng.below(read.len() as u64) as usize;
            let _ = split_read(&read[..cut], 1500, &mut out, &mut ranges);
        }
    }

    /// Builds one GSO read for `proto` (6 TCP / 17 UDP) over `version`
    /// (4/6) carrying `payloads` back to back after the first header.
    fn gso_read(
        version: u8,
        proto: u8,
        payloads: &[Vec<u8>],
        hdr_len_hint: Option<u16>,
    ) -> Vec<u8> {
        let (mut packet, iph) = match (version, proto) {
            (4, 6) => (ipv4_tcp_packet(1000, &payloads[0], false), 20usize),
            (4, 17) => (ipv4_udp_packet(&payloads[0]), 20usize),
            (6, 6) => (ipv6_tcp_packet(1000, &payloads[0]), 40usize),
            (6, 17) => (ipv6_udp_packet(&payloads[0]), 40usize),
            _ => unreachable!(),
        };
        let th_len = if proto == 6 {
            usize::from(packet[iph + 12] >> 4) * 4
        } else {
            8
        };
        let hdr_len = iph + th_len;
        let mut body = packet[..hdr_len].to_vec();
        for payload in payloads {
            body.extend_from_slice(payload);
        }
        packet.clear();
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: match (proto, version) {
                (6, 4) => VIRTIO_NET_HDR_GSO_TCPV4,
                (6, _) => VIRTIO_NET_HDR_GSO_TCPV6,
                _ => VIRTIO_NET_HDR_GSO_UDP_L4,
            },
            hdr_len: hdr_len_hint.unwrap_or(hdr_len as u16),
            gso_size: payloads[0].len() as u16,
            csum_start: iph as u16,
            csum_offset: if proto == 6 { 16 } else { 6 },
        };
        let mut read = hdr.encode().to_vec();
        read.extend_from_slice(&body);
        read
    }

    /// Randomized GSO reads through `GsoDevice` (both a merging and an
    /// MTU-sized read buffer): every delivered packet must carry valid
    /// checksums and the concatenation of payloads must match the input.
    #[tokio::test]
    async fn stress_random_gso_reads_split_with_valid_checksums() {
        let mut rng = Rng(0xdead_beef_cafe_f00d);
        for iteration in 0..100 {
            let version = if rng.next().is_multiple_of(2) { 4 } else { 6 };
            let proto = if rng.next().is_multiple_of(2) { 6 } else { 17 };
            let segments = 1 + rng.below(8) as usize;
            let seg_len = 16 + rng.below(300) as usize;
            let payloads: Vec<Vec<u8>> = (0..segments)
                .map(|_| (0..seg_len).map(|_| rng.next() as u8).collect())
                .collect();
            let hint = if rng.next().is_multiple_of(2) {
                None
            } else {
                Some((seg_len + 40) as u16)
            };
            let read = gso_read(version, proto, &payloads, hint);
            let mut device = GsoDevice::new(
                ScriptedReader {
                    reads: [read].into(),
                },
                1500,
            );
            let mut expected: Vec<u8> = payloads.concat();
            let mut storage = [0u8; 8192];
            let mut cx = Context::from_waker(std::task::Waker::noop());
            loop {
                let mut buf = ReadBuf::new(&mut storage);
                assert!(
                    Pin::new(&mut device)
                        .poll_read(&mut cx, &mut buf)
                        .is_ready(),
                    "iteration {iteration}: read pending"
                );
                let packet = buf.filled();
                if packet.is_empty() {
                    break;
                }
                let iph = if version == 4 { 20 } else { 40 };
                assert_eq!(packet[0] >> 4, version);
                if version == 4 {
                    assert_eq!(checksum(&packet[..iph], 0), 0, "IPv4 checksum");
                }
                let th_len = if proto == 6 {
                    usize::from(packet[iph + 12] >> 4) * 4
                } else {
                    8
                };
                if version == 4 {
                    assert_eq!(
                        u16::from_be_bytes([packet[2], packet[3]]) as usize,
                        packet.len(),
                        "IPv4 total length"
                    );
                }
                let transport_len = packet.len() - iph;
                if proto == 6 {
                    let psum = match version {
                        4 => pseudo_v4(&packet[12..16], &packet[16..20], 6, transport_len as u16),
                        _ => pseudo_v6(&packet[8..24], &packet[24..40], 6, transport_len as u32),
                    };
                    assert_eq!(checksum(&packet[iph..], psum), 0, "TCP checksum");
                } else {
                    let psum = match version {
                        4 => pseudo_v4(&packet[12..16], &packet[16..20], 17, transport_len as u16),
                        _ => pseudo_v6(&packet[8..24], &packet[24..40], 17, transport_len as u32),
                    };
                    assert_eq!(checksum(&packet[iph..], psum), 0, "UDP checksum");
                }
                let payload = packet[iph + th_len..].to_vec();
                let head: Vec<u8> = expected.drain(..payload.len()).collect();
                assert_eq!(payload, head, "iteration {iteration}: payload order");
            }
            assert!(expected.is_empty(), "iteration {iteration}: payload lost");
        }
    }
}
