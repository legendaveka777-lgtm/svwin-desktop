//! T180: structural tournament for the virtio-net GSO/GRO codec
//! (`crates/svwin-transport/src/gso.rs`): splitting GSO reads into single
//! packets and coalescing one flow's packets into GSO writes.
//!
//! Interface under test (bench-local, uniform for every variant):
//! `split(read, out, ranges, ctr)` appends single packets back-to-back into
//! `out` with one `(offset, len)` range each; `coalesce` stages packets via
//! `push`/`drain` and emits ready buffers with virtio headers.
//!
//! Contest structure:
//! * **Pipeline (V01–V40)** — split a GSO read, push every segment into the
//!   coalescer, drain per read (mirrors `GsoDevice` poll_flush per batch),
//!   until 1 000 000 segments are processed. Corpus: TCP/UDP × IPv4/IPv6,
//!   segment payloads 64–1400 B (odd sizes included), 1–16 segments per read,
//!   plus non-GSO `NEEDS_CSUM` reads.
//! * **Coalesce-only** — every coalescer structure (A–H) on interleaved
//!   streams of 1 / 10 / 100 flows, 1 000 000 pushes each.
//! * **Split-only extras** — zero-copy slice split (headers patched into a
//!   side buffer, payloads referenced in place) as an upper bound; it is
//!   *not* a pipeline variant because smoltcp needs contiguous packets.
//!
//! Every variant passes an independent correctness gate before timing:
//! split output is compared byte-for-byte with the originally built single
//! packets (which pins length/ID/seq/flags/checksums), coalesced output is
//! re-expanded with a reference splitter and checked per-flow for payload
//! order, sequence numbers and independently recomputed checksums. ICMP,
//! TCP control segments, IPv4 fragments and short final segments must never
//! be merged. Variants that are wrong by construction (V20 leaves
//! `CHECKSUM_PARTIAL` in place, V21 leaves ID/seq/length, V22 coalesces
//! everything) are timed but flagged `DQ` and excluded from the ranking.
//!
//! Metrics: wall ns/packet, thread-CPU ns/packet (`CpuClock`), heap
//! allocations/packet (counting global allocator; one extra atomic per
//! allocation for all variants), modeled memory-copy bytes/packet and
//! zero-fill bytes/packet (counters inside the bench replicas).
//!
//! ```bash
//! CARGO_BUILD_JOBS=4 cargo run --release -p svwin-bench --bench gso_variants
//! ```
//!
//! Constants (buffer sizes) are not variants; every V-entry is a different
//! code structure (copy strategy × checksum strategy × flow-search).

use std::alloc::GlobalAlloc;
use std::collections::HashMap;
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use svwin_bench::vless_encryption::CpuClock;
use svwin_transport::gso::{
    TxBatch as ProdTxBatch, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_ECN,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6,
    VIRTIO_NET_HDR_GSO_UDP_L4, VirtioNetHdr, split_read as prod_split_read,
};

// ---------------------------------------------------------------- allocator
struct Counting;
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { std::alloc::System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }
}
#[global_allocator]
static GLOBAL: Counting = Counting;
fn allocs_now() -> usize {
    ALLOCS.load(Ordering::Relaxed)
}

// ------------------------------------------------------------------ checksums
fn fold32(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Reference byte-wise sum (the production algorithm as of T180 baseline).
fn sum_byte(data: &[u8], mut sum: u32) -> u32 {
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

/// Folds a u64 accumulator to 32 bits preserving the value mod (2^32−1)
/// (end-around carry; a wrapping u32 add would lose 1 per carry).
fn fold64to32(mut sum: u64) -> u32 {
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum = (sum & 0xffff_ffff) + (sum >> 32);
    sum as u32
}

/// 32-bit-word sum with a 64-bit accumulator.
fn sum_u32(data: &[u8], initial: u32) -> u32 {
    let mut sum = u64::from(initial);
    let (chunks, rem) = data.as_chunks::<4>();
    for c in chunks {
        sum += u64::from(u32::from_be_bytes(*c));
    }
    let mut i = 0;
    while rem.len() - i >= 2 {
        sum += u64::from(u16::from_be_bytes([rem[i], rem[i + 1]]));
        i += 2;
    }
    if rem.len() - i == 1 {
        sum += u64::from(rem[i]) << 8;
    }
    fold64to32(sum)
}

/// 64-bit-word sum: each 8-byte load contributes its two 16-bit halves via
/// two 32-bit halves; accumulator folded to 32 bits every 1024 words.
fn sum_u64(data: &[u8], initial: u32) -> u32 {
    let mut sum = u64::from(initial);
    let n = data.len() & !7;
    let mut i = 0;
    while i < n {
        let w = u64::from_be_bytes(data[i..i + 8].try_into().unwrap());
        sum += (w >> 32) + (w & 0xffff_ffff);
        i += 8;
    }
    let rem = &data[n..];
    let mut i = 0;
    while rem.len() - i >= 4 {
        sum += u64::from(u32::from_be_bytes([
            rem[i],
            rem[i + 1],
            rem[i + 2],
            rem[i + 3],
        ]));
        i += 4;
    }
    match rem.len() - i {
        3 => {
            sum += u64::from(u16::from_be_bytes([rem[i], rem[i + 1]]));
            sum += u64::from(rem[i + 2]) << 8;
        }
        2 => sum += u64::from(u16::from_be_bytes([rem[i], rem[i + 1]])),
        1 => sum += u64::from(rem[i]) << 8,
        _ => {}
    }
    fold64to32(sum)
}

/// 64-bit sum, unrolled ×4 with independent accumulators (32 bytes/iter).
fn sum_u64x4(data: &[u8], initial: u32) -> u32 {
    let (mut a0, mut a1, mut a2, mut a3) = (u64::from(initial), 0u64, 0u64, 0u64);
    let (chunks, rem) = data.as_chunks::<32>();
    for c in chunks {
        let w0 = u64::from_be_bytes(c[0..8].try_into().unwrap());
        let w1 = u64::from_be_bytes(c[8..16].try_into().unwrap());
        let w2 = u64::from_be_bytes(c[16..24].try_into().unwrap());
        let w3 = u64::from_be_bytes(c[24..32].try_into().unwrap());
        a0 += (w0 >> 32) + (w0 & 0xffff_ffff);
        a1 += (w1 >> 32) + (w1 & 0xffff_ffff);
        a2 += (w2 >> 32) + (w2 & 0xffff_ffff);
        a3 += (w3 >> 32) + (w3 & 0xffff_ffff);
    }
    let tail = sum_u64(rem, 0);
    let sum = a0 + a1 + a2 + a3 + u64::from(tail);
    fold64to32(sum)
}

type SumFn = fn(&[u8], u32) -> u32;

fn csum_of(sumfn: SumFn, data: &[u8], initial: u32) -> u16 {
    !fold32(sumfn(data, initial))
}

/// Pseudo-header sum *without* the length contribution (hoisted base).
/// Accumulated in u64: the per-address sums are mod-(2^32−1) representatives
/// and a wrapping u32 add would lose the end-around carry.
fn pseudo_base(sumfn: SumFn, version: u8, proto: u8, pkt: &[u8]) -> u32 {
    let (src, dst) = if version == 4 {
        (&pkt[12..16], &pkt[16..20])
    } else {
        (&pkt[8..24], &pkt[24..40])
    };
    fold64to32(u64::from(sumfn(src, 0)) + u64::from(sumfn(dst, 0)) + u64::from(proto))
}

fn len_word(version: u8, len: usize) -> u32 {
    if version == 4 {
        len as u32
    } else {
        ((len >> 16) + (len & 0xffff)) as u32
    }
}

fn ref_pseudo(version: u8, proto: u8, pkt: &[u8], len: usize) -> u32 {
    pseudo_base(sum_byte, version, proto, pkt).wrapping_add(len_word(version, len))
}

// ------------------------------------------------------------ shared layout
#[derive(Default, Clone, Copy)]
struct Counters {
    copied: u64,
    zeroed: u64,
}

#[derive(Clone, Copy)]
struct Layout {
    version: u8,
    proto: u8,
    iph: usize,
    hdr_len: usize,
    gso_size: usize,
    field: usize, // absolute offset of transport checksum field
    is_gso: bool,
    needs_csum: bool,
    udp_zero: bool,
    first_seq: u32,
    first_id: u16,
    total_segments: usize,
}

fn parse_layout(read: &[u8]) -> Result<Layout, ()> {
    if read.len() < 10 {
        return Err(());
    }
    let flags = read[0];
    let gso_type = read[1];
    let hdr_len = u16::from_le_bytes([read[2], read[3]]) as usize;
    let gso_size = u16::from_le_bytes([read[4], read[5]]) as usize;
    let csum_start = u16::from_le_bytes([read[6], read[7]]) as usize;
    let csum_offset = u16::from_le_bytes([read[8], read[9]]) as usize;
    let packet = &read[10..];
    let needs_csum = flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0;
    let gso = gso_type & !VIRTIO_NET_HDR_GSO_ECN;
    if gso == VIRTIO_NET_HDR_GSO_NONE {
        return Ok(Layout {
            version: packet.first().map(|b| b >> 4).unwrap_or(0),
            proto: 0,
            iph: csum_start,
            hdr_len,
            gso_size,
            field: csum_start + csum_offset,
            is_gso: false,
            needs_csum,
            udp_zero: false,
            first_seq: 0,
            first_id: 0,
            total_segments: 1,
        });
    }
    if !matches!(
        gso,
        VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_TCPV6 | VIRTIO_NET_HDR_GSO_UDP_L4
    ) || gso_size == 0
    {
        return Err(());
    }
    if packet.is_empty() || hdr_len > packet.len() || hdr_len < csum_start + 8 {
        return Err(());
    }
    let version = packet[0] >> 4;
    let proto = match (gso, version) {
        (VIRTIO_NET_HDR_GSO_TCPV4, 4) | (VIRTIO_NET_HDR_GSO_TCPV6, 6) => 6,
        (VIRTIO_NET_HDR_GSO_UDP_L4, 4) | (VIRTIO_NET_HDR_GSO_UDP_L4, 6) => 17,
        _ => return Err(()),
    };
    let expected_iph = match version {
        4 => {
            if packet[0] & 0x0f != 5 {
                return Err(());
            }
            20usize
        }
        6 => 40,
        _ => return Err(()),
    };
    if csum_start != expected_iph {
        return Err(());
    }
    let th_len = hdr_len - expected_iph;
    let th_expected = if proto == 6 {
        let data_off = *packet.get(expected_iph + 12).ok_or(())? >> 4;
        if data_off < 5 {
            return Err(());
        }
        usize::from(data_off) * 4
    } else {
        8
    };
    if th_len != th_expected {
        return Err(());
    }
    let field = expected_iph + csum_offset;
    if field + 2 > hdr_len {
        return Err(());
    }
    let first_seq = if proto == 6 {
        u32::from_be_bytes([
            packet[expected_iph + 4],
            packet[expected_iph + 5],
            packet[expected_iph + 6],
            packet[expected_iph + 7],
        ])
    } else {
        0
    };
    let first_id = if version == 4 {
        u16::from_be_bytes([packet[4], packet[5]])
    } else {
        0
    };
    let udp_zero = proto == 17
        && version == 4
        && packet[expected_iph + 6] == 0
        && packet[expected_iph + 7] == 0;
    Ok(Layout {
        version,
        proto,
        iph: expected_iph,
        hdr_len,
        gso_size,
        field,
        is_gso: true,
        needs_csum,
        udp_zero,
        first_seq,
        first_id,
        total_segments: (packet.len() - hdr_len).div_ceil(gso_size),
    })
}

/// Shared non-GSO path (identical structure in every variant).
fn split_nongso(
    packet: &[u8],
    l: &Layout,
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
    sumfn: SumFn,
) -> Result<(), ()> {
    out.extend_from_slice(packet);
    ctr.copied += packet.len() as u64;
    if l.needs_csum {
        let start = l.iph;
        if l.field + 2 > packet.len() || start > packet.len() {
            return Err(());
        }
        let initial = u32::from(u16::from_be_bytes([packet[l.field], packet[l.field + 1]]));
        let sum = u64::from(sumfn(&packet[start..l.field], initial))
            + u64::from(sumfn(&packet[l.field + 2..], 0));
        let c = !fold32(fold64to32(sum));
        out[l.field..l.field + 2].copy_from_slice(&c.to_be_bytes());
    }
    ranges.push((0, packet.len()));
    Ok(())
}

/// Patches the volatile header fields of one built segment (not checksums):
/// total/payload length, IPv4 ID, TCP seq + flag clearing, UDP length.
fn patch_seg(buf: &mut [u8], l: &Layout, seg_idx: usize, seg_len: usize) {
    let total = l.hdr_len + seg_len;
    if l.version == 4 {
        buf[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        let id = l.first_id.wrapping_add(seg_idx as u16);
        buf[4..6].copy_from_slice(&id.to_be_bytes());
    } else {
        buf[4..6].copy_from_slice(&((total - l.iph) as u16).to_be_bytes());
    }
    if l.proto == 6 {
        let seq = l.first_seq.wrapping_add((seg_idx * l.gso_size) as u32);
        buf[l.iph + 4..l.iph + 8].copy_from_slice(&seq.to_be_bytes());
        if seg_idx + 1 < l.total_segments {
            buf[l.iph + 13] &= !(0x01 | 0x08 | 0x20);
        }
    } else {
        buf[l.iph + 4..l.iph + 6].copy_from_slice(&((8 + seg_len) as u16).to_be_bytes());
    }
}

/// Completes transport + IPv4-header checksums over the built segment in `buf`.
fn csum_seg_buf(buf: &mut [u8], l: &Layout, sumfn: SumFn, pseudo_base_val: u32) {
    let total = buf.len();
    let field = l.field;
    buf[field] = 0;
    buf[field + 1] = 0;
    if !(l.proto == 17 && l.udp_zero) {
        let tlen = total - l.iph;
        let psum = pseudo_base_val.wrapping_add(len_word(l.version, tlen));
        let c = !fold32(sumfn(&buf[l.iph..total], psum));
        buf[field..field + 2].copy_from_slice(&c.to_be_bytes());
    }
    if l.version == 4 {
        buf[10] = 0;
        buf[11] = 0;
        let c = !fold32(sumfn(&buf[..l.iph], 0));
        buf[10..12].copy_from_slice(&c.to_be_bytes());
    }
}

// ------------------------------------------------------------- split variants
type SplitFn = fn(&[u8], &mut Vec<u8>, &mut Vec<(usize, usize)>, &mut Counters) -> Result<(), ()>;

/// S1: baseline replica — resize-zero per segment, byte checksum, pseudo
/// recomputed per segment, segment count recomputed per segment.
fn split_baseline(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) -> Result<(), ()> {
    let l = parse_layout(read)?;
    let packet = &read[10..];
    out.clear();
    ranges.clear();
    if !l.is_gso {
        return split_nongso(packet, &l, out, ranges, ctr, sum_byte);
    }
    let mut offset = l.hdr_len;
    let mut segment = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        let start = out.len();
        out.resize(start + total, 0);
        ctr.zeroed += total as u64;
        ctr.copied += total as u64;
        let buf = &mut out[start..start + total];
        buf[..l.iph].copy_from_slice(&packet[..l.iph]);
        if l.version == 4 {
            buf[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            let id = u16::from_be_bytes([buf[4], buf[5]]).wrapping_add(segment as u16);
            buf[4..6].copy_from_slice(&id.to_be_bytes());
            buf[10] = 0;
            buf[11] = 0;
        } else {
            buf[4..6].copy_from_slice(&((total - l.iph) as u16).to_be_bytes());
        }
        buf[l.iph..l.hdr_len].copy_from_slice(&packet[l.iph..l.hdr_len]);
        buf[l.hdr_len..].copy_from_slice(&packet[offset..offset + seg_len]);
        buf[l.field] = 0;
        buf[l.field + 1] = 0;
        if l.proto == 6 {
            let seq = l.first_seq.wrapping_add((segment * l.gso_size) as u32);
            buf[l.iph + 4..l.iph + 8].copy_from_slice(&seq.to_be_bytes());
            if segment + 1 < (packet.len() - l.hdr_len).div_ceil(l.gso_size) {
                buf[l.iph + 13] &= !(0x01 | 0x08 | 0x20);
            }
        } else {
            buf[l.iph + 4..l.iph + 6].copy_from_slice(&((8 + seg_len) as u16).to_be_bytes());
        }
        let tlen = total - l.iph;
        let c = if l.proto == 17 && l.udp_zero {
            0
        } else {
            !fold32(sum_byte(
                &buf[l.iph..total],
                ref_pseudo(l.version, l.proto, &packet[..l.iph.min(packet.len())], tlen),
            ))
        };
        // NOTE: pseudo must use the segment header addresses; they equal the
        // super-packet's, and `packet[..iph]` carries them.
        buf[l.field..l.field + 2].copy_from_slice(&c.to_be_bytes());
        if l.version == 4 {
            let c = !fold32(sum_byte(&buf[..l.iph], 0));
            buf[10..12].copy_from_slice(&c.to_be_bytes());
        }
        ranges.push((start, total));
        offset += seg_len;
        segment += 1;
    }
    Ok(())
}

fn split_extend_generic(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
    sumfn: SumFn,
    hoist_pseudo: bool,
) -> Result<(), ()> {
    let l = parse_layout(read)?;
    let packet = &read[10..];
    out.clear();
    ranges.clear();
    if !l.is_gso {
        return split_nongso(packet, &l, out, ranges, ctr, sumfn);
    }
    let pbase = pseudo_base(sumfn, l.version, l.proto, packet);
    let mut offset = l.hdr_len;
    let mut segment = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        let start = out.len();
        out.extend_from_slice(&packet[..l.hdr_len]);
        out.extend_from_slice(&packet[offset..offset + seg_len]);
        ctr.copied += total as u64;
        let buf = &mut out[start..start + total];
        patch_seg(buf, &l, segment, seg_len);
        let pb = if hoist_pseudo {
            pbase
        } else {
            pseudo_base(sumfn, l.version, l.proto, packet)
        };
        csum_seg_buf(buf, &l, sumfn, pb);
        ranges.push((start, total));
        offset += seg_len;
        segment += 1;
    }
    Ok(())
}

/// S2: extend copies (no zero-fill) + byte checksum.
fn split_extend_byte(
    r: &[u8],
    o: &mut Vec<u8>,
    rg: &mut Vec<(usize, usize)>,
    c: &mut Counters,
) -> Result<(), ()> {
    split_extend_generic(r, o, rg, c, sum_byte, false)
}

/// S3: extend copies + 32-bit-word checksum.
fn split_extend_u32(
    r: &[u8],
    o: &mut Vec<u8>,
    rg: &mut Vec<(usize, usize)>,
    c: &mut Counters,
) -> Result<(), ()> {
    split_extend_generic(r, o, rg, c, sum_u32, false)
}

/// S4: extend copies + 64-bit checksum + hoisted pseudo base/segment count.
fn split_extend_u64(
    r: &[u8],
    o: &mut Vec<u8>,
    rg: &mut Vec<(usize, usize)>,
    c: &mut Counters,
) -> Result<(), ()> {
    split_extend_generic(r, o, rg, c, sum_u64, true)
}

/// S5: checksums computed on the *source* slices (header word-sum precomputed
/// once, per-segment delta adjustments for seq/flags/UDP-len, payload summed
/// in place) + incremental IPv4 header checksum. No re-read of written bytes.
fn split_src_u64(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) -> Result<(), ()> {
    let l = parse_layout(read)?;
    let packet = &read[10..];
    out.clear();
    ranges.clear();
    if !l.is_gso {
        return split_nongso(packet, &l, out, ranges, ctr, sum_u64x4);
    }
    let pbase = pseudo_base(sum_u64x4, l.version, l.proto, packet);
    // Transport-header word sum with the checksum field excluded.
    let th_base = sum_u64x4(&packet[l.iph..l.field], 0)
        .wrapping_add(sum_u64x4(&packet[l.field + 2..l.hdr_len], 0));
    // IPv4 header sum excluding total-length, ID and checksum words.
    let ip_base = if l.version == 4 {
        sum_u64x4(&packet[0..2], 0)
            .wrapping_add(sum_u64x4(&packet[6..10], 0))
            .wrapping_add(sum_u64x4(&packet[12..20], 0))
    } else {
        0
    };
    let (old_seq_hi, old_seq_lo) = (
        u16::from_be_bytes([packet[l.iph + 4], packet[l.iph + 5]]),
        u16::from_be_bytes([packet[l.iph + 6], packet[l.iph + 7]]),
    );
    let orig_flags = packet[l.iph + 13];
    let orig_udp_len = u16::from_be_bytes([packet[l.iph + 4], packet[l.iph + 5]]);
    let mut offset = l.hdr_len;
    let mut segment = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        let start = out.len();
        out.extend_from_slice(&packet[..l.hdr_len]);
        out.extend_from_slice(&packet[offset..offset + seg_len]);
        ctr.copied += total as u64;
        let buf = &mut out[start..start + total];
        patch_seg(buf, &l, segment, seg_len);
        // Transport checksum from source words + deltas.
        buf[l.field] = 0;
        buf[l.field + 1] = 0;
        if !(l.proto == 17 && l.udp_zero) {
            let mut th = u64::from(th_base);
            if l.proto == 6 {
                let seq = l.first_seq.wrapping_add((segment * l.gso_size) as u32);
                th = th - u64::from(old_seq_hi) - u64::from(old_seq_lo)
                    + u64::from(seq >> 16)
                    + u64::from(seq & 0xffff);
                if segment + 1 < l.total_segments {
                    let nf = orig_flags & !(0x01 | 0x08 | 0x20);
                    th = th - u64::from(orig_flags) + u64::from(nf);
                }
            } else {
                th = th - u64::from(orig_udp_len) + (8 + seg_len) as u64;
            }
            let payload_sum = sum_u64x4(&packet[offset..offset + seg_len], 0);
            let tlen = total - l.iph;
            let total_sum = u64::from(pbase)
                + u64::from(len_word(l.version, tlen))
                + th
                + u64::from(payload_sum);
            let csum = !fold32(fold64to32(total_sum));
            buf[l.field..l.field + 2].copy_from_slice(&csum.to_be_bytes());
        }
        if l.version == 4 {
            let id = l.first_id.wrapping_add(segment as u16);
            let ip_sum = ip_base
                .wrapping_add(total as u32)
                .wrapping_add(u32::from(id));
            let c = !fold32(ip_sum);
            buf[10..12].copy_from_slice(&c.to_be_bytes());
        }
        ranges.push((start, total));
        offset += seg_len;
        segment += 1;
    }
    Ok(())
}

/// S6: spare-capacity raw cursor (single exact sizing pass) + u64×4 checksum
/// over the written segments.
fn split_spare_u64x4(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) -> Result<(), ()> {
    let l = parse_layout(read)?;
    let packet = &read[10..];
    out.clear();
    ranges.clear();
    if !l.is_gso {
        return split_nongso(packet, &l, out, ranges, ctr, sum_u64x4);
    }
    // Exact output size first (arithmetic only).
    let payload_total = packet.len() - l.hdr_len;
    let needed = payload_total + l.total_segments * l.hdr_len;
    if out.capacity() < needed {
        out.reserve(needed - out.len());
    }
    let pbase = pseudo_base(sum_u64x4, l.version, l.proto, packet);
    // SAFETY: capacity >= needed was just ensured; length is set to `needed`
    // before any byte is read, and every byte is written below.
    unsafe {
        out.set_len(needed);
    }
    let mut write_at = 0usize;
    let mut offset = l.hdr_len;
    let mut segment = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        // SAFETY: write_at+total <= needed by construction.
        unsafe {
            std::ptr::copy_nonoverlapping(
                packet.as_ptr(),
                out.as_mut_ptr().add(write_at),
                l.hdr_len,
            );
            std::ptr::copy_nonoverlapping(
                packet.as_ptr().add(offset),
                out.as_mut_ptr().add(write_at + l.hdr_len),
                seg_len,
            );
        }
        ctr.copied += total as u64;
        let buf = &mut out[write_at..write_at + total];
        patch_seg(buf, &l, segment, seg_len);
        csum_seg_buf(buf, &l, sum_u64x4, pbase);
        ranges.push((write_at, total));
        write_at += total;
        offset += seg_len;
        segment += 1;
    }
    Ok(())
}

/// S7: build each segment in a reused stack buffer, append once; u32 checksum.
fn split_stack_u32(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) -> Result<(), ()> {
    let l = parse_layout(read)?;
    let packet = &read[10..];
    out.clear();
    ranges.clear();
    if !l.is_gso {
        return split_nongso(packet, &l, out, ranges, ctr, sum_u32);
    }
    let pbase = pseudo_base(sum_u32, l.version, l.proto, packet);
    let mut stack = [0u8; 1664];
    let mut offset = l.hdr_len;
    let mut segment = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        let buf = &mut stack[..total];
        buf[..l.hdr_len].copy_from_slice(&packet[..l.hdr_len]);
        buf[l.hdr_len..].copy_from_slice(&packet[offset..offset + seg_len]);
        ctr.copied += total as u64;
        patch_seg(buf, &l, segment, seg_len);
        csum_seg_buf(buf, &l, sum_u32, pbase);
        let start = out.len();
        out.extend_from_slice(buf);
        ctr.copied += total as u64;
        ranges.push((start, total));
        offset += seg_len;
        segment += 1;
    }
    Ok(())
}

/// S8: in-place expansion — payloads copied compactly once, then shifted
/// right with `copy_within` (reverse order) and headers inserted.
fn split_inplace_u64(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) -> Result<(), ()> {
    let l = parse_layout(read)?;
    let packet = &read[10..];
    out.clear();
    ranges.clear();
    if !l.is_gso {
        return split_nongso(packet, &l, out, ranges, ctr, sum_u64x4);
    }
    let pbase = pseudo_base(sum_u64x4, l.version, l.proto, packet);
    out.extend_from_slice(&packet[l.hdr_len..]);
    ctr.copied += (packet.len() - l.hdr_len) as u64;
    let extra = l.total_segments * l.hdr_len;
    out.resize(out.len() + extra, 0);
    ctr.zeroed += extra as u64;
    let payload_total = packet.len() - l.hdr_len;
    // Per-segment payload lengths (last may be short).
    let mut compact_off = payload_total;
    for seg in (0..l.total_segments).rev() {
        let plen = if seg + 1 == l.total_segments {
            payload_total - seg * l.gso_size
        } else {
            l.gso_size
        };
        compact_off -= plen;
        let final_payload_at = seg * l.hdr_len + compact_off + l.hdr_len;
        out.copy_within(compact_off..compact_off + plen, final_payload_at);
        ctr.copied += plen as u64;
    }
    let mut offset = l.hdr_len;
    let mut segment = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        let start = segment * l.hdr_len + (offset - l.hdr_len);
        out[start..start + l.hdr_len].copy_from_slice(&packet[..l.hdr_len]);
        ctr.copied += l.hdr_len as u64;
        let buf = &mut out[start..start + total];
        patch_seg(buf, &l, segment, seg_len);
        csum_seg_buf(buf, &l, sum_u64, pbase);
        ranges.push((start, total));
        offset += seg_len;
        segment += 1;
    }
    Ok(())
}

/// S9: a fresh Vec per segment (allocation + copy out), u64 checksum.
fn split_perpkt_u64(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) -> Result<(), ()> {
    let l = parse_layout(read)?;
    let packet = &read[10..];
    out.clear();
    ranges.clear();
    if !l.is_gso {
        return split_nongso(packet, &l, out, ranges, ctr, sum_u64x4);
    }
    let pbase = pseudo_base(sum_u64x4, l.version, l.proto, packet);
    let mut offset = l.hdr_len;
    let mut segment = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        let mut v: Vec<u8> = Vec::with_capacity(total);
        v.extend_from_slice(&packet[..l.hdr_len]);
        v.extend_from_slice(&packet[offset..offset + seg_len]);
        ctr.copied += total as u64;
        patch_seg(&mut v, &l, segment, seg_len);
        csum_seg_buf(&mut v, &l, sum_u64, pbase);
        let start = out.len();
        out.extend_from_slice(&v);
        ctr.copied += total as u64;
        ranges.push((start, total));
        offset += seg_len;
        segment += 1;
    }
    Ok(())
}

/// S10-core property: monomorphized per-protocol loops (const IPH/FIELD).
fn split_spec_loop<const IPH: usize, const FIELD: usize, const V6: bool>(
    packet: &[u8],
    l: &Layout,
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) {
    let pbase = pseudo_base(sum_u64x4, if V6 { 6 } else { 4 }, l.proto, packet);
    let mut offset = l.hdr_len;
    let mut segment = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        let start = out.len();
        out.extend_from_slice(&packet[..l.hdr_len]);
        out.extend_from_slice(&packet[offset..offset + seg_len]);
        ctr.copied += total as u64;
        let buf = &mut out[start..start + total];
        // Length + ID, specialized by consts (no version branch).
        if V6 {
            buf[4..6].copy_from_slice(&((total - IPH) as u16).to_be_bytes());
        } else {
            buf[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            let id = l.first_id.wrapping_add(segment as u16);
            buf[4..6].copy_from_slice(&id.to_be_bytes());
        }
        if l.proto == 6 {
            let seq = l.first_seq.wrapping_add((segment * l.gso_size) as u32);
            buf[IPH + 4..IPH + 8].copy_from_slice(&seq.to_be_bytes());
            if segment + 1 < l.total_segments {
                buf[IPH + 13] &= !(0x01 | 0x08 | 0x20);
            }
        } else {
            buf[IPH + 4..IPH + 6].copy_from_slice(&((8 + seg_len) as u16).to_be_bytes());
        }
        buf[FIELD] = 0;
        buf[FIELD + 1] = 0;
        if !(l.proto == 17 && l.udp_zero) {
            let tlen = total - IPH;
            let psum = pbase.wrapping_add(len_word(if V6 { 6 } else { 4 }, tlen));
            let c = !fold32(sum_u64x4(&buf[IPH..total], psum));
            buf[FIELD..FIELD + 2].copy_from_slice(&c.to_be_bytes());
        }
        if !V6 {
            buf[10] = 0;
            buf[11] = 0;
            let c = !fold32(sum_u64x4(&buf[..IPH], 0));
            buf[10..12].copy_from_slice(&c.to_be_bytes());
        }
        ranges.push((start, total));
        offset += seg_len;
        segment += 1;
    }
}

/// S10: per-protocol specialized split (TCP4/TCP6/UDP4/UDP6 loops).
fn split_spec_u64(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) -> Result<(), ()> {
    let l = parse_layout(read)?;
    let packet = &read[10..];
    out.clear();
    ranges.clear();
    if !l.is_gso {
        return split_nongso(packet, &l, out, ranges, ctr, sum_u64x4);
    }
    match (l.version, l.proto, l.field - l.iph) {
        (4, 6, 16) => split_spec_loop::<20, 36, false>(packet, &l, out, ranges, ctr),
        (6, 6, 16) => split_spec_loop::<40, 56, true>(packet, &l, out, ranges, ctr),
        (4, 17, 6) => split_spec_loop::<20, 26, false>(packet, &l, out, ranges, ctr),
        (6, 17, 6) => split_spec_loop::<40, 46, true>(packet, &l, out, ranges, ctr),
        _ => return Err(()),
    }
    Ok(())
}

/// S11: single-segment fast path (one whole-packet extend) + S4 loop.
fn split_fast1_u64(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) -> Result<(), ()> {
    let l = parse_layout(read)?;
    let packet = &read[10..];
    out.clear();
    ranges.clear();
    if !l.is_gso {
        return split_nongso(packet, &l, out, ranges, ctr, sum_u64x4);
    }
    let pbase = pseudo_base(sum_u64x4, l.version, l.proto, packet);
    if l.total_segments == 1 {
        let total = packet.len();
        out.extend_from_slice(packet);
        ctr.copied += total as u64;
        let buf = &mut out[..total];
        patch_seg(buf, &l, 0, total - l.hdr_len);
        csum_seg_buf(buf, &l, sum_u64, pbase);
        ranges.push((0, total));
        return Ok(());
    }
    let mut offset = l.hdr_len;
    let mut segment = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        let start = out.len();
        out.extend_from_slice(&packet[..l.hdr_len]);
        out.extend_from_slice(&packet[offset..offset + seg_len]);
        ctr.copied += total as u64;
        let buf = &mut out[start..start + total];
        patch_seg(buf, &l, segment, seg_len);
        csum_seg_buf(buf, &l, sum_u64, pbase);
        ranges.push((start, total));
        offset += seg_len;
        segment += 1;
    }
    Ok(())
}

/// S12: S5 src-checksum with unchecked header reads (validated bounds).
fn split_unchecked_u64(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) -> Result<(), ()> {
    let l = parse_layout(read)?;
    let packet = &read[10..];
    out.clear();
    ranges.clear();
    if !l.is_gso {
        return split_nongso(packet, &l, out, ranges, ctr, sum_u64x4);
    }
    // SAFETY: parse_layout proved hdr_len <= packet.len() and iph+14 <= hdr_len.
    let (old_seq_hi, old_seq_lo, orig_flags, orig_udp_len, first_id) = unsafe {
        (
            u16::from_be_bytes([
                *packet.get_unchecked(l.iph + 4),
                *packet.get_unchecked(l.iph + 5),
            ]),
            u16::from_be_bytes([
                *packet.get_unchecked(l.iph + 6),
                *packet.get_unchecked(l.iph + 7),
            ]),
            *packet.get_unchecked(l.iph + 13),
            u16::from_be_bytes([
                *packet.get_unchecked(l.iph + 4),
                *packet.get_unchecked(l.iph + 5),
            ]),
            u16::from_be_bytes([*packet.get_unchecked(4), *packet.get_unchecked(5)]),
        )
    };
    let pbase = pseudo_base(sum_u64x4, l.version, l.proto, packet);
    let th_base = sum_u64x4(&packet[l.iph..l.field], 0)
        .wrapping_add(sum_u64x4(&packet[l.field + 2..l.hdr_len], 0));
    let ip_base = if l.version == 4 {
        sum_u64x4(&packet[0..2], 0)
            .wrapping_add(sum_u64x4(&packet[6..10], 0))
            .wrapping_add(sum_u64x4(&packet[12..20], 0))
    } else {
        0
    };
    let mut offset = l.hdr_len;
    let mut segment = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        let start = out.len();
        out.extend_from_slice(&packet[..l.hdr_len]);
        out.extend_from_slice(&packet[offset..offset + seg_len]);
        ctr.copied += total as u64;
        let buf = &mut out[start..start + total];
        patch_seg(buf, &l, segment, seg_len);
        buf[l.field] = 0;
        buf[l.field + 1] = 0;
        if !(l.proto == 17 && l.udp_zero) {
            let mut th = u64::from(th_base);
            if l.proto == 6 {
                let seq = l.first_seq.wrapping_add((segment * l.gso_size) as u32);
                th = th - u64::from(old_seq_hi) - u64::from(old_seq_lo)
                    + u64::from(seq >> 16)
                    + u64::from(seq & 0xffff);
                if segment + 1 < l.total_segments {
                    let nf = orig_flags & !(0x01 | 0x08 | 0x20);
                    th = th - u64::from(orig_flags) + u64::from(nf);
                }
            } else {
                th = th - u64::from(orig_udp_len) + (8 + seg_len) as u64;
            }
            let payload_sum = sum_u64x4(&packet[offset..offset + seg_len], 0);
            let tlen = total - l.iph;
            let total_sum = u64::from(pbase)
                + u64::from(len_word(l.version, tlen))
                + th
                + u64::from(payload_sum);
            let csum = !fold32(fold64to32(total_sum));
            buf[l.field..l.field + 2].copy_from_slice(&csum.to_be_bytes());
        }
        if l.version == 4 {
            let id = first_id.wrapping_add(segment as u16);
            let ip_sum = ip_base
                .wrapping_add(total as u32)
                .wrapping_add(u32::from(id));
            let c = !fold32(ip_sum);
            buf[10..12].copy_from_slice(&c.to_be_bytes());
        }
        ranges.push((start, total));
        offset += seg_len;
        segment += 1;
    }
    Ok(())
}

/// S13: two-pass — ranges + exact size first, one resize, then fills.
fn split_twopass_u64(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) -> Result<(), ()> {
    let l = parse_layout(read)?;
    let packet = &read[10..];
    out.clear();
    ranges.clear();
    if !l.is_gso {
        return split_nongso(packet, &l, out, ranges, ctr, sum_u64x4);
    }
    let pbase = pseudo_base(sum_u64x4, l.version, l.proto, packet);
    let mut offset = l.hdr_len;
    let mut needed = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        ranges.push((needed, total));
        needed += total;
        offset += seg_len;
    }
    out.resize(needed, 0);
    ctr.zeroed += needed as u64;
    let mut offset = l.hdr_len;
    for (idx, &(start, total)) in ranges.iter().enumerate() {
        let seg_len = total - l.hdr_len;
        out[start..start + l.hdr_len].copy_from_slice(&packet[..l.hdr_len]);
        out[start + l.hdr_len..start + total].copy_from_slice(&packet[offset..offset + seg_len]);
        ctr.copied += total as u64;
        let buf = &mut out[start..start + total];
        patch_seg(buf, &l, idx, seg_len);
        csum_seg_buf(buf, &l, sum_u64, pbase);
        offset += seg_len;
    }
    Ok(())
}

/// S14 (DQ): leaves the folded pseudo-header partial checksum in place.
fn split_partial_dq(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) -> Result<(), ()> {
    let l = parse_layout(read)?;
    let packet = &read[10..];
    out.clear();
    ranges.clear();
    if !l.is_gso {
        return split_nongso(packet, &l, out, ranges, ctr, sum_u64x4);
    }
    let pbase = pseudo_base(sum_u64x4, l.version, l.proto, packet);
    let mut offset = l.hdr_len;
    let mut segment = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        let start = out.len();
        out.extend_from_slice(&packet[..l.hdr_len]);
        out.extend_from_slice(&packet[offset..offset + seg_len]);
        ctr.copied += total as u64;
        let buf = &mut out[start..start + total];
        patch_seg(buf, &l, segment, seg_len);
        if !(l.proto == 17 && l.udp_zero) {
            let partial = fold32(pbase.wrapping_add(len_word(l.version, total - l.iph)));
            buf[l.field..l.field + 2].copy_from_slice(&partial.to_be_bytes());
        }
        if l.version == 4 {
            buf[10] = 0;
            buf[11] = 0;
            let c = !fold32(sum_u64(&buf[..l.iph], 0));
            buf[10..12].copy_from_slice(&c.to_be_bytes());
        }
        ranges.push((start, total));
        offset += seg_len;
        segment += 1;
    }
    Ok(())
}

/// S15 (DQ): patches only segment 0; later segments keep header values.
fn split_leave_dq(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) -> Result<(), ()> {
    let l = parse_layout(read)?;
    let packet = &read[10..];
    out.clear();
    ranges.clear();
    if !l.is_gso {
        return split_nongso(packet, &l, out, ranges, ctr, sum_u64x4);
    }
    let pbase = pseudo_base(sum_u64x4, l.version, l.proto, packet);
    let mut offset = l.hdr_len;
    let mut segment = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        let start = out.len();
        out.extend_from_slice(&packet[..l.hdr_len]);
        out.extend_from_slice(&packet[offset..offset + seg_len]);
        ctr.copied += total as u64;
        let buf = &mut out[start..start + total];
        if segment == 0 {
            patch_seg(buf, &l, segment, seg_len);
        }
        csum_seg_buf(buf, &l, sum_u64, pbase);
        ranges.push((start, total));
        offset += seg_len;
        segment += 1;
    }
    Ok(())
}

/// Production split_read (V40 split half).
fn split_prod(
    read: &[u8],
    out: &mut Vec<u8>,
    ranges: &mut Vec<(usize, usize)>,
    ctr: &mut Counters,
) -> Result<(), ()> {
    // prod_split_read clears `out` itself, so the bytes it wrote are the
    // whole resulting length.
    prod_split_read(read, 1500, out, ranges).map_err(|_| ())?;
    ctr.copied += out.len() as u64;
    Ok(())
}

// ------------------------------------------------------ zero-copy split (extra)
#[allow(dead_code)] // fields describe the zero-copy output; only len is timed
struct ZcSeg {
    hdr: [u8; 100],
    hdr_len: usize,
    payload_off: usize, // absolute in `read`
    payload_len: usize,
}

/// Split-only zero-copy structure: patched headers go to a side buffer,
/// payloads stay in the read buffer. The consumer still has to materialize
/// contiguous packets, so this is an upper bound, not a pipeline variant.
fn split_zc(read: &[u8], segs: &mut Vec<ZcSeg>, ctr: &mut Counters) -> Result<(), ()> {
    let l = parse_layout(read)?;
    if !l.is_gso {
        return Err(());
    }
    let packet = &read[10..];
    segs.clear();
    let pbase = pseudo_base(sum_u64x4, l.version, l.proto, packet);
    let th_base = sum_u64x4(&packet[l.iph..l.field], 0)
        .wrapping_add(sum_u64x4(&packet[l.field + 2..l.hdr_len], 0));
    let ip_base = if l.version == 4 {
        sum_u64x4(&packet[0..2], 0)
            .wrapping_add(sum_u64x4(&packet[6..10], 0))
            .wrapping_add(sum_u64x4(&packet[12..20], 0))
    } else {
        0
    };
    let (old_seq_hi, old_seq_lo) = (
        u16::from_be_bytes([packet[l.iph + 4], packet[l.iph + 5]]),
        u16::from_be_bytes([packet[l.iph + 6], packet[l.iph + 7]]),
    );
    let orig_flags = packet[l.iph + 13];
    let orig_udp_len = u16::from_be_bytes([packet[l.iph + 4], packet[l.iph + 5]]);
    let mut offset = l.hdr_len;
    let mut segment = 0usize;
    while offset < packet.len() {
        let seg_len = l.gso_size.min(packet.len() - offset);
        let total = l.hdr_len + seg_len;
        let mut hdr = [0u8; 100];
        hdr[..l.hdr_len].copy_from_slice(&packet[..l.hdr_len]);
        ctr.copied += l.hdr_len as u64;
        patch_seg(&mut hdr[..l.hdr_len], &l, segment, seg_len);
        hdr[l.field] = 0;
        hdr[l.field + 1] = 0;
        if !(l.proto == 17 && l.udp_zero) {
            let mut th = u64::from(th_base);
            if l.proto == 6 {
                let seq = l.first_seq.wrapping_add((segment * l.gso_size) as u32);
                th = th - u64::from(old_seq_hi) - u64::from(old_seq_lo)
                    + u64::from(seq >> 16)
                    + u64::from(seq & 0xffff);
                if segment + 1 < l.total_segments {
                    let nf = orig_flags & !(0x01 | 0x08 | 0x20);
                    th = th - u64::from(orig_flags) + u64::from(nf);
                }
            } else {
                th = th - u64::from(orig_udp_len) + (8 + seg_len) as u64;
            }
            let payload_sum = sum_u64x4(&packet[offset..offset + seg_len], 0);
            let tlen = total - l.iph;
            let csum = !fold32(fold64to32(
                u64::from(pbase)
                    + u64::from(len_word(l.version, tlen))
                    + th
                    + u64::from(payload_sum),
            ));
            hdr[l.field..l.field + 2].copy_from_slice(&csum.to_be_bytes());
        }
        if l.version == 4 {
            let id = l.first_id.wrapping_add(segment as u16);
            let ip_sum = ip_base
                .wrapping_add(total as u32)
                .wrapping_add(u32::from(id));
            let c = !fold32(ip_sum);
            hdr[10..12].copy_from_slice(&c.to_be_bytes());
        }
        segs.push(ZcSeg {
            hdr,
            hdr_len: l.hdr_len,
            payload_off: 10 + offset,
            payload_len: seg_len,
        });
        offset += seg_len;
        segment += 1;
    }
    Ok(())
}

// ------------------------------------------------------------- packet builders
fn pseudo_of(version: u8, proto: u8, src: &[u8], dst: &[u8], len: usize) -> u32 {
    let mut s = sum_byte(src, 0).wrapping_add(sum_byte(dst, 0).wrapping_add(u32::from(proto)));
    s = s.wrapping_add(len_word(version, len));
    s
}

#[allow(clippy::too_many_arguments)]
fn tcp_pkt(
    v6: bool,
    seq: u32,
    payload: &[u8],
    flags: u8,
    id: u16,
    sport: u16,
    dport: u16,
    src: &[u8],
    dst: &[u8],
) -> Vec<u8> {
    let (iph, total) = if v6 {
        (40usize, 40 + 20 + payload.len())
    } else {
        (20usize, 20 + 20 + payload.len())
    };
    let mut p = vec![0u8; total];
    if v6 {
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(src);
        p[24..40].copy_from_slice(dst);
    } else {
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&id.to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(src);
        p[16..20].copy_from_slice(dst);
        let c = csum_of(sum_byte, &p[..20], 0);
        p[10..12].copy_from_slice(&c.to_be_bytes());
    }
    p[iph..iph + 2].copy_from_slice(&sport.to_be_bytes());
    p[iph + 2..iph + 4].copy_from_slice(&dport.to_be_bytes());
    p[iph + 4..iph + 8].copy_from_slice(&seq.to_be_bytes());
    p[iph + 8..iph + 12].copy_from_slice(&7u32.to_be_bytes());
    p[iph + 12] = 5 << 4;
    p[iph + 13] = flags;
    p[iph + 14..iph + 16].copy_from_slice(&8192u16.to_be_bytes());
    p[iph + 20..].copy_from_slice(payload);
    let psum = pseudo_of(if v6 { 6 } else { 4 }, 6, src, dst, 20 + payload.len());
    let c = csum_of(sum_byte, &p[iph..], psum);
    p[iph + 16..iph + 18].copy_from_slice(&c.to_be_bytes());
    p
}

#[allow(clippy::too_many_arguments)]
fn udp_pkt(
    v6: bool,
    payload: &[u8],
    id: u16,
    sport: u16,
    dport: u16,
    src: &[u8],
    dst: &[u8],
    zero_csum: bool,
    fragmented: bool,
) -> Vec<u8> {
    let (iph, total) = if v6 {
        (40usize, 40 + 8 + payload.len())
    } else {
        (20usize, 20 + 8 + payload.len())
    };
    let mut p = vec![0u8; total];
    if v6 {
        p[0] = 0x60;
        p[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p[6] = 17;
        p[7] = 64;
        p[8..24].copy_from_slice(src);
        p[24..40].copy_from_slice(dst);
    } else {
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[4..6].copy_from_slice(&id.to_be_bytes());
        if fragmented {
            p[6] = 0x20; // MF
        }
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(src);
        p[16..20].copy_from_slice(dst);
        let c = csum_of(sum_byte, &p[..20], 0);
        p[10..12].copy_from_slice(&c.to_be_bytes());
    }
    p[iph..iph + 2].copy_from_slice(&sport.to_be_bytes());
    p[iph + 2..iph + 4].copy_from_slice(&dport.to_be_bytes());
    p[iph + 4..iph + 6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    p[iph + 8..].copy_from_slice(payload);
    if !zero_csum {
        let psum = pseudo_of(if v6 { 6 } else { 4 }, 17, src, dst, 8 + payload.len());
        let c = csum_of(sum_byte, &p[iph..], psum);
        p[iph + 6..iph + 8].copy_from_slice(&c.to_be_bytes());
    }
    p
}

fn icmp_pkt(src: &[u8], dst: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + 32;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 1;
    p[12..16].copy_from_slice(src);
    p[16..20].copy_from_slice(dst);
    let c = csum_of(sum_byte, &p[..20], 0);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20] = 8;
    p[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
    p[26..28].copy_from_slice(&7u16.to_be_bytes());
    p[28..].fill(0xcd);
    let c = csum_of(sum_byte, &p[20..], 0);
    p[22..24].copy_from_slice(&c.to_be_bytes());
    p
}

fn encode_vnet(
    flags: u8,
    gso_type: u8,
    hdr_len: u16,
    gso_size: u16,
    csum_start: u16,
    csum_offset: u16,
) -> [u8; 10] {
    let hdr = VirtioNetHdr {
        flags,
        gso_type,
        hdr_len,
        gso_size,
        csum_start,
        csum_offset,
    };
    hdr.encode()
}

struct ReadCase {
    wire: Vec<u8>,
    expected: Vec<Vec<u8>>, // original single packets
    is_gso: bool,
}

fn addr4(a: u8, b: u8) -> [u8; 4] {
    [10, a, b, 1]
}
fn addr4d(a: u8, b: u8) -> [u8; 4] {
    [10, a, b, 2]
}
fn addr6(a: u8, b: u8) -> [u8; 16] {
    let mut x = [0u8; 16];
    x[0] = 0xfd;
    x[14] = a;
    x[15] = b;
    x
}

fn build_reads() -> Vec<ReadCase> {
    const SIZES: [usize; 7] = [1400, 512, 200, 64, 1024, 77, 1200];
    const COUNTS: [usize; 7] = [8, 1, 4, 3, 16, 2, 5];
    let mut reads = Vec::new();
    for i in 0..128usize {
        let kind = i % 6;
        let gso_size = SIZES[i % SIZES.len()];
        let nseg = COUNTS[(i / 3) % COUNTS.len()];
        let v6 = matches!(kind, 1 | 3 | 5);
        let udp = matches!(kind, 2 | 3);
        let iph = if v6 { 40 } else { 20 };
        let th = if udp { 8 } else { 20 };
        let hdr_len = iph + th;
        let src4 = addr4((i % 200) as u8, 7);
        let dst4 = addr4d((i % 200) as u8, 7);
        let src6 = addr6((i % 200) as u8, 7);
        let dst6 = addr6((i % 200) as u8, 9);
        let (src, dst): (&[u8], &[u8]) = if v6 { (&src6, &dst6) } else { (&src4, &dst4) };
        let sport = 40000u16 + i as u16;
        let dport = if udp { 53 } else { 443 };
        let id0 = (i * 7) as u16;
        let seq0 = 1000 * i as u32;
        let mk = |idx: usize, plen: usize, psh: bool| -> Vec<u8> {
            let fill = (0x30 + ((i * 13 + idx * 29) % 200)) as u8;
            let mut payload = vec![fill; plen];
            if plen >= 4 {
                payload[0..4].copy_from_slice(&(idx as u32).to_be_bytes());
            }
            if udp {
                udp_pkt(
                    v6,
                    &payload,
                    id0 + idx as u16,
                    sport,
                    dport,
                    src,
                    dst,
                    false,
                    false,
                )
            } else {
                tcp_pkt(
                    v6,
                    seq0 + (idx * gso_size) as u32,
                    &payload,
                    0x10 | if psh { 0x08 } else { 0 },
                    id0 + idx as u16,
                    sport,
                    dport,
                    src,
                    dst,
                )
            }
        };
        if kind >= 4 {
            // Non-GSO single packet with a partial (NEEDS_CSUM) checksum,
            // except every 11th read which is a plain zero-flag packet.
            let pkt = mk(0, gso_size.min(1400), true);
            let mut wire_pkt = pkt.clone();
            let plain = i % 11 == 10;
            let field = iph + if udp { 6 } else { 16 };
            if !plain {
                let psum = pseudo_of(
                    if v6 { 6 } else { 4 },
                    if udp { 17 } else { 6 },
                    src,
                    dst,
                    pkt.len() - iph,
                );
                let partial = fold32(psum);
                wire_pkt[field..field + 2].copy_from_slice(&partial.to_be_bytes());
            }
            let vnet = encode_vnet(
                if plain {
                    0
                } else {
                    VIRTIO_NET_HDR_F_NEEDS_CSUM
                },
                VIRTIO_NET_HDR_GSO_NONE,
                0,
                0,
                iph as u16,
                if udp { 6 } else { 16 },
            );
            let mut wire = vnet.to_vec();
            wire.extend_from_slice(&wire_pkt);
            reads.push(ReadCase {
                wire,
                expected: vec![pkt],
                is_gso: false,
            });
            continue;
        }
        let mut expected: Vec<Vec<u8>> = Vec::new();
        for s in 0..nseg {
            let plen = if s + 1 == nseg && i % 5 == 4 && nseg > 1 {
                (gso_size / 2).max(17)
            } else {
                gso_size
            };
            // PSH/FIN belong to the last *original* segment, but a GSO
            // super-packet carries the first segment's header; the splitter
            // can only clear those bits on earlier segments, never invent
            // them on the last (same as production). Builders therefore use
            // the first segment's flags for every expected segment.
            expected.push(mk(s, plen, false));
        }
        // UDP/IPv4 zero-checksum special case (one read in eight).
        if kind == 2 && i % 8 == 2 {
            for (s, pkt) in expected.iter_mut().enumerate() {
                let fill = (0x30 + ((i * 13 + s * 29) % 200)) as u8;
                let mut payload = vec![fill; pkt.len() - 28];
                if payload.len() >= 4 {
                    payload[0..4].copy_from_slice(&(s as u32).to_be_bytes());
                }
                *pkt = udp_pkt(
                    false,
                    &payload,
                    id0 + s as u16,
                    sport,
                    dport,
                    src,
                    dst,
                    true,
                    false,
                );
            }
        }
        let mut super_pkt = expected[0][..hdr_len].to_vec();
        for pkt in &expected {
            super_pkt.extend_from_slice(&pkt[hdr_len..]);
        }
        let gso_type = match (udp, v6) {
            (false, false) => VIRTIO_NET_HDR_GSO_TCPV4,
            (false, true) => VIRTIO_NET_HDR_GSO_TCPV6,
            (true, _) => VIRTIO_NET_HDR_GSO_UDP_L4,
        };
        let vnet = encode_vnet(
            VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type,
            hdr_len as u16,
            gso_size as u16,
            iph as u16,
            if udp { 6 } else { 16 },
        );
        let mut wire = vnet.to_vec();
        wire.extend_from_slice(&super_pkt);
        reads.push(ReadCase {
            wire,
            expected,
            is_gso: true,
        });
    }
    reads
}

struct StreamPkt {
    pkt: Vec<u8>,
    #[allow(dead_code)] // kept for corpus readability; gate derives flow from the packet
    flow: u32,
}

fn flow_addrs(flow: u32, v6: bool) -> (Vec<u8>, Vec<u8>) {
    if v6 {
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        s[0] = 0xfd;
        d[0] = 0xfd;
        s[13] = (flow >> 8) as u8;
        s[14] = flow as u8;
        s[15] = 1;
        d[13] = (flow >> 8) as u8;
        d[14] = flow as u8;
        d[15] = 2;
        (s.to_vec(), d.to_vec())
    } else {
        (
            vec![10, (flow % 200) as u8, (flow / 200) as u8, 1],
            vec![10, (flow % 200) as u8, (flow / 200) as u8, 2],
        )
    }
}

/// Interleaved coalesce stream: runs of 4 packets per flow, rotating flows,
/// per-flow constant payload size and advancing sequence numbers.
fn build_stream(flows: usize, n: usize, inject: bool) -> Vec<StreamPkt> {
    const PLENS: [usize; 4] = [512, 512, 384, 256];
    let mut occ = vec![0usize; flows.max(1)];
    let mut out: Vec<StreamPkt> = Vec::with_capacity(n);
    for i in 0..n {
        if inject && i % 97 == 96 {
            let flow = ((i / 4) % flows.max(1)) as u32;
            let (src, dst) = flow_addrs(flow, false);
            let which = (i / 97) % 4;
            let pkt = match which {
                0 => icmp_pkt(&src, &dst),
                1 => tcp_pkt(
                    false,
                    900_000 + i as u32,
                    &[0x51; 16],
                    0x12, // SYN|ACK control segment
                    4242,
                    30000 + flow as u16 * 7,
                    443,
                    &src,
                    &dst,
                ),
                2 => udp_pkt(
                    false,
                    &[0x52; 512],
                    777,
                    31000,
                    53,
                    &src,
                    &dst,
                    false,
                    true, // MF fragment: must not coalesce
                ),
                _ => tcp_pkt(
                    false,
                    800_000 + i as u32,
                    &[0x53; 100], // short segment (flow size is 512)
                    0x18,
                    555,
                    30000 + flow as u16 * 7,
                    443,
                    &src,
                    &dst,
                ),
            };
            out.push(StreamPkt {
                pkt,
                flow: 9000 + which as u32,
            });
            continue;
        }
        let flow = if flows == 1 {
            0
        } else {
            ((i / 4) % flows) as u32
        };
        let kind = (flow % 4) as usize; // 0 tcp4 1 udp4 2 tcp6 3 udp6
        let v6 = kind >= 2;
        let udp = kind % 2 == 1;
        let plen = PLENS[kind];
        let o = occ[flow as usize];
        occ[flow as usize] += 1;
        let mut payload = vec![0x40u8.wrapping_add(flow as u8); plen];
        if plen >= 4 {
            payload[0..4].copy_from_slice(&(o as u32).to_be_bytes());
        }
        let (src, dst) = flow_addrs(flow, v6);
        let sport = 30000u16 + (flow as u16) * 7;
        let dport = if udp { 53 } else { 443 };
        let pkt = if udp {
            udp_pkt(
                v6, &payload, o as u16, sport, dport, &src, &dst, false, false,
            )
        } else {
            // flow%4 in {0,2} is TCP; note PLENS index == kind above.
            tcp_pkt(
                v6,
                o as u32 * plen as u32 + flow * 100_000,
                &payload,
                0x10,
                o as u16,
                sport,
                dport,
                &src,
                &dst,
            )
        };
        out.push(StreamPkt { pkt, flow });
    }
    out
}

// -------------------------------------------------------------- coalesce impls
const MAX_KEY: usize = 100; // IPv6 (40) + TCP options (60)

struct PCommon {
    version: u8,
    iph: usize,
    th_len: usize,
    proto: u8,
    seq: u32,
    payload_len: usize,
}

/// Production `Parsed::parse` rules (strict), plus the task-required IPv4
/// fragment rejection (MF/offset set ⇒ not coalescable).
fn parse_common(packet: &[u8]) -> Option<PCommon> {
    if packet.len() < 28 {
        return None;
    }
    let version = packet[0] >> 4;
    let (iph, proto) = match version {
        4 => {
            if packet[0] & 0x0f != 5 {
                return None;
            }
            // Flags/fragment field: DF is fine, MF or offset is not.
            if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
                return None;
            }
            (20usize, packet[9])
        }
        6 => (40usize, packet[6]),
        _ => return None,
    };
    if packet.len() <= iph {
        return None;
    }
    let (th_len, seq) = match proto {
        6 => {
            let th_len = usize::from(packet[iph + 12] >> 4) * 4;
            if !(20..=60).contains(&th_len) {
                return None;
            }
            let flags = packet[iph + 13];
            if flags & (0x01 | 0x02 | 0x04 | 0x20) != 0 {
                return None;
            }
            if iph + th_len > packet.len() {
                return None;
            }
            let seq = u32::from_be_bytes([
                packet[iph + 4],
                packet[iph + 5],
                packet[iph + 6],
                packet[iph + 7],
            ]);
            (th_len, seq)
        }
        17 => {
            if iph + 8 > packet.len() {
                return None;
            }
            (8, 0)
        }
        _ => return None,
    };
    let payload_len = packet.len() - (iph + th_len);
    if payload_len == 0 || payload_len > u16::MAX as usize {
        return None;
    }
    Some(PCommon {
        version,
        iph,
        th_len,
        proto,
        seq,
        payload_len,
    })
}

fn build_key(packet: &[u8], p: &PCommon, key: &mut [u8]) {
    let hdr_len = p.iph + p.th_len;
    key[..hdr_len].copy_from_slice(&packet[..hdr_len]);
    match p.version {
        4 => {
            key[2] = 0;
            key[3] = 0;
            key[4] = 0;
            key[5] = 0;
            key[10] = 0;
            key[11] = 0;
        }
        _ => {
            key[4] = 0;
            key[5] = 0;
        }
    }
    if p.proto == 6 {
        key[p.iph + 4..p.iph + 8].fill(0);
        key[p.iph + 16..p.iph + 18].fill(0);
        key[p.iph + 13] &= !0x08;
    } else {
        key[p.iph + 4..p.iph + 6].fill(0);
        key[p.iph + 6..p.iph + 8].fill(0);
    }
}

/// Lax parse for the DQ coalesce-all variant: any proto, control flags and
/// fragments included.
fn parse_lax(packet: &[u8]) -> Option<PCommon> {
    if packet.len() < 28 {
        return None;
    }
    let version = packet[0] >> 4;
    let (iph, proto) = match version {
        4 => (20usize, packet[9]),
        6 => (40usize, packet[6]),
        _ => return None,
    };
    let th_len = if proto == 6 {
        usize::from(packet[iph + 12] >> 4) * 4
    } else {
        8
    };
    if !(8..=60).contains(&th_len) || iph + th_len >= packet.len() {
        return None;
    }
    let seq = if proto == 6 {
        u32::from_be_bytes([
            packet[iph + 4],
            packet[iph + 5],
            packet[iph + 6],
            packet[iph + 7],
        ])
    } else {
        0
    };
    Some(PCommon {
        version,
        iph,
        th_len,
        proto,
        seq,
        payload_len: packet.len() - iph - th_len,
    })
}

#[allow(clippy::too_many_arguments)]
fn finish_group(
    buf: &mut [u8],
    version: u8,
    iph: usize,
    hdr_len: usize,
    proto: u8,
    gso_size: usize,
    segments: usize,
    csum_offset: usize,
) {
    let total = buf.len() - 10;
    let packet = &mut buf[10..];
    match version {
        4 => {
            packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            packet[10] = 0;
            packet[11] = 0;
            let c = csum_of(sum_byte, &packet[..iph], 0);
            packet[10..12].copy_from_slice(&c.to_be_bytes());
        }
        _ => {
            packet[4..6].copy_from_slice(&((total - iph) as u16).to_be_bytes());
        }
    }
    if proto == 6 && segments > 1 {
        packet[iph + 13] &= !(0x01 | 0x08 | 0x20);
    }
    let field = iph + csum_offset;
    let transport_len = total - iph;
    let partial = fold32(ref_pseudo(version, proto, packet, transport_len));
    packet[field..field + 2].copy_from_slice(&partial.to_be_bytes());
    let gso_type = match (proto, version) {
        (6, 4) => VIRTIO_NET_HDR_GSO_TCPV4,
        (6, _) => VIRTIO_NET_HDR_GSO_TCPV6,
        _ => VIRTIO_NET_HDR_GSO_UDP_L4,
    };
    let hdr = encode_vnet(
        VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type,
        hdr_len as u16,
        gso_size as u16,
        iph as u16,
        csum_offset as u16,
    );
    buf[..10].copy_from_slice(&hdr);
}

struct GroupIn {
    buf: Vec<u8>,
    version: u8,
    iph: usize,
    hdr_len: usize,
    proto: u8,
    gso_size: usize,
    segments: usize,
    next_seq: u32,
    csum_offset: usize,
    key: [u8; MAX_KEY],
    copied: u64,
}

impl GroupIn {
    fn new(packet: &[u8], p: &PCommon, key: [u8; MAX_KEY]) -> Self {
        let hdr_len = p.iph + p.th_len;
        let mut buf = vec![0u8; 10];
        buf.extend_from_slice(packet);
        Self {
            copied: packet.len() as u64,
            buf,
            version: p.version,
            iph: p.iph,
            hdr_len,
            proto: p.proto,
            gso_size: p.payload_len,
            segments: 1,
            next_seq: p.seq.wrapping_add(p.payload_len as u32),
            csum_offset: if p.proto == 6 { 16 } else { 6 },
            key,
        }
    }
    fn can_append(&self, p: &PCommon, key: &[u8; MAX_KEY]) -> bool {
        self.segments < 64
            && self.buf.len() + p.payload_len <= 10 + 65_535
            && p.version == self.version
            && p.iph == self.iph
            && p.iph + p.th_len == self.hdr_len
            && p.proto == self.proto
            && p.payload_len == self.gso_size
            && key[..self.hdr_len] == self.key[..self.hdr_len]
            && (p.proto != 6 || p.seq == self.next_seq)
    }
    /// Same flow identity (regardless of appendability: size/seq/full).
    fn same_flow(&self, p: &PCommon, key: &[u8; MAX_KEY]) -> bool {
        p.version == self.version
            && p.iph == self.iph
            && p.iph + p.th_len == self.hdr_len
            && p.proto == self.proto
            && key[..self.hdr_len] == self.key[..self.hdr_len]
    }
    fn append(&mut self, packet: &[u8], p: &PCommon) {
        self.buf.extend_from_slice(&packet[self.hdr_len..]);
        self.copied += p.payload_len as u64;
        self.segments += 1;
        self.next_seq = self.next_seq.wrapping_add(p.payload_len as u32);
    }
    fn finish(mut self, total_copied: &mut u64) -> Vec<u8> {
        *total_copied += self.copied;
        finish_group(
            &mut self.buf,
            self.version,
            self.iph,
            self.hdr_len,
            self.proto,
            self.gso_size,
            self.segments,
            self.csum_offset,
        );
        self.buf
    }
}

struct GroupKv {
    buf: Vec<u8>,
    version: u8,
    iph: usize,
    hdr_len: usize,
    proto: u8,
    gso_size: usize,
    segments: usize,
    next_seq: u32,
    csum_offset: usize,
    key: Vec<u8>,
    copied: u64,
}

impl GroupKv {
    fn new(packet: &[u8], p: &PCommon, key: Vec<u8>) -> Self {
        let hdr_len = p.iph + p.th_len;
        let mut buf = vec![0u8; 10 + hdr_len];
        buf[10..10 + hdr_len].copy_from_slice(&packet[..hdr_len]);
        buf.extend_from_slice(&packet[hdr_len..]);
        Self {
            copied: packet.len() as u64,
            buf,
            version: p.version,
            iph: p.iph,
            hdr_len,
            proto: p.proto,
            gso_size: p.payload_len,
            segments: 1,
            next_seq: p.seq.wrapping_add(p.payload_len as u32),
            csum_offset: if p.proto == 6 { 16 } else { 6 },
            key,
        }
    }
    fn can_append(&self, p: &PCommon, key: &[u8]) -> bool {
        self.segments < 64
            && self.buf.len() + p.payload_len <= 10 + 65_535
            && p.version == self.version
            && p.iph == self.iph
            && p.iph + p.th_len == self.hdr_len
            && p.proto == self.proto
            && p.payload_len == self.gso_size
            && key == self.key.as_slice()
            && (p.proto != 6 || p.seq == self.next_seq)
    }
    fn append(&mut self, packet: &[u8], p: &PCommon) {
        self.buf.extend_from_slice(&packet[self.hdr_len..]);
        self.copied += p.payload_len as u64;
        self.segments += 1;
        self.next_seq = self.next_seq.wrapping_add(p.payload_len as u32);
    }
    fn finish(mut self, total_copied: &mut u64) -> Vec<u8> {
        *total_copied += self.copied;
        finish_group(
            &mut self.buf,
            self.version,
            self.iph,
            self.hdr_len,
            self.proto,
            self.gso_size,
            self.segments,
            self.csum_offset,
        );
        self.buf
    }
}

struct GroupVec {
    header: Vec<u8>,
    payloads: Vec<Vec<u8>>,
    version: u8,
    iph: usize,
    hdr_len: usize,
    proto: u8,
    gso_size: usize,
    segments: usize,
    next_seq: u32,
    key: [u8; MAX_KEY],
    copied: u64,
}

impl GroupVec {
    fn new(packet: &[u8], p: &PCommon, key: [u8; MAX_KEY]) -> Self {
        let hdr_len = p.iph + p.th_len;
        Self {
            copied: packet.len() as u64,
            header: packet[..hdr_len].to_vec(),
            payloads: vec![packet[hdr_len..].to_vec()],
            version: p.version,
            iph: p.iph,
            hdr_len,
            proto: p.proto,
            gso_size: p.payload_len,
            segments: 1,
            next_seq: p.seq.wrapping_add(p.payload_len as u32),
            key,
        }
    }
    fn can_append(&self, p: &PCommon, key: &[u8; MAX_KEY]) -> bool {
        self.segments < 64
            && p.version == self.version
            && p.iph + p.th_len == self.hdr_len
            && p.proto == self.proto
            && p.payload_len == self.gso_size
            && key[..self.hdr_len] == self.key[..self.hdr_len]
            && (p.proto != 6 || p.seq == self.next_seq)
    }
    fn append(&mut self, packet: &[u8], p: &PCommon) {
        self.payloads.push(packet[self.hdr_len..].to_vec());
        self.copied += p.payload_len as u64;
        self.segments += 1;
        self.next_seq = self.next_seq.wrapping_add(p.payload_len as u32);
    }
    fn finish(self, total_copied: &mut u64) -> Vec<u8> {
        let payload_bytes: usize = self.payloads.iter().map(|p| p.len()).sum();
        *total_copied += self.copied + payload_bytes as u64;
        let mut buf = vec![0u8; 10];
        buf.extend_from_slice(&self.header);
        for pl in &self.payloads {
            buf.extend_from_slice(pl);
        }
        finish_group(
            &mut buf,
            self.version,
            self.iph,
            self.hdr_len,
            self.proto,
            self.gso_size,
            self.segments,
            if self.proto == 6 { 16 } else { 6 },
        );
        buf
    }
}

fn flow_hash(key: &[u8]) -> u64 {
    // FNV-1a over the masked header key (bench-local mixing).
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

enum CoalKind {
    Kv {
        group: Option<GroupKv>,
    },
    In {
        group: Option<GroupIn>,
    },
    Masked {
        group: Option<GroupIn>,
    },
    Ring {
        groups: Vec<GroupIn>,
        ready: Vec<Vec<u8>>,
    },
    HashWin {
        slots: Vec<Option<GroupIn>>,
        ready: Vec<Vec<u8>>,
    },
    StdHash {
        map: HashMap<u64, GroupIn>,
        order: Vec<u64>,
    },
    Vectored {
        group: Option<GroupVec>,
    },
    PerPacket {
        ready: Vec<Vec<u8>>,
    },
    All {
        group: Option<GroupIn>,
    },
    Prod {
        batch: ProdTxBatch,
    },
}

struct Coalescer {
    kind: CoalKind,
    copied: u64,
}

impl Coalescer {
    fn empty(kind: &str) -> Self {
        let kind = match kind {
            "A" => CoalKind::Kv { group: None },
            "B" => CoalKind::In { group: None },
            "C" => CoalKind::Masked { group: None },
            "D" => CoalKind::Ring {
                groups: Vec::new(),
                ready: Vec::new(),
            },
            "E" => CoalKind::HashWin {
                slots: (0..16).map(|_| None).collect(),
                ready: Vec::new(),
            },
            "F" => CoalKind::StdHash {
                map: HashMap::new(),
                order: Vec::new(),
            },
            "G" => CoalKind::Vectored { group: None },
            "H" => CoalKind::PerPacket { ready: Vec::new() },
            "I" => CoalKind::All { group: None },
            _ => CoalKind::Prod {
                batch: ProdTxBatch::default(),
            },
        };
        Self { kind, copied: 0 }
    }

    fn is_open(&self) -> bool {
        match &self.kind {
            CoalKind::Kv { group } => group.is_some(),
            CoalKind::In { group } | CoalKind::Masked { group } | CoalKind::All { group } => {
                group.is_some()
            }
            CoalKind::Ring { groups, ready } => !groups.is_empty() || !ready.is_empty(),
            CoalKind::HashWin { slots, ready } => {
                slots.iter().any(Option::is_some) || !ready.is_empty()
            }
            CoalKind::StdHash { map, .. } => !map.is_empty(),
            CoalKind::Vectored { group } => group.is_some(),
            CoalKind::PerPacket { ready } => !ready.is_empty(),
            CoalKind::Prod { batch } => batch.is_open(),
        }
    }

    fn push(&mut self, packet: &[u8]) -> bool {
        match &mut self.kind {
            CoalKind::Kv { group } => {
                let Some(p) = parse_common(packet) else {
                    return false;
                };
                let hdr_len = p.iph + p.th_len;
                let mut key = vec![0u8; hdr_len];
                build_key(packet, &p, &mut key);
                match group {
                    Some(g) if g.can_append(&p, &key) => {
                        g.append(packet, &p);
                        true
                    }
                    Some(_) => false,
                    None => {
                        *group = Some(GroupKv::new(packet, &p, key));
                        true
                    }
                }
            }
            CoalKind::In { group } => {
                let Some(p) = parse_common(packet) else {
                    return false;
                };
                let mut key = [0u8; MAX_KEY];
                build_key(packet, &p, &mut key);
                match group {
                    Some(g) if g.can_append(&p, &key) => {
                        g.append(packet, &p);
                        true
                    }
                    Some(_) => false,
                    None => {
                        *group = Some(GroupIn::new(packet, &p, key));
                        true
                    }
                }
            }
            CoalKind::Masked { group } => {
                // Cheap checks first; the masked key is materialized on the
                // stack only when a group is open and the cheap fields match.
                let Some(p) = parse_common(packet) else {
                    return false;
                };
                match group {
                    Some(g) => {
                        if !(p.version == g.version
                            && p.iph == g.iph
                            && p.iph + p.th_len == g.hdr_len
                            && p.proto == g.proto
                            && p.payload_len == g.gso_size
                            && (p.proto != 6 || p.seq == g.next_seq)
                            && g.segments < 64)
                        {
                            return false;
                        }
                        let mut key = [0u8; MAX_KEY];
                        build_key(packet, &p, &mut key);
                        if key[..g.hdr_len] != g.key[..g.hdr_len] {
                            return false;
                        }
                        g.append(packet, &p);
                        true
                    }
                    None => {
                        let mut key = [0u8; MAX_KEY];
                        build_key(packet, &p, &mut key);
                        *group = Some(GroupIn::new(packet, &p, key));
                        true
                    }
                }
            }
            CoalKind::Ring { groups, ready } => {
                let Some(p) = parse_common(packet) else {
                    return false;
                };
                let mut key = [0u8; MAX_KEY];
                build_key(packet, &p, &mut key);
                // Same-flow group that cannot take this packet (short final
                // segment, seq gap, full): finish it into the ready queue
                // first — overtaking it would reorder the flow's packets.
                if let Some(idx) = groups.iter().rposition(|g| g.same_flow(&p, &key)) {
                    if groups[idx].can_append(&p, &key) {
                        groups[idx].append(packet, &p);
                        return true;
                    }
                    let old = groups.remove(idx);
                    let buf = old.finish(&mut self.copied);
                    ready.push(buf);
                    groups.insert(idx, GroupIn::new(packet, &p, key));
                    return true;
                }
                if groups.len() < 4 {
                    groups.push(GroupIn::new(packet, &p, key));
                    true
                } else {
                    false
                }
            }
            CoalKind::HashWin { slots, ready } => {
                let Some(p) = parse_common(packet) else {
                    return false;
                };
                let mut key = [0u8; MAX_KEY];
                build_key(packet, &p, &mut key);
                let hdr_len = p.iph + p.th_len;
                let start = (flow_hash(&key[..hdr_len]) & 15) as usize;
                // Deletion-safe search: scan the whole table for the flow
                // (finishing groups leaves holes that break probe chains).
                for slot in slots.iter_mut() {
                    let hit = slot
                        .as_ref()
                        .map(|g| g.same_flow(&p, &key))
                        .unwrap_or(false);
                    if hit {
                        if slot.as_ref().unwrap().can_append(&p, &key) {
                            slot.as_mut().unwrap().append(packet, &p);
                        } else {
                            let old = slot.take().unwrap();
                            let buf = old.finish(&mut self.copied);
                            ready.push(buf);
                            *slot = Some(GroupIn::new(packet, &p, key));
                        }
                        return true;
                    }
                }
                for probe in 0..16 {
                    let idx = (start + probe) & 15;
                    if slots[idx].is_none() {
                        slots[idx] = Some(GroupIn::new(packet, &p, key));
                        return true;
                    }
                }
                false
            }
            CoalKind::StdHash { map, order } => {
                let Some(p) = parse_common(packet) else {
                    return false;
                };
                let mut key = [0u8; MAX_KEY];
                build_key(packet, &p, &mut key);
                let hdr_len = p.iph + p.th_len;
                let h = flow_hash(&key[..hdr_len]);
                if let Some(g) = map.get_mut(&h) {
                    if g.can_append(&p, &key) {
                        g.append(packet, &p);
                        return true;
                    }
                    return false;
                }
                if map.len() >= 8 {
                    return false;
                }
                map.insert(h, GroupIn::new(packet, &p, key));
                order.push(h);
                true
            }
            CoalKind::Vectored { group } => {
                let Some(p) = parse_common(packet) else {
                    return false;
                };
                let mut key = [0u8; MAX_KEY];
                build_key(packet, &p, &mut key);
                match group {
                    Some(g) if g.can_append(&p, &key) => {
                        g.append(packet, &p);
                        true
                    }
                    Some(_) => false,
                    None => {
                        *group = Some(GroupVec::new(packet, &p, key));
                        true
                    }
                }
            }
            CoalKind::PerPacket { ready } => {
                let mut buf = vec![0u8; 10];
                buf.extend_from_slice(packet);
                self.copied += packet.len() as u64;
                ready.push(buf);
                true
            }
            CoalKind::All { group } => {
                let Some(p) = parse_lax(packet) else {
                    return false;
                };
                let mut key = [0u8; MAX_KEY];
                build_key(packet, &p, &mut key);
                match group {
                    Some(g) if g.can_append(&p, &key) => {
                        g.append(packet, &p);
                        true
                    }
                    Some(_) => false,
                    None => {
                        *group = Some(GroupIn::new(packet, &p, key));
                        true
                    }
                }
            }
            CoalKind::Prod { batch } => {
                if batch.push(packet) {
                    self.copied += packet.len() as u64;
                    true
                } else {
                    false
                }
            }
        }
    }

    fn drain(&mut self, sink: &mut Vec<Vec<u8>>) {
        match &mut self.kind {
            CoalKind::Kv { group } => {
                if let Some(g) = group.take() {
                    let buf = g.finish(&mut self.copied);
                    sink.push(buf);
                }
            }
            CoalKind::In { group } | CoalKind::Masked { group } | CoalKind::All { group } => {
                if let Some(g) = group.take() {
                    let buf = g.finish(&mut self.copied);
                    sink.push(buf);
                }
            }
            CoalKind::Ring { groups, ready } => {
                sink.append(ready);
                let taken: Vec<GroupIn> = std::mem::take(groups);
                for g in taken {
                    let buf = g.finish(&mut self.copied);
                    sink.push(buf);
                }
            }
            CoalKind::HashWin { slots, ready } => {
                sink.append(ready);
                for slot in slots.iter_mut() {
                    if let Some(g) = slot.take() {
                        let buf = g.finish(&mut self.copied);
                        sink.push(buf);
                    }
                }
            }
            CoalKind::StdHash { map, order } => {
                let keys: Vec<u64> = order.clone();
                order.clear();
                for k in keys {
                    if let Some(g) = map.remove(&k) {
                        let buf = g.finish(&mut self.copied);
                        sink.push(buf);
                    }
                }
            }
            CoalKind::Vectored { group } => {
                if let Some(g) = group.take() {
                    let buf = g.finish(&mut self.copied);
                    sink.push(buf);
                }
            }
            CoalKind::PerPacket { ready } => {
                sink.append(ready);
            }
            CoalKind::Prod { batch } => {
                while let Some(buf) = batch.take() {
                    sink.push(buf);
                }
            }
        }
    }
}

fn push_or_fallback(coal: &mut Coalescer, packet: &[u8], sink: &mut Vec<Vec<u8>>) {
    loop {
        if coal.push(packet) {
            return;
        }
        if coal.is_open() {
            coal.drain(sink);
            continue;
        }
        // Non-coalescable: zero vnet header single packet (GsoDevice fallback).
        let mut buf = vec![0u8; 10];
        buf.extend_from_slice(packet);
        sink.push(buf);
        return;
    }
}

// ------------------------------------------------------------------ gate
fn pkt_hdr_len(pkt: &[u8]) -> Option<usize> {
    if pkt.len() < 20 {
        return None;
    }
    let (iph, proto) = match pkt[0] >> 4 {
        4 => (20usize, pkt[9]),
        6 => (40usize, pkt[6]),
        _ => return None,
    };
    let th = if proto == 6 {
        usize::from(*pkt.get(iph + 12)? >> 4) * 4
    } else {
        8
    };
    Some(iph + th)
}

fn flow_key(pkt: &[u8]) -> Vec<u8> {
    let (iph, proto) = match pkt[0] >> 4 {
        4 => (20usize, pkt[9]),
        6 => (40usize, pkt[6]),
        _ => return vec![0],
    };
    let mut k = vec![(pkt[0] >> 4), proto];
    if pkt[0] >> 4 == 4 {
        k.extend_from_slice(&pkt[12..20]);
    } else {
        k.extend_from_slice(&pkt[8..40]);
    }
    if (proto == 6 || proto == 17) && pkt.len() >= iph + 4 {
        k.extend_from_slice(&pkt[iph..iph + 4]);
    }
    k
}

fn payload_of(pkt: &[u8]) -> &[u8] {
    match pkt_hdr_len(pkt) {
        Some(h) if h <= pkt.len() => &pkt[h..],
        _ => &[],
    }
}

fn valid_checksums(pkt: &[u8]) -> bool {
    // Independent recompute: reference byte sum over pseudo-header built as
    // bytes, plus the packet with its checksum field zeroed.
    let version = pkt[0] >> 4;
    let (iph, proto) = match version {
        4 => {
            if csum_of(sum_byte, &pkt[..20], 0) != 0 {
                return false;
            }
            (20usize, pkt[9])
        }
        6 => (40usize, pkt[6]),
        _ => return false,
    };
    let field = if proto == 6 {
        iph + 16
    } else if proto == 17 {
        iph + 6
    } else {
        return true; // ICMP: transport checksum not applicable here
    };
    if proto == 17 && pkt[field] == 0 && pkt[field + 1] == 0 {
        return true; // UDP/IPv4 "no checksum"
    }
    let mut pseudo = Vec::new();
    if version == 4 {
        pseudo.extend_from_slice(&pkt[12..20]);
        pseudo.extend_from_slice(&[0, proto]);
        pseudo.extend_from_slice(&((pkt.len() - iph) as u16).to_be_bytes());
    } else {
        pseudo.extend_from_slice(&pkt[8..40]);
        pseudo.extend_from_slice(&[0, proto]);
        pseudo.extend_from_slice(&((pkt.len() - iph) as u32).to_be_bytes());
    }
    let init = sum_byte(&pseudo, 0);
    // Validation includes the checksum field itself: total must fold to 0xffff.
    let s = sum_byte(&pkt[iph..], init);
    fold32(s) == 0xffff
}

/// Reference expansion of one emitted buffer (uses the baseline splitter).
fn ref_expand(wire: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    let mut out = Vec::new();
    let mut ranges = Vec::new();
    let mut ctr = Counters::default();
    split_baseline(wire, &mut out, &mut ranges, &mut ctr)?;
    Ok(ranges
        .iter()
        .map(|&(s, l)| out[s..s + l].to_vec())
        .collect())
}

fn gate_split(split: SplitFn, reads: &[ReadCase]) -> Result<(), String> {
    let mut out: Vec<u8> = Vec::new();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut ctr = Counters::default();
    for (i, rc) in reads.iter().enumerate() {
        split(&rc.wire, &mut out, &mut ranges, &mut ctr).map_err(|_| format!("err read {i}"))?;
        if ranges.len() != rc.expected.len() {
            return Err(format!(
                "read {i}: {} segments, want {}",
                ranges.len(),
                rc.expected.len()
            ));
        }
        for (j, &(s, l)) in ranges.iter().enumerate() {
            let got = &out[s..s + l];
            let want = rc.expected[j].as_slice();
            if got != want {
                let at = got
                    .iter()
                    .zip(want.iter())
                    .position(|(a, b)| a != b)
                    .unwrap_or(usize::MAX);
                let (g, w) = if at == usize::MAX {
                    (0u8, 0u8)
                } else {
                    (got[at], want[at])
                };
                return Err(format!(
                    "read {i} seg {j}: bytes differ at offset {at} got=0x{g:02x} want=0x{w:02x} len {} vs {} got[52..60]={:02x?} want[52..60]={:02x?}",
                    got.len(),
                    want.len(),
                    &got[52..got.len().min(60)],
                    &want[52..want.len().min(60)]
                ));
            }
        }
    }
    // Invalid inputs must be rejected.
    let good = &reads[0].wire;
    let mut bad = good.clone();
    bad[1] = VIRTIO_NET_HDR_GSO_TCPV6; // type mismatch for a v4 read (or invalid layout)
    if split(&bad, &mut out, &mut ranges, &mut ctr).is_ok() && reads[0].is_gso {
        // Only assert when the mutated header is genuinely mismatched.
        let l0 = parse_layout(&reads[0].wire).unwrap();
        if l0.version == 4 {
            return Err("type-mismatch read accepted".into());
        }
    }
    let trunc = &good[..good.len().min(25)];
    if split(trunc, &mut out, &mut ranges, &mut ctr).is_ok() {
        return Err("truncated read accepted".into());
    }
    Ok(())
}

fn gate_coalesce(kind: &str, stream: &[StreamPkt]) -> Result<(), String> {
    let mut coal = Coalescer::empty(kind);
    let mut sink: Vec<Vec<u8>> = Vec::new();
    let mut emitted: Vec<Vec<u8>> = Vec::new();
    let mut since_flush = 0usize;
    for sp in stream {
        push_or_fallback(&mut coal, &sp.pkt, &mut sink);
        since_flush += 1;
        if since_flush == 16 {
            coal.drain(&mut sink);
            since_flush = 0;
        }
        emitted.append(&mut sink);
    }
    coal.drain(&mut sink);
    emitted.append(&mut sink);

    // Re-expand every emitted buffer with the reference splitter.
    let mut expanded: Vec<Vec<u8>> = Vec::new();
    for wire in &emitted {
        let segs = ref_expand(wire).map_err(|_| "emitted buffer does not re-split".to_string())?;
        // Record single-packet emissions for the never-merge check below.
        expanded.extend(segs);
    }
    if expanded.len() != stream.len() {
        return Err(format!(
            "expanded {} packets, want {}",
            expanded.len(),
            stream.len()
        ));
    }
    // Per-flow payload order + TCP sequence order must be preserved.
    let mut want: HashMap<Vec<u8>, Vec<Vec<u8>>> = HashMap::new();
    let mut want_seq: HashMap<Vec<u8>, Vec<u32>> = HashMap::new();
    for sp in stream {
        let k = flow_key(&sp.pkt);
        want.entry(k.clone())
            .or_default()
            .push(payload_of(&sp.pkt).to_vec());
        let proto = if sp.pkt[0] >> 4 == 4 {
            sp.pkt[9]
        } else {
            sp.pkt[6]
        };
        if proto == 6 {
            let iph = if sp.pkt[0] >> 4 == 4 { 20 } else { 40 };
            if sp.pkt.len() >= iph + 8 {
                want_seq.entry(k).or_default().push(u32::from_be_bytes([
                    sp.pkt[iph + 4],
                    sp.pkt[iph + 5],
                    sp.pkt[iph + 6],
                    sp.pkt[iph + 7],
                ]));
            }
        }
    }
    let mut got: HashMap<Vec<u8>, Vec<Vec<u8>>> = HashMap::new();
    let mut got_seq: HashMap<Vec<u8>, Vec<u32>> = HashMap::new();
    for pkt in &expanded {
        if !valid_checksums(pkt) {
            return Err("expanded packet checksum invalid (independent recompute)".into());
        }
        let k = flow_key(pkt);
        got.entry(k.clone())
            .or_default()
            .push(payload_of(pkt).to_vec());
        let proto = if pkt[0] >> 4 == 4 { pkt[9] } else { pkt[6] };
        if proto == 6 {
            let iph = if pkt[0] >> 4 == 4 { 20 } else { 40 };
            got_seq.entry(k).or_default().push(u32::from_be_bytes([
                pkt[iph + 4],
                pkt[iph + 5],
                pkt[iph + 6],
                pkt[iph + 7],
            ]));
        }
    }
    if want != got {
        return Err("per-flow payload order/content changed".into());
    }
    if want_seq != got_seq {
        return Err("per-flow TCP sequence order changed".into());
    }
    // Never-merge check: ICMP, SYN and fragmented originals must appear as
    // their own single-packet emissions, byte-identical.
    let singles: Vec<&[u8]> = emitted
        .iter()
        .filter_map(|w| {
            if w.len() >= 11 && w[1] == VIRTIO_NET_HDR_GSO_NONE {
                Some(&w[10..])
            } else if w.len() >= 11 {
                // 1-segment GSO emission also counts as "own emission" only
                // when its expanded packet matches; handled by equality of
                // the single expanded segment with the original.
                None
            } else {
                None
            }
        })
        .collect();
    for sp in stream {
        let is_icmp = sp.pkt[9] == 1;
        let is_syn = {
            let iph = 20usize;
            sp.pkt.len() > iph + 13 && sp.pkt[9] == 6 && sp.pkt[iph + 13] & 0x02 != 0
        };
        let is_frag =
            sp.pkt[0] >> 4 == 4 && u16::from_be_bytes([sp.pkt[6], sp.pkt[7]]) & 0x3fff != 0;
        if is_icmp || is_syn || is_frag {
            let found_none = singles.contains(&sp.pkt.as_slice());
            // A fragmented/SYN packet emitted as its own 1-seg GSO buffer
            // expands to itself; accept that only for SYN-free forms? SYN
            // must never be merged, so require a NONE emission for SYN/ICMP.
            // Fragments: parse must reject, hence NONE emission too.
            if !found_none {
                return Err(format!(
                    "never-merge packet (icmp={is_icmp} syn={is_syn} frag={is_frag}) was coalesced"
                ));
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ runners
struct RunStats {
    packets: u64,
    wall_ns: u128,
    cpu_ns: u128,
    allocs: u64,
    copied: u64,
    zeroed: u64,
    emitted_buffers: u64,
}

fn run_pipeline(split: SplitFn, coal_kind: &str, reads: &[ReadCase], target: u64) -> RunStats {
    let mut out: Vec<u8> = Vec::with_capacity(70_000);
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(64);
    let mut ctr = Counters::default();
    let mut coal = Coalescer::empty(coal_kind);
    let mut sink: Vec<Vec<u8>> = Vec::new();
    let mut packets: u64 = 0;
    let mut emitted: u64 = 0;
    let allocs0 = allocs_now();
    let wall = Instant::now();
    let cpu = CpuClock::start();
    'outer: while packets < target {
        for rc in reads {
            if packets >= target {
                break 'outer;
            }
            if split(&rc.wire, &mut out, &mut ranges, &mut ctr).is_err() {
                continue;
            }
            // Snapshot ranges (out is borrowed per segment below).
            let segs: Vec<(usize, usize)> = ranges.clone();
            for (s, l) in segs {
                push_or_fallback(&mut coal, &out[s..s + l], &mut sink);
                emitted += sink.len() as u64;
                sink.clear();
                packets += 1;
            }
            coal.drain(&mut sink);
            emitted += sink.len() as u64;
            sink.clear();
            black_box(out.len());
        }
    }
    let wall_ns = wall.elapsed().as_nanos();
    let cpu_ns = cpu.elapsed().as_nanos();
    RunStats {
        packets,
        wall_ns,
        cpu_ns,
        allocs: (allocs_now() - allocs0) as u64,
        copied: ctr.copied + coal.copied,
        zeroed: ctr.zeroed,
        emitted_buffers: emitted,
    }
}

fn run_coalesce_only(kind: &str, stream: &[StreamPkt], target: u64) -> RunStats {
    let mut coal = Coalescer::empty(kind);
    let mut sink: Vec<Vec<u8>> = Vec::new();
    let mut packets: u64 = 0;
    let mut emitted: u64 = 0;
    let mut since_flush = 0usize;
    let allocs0 = allocs_now();
    let wall = Instant::now();
    let cpu = CpuClock::start();
    'outer: while packets < target {
        for sp in stream {
            if packets >= target {
                break 'outer;
            }
            push_or_fallback(&mut coal, &sp.pkt, &mut sink);
            since_flush += 1;
            if since_flush == 32 {
                coal.drain(&mut sink);
                since_flush = 0;
            }
            emitted += sink.len() as u64;
            sink.clear();
            packets += 1;
        }
        coal.drain(&mut sink);
        emitted += sink.len() as u64;
        sink.clear();
    }
    RunStats {
        packets,
        wall_ns: wall.elapsed().as_nanos(),
        cpu_ns: cpu.elapsed().as_nanos(),
        allocs: (allocs_now() - allocs0) as u64,
        copied: coal.copied,
        zeroed: 0,
        emitted_buffers: emitted,
    }
}

fn run_split_only(split: SplitFn, reads: &[ReadCase], target: u64) -> RunStats {
    let mut out: Vec<u8> = Vec::with_capacity(70_000);
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(64);
    let mut ctr = Counters::default();
    let mut packets: u64 = 0;
    let allocs0 = allocs_now();
    let wall = Instant::now();
    let cpu = CpuClock::start();
    'outer: while packets < target {
        for rc in reads {
            if packets >= target {
                break 'outer;
            }
            if split(&rc.wire, &mut out, &mut ranges, &mut ctr).is_err() {
                continue;
            }
            packets += ranges.len() as u64;
            black_box(out.len());
        }
    }
    RunStats {
        packets,
        wall_ns: wall.elapsed().as_nanos(),
        cpu_ns: cpu.elapsed().as_nanos(),
        allocs: (allocs_now() - allocs0) as u64,
        copied: ctr.copied,
        zeroed: ctr.zeroed,
        emitted_buffers: 0,
    }
}

fn run_zc_only(reads: &[ReadCase], target: u64) -> RunStats {
    let mut segs: Vec<ZcSeg> = Vec::with_capacity(64);
    let mut ctr = Counters::default();
    let mut packets: u64 = 0;
    let allocs0 = allocs_now();
    let wall = Instant::now();
    let cpu = CpuClock::start();
    'outer: while packets < target {
        for rc in reads {
            if packets >= target {
                break 'outer;
            }
            if !rc.is_gso {
                continue;
            }
            if split_zc(&rc.wire, &mut segs, &mut ctr).is_err() {
                continue;
            }
            packets += segs.len() as u64;
            black_box(segs.len());
        }
    }
    RunStats {
        packets,
        wall_ns: wall.elapsed().as_nanos(),
        cpu_ns: cpu.elapsed().as_nanos(),
        allocs: (allocs_now() - allocs0) as u64,
        copied: ctr.copied,
        zeroed: ctr.zeroed,
        emitted_buffers: 0,
    }
}

// ------------------------------------------------------------------ variants
struct Variant {
    id: &'static str,
    name: &'static str,
    split: SplitFn,
    coal: &'static str,
}

fn variants() -> Vec<Variant> {
    vec![
        Variant {
            id: "V01",
            name: "baseline resize-zero + byte csum + keyvec single",
            split: split_baseline,
            coal: "A",
        },
        Variant {
            id: "V02",
            name: "extend copy + byte csum + keyvec",
            split: split_extend_byte,
            coal: "A",
        },
        Variant {
            id: "V03",
            name: "extend copy + u32-word csum + keyvec",
            split: split_extend_u32,
            coal: "A",
        },
        Variant {
            id: "V04",
            name: "extend + u64 csum + hoisted pseudo + inline key",
            split: split_extend_u64,
            coal: "B",
        },
        Variant {
            id: "V05",
            name: "extend + src-slice csum (incremental ip/th) + inline key",
            split: split_src_u64,
            coal: "B",
        },
        Variant {
            id: "V06",
            name: "spare-capacity ptr cursor + u64x4 csum + inline key",
            split: split_spare_u64x4,
            coal: "B",
        },
        Variant {
            id: "V07",
            name: "stack segment buffer + u32 csum + inline key",
            split: split_stack_u32,
            coal: "B",
        },
        Variant {
            id: "V08",
            name: "in-place payload shift (copy_within) + u64 + inline key",
            split: split_inplace_u64,
            coal: "B",
        },
        Variant {
            id: "V09",
            name: "fresh Vec per segment + u64 + keyvec (anti)",
            split: split_perpkt_u64,
            coal: "A",
        },
        Variant {
            id: "V10",
            name: "per-protocol specialized loops + u64 + inline key",
            split: split_spec_u64,
            coal: "B",
        },
        Variant {
            id: "V11",
            name: "single-segment fast path + extend u64 + inline key",
            split: split_fast1_u64,
            coal: "B",
        },
        Variant {
            id: "V12",
            name: "src csum + unchecked header reads + inline key",
            split: split_unchecked_u64,
            coal: "B",
        },
        Variant {
            id: "V13",
            name: "two-pass ranges + one resize + u64 + inline key",
            split: split_twopass_u64,
            coal: "B",
        },
        Variant {
            id: "V14",
            name: "extend u64 + masked-compare coalesce (no key on reject)",
            split: split_extend_u64,
            coal: "C",
        },
        Variant {
            id: "V15",
            name: "extend u64 + ring window-4 coalesce",
            split: split_extend_u64,
            coal: "D",
        },
        Variant {
            id: "V16",
            name: "extend u64 + hash window-8 coalesce",
            split: split_extend_u64,
            coal: "E",
        },
        Variant {
            id: "V17",
            name: "extend u64 + std HashMap window-8 coalesce (anti)",
            split: split_extend_u64,
            coal: "F",
        },
        Variant {
            id: "V18",
            name: "extend u64 + vectored store / gather coalesce",
            split: split_extend_u64,
            coal: "G",
        },
        Variant {
            id: "V19",
            name: "extend u64 + per-packet coalesce (anti)",
            split: split_extend_u64,
            coal: "H",
        },
        Variant {
            id: "V20",
            name: "DQ: partial checksum left in place",
            split: split_partial_dq,
            coal: "A",
        },
        Variant {
            id: "V21",
            name: "DQ: ID/seq/length left as-is past segment 0",
            split: split_leave_dq,
            coal: "A",
        },
        Variant {
            id: "V22",
            name: "DQ: coalesce everything (ICMP/SYN/frag merged)",
            split: split_extend_u64,
            coal: "I",
        },
        Variant {
            id: "V23",
            name: "src csum + masked-compare coalesce",
            split: split_src_u64,
            coal: "C",
        },
        Variant {
            id: "V24",
            name: "src csum + ring window-4",
            split: split_src_u64,
            coal: "D",
        },
        Variant {
            id: "V25",
            name: "src csum + hash window-8",
            split: split_src_u64,
            coal: "E",
        },
        Variant {
            id: "V26",
            name: "spare ptr u64x4 + masked-compare",
            split: split_spare_u64x4,
            coal: "C",
        },
        Variant {
            id: "V27",
            name: "spare ptr u64x4 + hash window-8",
            split: split_spare_u64x4,
            coal: "E",
        },
        Variant {
            id: "V28",
            name: "specialized loops + masked-compare",
            split: split_spec_u64,
            coal: "C",
        },
        Variant {
            id: "V29",
            name: "specialized loops + hash window-8",
            split: split_spec_u64,
            coal: "E",
        },
        Variant {
            id: "V30",
            name: "single-seg fast path + masked-compare",
            split: split_fast1_u64,
            coal: "C",
        },
        Variant {
            id: "V31",
            name: "extend u32 csum + inline key",
            split: split_extend_u32,
            coal: "B",
        },
        Variant {
            id: "V32",
            name: "extend byte csum + inline key",
            split: split_extend_byte,
            coal: "B",
        },
        Variant {
            id: "V33",
            name: "stack buffer u32 + hash window-8",
            split: split_stack_u32,
            coal: "E",
        },
        Variant {
            id: "V34",
            name: "baseline split + inline key (isolate coalesce)",
            split: split_baseline,
            coal: "B",
        },
        Variant {
            id: "V35",
            name: "src csum + vectored gather",
            split: split_src_u64,
            coal: "G",
        },
        Variant {
            id: "V36",
            name: "src csum + per-packet coalesce",
            split: split_src_u64,
            coal: "H",
        },
        Variant {
            id: "V37",
            name: "two-pass + masked-compare",
            split: split_twopass_u64,
            coal: "C",
        },
        Variant {
            id: "V38",
            name: "in-place shift + hash window-8",
            split: split_inplace_u64,
            coal: "E",
        },
        Variant {
            id: "V39",
            name: "unchecked src csum + hash window-8",
            split: split_unchecked_u64,
            coal: "E",
        },
        Variant {
            id: "V40",
            name: "production gso::split_read + TxBatch",
            split: split_prod,
            coal: "P",
        },
    ]
}

fn self_check_sums() {
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for len in 0..1700usize {
        let data: Vec<u8> = (0..len).map(|_| (next() >> 32) as u8).collect();
        for init in [0u32, 0xabcd, 0x1234_5678, u32::MAX, 0xffff_ffff] {
            // Exact reference in u64 (sum_byte's u32 accumulator would wrap
            // mod 2^32 for huge inits, which production never feeds it).
            let mut exact = u64::from(init);
            let (pairs, rem) = data.as_chunks::<2>();
            for c in pairs {
                exact += u64::from(u16::from_be_bytes(*c));
            }
            if let [l] = rem {
                exact += u64::from(*l) << 8;
            }
            let want = fold64to32(exact);
            // Congruence mod 65535 is what fold() consumers need; sums may differ
            // by folding, so compare folded checksums.
            assert_eq!(
                fold32(sum_u32(&data, init)),
                fold32(want),
                "u32 len {len} init {init:#x}"
            );
            assert_eq!(
                fold32(sum_u64(&data, init)),
                fold32(want),
                "u64 len {len} init {init:#x}"
            );
            assert_eq!(
                fold32(sum_u64x4(&data, init)),
                fold32(want),
                "u64x4 len {len} init {init:#x}"
            );
        }
    }
    println!("self-check: sum_u32/sum_u64/sum_u64x4 == byte reference (folded, len 0..1700)");
}

fn main() {
    let target: u64 = std::env::var("GSO_BENCH_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_000_000);
    let gate_only = std::env::var("GSO_BENCH_GATE_ONLY").is_ok();
    self_check_sums();
    let reads = build_reads();
    let gate_stream = build_stream(3, 600, true);
    let vs = variants();
    println!("# T180 GSO tournament, target={target} packets/variant");
    println!(
        "corpus reads={} gate-stream={}",
        reads.len(),
        gate_stream.len()
    );

    // ---- correctness gate
    type GateRow = (String, Result<(), String>, Result<(), String>);
    let mut gate: Vec<GateRow> = Vec::new();
    for v in &vs {
        let sg = gate_split(v.split, &reads);
        let cg = gate_coalesce(v.coal, &gate_stream);
        let ok = sg.is_ok() && cg.is_ok();
        println!(
            "GATE\t{}\t{}\tsplit={:?}\tcoal={:?}",
            v.id,
            if ok { "PASS" } else { "FAIL" },
            sg.as_ref().err(),
            cg.as_ref().err()
        );
        gate.push((v.id.to_string(), sg, cg));
    }
    if gate_only {
        return;
    }

    // ---- pipeline contest
    struct Row {
        id: String,
        name: String,
        valid: bool,
        stats: RunStats,
    }
    let mut rows: Vec<Row> = Vec::new();
    for v in &vs {
        let _ = run_pipeline(v.split, v.coal, &reads, 8192); // warmup
        let st = run_pipeline(v.split, v.coal, &reads, target);
        let valid = gate
            .iter()
            .find(|(id, _, _)| id == v.id)
            .map(|(_, s, c)| s.is_ok() && c.is_ok())
            .unwrap_or(false);
        println!(
            "TSV\tpipeline\t{}\t{:.2}\t{:.2}\t{:.3}\t{:.1}\t{:.1}\t{}\t{}",
            v.id,
            st.wall_ns as f64 / st.packets as f64,
            st.cpu_ns as f64 / st.packets as f64,
            st.allocs as f64 / st.packets as f64,
            st.copied as f64 / st.packets as f64,
            st.zeroed as f64 / st.packets as f64,
            st.emitted_buffers,
            if valid { "PASS" } else { "DQ" }
        );
        rows.push(Row {
            id: v.id.to_string(),
            name: v.name.to_string(),
            valid,
            stats: st,
        });
    }
    let mut ranked: Vec<&Row> = rows.iter().filter(|r| r.valid).collect();
    ranked.sort_by_key(|r| r.stats.wall_ns * 1_000_000 / u128::from(r.stats.packets.max(1)));
    let base = rows
        .iter()
        .find(|r| r.id == "V40")
        .map(|r| r.stats.wall_ns as f64 / r.stats.packets as f64)
        .unwrap_or(1.0);
    println!("\n## Pipeline top (valid only), baseline V40 production = {base:.1} ns/pkt");
    println!(
        "| rank | id | ns/pkt | vs V40 | cpu ns/pkt | allocs/pkt | copied B/pkt | zeroed B/pkt | buffers/1M | variant |"
    );
    println!("|---:|---|---:|---:|---:|---:|---:|---:|---:|---|");
    for (i, r) in ranked.iter().take(12).enumerate() {
        let s = &r.stats;
        println!(
            "| {} | {} | {:.1} | {:+.1}% | {:.1} | {:.3} | {:.0} | {:.0} | {} | {} |",
            i + 1,
            r.id,
            s.wall_ns as f64 / s.packets as f64,
            100.0 * (s.wall_ns as f64 / s.packets as f64 - base) / base,
            s.cpu_ns as f64 / s.packets as f64,
            s.allocs as f64 / s.packets as f64,
            s.copied as f64 / s.packets as f64,
            s.zeroed as f64 / s.packets as f64,
            s.emitted_buffers,
            r.name
        );
    }
    println!("\n## Pipeline anti-examples / DQ");
    for r in rows.iter().filter(|r| !r.valid).chain(
        ranked
            .iter()
            .skip(12)
            .take(0)
            .copied()
            .collect::<Vec<_>>()
            .iter()
            .copied(),
    ) {
        let s = &r.stats;
        println!(
            "| {} | {:.1} | {:+.1}% | {:.3} | {} | DQ |",
            r.id,
            s.wall_ns as f64 / s.packets as f64,
            100.0 * (s.wall_ns as f64 / s.packets as f64 - base) / base,
            s.allocs as f64 / s.packets as f64,
            r.name,
        );
    }
    for r in ranked.iter().skip(12) {
        let s = &r.stats;
        println!(
            "| {} | {:.1} | {:+.1}% | {:.3} | {} | valid, below top-12 |",
            r.id,
            s.wall_ns as f64 / s.packets as f64,
            100.0 * (s.wall_ns as f64 / s.packets as f64 - base) / base,
            s.allocs as f64 / s.packets as f64,
            r.name,
        );
    }

    // ---- coalesce-only contest
    println!("\n## Coalesce-only (1M pushes), ns/pkt by flow count");
    println!(
        "| coal | structure | flows=1 | flows=10 | flows=100 | copied B/pkt (f=1) | allocs/pkt (f=1) | buffers/1M (f=10) | gate |"
    );
    println!("|---|---|---:|---:|---:|---:|---:|---:|---|");
    let coal_kinds: [(&str, &str); 8] = [
        ("A", "key-vec single (baseline)"),
        ("B", "inline fixed key single"),
        ("C", "masked compare single"),
        ("D", "ring window-4"),
        ("E", "hash window-8 (custom table)"),
        ("F", "std HashMap window-8"),
        ("G", "vectored store + gather"),
        ("H", "per-packet (no coalescing)"),
    ];
    for (kind, name) in coal_kinds {
        let mut per_flow = Vec::new();
        let mut first_stats: Option<RunStats> = None;
        let mut emitted10: u64 = 0;
        for flows in [1usize, 10, 100] {
            let stream = build_stream(flows, 8192, false);
            let _ = run_coalesce_only(kind, &stream, 8192);
            let st = run_coalesce_only(kind, &stream, target);
            if flows == 1 {
                first_stats = Some(RunStats {
                    packets: st.packets,
                    wall_ns: st.wall_ns,
                    cpu_ns: st.cpu_ns,
                    allocs: st.allocs,
                    copied: st.copied,
                    zeroed: 0,
                    emitted_buffers: st.emitted_buffers,
                });
            }
            if flows == 10 {
                emitted10 = st.emitted_buffers;
            }
            per_flow.push(st.wall_ns as f64 / st.packets as f64);
            println!(
                "TSV\tcoalesce\t{kind}\tflows={flows}\t{:.2}\t{:.2}\t{:.3}\t{:.1}\t{}",
                st.wall_ns as f64 / st.packets as f64,
                st.cpu_ns as f64 / st.packets as f64,
                st.allocs as f64 / st.packets as f64,
                st.copied as f64 / st.packets as f64,
                st.emitted_buffers
            );
        }
        let fs = first_stats.unwrap();
        let g = gate_coalesce(kind, &gate_stream);
        println!(
            "| {kind} | {name} | {:.1} | {:.1} | {:.1} | {:.0} | {:.3} | {emitted10} | {} |",
            per_flow[0],
            per_flow[1],
            per_flow[2],
            fs.copied as f64 / fs.packets as f64,
            fs.allocs as f64 / fs.packets as f64,
            if g.is_ok() { "PASS" } else { "FAIL" }
        );
    }

    // ---- split-only extras
    println!("\n## Split-only (1M segments): baseline vs finalists vs zero-copy");
    for (name, f) in [
        ("S1 baseline", split_baseline as SplitFn),
        ("S2 extend+byte", split_extend_byte),
        ("S4 extend+u64 hoist", split_extend_u64),
        ("S5 src-csum", split_src_u64),
        ("S6 spare u64x4", split_spare_u64x4),
        ("S10 specialized", split_spec_u64),
        ("prod V40", split_prod),
    ] {
        let _ = run_split_only(f, &reads, 8192);
        let st = run_split_only(f, &reads, target);
        println!(
            "| {name} | {:.1} | {:.1} | {:.3} | {:.0} | {:.0} |",
            st.wall_ns as f64 / st.packets as f64,
            st.cpu_ns as f64 / st.packets as f64,
            st.allocs as f64 / st.packets as f64,
            st.copied as f64 / st.packets as f64,
            st.zeroed as f64 / st.packets as f64
        );
        println!(
            "TSV\tsplit-only\t{name}\t{:.2}\t{:.2}\t{:.3}\t{:.1}\t{:.1}",
            st.wall_ns as f64 / st.packets as f64,
            st.cpu_ns as f64 / st.packets as f64,
            st.allocs as f64 / st.packets as f64,
            st.copied as f64 / st.packets as f64,
            st.zeroed as f64 / st.packets as f64
        );
    }
    let _ = run_zc_only(&reads, 8192);
    let st = run_zc_only(&reads, target);
    println!(
        "| ZC zero-copy slices (upper bound, GSO reads only) | {:.1} | {:.1} | {:.3} | {:.0} | {:.0} |",
        st.wall_ns as f64 / st.packets as f64,
        st.cpu_ns as f64 / st.packets as f64,
        st.allocs as f64 / st.packets as f64,
        st.copied as f64 / st.packets as f64,
        st.zeroed as f64 / st.packets as f64
    );
    println!(
        "TSV\tsplit-only\tZC-zero-copy\t{:.2}\t{:.2}\t{:.3}\t{:.1}\t{:.1}",
        st.wall_ns as f64 / st.packets as f64,
        st.cpu_ns as f64 / st.packets as f64,
        st.allocs as f64 / st.packets as f64,
        st.copied as f64 / st.packets as f64,
        st.zeroed as f64 / st.packets as f64
    );
}
