//! Micro-benchmarks for the GSO checksum paths (T223).
//!
//! - `checksum`: `complete_checksum` over one packet's transport header +
//!   payload (the non-GSO `CHECKSUM_PARTIAL` completion cost).
//! - `split`: `split_read` over a GSO super-packet (header rewrite +
//!   per-segment TCP/IPv4 checksums), reported per segment.
//!
//! Each size runs 1M packets; packets rotate through a pool so the input is
//! not pinned in L1. Prints wall ns/packet and CPU s per run (best of 3).
//!
//! Run: `cargo run --release -p svwin-transport --example gso_bench`

use std::hint::black_box;
use std::time::Instant;

use svwin_transport::gso::{
    TUN_F_CSUM, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VirtioNetHdr,
    complete_checksum, split_read,
};

const PACKETS: usize = 1_000_000;
const POOL: usize = 256;
const SEGMENTS_PER_SUPER: usize = 8;

fn cpu_seconds() -> f64 {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } != 0 {
        return f64::NAN;
    }
    usage.ru_utime.tv_sec as f64
        + usage.ru_utime.tv_usec as f64 * 1e-6
        + usage.ru_stime.tv_sec as f64
        + usage.ru_stime.tv_usec as f64 * 1e-6
}

/// A UDPv4 packet of `total` bytes (20 IP + 8 UDP + payload), checksum field
/// zeroed, payload filled from a simple xorshift stream.
fn make_packet(total: usize, seed: u64) -> Vec<u8> {
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 0, 0, 1]);
    p[16..20].copy_from_slice(&[10, 0, 0, 2]);
    p[20..22].copy_from_slice(&5000u16.to_be_bytes());
    p[22..24].copy_from_slice(&53u16.to_be_bytes());
    p[24..26].copy_from_slice(&((total - 20) as u16).to_be_bytes());
    let mut state = seed | 1;
    for b in &mut p[28..] {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = (state >> 32) as u8;
    }
    p
}

fn bench_checksum(total: usize) {
    let mut pool: Vec<Vec<u8>> = (0..POOL)
        .map(|i| make_packet(total, 0x1234_5678_9abc_def0 ^ i as u64))
        .collect();
    // Warmup.
    for (i, pkt) in pool.iter_mut().enumerate() {
        let _ = complete_checksum(pkt, 20, 6);
        pkt[26] = 0;
        pkt[27] = 0;
        black_box(i);
    }
    let mut best_ns = f64::INFINITY;
    let mut best_cpu = 0.0;
    for _run in 0..3 {
        let cpu0 = cpu_seconds();
        let t0 = Instant::now();
        let mut sink = 0u64;
        for i in 0..PACKETS {
            let pkt = &mut pool[i % POOL];
            complete_checksum(pkt, 20, 6).expect("complete");
            sink += u64::from(pkt[26]);
            pkt[26] = 0;
            pkt[27] = 0;
        }
        let elapsed = t0.elapsed().as_secs_f64();
        best_ns = best_ns.min(elapsed * 1e9 / PACKETS as f64);
        best_cpu = cpu_seconds() - cpu0;
        black_box(sink);
    }
    let _ = TUN_F_CSUM;
    println!("checksum total={total:>4}  {best_ns:8.1} ns/packet  cpu_s_run={best_cpu:.3}");
}

/// GSO super-packet: one TCPv4 header (`hdr_len` 40) + `SEGMENTS_PER_SUPER`
/// payloads of `total - 40` bytes each, payload checksums zeroed.
fn make_super(total: usize, seed: u64) -> Vec<u8> {
    let seg_payload = total - 40;
    let mut pkt = make_packet(40 + seg_payload, seed);
    // Turn it into a TCP header (ports/seq/window), checksum left at 0.
    pkt[9] = 6;
    pkt[22..24].copy_from_slice(&80u16.to_be_bytes());
    pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
    pkt[32] = 5 << 4;
    pkt[33] = 0x10;
    pkt[34..36].copy_from_slice(&8192u16.to_be_bytes());
    pkt[36] = 0;
    pkt[37] = 0;
    let mut wire = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
        hdr_len: 40,
        gso_size: seg_payload as u16,
        csum_start: 20,
        csum_offset: 16,
    }
    .encode()
    .to_vec();
    wire.extend_from_slice(&pkt);
    for s in 1..SEGMENTS_PER_SUPER {
        wire.extend_from_slice(&make_packet(40 + seg_payload, seed + s as u64)[40..]);
    }
    wire
}

fn bench_split(total: usize) {
    let pool: Vec<Vec<u8>> = (0..64)
        .map(|i| make_super(total, 0x5a5a_1111_2222_3333 ^ i as u64))
        .collect();
    let mut out = Vec::with_capacity(64 * 1024);
    let mut ranges = Vec::with_capacity(64);
    for wire in &pool {
        split_read(wire, 1500, &mut out, &mut ranges).expect("split");
    }
    let supers = PACKETS / SEGMENTS_PER_SUPER;
    let mut best_ns = f64::INFINITY;
    let mut best_cpu = 0.0;
    for _run in 0..3 {
        let cpu0 = cpu_seconds();
        let t0 = Instant::now();
        let mut sink = 0usize;
        for i in 0..supers {
            split_read(&pool[i % pool.len()], 1500, &mut out, &mut ranges).expect("split");
            sink += ranges.len() + out.len();
        }
        let elapsed = t0.elapsed().as_secs_f64();
        best_ns = best_ns.min(elapsed * 1e9 / PACKETS as f64);
        best_cpu = cpu_seconds() - cpu0;
        black_box(sink);
    }
    println!("split    total={total:>4}  {best_ns:8.1} ns/segment cpu_s_run={best_cpu:.3}");
}

fn main() {
    #[cfg(target_arch = "x86_64")]
    println!(
        "avx2={} avx512f={}",
        std::is_x86_feature_detected!("avx2"),
        std::is_x86_feature_detected!("avx512f")
    );
    #[cfg(target_arch = "aarch64")]
    println!("neon={}", std::arch::is_aarch64_feature_detected!("neon"));
    for total in [64usize, 512, 1500] {
        bench_checksum(total);
        bench_split(total);
    }
}
