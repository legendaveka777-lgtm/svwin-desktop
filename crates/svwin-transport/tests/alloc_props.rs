//! Allocation budget of the transport hot paths, counted with a global
//! allocator wrapper (the `dhat` role, without a dependency).
//!
//! One test on purpose: the counter is process-wide and `cargo test` runs
//! tests in parallel, so a second test in this binary would pollute the
//! measurements. Every path is warmed up first; then a fixed number of
//! operations is measured and the average heap allocations per operation is
//! compared with a threshold. A 1-2 % CPU regression is not visible here, but
//! a returned `to_vec`/`vec!` on a per-packet path (the usual regression) is
//! caught immediately and deterministically.
//!
//! Run with `cargo test -p svwin-transport --test alloc_props -- --nocapture`
//! to see the measured numbers.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use svwin_transport::buffer::PacketPool;
use svwin_transport::fragment::FragmentBuffer;
use svwin_transport::gso::VirtioNetHdr;
use svwin_transport::memory::ledger;
use svwin_transport::pacing::TokenBucket;
use svwin_transport::shard::{FlowKey, flow_hash, packet_flow, shard_of};
use svwin_transport::timers::{idle_tick_delay, plan_wakeup_ms};

struct Counting;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn allocations() -> usize {
    ALLOCS.load(Ordering::Relaxed)
}

/// Allocations per operation: 50 warm-up calls, then `iterations` measured.
fn per_op(mut op: impl FnMut(), iterations: usize) -> f64 {
    for _ in 0..50 {
        op();
    }
    let before = allocations();
    for _ in 0..iterations {
        op();
    }
    (allocations() - before) as f64 / iterations as f64
}

fn ipv4_udp_packet(payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 28 + payload.len()];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&((28 + payload.len()) as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    packet[20..22].copy_from_slice(&1234u16.to_be_bytes());
    packet[22..24].copy_from_slice(&53u16.to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    packet[28..].copy_from_slice(payload);
    packet
}

fn ipv4_fragment(id: u16, offset: usize, more: bool, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 20 + payload.len()];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    let mut flags_offset = (offset / 8) as u16;
    if more {
        flags_offset |= 0x2000;
    }
    packet[6..8].copy_from_slice(&flags_offset.to_be_bytes());
    packet[20..].copy_from_slice(payload);
    packet
}

#[test]
fn hot_paths_do_not_allocate_per_operation() {
    let now = Instant::now();

    // Timers: pure arithmetic over a caller-owned slice.
    let timers = [(5_000u64, 1_000u64), (5_500, 100)];
    let timer_allocs = per_op(
        || {
            black_box(plan_wakeup_ms(black_box(0), Some(5_800), &timers));
        },
        10_000,
    );

    // Idle tick: min/cap/floor over a slice.
    let deadlines = [Duration::from_secs(15), Duration::from_millis(250)];
    let idle_allocs = per_op(
        || {
            black_box(idle_tick_delay(black_box(&deadlines)));
        },
        10_000,
    );

    // Sharding: hash and multiply-shift, no table.
    let flow = FlowKey {
        src: "10.0.0.1".parse().expect("ip"),
        dst: "93.184.216.34".parse().expect("ip"),
        src_port: 40_000,
        dst_port: 443,
        proto: 6,
        fragment_id: None,
    };
    let shard_allocs = per_op(
        || {
            black_box(shard_of(flow_hash(black_box(&flow), 7), 16));
        },
        10_000,
    );

    // Packet flow parsing: a whole UDP packet and its fragments.
    let whole = ipv4_udp_packet(b"payload");
    let fragment = ipv4_fragment(1, 0, true, &[0u8; 64]);
    let flow_allocs = per_op(
        || {
            black_box(packet_flow(black_box(&whole)));
            black_box(packet_flow(black_box(&fragment)));
        },
        10_000,
    );

    // Virtio-net header codec.
    let header = VirtioNetHdr {
        flags: 1,
        gso_type: 1,
        hdr_len: 40,
        gso_size: 128,
        csum_start: 20,
        csum_offset: 16,
    };
    let encoded = header.encode();
    let vnet_allocs = per_op(
        || {
            let _ = black_box(VirtioNetHdr::parse(black_box(&encoded)));
        },
        10_000,
    );

    // Packet pool: warmed acquire/drop cycles reuse the same buffers.
    let pool = PacketPool::new(4, 1500, 64);
    let pool_allocs = per_op(
        || {
            let buffer = pool.acquire(black_box(128)).expect("pooled");
            black_box(buffer.payload().len());
            drop(buffer);
        },
        2_000,
    );

    // Token bucket: refill and consume are arithmetic only.
    let mut bucket = TokenBucket::new(1_000_000, 1500, now);
    let mut clock = now;
    let bucket_allocs = per_op(
        || {
            black_box(bucket.try_consume(black_box(64), clock));
            clock += Duration::from_micros(10);
        },
        10_000,
    );

    // Fragment buffer: a non-fragment packet is the common stack path and
    // must not allocate.
    let plain = ipv4_udp_packet(b"not fragmented");
    let mut buffer = FragmentBuffer::default();
    let pass_allocs = per_op(
        || {
            black_box(buffer.push(black_box(&plain), now));
        },
        10_000,
    );

    // A full 4 KiB datagram reassembly is allowed a small constant.
    let payload: Vec<u8> = (0..4_000u32).map(|index| index as u8).collect();
    let pieces: Vec<Vec<u8>> = {
        let mut pieces = Vec::new();
        let mut offset = 0;
        while offset < payload.len() {
            let len = (payload.len() - offset).min(1_000);
            let more = offset + len < payload.len();
            pieces.push(ipv4_fragment(
                9,
                offset,
                more,
                &payload[offset..offset + len],
            ));
            offset += len;
        }
        pieces
    };
    let reassembly_allocs = per_op(
        || {
            let mut buffer = FragmentBuffer::default();
            for piece in &pieces {
                black_box(buffer.push(piece, now));
            }
        },
        50,
    );

    // Memory ledger: a permit is a struct, the counter update is atomic.
    let owner = ledger().must_owner("geo");
    let before = owner.current();
    let ledger_allocs = per_op(
        || {
            let permit = owner.charge(black_box(1_024));
            assert_eq!(permit.bytes(), 1_024);
            drop(permit);
        },
        10_000,
    );
    assert_eq!(owner.current(), before, "the ledger did not return to base");

    eprintln!(
        "allocs/op: timers={timer_allocs:.4} idle_tick={idle_allocs:.4} \
         shard={shard_allocs:.4} packet_flow={flow_allocs:.4} \
         vnet_header={vnet_allocs:.4} packet_pool={pool_allocs:.4} \
         token_bucket={bucket_allocs:.4} fragment_pass={pass_allocs:.4} \
         fragment_reassembly={reassembly_allocs:.2} ledger={ledger_allocs:.4}"
    );

    for (name, value) in [
        ("timers", timer_allocs),
        ("idle_tick", idle_allocs),
        ("shard", shard_allocs),
        ("packet_flow", flow_allocs),
        ("vnet_header", vnet_allocs),
        ("packet_pool", pool_allocs),
        ("token_bucket", bucket_allocs),
        ("fragment_pass", pass_allocs),
        ("ledger", ledger_allocs),
    ] {
        assert!(
            value < 0.01,
            "{name} allocates {value:.4} per op on a hot path"
        );
    }
    assert!(
        reassembly_allocs <= 10.0,
        "a 4 KiB datagram reassembly allocates {reassembly_allocs:.2} times"
    );
}
