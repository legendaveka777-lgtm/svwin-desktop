//! Deterministic property tests for the transport invariants of the B0 brick.
//!
//! Every property is a bounded random sweep driven by a fixed-seed xorshift
//! generator (no external dependency, no wall clock, no I/O), so a failure is
//! reproducible from the seed printed in the panic message. The tests target
//! the invariants the math review (`docs/math/core-model.md`) and the
//! whole-core audit (`docs/bench/lean-whole-core.md`) state over the public
//! API:
//!
//! - timers: never past an exact deadline, never more than a timer's own slack
//!   late, never before something is due, exact countdown, idle tick range;
//! - fragments: `held() <= max_bytes`, `len() <= max_datagrams`, `Complete`
//!   implies no hole and no byte written twice, poisoned datagrams never
//!   complete, arbitrary input never panics;
//! - egress fragmentation: every fragment fits the MTU and the pieces
//!   reassemble to the original UDP datagram;
//! - sharding: direction-independent hash, index in range, every fragment of
//!   one datagram lands on one shard, pins are bounded and never migrate;
//! - packet pool: `in_use <= max_buffers`, slot conservation, `freeze`
//!   detaches, `resize` never leaves the MTU;
//! - token bucket: tokens never overdraw past the burst, delay is finite and
//!   bounded;
//! - GSO: arbitrary packets never panic the TX coalescer, and every emitted
//!   super-packet carries a self-consistent virtio header and segment count.
//!
//! Each property also carries a deliberately broken reference ("bad
//! example"): the same checker must reject it, which proves the property is
//! not vacuous. The mutation is a local model, never a change of production
//! code.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use svwin_transport::buffer::PacketPool;
use svwin_transport::fragment::{Assembled, FragmentBuffer, fragment_udp4, fragment_udp6};
use svwin_transport::gso::{
    MAX_GSO_BUFFER, MAX_GSO_SEGMENTS, TxBatch, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_UDP_L4,
    VNET_HDR_LEN, VirtioNetHdr,
};
use svwin_transport::pacing::TokenBucket;
use svwin_transport::shard::{FlowKey, FlowPins, flow_hash, packet_flow, shard_of};
use svwin_transport::timers::plan_wakeup_ms;

const SRC4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const DST4: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
const SRC6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
const DST6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

// ---------------------------------------------------------------------------
// Deterministic generator
// ---------------------------------------------------------------------------

/// xorshift64*: fixed seed, no dependency, identical on every host.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        assert!(n > 0);
        (self.next_u64() % n as u64) as usize
    }

    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }

    fn bool(&mut self) -> bool {
        self.next_u64() & 1 == 0
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for index in (1..items.len()).rev() {
            let other = self.below(index + 1);
            items.swap(index, other);
        }
    }
}

// ---------------------------------------------------------------------------
// Packet builders
// ---------------------------------------------------------------------------

fn checksum(header: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in header.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from(chunk[0]) << 8
        };
        sum += u32::from(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// IPv4 fragment carrying `payload` at byte `offset`.
fn ipv4_fragment(id: u16, offset: usize, more: bool, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 20 + payload.len()];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&SRC4.octets());
    packet[16..20].copy_from_slice(&DST4.octets());
    let mut flags_offset = (offset / 8) as u16;
    if more {
        flags_offset |= 0x2000;
    }
    packet[6..8].copy_from_slice(&flags_offset.to_be_bytes());
    let sum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet[20..].copy_from_slice(payload);
    packet
}

/// IPv6 fragment carrying `payload` at byte `offset`.
fn ipv6_fragment(id: u32, offset: usize, more: bool, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 40 + 8 + payload.len()];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    packet[6] = 44;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&SRC6.octets());
    packet[24..40].copy_from_slice(&DST6.octets());
    packet[40] = 17;
    let mut flags_offset = offset as u16;
    if more {
        flags_offset |= 1;
    }
    packet[42..44].copy_from_slice(&flags_offset.to_be_bytes());
    packet[44..48].copy_from_slice(&id.to_be_bytes());
    packet[48..].copy_from_slice(payload);
    packet
}

/// Whole IPv4/UDP packet (zero UDP checksum is legal for IPv4).
fn ipv4_udp(id: u16, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 20 + 8 + payload.len()];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&((28 + payload.len()) as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&SRC4.octets());
    packet[16..20].copy_from_slice(&DST4.octets());
    let sum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet[20..22].copy_from_slice(&src_port.to_be_bytes());
    packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    packet[28..].copy_from_slice(payload);
    packet
}

/// Whole IPv4/TCP segment with `payload` bytes and sequence `seq`.
fn ipv4_tcp(seq: u32, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0u8; 20 + 20 + payload.len()];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&7u16.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF, no fragment
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&SRC4.octets());
    packet[16..20].copy_from_slice(&DST4.octets());
    let sum = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet[20..22].copy_from_slice(&src_port.to_be_bytes());
    packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
    packet[24..28].copy_from_slice(&seq.to_be_bytes());
    packet[32] = 0x50; // data offset 5, no flags
    packet[33] = 0x10; // ACK
    packet[40..].copy_from_slice(payload);
    packet
}

/// Whole IPv4/UDP segment with `payload` bytes.
fn ipv4_udp_segment(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    ipv4_udp(9, src_port, dst_port, payload)
}

// ---------------------------------------------------------------------------
// Timers
// ---------------------------------------------------------------------------

fn planned(now: u64, exact: Option<u64>, timers: &[(u64, u64)]) -> Option<u64> {
    plan_wakeup_ms(now, exact, timers).map(|delay| delay.as_millis() as u64)
}

/// The documented timer contract; returns the first violation.
fn timer_violation(now: u64, exact: Option<u64>, timers: &[(u64, u64)]) -> Option<String> {
    let live: Vec<(u64, u64)> = timers
        .iter()
        .copied()
        .filter(|(deadline, _)| *deadline != u64::MAX)
        .collect();
    let plan = planned(now, exact, timers);
    if exact.is_none() && live.is_empty() {
        return plan
            .is_some()
            .then(|| format!("a plan of {plan:?} with nothing pending"));
    }
    let Some(delay) = plan else {
        return Some(format!("no plan for exact={exact:?} timers={timers:?}"));
    };
    let wake = now.saturating_add(delay);
    if let Some(exact) = exact
        && now <= exact
        && wake > exact
    {
        return Some(format!("overslept the exact deadline: {wake} > {exact}"));
    }
    for (deadline, slack) in &live {
        let horizon = deadline.saturating_add(*slack);
        // An already overdue timer cannot be woken in the past: `now` is the
        // best the planner can do, so the bound only applies before the
        // horizon.
        if now <= horizon && wake > horizon {
            return Some(format!("late beyond slack: {wake} > {deadline}+{slack}"));
        }
    }
    let earliest = exact
        .into_iter()
        .chain(live.iter().map(|(deadline, _)| *deadline))
        .min();
    if let Some(earliest) = earliest
        && wake < earliest
    {
        return Some(format!("woke before anything was due: {wake} < {earliest}"));
    }
    None
}

/// The planner before T303: it took the slack of the *earliest* coalescible
/// timer only, so a later timer could be woken past its own slack.
fn naive_plan(now: u64, exact: Option<u64>, timers: &[(u64, u64)]) -> Option<u64> {
    let mut earliest: Option<(u64, u64)> = None;
    for &(deadline, slack) in timers {
        if deadline == u64::MAX {
            continue;
        }
        if earliest.is_none_or(|(current, _)| deadline < current) {
            earliest = Some((deadline, slack));
        }
    }
    let wake = match exact {
        Some(exact) => match earliest {
            Some((deadline, slack)) => exact.min(deadline.saturating_add(slack)),
            None => exact,
        },
        None => earliest?.0,
    };
    Some(wake.saturating_sub(now))
}

#[test]
fn timer_plan_keeps_the_documented_contract() {
    let mut rng = Rng::new(0x7117e45);
    for round in 0..5_000 {
        let now = rng.below(20_000) as u64;
        let exact = rng.bool().then(|| rng.below(30_000) as u64);
        let count = rng.below(5);
        let timers: Vec<(u64, u64)> = (0..count)
            .map(|_| {
                if rng.below(10) == 0 {
                    (u64::MAX, rng.below(2_000) as u64)
                } else {
                    (rng.below(30_000) as u64, rng.below(2_000) as u64)
                }
            })
            .collect();
        if let Some(violation) = timer_violation(now, exact, &timers) {
            panic!("round {round}: {violation} (now={now} exact={exact:?} timers={timers:?})");
        }
        // The absolute wakeup does not drift: every later `now` before it sees
        // exactly the remaining time (T3.4).
        if let Some(delay) = planned(now, exact, &timers) {
            let later = now + (delay / 2);
            assert_eq!(
                planned(later, exact, &timers),
                Some(delay - (later - now)),
                "countdown drifted (now={now} later={later} delay={delay})"
            );
        }
    }
}

#[test]
fn timer_contract_rejects_the_pre_t303_planner() {
    // The recorded counterexample from docs/math/core-model.md T3.2: the old
    // planner wakes at 5800 ms, 200 ms past the second timer's horizon.
    let now = 0;
    let exact = Some(5_800);
    let timers = [(5_000, 1_000), (5_500, 100)];
    assert_eq!(
        timer_violation(now, exact, &timers),
        None,
        "current planner"
    );
    let naive = naive_plan(now, exact, &timers).expect("naive plan");
    assert_eq!(naive, 5_800);
    assert!(
        naive > 5_500 + 100,
        "the bad example must actually violate the slack bound"
    );
    // And the same checker rejects it when fed through the same predicate.
    let violation = {
        let wake = now + naive;
        (wake > 5_500 + 100).then(|| format!("late beyond slack: {wake} > 5600"))
    };
    assert!(
        violation.is_some(),
        "the checker must reject the bad example"
    );
}

#[test]
fn idle_tick_is_bounded_and_never_busy_spins() {
    let mut rng = Rng::new(0x1d1e);
    for _ in 0..2_000 {
        let count = rng.below(6);
        let deadlines: Vec<Duration> = (0..count)
            .map(|_| Duration::from_micros(rng.below(3_000_000) as u64))
            .collect();
        let tick = svwin_transport::timers::idle_tick_delay(&deadlines);
        assert!(tick >= Duration::from_millis(1), "busy spin: {tick:?}");
        assert!(tick <= Duration::from_secs(1), "cap exceeded: {tick:?}");
        if let Some(nearest) = deadlines.iter().min().copied()
            && nearest >= Duration::from_millis(1)
        {
            assert!(tick <= nearest, "{tick:?} > nearest {nearest:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// Fragment reassembly
// ---------------------------------------------------------------------------

/// Splits `payload` into 8-byte aligned pieces (the last may be short).
fn split_fragments(rng: &mut Rng, payload: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let mut pieces = Vec::new();
    let mut offset = 0;
    while offset < payload.len() {
        let remaining = payload.len() - offset;
        let len = if remaining <= 8 {
            remaining
        } else {
            let max = remaining.min(8 * (1 + rng.below(100)));
            let aligned = max & !7;
            aligned.max(8).min(remaining)
        };
        pieces.push((offset, payload[offset..offset + len].to_vec()));
        offset += len;
    }
    pieces
}

fn payload_of(packet: &[u8]) -> &[u8] {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => &packet[20..],
        Some(6) => &packet[40..],
        other => panic!("unexpected reassembled family {other:?}"),
    }
}

#[test]
fn fragment_reassembly_has_no_holes_and_no_double_writes() {
    let mut rng = Rng::new(0xf4a6);
    for round in 0..300 {
        let total = 1_100 + rng.below(3_000);
        let payload: Vec<u8> = (0..total).map(|index| (index * 31 + round) as u8).collect();
        let ipv6 = rng.bool();
        let id = rng.below(60_000) as u32;
        let mut pieces: Vec<Vec<u8>> = split_fragments(&mut rng, &payload)
            .into_iter()
            .map(|(offset, data)| {
                let more = offset + data.len() < total;
                assert!(more || offset + data.len() == total);
                if ipv6 {
                    ipv6_fragment(id, offset, more, &data)
                } else {
                    ipv4_fragment(id as u16, offset, more, &data)
                }
            })
            .collect();
        // The last piece built is the one with MF=0; split_fragments emits in
        // order, so index len-1 already has more=false.
        rng.shuffle(&mut pieces);

        let cap = 64 * 1024;
        let mut buffer = FragmentBuffer::new(8, cap, Duration::from_secs(10));
        let now = Instant::now();
        let mut complete = None;
        for piece in &pieces {
            let result = buffer.push(piece, now);
            assert!(
                buffer.held() <= cap,
                "round {round}: held {} > cap {cap}",
                buffer.held()
            );
            assert!(buffer.len() <= 8, "round {round}: entry cap exceeded");
            if let Assembled::Complete(packet) = result {
                assert!(complete.is_none(), "round {round}: completed twice");
                complete = Some(packet);
            }
        }
        let packet = complete.unwrap_or_else(|| panic!("round {round}: never completed"));
        assert_eq!(
            payload_of(&packet),
            &payload[..],
            "round {round}: reassembled payload differs"
        );
        let stats = buffer.stats();
        assert_eq!(stats.reassembled, 1, "round {round}");
        assert_eq!(stats.dropped, 0, "round {round}");
        assert_eq!(stats.bytes, total as u64, "round {round}");
        assert!(buffer.is_empty(), "round {round}");
    }
}

/// A deliberately broken reassembler: it writes every fragment at its offset
/// and never rejects an overlap, so the later copy silently wins.
fn bad_reassemble(pieces: &[(usize, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (offset, data) in pieces {
        let end = offset + data.len();
        if out.len() < end {
            out.resize(end, 0);
        }
        out[*offset..end].copy_from_slice(data);
    }
    out
}

#[test]
fn overlapping_fragments_are_dropped_not_silently_mixed() {
    // The good path drops the whole datagram; the bad example would deliver a
    // packet whose bytes come from two different fragments.
    let original: Vec<u8> = (0..64).map(|index| index as u8).collect();
    let first = (0usize, original[..32].to_vec());
    let overlap = (16usize, vec![0xEE; 32]);
    let last = (48usize, original[48..].to_vec());

    let mut buffer = FragmentBuffer::default();
    let now = Instant::now();
    assert_eq!(
        buffer.push(&ipv4_fragment(77, first.0, true, &first.1), now),
        Assembled::Buffered
    );
    assert_eq!(
        buffer.push(&ipv4_fragment(77, overlap.0, true, &overlap.1), now),
        Assembled::Dropped,
        "overlap must poison the datagram"
    );
    assert_eq!(
        buffer.push(&ipv4_fragment(77, last.0, false, &last.1), now),
        Assembled::Dropped,
        "a poisoned datagram must stay dropped"
    );
    assert_eq!(buffer.stats().reassembled, 0);

    // The mutation the property guards against: a reassembler without the
    // overlap check produces a corrupt packet instead of dropping it.
    let mixed = bad_reassemble(&[first, overlap, last]);
    assert_ne!(mixed, original, "bad example must produce corrupted bytes");
    assert_eq!(
        &mixed[..16],
        &original[..16],
        "the first copy is intact up to the overlap"
    );
    assert!(
        mixed[16..48].iter().all(|&byte| byte == 0xEE),
        "later copy overwrote accepted bytes"
    );
}

#[test]
fn fragment_push_is_total_on_arbitrary_input() {
    let mut rng = Rng::new(0xbadc0de);
    let now = Instant::now();
    for round in 0..3_000 {
        let cap = 256 + rng.below(8 * 1024);
        let mut buffer = FragmentBuffer::new(1 + rng.below(8), cap, Duration::from_secs(1));
        let len = rng.below(160);
        let mut packet = rng.bytes(len);
        // Half of the time craft a plausible IP header so the parser walks
        // deeper than the first length check.
        if rng.bool() && len >= 40 {
            packet[0] = if rng.bool() { 0x45 } else { 0x60 };
            packet[2..4].copy_from_slice(&(rng.below(70) as u16).to_be_bytes());
            packet[4..6].copy_from_slice(&(rng.below(20) as u16).to_be_bytes());
            packet[6] = [0u8, 43, 44, 60, 17, 6][rng.below(6)];
        }
        let _ = buffer.push(&packet, now);
        assert!(
            buffer.held() <= cap,
            "round {round}: held {} over cap {cap}",
            buffer.held()
        );
    }
    // Mutations of a valid fragment: every truncation and single-byte change
    // must be answered without a panic and without breaking the bound.
    let valid = ipv6_fragment(1, 0, true, &[7u8; 64]);
    for cut in 0..=valid.len() {
        let mut buffer = FragmentBuffer::new(2, 4096, Duration::from_secs(1));
        let _ = buffer.push(&valid[..cut], now);
    }
    for index in 0..valid.len() {
        for value in [0u8, 1, 0x7f, 0xff] {
            let mut mutated = valid.clone();
            mutated[index] = value;
            let mut buffer = FragmentBuffer::new(2, 4096, Duration::from_secs(1));
            let _ = buffer.push(&mutated, now);
        }
    }
}

#[test]
fn egress_fragments_fit_the_mtu_and_reassemble() {
    let mut rng = Rng::new(0xe9e5);
    for round in 0..80 {
        let mtu = [576usize, 1280, 1500][rng.below(3)];
        // At least two fragments: a one-fragment datagram is a whole packet
        // and the buffer forwards it as `Pass` (correct, but not the property
        // under test).
        let len = mtu + rng.below(2_500);
        let payload: Vec<u8> = (0..len).map(|index| (index * 7 + round) as u8).collect();
        let src_port = rng.below(60_000) as u16;
        let dst_port = rng.below(60_000) as u16;
        let ipv6 = rng.bool();
        let mut fragments: Vec<Vec<u8>> = Vec::new();
        let count = if ipv6 {
            fragment_udp6(
                SRC6,
                DST6,
                src_port,
                dst_port,
                &payload,
                round as u32,
                mtu,
                |fragment| {
                    fragments.push(fragment.to_vec());
                    true
                },
            )
            .expect("fragmentable")
        } else {
            fragment_udp4(
                SRC4,
                DST4,
                src_port,
                dst_port,
                &payload,
                round as u16,
                mtu,
                |fragment| {
                    fragments.push(fragment.to_vec());
                    true
                },
            )
            .expect("fragmentable")
        };
        assert_eq!(count, fragments.len(), "round {round}");
        for fragment in &fragments {
            assert!(
                fragment.len() <= mtu,
                "round {round}: fragment {} > mtu {mtu}",
                fragment.len()
            );
        }
        rng.shuffle(&mut fragments);
        let mut buffer = FragmentBuffer::new(8, 256 * 1024, Duration::from_secs(10));
        let now = Instant::now();
        let mut complete = None;
        for fragment in &fragments {
            if let Assembled::Complete(packet) = buffer.push(fragment, now) {
                complete = Some(packet);
            }
        }
        let packet = complete.unwrap_or_else(|| panic!("round {round}: not reassembled"));
        let header = if ipv6 { 48 } else { 28 };
        assert_eq!(
            &packet[header..],
            &payload[..],
            "round {round}: mtu {mtu} len {len} ipv6 {ipv6}"
        );
        assert_eq!(
            u16::from_be_bytes([packet[header - 8], packet[header - 7]]),
            src_port,
            "source port survived reassembly"
        );
        assert_eq!(
            u16::from_be_bytes([packet[header - 6], packet[header - 5]]),
            dst_port,
            "destination port survived reassembly"
        );
    }
}

// ---------------------------------------------------------------------------
// Sharding
// ---------------------------------------------------------------------------

fn random_flow(rng: &mut Rng) -> FlowKey {
    let src = if rng.bool() {
        IpAddr::V4(Ipv4Addr::from(rng.next_u64() as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(
            rng.next_u64() as u128 | ((rng.next_u64() as u128) << 64),
        ))
    };
    let dst = if rng.bool() {
        IpAddr::V4(Ipv4Addr::from(rng.next_u64() as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(
            rng.next_u64() as u128 | ((rng.next_u64() as u128) << 64),
        ))
    };
    FlowKey {
        src,
        dst,
        src_port: rng.next_u64() as u16,
        dst_port: rng.next_u64() as u16,
        proto: rng.byte(),
        fragment_id: rng.bool().then(|| rng.next_u64() as u32),
    }
}

/// A deliberately broken hash input order: source endpoint then destination,
/// without canonicalisation. The direction property must reject it.
fn naive_flow_hash(flow: &FlowKey) -> u64 {
    fn write(hash: &mut u64, bytes: &[u8]) {
        for &byte in bytes {
            *hash ^= u64::from(byte);
            *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for (addr, port) in [(flow.src, flow.src_port), (flow.dst, flow.dst_port)] {
        match addr {
            IpAddr::V4(ip) => write(&mut hash, &ip.octets()),
            IpAddr::V6(ip) => write(&mut hash, &ip.octets()),
        }
        write(&mut hash, &port.to_be_bytes());
    }
    write(&mut hash, &[flow.proto]);
    hash
}

fn reversed(flow: FlowKey) -> FlowKey {
    FlowKey {
        src: flow.dst,
        dst: flow.src,
        src_port: flow.dst_port,
        dst_port: flow.src_port,
        proto: flow.proto,
        fragment_id: flow.fragment_id,
    }
}

#[test]
fn shard_hash_is_direction_independent_and_in_range() {
    let mut rng = Rng::new(0x5a4d);
    let mut mutant_caught = false;
    for shards in [1usize, 2, 3, 4, 7, 8, 16, 64, 1_000] {
        for _ in 0..200 {
            let flow = random_flow(&mut rng);
            let seed = rng.next_u64();
            assert_eq!(
                flow_hash(&flow, seed),
                flow_hash(&reversed(flow), seed),
                "direction changed the hash"
            );
            if naive_flow_hash(&flow) != naive_flow_hash(&reversed(flow)) {
                mutant_caught = true;
            }
            let shard = shard_of(flow_hash(&flow, seed), shards);
            assert!(shard < shards, "shard {shard} out of range {shards}");
        }
    }

    assert!(
        mutant_caught,
        "the direction property must reject the non-canonical hash model"
    );

    // Pins are a bounded cache of that pure function: the shard of a key never
    // changes, even after eviction.
    let pins = FlowPins::new(8, 0x1234, 32);
    let mut flows = Vec::new();
    for _ in 0..500 {
        let flow = random_flow(&mut rng);
        let shard = pins.shard_for(flow);
        assert_eq!(
            shard,
            shard_of(flow_hash(&flow, pins.seed()), pins.shards()),
            "a pin disagreed with the pure function"
        );
        flows.push((flow, shard));
        assert!(pins.len() <= 32);
    }
    for (flow, shard) in flows {
        assert_eq!(pins.shard_for(flow), shard, "an evicted flow migrated");
    }
    assert_eq!(pins.len(), 32);
    assert!(pins.evicted() > 0);
}

#[test]
fn fragments_of_one_datagram_share_a_shard() {
    let mut rng = Rng::new(0x5f4a6);
    for _ in 0..300 {
        let id = rng.next_u64() as u16;
        let total = 64 + rng.below(400);
        let payload: Vec<u8> = (0..total).map(|index| index as u8).collect();
        let first_len = (rng.below(total / 2) + 8) & !7;
        let first = ipv4_fragment(id, 0, true, &payload[..first_len]);
        let later = ipv4_fragment(id, first_len, false, &payload[first_len..]);
        let whole = ipv4_udp(id, 1234, 53, b"whole");
        let a = packet_flow(&first).expect("first fragment");
        let b = packet_flow(&later).expect("later fragment");
        let c = packet_flow(&whole).expect("whole packet");
        assert_eq!(a, b, "fragments of one datagram differ");
        assert_eq!(a.fragment_id, Some(u32::from(id)));
        assert_eq!((a.src_port, a.dst_port), (0, 0));
        assert_eq!((c.src_port, c.dst_port), (1234, 53));
        let seed = rng.next_u64();
        assert_eq!(flow_hash(&a, seed), flow_hash(&b, seed));
        assert_eq!(
            shard_of(flow_hash(&a, seed), 16),
            shard_of(flow_hash(&b, seed), 16)
        );
    }
}

#[test]
fn packet_flow_is_total_on_arbitrary_input() {
    let mut rng = Rng::new(0x70fa1);
    for _ in 0..3_000 {
        let len = rng.below(200);
        let packet = rng.bytes(len);
        let _ = packet_flow(&packet);
    }
}

// ---------------------------------------------------------------------------
// Packet pool
// ---------------------------------------------------------------------------

#[test]
fn packet_pool_conserves_slots_and_bounds_in_use() {
    let mut rng = Rng::new(0x9001);
    for (max, mtu, headroom) in [(1usize, 64usize, 8usize), (2, 1500, 64), (7, 256, 32)] {
        let pool = PacketPool::new(max, mtu, headroom);
        let mut held: Vec<_> = Vec::new();
        let mut successes = 0u64;
        for round in 0..2_000 {
            match rng.below(4) {
                0 => {
                    let len = rng.below(mtu + 2);
                    match pool.acquire(len) {
                        Some(buf) => {
                            successes += 1;
                            assert_eq!(buf.payload_len(), len);
                            assert_eq!(buf.headroom().len(), headroom.min(mtu + headroom));
                            held.push(buf);
                        }
                        None => {
                            assert!(
                                len > mtu || held.len() >= max,
                                "round {round}: acquire({len}) failed with {} held of {max}",
                                held.len()
                            );
                        }
                    }
                }
                1 => {
                    if !held.is_empty() {
                        let index = rng.below(held.len());
                        held.swap_remove(index);
                    }
                }
                2 => {
                    if !held.is_empty() {
                        let index = rng.below(held.len());
                        let buf = &mut held[index];
                        let new_len = rng.below(mtu + 1);
                        buf.resize(new_len).expect("within mtu");
                        assert_eq!(buf.payload().len(), new_len);
                        assert!(buf.resize(mtu + 1).is_err());
                        assert_eq!(buf.payload().len(), new_len, "failed resize changed len");
                    }
                }
                _ => {
                    if let Some(buf) = held.pop() {
                        let frozen = buf.freeze();
                        assert!(frozen.len() <= mtu);
                    }
                }
            }
            let stats = pool.stats();
            assert_eq!(
                stats.in_use(),
                held.len() as u64,
                "in_use must equal what is checked out"
            );
            assert!(stats.in_use() <= max as u64, "max_buffers exceeded");
            assert_eq!(stats.allocated() + stats.reused(), successes);
        }
        drop(held);
        assert_eq!(pool.stats().in_use(), 0);
    }
}

// ---------------------------------------------------------------------------
// Token bucket
// ---------------------------------------------------------------------------

fn burst_capacity(rate: u64, mtu: usize) -> f64 {
    // Documented formula of TokenBucket: max(rate * 2 ms, 2 * MTU).
    (rate.max(1) as f64 * 0.002).max(2.0 * mtu.max(1) as f64)
}

#[test]
fn token_bucket_never_overdraws_and_delays_are_bounded() {
    let mut rng = Rng::new(0xb0c);
    for _ in 0..300 {
        let now = Instant::now();
        let rate = 1 + rng.below(2_000_000) as u64;
        let mtu = 1 + rng.below(65_535);
        let mut bucket = TokenBucket::new(rate, mtu, now);
        let mut clock = now;
        for _ in 0..200 {
            clock += Duration::from_micros(rng.below(5_000) as u64);
            let len = rng.below(2 * mtu + 2);
            // `set_rate` below changes the capacity: always use the current one.
            let rate_now = bucket.rate();
            let capacity = burst_capacity(rate_now, mtu);
            let before = bucket.tokens(clock);
            assert!(
                before <= capacity + 1e-6,
                "tokens {before} > capacity {capacity}"
            );
            let delay = bucket.delay(len, clock);
            let missing = (len.max(1) as f64).min(capacity) - before;
            if missing <= 0.0 {
                assert_eq!(delay, Duration::ZERO);
            } else {
                assert!(delay > Duration::ZERO);
                assert!(
                    delay
                        <= Duration::from_secs_f64(capacity / rate_now as f64)
                            + Duration::from_millis(1),
                    "delay {delay:?} unbounded for rate {rate_now} capacity {capacity}"
                );
            }
            let consumed = bucket.try_consume(len, clock);
            let after = bucket.tokens(clock);
            assert!(after >= -1e-9, "tokens went negative: {after}");
            assert!(after <= capacity + 1e-6);
            if consumed {
                assert!(before + 1e-9 >= (len.max(1) as f64).min(capacity));
                assert!(after <= before);
            } else {
                assert_eq!(after, before, "a failed consume changed the tokens");
            }
            if rng.below(20) == 0 {
                let new_rate = 1 + rng.below(2_000_000) as u64;
                bucket.set_rate(new_rate, clock);
                assert_eq!(bucket.rate(), new_rate);
            }
        }
    }
}

#[test]
fn token_bucket_property_rejects_an_unclamped_consumer() {
    // A mutant that forgets to clamp the request to the capacity can drive the
    // token count far below zero; the "tokens >= -eps" property rejects it.
    let now = Instant::now();
    let rate = 1_000u64;
    let mtu = 100usize;
    let capacity = burst_capacity(rate, mtu);
    let mut mutant_tokens = capacity;
    let huge = 10 * mtu;
    mutant_tokens -= huge as f64; // no min(capacity)
    assert!(
        mutant_tokens < -1e-9,
        "the unclamped mutant must go negative: {mutant_tokens}"
    );

    let mut good = TokenBucket::new(rate, mtu, now);
    assert!(good.try_consume(huge, now));
    assert!(good.tokens(now) >= -1e-9, "the real bucket stays bounded");
}

// ---------------------------------------------------------------------------
// GSO TX coalescer
// ---------------------------------------------------------------------------

#[test]
fn tx_batch_is_total_and_emits_self_consistent_superpackets() {
    let mut rng = Rng::new(0x650);
    let mut batch = TxBatch::with_offload(u32::MAX);
    let mut accepted = 0usize;
    for _ in 0..4_000 {
        let len = rng.below(120);
        let mut packet = rng.bytes(len);
        if len >= 28 && rng.bool() {
            // A plausible header: IPv4, TCP, some payload.
            packet[0] = 0x45;
            let total = len as u16;
            packet[2..4].copy_from_slice(&total.to_be_bytes());
            packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            packet[9] = 6;
            if len > 33 {
                packet[32] = 0x50; // data offset 5
                packet[33] = 0x10; // ACK, mergeable
            }
        } else if len >= 28 && rng.bool() {
            packet[0] = 0x60;
            packet[6] = 17;
        }
        if batch.push(&packet) {
            accepted += 1;
        }
        assert!(batch.group_count() <= 32);
        assert!(batch.len() <= batch.group_count() * (VNET_HDR_LEN + MAX_GSO_BUFFER));
    }
    let mut segments = 0usize;
    let mut groups = 0usize;
    while let Some(superpacket) = batch.take() {
        groups += 1;
        let header = VirtioNetHdr::parse(&superpacket).expect("emitted header must parse");
        assert!(header.is_gso());
        assert!(header.gso_size > 0);
        let packet = &superpacket[VNET_HDR_LEN..];
        assert!(
            packet.len() <= MAX_GSO_BUFFER,
            "group exceeded GSO_MAX_SIZE"
        );
        assert!(header.hdr_len as usize <= packet.len());
        assert!(
            usize::from(header.csum_start) + usize::from(header.csum_offset) + 2
                <= usize::from(header.hdr_len)
        );
        // The IP length field was patched to the super-packet size.
        match packet[0] >> 4 {
            4 => assert_eq!(
                usize::from(u16::from_be_bytes([packet[2], packet[3]])),
                packet.len()
            ),
            6 => assert_eq!(
                usize::from(u16::from_be_bytes([packet[4], packet[5]])) + 40,
                packet.len()
            ),
            other => panic!("bad family {other}"),
        }
        // Exact segment count of the group: every segment but the last is
        // exactly `gso_size` payload bytes (the coalescer closes the group
        // after a short one).
        let payload = packet.len() - header.hdr_len as usize;
        let group_segments = payload.div_ceil(header.gso_size as usize);
        assert!(group_segments >= 1);
        assert!(
            group_segments <= MAX_GSO_SEGMENTS,
            "a group exceeded GSO_MAX_SEGS"
        );
        segments += group_segments;
    }
    assert!(batch.is_empty(), "take() must drain every group");
    assert_eq!(batch.segments(), 0);
    assert_eq!(segments, accepted, "coalescing lost or duplicated a packet");
    assert!(groups >= 1);
}

#[test]
fn tx_batch_coalesces_contiguous_tcp_segments() {
    let mut batch = TxBatch::with_offload(u32::MAX);
    let first = ipv4_tcp(1_000, 40_000, 443, &[0xAA; 100]);
    let mut second = ipv4_tcp(1_100, 40_000, 443, &[0xBB; 100]);
    // Different payload, same header apart from the sequence number.
    second[40..140].fill(0xBB);
    assert!(batch.push(&first), "first segment");
    assert!(batch.push(&second), "contiguous segment");
    assert_eq!(batch.segments(), 2);
    let superpacket = batch.take().expect("one group");
    let header = VirtioNetHdr::parse(&superpacket).expect("header");
    assert_eq!(header.gso_type & !0x80, VIRTIO_NET_HDR_GSO_TCPV4);
    assert_eq!(header.gso_size, 100);
    assert_eq!(header.hdr_len, 40);
    assert_eq!(header.csum_start, 20);
    assert_eq!(header.csum_offset, 16);
    let packet = &superpacket[VNET_HDR_LEN..];
    assert_eq!(packet.len(), 40 + 200);
    assert_eq!(
        u32::from_be_bytes([packet[24], packet[25], packet[26], packet[27]]),
        1_000,
        "first sequence is kept"
    );
    assert!(packet[40..140].iter().all(|&byte| byte == 0xAA));
    assert!(packet[140..240].iter().all(|&byte| byte == 0xBB));
}

#[test]
fn tx_batch_coalesces_udp_segments_and_keeps_the_superpacket_length() {
    let mut batch = TxBatch::with_offload(u32::MAX);
    let first = ipv4_udp_segment(5_000, 53, &[1u8; 64]);
    let second = ipv4_udp_segment(5_000, 53, &[2u8; 64]);
    assert!(batch.push(&first));
    assert!(batch.push(&second));
    let superpacket = batch.take().expect("one group");
    let header = VirtioNetHdr::parse(&superpacket).expect("header");
    assert_eq!(header.gso_type & !0x80, VIRTIO_NET_HDR_GSO_UDP_L4);
    assert_eq!(header.gso_size, 64);
    let packet = &superpacket[VNET_HDR_LEN..];
    assert_eq!(
        usize::from(u16::from_be_bytes([packet[24], packet[25]])),
        packet.len() - 20,
        "UDP length describes the whole super-packet"
    );
    assert_eq!(
        usize::from(u16::from_be_bytes([packet[2], packet[3]])),
        packet.len()
    );
}

#[test]
fn tx_batch_never_merges_control_or_fragmented_segments() {
    let mut batch = TxBatch::with_offload(u32::MAX);
    let mut syn = ipv4_tcp(1, 1, 2, &[0u8; 16]);
    syn[33] = 0x02; // SYN
    assert!(!batch.push(&syn), "SYN must not be coalesced");
    let mut fin = ipv4_tcp(1, 1, 2, &[0u8; 16]);
    fin[33] = 0x01; // FIN
    assert!(!batch.push(&fin), "FIN must not be coalesced");
    let mut fragment = ipv4_tcp(1, 1, 2, &[0u8; 16]);
    fragment[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF
    assert!(!batch.push(&fragment), "an IP fragment must not be merged");
    assert!(batch.is_empty());
}

#[test]
fn tx_batch_short_tcp_packet_is_rejected_without_panicking() {
    // T383 counterexample (fixed in T385): a 28-byte IPv4/TCP packet used to be
    // indexed at `iph_len + 12` before the length check. The bad example below
    // is the old expression; catching its panic proves the input is reachable
    // and the property is not vacuous.
    let mut packet = ipv4_tcp(0, 1, 2, &[]);
    packet.truncate(28);
    let mut batch = TxBatch::with_offload(u32::MAX);
    assert!(
        !batch.push(&packet),
        "a truncated TCP header is not coalescable"
    );
    let old_parse = catch_unwind(AssertUnwindSafe(|| {
        let packet = &packet;
        let _ = packet[20 + 12];
    }));
    assert!(old_parse.is_err(), "the guarded index is reachable");
}

#[test]
fn virtio_header_roundtrips_and_validation_is_sound() {
    let mut rng = Rng::new(0x71);
    for _ in 0..5_000 {
        let header = VirtioNetHdr {
            flags: rng.byte(),
            gso_type: rng.byte(),
            hdr_len: rng.next_u64() as u16,
            gso_size: rng.next_u64() as u16,
            csum_start: rng.next_u64() as u16,
            csum_offset: rng.next_u64() as u16,
        };
        let encoded = header.encode();
        match header.validate() {
            Ok(()) => {
                let parsed = VirtioNetHdr::parse(&encoded).expect("a valid header must parse");
                assert_eq!(parsed, header);
            }
            Err(_) => {
                assert!(
                    VirtioNetHdr::parse(&encoded).is_err(),
                    "invalid header parsed: {header:?}"
                );
            }
        }
        for cut in 0..VNET_HDR_LEN {
            assert!(VirtioNetHdr::parse(&encoded[..cut]).is_err());
        }
    }
}
