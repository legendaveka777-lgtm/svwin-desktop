//! Model-based oracles for [`FragmentBuffer`]: the exact byte cap, the entry
//! cap, poison semantics and - not covered by the in-module fuzz - the
//! *payload* of a reassembled packet.
//!
//! The in-module hostile fuzz checks that a reassembled packet is
//! self-consistent (version, length fields, checksum) and that `held()` stays
//! under the cap. It cannot see a datagram reassembled from the wrong bytes:
//! a merged-segment or copy bug would still produce a consistent header. The
//! oracles here build a datagram from known payload bytes, shuffle its
//! fragments (optionally duplicating/overlapping one), and require the exact
//! original payload back - or no completion at all once the datagram is
//! poisoned. Every push also re-checks the two memory invariants.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use svwin_transport::fragment::{Assembled, FragmentBuffer};

/// Deterministic xorshift64 generator (no dependency, fixed seeds).
struct Fuzz(u64);

impl Fuzz {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() as usize) % bound.max(1)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for index in (1..items.len()).rev() {
            let other = self.below(index + 1);
            items.swap(index, other);
        }
    }
}

const SRC4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const DST4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const SRC6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
const DST6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

/// One IPv4 fragment; the header checksum is left zero (the reassembler does
/// not verify it and recomputes its own on assembly).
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
    packet[20..].copy_from_slice(payload);
    packet
}

/// One IPv6 fragment with a fragment header.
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

/// Splits `payload` into at most ~12 pieces with 8-byte-aligned boundaries
/// (except the last end): more pieces than the reassembler's 16-segment table
/// would make the datagram droppable by design, not by a defect.
fn split_offsets(payload: &[u8], fuzz: &mut Fuzz) -> Vec<(usize, usize)> {
    let total = payload.len();
    let wanted = 1 + fuzz.below(12);
    let mut cuts: Vec<usize> = (0..wanted)
        .map(|_| (fuzz.below(total) / 8) * 8)
        .filter(|&cut| cut > 0 && cut < total)
        .collect();
    cuts.sort_unstable();
    cuts.dedup();
    let mut offsets = Vec::new();
    let mut start = 0;
    for cut in cuts {
        if cut > start {
            offsets.push((start, cut - start));
            start = cut;
        }
    }
    offsets.push((start, total - start));
    offsets
}

/// Feeds `packets` and checks the two memory invariants after every push.
fn push_all(
    buffer: &mut FragmentBuffer,
    packets: &[Vec<u8>],
    now: Instant,
    cap: usize,
    entries: usize,
) -> Vec<Assembled> {
    let mut results = Vec::with_capacity(packets.len());
    for packet in packets {
        results.push(buffer.push(packet, now));
        assert!(
            buffer.held() <= cap,
            "held {} over cap {cap}",
            buffer.held()
        );
        assert!(buffer.len() <= entries, "entries over cap");
    }
    results
}

/// A clean IPv4 datagram reassembles to exactly its payload, whatever the
/// fragment order and sizes; the assembled header describes the packet.
#[test]
fn ipv4_reassembly_returns_the_exact_payload() {
    for seed in 1..=200u64 {
        let mut fuzz = Fuzz::new(seed);
        let len = 1 + fuzz.below(8000);
        let payload = fuzz.bytes(len);
        let id = fuzz.next() as u16;
        let mut pieces: Vec<Vec<u8>> = split_offsets(&payload, &mut fuzz)
            .into_iter()
            .map(|(start, len)| {
                let end = start + len;
                ipv4_fragment(id, start, end < payload.len(), &payload[start..end])
            })
            .collect();
        fuzz.shuffle(&mut pieces);

        let cap = 256 * 1024;
        let mut buffer = FragmentBuffer::new(8, cap, Duration::from_secs(10));
        let now = Instant::now();
        let results = push_all(&mut buffer, &pieces, now, cap, 8);
        let completed: Vec<&Vec<u8>> = results
            .iter()
            .filter_map(|result| match result {
                Assembled::Complete(packet) => Some(packet),
                _ => None,
            })
            .collect();
        assert_eq!(completed.len(), 1, "seed {seed}: exactly one completion");
        let packet = completed[0];
        assert_eq!(
            usize::from(u16::from_be_bytes([packet[2], packet[3]])),
            packet.len(),
            "seed {seed}: total length"
        );
        assert_eq!(&packet[20..], &payload[..], "seed {seed}: payload");
        assert_eq!(buffer.stats().reassembled, 1);
        assert!(buffer.is_empty(), "seed {seed}: entry released");
    }
}

/// Same for IPv6: the fragment header is stripped and the payload length
/// field of the base header is updated, bytes intact.
#[test]
fn ipv6_reassembly_returns_the_exact_payload() {
    for seed in 1..=200u64 {
        let mut fuzz = Fuzz::new(seed * 3 + 7);
        let len = 1 + fuzz.below(8000);
        let payload = fuzz.bytes(len);
        let id = fuzz.next() as u32;
        let mut pieces: Vec<Vec<u8>> = split_offsets(&payload, &mut fuzz)
            .into_iter()
            .map(|(start, len)| {
                let end = start + len;
                ipv6_fragment(id, start, end < payload.len(), &payload[start..end])
            })
            .collect();
        fuzz.shuffle(&mut pieces);

        let cap = 256 * 1024;
        let mut buffer = FragmentBuffer::new(8, cap, Duration::from_secs(10));
        let now = Instant::now();
        let results = push_all(&mut buffer, &pieces, now, cap, 8);
        let completed: Vec<&Vec<u8>> = results
            .iter()
            .filter_map(|result| match result {
                Assembled::Complete(packet) => Some(packet),
                _ => None,
            })
            .collect();
        assert_eq!(completed.len(), 1, "seed {seed}: exactly one completion");
        let packet = completed[0];
        assert_eq!(packet[6], 17, "seed {seed}: next header unlinked");
        assert_eq!(
            usize::from(u16::from_be_bytes([packet[4], packet[5]])),
            packet.len() - 40,
            "seed {seed}: payload length"
        );
        assert_eq!(&packet[40..], &payload[..], "seed {seed}: payload");
    }
}

/// A duplicated or overlapping fragment poisons the datagram: it never
/// completes with mixed bytes (at most the fresh re-fed datagram after a
/// completion can complete, and even then the payload is exact).
#[test]
fn overlapping_or_duplicate_fragments_never_corrupt_a_datagram() {
    for seed in 1..=100u64 {
        let mut fuzz = Fuzz::new(seed * 11 + 5);
        let len = 64 + fuzz.below(4000);
        let payload = fuzz.bytes(len);
        let id = fuzz.next() as u16;
        let offsets = split_offsets(&payload, &mut fuzz);
        let mut pieces: Vec<Vec<u8>> = offsets
            .iter()
            .map(|&(start, len)| {
                let end = start + len;
                ipv4_fragment(id, start, end < payload.len(), &payload[start..end])
            })
            .collect();
        // Duplicate one piece verbatim (an overlapping range by definition).
        let victim = fuzz.below(pieces.len());
        let duplicate = pieces[victim].clone();
        pieces.insert(victim + 1, duplicate);
        fuzz.shuffle(&mut pieces);

        let cap = 256 * 1024;
        let mut buffer = FragmentBuffer::new(8, cap, Duration::from_secs(10));
        let now = Instant::now();
        let results = push_all(&mut buffer, &pieces, now, cap, 8);
        let completed: Vec<&Vec<u8>> = results
            .iter()
            .filter_map(|result| match result {
                Assembled::Complete(packet) => Some(packet),
                _ => None,
            })
            .collect();
        assert!(
            completed.len() <= 1,
            "seed {seed}: a poisoned datagram completed more than once"
        );
        if let Some(packet) = completed.first() {
            // Only possible when the duplicate arrived after the datagram had
            // already completed; the bytes must still be the original ones.
            assert_eq!(&packet[20..], &payload[..], "seed {seed}: corrupted");
        }
        // A conflict must have been observed unless the duplicate arrived
        // after the datagram had already completed.
        let poisoned = results.iter().filter(|r| **r == Assembled::Dropped).count();
        assert!(
            poisoned >= 1 || completed.len() == 1,
            "seed {seed}: overlap neither poisoned nor completed"
        );
    }
}

/// Interleaved datagrams of different keys stay separate: each completes
/// with its own payload and no other key's bytes.
#[test]
fn interleaved_datagrams_do_not_mix() {
    for seed in 1..=100u64 {
        let mut fuzz = Fuzz::new(seed * 17 + 3);
        let mut datagrams = Vec::new();
        for index in 0..3u16 {
            let len = 16 + fuzz.below(3000);
            let payload = fuzz.bytes(len);
            let pieces: Vec<Vec<u8>> = split_offsets(&payload, &mut fuzz)
                .into_iter()
                .map(|(start, len)| {
                    let end = start + len;
                    ipv4_fragment(
                        1000 + index,
                        start,
                        end < payload.len(),
                        &payload[start..end],
                    )
                })
                .collect();
            datagrams.push((payload, pieces));
        }
        // Round-robin the fragments of all datagrams.
        let mut order = Vec::new();
        let mut cursors = [0usize; 3];
        loop {
            let mut progressed = false;
            for (index, (_, pieces)) in datagrams.iter().enumerate() {
                if let Some(packet) = pieces.get(cursors[index]) {
                    order.push(packet.clone());
                    cursors[index] += 1;
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        let cap = 256 * 1024;
        let mut buffer = FragmentBuffer::new(8, cap, Duration::from_secs(10));
        let now = Instant::now();
        let results = push_all(&mut buffer, &order, now, cap, 8);
        let mut completed: Vec<Vec<u8>> = results
            .into_iter()
            .filter_map(|result| match result {
                Assembled::Complete(packet) => Some(packet[20..].to_vec()),
                _ => None,
            })
            .collect();
        completed.sort();
        let mut expected: Vec<Vec<u8>> =
            datagrams.into_iter().map(|(payload, _)| payload).collect();
        expected.sort();
        assert_eq!(completed, expected, "seed {seed}");
    }
}

/// Region check under byte pressure: whatever the cap, the entry cap and the
/// arrival order, `held()` never leaves the cap and entries stay bounded.
/// Small caps reach the refusal, poison and eviction paths.
#[test]
fn held_stays_within_the_cap_under_hostile_pressure() {
    let mut fuzz = Fuzz::new(0x5eed_1234);
    for _ in 0..300 {
        let cap = 1 + fuzz.below(4096);
        let entries = 1 + fuzz.below(8);
        let mut buffer = FragmentBuffer::new(entries, cap, Duration::from_secs(10));
        let now = Instant::now();
        for _ in 0..300 {
            let id = fuzz.below(4) as u16;
            let offset = fuzz.below(3000) & !7;
            let len = fuzz.below(64);
            let payload = fuzz.bytes(len);
            let packet = match fuzz.below(4) {
                0 => ipv4_fragment(id, offset, true, &payload),
                1 => ipv6_fragment(u32::from(id), offset, true, &payload),
                2 => ipv4_fragment(id, offset, false, &payload),
                _ => ipv4_fragment(id, 65528, false, &payload),
            };
            let _ = buffer.push(&packet, now);
            assert!(
                buffer.held() <= cap,
                "held {} over cap {cap}",
                buffer.held()
            );
            assert!(buffer.len() <= entries, "entries over cap");
        }
    }
}
