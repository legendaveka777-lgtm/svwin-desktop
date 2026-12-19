//! Bounded IPv4/IPv6 fragment reassembly in front of the netstack, and IPv6
//! source fragmentation on the way out.
//!
//! A TUN MTU bounds one packet, not one datagram: a peer can send a datagram
//! larger than the MTU and the kernel splits it into fragments. smoltcp only
//! reassembles IPv4 fragments and never IPv6 ones, and a fragment that never
//! reaches its reassembled datagram is delivered to the wrong socket or
//! dropped. [`FragmentBuffer`] sits between the device ring and the stack: it
//! holds the pieces of one datagram, keyed by the IP identification field,
//! and hands the complete packet back.
//!
//! Memory is bounded by an entry count, a byte cap and a reassembly timeout;
//! conflicting (overlapping), oversized and expired datagrams are dropped
//! and counted. A dropped datagram is poisoned until its timeout so the
//! remaining pieces cannot reassemble into a corrupt packet.
//!
//! The reverse direction is not symmetric: smoltcp fragments IPv4 on egress
//! when the feature is enabled, but has no IPv6 source fragmentation at all
//! and drops an oversized IPv6 packet silently. [`fragment_udp6`] builds those
//! fragments here, with the UDP checksum computed once over the whole
//! datagram as RFC 8200 §8.1 requires.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

/// Default number of datagrams assembled at the same time, per stack.
pub const DEFAULT_MAX_DATAGRAMS: usize = 8;
/// Default bytes of fragment data held by one stack.
pub const DEFAULT_MAX_BYTES: usize = 256 * 1024;
/// Default reassembly timeout (RFC 8200 asks for at most 60 s; over a tunnel
/// out-of-order pieces arrive within milliseconds, so 10 s is generous).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest fragmentable part accepted: the IPv4 total length is 16 bits.
pub const MAX_DATAGRAM: usize = 65535;
/// Most received ranges tracked per datagram; a heavily reordered datagram
/// beyond this is dropped instead of growing the segment list.
const MAX_SEGMENTS: usize = 16;

/// Identity of one fragmented datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    V4 {
        src: Ipv4Addr,
        dst: Ipv4Addr,
        protocol: u8,
        id: u16,
    },
    V6 {
        src: Ipv6Addr,
        dst: Ipv6Addr,
        id: u32,
    },
}

/// One parsed fragment.
struct Fragment<'a> {
    key: Key,
    /// Unfragmentable header: the IPv4 header or the IPv6 header plus any
    /// extension headers before the fragment header.
    header: &'a [u8],
    /// Offset of the payload inside the fragmentable part, in bytes.
    offset: usize,
    /// More fragments follow.
    more: bool,
    /// Next header after the fragment header (IPv6 only).
    next_header: u8,
    /// Index of the next-header byte that points at the fragment header
    /// (IPv6 only): the header before the fragment header is patched when it
    /// is removed.
    next_field: usize,
    /// Fragmentable bytes carried by this packet.
    payload: &'a [u8],
    /// The packet is IPv6 (the reassembled header must drop the fragment
    /// header and update the payload length).
    ipv6: bool,
}

/// Result of feeding one packet to [`FragmentBuffer`].
#[derive(Debug, PartialEq, Eq)]
pub enum Assembled {
    /// Not a fragment (or not parsable as one): forward the packet as is.
    Pass,
    /// A fragment was held for the rest of its datagram.
    Buffered,
    /// The last missing piece arrived; this is the complete packet.
    Complete(Vec<u8>),
    /// The fragment belongs to a datagram that was dropped (conflict,
    /// capacity, size or timeout): drop it too.
    Dropped,
}

/// Counters of one [`FragmentBuffer`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FragmentStats {
    /// Fragment packets seen.
    pub fragments: u64,
    /// Datagrams reassembled into one packet.
    pub reassembled: u64,
    /// Datagrams dropped (timeout, eviction, overlap, size, capacity).
    pub dropped: u64,
    /// Bytes of the fragmentable part handed back after reassembly.
    pub bytes: u64,
}

struct Entry {
    key: Key,
    /// Unfragmentable header, once the offset-0 fragment was seen.
    header: Option<Vec<u8>>,
    /// Next header after the fragment header (IPv6).
    next_header: u8,
    /// Next-header field to patch when the fragment header is removed.
    next_field: usize,
    ipv6: bool,
    /// Length of the fragmentable part, once the last fragment was seen.
    total: Option<usize>,
    /// Reassembled payload; only the received prefix grows.
    data: Vec<u8>,
    /// Merged received ranges `(start, end)` of the fragmentable part.
    segments: Vec<(usize, usize)>,
    first_seen: Instant,
    /// The datagram was dropped; every further piece is dropped until the
    /// timeout so a partial set can never reassemble.
    poisoned: bool,
}

impl Entry {
    fn new(key: Key, first_seen: Instant) -> Self {
        Self {
            key,
            header: None,
            next_header: 0,
            next_field: 6,
            ipv6: false,
            total: None,
            data: Vec::new(),
            // Fixed capacity: the segment table is part of `held()`, so it
            // must not grow behind the byte cap's back.
            segments: Vec::with_capacity(MAX_SEGMENTS),
            first_seen,
            poisoned: false,
        }
    }

    /// Bytes of one fixed segment table: what a new entry costs `held()`
    /// before it carries any fragment.
    const SEGMENTS_BYTES: usize = MAX_SEGMENTS * std::mem::size_of::<(usize, usize)>();

    /// Bytes this entry keeps alive: the capacities of its three vectors
    /// (payload, saved header, segment table), not just their lengths.
    fn held(&self) -> usize {
        self.data.capacity()
            + self.header.as_ref().map_or(0, Vec::capacity)
            + self.segments.capacity() * std::mem::size_of::<(usize, usize)>()
    }

    /// Marks the datagram dropped and releases its buffers.
    fn poison(&mut self) {
        self.poisoned = true;
        self.header = None;
        self.data = Vec::new();
        // A poisoned entry only remembers the key until the timeout; the
        // segment table is charged to the byte budget, so give it back.
        self.segments = Vec::new();
    }

    /// Adds one received range, merging adjacent ones.
    ///
    /// Overlapping ranges are a conflict (RFC 5722 for IPv6, teardrop-style
    /// ambiguity for IPv4): the whole datagram is dropped instead of guessing
    /// which copy is authentic. Returns `false` when the datagram must go.
    fn add_segment(&mut self, start: usize, end: usize) -> bool {
        if start >= end {
            return true; // empty fragment: nothing to add
        }
        for &(seen_start, seen_end) in &self.segments {
            if start < seen_end && seen_start < end {
                return false; // overlap
            }
        }
        // Insert and merge in place, without ever exceeding the fixed
        // capacity: at the limit a range is only accepted when it merges with
        // a neighbour (which shrinks the table), so `held()` stays constant.
        let pos = self
            .segments
            .partition_point(|&(seen_start, _)| seen_start < start);
        let left = pos
            .checked_sub(1)
            .filter(|&index| self.segments[index].1 == start);
        let right = (pos < self.segments.len() && self.segments[pos].0 == end).then_some(pos);
        match (left, right) {
            (Some(left), Some(right)) => {
                self.segments[left].1 = self.segments[right].1;
                self.segments.remove(right);
            }
            (Some(left), None) => self.segments[left].1 = end,
            (None, Some(right)) => self.segments[right].0 = start,
            (None, None) => {
                if self.segments.len() >= MAX_SEGMENTS {
                    return false;
                }
                self.segments.insert(pos, (start, end));
            }
        }
        true
    }

    /// Length of the datagram when every byte `0..total` was received and the
    /// header is known.
    fn complete(&self) -> Option<usize> {
        let total = self.total?;
        self.header.as_ref()?;
        (self.segments.len() == 1 && self.segments[0] == (0, total)).then_some(total)
    }
}

/// Reassembles IPv4 and IPv6 fragments with bounded memory.
pub struct FragmentBuffer {
    entries: Vec<Entry>,
    max_datagrams: usize,
    max_bytes: usize,
    timeout: Duration,
    stats: FragmentStats,
}

impl Default for FragmentBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_DATAGRAMS, DEFAULT_MAX_BYTES, DEFAULT_TIMEOUT)
    }
}

impl std::fmt::Debug for FragmentBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FragmentBuffer")
            .field("entries", &self.entries.len())
            .field("held", &self.held())
            .field("stats", &self.stats)
            .finish()
    }
}

impl FragmentBuffer {
    /// Creates a buffer holding at most `max_datagrams` datagrams and at most
    /// `max_bytes` of heap bytes (payload, saved headers and segment tables,
    /// counted by capacity), dropping incomplete datagrams after `timeout`.
    pub fn new(max_datagrams: usize, max_bytes: usize, timeout: Duration) -> Self {
        Self {
            entries: Vec::new(),
            max_datagrams: max_datagrams.max(1),
            max_bytes: max_bytes.max(1),
            timeout,
            stats: FragmentStats::default(),
        }
    }

    /// Cumulative counters.
    pub fn stats(&self) -> FragmentStats {
        self.stats
    }

    /// Datagrams currently held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no datagram is held.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Bytes currently held by the entries (see [`Entry::held`]): always
    /// `≤ max_bytes` between calls.
    ///
    /// Every allocation is charged before it is kept: a new entry's segment
    /// table and every saved header are checked against the budget (with old
    /// datagrams evicted for a new one), payload growth is capped at the room
    /// left, and a dropped datagram releases its table. The `entries`
    /// container itself is not counted here; it is bounded by
    /// `max_datagrams`.
    pub fn held(&self) -> usize {
        self.entries.iter().map(Entry::held).sum()
    }

    /// Feeds one packet.
    ///
    /// `now` is the current clock; expired datagrams are reclaimed first.
    pub fn push(&mut self, packet: &[u8], now: Instant) -> Assembled {
        self.expire(now);
        let Some(fragment) = parse(packet) else {
            return Assembled::Pass;
        };
        self.stats.fragments += 1;

        let key = fragment.key;
        let offset = fragment.offset;
        let end = offset + fragment.payload.len();
        if end > MAX_DATAGRAM {
            self.drop_key(key, now);
            return Assembled::Dropped;
        }

        let index = match self.entries.iter().position(|entry| entry.key == key) {
            Some(index) => index,
            None => {
                // The fixed segment table is part of `held()`: reserve it
                // before the entry exists, evicting old datagrams if needed.
                self.make_room(now, Entry::SEGMENTS_BYTES);
                if self.held().saturating_add(Entry::SEGMENTS_BYTES) > self.max_bytes {
                    // Even the empty table does not fit the byte budget:
                    // remember the key as a dropped placeholder (it holds no
                    // bytes) so the rest of this datagram is dropped too,
                    // exactly like any other capacity drop.
                    let mut entry = Entry::new(key, now);
                    entry.poison();
                    self.entries.push(entry);
                    self.stats.dropped += 1;
                    return Assembled::Dropped;
                }
                self.entries.push(Entry::new(key, now));
                self.entries.len() - 1
            }
        };
        if self.entries[index].poisoned {
            return Assembled::Dropped;
        }

        let held = self.held();
        let mut failure = false;
        {
            let entry = &mut self.entries[index];
            // Everything the other entries and this entry's non-payload
            // vectors hold; the payload may use what is left of the cap.
            let others = held.saturating_sub(entry.held());
            entry.ipv6 = fragment.ipv6;
            if offset == 0 {
                // The saved header is charged against the same budget as the
                // payload: an offset-0 fragment that arrives after the payload
                // was sized (or with no payload at all) must not push the
                // entry over the cap just because no growth check runs.
                let header = fragment.header.to_vec();
                let segments = entry.segments.capacity() * std::mem::size_of::<(usize, usize)>();
                if others + entry.data.capacity() + segments + header.capacity() > self.max_bytes {
                    failure = true;
                } else {
                    entry.header = Some(header);
                    entry.next_header = fragment.next_header;
                    entry.next_field = fragment.next_field;
                }
            }
            if !failure {
                if !fragment.more {
                    entry.total = Some(end);
                }
                if entry.total.is_some_and(|total| end > total) {
                    failure = true;
                } else {
                    let overhead = others
                        + entry.header.as_ref().map_or(0, Vec::capacity)
                        + entry.segments.capacity() * std::mem::size_of::<(usize, usize)>();
                    let available = self.max_bytes.saturating_sub(overhead);
                    if entry.data.len() < end {
                        if end > available {
                            failure = true;
                        } else {
                            let len = entry.data.len();
                            if end > entry.data.capacity() {
                                // Grow geometrically as before, but never past
                                // the room left under the cap: `reserve_exact`
                                // gives a capacity this code controls, so
                                // `held()` stays `≤ max_bytes` instead of
                                // overshooting by the doubling factor.
                                let target = entry
                                    .data
                                    .capacity()
                                    .saturating_mul(2)
                                    .max(end)
                                    .min(available);
                                entry.data.reserve_exact(target - len);
                                // Measured exact on this toolchain; the check
                                // keeps the cap even if an allocator ever
                                // rounds up (dropping is safe, exceeding is
                                // not).
                                if entry.data.capacity() > available {
                                    failure = true;
                                }
                            }
                            if !failure {
                                entry.data.resize(end, 0);
                            }
                        }
                    }
                    if !failure {
                        if entry.add_segment(offset, end) {
                            entry.data[offset..end].copy_from_slice(fragment.payload);
                            // The last fragment may reveal a total smaller than
                            // data received earlier out of order.
                            if entry.total.is_some_and(|total| {
                                entry.segments.last().is_some_and(|&(_, end)| end > total)
                            }) {
                                failure = true;
                            }
                        } else {
                            failure = true;
                        }
                    }
                }
            }
        }
        if failure {
            self.poison(index);
            return Assembled::Dropped;
        }

        let Some(total) = self.entries[index].complete() else {
            return Assembled::Buffered;
        };
        // The reconstructed header plus payload must still fit the length
        // field of its family (IPv4 total length / IPv6 payload length are
        // both 16 bits); a datagram that cannot be expressed is dropped.
        let fits = self.entries[index].header.as_ref().is_some_and(|header| {
            let header_len = if self.entries[index].ipv6 {
                header.len() - 40
            } else {
                header.len()
            };
            header_len + total <= MAX_DATAGRAM
        });
        if !fits {
            self.poison(index);
            return Assembled::Dropped;
        }
        let entry = self.entries.remove(index);
        let packet = assemble(&entry, total);
        self.stats.reassembled += 1;
        self.stats.bytes += total as u64;
        Assembled::Complete(packet)
    }

    /// Drops expired datagrams.
    fn expire(&mut self, now: Instant) {
        let timeout = self.timeout;
        let mut expired = 0;
        self.entries.retain(|entry| {
            let keep = now.saturating_duration_since(entry.first_seen) < timeout;
            // A poisoned datagram was already counted when it was dropped.
            if !keep && !entry.poisoned {
                expired += 1;
            }
            keep
        });
        self.stats.dropped += expired;
    }

    /// Ensures one more entry costing `extra` heap bytes fits: expired ones
    /// are already gone, then the oldest datagram is evicted until both the
    /// entry cap and the byte budget hold.
    fn make_room(&mut self, now: Instant, extra: usize) {
        self.expire(now);
        while self.entries.len() >= self.max_datagrams
            || self.held().saturating_add(extra) > self.max_bytes
        {
            let oldest = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.first_seen)
                .map(|(index, _)| index);
            match oldest {
                Some(index) => {
                    if !self.entries[index].poisoned {
                        self.stats.dropped += 1;
                    }
                    self.entries.remove(index);
                }
                None => break,
            }
        }
    }

    /// Poisons the entry at `index` (its remaining fragments are dropped).
    fn poison(&mut self, index: usize) {
        self.entries[index].poison();
        self.stats.dropped += 1;
    }

    /// Drops every piece of `key`, including ones not seen yet: a poisoned
    /// placeholder holds the key until the timeout.
    fn drop_key(&mut self, key: Key, now: Instant) {
        if let Some(index) = self.entries.iter().position(|entry| entry.key == key) {
            self.poison(index);
            return;
        }
        self.make_room(now, 0);
        let mut entry = Entry::new(key, now);
        entry.poison();
        self.entries.push(entry);
        self.stats.dropped += 1;
    }
}

/// Parses one packet into a fragment description, or `None` when it is not
/// a fragment (or is too malformed to classify).
fn parse(packet: &[u8]) -> Option<Fragment<'_>> {
    match packet.first()? >> 4 {
        4 => parse_ipv4(packet),
        6 => parse_ipv6(packet),
        _ => None,
    }
}

fn parse_ipv4(packet: &[u8]) -> Option<Fragment<'_>> {
    if packet.len() < 20 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total != 0 && total < ihl {
        return None;
    }
    let end = if total == 0 {
        packet.len()
    } else {
        total.min(packet.len())
    };
    let flags_offset = u16::from_be_bytes([packet[6], packet[7]]);
    let more = flags_offset & 0x2000 != 0;
    let offset = usize::from(flags_offset & 0x1fff) * 8;
    if offset == 0 && !more {
        return None; // not a fragment
    }
    Some(Fragment {
        key: Key::V4 {
            src: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
            dst: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
            protocol: packet[9],
            id: u16::from_be_bytes([packet[4], packet[5]]),
        },
        header: &packet[..ihl],
        offset,
        more,
        next_header: packet[9],
        next_field: 9,
        payload: &packet[ihl..end],
        ipv6: false,
    })
}

fn parse_ipv6(packet: &[u8]) -> Option<Fragment<'_>> {
    if packet.len() < 40 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let end = if payload_len == 0 {
        packet.len()
    } else {
        packet.len().min(40 + payload_len)
    };
    let mut next = packet[6];
    let mut offset = 40;
    // Index of the next-header byte that points at the current header.
    let mut next_field = 6;
    // Hop-by-hop, routing and destination options precede the fragment
    // header; the fragment header itself is handled below.
    while matches!(next, 0 | 43 | 60) {
        if offset + 2 > end {
            return None;
        }
        let header_len = (usize::from(packet[offset + 1]) + 1) * 8;
        next_field = offset;
        next = packet[offset];
        offset = offset.checked_add(header_len)?;
        if offset > end {
            return None;
        }
    }
    if next != 44 || offset + 8 > end {
        return None;
    }
    let fragment_next = packet[offset];
    let flags_offset = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    let more = flags_offset & 1 != 0;
    let frag_offset = usize::from(flags_offset & 0xfff8);
    Some(Fragment {
        key: Key::V6 {
            src: Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?),
            dst: Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?),
            id: u32::from_be_bytes([
                packet[offset + 4],
                packet[offset + 5],
                packet[offset + 6],
                packet[offset + 7],
            ]),
        },
        header: &packet[..offset],
        offset: frag_offset,
        more,
        next_header: fragment_next,
        next_field,
        payload: &packet[offset + 8..end],
        ipv6: true,
    })
}

/// Builds the complete packet of a finished entry.
fn assemble(entry: &Entry, total: usize) -> Vec<u8> {
    let header = entry.header.as_deref().expect("complete() checked header");
    let mut packet = Vec::with_capacity(header.len() + total);
    packet.extend_from_slice(header);
    if entry.ipv6 {
        // The fragment header is gone: the header before it points directly
        // at the next header and the payload length is updated.
        packet[entry.next_field] = entry.next_header;
        let payload_len = (header.len() - 40) + total;
        packet[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    } else {
        packet[2..4].copy_from_slice(&((header.len() + total) as u16).to_be_bytes());
        // MF and the offset are cleared, DF is kept.
        let flags = u16::from_be_bytes([packet[6], packet[7]]) & 0x4000;
        packet[6..8].copy_from_slice(&flags.to_be_bytes());
        packet[10..12].fill(0);
        let checksum = header_checksum(&packet[..header.len()]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    }
    packet.extend_from_slice(&entry.data[..total]);
    packet
}

/// Adds `bytes` to a one's-complement sum.
///
/// Each slice starts on an even boundary when the caller feeds an even-length
/// prefix first (pseudo-header, then UDP header), so only the last slice may
/// be odd and its final byte is the high half of a word.
fn checksum_add(mut sum: u32, bytes: &[u8]) -> u32 {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
    }
    sum
}

/// Folds a one's-complement sum and complements it.
fn checksum_finish(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// One's-complement checksum of an IPv4 header.
fn header_checksum(header: &[u8]) -> u16 {
    checksum_finish(checksum_add(0, header))
}

/// IPv4 header length.
const IPV4_HEADER: usize = 20;
/// IPv6 header length.
const IPV6_HEADER: usize = 40;
/// IPv6 fragment header length.
const IPV6_FRAGMENT_HEADER: usize = 8;
/// Next-header value of the IPv6 fragment header (RFC 8200 §4.5).
pub const IPPROTO_FRAGMENT: u8 = 44;
/// Next-header value of UDP.
const IPPROTO_UDP: u8 = 17;

/// Why a datagram could not be fragmented on egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressFragmentError {
    /// The UDP datagram does not fit in the 16-bit length field; it could
    /// not be represented even as an unfragmented packet.
    TooLarge,
    /// The MTU leaves no room for an 8-byte-aligned fragment payload.
    MtuTooSmall,
    /// The emit callback refused a fragment (device out of buffers); the
    /// datagram is incomplete at the receiver and must be counted as lost.
    Emit,
}

/// UDP checksum over the pseudo-header, UDP header and payload.
///
/// The pseudo-header is the IPv4 one (RFC 768) or the IPv6 one (RFC 8200
/// §8.1). A computed zero is returned as all-ones: zero means "no checksum",
/// which IPv6 does not allow and IPv4 conventionally avoids.
fn udp_checksum(
    src: &[u8],
    dst: &[u8],
    ipv6: bool,
    src_port: u16,
    dst_port: u16,
    udp_len: u16,
    payload: &[u8],
) -> u16 {
    let mut sum = checksum_add(0, src);
    sum = checksum_add(sum, dst);
    if ipv6 {
        sum = checksum_add(sum, &u32::from(udp_len).to_be_bytes());
        sum = checksum_add(sum, &[0, 0, 0, IPPROTO_UDP]);
    } else {
        sum = checksum_add(sum, &[0, IPPROTO_UDP]);
        sum = checksum_add(sum, &udp_len.to_be_bytes());
    }
    sum = checksum_add(sum, &src_port.to_be_bytes());
    sum = checksum_add(sum, &dst_port.to_be_bytes());
    sum = checksum_add(sum, &udp_len.to_be_bytes());
    sum = checksum_add(sum, &[0, 0]);
    sum = checksum_add(sum, payload);
    match checksum_finish(sum) {
        0 => 0xffff,
        checksum => checksum,
    }
}

/// Appends the `len` bytes at `offset` of the UDP datagram whose header is
/// `header` and whose payload is `payload`.
fn extend_udp_slice(
    out: &mut Vec<u8>,
    offset: usize,
    len: usize,
    header: &[u8; 8],
    payload: &[u8],
) {
    if offset < header.len() {
        let from_header = (header.len() - offset).min(len);
        out.extend_from_slice(&header[offset..offset + from_header]);
        out.extend_from_slice(&payload[..len - from_header]);
    } else {
        let start = offset - header.len();
        out.extend_from_slice(&payload[start..start + len]);
    }
}

/// UDP header with `checksum` in place.
fn udp_header(src_port: u16, dst_port: u16, udp_len: u16, checksum: u16) -> [u8; 8] {
    let mut header = [0u8; 8];
    header[0..2].copy_from_slice(&src_port.to_be_bytes());
    header[2..4].copy_from_slice(&dst_port.to_be_bytes());
    header[4..6].copy_from_slice(&udp_len.to_be_bytes());
    header[6..8].copy_from_slice(&checksum.to_be_bytes());
    header
}

/// Length of a UDP datagram that can still be represented (16-bit field).
fn udp_len(payload: &[u8]) -> Result<usize, EgressFragmentError> {
    8usize
        .checked_add(payload.len())
        .filter(|len| *len <= usize::from(u16::MAX))
        .ok_or(EgressFragmentError::TooLarge)
}

/// Per-fragment data size: an 8-byte multiple that fits `mtu` after
/// `overhead`.
fn fragment_payload(mtu: usize, overhead: usize) -> Result<usize, EgressFragmentError> {
    mtu.checked_sub(overhead)
        .map(|room| room & !7)
        .filter(|room| *room > 0)
        .ok_or(EgressFragmentError::MtuTooSmall)
}

/// Splits one UDP datagram into IPv4 fragments that fit `mtu` (RFC 791).
///
/// Every fragment is handed to `emit` in order; `emit` returns `false` when
/// it cannot take the packet, which aborts the datagram. The UDP checksum is
/// computed once over the whole datagram, the IPv4 header checksum per
/// fragment. Fragments share the identification, carry 8-byte-aligned
/// offsets, MF on all but the last, and DF cleared.
///
/// Returns the number of fragments emitted.
#[allow(clippy::too_many_arguments)] // one datagram, spelled out
pub fn fragment_udp4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    identification: u16,
    mtu: usize,
    mut emit: impl FnMut(&[u8]) -> bool,
) -> Result<usize, EgressFragmentError> {
    let udp_len = udp_len(payload)?;
    let fragment_payload = fragment_payload(mtu, IPV4_HEADER)?;
    let checksum = udp_checksum(
        &src.octets(),
        &dst.octets(),
        false,
        src_port,
        dst_port,
        udp_len as u16,
        payload,
    );
    let header = udp_header(src_port, dst_port, udp_len as u16, checksum);

    let mut fragment = Vec::with_capacity(mtu);
    let mut offset = 0;
    let mut emitted = 0;
    while offset < udp_len {
        let len = (udp_len - offset).min(fragment_payload);
        let more = offset + len < udp_len;

        fragment.clear();
        fragment.resize(IPV4_HEADER, 0);
        fragment[0] = 0x45;
        let total = IPV4_HEADER + len;
        fragment[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        fragment[4..6].copy_from_slice(&identification.to_be_bytes());
        // Three flag bits, then the offset in 8-byte units in the low 13
        // bits (unlike the IPv6 fragment header, which shifts it by 3).
        let flags_offset = ((offset >> 3) as u16 & 0x1fff) | if more { 0x2000 } else { 0 };
        fragment[6..8].copy_from_slice(&flags_offset.to_be_bytes());
        fragment[8] = 64;
        fragment[9] = IPPROTO_UDP;
        fragment[12..16].copy_from_slice(&src.octets());
        fragment[16..20].copy_from_slice(&dst.octets());
        let header_sum = checksum_finish(checksum_add(0, &fragment[..IPV4_HEADER]));
        fragment[10..12].copy_from_slice(&header_sum.to_be_bytes());
        extend_udp_slice(&mut fragment, offset, len, &header, payload);

        if !emit(&fragment) {
            return Err(EgressFragmentError::Emit);
        }
        emitted += 1;
        offset += len;
    }
    Ok(emitted)
}

/// Splits one UDP datagram into IPv6 fragments that fit `mtu` (RFC 8200
/// §4.5).
///
/// Every fragment is handed to `emit` in order; `emit` returns `false` when
/// it cannot take the packet, which aborts the datagram. The UDP checksum is
/// computed once over the whole datagram (mandatory for IPv6, RFC 8200 §8.1)
/// and is valid only after reassembly. Fragments carry the same 32-bit
/// identification, 8-byte-aligned offsets and the more-fragments flag on all
/// but the last.
///
/// Returns the number of fragments emitted.
#[allow(clippy::too_many_arguments)] // one datagram, spelled out
pub fn fragment_udp6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    identification: u32,
    mtu: usize,
    mut emit: impl FnMut(&[u8]) -> bool,
) -> Result<usize, EgressFragmentError> {
    let udp_len = udp_len(payload)?;
    let fragment_payload = fragment_payload(mtu, IPV6_HEADER + IPV6_FRAGMENT_HEADER)?;
    let checksum = udp_checksum(
        &src.octets(),
        &dst.octets(),
        true,
        src_port,
        dst_port,
        udp_len as u16,
        payload,
    );
    let header = udp_header(src_port, dst_port, udp_len as u16, checksum);

    let mut fragment = Vec::with_capacity(mtu);
    let mut offset = 0;
    let mut emitted = 0;
    while offset < udp_len {
        let len = (udp_len - offset).min(fragment_payload);
        let more = offset + len < udp_len;

        fragment.clear();
        fragment.resize(IPV6_HEADER + IPV6_FRAGMENT_HEADER, 0);
        fragment[0] = 0x60;
        let payload_len = IPV6_FRAGMENT_HEADER + len;
        fragment[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
        fragment[6] = IPPROTO_FRAGMENT;
        fragment[7] = 64;
        fragment[8..24].copy_from_slice(&src.octets());
        fragment[24..40].copy_from_slice(&dst.octets());
        fragment[40] = IPPROTO_UDP;
        let offset_flags = (offset as u16 & 0xfff8) | u16::from(more);
        fragment[42..44].copy_from_slice(&offset_flags.to_be_bytes());
        fragment[44..48].copy_from_slice(&identification.to_be_bytes());
        extend_udp_slice(&mut fragment, offset, len, &header, payload);

        if !emit(&fragment) {
            return Err(EgressFragmentError::Emit);
        }
        emitted += 1;
        offset += len;
    }
    Ok(emitted)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC4: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const DST4: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
    const SRC6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    const DST6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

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
        let checksum = header_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet[20..].copy_from_slice(payload);
        packet
    }

    /// IPv4 fragment carrying `options` (4-byte aligned, so `ihl > 5`): the
    /// saved header of such a fragment is larger than the plain one.
    fn ipv4_fragment_with_options(
        id: u16,
        offset: usize,
        more: bool,
        options: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let ihl = 20 + options.len();
        assert!(ihl <= 60);
        let mut packet = vec![0u8; ihl + payload.len()];
        packet[0] = 0x40 | (ihl / 4) as u8;
        let total = ihl + payload.len();
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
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
        packet[20..ihl].copy_from_slice(options);
        let checksum = header_checksum(&packet[..ihl]);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        packet[ihl..].copy_from_slice(payload);
        packet
    }

    fn ipv6_fragment(id: u32, offset: usize, more: bool, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 40 + 8 + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        packet[6] = 44;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&SRC6.octets());
        packet[24..40].copy_from_slice(&DST6.octets());
        packet[40] = 17; // next header after the fragment header
        // The field is the byte offset (a multiple of 8) in its top 13 bits.
        let mut flags_offset = offset as u16;
        if more {
            flags_offset |= 1;
        }
        packet[42..44].copy_from_slice(&flags_offset.to_be_bytes());
        packet[44..48].copy_from_slice(&id.to_be_bytes());
        packet[48..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn ipv4_fragments_reassemble_out_of_order() {
        let payload: Vec<u8> = (0..3000u32).map(|index| index as u8).collect();
        let pieces = [
            ipv4_fragment(7, 0, true, &payload[..1480]),
            ipv4_fragment(7, 1480, true, &payload[1480..2960]),
            ipv4_fragment(7, 2960, false, &payload[2960..]),
        ];
        let mut buffer = FragmentBuffer::default();
        let now = Instant::now();
        assert_eq!(buffer.push(&pieces[2], now), Assembled::Buffered);
        assert_eq!(buffer.push(&pieces[0], now), Assembled::Buffered);
        let Assembled::Complete(packet) = buffer.push(&pieces[1], now) else {
            panic!("datagram did not complete");
        };
        assert_eq!(packet[0] >> 4, 4);
        assert_eq!(packet[9], 17);
        assert_eq!(u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff, 0);
        assert_eq!(
            usize::from(u16::from_be_bytes([packet[2], packet[3]])),
            packet.len()
        );
        assert_eq!(header_checksum(&packet[..20]), 0, "header checksum");
        assert_eq!(&packet[20..], &payload[..]);
        let stats = buffer.stats();
        assert_eq!(stats.reassembled, 1);
        assert_eq!(stats.dropped, 0);
        assert_eq!(stats.bytes, 3000);
        assert!(buffer.is_empty());
    }

    #[test]
    fn ipv6_fragments_reassemble_and_strip_the_fragment_header() {
        let payload: Vec<u8> = (0..3000u32).map(|index| (index * 7) as u8).collect();
        let pieces = [
            ipv6_fragment(9, 0, true, &payload[..1448]),
            ipv6_fragment(9, 1448, true, &payload[1448..2896]),
            ipv6_fragment(9, 2896, false, &payload[2896..]),
        ];
        let mut buffer = FragmentBuffer::default();
        let now = Instant::now();
        assert_eq!(buffer.push(&pieces[1], now), Assembled::Buffered);
        assert_eq!(buffer.push(&pieces[2], now), Assembled::Buffered);
        let Assembled::Complete(packet) = buffer.push(&pieces[0], now) else {
            panic!("datagram did not complete");
        };
        assert_eq!(packet[0] >> 4, 6);
        assert_eq!(packet[6], 17, "fragment header consumed");
        assert_eq!(
            usize::from(u16::from_be_bytes([packet[4], packet[5]])),
            packet.len() - 40
        );
        assert_eq!(&packet[40..], &payload[..]);
    }

    #[test]
    fn ipv6_fragment_after_extension_header_is_unlinked() {
        // Base header -> hop-by-hop (8 bytes) -> fragment header.
        let payload = [0xAAu8; 64];
        let mut packet = ipv6_fragment(11, 0, false, &payload);
        let fragment_header = packet.split_off(40);
        let hbh = vec![44u8, 0, 1, 4, 0, 0, 0, 0]; // next=fragment, pad
        packet[6] = 0; // base -> hop-by-hop
        packet.extend_from_slice(&hbh);
        packet.extend_from_slice(&fragment_header);
        let payload_len = (packet.len() - 40) as u16;
        packet[4..6].copy_from_slice(&payload_len.to_be_bytes());

        let mut buffer = FragmentBuffer::default();
        let Assembled::Complete(out) = buffer.push(&packet, Instant::now()) else {
            panic!("atomic fragment after a hop-by-hop header did not complete");
        };
        assert_eq!(out[6], 0, "base header still points at hop-by-hop");
        assert_eq!(out[40], 17, "hop-by-hop now points at the upper layer");
        assert_eq!(&out[48..], &payload[..]);
        assert_eq!(
            usize::from(u16::from_be_bytes([out[4], out[5]])),
            out.len() - 40
        );
    }

    #[test]
    fn different_identification_fields_do_not_mix() {
        let mut buffer = FragmentBuffer::default();
        let now = Instant::now();
        assert_eq!(
            buffer.push(&ipv4_fragment(1, 0, true, &[1u8; 8]), now),
            Assembled::Buffered
        );
        assert_eq!(
            buffer.push(&ipv4_fragment(2, 8, false, &[2u8; 8]), now),
            Assembled::Buffered
        );
        let Assembled::Complete(packet) = buffer.push(&ipv4_fragment(1, 8, false, &[3u8; 8]), now)
        else {
            panic!("datagram 1 did not complete");
        };
        let expected: Vec<u8> = [1u8; 8].iter().chain(&[3u8; 8]).copied().collect();
        assert_eq!(&packet[20..], &expected[..]);
    }

    #[test]
    fn overlapping_fragments_drop_the_datagram() {
        let mut buffer = FragmentBuffer::default();
        let now = Instant::now();
        assert_eq!(
            buffer.push(&ipv4_fragment(5, 0, true, &[0u8; 16]), now),
            Assembled::Buffered
        );
        // Overlaps the first piece.
        assert_eq!(
            buffer.push(&ipv4_fragment(5, 8, false, &[1u8; 8]), now),
            Assembled::Dropped
        );
        // The rest of the poisoned datagram is dropped as well.
        assert_eq!(
            buffer.push(&ipv4_fragment(5, 16, true, &[2u8; 8]), now),
            Assembled::Dropped
        );
        assert_eq!(buffer.stats().reassembled, 0);
        assert!(buffer.stats().dropped >= 1);
    }

    #[test]
    fn incomplete_datagrams_expire() {
        let mut buffer = FragmentBuffer::new(4, 1024, Duration::from_millis(50));
        let now = Instant::now();
        assert_eq!(
            buffer.push(&ipv4_fragment(3, 0, true, &[0u8; 16]), now),
            Assembled::Buffered
        );
        assert_eq!(buffer.len(), 1);
        // A later piece after the timeout starts a new datagram.
        let later = now + Duration::from_millis(100);
        assert_eq!(
            buffer.push(&ipv4_fragment(3, 0, true, &[0u8; 16]), later),
            Assembled::Buffered
        );
        assert_eq!(buffer.len(), 1);
        assert_eq!(buffer.stats().dropped, 1);
    }

    #[test]
    fn entry_cap_evicts_the_oldest_datagram() {
        let mut buffer = FragmentBuffer::new(2, 1024 * 1024, Duration::from_secs(10));
        let now = Instant::now();
        for id in [1u16, 2, 3] {
            assert_eq!(
                buffer.push(&ipv4_fragment(id, 0, true, &[0u8; 8]), now),
                Assembled::Buffered
            );
        }
        assert_eq!(buffer.len(), 2, "capacity is respected");
        assert_eq!(buffer.stats().dropped, 1);
    }

    #[test]
    fn byte_cap_drops_an_oversized_datagram() {
        let mut buffer = FragmentBuffer::new(4, 1024, Duration::from_secs(10));
        let now = Instant::now();
        assert_eq!(
            buffer.push(&ipv4_fragment(1, 0, true, &[0u8; 512]), now),
            Assembled::Buffered
        );
        assert!(buffer.held() <= 1024);
        assert_eq!(
            buffer.push(&ipv4_fragment(1, 512, false, &[0u8; 512]), now),
            Assembled::Dropped
        );
        assert_eq!(buffer.stats().reassembled, 0);
        assert!(buffer.held() <= 1024);
    }

    #[test]
    fn byte_cap_is_an_exact_capacity_bound() {
        // Counterexample of the old check: a 504-byte fragment and 8 more
        // bytes grew the payload to 1008 bytes of capacity under a
        // 1000-byte cap, because the check compared lengths and `resize`
        // doubled. Held now counts capacities (payload, header, segment
        // table) and growth is capped at what is left.
        let mut buffer = FragmentBuffer::new(4, 1000, Duration::from_secs(10));
        let now = Instant::now();
        assert_eq!(
            buffer.push(&ipv4_fragment(1, 0, true, &[0u8; 504]), now),
            Assembled::Buffered
        );
        assert_eq!(
            buffer.push(&ipv4_fragment(1, 504, true, &[0u8; 8]), now),
            Assembled::Buffered
        );
        // 20-byte header + 16 segment slots + 724 payload = exactly the cap.
        assert_eq!(buffer.held(), 1000);
        // One more fragment cannot grow the payload past the room left: the
        // datagram is dropped instead of exceeding the cap.
        assert_eq!(
            buffer.push(&ipv4_fragment(1, 720, true, &[0u8; 8]), now),
            Assembled::Dropped
        );
        assert!(buffer.held() <= 1000);
    }

    #[test]
    fn byte_cap_holds_for_any_fragment_order() {
        // Region check: whatever the cap and the arrival order, the bytes held
        // never leave the admissible region `held <= max_bytes`.
        for cap in [300, 512, 1000, 4096] {
            for order in [
                [0usize, 200, 400, 600],
                [600, 400, 200, 0],
                [400, 0, 600, 200],
            ] {
                let mut buffer = FragmentBuffer::new(4, cap, Duration::from_secs(10));
                let now = Instant::now();
                for &offset in &order {
                    let _ = buffer.push(&ipv4_fragment(1, offset, true, &[0u8; 200]), now);
                    assert!(
                        buffer.held() <= cap,
                        "cap {cap} exceeded after offset {offset}: {}",
                        buffer.held()
                    );
                }
            }
        }
    }

    #[test]
    fn byte_cap_holds_for_empty_fragments_and_new_tables() {
        // Counterexample of T471: one datagram's payload filled the cap, then
        // an empty offset-0 fragment of a new key allocated its saved header
        // (20 B) and fixed segment table (256 B) with no growth check:
        // held = 560 under a 300-byte cap.
        let mut buffer = FragmentBuffer::new(8, 300, Duration::from_secs(10));
        let now = Instant::now();
        assert_eq!(
            buffer.push(&ipv4_fragment(1, 0, true, &[0u8; 8]), now),
            Assembled::Buffered
        );
        assert!(buffer.held() <= 300, "held {}", buffer.held());
        assert_eq!(
            buffer.push(&ipv4_fragment(2, 0, true, &[]), now),
            Assembled::Buffered
        );
        assert!(buffer.held() <= 300, "held {}", buffer.held());
    }

    #[test]
    fn byte_cap_holds_when_a_larger_header_arrives_late() {
        // Counterexample of T471: the payload already used the whole cap, so
        // a later offset-0 fragment with a bigger (options) header skipped
        // the growth check (`data.len() >= end`) and held 292 > 284.
        let mut buffer = FragmentBuffer::new(8, 284, Duration::from_secs(10));
        let now = Instant::now();
        assert_eq!(
            buffer.push(&ipv4_fragment(1, 0, true, &[0u8; 8]), now),
            Assembled::Buffered
        );
        assert_eq!(buffer.held(), 284);
        assert_eq!(
            buffer.push(
                &ipv4_fragment_with_options(1, 0, true, &[1, 1, 1, 1, 1, 1, 1, 1], &[]),
                now
            ),
            Assembled::Dropped,
            "the header does not fit the budget"
        );
        assert!(buffer.held() <= 284, "held {}", buffer.held());
    }

    #[test]
    fn segment_table_stays_within_its_fixed_capacity() {
        let key = Key::V4 {
            src: SRC4,
            dst: DST4,
            protocol: 17,
            id: 1,
        };
        let mut entry = Entry::new(key, Instant::now());
        for index in 0..MAX_SEGMENTS {
            assert!(entry.add_segment(index * 16, index * 16 + 8));
        }
        let capacity = entry.segments.capacity();
        // A disjoint range cannot be added at the limit...
        assert!(!entry.add_segment(1000, 1008));
        assert_eq!(entry.segments.capacity(), capacity);
        // ...but one that bridges two neighbours is merged in place.
        assert!(entry.add_segment(8, 16));
        assert_eq!(entry.segments.len(), MAX_SEGMENTS - 1);
        assert_eq!(entry.segments.capacity(), capacity);
    }

    #[test]
    fn non_fragments_pass_through() {
        let mut buffer = FragmentBuffer::default();
        let now = Instant::now();
        let mut plain = ipv4_fragment(1, 0, false, &[0u8; 8]);
        plain[6..8].fill(0);
        let checksum = header_checksum(&plain[..20]);
        plain[10..12].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(buffer.push(&plain, now), Assembled::Pass);
        assert_eq!(buffer.push(&[0u8; 4], now), Assembled::Pass);
        assert_eq!(buffer.stats().fragments, 0);
    }

    /// Reassembles the output of [`fragment_udp6`] and checks the invariants
    /// every fragment must satisfy.
    fn reassemble_udp6(fragments: &[Vec<u8>], mtu: usize, src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
        assert!(!fragments.is_empty());
        let mut datagram = vec![0u8; fragments.len() * mtu];
        let mut end = 0;
        let identification = u32::from_be_bytes(fragments[0][44..48].try_into().unwrap());
        for (index, fragment) in fragments.iter().enumerate() {
            assert!(fragment.len() <= mtu, "fragment exceeds the MTU");
            assert_eq!(fragment[0] >> 4, 6);
            assert_eq!(fragment[6], IPPROTO_FRAGMENT);
            assert_eq!(fragment[40], IPPROTO_UDP);
            let payload_len = usize::from(u16::from_be_bytes([fragment[4], fragment[5]]));
            assert_eq!(40 + payload_len, fragment.len());
            assert_eq!(
                u32::from_be_bytes(fragment[44..48].try_into().unwrap()),
                identification,
                "one identification per datagram"
            );
            let offset_flags = u16::from_be_bytes([fragment[42], fragment[43]]);
            let offset = usize::from(offset_flags & 0xfff8);
            let more = offset_flags & 1 != 0;
            assert_eq!(more, index + 1 < fragments.len(), "M flag on all but last");
            assert_eq!(offset % 8, 0, "offset is expressed in 8-byte units");
            let data = &fragment[48..];
            if more {
                assert_eq!(data.len() % 8, 0, "a non-last fragment is aligned");
            }
            datagram[offset..offset + data.len()].copy_from_slice(data);
            end = end.max(offset + data.len());
        }
        datagram.truncate(end);

        // The reassembled datagram's checksum must validate: the sum of
        // pseudo-header, UDP header and payload is all-ones.
        let mut sum = checksum_add(0, &src.octets());
        sum = checksum_add(sum, &dst.octets());
        sum = checksum_add(sum, &(datagram.len() as u32).to_be_bytes());
        sum = checksum_add(sum, &[0, 0, 0, IPPROTO_UDP]);
        sum = checksum_add(sum, &datagram);
        assert_eq!(checksum_finish(sum), 0, "UDP checksum over the datagram");
        datagram
    }

    #[test]
    fn udp6_fragments_fit_the_mtu_and_reassemble() {
        for mtu in [576, 1280, 1500] {
            // 65527 + 8 is the largest representable UDP length over IPv6.
            for len in [1, mtu - 48, mtu - 47, 2000, 65527] {
                let payload: Vec<u8> = (0..len).map(|index| (index % 251) as u8).collect();
                let mut fragments = Vec::new();
                let count = fragment_udp6(
                    SRC6,
                    DST6,
                    40000,
                    9999,
                    &payload,
                    0x1234_5678,
                    mtu,
                    |fragment| {
                        fragments.push(fragment.to_vec());
                        true
                    },
                )
                .expect("fits");
                assert_eq!(count, fragments.len());
                let datagram = reassemble_udp6(&fragments, mtu, SRC6, DST6);
                assert_eq!(&datagram[8..], &payload[..], "mtu {mtu} len {len}");
                assert_eq!(
                    u16::from_be_bytes([datagram[0], datagram[1]]),
                    40000,
                    "source port"
                );
                assert_eq!(
                    u16::from_be_bytes([datagram[2], datagram[3]]),
                    9999,
                    "destination port"
                );
                assert_eq!(
                    usize::from(u16::from_be_bytes([datagram[4], datagram[5]])),
                    8 + len,
                    "UDP length"
                );
            }
        }
    }

    #[test]
    fn udp6_fragment_rejects_what_it_cannot_represent() {
        // UDP length is 16 bits: 65527 payload + 8 header is the maximum.
        assert_eq!(
            fragment_udp6(SRC6, DST6, 1, 2, &[0u8; 65528], 1, 1500, |_| true),
            Err(EgressFragmentError::TooLarge)
        );
        assert_eq!(
            fragment_udp6(SRC6, DST6, 1, 2, &[0u8; 8], 1, 47, |_| true),
            Err(EgressFragmentError::MtuTooSmall)
        );
        // An emit refusal aborts the rest of the datagram.
        let mut seen = 0;
        assert_eq!(
            fragment_udp6(SRC6, DST6, 1, 2, &[0u8; 2000], 1, 1280, |_| {
                seen += 1;
                seen < 2
            }),
            Err(EgressFragmentError::Emit)
        );
        assert_eq!(seen, 2);
    }

    #[test]
    fn atomic_ipv6_fragment_is_delivered_without_the_fragment_header() {
        let mut buffer = FragmentBuffer::default();
        let now = Instant::now();
        let piece = ipv6_fragment(4, 0, false, b"hello");
        let Assembled::Complete(packet) = buffer.push(&piece, now) else {
            panic!("atomic fragment did not complete");
        };
        assert_eq!(packet[6], 17);
        assert_eq!(&packet[40..], b"hello");
        assert_eq!(packet.len(), 45);
    }

    /// Reassembles the output of [`fragment_udp4`] and checks the IPv4
    /// fragment invariants.
    fn reassemble_udp4(fragments: &[Vec<u8>], mtu: usize, src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        assert!(!fragments.is_empty());
        let mut datagram = vec![0u8; fragments.len() * mtu];
        let mut end = 0;
        let identification = u16::from_be_bytes([fragments[0][4], fragments[0][5]]);
        for (index, fragment) in fragments.iter().enumerate() {
            assert!(fragment.len() <= mtu, "fragment exceeds the MTU");
            assert_eq!(fragment[0], 0x45);
            let total = usize::from(u16::from_be_bytes([fragment[2], fragment[3]]));
            assert_eq!(total, fragment.len());
            assert_eq!(header_checksum(&fragment[..20]), 0, "header checksum");
            assert_eq!(
                u16::from_be_bytes([fragment[4], fragment[5]]),
                identification,
                "one identification per datagram"
            );
            let flags_offset = u16::from_be_bytes([fragment[6], fragment[7]]);
            assert_eq!(flags_offset & 0x4000, 0, "DF is cleared on fragments");
            let offset = usize::from(flags_offset & 0x1fff) * 8;
            let more = flags_offset & 0x2000 != 0;
            assert_eq!(more, index + 1 < fragments.len(), "MF on all but last");
            let data = &fragment[20..];
            if more {
                assert_eq!(data.len() % 8, 0, "a non-last fragment is aligned");
            }
            datagram[offset..offset + data.len()].copy_from_slice(data);
            end = end.max(offset + data.len());
        }
        datagram.truncate(end);

        let mut sum = checksum_add(0, &src.octets());
        sum = checksum_add(sum, &dst.octets());
        sum = checksum_add(sum, &[0, IPPROTO_UDP]);
        sum = checksum_add(sum, &(datagram.len() as u16).to_be_bytes());
        sum = checksum_add(sum, &datagram);
        assert_eq!(checksum_finish(sum), 0, "UDP checksum over the datagram");
        datagram
    }

    /// Reproducible xorshift64 generator for the T471 fuzz.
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
    }

    /// Random packet with a plausible IPv4/IPv6 skeleton half the time: the
    /// parser must classify it, never trust it.
    fn random_packet(fuzz: &mut Fuzz) -> Vec<u8> {
        let len = fuzz.below(600);
        let mut packet = fuzz.bytes(len);
        match fuzz.below(3) {
            // Pure garbage: any version nibble, any length.
            0 => {
                if let Some(first) = packet.first_mut() {
                    *first = (fuzz.below(16) as u8) << 4;
                }
            }
            // Plausible IPv4: valid ihl, wild total length and fragment bits.
            1 => {
                if packet.len() >= 20 {
                    packet[0] = 0x40 | (5 + fuzz.below(3)) as u8;
                    let total = fuzz.below(packet.len() + 10) as u16;
                    packet[2..4].copy_from_slice(&total.to_be_bytes());
                    let flags_offset = fuzz.next() as u16;
                    packet[6..8].copy_from_slice(&flags_offset.to_be_bytes());
                    packet[9] = fuzz.next() as u8;
                }
            }
            // Plausible IPv6: valid version, wild payload length and a next
            // header drawn from the extension set so the header walk runs.
            _ => {
                if packet.len() >= 40 {
                    packet[0] = 0x60;
                    let payload = fuzz.below(packet.len() + 10) as u16;
                    packet[4..6].copy_from_slice(&payload.to_be_bytes());
                    packet[6] = [0u8, 17, 43, 44, 60][fuzz.below(5)];
                }
            }
        }
        packet
    }

    /// Hostile fragment streams: no panic, the entry and byte caps hold, and
    /// any reassembled packet is self-consistent (version, length fields,
    /// IPv4 header checksum).
    #[test]
    fn hostile_fragments_never_panic_or_break_the_caps() {
        let mut fuzz = Fuzz::new(0xfeed_5eed);
        let cap = 16 * 1024;
        let entries = 8;
        for _ in 0..100 {
            let mut buffer = FragmentBuffer::new(entries, cap, Duration::from_secs(10));
            let now = Instant::now();
            for _ in 0..300 {
                let packet = random_packet(&mut fuzz);
                if let Assembled::Complete(out) = buffer.push(&packet, now) {
                    match out[0] >> 4 {
                        4 => {
                            let ihl = usize::from(out[0] & 0x0f) * 4;
                            assert_eq!(
                                usize::from(u16::from_be_bytes([out[2], out[3]])),
                                out.len(),
                                "IPv4 total length must describe the whole packet"
                            );
                            assert_eq!(header_checksum(&out[..ihl]), 0, "IPv4 checksum");
                        }
                        6 => assert_eq!(
                            usize::from(u16::from_be_bytes([out[4], out[5]])),
                            out.len() - 40,
                            "IPv6 payload length must describe the payload"
                        ),
                        version => panic!("reassembled a version {version} packet"),
                    }
                }
                // The byte budget covers payload, saved headers and every
                // entry's segment table: held() never leaves the cap.
                assert!(
                    buffer.held() <= cap,
                    "held {} bytes over the {cap}-byte cap: {:?}",
                    buffer.held(),
                    buffer
                        .entries
                        .iter()
                        .map(|entry| (
                            entry.data.len(),
                            entry.data.capacity(),
                            entry.header.as_ref().map(Vec::capacity),
                            entry.segments.capacity(),
                        ))
                        .collect::<Vec<_>>()
                );
                assert!(buffer.len() <= entries);
            }
        }
    }

    #[test]
    fn udp4_fragments_fit_the_mtu_and_reassemble() {
        for mtu in [576, 1280, 1500] {
            for len in [1, mtu - 28, mtu - 27, 3000, 65507] {
                let payload: Vec<u8> = (0..len).map(|index| (index % 251) as u8).collect();
                let mut fragments = Vec::new();
                let count =
                    fragment_udp4(SRC4, DST4, 40000, 9999, &payload, 0x1234, mtu, |fragment| {
                        fragments.push(fragment.to_vec());
                        true
                    })
                    .expect("fits");
                assert_eq!(count, fragments.len());
                let datagram = reassemble_udp4(&fragments, mtu, SRC4, DST4);
                assert_eq!(&datagram[8..], &payload[..], "mtu {mtu} len {len}");
                assert_eq!(
                    usize::from(u16::from_be_bytes([datagram[4], datagram[5]])),
                    8 + len,
                    "UDP length"
                );
            }
        }
    }

    /// Region check over the paths that allocate outside plain payload growth:
    /// saved headers (plain and with options, IPv4 and IPv6), the fixed
    /// segment table of new entries, poisoned placeholders and byte-pressure
    /// eviction. Small caps reach the refusal paths the 16 KiB fuzz never
    /// does.
    #[test]
    fn byte_cap_holds_across_caps_and_hostile_sequences() {
        let mut fuzz = Fuzz::new(0x5eed_0479);
        for cap in [1, 32, 100, 255, 256, 257, 300, 512, 1000, 4096, 16 * 1024] {
            let mut buffer = FragmentBuffer::new(4, cap, Duration::from_secs(10));
            let now = Instant::now();
            for _ in 0..400 {
                let id = fuzz.below(3) as u16;
                let offset = fuzz.below(2000) & !7;
                let payload_len = fuzz.below(64);
                let payload = fuzz.bytes(payload_len);
                let packet = match fuzz.below(5) {
                    0 => ipv4_fragment(id, offset, true, &payload),
                    1 => {
                        let options_len = 4 * fuzz.below(5);
                        let options = fuzz.bytes(options_len);
                        ipv4_fragment_with_options(id, offset, true, &options, &payload)
                    }
                    2 => ipv6_fragment(u32::from(id), offset, true, &payload),
                    3 => ipv4_fragment(id, offset, false, &payload),
                    // Past the 16-bit datagram length: the key is poisoned.
                    _ => ipv4_fragment(id, 65528, false, &payload),
                };
                let _ = buffer.push(&packet, now);
                assert!(
                    buffer.held() <= cap,
                    "cap {cap}: held {} after {:?}",
                    buffer.held(),
                    &packet[..packet.len().min(8)]
                );
            }
        }
    }
}
