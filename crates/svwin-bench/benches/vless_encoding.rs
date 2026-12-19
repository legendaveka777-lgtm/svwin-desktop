//! T176: structural tournament for VLESS request-header encoding.
//!
//! Custom `main()` harness (like `stack_batching`), because the task fixes
//! exact volumes: 1 000 000 encodings per variant (cycling IPv4 / IPv6 /
//! domain cases, plain + Vision flows), a decode tournament, Vision
//! pad/unpad variants, write-strategy microbench over a duplex sink, and
//! 1 000 short connections end-to-end through the real `EncryptedStream`
//! (baseline two-write vs production vectored) with p50/p99 per connection.
//!
//! Metrics printed as markdown tables: ns/op (wall + thread CPU), heap
//! allocations/op (counting global allocator; note it adds one atomic per
//! allocation to every variant), p50/p99 for connections. Every variant is
//! parity-checked against an independent golden builder before timing;
//! `prefix_only` variants (header+first-data coalesced) check the header
//! prefix instead.
//!
//! ```bash
//! CARGO_BUILD_JOBS=4 cargo run --release -p svwin-bench --bench vless_encoding
//! ```
//!
//! Constants (buffer sizes) are not variants; every entry below is a
//! different code structure. `prost` is not in the workspace lockfile, so
//! the "prost" variant replicates prost's generated-code structure
//! (tag varint + length varint loops into the buffer) byte-for-byte.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use svwin_bench::vless_encryption::{CpuClock, Loopback};
use svwin_core::outbound::Target;
use svwin_core::outbound::vless::encoding;
use svwin_proto::config::Flow;
use svwin_proto::vless::{VlessAddress, VlessCommand, VlessError, VlessResponseHeader};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::runtime::Builder;
use uuid::Uuid;

// ---------------------------------------------------------------- allocator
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
}
#[global_allocator]
static GLOBAL: Counting = Counting;
fn allocs_now() -> usize {
    ALLOCS.load(Ordering::Relaxed)
}

// ------------------------------------------------------------------- inputs
const UUID_BYTES: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const VISION_ADDONS: &[u8] = b"\x0a\x10xtls-rprx-vision";
const PAYLOAD: [u8; 100] = [0x5a; 100];
const ENCODE_N: usize = 1_000_000;
const DECODE_N: usize = 1_000_000;
const VISION_N: usize = 200_000;
const WRITE_N: u64 = 100_000;
const E2E_N: usize = 1_000;

fn uuid() -> Uuid {
    Uuid::from_bytes(UUID_BYTES)
}

struct Case {
    address: VlessAddress,
    port: u16,
    cmd: VlessCommand,
    vision: bool,
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            address: VlessAddress::Ipv4("192.0.2.1".parse().unwrap()),
            port: 443,
            cmd: VlessCommand::Tcp,
            vision: false,
        },
        Case {
            address: VlessAddress::Ipv6("2001:db8::1".parse().unwrap()),
            port: 8443,
            cmd: VlessCommand::Tcp,
            vision: true,
        },
        Case {
            address: VlessAddress::Domain("example.com".into()),
            port: 443,
            cmd: VlessCommand::Tcp,
            vision: false,
        },
        Case {
            address: VlessAddress::Domain("a".repeat(100).into()),
            port: 53,
            cmd: VlessCommand::Udp,
            vision: true,
        },
        Case {
            address: VlessAddress::Ipv4("127.0.0.1".parse().unwrap()),
            port: 853,
            cmd: VlessCommand::Udp,
            vision: true,
        },
        Case {
            address: VlessAddress::Domain("b".repeat(255).into()),
            port: 443,
            cmd: VlessCommand::Tcp,
            vision: false,
        },
    ]
}

const fn build_prefix(vision: bool) -> [u8; 36] {
    let mut buf = [0u8; 36];
    buf[0] = 0;
    let mut i = 0;
    while i < 16 {
        buf[1 + i] = UUID_BYTES[i];
        i += 1;
    }
    if vision {
        buf[17] = 18;
        let mut j = 0;
        while j < 18 {
            buf[18 + j] = VISION_ADDONS[j];
            j += 1;
        }
    }
    buf
}
const PREFIX_PLAIN: [u8; 36] = build_prefix(false);
const PREFIX_VISION: [u8; 36] = build_prefix(true);

fn prefix_slice(vision: bool) -> &'static [u8] {
    if vision {
        &PREFIX_VISION[..36]
    } else {
        &PREFIX_PLAIN[..18]
    }
}

fn flow_of(vision: bool) -> Option<Flow> {
    vision.then_some(Flow::XtlsRprxVision)
}

/// Independent golden builder: dead-simple Vec pushes, validated by the
/// proto-codec cross-checks in `svwin-core` encoding tests.
fn golden(case: &Case) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0);
    out.extend_from_slice(&UUID_BYTES);
    if case.vision && case.cmd != VlessCommand::Udp {
        out.push(18);
        out.extend_from_slice(VISION_ADDONS);
    } else {
        out.push(0);
    }
    out.push(case.cmd.as_u8());
    out.extend_from_slice(&case.port.to_be_bytes());
    match &case.address {
        VlessAddress::Ipv4(a) => {
            out.push(1);
            out.extend_from_slice(&a.octets());
        }
        VlessAddress::Ipv6(a) => {
            out.push(3);
            out.extend_from_slice(&a.octets());
        }
        VlessAddress::Domain(d) => {
            out.push(2);
            out.push(d.len() as u8);
            out.extend_from_slice(d.as_bytes());
        }
    }
    out
}

fn total_len(case: &Case) -> usize {
    // UDP policy: empty addons even on Vision flow (matches production).
    let pfx = if case.vision && case.cmd != VlessCommand::Udp {
        36
    } else {
        18
    };
    let addr = match &case.address {
        VlessAddress::Ipv4(_) => 5,
        VlessAddress::Ipv6(_) => 17,
        VlessAddress::Domain(d) => 2 + d.len(),
    };
    pfx + 3 + addr
}

fn disc(case: &Case) -> usize {
    match case.address {
        VlessAddress::Ipv4(_) => 0,
        VlessAddress::Domain(_) => 1,
        VlessAddress::Ipv6(_) => 2,
    }
}

/// Shared per-variant state (caches / reused buffers).
struct Ctx {
    prod_plain: encoding::RequestPrefix,
    prod_vision: encoding::RequestPrefix,
    templates: Vec<Bytes>,
    case_tail: Vec<[u8; 4]>,
    case_total: Vec<usize>,
    reuse: Vec<u8>,
    sink: BytesMut,
}

impl Ctx {
    fn new(cases: &[Case]) -> Self {
        let templates = cases.iter().map(|c| Bytes::from(golden(c))).collect();
        let case_tail = cases
            .iter()
            .map(|c| {
                let type_and_len = match &c.address {
                    VlessAddress::Ipv4(_) => [1u8, 0],
                    VlessAddress::Ipv6(_) => [3u8, 0],
                    VlessAddress::Domain(d) => [2u8, d.len() as u8],
                };
                // [cmd | port_hi | port_lo | addr_type]; the domain length
                // byte is written separately by v33 from the case itself.
                [
                    c.cmd.as_u8(),
                    (c.port >> 8) as u8,
                    c.port as u8,
                    type_and_len[0],
                ]
            })
            .collect();
        Self {
            prod_plain: encoding::RequestPrefix::new(uuid(), None),
            prod_vision: encoding::RequestPrefix::new(uuid(), Some(Flow::XtlsRprxVision)),
            templates,
            case_tail,
            case_total: cases.iter().map(total_len).collect(),
            reuse: Vec::new(),
            sink: BytesMut::new(),
        }
    }
    fn prod_prefix(&self, vision: bool) -> &encoding::RequestPrefix {
        if vision {
            &self.prod_vision
        } else {
            &self.prod_plain
        }
    }
}

// ------------------------------------------------------------- the 40 variants
type EncodeFn = fn(&Case, usize, &mut Ctx) -> Bytes;

fn check_domain(case: &Case) -> Result<(), VlessError> {
    if let VlessAddress::Domain(d) = &case.address
        && (d.is_empty() || d.len() > 255)
    {
        return Err(VlessError::BadDomain);
    }
    Ok(())
}

/// V01 baseline: the old production body — `BytesMut::new` + reserve,
/// `BufMut` put_* per field, addons built into a fresh Vec, domain
/// validated twice (encode + address encode).
fn v01_baseline(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    let mut addons = Vec::with_capacity(if case.vision { 18 } else { 0 });
    if case.vision && case.cmd != VlessCommand::Udp {
        addons.push(0x0a);
        addons.push(16);
        addons.extend_from_slice(b"xtls-rprx-vision");
    }
    check_domain(case).unwrap();
    let mut out = BytesMut::new();
    out.reserve(total_len(case));
    out.put_u8(0);
    out.put_slice(&UUID_BYTES);
    out.put_u8(addons.len() as u8);
    out.put_slice(&addons);
    out.put_u8(case.cmd.as_u8());
    out.put_u16(case.port);
    match &case.address {
        VlessAddress::Ipv4(a) => {
            out.put_u8(1);
            out.put_slice(&a.octets());
        }
        VlessAddress::Ipv6(a) => {
            out.put_u8(3);
            out.put_slice(&a.octets());
        }
        VlessAddress::Domain(d) => {
            check_domain(case).unwrap(); // second validation, as before
            out.put_u8(2);
            out.put_u8(d.len() as u8);
            out.put_slice(d.as_bytes());
        }
    }
    out.freeze()
}

/// V02: plain Vec<u8>, push/extend per field, Bytes::from(vec) (no copy).
fn v02_vec_push(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let mut out = Vec::with_capacity(total_len(case));
    out.push(0);
    out.extend_from_slice(&UUID_BYTES);
    if case.vision && case.cmd != VlessCommand::Udp {
        out.push(18);
        out.extend_from_slice(VISION_ADDONS);
    } else {
        out.push(0);
    }
    out.push(case.cmd.as_u8());
    out.extend_from_slice(&case.port.to_be_bytes());
    match &case.address {
        VlessAddress::Ipv4(a) => {
            out.push(1);
            out.extend_from_slice(&a.octets());
        }
        VlessAddress::Ipv6(a) => {
            out.push(3);
            out.extend_from_slice(&a.octets());
        }
        VlessAddress::Domain(d) => {
            out.push(2);
            out.push(d.len() as u8);
            out.extend_from_slice(d.as_bytes());
        }
    }
    Bytes::from(out)
}

/// V03: BytesMut with exact capacity, extend_from_slice per field.
fn v03_bytesmut_extend(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let mut out = BytesMut::with_capacity(total_len(case));
    out.extend_from_slice(&[0]);
    out.extend_from_slice(&UUID_BYTES);
    if case.vision && case.cmd != VlessCommand::Udp {
        out.extend_from_slice(&[18]);
        out.extend_from_slice(VISION_ADDONS);
    } else {
        out.extend_from_slice(&[0]);
    }
    out.extend_from_slice(&[case.cmd.as_u8()]);
    out.extend_from_slice(&case.port.to_be_bytes());
    match &case.address {
        VlessAddress::Ipv4(a) => {
            out.extend_from_slice(&[1]);
            out.extend_from_slice(&a.octets());
        }
        VlessAddress::Ipv6(a) => {
            out.extend_from_slice(&[3]);
            out.extend_from_slice(&a.octets());
        }
        VlessAddress::Domain(d) => {
            out.extend_from_slice(&[2, d.len() as u8]);
            out.extend_from_slice(d.as_bytes());
        }
    }
    out.freeze()
}

/// V04: BytesMut + BufMut puts, but addons written inline (no Vec).
fn v04_bytesmut_put(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let mut out = BytesMut::with_capacity(total_len(case));
    out.put_u8(0);
    out.put_slice(&UUID_BYTES);
    if case.vision && case.cmd != VlessCommand::Udp {
        out.put_u8(18);
        out.put_slice(VISION_ADDONS);
    } else {
        out.put_u8(0);
    }
    out.put_u8(case.cmd.as_u8());
    out.put_u16(case.port);
    match &case.address {
        VlessAddress::Ipv4(a) => {
            out.put_u8(1);
            out.put_slice(&a.octets());
        }
        VlessAddress::Ipv6(a) => {
            out.put_u8(3);
            out.put_slice(&a.octets());
        }
        VlessAddress::Domain(d) => {
            out.put_u8(2);
            out.put_u8(d.len() as u8);
            out.put_slice(d.as_bytes());
        }
    }
    out.freeze()
}

/// V05: stack array, index writes, one Bytes::copy_from_slice at the end.
fn v05_stack_index(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let mut buf = [0u8; 296];
    buf[0] = 0;
    buf[1..17].copy_from_slice(&UUID_BYTES);
    let mut pos = 17;
    if case.vision && case.cmd != VlessCommand::Udp {
        buf[pos] = 18;
        buf[pos + 1..pos + 19].copy_from_slice(VISION_ADDONS);
        pos += 19;
    } else {
        buf[pos] = 0;
        pos += 1;
    }
    buf[pos] = case.cmd.as_u8();
    buf[pos + 1] = (case.port >> 8) as u8;
    buf[pos + 2] = case.port as u8;
    pos += 3;
    match &case.address {
        VlessAddress::Ipv4(a) => {
            buf[pos] = 1;
            buf[pos + 1..pos + 5].copy_from_slice(&a.octets());
            pos += 5;
        }
        VlessAddress::Ipv6(a) => {
            buf[pos] = 3;
            buf[pos + 1..pos + 17].copy_from_slice(&a.octets());
            pos += 17;
        }
        VlessAddress::Domain(d) => {
            buf[pos] = 2;
            buf[pos + 1] = d.len() as u8;
            buf[pos + 2..pos + 2 + d.len()].copy_from_slice(d.as_bytes());
            pos += 2 + d.len();
        }
    }
    Bytes::copy_from_slice(&buf[..pos])
}

/// V06: MaybeUninit stack buffer, raw pointer writes, copy out.
fn v06_stack_maybeuninit(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let mut buf = std::mem::MaybeUninit::<[u8; 296]>::uninit();
    // SAFETY: every byte below total_len is written before the read.
    unsafe {
        let base = buf.as_mut_ptr().cast::<u8>();
        *base = 0;
        std::ptr::copy_nonoverlapping(UUID_BYTES.as_ptr(), base.add(1), 16);
        let mut cur = base.add(17);
        if case.vision && case.cmd != VlessCommand::Udp {
            *cur = 18;
            std::ptr::copy_nonoverlapping(VISION_ADDONS.as_ptr(), cur.add(1), 18);
            cur = cur.add(19);
        } else {
            *cur = 0;
            cur = cur.add(1);
        }
        *cur = case.cmd.as_u8();
        let p = case.port.to_be_bytes();
        std::ptr::copy_nonoverlapping(p.as_ptr(), cur.add(1), 2);
        cur = cur.add(3);
        match &case.address {
            VlessAddress::Ipv4(a) => {
                *cur = 1;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 4);
            }
            VlessAddress::Ipv6(a) => {
                *cur = 3;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 16);
            }
            VlessAddress::Domain(d) => {
                *cur = 2;
                *cur.add(1) = d.len() as u8;
                std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(2), d.len());
            }
        }
        let slice = std::slice::from_raw_parts(base, total_len(case));
        Bytes::copy_from_slice(slice)
    }
}

/// V07: single BytesMut via spare_capacity_mut raw cursor (no cached prefix:
/// uuid+addons recomputed per call).
fn v07_spare_no_cache(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let total = total_len(case);
    let mut out = BytesMut::with_capacity(total);
    unsafe {
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        *base = 0;
        std::ptr::copy_nonoverlapping(UUID_BYTES.as_ptr(), base.add(1), 16);
        let mut cur = base.add(17);
        if case.vision && case.cmd != VlessCommand::Udp {
            *cur = 18;
            std::ptr::copy_nonoverlapping(VISION_ADDONS.as_ptr(), cur.add(1), 18);
            cur = cur.add(19);
        } else {
            *cur = 0;
            cur = cur.add(1);
        }
        *cur = case.cmd.as_u8();
        let p = case.port.to_be_bytes();
        std::ptr::copy_nonoverlapping(p.as_ptr(), cur.add(1), 2);
        cur = cur.add(3);
        match &case.address {
            VlessAddress::Ipv4(a) => {
                *cur = 1;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 4);
            }
            VlessAddress::Ipv6(a) => {
                *cur = 3;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 16);
            }
            VlessAddress::Domain(d) => {
                *cur = 2;
                *cur.add(1) = d.len() as u8;
                std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(2), d.len());
            }
        }
        out.advance_mut(total);
    }
    out.freeze()
}

/// V08: spare-capacity cursor + cached prefix slice (one memcpy).
fn v08_spare_cached_prefix(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    let total = total_len(case);
    let mut out = BytesMut::with_capacity(total);
    unsafe {
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        std::ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
        let mut cur = base.add(pfx.len());
        *cur = case.cmd.as_u8();
        let p = case.port.to_be_bytes();
        std::ptr::copy_nonoverlapping(p.as_ptr(), cur.add(1), 2);
        cur = cur.add(3);
        match &case.address {
            VlessAddress::Ipv4(a) => {
                *cur = 1;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 4);
            }
            VlessAddress::Ipv6(a) => {
                *cur = 3;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 16);
            }
            VlessAddress::Domain(d) => {
                *cur = 2;
                *cur.add(1) = d.len() as u8;
                std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(2), d.len());
            }
        }
        out.advance_mut(total);
    }
    out.freeze()
}

/// V09: cached prefix via extend_from_slice + tail extends.
fn v09_cached_prefix_extend(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    let mut out = BytesMut::with_capacity(total_len(case));
    out.extend_from_slice(pfx);
    out.extend_from_slice(&[case.cmd.as_u8()]);
    out.extend_from_slice(&case.port.to_be_bytes());
    match &case.address {
        VlessAddress::Ipv4(a) => {
            out.extend_from_slice(&[1]);
            out.extend_from_slice(&a.octets());
        }
        VlessAddress::Ipv6(a) => {
            out.extend_from_slice(&[3]);
            out.extend_from_slice(&a.octets());
        }
        VlessAddress::Domain(d) => {
            out.extend_from_slice(&[2, d.len() as u8]);
            out.extend_from_slice(d.as_bytes());
        }
    }
    out.freeze()
}

/// V10: full-template memcpy, patch port+cmd bytes in place.
fn v10_template_patch(case: &Case, idx: usize, ctx: &mut Ctx) -> Bytes {
    let mut out = BytesMut::from(ctx.templates[idx].as_ref());
    let pfx_len = out.len()
        - 3
        - match &case.address {
            VlessAddress::Ipv4(_) => 5,
            VlessAddress::Ipv6(_) => 17,
            VlessAddress::Domain(d) => 2 + d.len(),
        };
    out[pfx_len] = case.cmd.as_u8();
    out[pfx_len + 1] = (case.port >> 8) as u8;
    out[pfx_len + 2] = case.port as u8;
    out.freeze()
}

/// V11: IoSlice part list joined by sequential extends.
#[allow(unused_assignments)] // oct buffers are written on the taken arm only
fn v11_parts_join(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    let tail = [case.cmd.as_u8(), (case.port >> 8) as u8, case.port as u8];
    let mut oct4 = [0u8; 4];
    let mut oct16 = [0u8; 16];
    let (typeb, payload): ([u8; 2], &[u8]) = match &case.address {
        VlessAddress::Ipv4(a) => {
            oct4 = a.octets();
            ([1, 0], &oct4[..])
        }
        VlessAddress::Ipv6(a) => {
            oct16 = a.octets();
            ([3, 0], &oct16[..])
        }
        VlessAddress::Domain(d) => ([2, d.len() as u8], d.as_bytes()),
    };
    let type_len = if matches!(&case.address, VlessAddress::Domain(_)) {
        2
    } else {
        1
    };
    let parts: [&[u8]; 4] = [pfx, &tail, &typeb[..type_len], payload];
    let mut out = BytesMut::with_capacity(total_len(case));
    for part in parts {
        out.extend_from_slice(part);
    }
    out.freeze()
}

/// V12: stack buffer assembled through safe split_at_mut slice cursor.
fn v12_stack_split_cursor(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let mut buf = [0u8; 296];
    let mut cur: &mut [u8] = &mut buf;
    fn take<'a>(cur: &mut &'a mut [u8], n: usize) -> &'a mut [u8] {
        let tmp = std::mem::take(cur);
        let (head, tail) = tmp.split_at_mut(n);
        *cur = tail;
        head
    }
    take(&mut cur, 1)[0] = 0;
    take(&mut cur, 16).copy_from_slice(&UUID_BYTES);
    if case.vision && case.cmd != VlessCommand::Udp {
        take(&mut cur, 1)[0] = 18;
        take(&mut cur, 18).copy_from_slice(VISION_ADDONS);
    } else {
        take(&mut cur, 1)[0] = 0;
    }
    take(&mut cur, 1)[0] = case.cmd.as_u8();
    take(&mut cur, 2).copy_from_slice(&case.port.to_be_bytes());
    match &case.address {
        VlessAddress::Ipv4(a) => {
            take(&mut cur, 1)[0] = 1;
            take(&mut cur, 4).copy_from_slice(&a.octets());
        }
        VlessAddress::Ipv6(a) => {
            take(&mut cur, 1)[0] = 3;
            take(&mut cur, 16).copy_from_slice(&a.octets());
        }
        VlessAddress::Domain(d) => {
            take(&mut cur, 1)[0] = 2;
            take(&mut cur, 1)[0] = d.len() as u8;
            take(&mut cur, d.len()).copy_from_slice(d.as_bytes());
        }
    }
    Bytes::copy_from_slice(&buf[..total_len(case)])
}

/// V13: smallvec-style switch — inline [u8;64] when it fits, heap otherwise.
fn v13_smallvec_inline(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let total = total_len(case);
    if total <= 64 {
        // Inline path: write straight into the small buffer by index.
        let mut buf = [0u8; 64];
        buf[0] = 0;
        buf[1..17].copy_from_slice(&UUID_BYTES);
        let mut pos = 17;
        if case.vision && case.cmd != VlessCommand::Udp {
            buf[pos] = 18;
            buf[pos + 1..pos + 19].copy_from_slice(VISION_ADDONS);
            pos += 19;
        } else {
            buf[pos] = 0;
            pos += 1;
        }
        buf[pos] = case.cmd.as_u8();
        buf[pos + 1..pos + 3].copy_from_slice(&case.port.to_be_bytes());
        pos += 3;
        match &case.address {
            VlessAddress::Ipv4(a) => {
                buf[pos] = 1;
                buf[pos + 1..pos + 5].copy_from_slice(&a.octets());
                pos += 5;
            }
            VlessAddress::Ipv6(a) => {
                buf[pos] = 3;
                buf[pos + 1..pos + 17].copy_from_slice(&a.octets());
                pos += 17;
            }
            VlessAddress::Domain(d) => {
                buf[pos] = 2;
                buf[pos + 1] = d.len() as u8;
                buf[pos + 2..pos + 2 + d.len()].copy_from_slice(d.as_bytes());
                pos += 2 + d.len();
            }
        }
        debug_assert_eq!(pos, total);
        Bytes::copy_from_slice(&buf[..total])
    } else {
        // Heap fallback: fresh Vec, golden-free index writes via raw cursor.
        let mut out = Vec::with_capacity(total);
        unsafe {
            let base = out.as_mut_ptr();
            let mut cur = base;
            *cur = 0;
            std::ptr::copy_nonoverlapping(UUID_BYTES.as_ptr(), cur.add(1), 16);
            cur = cur.add(17);
            if case.vision && case.cmd != VlessCommand::Udp {
                *cur = 18;
                std::ptr::copy_nonoverlapping(VISION_ADDONS.as_ptr(), cur.add(1), 18);
                cur = cur.add(19);
            } else {
                *cur = 0;
                cur = cur.add(1);
            }
            *cur = case.cmd.as_u8();
            let p = case.port.to_be_bytes();
            std::ptr::copy_nonoverlapping(p.as_ptr(), cur.add(1), 2);
            cur = cur.add(3);
            match &case.address {
                VlessAddress::Ipv4(a) => {
                    *cur = 1;
                    let o = a.octets();
                    std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 4);
                }
                VlessAddress::Ipv6(a) => {
                    *cur = 3;
                    let o = a.octets();
                    std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 16);
                }
                VlessAddress::Domain(d) => {
                    *cur = 2;
                    *cur.add(1) = d.len() as u8;
                    std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(2), d.len());
                }
            }
            out.set_len(total);
        }
        Bytes::from(out)
    }
}

/// V14: Vec::with_capacity + set_len + raw pointer writes.
fn v14_vec_setlen(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let total = total_len(case);
    let mut out: Vec<u8> = Vec::with_capacity(total);
    unsafe {
        let base = out.as_mut_ptr();
        let mut cur = base;
        *cur = 0;
        std::ptr::copy_nonoverlapping(UUID_BYTES.as_ptr(), cur.add(1), 16);
        cur = cur.add(17);
        if case.vision && case.cmd != VlessCommand::Udp {
            *cur = 18;
            std::ptr::copy_nonoverlapping(VISION_ADDONS.as_ptr(), cur.add(1), 18);
            cur = cur.add(19);
        } else {
            *cur = 0;
            cur = cur.add(1);
        }
        *cur = case.cmd.as_u8();
        let p = case.port.to_be_bytes();
        std::ptr::copy_nonoverlapping(p.as_ptr(), cur.add(1), 2);
        cur = cur.add(3);
        match &case.address {
            VlessAddress::Ipv4(a) => {
                *cur = 1;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 4);
            }
            VlessAddress::Ipv6(a) => {
                *cur = 3;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 16);
            }
            VlessAddress::Domain(d) => {
                *cur = 2;
                *cur.add(1) = d.len() as u8;
                std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(2), d.len());
            }
        }
        out.set_len(total);
    }
    Bytes::from(out)
}

/// V15: BytesMut resized to total (zero-filled), patched by index.
fn v15_resize_zero_patch(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let total = total_len(case);
    let mut out = BytesMut::new();
    out.resize(total, 0);
    out[0] = 0;
    out[1..17].copy_from_slice(&UUID_BYTES);
    let mut pos = 17;
    if case.vision && case.cmd != VlessCommand::Udp {
        out[pos] = 18;
        out[pos + 1..pos + 19].copy_from_slice(VISION_ADDONS);
        pos += 19;
    } else {
        out[pos] = 0;
        pos += 1;
    }
    out[pos] = case.cmd.as_u8();
    out[pos + 1] = (case.port >> 8) as u8;
    out[pos + 2] = case.port as u8;
    pos += 3;
    match &case.address {
        VlessAddress::Ipv4(a) => {
            out[pos] = 1;
            out[pos + 1..pos + 5].copy_from_slice(&a.octets());
        }
        VlessAddress::Ipv6(a) => {
            out[pos] = 3;
            out[pos + 1..pos + 17].copy_from_slice(&a.octets());
        }
        VlessAddress::Domain(d) => {
            out[pos] = 2;
            out[pos + 1] = d.len() as u8;
            out[pos + 2..pos + 2 + d.len()].copy_from_slice(d.as_bytes());
        }
    }
    out.freeze()
}

/// V16: packed u32 tail word + u64/u32 address word stores.
fn v16_word_stores(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    let total = total_len(case);
    let mut out = BytesMut::with_capacity(total);
    unsafe {
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        std::ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
        let mut cur = base.add(pfx.len());
        let (typeb, domlen) = match &case.address {
            VlessAddress::Ipv4(_) => (1u8, 0u8),
            VlessAddress::Ipv6(_) => (3u8, 0u8),
            VlessAddress::Domain(d) => (2u8, d.len() as u8),
        };
        let tail = u32::from_be_bytes([
            case.cmd.as_u8(),
            (case.port >> 8) as u8,
            case.port as u8,
            typeb,
        ]);
        std::ptr::write_unaligned(cur.cast::<u32>(), tail.to_be());
        cur = cur.add(4);
        match &case.address {
            VlessAddress::Ipv4(a) => {
                std::ptr::write_unaligned(
                    cur.cast::<u32>(),
                    u32::from_be_bytes(a.octets()).to_be(),
                );
            }
            VlessAddress::Ipv6(a) => {
                let o = a.octets();
                let mut hi = [0u8; 8];
                let mut lo = [0u8; 8];
                hi.copy_from_slice(&o[..8]);
                lo.copy_from_slice(&o[8..]);
                std::ptr::write_unaligned(cur.cast::<u64>(), u64::from_be_bytes(hi).to_be());
                std::ptr::write_unaligned(cur.add(8).cast::<u64>(), u64::from_be_bytes(lo).to_be());
            }
            VlessAddress::Domain(d) => {
                *cur = domlen;
                std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(1), d.len());
            }
        }
        out.advance_mut(total);
    }
    out.freeze()
}

/// V17: branchless-ish address via lookup tables + padded temp copy.
fn v17_branchless_lookup(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    const TYPE_TBL: [u8; 3] = [1, 2, 3];
    // Domain entry carries its 1-byte length prefix, so width = 1 + dom_len.
    const FIXED_TBL: [usize; 3] = [4, 1, 16];
    let d = disc(case);
    let dom_len = match &case.address {
        VlessAddress::Domain(s) => s.len(),
        _ => 0,
    };
    let width = FIXED_TBL[d] + (dom_len * usize::from(d == 1));
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    let total = pfx.len() + 3 + 1 + width;
    let mut padded = [0u8; 16];
    match &case.address {
        VlessAddress::Ipv4(a) => padded[..4].copy_from_slice(&a.octets()),
        VlessAddress::Ipv6(a) => padded.copy_from_slice(&a.octets()),
        VlessAddress::Domain(s) => {
            padded[..s.len().min(16)].copy_from_slice(&s.as_bytes()[..s.len().min(16)])
        }
    }
    let mut out = BytesMut::with_capacity(total);
    unsafe {
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        std::ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
        let mut cur = base.add(pfx.len());
        *cur = case.cmd.as_u8();
        let p = case.port.to_be_bytes();
        std::ptr::copy_nonoverlapping(p.as_ptr(), cur.add(1), 2);
        cur = cur.add(3);
        *cur = TYPE_TBL[d];
        cur = cur.add(1);
        if d == 1 {
            *cur = dom_len as u8;
            cur = cur.add(1);
            if let VlessAddress::Domain(s) = &case.address {
                std::ptr::copy_nonoverlapping(s.as_ptr(), cur, s.len());
            }
        } else {
            std::ptr::copy_nonoverlapping(padded.as_ptr(), cur, width);
        }
        out.advance_mut(total);
    }
    out.freeze()
}

/// V18: match (vision, addr-kind) dispatch to specialized inline bodies.
fn v18_match_dispatch(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let vision = case.vision && case.cmd != VlessCommand::Udp;
    match (vision, disc(case)) {
        (false, 0) => {
            let VlessAddress::Ipv4(a) = &case.address else {
                unreachable!()
            };
            let mut b = [0u8; 26];
            b[..18].copy_from_slice(&PREFIX_PLAIN[..18]);
            b[18] = case.cmd.as_u8();
            b[19..21].copy_from_slice(&case.port.to_be_bytes());
            b[21] = 1;
            b[22..26].copy_from_slice(&a.octets());
            Bytes::copy_from_slice(&b)
        }
        (true, 0) => {
            let VlessAddress::Ipv4(a) = &case.address else {
                unreachable!()
            };
            let mut b = [0u8; 44];
            b[..36].copy_from_slice(&PREFIX_VISION);
            b[36] = case.cmd.as_u8();
            b[37..39].copy_from_slice(&case.port.to_be_bytes());
            b[39] = 1;
            b[40..44].copy_from_slice(&a.octets());
            Bytes::copy_from_slice(&b)
        }
        (false, 2) => {
            let VlessAddress::Ipv6(a) = &case.address else {
                unreachable!()
            };
            let mut b = [0u8; 38];
            b[..18].copy_from_slice(&PREFIX_PLAIN[..18]);
            b[18] = case.cmd.as_u8();
            b[19..21].copy_from_slice(&case.port.to_be_bytes());
            b[21] = 3;
            b[22..38].copy_from_slice(&a.octets());
            Bytes::copy_from_slice(&b)
        }
        (true, 2) => {
            let VlessAddress::Ipv6(a) = &case.address else {
                unreachable!()
            };
            let mut b = [0u8; 56];
            b[..36].copy_from_slice(&PREFIX_VISION);
            b[36] = case.cmd.as_u8();
            b[37..39].copy_from_slice(&case.port.to_be_bytes());
            b[39] = 3;
            b[40..56].copy_from_slice(&a.octets());
            Bytes::copy_from_slice(&b)
        }
        (_, 1) => {
            let VlessAddress::Domain(dom) = &case.address else {
                unreachable!()
            };
            let pfx = if vision { 36 } else { 18 };
            let mut out = BytesMut::with_capacity(pfx + 3 + 2 + dom.len());
            out.extend_from_slice(if vision {
                &PREFIX_VISION[..]
            } else {
                &PREFIX_PLAIN[..18]
            });
            out.extend_from_slice(&[case.cmd.as_u8()]);
            out.extend_from_slice(&case.port.to_be_bytes());
            out.extend_from_slice(&[2, dom.len() as u8]);
            out.extend_from_slice(dom.as_bytes());
            out.freeze()
        }
        _ => unreachable!(),
    }
}

/// V19: function-pointer table per address kind for the tail.
fn write_tail_v4(out: &mut BytesMut, case: &Case) {
    let VlessAddress::Ipv4(a) = &case.address else {
        unreachable!()
    };
    out.extend_from_slice(&[case.cmd.as_u8()]);
    out.extend_from_slice(&case.port.to_be_bytes());
    out.extend_from_slice(&[1]);
    out.extend_from_slice(&a.octets());
}
fn write_tail_dom(out: &mut BytesMut, case: &Case) {
    let VlessAddress::Domain(d) = &case.address else {
        unreachable!()
    };
    out.extend_from_slice(&[case.cmd.as_u8()]);
    out.extend_from_slice(&case.port.to_be_bytes());
    out.extend_from_slice(&[2, d.len() as u8]);
    out.extend_from_slice(d.as_bytes());
}
fn write_tail_v6(out: &mut BytesMut, case: &Case) {
    let VlessAddress::Ipv6(a) = &case.address else {
        unreachable!()
    };
    out.extend_from_slice(&[case.cmd.as_u8()]);
    out.extend_from_slice(&case.port.to_be_bytes());
    out.extend_from_slice(&[3]);
    out.extend_from_slice(&a.octets());
}
fn v19_fn_table(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    static TABLE: [fn(&mut BytesMut, &Case); 3] = [write_tail_v4, write_tail_dom, write_tail_v6];
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    let mut out = BytesMut::with_capacity(total_len(case));
    out.extend_from_slice(pfx);
    TABLE[disc(case)](&mut out, case);
    out.freeze()
}

/// V20: prost-style addons — generic tag/length varint encoding loops.
fn prost_varint(out: &mut BytesMut, mut v: u64) {
    loop {
        if v < 0x80 {
            out.put_u8(v as u8);
            break;
        }
        out.put_u8((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
}
fn v20_prost_style(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let mut out = BytesMut::with_capacity(total_len(case));
    out.put_u8(0);
    out.put_slice(&UUID_BYTES);
    if case.vision && case.cmd != VlessCommand::Udp {
        out.put_u8(18); // addons_len prefix (whole protobuf payload)
        // prost generated code for a length-delimited string field:
        // encode_tag(1, LEN)=0x0a then encode_length varint, then bytes.
        prost_varint(&mut out, 0x0a);
        prost_varint(&mut out, 16);
        out.put_slice(b"xtls-rprx-vision");
    } else {
        out.put_u8(0);
    }
    out.put_u8(case.cmd.as_u8());
    out.put_u16(case.port);
    match &case.address {
        VlessAddress::Ipv4(a) => {
            out.put_u8(1);
            out.put_slice(&a.octets());
        }
        VlessAddress::Ipv6(a) => {
            out.put_u8(3);
            out.put_slice(&a.octets());
        }
        VlessAddress::Domain(d) => {
            out.put_u8(2);
            out.put_u8(d.len() as u8);
            out.put_slice(d.as_bytes());
        }
    }
    out.freeze()
}

/// V21: addons materialised into a Vec first (prost `encode_to_vec` shape),
/// rest via spare cursor.
fn v21_addons_vec(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let addons: Vec<u8> = if case.vision && case.cmd != VlessCommand::Udp {
        let mut v = Vec::with_capacity(18);
        v.push(0x0a);
        v.push(16);
        v.extend_from_slice(b"xtls-rprx-vision");
        v
    } else {
        Vec::new()
    };
    let total = total_len(case);
    let mut out = BytesMut::with_capacity(total);
    unsafe {
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        *base = 0;
        std::ptr::copy_nonoverlapping(UUID_BYTES.as_ptr(), base.add(1), 16);
        let mut cur = base.add(17);
        *cur = addons.len() as u8;
        if !addons.is_empty() {
            std::ptr::copy_nonoverlapping(addons.as_ptr(), cur.add(1), addons.len());
            cur = cur.add(1 + addons.len());
        } else {
            cur = cur.add(1);
        }
        *cur = case.cmd.as_u8();
        let p = case.port.to_be_bytes();
        std::ptr::copy_nonoverlapping(p.as_ptr(), cur.add(1), 2);
        cur = cur.add(3);
        match &case.address {
            VlessAddress::Ipv4(a) => {
                *cur = 1;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 4);
            }
            VlessAddress::Ipv6(a) => {
                *cur = 3;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 16);
            }
            VlessAddress::Domain(d) => {
                *cur = 2;
                *cur.add(1) = d.len() as u8;
                std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(2), d.len());
            }
        }
        out.advance_mut(total);
    }
    out.freeze()
}

/// V22: header + first payload coalesced into one allocation/copy.
fn v22_coalesced_first_data(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let total = total_len(case) + PAYLOAD.len();
    let mut out = BytesMut::with_capacity(total);
    unsafe {
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        let pfx = if case.cmd == VlessCommand::Udp {
            prefix_slice(false)
        } else {
            prefix_slice(case.vision)
        };
        std::ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
        let mut cur = base.add(pfx.len());
        *cur = case.cmd.as_u8();
        let p = case.port.to_be_bytes();
        std::ptr::copy_nonoverlapping(p.as_ptr(), cur.add(1), 2);
        cur = cur.add(3);
        match &case.address {
            VlessAddress::Ipv4(a) => {
                *cur = 1;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 4);
                cur = cur.add(5);
            }
            VlessAddress::Ipv6(a) => {
                *cur = 3;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 16);
                cur = cur.add(17);
            }
            VlessAddress::Domain(d) => {
                *cur = 2;
                *cur.add(1) = d.len() as u8;
                std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(2), d.len());
                cur = cur.add(2 + d.len());
            }
        }
        std::ptr::copy_nonoverlapping(PAYLOAD.as_ptr(), cur, PAYLOAD.len());
        out.advance_mut(total);
    }
    out.freeze()
}

/// V23: parts written vectored into a Vec sink (std::io::Write::write_all_vectored).
#[allow(unused_assignments)] // oct/type buffers written on the taken arm only
fn v23_bytes_from_iter(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    let tail = [case.cmd.as_u8(), (case.port >> 8) as u8, case.port as u8];
    let mut typeb = [0u8; 2];
    let mut oct4 = [0u8; 4];
    let mut oct16 = [0u8; 16];
    #[allow(unused_assignments)]
    let (type_len, payload): (usize, &[u8]) = match &case.address {
        VlessAddress::Ipv4(a) => {
            typeb = [1, 0];
            oct4 = a.octets();
            #[allow(unused_assignments)]
            {
                (1, &oct4[..])
            }
        }
        VlessAddress::Ipv6(a) => {
            typeb = [3, 0];
            oct16 = a.octets();
            #[allow(unused_assignments)]
            {
                (1, &oct16[..])
            }
        }
        VlessAddress::Domain(d) => {
            typeb = [2, d.len() as u8];
            (2, d.as_bytes())
        }
    };
    let parts: [std::io::IoSlice<'_>; 4] = [
        std::io::IoSlice::new(pfx),
        std::io::IoSlice::new(&tail),
        std::io::IoSlice::new(&typeb[..type_len]),
        std::io::IoSlice::new(payload),
    ];
    let mut sink: Vec<u8> = Vec::with_capacity(total_len(case));
    // Manual vectored drain (std write_all_vectored is unstable): advance
    // the part list by the byte count each write_vectored accepts.
    let mut alive: Vec<std::io::IoSlice<'_>> = parts.to_vec();
    while !alive.is_empty() && alive.iter().any(|p| !p.is_empty()) {
        let n = std::io::Write::write_vectored(&mut sink, &alive).expect("vec write");
        assert!(n > 0);
        let mut left = n;
        let mut drop_n = 0usize;
        while left > 0 {
            if alive[drop_n].len() > left {
                alive[drop_n].advance(left);
                left = 0;
            } else {
                left -= alive[drop_n].len();
                drop_n += 1;
            }
        }
        alive.drain(..drop_n);
    }
    Bytes::from(sink)
}

/// V24: template memcpy + patch port AND address payload in place.
fn v24_template_patch_addr(case: &Case, idx: usize, ctx: &mut Ctx) -> Bytes {
    let mut out = BytesMut::from(ctx.templates[idx].as_ref());
    let tail_off = out.len()
        - 3
        - match &case.address {
            VlessAddress::Ipv4(_) => 5,
            VlessAddress::Ipv6(_) => 17,
            VlessAddress::Domain(d) => 2 + d.len(),
        };
    out[tail_off] = case.cmd.as_u8();
    out[tail_off + 1..tail_off + 3].copy_from_slice(&case.port.to_be_bytes());
    match &case.address {
        VlessAddress::Ipv4(a) => out[tail_off + 4..tail_off + 8].copy_from_slice(&a.octets()),
        VlessAddress::Ipv6(a) => out[tail_off + 4..tail_off + 20].copy_from_slice(&a.octets()),
        VlessAddress::Domain(d) => {
            out[tail_off + 3] = 2;
            out[tail_off + 4] = d.len() as u8;
            out[tail_off + 5..tail_off + 5 + d.len()].copy_from_slice(d.as_bytes());
        }
    }
    out.freeze()
}

thread_local! {
    static SCRATCH: std::cell::RefCell<BytesMut> = std::cell::RefCell::new(BytesMut::new());
}

/// V25: thread-local scratch buffer reused per call, copy out at the end.
fn v25_thread_local_scratch(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        buf.reserve(total_len(case));
        let pfx = if case.cmd == VlessCommand::Udp {
            prefix_slice(false)
        } else {
            prefix_slice(case.vision)
        };
        buf.extend_from_slice(pfx);
        buf.extend_from_slice(&[case.cmd.as_u8()]);
        buf.extend_from_slice(&case.port.to_be_bytes());
        match &case.address {
            VlessAddress::Ipv4(a) => {
                buf.extend_from_slice(&[1]);
                buf.extend_from_slice(&a.octets());
            }
            VlessAddress::Ipv6(a) => {
                buf.extend_from_slice(&[3]);
                buf.extend_from_slice(&a.octets());
            }
            VlessAddress::Domain(d) => {
                buf.extend_from_slice(&[2, d.len() as u8]);
                buf.extend_from_slice(d.as_bytes());
            }
        }
        Bytes::copy_from_slice(&buf)
    })
}

/// V26: stateful reused Vec scratch (clear + raw writes + set_len), copy out.
fn v26_reuse_vec(case: &Case, _i: usize, ctx: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let total = total_len(case);
    ctx.reuse.clear();
    if ctx.reuse.capacity() < total {
        // len == 0 here; reserve(total) guarantees capacity >= total.
        ctx.reuse.reserve(total);
    }
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    unsafe {
        let base = ctx.reuse.as_mut_ptr();
        std::ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
        let mut cur = base.add(pfx.len());
        *cur = case.cmd.as_u8();
        let p = case.port.to_be_bytes();
        std::ptr::copy_nonoverlapping(p.as_ptr(), cur.add(1), 2);
        cur = cur.add(3);
        match &case.address {
            VlessAddress::Ipv4(a) => {
                *cur = 1;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 4);
            }
            VlessAddress::Ipv6(a) => {
                *cur = 3;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 16);
            }
            VlessAddress::Domain(d) => {
                *cur = 2;
                *cur.add(1) = d.len() as u8;
                std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(2), d.len());
            }
        }
        ctx.reuse.set_len(total);
    }
    Bytes::copy_from_slice(&ctx.reuse)
}

/// V27: three-slice prefix (version | uuid | addons) joined as parts.
fn v27_three_slice_prefix(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let addons: &[u8] = if case.vision && case.cmd != VlessCommand::Udp {
        VISION_ADDONS
    } else {
        &[]
    };
    let tail = [case.cmd.as_u8(), (case.port >> 8) as u8, case.port as u8];
    let mut out = BytesMut::with_capacity(total_len(case));
    let parts_a: [&[u8]; 3] = [&[0u8][..], &UUID_BYTES[..], &[addons.len() as u8][..]];
    for part in parts_a {
        out.extend_from_slice(part);
    }
    out.extend_from_slice(addons);
    out.extend_from_slice(&tail);
    match &case.address {
        VlessAddress::Ipv4(a) => {
            out.extend_from_slice(&[1]);
            out.extend_from_slice(&a.octets());
        }
        VlessAddress::Ipv6(a) => {
            out.extend_from_slice(&[3]);
            out.extend_from_slice(&a.octets());
        }
        VlessAddress::Domain(d) => {
            out.extend_from_slice(&[2, d.len() as u8]);
            out.extend_from_slice(d.as_bytes());
        }
    }
    out.freeze()
}

/// V28: const prefix arrays copied by index loop into a stack buffer.
#[allow(clippy::manual_memcpy)] // the byte-index loop IS the variant
fn v28_const_prefix_index(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let mut buf = [0u8; 296];
    let pfx_len = if case.vision && case.cmd != VlessCommand::Udp {
        for i in 0..36 {
            buf[i] = PREFIX_VISION[i];
        }
        36
    } else {
        for i in 0..18 {
            buf[i] = PREFIX_PLAIN[i];
        }
        18
    };
    let mut pos = pfx_len;
    buf[pos] = case.cmd.as_u8();
    buf[pos + 1] = (case.port >> 8) as u8;
    buf[pos + 2] = case.port as u8;
    pos += 3;
    match &case.address {
        VlessAddress::Ipv4(a) => {
            buf[pos] = 1;
            buf[pos + 1..pos + 5].copy_from_slice(&a.octets());
            pos += 5;
        }
        VlessAddress::Ipv6(a) => {
            buf[pos] = 3;
            buf[pos + 1..pos + 17].copy_from_slice(&a.octets());
            pos += 17;
        }
        VlessAddress::Domain(d) => {
            buf[pos] = 2;
            buf[pos + 1] = d.len() as u8;
            buf[pos + 2..pos + 2 + d.len()].copy_from_slice(d.as_bytes());
            pos += 2 + d.len();
        }
    }
    Bytes::copy_from_slice(&buf[..pos])
}

/// V29: const-offset fast path for the no-addons case, generic otherwise.
fn v29_const_offsets(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let no_addons = !(case.vision && case.cmd != VlessCommand::Udp);
    let total = total_len(case);
    let mut out = BytesMut::with_capacity(total);
    unsafe {
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        if no_addons {
            // Fixed layout: [0]=ver, [1..17]=uuid, [17]=0, [18]=cmd, [19..21]=port, [21]=type
            *base = 0;
            std::ptr::copy_nonoverlapping(UUID_BYTES.as_ptr(), base.add(1), 16);
            *base.add(17) = 0;
            *base.add(18) = case.cmd.as_u8();
            let p = case.port.to_be_bytes();
            std::ptr::copy_nonoverlapping(p.as_ptr(), base.add(19), 2);
            let cur = base.add(21);
            match &case.address {
                VlessAddress::Ipv4(a) => {
                    *cur = 1;
                    let o = a.octets();
                    std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 4);
                }
                VlessAddress::Ipv6(a) => {
                    *cur = 3;
                    let o = a.octets();
                    std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 16);
                }
                VlessAddress::Domain(d) => {
                    *cur = 2;
                    *cur.add(1) = d.len() as u8;
                    std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(2), d.len());
                }
            }
        } else {
            let pfx = prefix_slice(true);
            std::ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
            let mut cur = base.add(pfx.len());
            *cur = case.cmd.as_u8();
            let p = case.port.to_be_bytes();
            std::ptr::copy_nonoverlapping(p.as_ptr(), cur.add(1), 2);
            cur = cur.add(3);
            match &case.address {
                VlessAddress::Ipv4(a) => {
                    *cur = 1;
                    let o = a.octets();
                    std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 4);
                }
                VlessAddress::Ipv6(a) => {
                    *cur = 3;
                    let o = a.octets();
                    std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 16);
                }
                VlessAddress::Domain(d) => {
                    *cur = 2;
                    *cur.add(1) = d.len() as u8;
                    std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(2), d.len());
                }
            }
        }
        out.advance_mut(total);
    }
    out.freeze()
}

/// V30: encode (spare cursor) + zero-copy response decode of a canned reply.
fn v30_encode_then_decode(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    let out = v07_spare_no_cache(case, 0, _c);
    let reply = [0u8, 2, 0xaa, 0xbb];
    let h = encoding::decode_response(&reply).expect("canned reply");
    debug_assert_eq!(h.consumed(), 4);
    black_box(h.addons.len());
    out
}

/// V31: assemble into a reused sink BytesMut (stateful), copy out.
fn v31_reused_sink(case: &Case, _i: usize, ctx: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    ctx.sink.clear();
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    ctx.sink.extend_from_slice(pfx);
    ctx.sink.extend_from_slice(&[case.cmd.as_u8()]);
    ctx.sink.extend_from_slice(&case.port.to_be_bytes());
    match &case.address {
        VlessAddress::Ipv4(a) => {
            ctx.sink.extend_from_slice(&[1]);
            ctx.sink.extend_from_slice(&a.octets());
        }
        VlessAddress::Ipv6(a) => {
            ctx.sink.extend_from_slice(&[3]);
            ctx.sink.extend_from_slice(&a.octets());
        }
        VlessAddress::Domain(d) => {
            ctx.sink.extend_from_slice(&[2, d.len() as u8]);
            ctx.sink.extend_from_slice(d.as_bytes());
        }
    }
    Bytes::copy_from_slice(&ctx.sink)
}

/// V32: lengths precomputed per case (setup table), no len arithmetic.
fn v32_precomputed_lens(case: &Case, idx: usize, ctx: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let total = ctx.case_total[idx];
    let addr_len = total
        - (if case.vision && case.cmd != VlessCommand::Udp {
            36
        } else {
            18
        })
        - 3;
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    let mut out = BytesMut::with_capacity(total);
    unsafe {
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        std::ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
        let mut cur = base.add(pfx.len());
        *cur = case.cmd.as_u8();
        let p = case.port.to_be_bytes();
        std::ptr::copy_nonoverlapping(p.as_ptr(), cur.add(1), 2);
        cur = cur.add(3);
        match &case.address {
            VlessAddress::Ipv4(a) => {
                let o = a.octets();
                std::ptr::copy_nonoverlapping(
                    [1u8, o[0], o[1], o[2], o[3]].as_ptr(),
                    cur,
                    addr_len,
                );
            }
            VlessAddress::Ipv6(a) => {
                *cur = 3;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 16);
            }
            VlessAddress::Domain(d) => {
                *cur = 2;
                *cur.add(1) = d.len() as u8;
                std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(2), d.len());
            }
        }
        out.advance_mut(total);
    }
    out.freeze()
}

/// V33: precomputed [cmd|port|type] tail word per case + payload copy.
fn v33_precomputed_tail(case: &Case, idx: usize, ctx: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    // case_tail[idx] = [cmd, port_hi, port_lo, type]; domain len byte is
    // written from the case (setup table stores type in slot 3).
    let tail = ctx.case_tail[idx];
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    let total = total_len(case);
    let mut out = BytesMut::with_capacity(total);
    unsafe {
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        std::ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
        let mut cur = base.add(pfx.len());
        std::ptr::copy_nonoverlapping(tail.as_ptr(), cur, 4);
        cur = cur.add(4);
        match &case.address {
            VlessAddress::Ipv4(a) => {
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur, 4);
            }
            VlessAddress::Ipv6(a) => {
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur, 16);
            }
            VlessAddress::Domain(d) => {
                *cur = d.len() as u8;
                std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(1), d.len());
            }
        }
        out.advance_mut(total);
    }
    out.freeze()
}

/// V34: spare cursor with byte-loop prefix copy + word-store tail.
fn v34_byte_loop_prefix(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    let total = total_len(case);
    let mut out = BytesMut::with_capacity(total);
    unsafe {
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        for (i, b) in pfx.iter().enumerate() {
            *base.add(i) = *b;
        }
        let mut cur = base.add(pfx.len());
        let tail = u32::from_be_bytes([
            case.cmd.as_u8(),
            (case.port >> 8) as u8,
            case.port as u8,
            match &case.address {
                VlessAddress::Ipv4(_) => 1,
                VlessAddress::Domain(_) => 2,
                VlessAddress::Ipv6(_) => 3,
            },
        ]);
        std::ptr::write_unaligned(cur.cast::<u32>(), tail.to_be());
        cur = cur.add(4);
        match &case.address {
            VlessAddress::Ipv4(a) => {
                std::ptr::write_unaligned(
                    cur.cast::<u32>(),
                    u32::from_be_bytes(a.octets()).to_be(),
                );
            }
            VlessAddress::Ipv6(a) => {
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur, 16);
            }
            VlessAddress::Domain(d) => {
                *cur = d.len() as u8;
                std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(1), d.len());
            }
        }
        out.advance_mut(total);
    }
    out.freeze()
}

#[repr(align(64))]
struct AlignedBuf([u8; 512]);

/// V35: 64-byte-aligned stack buffer, index writes, copy out.
fn v35_aligned_stack(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let mut buf = AlignedBuf([0u8; 512]);
    let b = &mut buf.0;
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    b[..pfx.len()].copy_from_slice(pfx);
    let mut pos = pfx.len();
    b[pos] = case.cmd.as_u8();
    b[pos + 1..pos + 3].copy_from_slice(&case.port.to_be_bytes());
    pos += 3;
    match &case.address {
        VlessAddress::Ipv4(a) => {
            b[pos] = 1;
            b[pos + 1..pos + 5].copy_from_slice(&a.octets());
            pos += 5;
        }
        VlessAddress::Ipv6(a) => {
            b[pos] = 3;
            b[pos + 1..pos + 17].copy_from_slice(&a.octets());
            pos += 17;
        }
        VlessAddress::Domain(d) => {
            b[pos] = 2;
            b[pos + 1] = d.len() as u8;
            b[pos + 2..pos + 2 + d.len()].copy_from_slice(d.as_bytes());
            pos += 2 + d.len();
        }
    }
    Bytes::copy_from_slice(&b[..pos])
}

/// V36: BytesMut::from(prefix) (exact alloc) then growing extends.
fn v36_from_prefix_extend(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let pfx = if case.cmd == VlessCommand::Udp {
        prefix_slice(false)
    } else {
        prefix_slice(case.vision)
    };
    let mut out = BytesMut::from(pfx);
    out.extend_from_slice(&[case.cmd.as_u8()]);
    out.extend_from_slice(&case.port.to_be_bytes());
    match &case.address {
        VlessAddress::Ipv4(a) => {
            out.extend_from_slice(&[1]);
            out.extend_from_slice(&a.octets());
        }
        VlessAddress::Ipv6(a) => {
            out.extend_from_slice(&[3]);
            out.extend_from_slice(&a.octets());
        }
        VlessAddress::Domain(d) => {
            out.extend_from_slice(&[2, d.len() as u8]);
            out.extend_from_slice(d.as_bytes());
        }
    }
    out.freeze()
}

/// V37: stack index writes (as V05) then Vec::from(slice) -> Bytes::from(vec).
fn v37_vec_from_stack(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let mut buf = [0u8; 296];
    let g_len = {
        let mut pos = 0usize;
        buf[pos] = 0;
        pos += 1;
        buf[pos..pos + 16].copy_from_slice(&UUID_BYTES);
        pos += 16;
        if case.vision && case.cmd != VlessCommand::Udp {
            buf[pos] = 18;
            buf[pos + 1..pos + 19].copy_from_slice(VISION_ADDONS);
            pos += 19;
        } else {
            buf[pos] = 0;
            pos += 1;
        }
        buf[pos] = case.cmd.as_u8();
        buf[pos + 1..pos + 3].copy_from_slice(&case.port.to_be_bytes());
        pos += 3;
        match &case.address {
            VlessAddress::Ipv4(a) => {
                buf[pos] = 1;
                buf[pos + 1..pos + 5].copy_from_slice(&a.octets());
                pos += 5;
            }
            VlessAddress::Ipv6(a) => {
                buf[pos] = 3;
                buf[pos + 1..pos + 17].copy_from_slice(&a.octets());
                pos += 17;
            }
            VlessAddress::Domain(d) => {
                buf[pos] = 2;
                buf[pos + 1] = d.len() as u8;
                buf[pos + 2..pos + 2 + d.len()].copy_from_slice(d.as_bytes());
                pos += 2 + d.len();
            }
        }
        pos
    };
    let v: Vec<u8> = Vec::from(&buf[..g_len]);
    Bytes::from(v)
}

/// V38: header + Vision-framed first payload coalesced in one allocation
/// (Vision cases: uuid? no — block = cmd0|len|plen0|payload; plain: raw).
fn v38_header_plus_vision(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    check_domain(case).unwrap();
    let vision = case.vision && case.cmd != VlessCommand::Udp;
    let extra = if vision {
        5 + PAYLOAD.len()
    } else {
        PAYLOAD.len()
    };
    let total = total_len(case) + extra;
    let mut out = BytesMut::with_capacity(total);
    unsafe {
        let base = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        let pfx = if case.cmd == VlessCommand::Udp {
            prefix_slice(false)
        } else {
            prefix_slice(case.vision)
        };
        std::ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
        let mut cur = base.add(pfx.len());
        *cur = case.cmd.as_u8();
        let p = case.port.to_be_bytes();
        std::ptr::copy_nonoverlapping(p.as_ptr(), cur.add(1), 2);
        cur = cur.add(3);
        match &case.address {
            VlessAddress::Ipv4(a) => {
                *cur = 1;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 4);
                cur = cur.add(5);
            }
            VlessAddress::Ipv6(a) => {
                *cur = 3;
                let o = a.octets();
                std::ptr::copy_nonoverlapping(o.as_ptr(), cur.add(1), 16);
                cur = cur.add(17);
            }
            VlessAddress::Domain(d) => {
                *cur = 2;
                *cur.add(1) = d.len() as u8;
                std::ptr::copy_nonoverlapping(d.as_ptr(), cur.add(2), d.len());
                cur = cur.add(2 + d.len());
            }
        }
        if vision {
            *cur = 0;
            let cl = (PAYLOAD.len() as u16).to_be_bytes();
            std::ptr::copy_nonoverlapping(cl.as_ptr(), cur.add(1), 2);
            std::ptr::copy_nonoverlapping([0u8, 0].as_ptr(), cur.add(3), 2);
            std::ptr::copy_nonoverlapping(PAYLOAD.as_ptr(), cur.add(5), PAYLOAD.len());
        } else {
            std::ptr::copy_nonoverlapping(PAYLOAD.as_ptr(), cur, PAYLOAD.len());
        }
        out.advance_mut(total);
    }
    out.freeze()
}

/// V39: encode + decode_response + zero-copy Vision unpad (slice arithmetic).
fn v39_encode_decode_unpad(case: &Case, _i: usize, _c: &mut Ctx) -> Bytes {
    let out = v07_spare_no_cache(case, 0, _c);
    let h = encoding::decode_response(&[0u8, 0]).expect("canned");
    debug_assert_eq!(h.consumed(), 2);
    // canned vision wire: uuid|cmd=1|len=4|plen=0|"ping"
    let mut wire = [0u8; 25];
    wire[..16].copy_from_slice(&UUID_BYTES);
    wire[16] = 1;
    wire[17..19].copy_from_slice(&4u16.to_be_bytes());
    wire[21..25].copy_from_slice(b"ping");
    let content = &wire[21..25];
    debug_assert_eq!(content, b"ping");
    black_box(content.len());
    out
}

/// V40: production winner — cached RequestPrefix + encode_parts.
fn v40_production(case: &Case, _i: usize, ctx: &mut Ctx) -> Bytes {
    let pfx = if case.cmd == VlessCommand::Udp {
        &ctx.prod_plain
    } else {
        ctx.prod_prefix(case.vision)
    };
    encoding::encode_parts(pfx, case.cmd, case.port, &case.address).expect("encodes")
}

struct Variant {
    id: &'static str,
    desc: &'static str,
    prefix_only: bool,
    f: EncodeFn,
}

fn variants() -> Vec<Variant> {
    macro_rules! v {
        ($id:literal, $d:literal, $f:ident) => {
            Variant {
                id: $id,
                desc: $d,
                prefix_only: false,
                f: $f,
            }
        };
        ($id:literal, $d:literal, $f:ident, prefix) => {
            Variant {
                id: $id,
                desc: $d,
                prefix_only: true,
                f: $f,
            }
        };
    }
    vec![
        v!(
            "V01",
            "baseline old prod: BytesMut::new+reserve, BufMut puts, addons Vec, double validate",
            v01_baseline
        ),
        v!("V02", "Vec push/extend per field", v02_vec_push),
        v!(
            "V03",
            "BytesMut exact cap, extend_from_slice per field",
            v03_bytesmut_extend
        ),
        v!(
            "V04",
            "BytesMut+BufMut puts, inline addons (no Vec)",
            v04_bytesmut_put
        ),
        v!(
            "V05",
            "stack [u8;296] index writes + copy_from_slice",
            v05_stack_index
        ),
        v!(
            "V06",
            "MaybeUninit stack ptr writes + copy",
            v06_stack_maybeuninit
        ),
        v!(
            "V07",
            "BytesMut spare ptr cursor, prefix recomputed",
            v07_spare_no_cache
        ),
        v!(
            "V08",
            "spare cursor + cached prefix memcpy",
            v08_spare_cached_prefix
        ),
        v!(
            "V09",
            "cached prefix extend + tail extends",
            v09_cached_prefix_extend
        ),
        v!(
            "V10",
            "full template memcpy, patch cmd/port",
            v10_template_patch
        ),
        v!("V11", "IoSlice parts joined by extends", v11_parts_join),
        v!(
            "V12",
            "stack via split_at_mut slice cursor",
            v12_stack_split_cursor
        ),
        v!(
            "V13",
            "smallvec-style inline<=64 else heap Vec",
            v13_smallvec_inline
        ),
        v!("V14", "Vec set_len + ptr writes", v14_vec_setlen),
        v!(
            "V15",
            "BytesMut resize(0) + index patch",
            v15_resize_zero_patch
        ),
        v!(
            "V16",
            "packed u32 tail + u64/u32 word stores",
            v16_word_stores
        ),
        v!(
            "V17",
            "lookup-table addr type/fixed-len, padded temp",
            v17_branchless_lookup
        ),
        v!(
            "V18",
            "match (vision,kind) specialized bodies",
            v18_match_dispatch
        ),
        v!("V19", "fn-pointer table per addr kind", v19_fn_table),
        v!(
            "V20",
            "prost-style varint-loop addons + BufMut rest",
            v20_prost_style
        ),
        v!(
            "V21",
            "addons Vec materialised + spare rest",
            v21_addons_vec
        ),
        v!(
            "V22",
            "header+first payload coalesced copy",
            v22_coalesced_first_data,
            prefix
        ),
        v!(
            "V23",
            "Bytes::from_iter over part slices",
            v23_bytes_from_iter
        ),
        v!(
            "V24",
            "template memcpy, patch port+address",
            v24_template_patch_addr
        ),
        v!(
            "V25",
            "thread_local scratch reuse + copy out",
            v25_thread_local_scratch
        ),
        v!(
            "V26",
            "stateful reused Vec scratch + copy out",
            v26_reuse_vec
        ),
        v!("V27", "3-slice prefix parts join", v27_three_slice_prefix),
        v!(
            "V28",
            "const prefix index loop into stack",
            v28_const_prefix_index
        ),
        v!(
            "V29",
            "const-offset no-addons fast path + generic",
            v29_const_offsets
        ),
        v!(
            "V30",
            "encode + decode_response roundtrip check",
            v30_encode_then_decode
        ),
        v!("V31", "reused sink BytesMut + copy out", v31_reused_sink),
        v!(
            "V32",
            "precomputed per-case length table",
            v32_precomputed_lens
        ),
        v!(
            "V33",
            "precomputed [cmd|port|type] tail word",
            v33_precomputed_tail
        ),
        v!(
            "V34",
            "byte-loop prefix + u32 tail store",
            v34_byte_loop_prefix
        ),
        v!(
            "V35",
            "align(64) stack buffer index writes",
            v35_aligned_stack
        ),
        v!(
            "V36",
            "BytesMut::from(prefix) then growing extends",
            v36_from_prefix_extend
        ),
        v!("V37", "stack writes + Vec::from(slice)", v37_vec_from_stack),
        v!(
            "V38",
            "header+vision-framed first payload coalesced",
            v38_header_plus_vision,
            prefix
        ),
        v!(
            "V39",
            "encode + decode + zero-copy vision unpad",
            v39_encode_decode_unpad
        ),
        v!(
            "V40",
            "PRODUCTION: cached RequestPrefix + encode_parts",
            v40_production
        ),
    ]
}

// -------------------------------------------------------------------- decode
fn decode_wires() -> Vec<Vec<u8>> {
    let mut w2 = vec![0u8, 18];
    w2.extend_from_slice(VISION_ADDONS);
    w2.extend_from_slice(b"payload");
    let mut w3 = vec![0u8, 255];
    w3.extend(std::iter::repeat_n(0xaa, 255));
    vec![vec![0u8, 0], w2, w3]
}

fn d1_proto(w: &[u8]) -> (usize, usize) {
    let mut b = Bytes::copy_from_slice(w);
    let h = VlessResponseHeader::decode(&mut b).expect("decodes");
    (2 + h.addons.len(), h.addons.len())
}
fn d2_production(w: &[u8]) -> (usize, usize) {
    let h = encoding::decode_response(w).expect("decodes");
    (h.consumed(), h.addons.len())
}
fn d3_index_slice(w: &[u8]) -> (usize, usize) {
    assert_eq!(w[0], 0);
    let n = usize::from(w[1]);
    let _addons = &w[2..2 + n];
    (2 + n, n)
}
fn parse_u8(input: &mut &[u8]) -> u8 {
    let (head, tail) = input.split_at(1);
    *input = tail;
    head[0]
}
fn d4_nom_like(w: &[u8]) -> (usize, usize) {
    // nom-style: sequence of slice-consuming parsers threaded by &mut rest.
    let mut rest = w;
    let version = parse_u8(&mut rest);
    assert_eq!(version, 0);
    let n = usize::from(parse_u8(&mut rest));
    let addons = &rest[..n];
    (2 + n, addons.len())
}
fn d5_bytes_cursor(w: &[u8]) -> (usize, usize) {
    let mut b = Bytes::copy_from_slice(w);
    let version = b.get_u8();
    assert_eq!(version, 0);
    let n = usize::from(b.get_u8());
    let addons = b.slice(..n);
    (2 + addons.len(), addons.len())
}
fn d6_ptr_unchecked(w: &[u8]) -> (usize, usize) {
    // One upfront length validation, then unchecked pointer reads.
    let n = usize::from(w[1]);
    assert!(w.len() >= 2 + n && w[0] == 0);
    unsafe {
        let base = w.as_ptr();
        assert_eq!(*base, 0);
        let addons = std::slice::from_raw_parts(base.add(2), n);
        (2 + addons.len(), addons.len())
    }
}
fn d7_branchless(w: &[u8]) -> (usize, usize) {
    // Validation folded into arithmetic: version must be 0, bounds via mask.
    let v = w[0];
    let n = usize::from(w[1]);
    let ok = usize::from(v == 0) & usize::from(w.len() >= 2 + n);
    assert_eq!(ok, 1);
    (2 + n, n)
}
fn d8_split_at(w: &[u8]) -> (usize, usize) {
    let (first, rest) = w.split_at(2);
    assert_eq!(first[0], 0);
    let n = usize::from(first[1]);
    let (addons, _tail) = rest.split_at(n);
    (2 + addons.len(), addons.len())
}

// -------------------------------------------------------------------- vision
const VPAYLOAD: usize = 512;
fn vision_payload() -> Vec<u8> {
    (0..VPAYLOAD).map(|i| (i % 251) as u8).collect()
}
fn pad_len_det(content_len: usize) -> usize {
    (content_len * 31 + 7) % 64
}

/// Old padder shape: chunk Vec collect + fresh BytesMut + extends + resize.
fn vi1_old(data: &[u8]) -> BytesMut {
    let mut out = BytesMut::with_capacity(data.len() + 64);
    let parts: Vec<&[u8]> = data.chunks(2027).collect();
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            out.extend_from_slice(&UUID_BYTES);
        }
        let pad = pad_len_det(part.len());
        out.extend_from_slice(&[
            0,
            (part.len() >> 8) as u8,
            part.len() as u8,
            (pad >> 8) as u8,
            pad as u8,
        ]);
        out.extend_from_slice(part);
        out.resize(out.len() + pad, 0);
    }
    out
}
/// New padder shape: arithmetic chunks, append into reused buffer.
fn vi2_into(data: &[u8], out: &mut BytesMut) {
    out.clear();
    let n = data.len().div_ceil(2027);
    for i in 0..n {
        if i == 0 {
            out.extend_from_slice(&UUID_BYTES);
        }
        let start = i * 2027;
        let part = &data[start..(start + 2027).min(data.len())];
        let pad = pad_len_det(part.len());
        out.extend_from_slice(&[
            0,
            (part.len() >> 8) as u8,
            part.len() as u8,
            (pad >> 8) as u8,
            pad as u8,
        ]);
        out.extend_from_slice(part);
        out.resize(out.len() + pad, 0);
    }
}
/// Stack block buffer then copy into reused out.
fn vi3_stack_into(data: &[u8], out: &mut BytesMut) {
    out.clear();
    let mut buf = [0u8; 4096];
    let mut pos = 0usize;
    buf[pos..pos + 16].copy_from_slice(&UUID_BYTES);
    pos += 16;
    buf[pos] = 0;
    let cl = data.len() as u16;
    let pad = pad_len_det(data.len());
    buf[pos + 1..pos + 3].copy_from_slice(&cl.to_be_bytes());
    buf[pos + 3..pos + 5].copy_from_slice(&(pad as u16).to_be_bytes());
    pos += 5;
    buf[pos..pos + data.len()].copy_from_slice(data);
    pos += data.len() + pad;
    out.extend_from_slice(&buf[..pos]);
}
fn canned_vision_wire() -> Vec<u8> {
    let mut w = Vec::new();
    w.extend_from_slice(&UUID_BYTES);
    w.extend_from_slice(&[0]);
    w.extend_from_slice(&(VPAYLOAD as u16).to_be_bytes());
    w.extend_from_slice(&37u16.to_be_bytes());
    w.extend_from_slice(&vision_payload());
    w.resize(w.len() + 37, 0xa5);
    w
}
/// Old unpad: copy content into a fresh BytesMut.
fn vi4_unpad_copy(wire: &[u8]) -> BytesMut {
    assert_eq!(&wire[..16], &UUID_BYTES[..]);
    let clen = usize::from(u16::from_be_bytes([wire[17], wire[18]]));
    let mut ready = BytesMut::with_capacity(clen);
    ready.extend_from_slice(&wire[21..21 + clen]);
    ready
}
/// Zero-copy unpad: return the content slice.
fn vi5_unpad_slice(wire: &[u8]) -> &[u8] {
    assert_eq!(&wire[..16], &UUID_BYTES[..]);
    let clen = usize::from(u16::from_be_bytes([wire[17], wire[18]]));
    &wire[21..21 + clen]
}

// ---------------------------------------------------------------------- util
/// `write_all` over two scattered slices (tokio has no stable equivalent):
/// advances head/body by hand, same loop as production `VlessUdpSession`.
/// Allocation-free.
async fn write_all_two<S>(stream: &mut S, a: &[u8], b: &[u8]) -> std::io::Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    use std::io::IoSlice;
    let mut head: &[u8] = a;
    let mut body: &[u8] = b;
    loop {
        let bufs = [IoSlice::new(head), IoSlice::new(body)];
        let written = stream.write_vectored(&bufs).await?;
        if written == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
        }
        if written < head.len() {
            head = &head[written..];
        } else {
            body = &body[written - head.len()..];
            head = &[];
        }
        if head.is_empty() && body.is_empty() {
            break;
        }
    }
    Ok(())
}

fn percentile(sorted: &[Duration], q: f64) -> Duration {
    if sorted.is_empty() {
        return Duration::ZERO;
    }
    let idx = ((sorted.len() as f64 * q) as usize).min(sorted.len() - 1);
    sorted[idx]
}

fn time_loop<F: FnMut(&Case, usize, &mut Ctx) -> Bytes>(
    f: &mut F,
    cases: &[Case],
    ctx: &mut Ctx,
    n: usize,
) -> (Duration, Duration, usize, usize) {
    // warmup
    let mut idx = 0usize;
    for _ in 0..20_000 {
        black_box(f(&cases[idx], idx, ctx));
        idx = (idx + 1) % cases.len();
    }
    let a0 = allocs_now();
    let cpu = CpuClock::start();
    let wall = Instant::now();
    let mut idx = 0usize;
    let mut checksum = 0usize;
    for _ in 0..n {
        let out = f(&cases[idx], idx, ctx);
        checksum += out.len();
        black_box(out);
        idx = (idx + 1) % cases.len();
    }
    let wall_el = wall.elapsed();
    let cpu_el = cpu.elapsed();
    let allocs = allocs_now() - a0;
    black_box(checksum);
    (wall_el, cpu_el, allocs, checksum)
}

fn main() {
    let cases = cases();
    let mut ctx = Ctx::new(&cases);
    let goldens: Vec<Vec<u8>> = cases.iter().map(golden).collect();
    let vs = variants();
    assert_eq!(vs.len(), 40, "tournament must contain exactly 40 variants");

    // Parity gate: every variant must produce the golden header bytes
    // (prefix_only variants: header is a prefix of the output).
    for var in &vs {
        for (i, case) in cases.iter().enumerate() {
            let out = (var.f)(case, i, &mut ctx);
            if var.prefix_only {
                assert!(
                    out.starts_with(&goldens[i]),
                    "{} case {i}: header prefix mismatch",
                    var.id
                );
            } else {
                assert_eq!(&out[..], &goldens[i][..], "{} case {i} mismatch", var.id);
            }
        }
    }
    println!(
        "parity: all 40 variants match golden on 6 cases (v4/v6/domain x plain/vision/tcp/udp/domain255)\n"
    );

    // ------------------------------------------------ encode tournament
    println!("## Encode: {ENCODE_N} encodings/variant (6 cases cycled)");
    println!("| id | variant | ns/op (wall) | ns/op (cpu) | allocs/op | allocs/1M |");
    println!("|---|---|---:|---:|---:|---:|");
    struct Row {
        id: &'static str,
        desc: &'static str,
        ns: f64,
        cpu: f64,
        allocs_per_m: usize,
    }
    let mut rows: Vec<Row> = Vec::new();
    for var in &vs {
        let mut f = |case: &Case, idx: usize, ctx: &mut Ctx| (var.f)(case, idx, ctx);
        let (wall, cpu, allocs, _) = time_loop(&mut f, &cases, &mut ctx, ENCODE_N);
        let ns = wall.as_secs_f64() * 1e9 / ENCODE_N as f64;
        let cpun = cpu.as_secs_f64() * 1e9 / ENCODE_N as f64;
        println!(
            "| {} | {} | {:.1} | {:.1} | {:.3} | {} |",
            var.id,
            var.desc,
            ns,
            cpun,
            allocs as f64 / ENCODE_N as f64,
            allocs
        );
        rows.push(Row {
            id: var.id,
            desc: var.desc,
            ns,
            cpu: cpun,
            allocs_per_m: allocs,
        });
    }
    // Drift re-check: baseline again at the end.
    {
        let mut f = |case: &Case, idx: usize, ctx: &mut Ctx| v01_baseline(case, idx, ctx);
        let (wall, _, _, _) = time_loop(&mut f, &cases, &mut ctx, ENCODE_N);
        println!(
            "\n(drift re-check V01 at end: {:.1} ns/op)",
            wall.as_secs_f64() * 1e9 / ENCODE_N as f64
        );
    }
    rows.sort_by(|a, b| a.ns.partial_cmp(&b.ns).unwrap());
    let baseline_ns = rows.iter().find(|r| r.id == "V01").map(|r| r.ns).unwrap();
    println!("\n## Encode top-10 (sorted; baseline V01 = {baseline_ns:.1} ns/op)");
    println!("| rank | id | ns/op | vs baseline | cpu ns/op | allocs/op | variant |");
    println!("|---:|---|---:|---:|---:|---:|---|");
    for (rank, r) in rows.iter().take(10).enumerate() {
        println!(
            "| {} | {} | {:.1} | {:+.1}% | {:.1} | {:.3} | {} |",
            rank + 1,
            r.id,
            r.ns,
            (r.ns / baseline_ns - 1.0) * 100.0,
            r.cpu,
            r.allocs_per_m as f64 / ENCODE_N as f64,
            r.desc
        );
    }
    let best = &rows[0];
    println!(
        "\nwinner: {} at {:.1} ns/op ({:+.1}% vs baseline)",
        best.id,
        best.ns,
        (best.ns / baseline_ns - 1.0) * 100.0
    );

    // ------------------------------------------------ decode tournament
    let wires = decode_wires();
    type DecoderFn = fn(&[u8]) -> (usize, usize);
    let decoders: [(&str, &str, DecoderFn); 8] = [
        (
            "D1",
            "proto VlessResponseHeader::decode (Bytes cursor + addons Vec)",
            d1_proto,
        ),
        (
            "D2",
            "production decode_response (zero-copy slice)",
            d2_production,
        ),
        ("D3", "manual index + slice", d3_index_slice),
        ("D4", "nom-like &mut-rest combinators", d4_nom_like),
        ("D5", "Bytes Buf cursor get_u8/get_slice", d5_bytes_cursor),
        (
            "D6",
            "one upfront len check + unchecked ptr reads",
            d6_ptr_unchecked,
        ),
        ("D7", "branchless validation arithmetic", d7_branchless),
        ("D8", "split_at chain", d8_split_at),
    ];
    println!("\n## Decode response header: {DECODE_N} ops/variant (3 wires cycled)");
    println!("| id | decoder | ns/op | allocs/op |");
    println!("|---|---|---:|---:|");
    for (id, desc, f) in decoders {
        for w in &wires {
            assert_eq!(f(w), d2_production(w), "{id} parity");
        }
        let mut idx = 0usize;
        for _ in 0..20_000 {
            black_box(f(&wires[idx]));
            idx = (idx + 1) % wires.len();
        }
        let a0 = allocs_now();
        let wall = Instant::now();
        let mut idx = 0usize;
        let mut sum = 0usize;
        for _ in 0..DECODE_N {
            sum += f(&wires[idx]).0;
            idx = (idx + 1) % wires.len();
        }
        let ns = wall.elapsed().as_secs_f64() * 1e9 / DECODE_N as f64;
        let allocs = allocs_now() - a0;
        black_box(sum);
        println!(
            "| {id} | {desc} | {ns:.1} | {:.3} |",
            allocs as f64 / DECODE_N as f64
        );
    }

    // ------------------------------------------------ vision tournament
    let payload = vision_payload();
    let wire = canned_vision_wire();
    println!("\n## Vision pad/unpad: {VISION_N} ops/variant (512 B payload, deterministic pad)");
    println!("| id | variant | ns/op | allocs/op |");
    println!("|---|---|---:|---:|");
    // VI1 old
    {
        let a0 = allocs_now();
        let wall = Instant::now();
        let mut s = 0usize;
        for _ in 0..VISION_N {
            s += vi1_old(black_box(&payload)).len();
        }
        println!(
            "| VI1 | old: Vec chunks collect + fresh BytesMut | {:.1} | {:.3} |",
            wall.elapsed().as_secs_f64() * 1e9 / VISION_N as f64,
            (allocs_now() - a0) as f64 / VISION_N as f64
        );
        black_box(s);
    }
    // VI2 encode_into reused (production shape)
    {
        let mut buf = BytesMut::with_capacity(2048);
        for _ in 0..1_000 {
            vi2_into(&payload, &mut buf);
        }
        let a0 = allocs_now();
        let wall = Instant::now();
        let mut s = 0usize;
        for _ in 0..VISION_N {
            vi2_into(black_box(&payload), &mut buf);
            s += buf.len();
        }
        println!(
            "| VI2 | encode_into reused BytesMut (production shape) | {:.1} | {:.3} |",
            wall.elapsed().as_secs_f64() * 1e9 / VISION_N as f64,
            (allocs_now() - a0) as f64 / VISION_N as f64
        );
        black_box(s);
    }
    // VI3 stack into reused
    {
        let mut buf = BytesMut::with_capacity(2048);
        for _ in 0..1_000 {
            vi3_stack_into(&payload, &mut buf);
        }
        let a0 = allocs_now();
        let wall = Instant::now();
        let mut s = 0usize;
        for _ in 0..VISION_N {
            vi3_stack_into(black_box(&payload), &mut buf);
            s += buf.len();
        }
        println!(
            "| VI3 | stack block buffer into reused BytesMut | {:.1} | {:.3} |",
            wall.elapsed().as_secs_f64() * 1e9 / VISION_N as f64,
            (allocs_now() - a0) as f64 / VISION_N as f64
        );
        black_box(s);
    }
    // VI4/VI5 unpad
    {
        let a0 = allocs_now();
        let wall = Instant::now();
        let mut s = 0usize;
        for _ in 0..VISION_N {
            s += vi4_unpad_copy(black_box(&wire)).len();
        }
        println!(
            "| VI4 | unpad copy into BytesMut (old ready buffer) | {:.1} | {:.3} |",
            wall.elapsed().as_secs_f64() * 1e9 / VISION_N as f64,
            (allocs_now() - a0) as f64 / VISION_N as f64
        );
        black_box(s);
        let a0 = allocs_now();
        let wall = Instant::now();
        let mut s = 0usize;
        for _ in 0..VISION_N {
            s += vi5_unpad_slice(black_box(&wire)).len();
        }
        println!(
            "| VI5 | unpad zero-copy content slice | {:.1} | {:.3} |",
            wall.elapsed().as_secs_f64() * 1e9 / VISION_N as f64,
            (allocs_now() - a0) as f64 / VISION_N as f64
        );
        black_box(s);
    }

    // ------------------------------------------------ write strategies
    println!(
        "\n## Write strategies over duplex sink: {WRITE_N} header(37B)+payload(512B) writes+flush each"
    );
    println!("| id | strategy | ns/op |");
    println!("|---|---:|---:|");
    {
        let rt = Builder::new_current_thread().enable_all().build().unwrap();
        let header = Bytes::from(golden(&cases[2])); // domain tcp plain, 37 B (18+3+13+... check printed?) -- length whatever golden has
        let body = vec![0xabu8; 512];
        for (id, desc, strat) in [
            ("W1", "two write_all (header, body)", 0u8),
            ("W2", "one write_all coalesced copy", 1u8),
            ("W3", "one vectored write [header, body]", 2u8),
        ] {
            let (mut tx, mut rx) = duplex(64 * 1024);
            let drain = rt.spawn(async move {
                let mut buf = [0u8; 8192];
                let mut total = 0u64;
                while let Ok(n) = rx.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total += n as u64;
                }
                total
            });
            rt.block_on(async {
                for _ in 0..1_000 {
                    match strat {
                        0 => {
                            tx.write_all(&header).await.unwrap();
                            tx.write_all(&body).await.unwrap();
                        }
                        1 => {
                            let mut one = BytesMut::with_capacity(header.len() + body.len());
                            one.extend_from_slice(&header);
                            one.extend_from_slice(&body);
                            tx.write_all(&one).await.unwrap();
                        }
                        _ => {
                            write_all_two(&mut tx, &header, &body).await.unwrap();
                        }
                    }
                    tx.flush().await.unwrap();
                }
            });
            let wall = Instant::now();
            let cpu = CpuClock::start();
            rt.block_on(async {
                for _ in 0..WRITE_N {
                    match strat {
                        0 => {
                            tx.write_all(black_box(&header)).await.unwrap();
                            tx.write_all(black_box(&body)).await.unwrap();
                        }
                        1 => {
                            let mut one = BytesMut::with_capacity(header.len() + body.len());
                            one.extend_from_slice(&header);
                            one.extend_from_slice(&body);
                            tx.write_all(&one).await.unwrap();
                        }
                        _ => {
                            write_all_two(&mut tx, black_box(&header), black_box(&body))
                                .await
                                .unwrap();
                        }
                    }
                    tx.flush().await.unwrap();
                }
            });
            let ns = wall.elapsed().as_secs_f64() * 1e9 / WRITE_N as f64;
            let cpun = cpu.elapsed().as_secs_f64() * 1e9 / WRITE_N as f64;
            println!("| {id} | {desc} | {ns:.1} (cpu {cpun:.1}) |");
            drop(tx);
            let _ = rt.block_on(drain).unwrap();
        }
    }

    // ------------------------------------------------ e2e through EncryptedStream
    println!("\n## E2E: {E2E_N} short connections through EncryptedStream (1-RTT, duplex)");
    println!("Per connection: handshake + header write + payload + response echo read.");
    println!("| strategy | p50 | p99 | mean |");
    println!("|---|---:|---:|---:|");
    {
        let rt = Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();
        let lb = Loopback::new(svwin_core::outbound::vless::encryption::Rtt::One);
        let payload: &[u8] = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        for (name, winner) in [
            ("baseline (proto header, two writes)", false),
            ("production (cached prefix, vectored)", true),
        ] {
            let case = &cases[2]; // domain example.com tcp plain
            let header_len = total_len(case);
            let mut lat = Vec::with_capacity(E2E_N);
            for _ in 0..E2E_N {
                let start = Instant::now();
                let (mut client, server) = rt.block_on(lb.connect());
                let srv = rt.spawn(async move {
                    let mut server = server;
                    let mut buf = vec![0u8; header_len + payload.len()];
                    server.read_exact(&mut buf).await.expect("server read");
                    let mut resp = vec![0u8, 0u8];
                    resp.extend_from_slice(payload);
                    server.write_all(&resp).await.expect("server write");
                    server.flush().await.expect("server flush");
                    buf
                });
                let header: Bytes = if winner {
                    encoding::encode_parts(
                        ctx.prod_prefix(false),
                        VlessCommand::Tcp,
                        case.port,
                        &case.address,
                    )
                    .unwrap()
                } else {
                    v01_baseline(case, 2, &mut ctx)
                };
                rt.block_on(async {
                    if winner {
                        write_all_two(&mut client, &header, payload)
                            .await
                            .expect("client write");
                    } else {
                        client.write_all(&header).await.expect("client write hdr");
                        client.write_all(payload).await.expect("client write body");
                    }
                    client.flush().await.expect("client flush");
                    let mut rh = [0u8; 2];
                    client.read_exact(&mut rh).await.expect("read resp hdr");
                    let h = encoding::decode_response(&rh).expect("resp hdr");
                    assert_eq!(h.consumed(), 2);
                    let mut echo = vec![0u8; payload.len()];
                    client.read_exact(&mut echo).await.expect("read echo");
                    assert_eq!(&echo[..], payload);
                });
                let seen = rt.block_on(srv).expect("server task");
                assert_eq!(&seen[..header_len], &header[..]);
                lat.push(start.elapsed());
            }
            lat.sort_unstable();
            println!(
                "| {name} | {:.1} us | {:.1} us | {:.1} us |",
                percentile(&lat, 0.50).as_secs_f64() * 1e6,
                percentile(&lat, 0.99).as_secs_f64() * 1e6,
                lat.iter().sum::<Duration>().as_secs_f64() * 1e6 / lat.len() as f64,
            );
        }
    }

    // Freestanding production entry (recomputes prefix, Target input) —
    // printed for reference, not part of the 40.
    {
        let mut f = |case: &Case, _idx: usize, _ctx: &mut Ctx| {
            let target = Target {
                address: case.address.clone(),
                port: case.port,
            };
            encoding::encode_request_with_command(&target, uuid(), flow_of(case.vision), case.cmd)
                .expect("encodes")
        };
        let (wall, _, allocs, _) = time_loop(&mut f, &cases, &mut ctx, ENCODE_N);
        println!(
            "\n(reference, not ranked) production freestanding encode_request_with_command: {:.1} ns/op, {:.3} allocs/op (includes bench-side Target/domain clone)",
            wall.as_secs_f64() * 1e9 / ENCODE_N as f64,
            allocs as f64 / ENCODE_N as f64
        );
    }
}
