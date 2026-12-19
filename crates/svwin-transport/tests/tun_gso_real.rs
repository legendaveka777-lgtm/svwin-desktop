//! Real-TUN GSO test. Needs root and is ignored by default:
//!
//! ```text
//! sudo -E cargo test -p svwin-transport --test tun_gso_real -- --ignored --nocapture
//! ```
//!
//! Creates its own interface (`svwt<pid>`), never touches a system tunnel.
//! The RX phase sends locally generated `UDP_SEGMENT` traffic, so the kernel
//! itself has to produce GSO reads; the TX phases check that the kernel accepts
//! coalesced TCP and UDP_L4 super-packets. Without root the test prints a note and
//! passes, so `cargo test -- --ignored` stays usable for everyone.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;
use std::time::Duration;

use svwin_transport::gso::{
    self, GsoDevice, TxBatch, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_UDP_L4, VirtioNetHdr,
};
use svwin_transport::tun::{RawTunFd, RawTunIo};
use tokio::io::AsyncReadExt;

const MTU: usize = 1500;
const SEGMENT: usize = 1400;
const SEGMENTS: usize = 46;
const BURSTS: usize = 12;

struct TestTun {
    fd: OwnedFd,
    name: String,
}

impl TestTun {
    fn create(name: &str) -> io::Result<Self> {
        const TUNSETIFF: libc::c_ulong = 0x400454ca;
        const IFF_TUN: u16 = 0x0001;
        const IFF_NO_PI: u16 = 0x1000;
        const IFF_VNET_HDR: u16 = 0x4000;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        let fd: OwnedFd = file.into();
        let mut req = [0u8; 40];
        req[..name.len()].copy_from_slice(name.as_bytes());
        req[16..18].copy_from_slice(&(IFF_TUN | IFF_NO_PI | IFF_VNET_HDR).to_ne_bytes());
        // SAFETY: `req` is a full `ifreq`; `fd` is a live TUN descriptor.
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, req.as_ptr()) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            name: name.to_owned(),
        })
    }

    fn ip(&self, args: &[&str]) -> io::Result<()> {
        let mut full = Vec::with_capacity(args.len() + 2);
        full.extend_from_slice(args);
        full.push("dev");
        full.push(&self.name);
        let status = Command::new("ip").args(&full).status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!("ip {} failed", full.join(" "))))
        }
    }

    fn raw(&self) -> RawTunFd {
        RawTunFd::duplicate_fd(self.fd.as_raw_fd()).expect("dup")
    }
}

impl Drop for TestTun {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", &self.name])
            .status();
    }
}

fn checksum(data: &[u8], mut sum: u32) -> u16 {
    let mut rest = data;
    while let [a, b, tail @ ..] = rest {
        sum += u32::from(u16::from_be_bytes([*a, *b]));
        rest = tail;
    }
    if let [last] = rest {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_v4(src: [u8; 4], dst: [u8; 4], proto: u8, len: u16) -> u32 {
    let mut sum = u32::from(u16::from_be_bytes([src[0], src[1]]));
    sum += u32::from(u16::from_be_bytes([src[2], src[3]]));
    sum += u32::from(u16::from_be_bytes([dst[0], dst[1]]));
    sum += u32::from(u16::from_be_bytes([dst[2], dst[3]]));
    sum + u32::from(proto) + u32::from(len)
}

fn tcp_packet(seq: u32, payload_len: usize, last: bool) -> Vec<u8> {
    let total = 40 + payload_len;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[4..6].copy_from_slice(&1u16.to_be_bytes());
    p[8] = 64;
    p[9] = 6;
    p[12..16].copy_from_slice(&[10, 97, 0, 1]);
    p[16..20].copy_from_slice(&[10, 97, 0, 2]);
    let ip = checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&ip.to_be_bytes());
    p[20..22].copy_from_slice(&443u16.to_be_bytes());
    p[22..24].copy_from_slice(&50000u16.to_be_bytes());
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&7u32.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = 0x10 | if last { 0x08 } else { 0 };
    p[34..36].copy_from_slice(&65535u16.to_be_bytes());
    let psum = pseudo_v4([10, 97, 0, 1], [10, 97, 0, 2], 6, (20 + payload_len) as u16);
    let csum = checksum(&p[20..], psum);
    p[36..38].copy_from_slice(&csum.to_be_bytes());
    p
}

/// One UDP/IPv4 datagram from the peer address to the interface address,
/// payload filled with `mark`, valid checksums. (Source ≠ destination:
/// src==dst local pairs are dropped as martian on input.)
fn udp_packet(mark: u8, payload_len: usize) -> Vec<u8> {
    let total = 28 + payload_len;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[4..6].copy_from_slice(&3u16.to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 97, 0, 2]);
    p[16..20].copy_from_slice(&[10, 97, 0, 1]);
    let ip = checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&ip.to_be_bytes());
    p[20..22].copy_from_slice(&50000u16.to_be_bytes());
    p[22..24].copy_from_slice(&9998u16.to_be_bytes());
    p[24..26].copy_from_slice(&((8 + payload_len) as u16).to_be_bytes());
    for byte in &mut p[28..] {
        *byte = mark;
    }
    let psum = pseudo_v4([10, 97, 0, 2], [10, 97, 0, 1], 17, (8 + payload_len) as u16);
    let csum = checksum(&p[20..], psum);
    p[26..28].copy_from_slice(&csum.to_be_bytes());
    p
}

/// Bypass mark of the live tunnel from `ip -4 rule show` (same derivation
/// as `scripts/bench/bypass_mark.py`): the `fwmark ... lookup main`
/// companion of a `lookup 1000..=1255` rule, else the first such fwmark
/// rule, else the historical 1 when `ip` cannot be read. `SVW_TEST_MARK`
/// overrides it.
fn bypass_mark() -> u32 {
    let Ok(out) = Command::new("ip").args(["-4", "rule", "show"]).output() else {
        return 1;
    };
    if !out.status.success() {
        return 1;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut rules: Vec<(Option<u32>, Option<u32>, Option<String>)> = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let prio = tokens
            .first()
            .and_then(|t| t.trim_end_matches(':').parse::<u32>().ok());
        let (mut fwmark, mut lookup) = (None, None);
        for w in tokens.windows(2) {
            match w[0] {
                "fwmark" => {
                    let v = w[1].split('/').next().unwrap_or("");
                    fwmark = u32::from_str_radix(v.strip_prefix("0x").unwrap_or(v), 16).ok();
                }
                "lookup" => lookup = Some(w[1].to_owned()),
                _ => {}
            }
        }
        rules.push((prio, fwmark, lookup));
    }
    for (prio, _, lookup) in &rules {
        let Some(table) = lookup.as_deref().and_then(|v| v.parse::<u32>().ok()) else {
            continue;
        };
        if !(1000..=1255).contains(&table) {
            continue;
        }
        if let Some(p) = prio
            && *p > 0
            && let Some(&(_, Some(mark), _)) = rules.iter().find(|(pp, m, l)| {
                *pp == Some(*p - 1) && m.is_some() && l.as_deref() == Some("main")
            })
        {
            return mark;
        }
        let paired = 0x5300 + (table - 1000);
        if rules
            .iter()
            .any(|(_, m, l)| *m == Some(paired) && l.as_deref() == Some("main"))
        {
            return paired;
        }
    }
    rules
        .iter()
        .find_map(|(_, m, l)| (l.as_deref() == Some("main")).then_some(*m).flatten())
        .unwrap_or(1)
}

/// Sends one `UDP_SEGMENT` datagram to 10.97.0.2:9999 from a marked socket.
fn send_udp_gso(mark: u32) -> io::Result<usize> {
    // SAFETY: a plain socket creation owned by the returned descriptor.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if mark != 0 {
        let value = mark as libc::c_int;
        // SAFETY: `fd` is live; `value` outlives the call.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &value as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    let mut dst: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    dst.sin_family = libc::AF_INET as libc::sa_family_t;
    dst.sin_port = 9999u16.to_be();
    dst.sin_addr.s_addr = u32::from_ne_bytes([10, 97, 0, 2]);
    let payload = vec![0x77u8; SEGMENT * SEGMENTS];
    let mut cmsg = [0u8; 32];
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut dst as *mut _ as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr().cast();
    msg.msg_controllen = cmsg.len();
    // SAFETY: the control message is built in `cmsg`.
    unsafe {
        let hdr = libc::CMSG_FIRSTHDR(&msg);
        (*hdr).cmsg_level = libc::IPPROTO_UDP;
        (*hdr).cmsg_type = 103; // UDP_SEGMENT
        (*hdr).cmsg_len = libc::CMSG_LEN(2) as _;
        std::ptr::copy_nonoverlapping(
            (SEGMENT as u16).to_ne_bytes().as_ptr(),
            libc::CMSG_DATA(hdr),
            2,
        );
        msg.msg_controllen = libc::CMSG_SPACE(2) as _;
    }
    // SAFETY: `msg` describes live buffers for the call.
    let n = unsafe { libc::sendmsg(fd.as_raw_fd(), &msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

#[ignore = "needs root and creates its own TUN interface"]
#[tokio::test]
async fn real_tun_gro_reads_and_gso_writes() {
    // SAFETY: `geteuid` has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipped: needs root to create a TUN interface");
        return;
    }
    let name = format!("svwt{}", std::process::id() % 10000);
    let tun = match TestTun::create(&name) {
        Ok(tun) => tun,
        Err(error) => {
            eprintln!("skipped: cannot create {name}: {error}");
            return;
        }
    };
    let mark = std::env::var("SVW_TEST_MARK")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(bypass_mark);
    let mask = gso::apply_offload(tun.fd.as_raw_fd()).expect("TUNSETOFFLOAD");
    eprintln!("{name}: offload mask 0x{:x}", mask.mask);
    tun.ip(&["link", "set", "txqueuelen", "20000"]).unwrap();
    tun.ip(&["link", "set", "up"]).unwrap();
    tun.ip(&["addr", "add", "10.97.0.1/24"]).unwrap();

    // RX: one GSO read per UDP_SEGMENT burst.
    let mut device = GsoDevice::new(RawTunIo::new(tun.raw()).expect("register"), MTU);
    let mut buf = vec![0u8; MTU];
    let mut packets = 0usize;
    for _ in 0..BURSTS {
        send_udp_gso(mark).expect("sendmsg");
        let mut got = 0usize;
        loop {
            let n = tokio::time::timeout(Duration::from_secs(3), device.read(&mut buf))
                .await
                .expect("TUN read timed out")
                .expect("read");
            if n == 0 {
                break;
            }
            // Our test flow only: skip IPv6 DAD and neighbour noise.
            if buf[0] >> 4 != 4 || buf[9] != 17 || u16::from_be_bytes([buf[22], buf[23]]) != 9999 {
                continue;
            }
            assert_eq!(n, SEGMENT + 28);
            let psum = pseudo_v4([10, 97, 0, 1], [10, 97, 0, 2], 17, (n - 20) as u16);
            assert_eq!(checksum(&buf[20..n], psum), 0, "UDP checksum after split");
            got += 1;
            if got == SEGMENTS {
                break;
            }
        }
        assert_eq!(got, SEGMENTS, "burst was not delivered completely");
        packets += got;
    }
    // `read` returns one packet at a time, so the descriptor saving shows up
    // in the device counters, not in the read calls.
    let stats = device.stats();
    eprintln!(
        "rx: {} descriptor reads, {} GSO reads, {packets} packets",
        stats.rx_reads, stats.rx_gso
    );
    assert!(
        stats.rx_reads <= (BURSTS * 2) as u64,
        "expected one descriptor read per burst, got {}",
        stats.rx_reads
    );
    assert!(
        stats.rx_gso >= BURSTS as u64,
        "the kernel never coalesced a UDP_SEGMENT burst"
    );

    // TX: the kernel must accept one coalesced 46-segment TCP super-packet.
    let mut batch = TxBatch::default();
    for i in 0..SEGMENTS {
        assert!(batch.push(&tcp_packet(
            (i * SEGMENT) as u32,
            SEGMENT,
            i + 1 == SEGMENTS
        )));
    }
    let wire = batch.take().expect("gso buffer");
    let hdr = VirtioNetHdr::parse(&wire).expect("header");
    assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
    assert_eq!(hdr.gso_size as usize, SEGMENT);
    // SAFETY: `tun.fd` is live and `wire` is readable for the call.
    let written = unsafe { libc::write(tun.fd.as_raw_fd(), wire.as_ptr().cast(), wire.len()) };
    assert_eq!(
        written,
        wire.len() as isize,
        "kernel rejected GSO write: {}",
        io::Error::last_os_error()
    );

    // TX (UDP): the kernel must accept one coalesced UDP_L4 super-packet.
    // Local delivery is not asserted: host INPUT policies (e.g. UFW DROP)
    // legitimately eat tun-ingress datagrams, and the segmented checksums
    // are covered by the unit round-trip tests plus the RX phase above.
    let mut batch = TxBatch::default();
    for i in 0..SEGMENTS {
        assert!(batch.push(&udp_packet(i as u8, SEGMENT)), "push {i}");
    }
    let wire = batch.take().expect("udp gso buffer");
    let hdr = VirtioNetHdr::parse(&wire).expect("header");
    assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_UDP_L4);
    assert_eq!(hdr.gso_size as usize, SEGMENT);
    // SAFETY: `tun.fd` is live and `wire` is readable for the call.
    let written = unsafe { libc::write(tun.fd.as_raw_fd(), wire.as_ptr().cast(), wire.len()) };
    assert_eq!(
        written,
        wire.len() as isize,
        "kernel rejected UDP GSO write: {}",
        io::Error::last_os_error()
    );
}
