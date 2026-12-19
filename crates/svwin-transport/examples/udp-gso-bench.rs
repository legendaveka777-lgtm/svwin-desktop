//! UDP GSO coalescing bench over a socketpair (no TUN, no root needed).
//!
//! Feeds 100k UDP/IPv4 datagrams (64..=512 B) into a [`GsoDevice`] in four
//! traffic patterns and compares the GSO path against the per-packet fallback
//! (`offload = 0`): descriptor writes per datagram, datagrams/s, CPU and the
//! p50/p99 of one 64-packet flush round (the stack's `TX_BATCH` window).
//!
//! ```text
//! cargo run --release -p svwin-transport --example udp-gso-bench
//! ```

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use svwin_transport::gso::GsoDevice;
use svwin_transport::tun::{RawTunFd, RawTunIo};
use tokio::io::AsyncWriteExt;

const MTU: usize = 1500;
const PACKETS: usize = 100_000;
const ROUND: usize = 64; // the stack's TX_BATCH flush window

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

fn pseudo_v4(src: [u8; 4], dst: [u8; 4], len: u16) -> u32 {
    let mut sum = 0u32;
    for pair in [src, dst] {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
        sum += u32::from(u16::from_be_bytes([pair[2], pair[3]]));
    }
    sum + 17 + u32::from(len)
}

/// One UDP/IPv4 datagram of `total` bytes (28..=512), valid checksums,
/// payload filled with the low byte of `seq`.
fn udp_packet(flow: u16, seq: u32, total: usize) -> Vec<u8> {
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[4..6].copy_from_slice(&flow.wrapping_add(seq as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[10, 0, 0, 1]);
    p[16..20].copy_from_slice(&[10, 0, 0, 2]);
    let ip = checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&ip.to_be_bytes());
    let src_port = 30000u16 + flow;
    p[20..22].copy_from_slice(&src_port.to_be_bytes());
    p[22..24].copy_from_slice(&9000u16.to_be_bytes());
    p[24..26].copy_from_slice(&((total - 20) as u16).to_be_bytes());
    for (i, byte) in p[28..].iter_mut().enumerate() {
        *byte = ((seq as usize + i) & 0xff) as u8;
    }
    let psum = pseudo_v4([10, 0, 0, 1], [10, 0, 0, 2], (total - 20) as u16);
    let csum = checksum(&p[20..], psum);
    p[26..28].copy_from_slice(&csum.to_be_bytes());
    p
}

fn fixed_size(flow: usize) -> usize {
    64 + (flow * 131) % 449
}

fn varying_size(seq: usize) -> usize {
    64 + ((seq.wrapping_mul(2_654_435_761) >> 16) % 449)
}

struct Pattern {
    name: &'static str,
    packets: Vec<Vec<u8>>,
}

fn flow_major(flows: usize, per_flow: usize, fixed: bool) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(flows * per_flow);
    for flow in 0..flows {
        for seq in 0..per_flow {
            let total = if fixed {
                fixed_size(flow)
            } else {
                varying_size(flow * per_flow + seq)
            };
            out.push(udp_packet(flow as u16, seq as u32, total));
        }
    }
    out
}

fn round_robin(flows: usize, rounds: usize, fixed: bool) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(flows * rounds);
    for seq in 0..rounds {
        for flow in 0..flows {
            let total = if fixed {
                fixed_size(flow)
            } else {
                varying_size(seq * flows + flow)
            };
            out.push(udp_packet(flow as u16, seq as u32, total));
        }
    }
    out
}

fn patterns() -> Vec<Pattern> {
    vec![
        Pattern {
            name: "burst-1000flows-fixed",
            packets: flow_major(1000, PACKETS / 1000, true),
        },
        Pattern {
            name: "interleaved-32flows-fixed",
            packets: round_robin(32, PACKETS / 32, true),
        },
        Pattern {
            name: "interleaved-1000flows-fixed",
            packets: round_robin(1000, PACKETS / 1000, true),
        },
        Pattern {
            name: "single-flow-varying",
            packets: flow_major(1, PACKETS, false),
        },
    ]
}

#[derive(Default, Clone, Copy)]
struct Cpu {
    user_us: u64,
    sys_us: u64,
}

impl Cpu {
    fn now() -> Self {
        let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: `usage` is a valid `rusage` for the call.
        unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
        Self {
            user_us: (usage.ru_utime.tv_sec * 1_000_000 + usage.ru_utime.tv_usec) as u64,
            sys_us: (usage.ru_stime.tv_sec * 1_000_000 + usage.ru_utime.tv_usec) as u64,
        }
    }

    fn since(self, earlier: Self) -> Self {
        Self {
            user_us: self.user_us.saturating_sub(earlier.user_us),
            sys_us: self.sys_us.saturating_sub(earlier.sys_us),
        }
    }

    fn total_ms(self) -> f64 {
        (self.user_us + self.sys_us) as f64 / 1000.0
    }
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    sorted[((sorted.len() - 1) as f64 * q) as usize]
}

struct Run {
    writes: u64,
    packets: u64,
    drained: u64,
    wall: Duration,
    cpu_ms: f64,
    round_us: Vec<f64>,
}

async fn run_device(packets: &[Vec<u8>], offload: u32) -> Run {
    let mut fds = [0 as RawFd; 2];
    // SAFETY: `fds` has room for two descriptors; `socketpair` fills both.
    let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "socketpair: {}", io::Error::last_os_error());
    // SAFETY: fresh descriptors owned by us.
    let (device_fd, peer_fd) =
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    let sndbuf: libc::c_int = 8 * 1024 * 1024;
    for fd in [fds[0], fds[1]] {
        // SAFETY: both descriptors are live; `sndbuf` outlives the call.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                &sndbuf as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "SO_SNDBUF: {}", io::Error::last_os_error());
    }
    // SAFETY: `peer_fd` is live for the whole thread.
    unsafe {
        let flags = libc::fcntl(peer_fd.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(peer_fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    let done = std::sync::Arc::new(AtomicBool::new(false));
    let drainer_done = done.clone();
    let drainer = std::thread::spawn(move || {
        let mut buf = vec![0u8; 70_000];
        let mut total = 0u64;
        loop {
            // SAFETY: `buf` is writable and large enough for any datagram.
            let n = unsafe { libc::read(peer_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                total += 1;
                continue;
            }
            if drainer_done.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_micros(50));
        }
        total
    });

    let cpu0 = Cpu::now();
    let started = Instant::now();
    let mut round_us = Vec::with_capacity(packets.len() / ROUND + 1);
    let mut round_start = Instant::now();
    let writes;
    let accepted;
    {
        let raw = RawTunFd::from_owned(device_fd);
        let io = RawTunIo::new(raw).expect("register");
        let mut device = GsoDevice::with_offload(io, MTU, offload);
        for (i, packet) in packets.iter().enumerate() {
            device.write_all(packet).await.expect("write");
            if (i + 1) % ROUND == 0 {
                device.flush().await.expect("flush");
                round_us.push(round_start.elapsed().as_secs_f64() * 1e6);
                round_start = Instant::now();
            }
        }
        device.flush().await.expect("flush");
        let stats = device.stats();
        writes = stats.tx_writes;
        accepted = stats.tx_packets;
    }
    let wall = started.elapsed();
    let cpu_ms = Cpu::now().since(cpu0).total_ms();

    // The drainer counts socketpair datagrams (one per descriptor write);
    // give it a short grace period to empty the socket buffer, then stop.
    std::thread::sleep(Duration::from_millis(300));
    done.store(true, Ordering::Relaxed);
    let drained = drainer.join().expect("drainer");
    round_us.sort_by(|a, b| a.partial_cmp(b).unwrap());
    Run {
        writes,
        packets: accepted,
        drained,
        wall,
        cpu_ms,
        round_us,
    }
}

fn main() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    for pattern in patterns() {
        for (label, offload) in [("gso", u32::MAX), ("off", 0u32)] {
            let run = runtime.block_on(run_device(&pattern.packets, offload));
            let secs = run.wall.as_secs_f64();
            println!(
                "{:<26} {:<3} packets={:>7} writes={:>7} writes/packet={:.3} \
                 datagrams/s={:>12.0} wall={:>8.1} ms cpu={:>7.1} ms \
                 round p50={:>7.1} us p99={:>8.1} us drained_msgs={}",
                pattern.name,
                label,
                run.packets,
                run.writes,
                run.writes as f64 / run.packets.max(1) as f64,
                run.packets as f64 / secs,
                secs * 1000.0,
                run.cpu_ms,
                percentile(&run.round_us, 0.5),
                percentile(&run.round_us, 0.99),
                run.drained,
            );
        }
    }
}
