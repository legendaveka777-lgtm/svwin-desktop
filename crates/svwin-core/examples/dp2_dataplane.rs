//! T378: end-to-end data plane stand - TUN <-> smoltcp <-> relay <-> direct
//! outbound TCP, on one process.
//!
//! A throwaway network namespace hosts a real TUN queue, the userspace stack
//! ([`NetStack`]), the relay session and a loopback echo server. A TCP client
//! inside the namespace sends bulk data to a synthetic address routed into the
//! TUN; the stack terminates the connection, the relay dials the echo server
//! and pumps both directions. Everything - TUN I/O, stack, relay, outbound
//! socket, client - runs in this one process, so the process CPU is the whole
//! data plane's CPU.
//!
//! The same binary runs both variants; `SVWIN_DATAPLANE_V2` selects the
//! io_uring reactor (`1`) or the current epoll/tokio path (`0`):
//!
//! ```bash
//! cargo build --release -p svwin-core --features io-uring --example dp2_dataplane
//! unshare -Urn env SVWIN_DATAPLANE_V2=0 ./target/release/examples/dp2_dataplane --mib 1024
//! unshare -Urn env SVWIN_DATAPLANE_V2=1 ./target/release/examples/dp2_dataplane --mib 1024
//! ```

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use svwin_core::outbound::{DirectOutbound, Target};
use svwin_core::relay::relay_tcp_to;
use svwin_proto::vless::VlessAddress;
use svwin_transport::protect::NoopProtector;
use svwin_transport::stack::{NetStack, StackConfig};
use svwin_transport::tun::{TunDevice, open_multi_queue_with};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// TUN MTU (the stack and the client share it).
const MTU: usize = 1500;
/// Headroom reserved in front of a packet.
const HEADROOM: usize = 64;
/// Address of the TUN interface inside the namespace.
const TUN_ADDR: &str = "10.97.0.1/24";
/// Synthetic network routed into the TUN: the client connects here.
const SERVICE_NET: &str = "10.98.0.0/16";
const SERVICE_IP: Ipv4Addr = Ipv4Addr::new(10, 98, 0, 1);
/// Port the client connects to (the stack listens on whatever appears).
const SERVICE_PORT: u16 = 9443;
/// Chunk size of the client and of the relay's copy buffers.
const CHUNK: usize = 64 * 1024;

fn main() {
    let args = Args::parse();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let result = runtime.block_on(run(args));
    runtime.shutdown_timeout(Duration::from_millis(200));
    if let Err(error) = result {
        eprintln!("ERROR {error}");
        std::process::exit(1);
    }
}

struct Args {
    mib: u64,
    runs: usize,
    ttfb: usize,
    /// Negotiate the virtio-net header + GSO/GRO offload on the TUN.
    gso: bool,
    /// TUN MTU.
    mtu: usize,
}

impl Args {
    fn parse() -> Self {
        let mut args = Self {
            mib: 256,
            runs: 1,
            ttfb: 50,
            gso: false,
            mtu: MTU,
        };
        let mut it = std::env::args().skip(1);
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "--mib" => args.mib = it.next().and_then(|v| v.parse().ok()).expect("--mib"),
                "--runs" => args.runs = it.next().and_then(|v| v.parse().ok()).expect("--runs"),
                "--ttfb" => args.ttfb = it.next().and_then(|v| v.parse().ok()).expect("--ttfb"),
                "--gso" => args.gso = true,
                "--mtu" => args.mtu = it.next().and_then(|v| v.parse().ok()).expect("--mtu"),
                other => panic!("unknown argument {other}"),
            }
        }
        args
    }
}

/// `ip ...`, failing the run when the namespace refuses.
fn ip(args: &[&str]) -> io::Result<()> {
    let status = Command::new("ip").args(args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("ip {} failed", args.join(" "))))
    }
}

/// Process CPU time (`utime + stime`) in seconds.
fn cpu_seconds() -> f64 {
    // SAFETY: `usage` is a valid writable `rusage`.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) };
    assert_eq!(rc, 0);
    usage.ru_utime.tv_sec as f64
        + usage.ru_utime.tv_usec as f64 / 1e6
        + usage.ru_stime.tv_sec as f64
        + usage.ru_stime.tv_usec as f64 / 1e6
}

/// `(VmRSS, VmHWM)` in KiB.
fn rss_kib() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut rss = 0;
    let mut hwm = 0;
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmRSS:") {
            rss = value
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .unwrap_or(0);
        } else if let Some(value) = line.strip_prefix("VmHWM:") {
            hwm = value
                .trim()
                .trim_end_matches("kB")
                .trim()
                .parse()
                .unwrap_or(0);
        }
    }
    (rss, hwm)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

/// Echoes every byte back, in 64 KiB chunks.
async fn serve_echo(mut socket: TcpStream) {
    let mut buf = vec![0u8; CHUNK];
    loop {
        match socket.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if socket.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        }
    }
}

async fn run(args: Args) -> io::Result<()> {
    ip(&["link", "set", "lo", "up"])?;
    let name = format!("svwb{}", std::process::id() % 100_000);
    let tun = open_multi_queue_with(&name, 1, args.gso)?;
    let name = tun.name().to_owned();
    ip(&["addr", "add", TUN_ADDR, "dev", &name])?;
    ip(&["link", "set", "mtu", &args.mtu.to_string(), "dev", &name])?;
    ip(&["link", "set", &name, "up"])?;
    ip(&["route", "add", SERVICE_NET, "dev", &name])?;
    let fd = tun.into_parts().1.pop().expect("one queue");
    let offload = if args.gso {
        Some(svwin_transport::gso::apply_offload(AsRawFd::as_raw_fd(&fd))?.mask)
    } else {
        None
    };

    let echo = TcpListener::bind("127.0.0.1:0").await?;
    let echo_port = echo.local_addr()?.port();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = echo.accept().await else {
                return;
            };
            socket.set_nodelay(true).ok();
            tokio::spawn(serve_echo(socket));
        }
    });

    let device = TunDevice::open(fd, args.mtu, HEADROOM, offload)?;
    if args.gso {
        eprintln!("INFO gso offload mask 0x{:x}", offload.unwrap_or(0));
    }
    let variant = if std::env::var("SVWIN_DATAPLANE_V2")
        .is_ok_and(|v| matches!(v.trim(), "1" | "on" | "true" | "yes" | "auto"))
    {
        "dp2"
    } else {
        "base"
    };
    let mut stack_config = StackConfig {
        mtu: args.mtu,
        ..StackConfig::default()
    };
    if args.gso {
        stack_config.rx_ring_slots = 64;
        stack_config.tx_ring_slots = 128;
    }
    let stack = NetStack::spawn(device, stack_config);
    let mut incoming = stack.tcp_incoming().expect("accept queue");
    let outbound = Arc::new(DirectOutbound::new(Arc::new(NoopProtector)));
    let target = Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: echo_port,
    };
    tokio::spawn(async move {
        while let Some(connection) = incoming.recv().await {
            let outbound = Arc::clone(&outbound);
            let target = target.clone();
            tokio::spawn(async move {
                let _ = relay_tcp_to(connection, target, outbound.as_ref()).await;
            });
        }
    });

    // Warm up the stack and the relay with a short transfer.
    match tokio::time::timeout(Duration::from_secs(5), transfer(2 << 20)).await {
        Ok(result) => {
            result?;
        }
        Err(_) => {
            eprintln!(
                "DEBUG warmup timed out: stack={:?} service={SERVICE_IP}:{SERVICE_PORT} echo={echo_port}",
                stack.stats()
            );
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            if let Some(reactor) = svwin_transport::dp2::global_reactor() {
                eprintln!("DEBUG reactor={:?}", reactor.stats());
            }
            return Ok(());
        }
    }

    let mut rows = Vec::new();
    for _ in 0..args.runs {
        rows.push(transfer((args.mib << 20) as usize).await?);
    }
    let mut ttfb = Vec::new();
    for _ in 0..args.ttfb {
        ttfb.push(short_connection().await?);
    }
    ttfb.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let (rss, hwm) = rss_kib();

    let mut by_speed: Vec<(f64, f64)> = rows.clone();
    by_speed.sort_by(|a, b| a.0.partial_cmp(&b.0).expect("finite"));
    let (mib_s, cpu_us_per_mib) = by_speed[by_speed.len() / 2];
    let mut cpu_sorted: Vec<f64> = rows.iter().map(|row| row.1).collect();
    cpu_sorted.sort_by(|a, b| a.partial_cmp(b).expect("finite"));
    let gbit_s = mib_s * 8.0 * 1.048_576 / 1000.0;
    println!(
        "RESULT variant={variant} mib={} runs={} runs_mib_s={:?} median_mib_s={mib_s:.1} median_gbit_s={gbit_s:.2} median_cpu_us_per_mib={cpu_us_per_mib:.1} cpu_us_per_mib_min={:.1} ttfb_p50_us={:.1} ttfb_p99_us={:.1} rss_kib={rss} hwm_kib={hwm}",
        args.mib,
        args.runs,
        rows.iter()
            .map(|row| format!("{:.1}", row.0))
            .collect::<Vec<_>>(),
        cpu_sorted[0],
        percentile(&ttfb, 0.50) * 1e6,
        percentile(&ttfb, 0.99) * 1e6,
    );

    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if let Some(reactor) = svwin_transport::dp2::global_reactor() {
        let stats = reactor.stats();
        println!(
            "DP2 enters={} submitted={} completed={} rx_completions={} rx_bytes={} tx_completions={} tx_bytes={} enobufs={} eagain={} cancelled={} stale={} tun_pool={:?} stream_pool={:?}",
            stats.enters,
            stats.submitted,
            stats.completed,
            stats.rx_completions,
            stats.rx_bytes,
            stats.tx_completions,
            stats.tx_bytes,
            stats.eno_bufs,
            stats.eagain,
            stats.cancelled,
            stats.stale,
            reactor.tun_pool().stats(),
            reactor.stream_pool().stats(),
        );
    }
    stack.shutdown().await.ok();
    Ok(())
}

/// One bulk transfer over one tunnel connection: `(MiB/s, CPU µs per MiB)`.
async fn transfer(total: usize) -> io::Result<(f64, f64)> {
    let addr = SocketAddr::from((SERVICE_IP, SERVICE_PORT));
    let client = TcpStream::connect(addr).await?;
    client.set_nodelay(true)?;
    let (mut read_half, mut write_half) = client.into_split();
    let cpu_before = cpu_seconds();
    let started = Instant::now();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; CHUNK];
        let mut got = 0usize;
        while got < total {
            let n = read_half.read(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::other(format!(
                    "echo closed early at {got}/{total}"
                )));
            }
            got += n;
        }
        Ok::<_, io::Error>(got)
    });
    let payload = vec![0x5Au8; CHUNK];
    let mut sent = 0usize;
    while sent < total {
        let take = CHUNK.min(total - sent);
        write_half.write_all(&payload[..take]).await?;
        sent += take;
    }
    write_half.shutdown().await?;
    reader.await.expect("reader task")?;
    let elapsed = started.elapsed();
    let cpu = cpu_seconds() - cpu_before;
    let mib = total as f64 / (1024.0 * 1024.0);
    Ok((mib / elapsed.as_secs_f64(), cpu * 1e6 / mib))
}

/// Time from connect to first echoed byte on a fresh connection.
async fn short_connection() -> io::Result<f64> {
    let addr = SocketAddr::from((SERVICE_IP, SERVICE_PORT));
    let started = Instant::now();
    let mut socket = TcpStream::connect(addr).await?;
    socket.set_nodelay(true)?;
    socket.write_all(b"ping").await?;
    let mut reply = [0u8; 4];
    socket.read_exact(&mut reply).await?;
    Ok(started.elapsed().as_secs_f64())
}
