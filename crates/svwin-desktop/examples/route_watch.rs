//! Netlink route-monitor measurements (T245), `docs/bench/netlink.md`.
//!
//! Three layers, labelled as such in the output:
//! - route-change detection latency, "before" = a labelled replica of the
//!   pre-T245 loop (1 s sleep + `/proc/net/route*` fingerprint, exactly the
//!   old `sleep_until_next_probe` tick) vs "after" = the production
//!   [`spawn_monitor`] with a counting failover, driven by real default
//!   route switches inside a private network namespace (two veth device
//!   pair). Run under `unshare -rn` with `--netns`; the host routing table
//!   (and the operator's tun0) are never touched:
//!   `unshare -rn ./target/debug/examples/route_watch --netns`
//! - idle wakeups: voluntary context-switch and CPU-tick deltas over a
//!   10 s window, legacy tick replica vs the production monitor sleeping
//!   on its netlink socket;
//! - active-traffic RTT percentiles through the production SOCKS5 relay
//!   (loopback echo). T245 does not touch the data path; this is the
//!   no-regression baseline on the same binary.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use svwin_core::outbound::direct::DirectOutbound;
use svwin_core::outbound::{
    BoxedStream, NoopProtector, Outbound, OutboundError, RebindStats, Target,
};
use svwin_core::router::{OutboundSet, Router};
use svwin_core::routing::RoutingTable;
use svwin_desktop::socks5;
use svwin_desktop::supervisor::{
    FailoverOutbound, MonitorConfig, ProbePath, TrafficMeter, spawn_monitor,
};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const SWITCHES: usize = 12;
const IDLE_WINDOW: Duration = Duration::from_secs(10);
const ECHO_SAMPLES: usize = 2000;
const ECHO_PAYLOAD: usize = 64;

/// Counts rebinds (T225 fan-out target), like the supervisor unit tests.
#[derive(Debug, Default)]
struct CountingOutbound {
    rebinds: AtomicUsize,
}

impl Outbound for CountingOutbound {
    fn connect<'a>(
        &'a self,
        _target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async { Err(OutboundError::Blocked) })
    }

    fn rebind(&self) -> RebindStats {
        self.rebinds.fetch_add(1, Ordering::SeqCst);
        RebindStats {
            tunnels_dropped: 1,
            ..Default::default()
        }
    }
}

fn percent(values: &[Duration], pct: f64) -> Duration {
    if values.is_empty() {
        return Duration::ZERO;
    }
    let mut sorted = values.to_vec();
    sorted.sort();
    let index = ((pct / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[index.saturating_sub(1).min(sorted.len() - 1)]
}

fn summarize(label: &str, values: &[Duration]) {
    println!(
        "{label}: n={} p50={:?} p99={:?} max={:?}",
        values.len(),
        percent(values, 50.0),
        percent(values, 99.0),
        values.iter().max().copied().unwrap_or_default(),
    );
}

/// Replica of the pre-T245 fingerprint (FNV-1a over `/proc/net/route*`):
/// the "before" detector. Labelled replica - the production code now
/// checks the same fingerprint only on netlink events (T245).
fn legacy_fingerprint() -> u64 {
    let v4 = std::fs::read("/proc/net/route").unwrap_or_default();
    let v6 = std::fs::read("/proc/net/ipv6_route").unwrap_or_default();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in v4.iter().chain(v6.iter()) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn voluntary_ctxt_switches() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|line| {
            line.strip_prefix("voluntary_ctxt_switches:")
                .and_then(|value| value.trim().parse().ok())
        })
        .unwrap_or_default()
}

fn cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let Some((_, rest)) = stat.rsplit_once(')') else {
        return 0;
    };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // rest starts at field 3 (state); utime is field 14, stime field 15.
    let parse = |index: usize| fields.get(index).and_then(|v| v.parse::<u64>().ok());
    parse(11).unwrap_or_default() + parse(12).unwrap_or_default()
}

fn ip(args: &[&str]) {
    let output = std::process::Command::new("ip")
        .args(args)
        .output()
        .expect("ip binary");
    assert!(
        output.status.success(),
        "ip {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn counting_failover() -> (Arc<FailoverOutbound>, Arc<CountingOutbound>) {
    let counting = Arc::new(CountingOutbound::default());
    let failover = Arc::new(
        FailoverOutbound::new(vec![(
            "bench".to_owned(),
            Arc::clone(&counting) as Arc<dyn Outbound>,
        )])
        .expect("failover"),
    );
    (failover, counting)
}

fn monitor_config(closed_port: u16) -> MonitorConfig {
    MonitorConfig {
        interval: Duration::from_secs(3600),
        timeout: Duration::from_millis(200),
        target: Target {
            address: VlessAddress::Ipv4(std::net::Ipv4Addr::LOCALHOST),
            port: closed_port,
        },
        path: ProbePath::Tunnel,
        traffic: TrafficMeter::default(),
        adaptive: true,
    }
}

async fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    port
}

/// Detection section: real default-route switches in a private netns.
async fn detection_section() {
    ip(&["link", "set", "lo", "up"]);
    let _ = std::process::Command::new("ip")
        .args(["link", "del", "veth0"])
        .output();
    ip(&[
        "link", "add", "veth0", "type", "veth", "peer", "name", "veth1",
    ]);
    ip(&["link", "set", "veth0", "up"]);
    ip(&["link", "set", "veth1", "up"]);
    ip(&["addr", "add", "10.0.0.1/24", "dev", "veth0"]);
    ip(&["addr", "add", "10.0.0.2/24", "dev", "veth1"]);
    ip(&[
        "route", "replace", "default", "via", "10.0.0.2", "dev", "veth0",
    ]);
    println!("netns setup: default via 10.0.0.2 dev veth0");
    println!(
        "route table:\n{}",
        String::from_utf8_lossy(
            &std::process::Command::new("ip")
                .args(["route"])
                .output()
                .expect("ip route")
                .stdout
        )
    );
    println!("legacy fingerprint at setup: {:#x}", legacy_fingerprint());

    // "Before": the legacy 1 s tick replica on its own thread.
    let legacy_hits: Arc<std::sync::Mutex<Vec<Instant>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let legacy_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let legacy_thread = {
        let hits = Arc::clone(&legacy_hits);
        let stop = Arc::clone(&legacy_stop);
        std::thread::spawn(move || {
            let mut last = legacy_fingerprint();
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(1));
                let now_fp = legacy_fingerprint();
                if now_fp != last {
                    last = now_fp;
                    hits.lock().expect("hits").push(Instant::now());
                }
            }
        })
    };

    // "After": the production monitor (netlink source on Linux).
    let (failover, counting) = counting_failover();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (task, _snapshots) = spawn_monitor(
        Arc::clone(&failover),
        monitor_config(closed_port().await),
        shutdown_rx,
    );
    tokio::time::sleep(Duration::from_millis(500)).await;

    let mut legacy_lat: Vec<Duration> = Vec::new();
    let mut netlink_lat: Vec<Duration> = Vec::new();
    let mut missed = 0usize;
    for switch in 0..SWITCHES {
        // Decorrelate the legacy tick phase: without jitter the bench
        // waits for the legacy detector after every switch, which would
        // synchronise phases and always measure a full tick period.
        let jitter_ms = (switch as u64).wrapping_mul(2654435761) % 900;
        tokio::time::sleep(Duration::from_millis(jitter_ms)).await;
        let (via, dev) = if switch % 2 == 0 {
            ("10.0.0.1", "veth1")
        } else {
            ("10.0.0.2", "veth0")
        };
        let rebinds_before = counting.rebinds.load(Ordering::SeqCst);
        let legacy_before = legacy_hits.lock().expect("hits").len();
        let t0 = Instant::now();
        ip(&["route", "replace", "default", "via", via, "dev", dev]);

        let mut netlink_at = None;
        let mut legacy_at = None;
        let deadline = t0 + Duration::from_secs(4);
        while Instant::now() < deadline && (netlink_at.is_none() || legacy_at.is_none()) {
            if netlink_at.is_none() && counting.rebinds.load(Ordering::SeqCst) > rebinds_before {
                netlink_at = Some(Instant::now());
            }
            if legacy_at.is_none() {
                let hits = legacy_hits.lock().expect("hits");
                if hits.len() > legacy_before {
                    legacy_at = Some(hits[legacy_before]);
                }
            }
            if netlink_at.is_none() || legacy_at.is_none() {
                tokio::time::sleep(Duration::from_micros(200)).await;
            }
        }
        match (netlink_at, legacy_at) {
            (Some(at), Some(lt)) => {
                let nl = at.duration_since(t0);
                let lg = lt.duration_since(t0);
                netlink_lat.push(nl);
                legacy_lat.push(lg);
                println!("switch {switch}: netlink={nl:?} legacy_tick={lg:?}");
            }
            other => {
                missed += 1;
                println!("switch {switch}: MISSED netlink={other:?}");
            }
        }
    }
    let _ = shutdown_tx.send(true);
    let _ = task.await;
    legacy_stop.store(true, Ordering::Relaxed);
    let _ = legacy_thread.join();
    println!("switches={SWITCHES} missed={missed}");
    summarize("detection legacy 1s tick (before)", &legacy_lat);
    summarize("detection netlink+debounce (after)", &netlink_lat);
    let rebinds = counting.rebinds.load(Ordering::SeqCst);
    println!("netlink rebinds counted: {rebinds} (one per switch expected)");
}

/// Idle section: wakeups + CPU over one window, both detectors.
async fn idle_section() {
    // Legacy replica: sleep 1 s, fingerprint, repeat.
    let ctxt_before = voluntary_ctxt_switches();
    let cpu_before = cpu_ticks();
    let mut ticks = 0usize;
    let end = Instant::now() + IDLE_WINDOW;
    while Instant::now() < end {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let _ = legacy_fingerprint();
        ticks += 1;
    }
    println!(
        "idle legacy: ticks={ticks} voluntary_ctxt_delta={} cpu_ticks_delta={} \
         (extrapolated route ticks/hour at this cadence: {})",
        voluntary_ctxt_switches() - ctxt_before,
        cpu_ticks() - cpu_before,
        ticks * 3600 / IDLE_WINDOW.as_secs() as usize,
    );

    // Production monitor on its netlink socket (first probe fails fast,
    // then it sleeps on epoll until the 15 s fast-probe deadline).
    let (failover, _counting) = counting_failover();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (task, _snapshots) =
        spawn_monitor(failover, monitor_config(closed_port().await), shutdown_rx);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let ctxt_before = voluntary_ctxt_switches();
    let cpu_before = cpu_ticks();
    tokio::time::sleep(IDLE_WINDOW).await;
    println!(
        "idle netlink: voluntary_ctxt_delta={} cpu_ticks_delta={} \
         (route wakeups in window: 0 expected)",
        voluntary_ctxt_switches() - ctxt_before,
        cpu_ticks() - cpu_before,
    );
    let _ = shutdown_tx.send(true);
    let _ = task.await;
}

/// Active-traffic section: ping-pong RTT through the production SOCKS5
/// relay + direct outbound (the data path T245 does not touch).
async fn echo_section() {
    // Echo backend.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("echo");
    let echo_addr = echo_listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let Ok((mut socket, _)) = echo_listener.accept().await else {
            return;
        };
        let mut buf = vec![0u8; ECHO_PAYLOAD];
        loop {
            match socket.read_exact(&mut buf).await {
                Ok(_) => {
                    if socket.write_all(&buf).await.is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    });

    let protector: svwin_core::outbound::SharedProtector = Arc::new(NoopProtector);
    let mut set = OutboundSet::default();
    set.insert(
        "direct",
        Arc::new(DirectOutbound::new(protector)) as Arc<dyn Outbound>,
    )
    .expect("insert");
    let router = Arc::new(Router::from_parts(
        set,
        RoutingTable::new(Vec::new(), "direct", None),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("socks");
    let proxy: SocketAddr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(async move {
        let _ = socks5::serve(
            listener,
            router,
            socks5::Socks5Options::default(),
            shutdown_rx,
        )
        .await;
    });

    let target = Target {
        address: VlessAddress::Ipv4(std::net::Ipv4Addr::LOCALHOST),
        port: echo_addr.port(),
    };
    let mut stream: TcpStream = socks5::open_tunnel(proxy, &target)
        .await
        .expect("open tunnel");
    let payload = vec![0xABu8; ECHO_PAYLOAD];
    let mut buf = vec![0u8; ECHO_PAYLOAD];
    let mut samples = Vec::with_capacity(ECHO_SAMPLES);
    // Warm-up (connection handling amortised away from the percentiles).
    for _ in 0..50 {
        stream.write_all(&payload).await.expect("warm write");
        stream.read_exact(&mut buf).await.expect("warm read");
    }
    for _ in 0..ECHO_SAMPLES {
        let started = Instant::now();
        stream.write_all(&payload).await.expect("write");
        stream.read_exact(&mut buf).await.expect("read");
        samples.push(started.elapsed());
    }
    assert_eq!(buf, payload);
    summarize("socks5 loopback echo rtt", &samples);
    let _ = shutdown_tx.send(true);
    let _ = server.await;
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let netns = std::env::args().any(|arg| arg == "--netns");
    if netns {
        detection_section().await;
    } else {
        println!("detection section skipped (run under `unshare -rn --netns` for it)");
    }
    idle_section().await;
    echo_section().await;
}
