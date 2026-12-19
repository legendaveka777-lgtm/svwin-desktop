//! Cold-start measurement for the persistent DNS cache (T253).
//!
//! A loopback mock upstream answers every A query after an artificial
//! RTT (`--delay-ms`, default 2 ms) and counts datagrams. The workload is
//! 1000 distinct names (`host<i>.example.com`), resolved with 32-way
//! concurrency — the first-requests-after-restart shape.
//!
//! Each round measures, for a cold resolver (persistence disabled) and
//! for a resolver restarted over a flushed cache file: construction time
//! (includes the cache load), time to the first successful resolve, wall
//! time and qps for the 1000 queries, and upstream datagrams sent.
//!
//! Run: `cargo run --release -p svwin-transport --example dns_persist_bench [-- --delay-ms 2 --rounds 3]`

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use svwin_transport::dns::{DnsConfig, DnsResolver, Upstream};
use svwin_transport::protect::NoopProtector;

const NAMES: usize = 1000;
const CONCURRENCY: usize = 32;

fn query_bytes(name: &str) -> Vec<u8> {
    let mut message = Message::query();
    message.metadata.id = 0x1234;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(name).expect("valid DNS name"),
        RecordType::A,
    ));
    message.to_vec().expect("query encodes")
}

fn response_bytes(query: &[u8]) -> Vec<u8> {
    let mut message = Message::from_vec(query).expect("query parses");
    message.metadata.message_type = MessageType::Response;
    message.metadata.recursion_available = true;
    if let Some(question) = message.queries.first().cloned() {
        message.add_answer(Record::from_rdata(
            question.name().clone(),
            3600,
            RData::A(A(Ipv4Addr::new(127, 0, 0, 2))),
        ));
    }
    message.to_vec().expect("response encodes")
}

struct MockUpstream {
    addr: SocketAddr,
    queries: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

async fn spawn_mock(delay: Duration) -> MockUpstream {
    let socket = Arc::new(
        tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind"),
    );
    let addr = socket.local_addr().expect("mock addr");
    let queries = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&queries);
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 1500];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };
            counter.fetch_add(1, Ordering::Relaxed);
            let response = response_bytes(&buffer[..len]);
            let socket = Arc::clone(&socket);
            // Per-query tasks: the artificial RTT must not serialize the
            // upstream, or the mock itself becomes the bottleneck.
            tokio::spawn(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let _ = socket.send_to(&response, peer).await;
            });
        }
    });
    MockUpstream {
        addr,
        queries,
        task,
    }
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn resolver_with(upstream: SocketAddr, persist_path: Option<std::path::PathBuf>) -> DnsResolver {
    DnsResolver::new(
        DnsConfig {
            upstreams: vec![Upstream::plain(upstream)],
            persist_cache_path: persist_path,
            ..DnsConfig::default()
        },
        Arc::new(NoopProtector),
    )
}

async fn resolve_workload(resolver: &DnsResolver, queries: &[Vec<u8>]) -> (Duration, Duration) {
    let first_start = Instant::now();
    resolver.resolve(&queries[0]).await.expect("first resolve");
    let first = first_start.elapsed();

    let semaphore = Arc::new(tokio::sync::Semaphore::new(CONCURRENCY));
    let start = Instant::now();
    let mut set = tokio::task::JoinSet::new();
    for query in &queries[1..] {
        let resolver = resolver.clone();
        let query = query.clone();
        let semaphore = Arc::clone(&semaphore);
        set.spawn(async move {
            let _permit = semaphore.acquire().await.expect("semaphore");
            resolver.resolve(&query).await.expect("resolve");
        });
    }
    while set.join_next().await.is_some() {}
    (first, start.elapsed())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut delay_ms = 2u64;
    let mut rounds = 3usize;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--delay-ms" => {
                delay_ms = args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or(2);
                i += 2;
            }
            "--rounds" => {
                rounds = args.get(i + 1).and_then(|v| v.parse().ok()).unwrap_or(3);
                i += 2;
            }
            other => {
                eprintln!("unknown arg: {other}");
                std::process::exit(2);
            }
        }
    }

    let delay = Duration::from_millis(delay_ms);
    let mock = spawn_mock(delay).await;
    let names: Vec<String> = (0..NAMES).map(|n| format!("host{n}.example.com")).collect();
    let queries: Vec<Vec<u8>> = names.iter().map(|n| query_bytes(n)).collect();

    let dir = std::env::temp_dir().join(format!("svwin-dns-persist-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("bench dir");
    let cache_file = dir.join("dns-cache.bin");

    // Prime a persistent cache exactly once (the pre-restart process).
    let primer = resolver_with(mock.addr, Some(cache_file.clone()));
    let (_, prime_elapsed) = resolve_workload(&primer, &queries).await;
    let prime_start = Instant::now();
    primer.flush_persistent_cache().expect("flush");
    let flush_elapsed = prime_start.elapsed();
    drop(primer);
    let file_bytes = std::fs::metadata(&cache_file).map(|m| m.len()).unwrap_or(0);
    println!(
        "prime: {NAMES} resolves in {:?} ({:.0} qps), flush {:?}, cache file {file_bytes} bytes",
        prime_elapsed,
        NAMES as f64 / prime_elapsed.as_secs_f64(),
        flush_elapsed
    );

    for round in 0..rounds {
        // Cold: a resolver with persistence disabled sees an empty cache.
        let before = mock.queries.load(Ordering::Relaxed);
        let built = Instant::now();
        let cold = DnsResolver::new(
            DnsConfig {
                upstreams: vec![Upstream::plain(mock.addr)],
                persist_cache: false,
                ..DnsConfig::default()
            },
            Arc::new(NoopProtector),
        );
        let cold_built = built.elapsed();
        let (cold_first, cold_total) = resolve_workload(&cold, &queries).await;
        let cold_upstream = mock.queries.load(Ordering::Relaxed) - before;
        drop(cold);
        println!(
            "round {round} cold:        build {:?}, first {:?}, {NAMES} in {:?} ({:.0} qps), upstream {cold_upstream}",
            cold_built,
            cold_first,
            cold_total,
            NAMES as f64 / cold_total.as_secs_f64()
        );

        // Restarted: a new resolver over the flushed file.
        let before = mock.queries.load(Ordering::Relaxed);
        let built = Instant::now();
        let warm = resolver_with(mock.addr, Some(cache_file.clone()));
        let warm_built = built.elapsed();
        let (warm_first, warm_total) = resolve_workload(&warm, &queries).await;
        let warm_upstream = mock.queries.load(Ordering::Relaxed) - before;
        println!(
            "round {round} restarted:   build {:?}, first {:?}, {NAMES} in {:?} ({:.0} qps), upstream {warm_upstream}",
            warm_built,
            warm_first,
            warm_total,
            NAMES as f64 / warm_total.as_secs_f64()
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
