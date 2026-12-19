//! Микробенчмарки DNS-резолвера (`svwin_transport::dns`).
//!
//! Сеть не используется: upstream - локальный мок UDP-сервера на loopback,
//! который отвечает A-записью и считает запросы. Это позволяет отдельно
//! мерить hosts-hit, cache hit/miss, single-flight и чистый парсинг
//! запроса/ответа.

use std::collections::HashMap;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use hickory_proto::op::{Message, MessageType, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::A};
use svwin_transport::dns::{DnsConfig, DnsResolver, Upstream};
use svwin_transport::protect::NoopProtector;
use tokio::net::UdpSocket;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

fn query_bytes(name: &str, record_type: RecordType) -> Vec<u8> {
    let mut message = Message::query();
    message.metadata.id = 0x1234;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(name).expect("valid DNS name"),
        record_type,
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

/// Локальный UDP DNS-сервер: отвечает A-записью, опционально с задержкой,
/// и считает пришедшие запросы.
struct MockUpstream {
    address: SocketAddr,
    queries: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl MockUpstream {
    fn spawn(runtime: &Runtime, delay: Duration) -> Self {
        let socket = runtime
            .block_on(UdpSocket::bind("127.0.0.1:0"))
            .expect("mock upstream binds");
        let address = socket.local_addr().expect("mock upstream address");
        let queries = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&queries);
        let task = runtime.spawn(async move {
            let mut buffer = [0u8; 1500];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                    break;
                };
                counter.fetch_add(1, Ordering::Relaxed);
                let response = response_bytes(&buffer[..len]);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if socket.send_to(&response, peer).await.is_err() {
                    break;
                }
            }
        });
        Self {
            address,
            queries,
            task,
        }
    }

    fn count(&self) -> usize {
        self.queries.load(Ordering::Relaxed)
    }
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn resolver(
    upstreams: Vec<Upstream>,
    cache_capacity: usize,
    hosts: HashMap<String, Vec<IpAddr>>,
) -> DnsResolver {
    DnsResolver::new(
        DnsConfig {
            upstreams,
            cache_capacity,
            fake_ip: false,
            fake_ip_config: Default::default(),
            ttl_min: Duration::from_secs(3600),
            ttl_max: Duration::from_secs(3600),
            hosts,
            query_strategy: Default::default(),
            ipv6: true,
            ..DnsConfig::default()
        },
        Arc::new(NoopProtector),
    )
}

fn bench_hosts_hit(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let mut hosts = HashMap::new();
    hosts.insert(
        "example.com".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
    );
    let resolver = resolver(Vec::new(), 0, hosts);
    let query = query_bytes("example.com", RecordType::A);
    c.bench_function("dns_resolve_hosts_hit", |b| {
        b.iter(|| {
            runtime.block_on(async {
                black_box(
                    resolver
                        .resolve(black_box(&query))
                        .await
                        .expect("hosts answer"),
                )
            })
        })
    });
}

fn bench_cache_hit(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let mock = MockUpstream::spawn(&runtime, Duration::ZERO);
    let resolver = resolver(vec![Upstream::plain(mock.address)], 1024, HashMap::new());
    let query = query_bytes("cached.example.com", RecordType::A);
    runtime
        .block_on(resolver.resolve(&query))
        .expect("prime the cache");
    let primed = mock.count();
    runtime
        .block_on(resolver.resolve(&query))
        .expect("second resolve");
    assert_eq!(
        mock.count(),
        primed,
        "second resolve must be served from the cache"
    );
    c.bench_function("dns_resolve_cache_hit", |b| {
        b.iter(|| {
            runtime.block_on(async {
                black_box(
                    resolver
                        .resolve(black_box(&query))
                        .await
                        .expect("cache hit"),
                )
            })
        })
    });
}

fn bench_cache_miss(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let mock = MockUpstream::spawn(&runtime, Duration::ZERO);
    // cache_capacity = 0: every resolve goes upstream.
    let resolver = resolver(vec![Upstream::plain(mock.address)], 0, HashMap::new());
    let query = query_bytes("miss.example.com", RecordType::A);
    let mut group = c.benchmark_group("dns_resolve_cache_miss");
    group.sample_size(30);
    group.bench_function("upstream_roundtrip", |b| {
        b.iter(|| {
            runtime.block_on(async {
                black_box(
                    resolver
                        .resolve(black_box(&query))
                        .await
                        .expect("upstream answer"),
                )
            })
        })
    });
    group.finish();
}

const CONCURRENT: usize = 16;

async fn resolve_many(resolver: Arc<DnsResolver>, query: Arc<Vec<u8>>, n: usize) {
    let mut tasks = Vec::with_capacity(n);
    for _ in 0..n {
        let resolver = Arc::clone(&resolver);
        let query = Arc::clone(&query);
        tasks.push(tokio::spawn(async move {
            resolver.resolve(&query).await.expect("concurrent resolve")
        }));
    }
    for task in tasks {
        black_box(task.await.expect("resolve task"));
    }
}

fn bench_single_flight(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    // 2 ms задержки хватает, чтобы все конкурентные запросы успели
    // присоединиться к одному рейсу.
    let mock = MockUpstream::spawn(&runtime, Duration::from_millis(2));
    let resolver = Arc::new(resolver(
        vec![Upstream::plain(mock.address)],
        0,
        HashMap::new(),
    ));
    let query = Arc::new(query_bytes("flight.example.com", RecordType::A));

    let before = mock.count();
    runtime.block_on(resolve_many(
        Arc::clone(&resolver),
        Arc::clone(&query),
        CONCURRENT,
    ));
    assert_eq!(
        mock.count() - before,
        1,
        "{CONCURRENT} concurrent resolves must share one upstream query"
    );

    let mut group = c.benchmark_group("dns_single_flight");
    group.sample_size(30);
    group.bench_function("16_concurrent", |b| {
        b.iter(|| {
            let before = mock.count();
            runtime.block_on(resolve_many(
                Arc::clone(&resolver),
                Arc::clone(&query),
                CONCURRENT,
            ));
            black_box(mock.count() - before)
        })
    });
    group.finish();
}

fn bench_message_parse(c: &mut Criterion) {
    let query = query_bytes("parse.example.com", RecordType::AAAA);
    let response = response_bytes(&query);
    let mut group = c.benchmark_group("dns_message_parse");
    group.bench_function("query", |b| {
        b.iter(|| black_box(Message::from_vec(black_box(&query)).expect("query parses")))
    });
    group.bench_function("response", |b| {
        b.iter(|| black_box(Message::from_vec(black_box(&response)).expect("response parses")))
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_hosts_hit,
    bench_cache_hit,
    bench_cache_miss,
    bench_single_flight,
    bench_message_parse
);
criterion_main!(benches);
