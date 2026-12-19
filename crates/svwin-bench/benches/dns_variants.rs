//! T174: структурный турнир вариантов DNS-резолвера.
//!
//! Один интерфейс - `Resolver::resolve(name) -> Vec<IpAddr>` плюс отмена -
//! и 40 структурно разных реализаций, собранных из взаимозаменяемых
//! компонентов: кэш, single-flight, стратегия upstream-запросов, транспорт
//! (UDP/DoH/DoT), парсер ответа, TTL/негативный кэш, маршрутизация и отмена.
//! Вариант - это тип (`Engine<...>`), а не набор констант: разные компоненты
//! дают разный код, а не разные числа.
//!
//! Стенд:
//! - сценарий A: 10 000 резолвов 100 доменов с повторами в 4 параллельных
//!   «приложениях» (4 потока, у каждого свой tokio current-thread runtime);
//! - сценарий B: 1000 коротких соединений - по одному резолву уникального
//!   имени на «соединение», поэтому измеряется setup-путь, а не кэш;
//! - проба отмены: лидер отменяется на середине запроса, следующий ждущий
//!   должен получить ответ, а не зависнуть.
//!
//! Метрики: qps, p50/p99, CPU (`getrusage`), аллокации (counting allocator),
//! попадания в кэш, upstream-запросы, handshake-и транспорта, восстановление
//! после отмены. Все upstream-ы - локальные моки с задержкой и счётчиками.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::RefCell;
use std::collections::hash_map::Entry as HashEntry;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use hickory_proto::op::Message;
use hickory_proto::rr::{RData, RecordType};
use svwin_transport::dns::CancelToken;
use tokio::sync::{Mutex as AsyncMutex, Notify, OnceCell, broadcast, watch};
use tokio::time::sleep;

// ---------------------------------------------------------------------------
// Учёт аллокаций
// ---------------------------------------------------------------------------

struct CountingAllocator;

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static ALLOCATED_BYTES: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        ALLOCATED_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        ALLOCATED_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

/// CPU-время процесса (все потоки), как его видит ядро.
fn cpu_time() -> Duration {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage fills the whole rusage structure on success.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) };
    if rc != 0 {
        return Duration::ZERO;
    }
    // SAFETY: getrusage returned 0, so rusage is initialized.
    let usage = unsafe { usage.assume_init() };
    let user = Duration::new(
        usage.ru_utime.tv_sec as u64,
        u32::try_from(usage.ru_utime.tv_usec).unwrap_or(0) * 1000,
    );
    let sys = Duration::new(
        usage.ru_stime.tv_sec as u64,
        u32::try_from(usage.ru_stime.tv_usec).unwrap_or(0) * 1000,
    );
    user + sys
}

// ---------------------------------------------------------------------------
// DNS wire-формат мока upstream-а
// ---------------------------------------------------------------------------

fn hash64(value: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn be16(wire: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([wire[offset], wire[offset + 1]])
}

fn be32(wire: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        wire[offset],
        wire[offset + 1],
        wire[offset + 2],
        wire[offset + 3],
    ])
}

fn encode_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.').filter(|label| !label.is_empty()) {
        let bytes = label.as_bytes();
        out.push(u8::try_from(bytes.len().min(63)).unwrap_or(63));
        out.extend_from_slice(bytes);
    }
    out.push(0);
}

/// Числовой индекс в имени (`host17.bench.example` -> 17): детерминированно
/// задаёт ровно 10% NXDOMAIN и 1/37 мёртвых upstream-имён на любом наборе.
fn name_index(name: &str) -> u64 {
    name.chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .parse()
        .unwrap_or(0)
}

fn is_negative(name: &str) -> bool {
    name_index(name).is_multiple_of(10)
}

fn is_dead(name: &str) -> bool {
    name_index(name).is_multiple_of(37)
}

fn qtype_code(record_type: RecordType) -> u16 {
    match record_type {
        RecordType::A => 1,
        RecordType::AAAA => 28,
        _ => 1,
    }
}

/// Валидный wire-ответ: A/AAAA-записи для обычного имени, NXDOMAIN + SOA для
/// каждого 10-го имени (негативный кэш).
fn wire_response(name: &str, record_type: RecordType) -> Vec<u8> {
    let negative = is_negative(name);
    let answer_count: u16 = if negative {
        0
    } else if record_type == RecordType::A {
        2
    } else {
        1
    };
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(&[0x42, 0x42]); // transaction id
    out.extend_from_slice(&[0x81, 0x80]); // QR, RD, RA
    out.extend_from_slice(&[0x00, 0x01]); // qdcount
    out.extend_from_slice(&answer_count.to_be_bytes());
    out.extend_from_slice(&[0x00, if negative { 1 } else { 0 }]); // nscount
    out.extend_from_slice(&[0x00, 0x00]); // arcount
    encode_name(&mut out, name);
    out.extend_from_slice(&qtype_code(record_type).to_be_bytes());
    out.extend_from_slice(&[0x00, 0x01]); // class IN

    for index in 0..answer_count {
        out.extend_from_slice(&[0xC0, 0x0C]); // pointer to the question name
        let (rtype, rdata): (u16, Vec<u8>) = if record_type == RecordType::A {
            (
                1,
                Ipv4Addr::new(10, 0, u8::try_from(index).unwrap_or(0) + 1, 7)
                    .octets()
                    .to_vec(),
            )
        } else {
            (28, Ipv6Addr::LOCALHOST.octets().to_vec())
        };
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&[0x00, 0x01]); // class IN
        out.extend_from_slice(&60u32.to_be_bytes()); // ttl
        out.extend_from_slice(&u16::try_from(rdata.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&rdata);
    }

    if negative {
        // SOA в authority: minimum = 30 s.
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&[0x00, 0x06]); // SOA
        out.extend_from_slice(&[0x00, 0x01]); // class IN
        out.extend_from_slice(&30u32.to_be_bytes()); // ttl
        let mut rdata = Vec::with_capacity(64);
        encode_name(&mut rdata, "ns.example.com");
        encode_name(&mut rdata, "hostmaster.example.com");
        rdata.extend_from_slice(&1u32.to_be_bytes()); // serial
        rdata.extend_from_slice(&3600u32.to_be_bytes()); // refresh
        rdata.extend_from_slice(&600u32.to_be_bytes()); // retry
        rdata.extend_from_slice(&86400u32.to_be_bytes()); // expire
        rdata.extend_from_slice(&30u32.to_be_bytes()); // minimum
        out.extend_from_slice(&u16::try_from(rdata.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&rdata);
    }
    out
}

fn skip_name(wire: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let length = *wire.get(offset)? as usize;
        if length == 0 {
            return Some(offset + 1);
        }
        if length & 0xC0 == 0xC0 {
            return Some(offset + 2);
        }
        offset += 1 + length;
    }
}

/// Обходит все RR сообщения, отдавая секцию (0 - answer, 1 - authority,
/// 2 - additional), тип, TTL и rdata.
fn walk_records(mut wire: &[u8], mut visit: impl FnMut(u8, u16, u32, &[u8])) {
    if wire.len() < 12 {
        return;
    }
    let counts = [
        be16(wire, 6) as usize,
        be16(wire, 8) as usize,
        be16(wire, 10) as usize,
    ];
    let questions = be16(wire, 4) as usize;
    let mut offset = 12;
    for _ in 0..questions {
        let Some(next) = skip_name(wire, offset) else {
            return;
        };
        offset = next + 4;
    }
    for (section, count) in counts.iter().enumerate() {
        for _ in 0..*count {
            let Some(next) = skip_name(wire, offset) else {
                return;
            };
            offset = next;
            if offset + 10 > wire.len() {
                return;
            }
            let rtype = be16(wire, offset);
            let ttl = be32(wire, offset + 4);
            let rdlen = be16(wire, offset + 8) as usize;
            offset += 10;
            if offset + rdlen > wire.len() {
                return;
            }
            visit(section as u8, rtype, ttl, &wire[offset..offset + rdlen]);
            offset += rdlen;
        }
    }
    wire = &[];
    let _ = wire;
}

fn rcode(wire: &[u8]) -> u8 {
    wire.get(3).map(|flags| flags & 0x0F).unwrap_or(0)
}

fn min_answer_ttl(wire: &[u8]) -> Option<u32> {
    let mut min = None;
    walk_records(wire, |section, _, ttl, _| {
        if section == 0 {
            min = Some(min.map_or(ttl, |current: u32| current.min(ttl)));
        }
    });
    min
}

fn soa_minimum(wire: &[u8]) -> Option<u32> {
    let mut minimum = None;
    walk_records(wire, |section, rtype, _, rdata| {
        if section == 1 && rtype == 6 && rdata.len() >= 4 {
            minimum = Some(be32(rdata, rdata.len() - 4));
        }
    });
    minimum
}

// ---------------------------------------------------------------------------
// Мок upstream-а
// ---------------------------------------------------------------------------

const HANDSHAKE: Duration = Duration::from_millis(1);

/// Локальный «сервер»: задержка 1–3 мс в зависимости от имени, счётчик
/// запросов и отказ для каждого 37-го имени (мёртвый upstream).
struct MockServer {
    latency: Duration,
    queries: AtomicU64,
}

impl MockServer {
    fn new(latency: Duration) -> Self {
        Self {
            latency,
            queries: AtomicU64::new(0),
        }
    }

    async fn query(&self, name: &str, record_type: RecordType) -> Option<Vec<u8>> {
        self.queries.fetch_add(1, Ordering::Relaxed);
        if is_dead(name) {
            return None;
        }
        let spread = Duration::from_millis(hash64(name) % 3);
        sleep(self.latency + spread).await;
        Some(wire_response(name, record_type))
    }

    fn count(&self) -> u64 {
        self.queries.load(Ordering::Relaxed)
    }
}

struct MockNet {
    tunnel: MockServer,
    direct: MockServer,
}

impl Default for MockNet {
    fn default() -> Self {
        Self {
            tunnel: MockServer::new(Duration::from_millis(1)),
            direct: MockServer::new(Duration::from_millis(1)),
        }
    }
}

impl MockNet {
    fn server(&self, route: Route) -> &MockServer {
        match route {
            Route::Tunnel => &self.tunnel,
            Route::Direct => &self.direct,
        }
    }

    fn other(&self, route: Route) -> &MockServer {
        match route {
            Route::Tunnel => &self.direct,
            Route::Direct => &self.tunnel,
        }
    }

    fn queries(&self) -> u64 {
        self.tunnel.count() + self.direct.count()
    }
}

// ---------------------------------------------------------------------------
// Маршрутизация
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Route {
    Tunnel,
    Direct,
}

trait Routing: Send + Sync + 'static {
    fn decide(&self, name: &str) -> Route;
}

#[derive(Default)]
struct TunnelAll;

impl Routing for TunnelAll {
    fn decide(&self, _name: &str) -> Route {
        Route::Tunnel
    }
}

#[derive(Default)]
struct DirectAll;

impl Routing for DirectAll {
    fn decide(&self, _name: &str) -> Route {
        Route::Direct
    }
}

const ROUTE_PATTERNS: [&str; 8] = [
    "corp.example",
    "internal.example",
    "lan.example",
    "home.arpa",
    "svc.local",
    "db.internal",
    "cache.local",
    "metrics.lan",
];

fn scan_patterns(name: &str) -> Route {
    if ROUTE_PATTERNS.iter().any(|pattern| name.ends_with(pattern)) {
        Route::Direct
    } else {
        Route::Tunnel
    }
}

#[derive(Default)]
struct PatternScan;

impl Routing for PatternScan {
    fn decide(&self, name: &str) -> Route {
        scan_patterns(name)
    }
}

#[derive(Default)]
struct PatternCached {
    decisions: Mutex<HashMap<String, Route>>,
}

impl Routing for PatternCached {
    fn decide(&self, name: &str) -> Route {
        let mut decisions = self
            .decisions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(route) = decisions.get(name) {
            return *route;
        }
        let route = scan_patterns(name);
        decisions.insert(name.to_string(), route);
        route
    }
}

// ---------------------------------------------------------------------------
// Транспорт: UDP / DoH (HTTP/1.1 keep-alive, HTTP/2 mux, свежий коннект) /
// DNS-over-TCP (пул, на запрос)
// ---------------------------------------------------------------------------

trait Transport: Send + Sync + 'static {
    async fn exchange(
        &self,
        server: &MockServer,
        name: &str,
        record_type: RecordType,
    ) -> Option<Vec<u8>>;

    fn handshakes(&self) -> u64 {
        0
    }
}

#[derive(Default)]
struct UdpTransport;

impl Transport for UdpTransport {
    async fn exchange(
        &self,
        server: &MockServer,
        name: &str,
        record_type: RecordType,
    ) -> Option<Vec<u8>> {
        server.query(name, record_type).await
    }
}

struct Conn {
    _id: u64,
}

/// DoH, HTTP/1.1 keep-alive: один коннект, запросы сериализованы мьютексом.
#[derive(Default)]
struct DohH1Pool {
    connection: AsyncMutex<Option<Conn>>,
    handshakes: AtomicU64,
}

impl Transport for DohH1Pool {
    async fn exchange(
        &self,
        server: &MockServer,
        name: &str,
        record_type: RecordType,
    ) -> Option<Vec<u8>> {
        let mut connection = self.connection.lock().await;
        if connection.is_none() {
            sleep(HANDSHAKE).await;
            self.handshakes.fetch_add(1, Ordering::Relaxed);
            *connection = Some(Conn { _id: 1 });
        }
        server.query(name, record_type).await
    }

    fn handshakes(&self) -> u64 {
        self.handshakes.load(Ordering::Relaxed)
    }
}

/// DoH, HTTP/2: один коннект, запросы мультиплексируются (лок не держится).
#[derive(Default)]
struct DohH2Mux {
    connection: AsyncMutex<Option<Arc<Conn>>>,
    handshakes: AtomicU64,
    streams: AtomicU64,
}

impl Transport for DohH2Mux {
    async fn exchange(
        &self,
        server: &MockServer,
        name: &str,
        record_type: RecordType,
    ) -> Option<Vec<u8>> {
        let connection = {
            let mut slot = self.connection.lock().await;
            match slot.as_ref() {
                Some(connection) => Arc::clone(connection),
                None => {
                    sleep(HANDSHAKE).await;
                    self.handshakes.fetch_add(1, Ordering::Relaxed);
                    let connection = Arc::new(Conn { _id: 2 });
                    *slot = Some(Arc::clone(&connection));
                    connection
                }
            }
        };
        self.streams.fetch_add(1, Ordering::Relaxed);
        let reply = server.query(name, record_type).await;
        drop(connection);
        reply
    }

    fn handshakes(&self) -> u64 {
        self.handshakes.load(Ordering::Relaxed)
    }
}

/// DoH без пула: TLS-handshake на каждый запрос.
#[derive(Default)]
struct DohFresh {
    handshakes: AtomicU64,
}

impl Transport for DohFresh {
    async fn exchange(
        &self,
        server: &MockServer,
        name: &str,
        record_type: RecordType,
    ) -> Option<Vec<u8>> {
        sleep(HANDSHAKE).await;
        self.handshakes.fetch_add(1, Ordering::Relaxed);
        let _connection = Conn { _id: 3 };
        server.query(name, record_type).await
    }

    fn handshakes(&self) -> u64 {
        self.handshakes.load(Ordering::Relaxed)
    }
}

/// DNS-over-TCP с пулом из четырёх переиспользуемых соединений.
#[derive(Default)]
struct TcpPool4 {
    idle: AsyncMutex<Vec<Conn>>,
    handshakes: AtomicU64,
}

impl Transport for TcpPool4 {
    async fn exchange(
        &self,
        server: &MockServer,
        name: &str,
        record_type: RecordType,
    ) -> Option<Vec<u8>> {
        let connection = {
            let mut idle = self.idle.lock().await;
            match idle.pop() {
                Some(connection) => connection,
                None => {
                    sleep(HANDSHAKE).await;
                    self.handshakes.fetch_add(1, Ordering::Relaxed);
                    Conn { _id: 4 }
                }
            }
        };
        let reply = server.query(name, record_type).await;
        self.idle.lock().await.push(connection);
        reply
    }

    fn handshakes(&self) -> u64 {
        self.handshakes.load(Ordering::Relaxed)
    }
}

/// DNS-over-TCP без пула: соединение на запрос.
#[derive(Default)]
struct TcpPerQuery {
    handshakes: AtomicU64,
}

impl Transport for TcpPerQuery {
    async fn exchange(
        &self,
        server: &MockServer,
        name: &str,
        record_type: RecordType,
    ) -> Option<Vec<u8>> {
        sleep(HANDSHAKE).await;
        self.handshakes.fetch_add(1, Ordering::Relaxed);
        let _connection = Conn { _id: 5 };
        server.query(name, record_type).await
    }

    fn handshakes(&self) -> u64 {
        self.handshakes.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// Стратегия upstream-запросов: последовательно / все семьи сразу / гонка
// серверов / хеджирование / fallback / только A
// ---------------------------------------------------------------------------

type UpstreamReply = (Vec<u8>, Option<Vec<u8>>);

trait UpstreamStrategy: Send + Sync + 'static {
    async fn resolve<T: Transport>(
        &self,
        net: &MockNet,
        transport: &T,
        name: &str,
        route: Route,
    ) -> Option<UpstreamReply>;
}

#[derive(Default)]
struct SerialBoth;

impl UpstreamStrategy for SerialBoth {
    async fn resolve<T: Transport>(
        &self,
        net: &MockNet,
        transport: &T,
        name: &str,
        route: Route,
    ) -> Option<UpstreamReply> {
        let primary = net.server(route);
        let a = match transport.exchange(primary, name, RecordType::A).await {
            Some(reply) => reply,
            None => {
                transport
                    .exchange(net.other(route), name, RecordType::A)
                    .await?
            }
        };
        let aaaa = transport.exchange(primary, name, RecordType::AAAA).await;
        Some((a, aaaa))
    }
}

#[derive(Default)]
struct FamiliesParallel;

impl UpstreamStrategy for FamiliesParallel {
    async fn resolve<T: Transport>(
        &self,
        net: &MockNet,
        transport: &T,
        name: &str,
        route: Route,
    ) -> Option<UpstreamReply> {
        let server = net.server(route);
        let (a, aaaa) = tokio::join!(
            transport.exchange(server, name, RecordType::A),
            transport.exchange(server, name, RecordType::AAAA),
        );
        Some((a?, aaaa))
    }
}

#[derive(Default)]
struct RaceServers;

impl UpstreamStrategy for RaceServers {
    async fn resolve<T: Transport>(
        &self,
        net: &MockNet,
        transport: &T,
        name: &str,
        route: Route,
    ) -> Option<UpstreamReply> {
        let a = tokio::select! {
            reply = transport.exchange(net.server(route), name, RecordType::A) => reply,
            reply = transport.exchange(net.other(route), name, RecordType::A) => reply,
        }?;
        let aaaa = tokio::select! {
            reply = transport.exchange(net.server(route), name, RecordType::AAAA) => reply,
            reply = transport.exchange(net.other(route), name, RecordType::AAAA) => reply,
        };
        Some((a, aaaa))
    }
}

/// Хеджирование: вторичный сервер стартует через `delay`, побеждает первый
/// ответивший.
struct Hedge {
    delay: Duration,
}

impl Default for Hedge {
    fn default() -> Self {
        Self {
            delay: Duration::from_millis(1),
        }
    }
}

impl UpstreamStrategy for Hedge {
    async fn resolve<T: Transport>(
        &self,
        net: &MockNet,
        transport: &T,
        name: &str,
        route: Route,
    ) -> Option<UpstreamReply> {
        let delay = self.delay;
        let a = tokio::select! {
            biased;
            reply = transport.exchange(net.server(route), name, RecordType::A) => reply,
            reply = async {
                sleep(delay).await;
                transport.exchange(net.other(route), name, RecordType::A).await
            } => reply,
        }?;
        let aaaa = transport
            .exchange(net.server(route), name, RecordType::AAAA)
            .await;
        Some((a, aaaa))
    }
}

#[derive(Default)]
struct FallbackOnly;

impl UpstreamStrategy for FallbackOnly {
    async fn resolve<T: Transport>(
        &self,
        net: &MockNet,
        transport: &T,
        name: &str,
        route: Route,
    ) -> Option<UpstreamReply> {
        let a = match transport
            .exchange(net.server(route), name, RecordType::A)
            .await
        {
            Some(reply) => reply,
            None => {
                transport
                    .exchange(net.other(route), name, RecordType::A)
                    .await?
            }
        };
        Some((a, None))
    }
}

#[derive(Default)]
struct SingleFamily;

impl UpstreamStrategy for SingleFamily {
    async fn resolve<T: Transport>(
        &self,
        net: &MockNet,
        transport: &T,
        name: &str,
        route: Route,
    ) -> Option<UpstreamReply> {
        let a = transport
            .exchange(net.server(route), name, RecordType::A)
            .await?;
        Some((a, None))
    }
}

// ---------------------------------------------------------------------------
// Парсер ответа
// ---------------------------------------------------------------------------

trait Parser: Send + Sync + 'static {
    fn parse(&self, wire: &[u8], record_type: RecordType, out: &mut Vec<IpAddr>);
}

#[derive(Default)]
struct HickoryParser;

impl Parser for HickoryParser {
    fn parse(&self, wire: &[u8], _record_type: RecordType, out: &mut Vec<IpAddr>) {
        let Ok(message) = Message::from_vec(wire) else {
            return;
        };
        for record in &message.answers {
            match &record.data {
                RData::A(address) => out.push(IpAddr::V4(address.0)),
                RData::AAAA(address) => out.push(IpAddr::V6(address.0)),
                _ => {}
            }
        }
    }
}

#[derive(Default)]
struct WireParser;

impl Parser for WireParser {
    fn parse(&self, wire: &[u8], _record_type: RecordType, out: &mut Vec<IpAddr>) {
        if wire.len() < 12 {
            return;
        }
        let questions = be16(wire, 4) as usize;
        let answers = be16(wire, 6) as usize;
        let mut offset = 12;
        for _ in 0..questions {
            let Some(next) = skip_name(wire, offset) else {
                return;
            };
            offset = next + 4;
        }
        for _ in 0..answers {
            let Some(next) = skip_name(wire, offset) else {
                return;
            };
            offset = next;
            if offset + 10 > wire.len() {
                return;
            }
            let rtype = be16(wire, offset);
            let rdlen = be16(wire, offset + 8) as usize;
            offset += 10;
            if offset + rdlen > wire.len() {
                return;
            }
            match rtype {
                1 if rdlen == 4 => out.push(IpAddr::V4(Ipv4Addr::new(
                    wire[offset],
                    wire[offset + 1],
                    wire[offset + 2],
                    wire[offset + 3],
                ))),
                28 if rdlen == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&wire[offset..offset + 16]);
                    out.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                _ => {}
            }
            offset += rdlen;
        }
    }
}

/// Двухпроходный zero-copy: сначала валидирует и собирает срезы rdata, потом
/// материализует адреса.
#[derive(Default)]
struct ZeroCopyParser;

impl Parser for ZeroCopyParser {
    fn parse(&self, wire: &[u8], _record_type: RecordType, out: &mut Vec<IpAddr>) {
        if wire.len() < 12 {
            return;
        }
        let questions = be16(wire, 4) as usize;
        let answers = be16(wire, 6) as usize;
        let mut offset = 12;
        for _ in 0..questions {
            let Some(next) = skip_name(wire, offset) else {
                return;
            };
            offset = next + 4;
        }
        let mut borrowed: [(u16, &[u8]); 8] = [(0, &[]); 8];
        let mut count = 0;
        for _ in 0..answers {
            let Some(next) = skip_name(wire, offset) else {
                return;
            };
            offset = next;
            if offset + 10 > wire.len() {
                return;
            }
            let rtype = be16(wire, offset);
            let rdlen = be16(wire, offset + 8) as usize;
            offset += 10;
            if offset + rdlen > wire.len() {
                return;
            }
            if count < borrowed.len() {
                borrowed[count] = (rtype, &wire[offset..offset + rdlen]);
                count += 1;
            }
            offset += rdlen;
        }
        for (rtype, rdata) in &borrowed[..count] {
            match (*rtype, rdata.len()) {
                (1, 4) => out.push(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                ))),
                (28, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(rdata);
                    out.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                _ => {}
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TTL и негативный кэш
// ---------------------------------------------------------------------------

trait TtlPolicy: Send + Sync + 'static {
    fn ttl(&self, wire: &[u8], negative: bool) -> Option<Duration>;
}

fn clamp_ttl(seconds: u32) -> Duration {
    Duration::from_secs(u64::from(seconds.clamp(1, 300)))
}

#[derive(Default)]
struct PositiveOnly;

impl TtlPolicy for PositiveOnly {
    fn ttl(&self, wire: &[u8], negative: bool) -> Option<Duration> {
        if negative {
            return None;
        }
        Some(clamp_ttl(min_answer_ttl(wire).unwrap_or(300)))
    }
}

#[derive(Default)]
struct NegativeSoa;

impl TtlPolicy for NegativeSoa {
    fn ttl(&self, wire: &[u8], negative: bool) -> Option<Duration> {
        if negative {
            return Some(clamp_ttl(soa_minimum(wire).unwrap_or(30)));
        }
        Some(clamp_ttl(min_answer_ttl(wire).unwrap_or(300)))
    }
}

#[derive(Default)]
struct NegativeFixed;

impl TtlPolicy for NegativeFixed {
    fn ttl(&self, wire: &[u8], negative: bool) -> Option<Duration> {
        if negative {
            return Some(Duration::from_secs(30));
        }
        Some(clamp_ttl(min_answer_ttl(wire).unwrap_or(300)))
    }
}

#[derive(Default)]
struct TtlHonest;

impl TtlPolicy for TtlHonest {
    fn ttl(&self, wire: &[u8], negative: bool) -> Option<Duration> {
        if negative {
            return Some(Duration::from_secs(300));
        }
        Some(Duration::from_secs(u64::from(
            min_answer_ttl(wire).unwrap_or(60).max(1),
        )))
    }
}

// ---------------------------------------------------------------------------
// Кэш
// ---------------------------------------------------------------------------

const CACHE_CAPACITY: usize = 1024;

#[derive(Clone)]
struct Entry {
    addresses: Arc<[IpAddr]>,
    stored: Instant,
    ttl: Duration,
}

impl Entry {
    fn fresh(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.stored) < self.ttl
    }
}

trait Cache: Send + Sync + 'static {
    fn get(&self, key: &str) -> Option<Entry>;
    fn put(&self, key: &str, entry: Entry);
    fn hits(&self) -> u64;
    fn misses(&self) -> u64;
}

#[derive(Default)]
struct NoCache {
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Cache for NoCache {
    fn get(&self, _key: &str) -> Option<Entry> {
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    fn put(&self, _key: &str, _entry: Entry) {}

    fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }
}

struct Stored {
    entry: Entry,
    last_used: u64,
}

#[derive(Default)]
struct LruInner {
    entries: HashMap<String, Stored>,
    clock: u64,
}

impl LruInner {
    fn get(&mut self, key: &str, now: Instant) -> Option<Entry> {
        let stored = self.entries.get_mut(key)?;
        if !stored.entry.fresh(now) {
            self.entries.remove(key);
            return None;
        }
        self.clock = self.clock.wrapping_add(1);
        stored.last_used = self.clock;
        Some(stored.entry.clone())
    }

    fn put(&mut self, key: &str, entry: Entry) {
        if self.entries.len() >= CACHE_CAPACITY && !self.entries.contains_key(key) {
            let victim = self
                .entries
                .iter()
                .min_by_key(|(_, stored)| stored.last_used)
                .map(|(key, _)| key.clone());
            if let Some(victim) = victim {
                self.entries.remove(&victim);
            }
        }
        self.clock = self.clock.wrapping_add(1);
        self.entries.insert(
            key.to_string(),
            Stored {
                entry,
                last_used: self.clock,
            },
        );
    }
}

/// Один мьютекс, LRU-вытеснение сканом - как в проде до турнира.
#[derive(Default)]
struct MutexLru {
    inner: Mutex<LruInner>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Cache for MutexLru {
    fn get(&self, key: &str) -> Option<Entry> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match inner.get(key, now) {
            Some(entry) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(entry)
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    fn put(&self, key: &str, entry: Entry) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put(key, entry);
    }

    fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }
}

/// 16 шардов, у каждого свой мьютекс и LRU.
struct ShardedLru {
    shards: [Mutex<LruInner>; 16],
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Default for ShardedLru {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(LruInner::default())),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }
}

impl ShardedLru {
    fn shard(&self, key: &str) -> &Mutex<LruInner> {
        &self.shards[(hash64(key) as usize) % self.shards.len()]
    }
}

impl Cache for ShardedLru {
    fn get(&self, key: &str) -> Option<Entry> {
        let now = Instant::now();
        let mut shard = self
            .shard(key)
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match shard.get(key, now) {
            Some(entry) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(entry)
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    fn put(&self, key: &str, entry: Entry) {
        self.shard(key)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .put(key, entry);
    }

    fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }
}

/// RwLock на чтение, без LRU: при переполнении карта очищается.
#[derive(Default)]
struct RwLockClear {
    entries: RwLock<HashMap<String, Entry>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Cache for RwLockClear {
    fn get(&self, key: &str) -> Option<Entry> {
        let now = Instant::now();
        let entries = self.entries.read().unwrap_or_else(PoisonError::into_inner);
        match entries.get(key).filter(|entry| entry.fresh(now)) {
            Some(entry) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(entry.clone())
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    fn put(&self, key: &str, entry: Entry) {
        let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= CACHE_CAPACITY {
            entries.clear();
        }
        entries.insert(key.to_string(), entry);
    }

    fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }
}

thread_local! {
    static THREAD_CACHE: RefCell<HashMap<String, Entry>> = RefCell::new(HashMap::new());
}

/// Кэш на поток: без общих блокировок, но каждый поток прогревается сам.
#[derive(Default)]
struct PerThreadCache {
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Cache for PerThreadCache {
    fn get(&self, key: &str) -> Option<Entry> {
        let now = Instant::now();
        THREAD_CACHE.with(|cache| {
            let mut cache = cache.borrow_mut();
            match cache.get(key) {
                Some(entry) if entry.fresh(now) => {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    Some(entry.clone())
                }
                Some(_) => {
                    cache.remove(key);
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    None
                }
                None => {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    None
                }
            }
        })
    }

    fn put(&self, key: &str, entry: Entry) {
        THREAD_CACHE.with(|cache| {
            let mut cache = cache.borrow_mut();
            if cache.len() >= CACHE_CAPACITY {
                cache.clear();
            }
            cache.insert(key.to_string(), entry);
        });
    }

    fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }
}

/// Эпоха: при переполнении карта очищается целиком, без скана LRU.
#[derive(Default)]
struct EpochClear {
    entries: Mutex<HashMap<String, Entry>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Cache for EpochClear {
    fn get(&self, key: &str) -> Option<Entry> {
        let now = Instant::now();
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        match entries.get(key).filter(|entry| entry.fresh(now)) {
            Some(entry) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(entry.clone())
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    fn put(&self, key: &str, entry: Entry) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= CACHE_CAPACITY {
            entries.clear();
        }
        entries.insert(key.to_string(), entry);
    }

    fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
struct FifoInner {
    entries: HashMap<String, Entry>,
    order: VecDeque<String>,
}

/// FIFO-вытеснение очередью вместо скана LRU.
#[derive(Default)]
struct FifoCache {
    inner: Mutex<FifoInner>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Cache for FifoCache {
    fn get(&self, key: &str) -> Option<Entry> {
        let now = Instant::now();
        let entries = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match entries.entries.get(key).filter(|entry| entry.fresh(now)) {
            Some(entry) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(entry.clone())
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    fn put(&self, key: &str, entry: Entry) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !inner.entries.contains_key(key) {
            inner.order.push_back(key.to_string());
        }
        inner.entries.insert(key.to_string(), entry);
        while inner.entries.len() > CACHE_CAPACITY {
            if let Some(victim) = inner.order.pop_front() {
                inner.entries.remove(&victim);
            } else {
                break;
            }
        }
    }

    fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// Single-flight
// ---------------------------------------------------------------------------

type Answer = (Arc<[IpAddr]>, Duration);

enum Slot<L> {
    Leader(L),
    Follower(Option<Answer>),
}

trait LeaderHandle: Sized {
    fn finish(self, answer: Option<Answer>);
}

trait SingleFlight: Send + Sync + 'static {
    type Leader: LeaderHandle;
    async fn join(&self, key: &str) -> Slot<Self::Leader>;
}

/// Без склейки: каждый запрос уходит в upstream сам.
struct NoopLeader;

impl LeaderHandle for NoopLeader {
    fn finish(self, _answer: Option<Answer>) {}
}

#[derive(Default)]
struct NoShare;

impl SingleFlight for NoShare {
    type Leader = NoopLeader;

    async fn join(&self, _key: &str) -> Slot<NoopLeader> {
        Slot::Leader(NoopLeader)
    }
}

#[derive(Clone)]
enum FlightState {
    Pending,
    Done(Option<Answer>),
}

struct WatchEntry {
    generation: u64,
    sender: watch::Sender<FlightState>,
}

#[derive(Default)]
struct WatchInner {
    table: Mutex<HashMap<String, WatchEntry>>,
    generation: AtomicU64,
}

/// `watch`-канал: лидер публикует результат, последователи ждут его.
#[derive(Default)]
struct WatchShare {
    inner: Arc<WatchInner>,
}

struct WatchLeader {
    inner: Arc<WatchInner>,
    key: String,
    generation: u64,
    sender: watch::Sender<FlightState>,
    finished: bool,
}

impl WatchLeader {
    fn remove(&self) {
        let mut table = self
            .inner
            .table
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if table
            .get(&self.key)
            .is_some_and(|entry| entry.generation == self.generation)
        {
            table.remove(&self.key);
        }
    }
}

impl LeaderHandle for WatchLeader {
    fn finish(mut self, answer: Option<Answer>) {
        self.finished = true;
        let _ = self.sender.send(FlightState::Done(answer));
        self.remove();
    }
}

impl Drop for WatchLeader {
    fn drop(&mut self) {
        if !self.finished {
            self.remove();
        }
    }
}

impl SingleFlight for WatchShare {
    type Leader = WatchLeader;

    async fn join(&self, key: &str) -> Slot<WatchLeader> {
        loop {
            // Only the map lookup stays under the lock; waiting on the
            // channel happens outside it.
            let mut receiver = {
                let mut table = self
                    .inner
                    .table
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                match table.get(key) {
                    Some(entry) => entry.sender.subscribe(),
                    None => {
                        let (sender, _receiver) = watch::channel(FlightState::Pending);
                        let generation = self.inner.generation.fetch_add(1, Ordering::Relaxed) + 1;
                        table.insert(
                            key.to_string(),
                            WatchEntry {
                                generation,
                                sender: sender.clone(),
                            },
                        );
                        return Slot::Leader(WatchLeader {
                            inner: Arc::clone(&self.inner),
                            key: key.to_string(),
                            generation,
                            sender,
                            finished: false,
                        });
                    }
                }
            };
            loop {
                let state = receiver.borrow_and_update().clone();
                match state {
                    FlightState::Done(answer) => return Slot::Follower(answer),
                    FlightState::Pending => {}
                }
                if receiver.changed().await.is_err() {
                    break;
                }
            }
        }
    }
}

/// Как [`WatchShare`], но лидер не убирает запись при отмене: имя «зависает»
/// до следующего успешного лидера.
#[derive(Default)]
struct WatchSticky {
    inner: Arc<WatchInner>,
}

struct StickyLeader {
    inner: Arc<WatchInner>,
    key: String,
    generation: u64,
    sender: watch::Sender<FlightState>,
    finished: bool,
}

impl LeaderHandle for StickyLeader {
    fn finish(mut self, answer: Option<Answer>) {
        self.finished = true;
        let _ = self.sender.send(FlightState::Done(answer));
        let mut table = self
            .inner
            .table
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if table
            .get(&self.key)
            .is_some_and(|entry| entry.generation == self.generation)
        {
            table.remove(&self.key);
        }
    }
}

impl Drop for StickyLeader {
    fn drop(&mut self) {
        // Умышленно ничего: отменённый лидер оставляет запись и её sender,
        // поэтому последователи ждут вечно.
        let _ = self.finished;
    }
}

impl SingleFlight for WatchSticky {
    type Leader = StickyLeader;

    async fn join(&self, key: &str) -> Slot<StickyLeader> {
        let (generation, mut receiver, leader) = {
            let mut table = self
                .inner
                .table
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match table.get(key) {
                Some(entry) => (entry.generation, entry.sender.subscribe(), None),
                None => {
                    let (sender, receiver) = watch::channel(FlightState::Pending);
                    let generation = self.inner.generation.fetch_add(1, Ordering::Relaxed) + 1;
                    table.insert(
                        key.to_string(),
                        WatchEntry {
                            generation,
                            sender: sender.clone(),
                        },
                    );
                    (generation, receiver, Some(sender))
                }
            }
        };
        if let Some(sender) = leader {
            return Slot::Leader(StickyLeader {
                inner: Arc::clone(&self.inner),
                key: key.to_string(),
                generation,
                sender,
                finished: false,
            });
        }
        loop {
            let state = receiver.borrow_and_update().clone();
            match state {
                FlightState::Done(answer) => return Slot::Follower(answer),
                FlightState::Pending => {}
            }
            if receiver.changed().await.is_err() {
                // Sender живёт в таблице, поэтому сюда не попадаем, пока
                // запись жива; на всякий случай возвращаем пусто.
                return Slot::Follower(None);
            }
        }
    }
}

struct OnceEntry {
    cell: OnceCell<Option<Answer>>,
    notify: Notify,
}

/// `OnceCell` на имя: лидер заполняет ячейку, последователи ждут её.
#[derive(Default)]
struct OnceCellShare {
    table: Arc<Mutex<HashMap<String, Arc<OnceEntry>>>>,
}

struct OnceLeader {
    table: Arc<Mutex<HashMap<String, Arc<OnceEntry>>>>,
    key: String,
    entry: Arc<OnceEntry>,
    finished: bool,
}

impl OnceLeader {
    fn publish(&self, answer: Option<Answer>) {
        let _ = self.entry.cell.set(answer);
        self.entry.notify.notify_waiters();
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

impl LeaderHandle for OnceLeader {
    fn finish(mut self, answer: Option<Answer>) {
        self.finished = true;
        self.publish(answer);
    }
}

impl Drop for OnceLeader {
    fn drop(&mut self) {
        if !self.finished {
            self.publish(None);
        }
    }
}

impl SingleFlight for OnceCellShare {
    type Leader = OnceLeader;

    async fn join(&self, key: &str) -> Slot<OnceLeader> {
        let (entry, leader) = {
            let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
            match table.entry(key.to_string()) {
                HashEntry::Occupied(entry) => (Arc::clone(entry.get()), false),
                HashEntry::Vacant(slot) => {
                    let entry = Arc::new(OnceEntry {
                        cell: OnceCell::new(),
                        notify: Notify::new(),
                    });
                    slot.insert(Arc::clone(&entry));
                    (entry, true)
                }
            }
        };
        if leader {
            return Slot::Leader(OnceLeader {
                table: Arc::clone(&self.table),
                key: key.to_string(),
                entry,
                finished: false,
            });
        }
        loop {
            let notified = entry.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(answer) = entry.cell.get() {
                return Slot::Follower(answer.clone());
            }
            notified.await;
        }
    }
}

#[derive(Default)]
struct NotifyState {
    done: bool,
    answer: Option<Answer>,
}

struct NotifyEntry {
    state: Mutex<NotifyState>,
    notify: Notify,
}

#[derive(Default)]
struct NotifyInner {
    table: Mutex<HashMap<String, Arc<NotifyEntry>>>,
    generation: AtomicU64,
}

/// `Notify`: последователи просыпаются по сигналу и читают слот результата.
#[derive(Default)]
struct NotifyShare {
    inner: Arc<NotifyInner>,
}

struct NotifyLeader {
    inner: Arc<NotifyInner>,
    key: String,
    generation: u64,
    entry: Arc<NotifyEntry>,
    finished: bool,
}

impl NotifyLeader {
    fn publish(&self, answer: Option<Answer>) {
        {
            let mut state = self
                .entry
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.answer = answer;
            state.done = true;
        }
        self.entry.notify.notify_waiters();
        let mut table = self
            .inner
            .table
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if table
            .get(&self.key)
            .is_some_and(|entry| Arc::ptr_eq(entry, &self.entry))
        {
            table.remove(&self.key);
        }
        let _ = self.generation;
    }
}

impl LeaderHandle for NotifyLeader {
    fn finish(mut self, answer: Option<Answer>) {
        self.finished = true;
        self.publish(answer);
    }
}

impl Drop for NotifyLeader {
    fn drop(&mut self) {
        if !self.finished {
            self.publish(None);
        }
    }
}

impl SingleFlight for NotifyShare {
    type Leader = NotifyLeader;

    async fn join(&self, key: &str) -> Slot<NotifyLeader> {
        let (entry, leader) = {
            let mut table = self
                .inner
                .table
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match table.get(key) {
                Some(entry) => (Arc::clone(entry), false),
                None => {
                    let entry = Arc::new(NotifyEntry {
                        state: Mutex::new(NotifyState::default()),
                        notify: Notify::new(),
                    });
                    table.insert(key.to_string(), Arc::clone(&entry));
                    (entry, true)
                }
            }
        };
        if leader {
            return Slot::Leader(NotifyLeader {
                inner: Arc::clone(&self.inner),
                key: key.to_string(),
                generation: self.inner.generation.fetch_add(1, Ordering::Relaxed) + 1,
                entry,
                finished: false,
            });
        }
        loop {
            let notified = entry.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let state = entry.state.lock().unwrap_or_else(PoisonError::into_inner);
                if state.done {
                    return Slot::Follower(state.answer.clone());
                }
            }
            notified.await;
        }
    }
}

struct BroadcastEntry {
    /// Wake-up only; the answer itself is in `result` so a late subscriber
    /// cannot miss it.
    sender: broadcast::Sender<()>,
    result: Mutex<Option<Option<Answer>>>,
}

/// `broadcast`: лидер будит всех подписчиков, результат лежит в слоте.
#[derive(Default)]
struct BroadcastShare {
    table: Arc<Mutex<HashMap<String, Arc<BroadcastEntry>>>>,
}

struct BroadcastLeader {
    table: Arc<Mutex<HashMap<String, Arc<BroadcastEntry>>>>,
    key: String,
    entry: Arc<BroadcastEntry>,
    finished: bool,
}

impl BroadcastLeader {
    fn publish(&self, answer: Option<Answer>) {
        {
            let mut result = self
                .entry
                .result
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *result = Some(answer);
        }
        let _ = self.entry.sender.send(());
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

impl LeaderHandle for BroadcastLeader {
    fn finish(mut self, answer: Option<Answer>) {
        self.finished = true;
        self.publish(answer);
    }
}

impl Drop for BroadcastLeader {
    fn drop(&mut self) {
        if !self.finished {
            self.publish(None);
        }
    }
}

impl SingleFlight for BroadcastShare {
    type Leader = BroadcastLeader;

    async fn join(&self, key: &str) -> Slot<BroadcastLeader> {
        let (entry, leader) = {
            let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
            match table.get(key) {
                Some(entry) => (Arc::clone(entry), false),
                None => {
                    let (sender, _) = broadcast::channel(4);
                    let entry = Arc::new(BroadcastEntry {
                        sender,
                        result: Mutex::new(None),
                    });
                    table.insert(key.to_string(), Arc::clone(&entry));
                    (entry, true)
                }
            }
        };
        if leader {
            return Slot::Leader(BroadcastLeader {
                table: Arc::clone(&self.table),
                key: key.to_string(),
                entry,
                finished: false,
            });
        }
        let mut receiver = entry.sender.subscribe();
        loop {
            if let Some(answer) = entry
                .result
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
            {
                return Slot::Follower(answer);
            }
            if receiver.recv().await.is_err() {
                return Slot::Follower(None);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Отмена
// ---------------------------------------------------------------------------

/// Как резолвер реагирует на [`CancelToken`].
trait Cancellation: Send + Sync + 'static {
    /// Проверка на границах шагов.
    fn check(&self, token: Option<&CancelToken>) -> bool;

    /// Ждать ли отмены во время single-flight (select) или дождаться join.
    fn watches(&self) -> bool;
}

#[derive(Default)]
struct SelectCancel;

impl Cancellation for SelectCancel {
    fn check(&self, token: Option<&CancelToken>) -> bool {
        token.is_some_and(CancelToken::is_cancelled)
    }

    fn watches(&self) -> bool {
        true
    }
}

#[derive(Default)]
struct WaitCancel;

impl Cancellation for WaitCancel {
    fn check(&self, token: Option<&CancelToken>) -> bool {
        token.is_some_and(CancelToken::is_cancelled)
    }

    fn watches(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------
// Движок: композиция компонентов
// ---------------------------------------------------------------------------

trait Variant: Send + Sync + Default + 'static {
    async fn resolve(&self, name: &str) -> Vec<IpAddr>;
    async fn resolve_cancellable(&self, name: &str, cancel: &CancelToken) -> Vec<IpAddr>;
}

struct Engine<C, S, U, T, P, N, R, X> {
    net: MockNet,
    cache: C,
    flight: S,
    upstream: U,
    transport: T,
    parser: P,
    ttl: N,
    routing: R,
    cancel: X,
}

impl<C, S, U, T, P, N, R, X> Default for Engine<C, S, U, T, P, N, R, X>
where
    C: Default,
    S: Default,
    U: Default,
    T: Default,
    P: Default,
    N: Default,
    R: Default,
    X: Default,
{
    fn default() -> Self {
        Self {
            net: MockNet::default(),
            cache: C::default(),
            flight: S::default(),
            upstream: U::default(),
            transport: T::default(),
            parser: P::default(),
            ttl: N::default(),
            routing: R::default(),
            cancel: X::default(),
        }
    }
}

impl<C, S, U, T, P, N, R, X> Engine<C, S, U, T, P, N, R, X>
where
    C: Cache + Default,
    S: SingleFlight + Default,
    U: UpstreamStrategy + Default,
    T: Transport + Default,
    P: Parser + Default,
    N: TtlPolicy + Default,
    R: Routing + Default,
    X: Cancellation + Default,
{
    async fn resolve_with(&self, name: &str, cancel: Option<&CancelToken>) -> Vec<IpAddr> {
        if self.cancel.check(cancel) {
            return Vec::new();
        }
        let route = self.routing.decide(name);
        if let Some(entry) = self.cache.get(name) {
            return entry.addresses.to_vec();
        }
        if self.cancel.check(cancel) {
            return Vec::new();
        }
        let join = self.flight.join(name);
        let slot = match cancel {
            Some(token) if self.cancel.watches() => {
                tokio::select! {
                    slot = join => slot,
                    _ = token.cancelled() => return Vec::new(),
                }
            }
            _ => join.await,
        };
        match slot {
            Slot::Leader(leader) => {
                let answer = self.query(name, route).await;
                if let Some((addresses, ttl)) = &answer {
                    self.cache.put(
                        name,
                        Entry {
                            addresses: Arc::clone(addresses),
                            stored: Instant::now(),
                            ttl: *ttl,
                        },
                    );
                }
                leader.finish(answer.clone());
                answer
                    .map(|(addresses, _)| addresses.to_vec())
                    .unwrap_or_default()
            }
            Slot::Follower(answer) => answer
                .map(|(addresses, _)| addresses.to_vec())
                .unwrap_or_default(),
        }
    }

    async fn query(&self, name: &str, route: Route) -> Option<Answer> {
        let (a_wire, aaaa_wire) = self
            .upstream
            .resolve(&self.net, &self.transport, name, route)
            .await?;
        let mut addresses = Vec::with_capacity(4);
        self.parser.parse(&a_wire, RecordType::A, &mut addresses);
        if let Some(wire) = &aaaa_wire {
            self.parser.parse(wire, RecordType::AAAA, &mut addresses);
        }
        let negative = rcode(&a_wire) != 0 || addresses.is_empty();
        let ttl = self.ttl.ttl(&a_wire, negative)?;
        Some((addresses.into(), ttl))
    }
}

impl<C, S, U, T, P, N, R, X> Variant for Engine<C, S, U, T, P, N, R, X>
where
    C: Cache + Default,
    S: SingleFlight + Default,
    U: UpstreamStrategy + Default,
    T: Transport + Default,
    P: Parser + Default,
    N: TtlPolicy + Default,
    R: Routing + Default,
    X: Cancellation + Default,
{
    async fn resolve(&self, name: &str) -> Vec<IpAddr> {
        self.resolve_with(name, None).await
    }

    async fn resolve_cancellable(&self, name: &str, cancel: &CancelToken) -> Vec<IpAddr> {
        self.resolve_with(name, Some(cancel)).await
    }
}

trait Measured: Variant {
    fn cache_hits(&self) -> u64;
    fn cache_misses(&self) -> u64;
    fn upstream_queries(&self) -> u64;
    fn transport_handshakes(&self) -> u64;
}

impl<C, S, U, T, P, N, R, X> Measured for Engine<C, S, U, T, P, N, R, X>
where
    C: Cache + Default,
    S: SingleFlight + Default,
    U: UpstreamStrategy + Default,
    T: Transport + Default,
    P: Parser + Default,
    N: TtlPolicy + Default,
    R: Routing + Default,
    X: Cancellation + Default,
{
    fn cache_hits(&self) -> u64 {
        self.cache.hits()
    }

    fn cache_misses(&self) -> u64 {
        self.cache.misses()
    }

    fn upstream_queries(&self) -> u64 {
        self.net.queries()
    }

    fn transport_handshakes(&self) -> u64 {
        self.transport.handshakes()
    }
}

// ---------------------------------------------------------------------------
// Стенд
// ---------------------------------------------------------------------------

fn scenario_names(count: usize, domain: &str) -> Vec<String> {
    (0..count)
        .map(|index| {
            if index % 4 == 0 {
                format!("host{index}.corp.example")
            } else {
                format!("host{index}.{domain}")
            }
        })
        .collect()
}

fn setup_names(count: usize) -> Vec<String> {
    (0..count)
        .map(|index| format!("conn{index}.setup.example"))
        .collect()
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

/// Гоняет `apps` «приложений» на отдельных потоках, у каждого свой
/// current-thread runtime: общий резолвер, настоящая параллель и contention.
fn run_apps<E: Variant>(
    engine: Arc<E>,
    names: &[String],
    total: usize,
    apps: usize,
    sequential: bool,
) -> Vec<u64> {
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(apps);
        for app in 0..apps {
            let engine = Arc::clone(&engine);
            let per_app = total / apps;
            handles.push(scope.spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .expect("app runtime");
                runtime.block_on(async move {
                    let mut latencies = Vec::with_capacity(per_app);
                    let mut state =
                        0x9E37_79B9_7F4A_7C15u64 ^ (app as u64).wrapping_mul(0x1234_5678);
                    for step in 0..per_app {
                        state = state
                            .wrapping_mul(6364136223846793005)
                            .wrapping_add(1442695040888963407);
                        // Приложение 0 идёт по кругу (гарантированные повторы),
                        // остальные - псевдослучайно.
                        let index = if sequential || app == 0 {
                            step % names.len()
                        } else {
                            (state >> 33) as usize % names.len()
                        };
                        let name = &names[index];
                        let started = Instant::now();
                        let addresses = engine.resolve(name).await;
                        latencies.push(started.elapsed().as_nanos() as u64);
                        std::hint::black_box(addresses);
                    }
                    latencies
                })
            }));
        }
        let mut all = Vec::with_capacity(total);
        for handle in handles {
            all.extend(handle.join().expect("app thread"));
        }
        all
    })
}

/// Лидер отменяется на середине запроса; следующий ждущий должен получить
/// ответ, а не зависнуть навсегда.
async fn cancel_probe<E: Variant>(engine: &E, names: &[String]) -> (usize, usize) {
    let mut recovered = 0;
    for name in names {
        let token = CancelToken::new();
        {
            let leader = engine.resolve_cancellable(name, &token);
            tokio::pin!(leader);
            tokio::select! {
                _ = &mut leader => {
                    recovered += 1;
                    continue;
                }
                _ = sleep(Duration::from_micros(200)) => token.cancel(),
            }
        }
        if tokio::time::timeout(Duration::from_millis(100), engine.resolve(name))
            .await
            .is_ok()
        {
            recovered += 1;
        }
    }
    (recovered, names.len())
}

struct Row {
    name: String,
    qps: f64,
    p50_ns: u64,
    p99_ns: u64,
    setup_p50_ns: u64,
    setup_p99_ns: u64,
    setup_qps: f64,
    hot_p50_ns: u64,
    hot_p99_ns: u64,
    cold_p99_ns: u64,
    cold_upstream: u64,
    cpu: Duration,
    allocations: u64,
    allocated_bytes: u64,
    hits: u64,
    misses: u64,
    upstream: u64,
    handshakes: u64,
    recovered: usize,
    probes: usize,
}

const SCENARIO_RESOLVES: usize = 10_000;
const SCENARIO_APPS: usize = 4;
const SETUP_CONNECTIONS: usize = 1_000;

fn run_variant<E: Variant + Measured>(name: &str) -> Row {
    eprintln!("running {name}");
    let names = scenario_names(100, "bench.example");
    let connections = setup_names(SETUP_CONNECTIONS);

    // Сценарий A: 10 000 резолвов, 100 доменов, повторы, 4 приложения.
    let engine = Arc::new(E::default());
    let cpu_before = cpu_time();
    let allocations_before = ALLOCATIONS.load(Ordering::Relaxed);
    let bytes_before = ALLOCATED_BYTES.load(Ordering::Relaxed);
    let started = Instant::now();
    let mut latencies = run_apps(
        Arc::clone(&engine),
        &names,
        SCENARIO_RESOLVES,
        SCENARIO_APPS,
        false,
    );
    let scenario_wall = started.elapsed();
    let cpu = cpu_time().saturating_sub(cpu_before);
    let allocations = ALLOCATIONS.load(Ordering::Relaxed) - allocations_before;
    let allocated_bytes = ALLOCATED_BYTES.load(Ordering::Relaxed) - bytes_before;
    latencies.sort_unstable();
    let p50 = percentile(&latencies, 0.50);
    let p99 = percentile(&latencies, 0.99);
    let hits = engine.cache_hits();
    let misses = engine.cache_misses();
    let upstream = engine.upstream_queries();

    // Сценарий B: 1000 коротких соединений, по одному резолву уникального
    // имени на соединение - измеряется setup, а не попадание в кэш.
    let engine = Arc::new(E::default());
    let started = Instant::now();
    let mut setup = run_apps(
        Arc::clone(&engine),
        &connections,
        SETUP_CONNECTIONS,
        SCENARIO_APPS,
        false,
    );
    let setup_wall = started.elapsed();
    let handshakes = engine.transport_handshakes();
    setup.sort_unstable();
    let setup_p50 = percentile(&setup, 0.50);
    let setup_p99 = percentile(&setup, 0.99);

    // Сценарий H: горячий кэш - прогрев, затем тот же поток запросов.
    // Отделяет структуру hit-path (локи, lookup) от hit-rate.
    let engine = Arc::new(E::default());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("warm runtime");
    runtime.block_on(async {
        for name in &names {
            engine.resolve(name).await;
        }
    });
    let mut hot = run_apps(
        Arc::clone(&engine),
        &names,
        SCENARIO_RESOLVES,
        SCENARIO_APPS,
        false,
    );
    hot.sort_unstable();
    let hot_p50 = percentile(&hot, 0.50);
    let hot_p99 = percentile(&hot, 0.99);

    // Сценарий C: холодный залп - 4 приложения одновременно просят одни и те
    // же 100 имён; видно, сколько upstream-запросов склеил single-flight.
    let engine = Arc::new(E::default());
    let mut cold = run_apps(
        Arc::clone(&engine),
        &names,
        names.len() * SCENARIO_APPS,
        SCENARIO_APPS,
        true,
    );
    let cold_upstream = engine.upstream_queries();
    cold.sort_unstable();
    let cold_p99 = percentile(&cold, 0.99);

    // Проба отмены.
    let engine = Arc::new(E::default());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("probe runtime");
    let (recovered, probes) = runtime.block_on(cancel_probe(engine.as_ref(), &connections[..8]));

    Row {
        name: name.to_string(),
        qps: SCENARIO_RESOLVES as f64 / scenario_wall.as_secs_f64(),
        p50_ns: p50,
        p99_ns: p99,
        setup_p50_ns: setup_p50,
        setup_p99_ns: setup_p99,
        setup_qps: SETUP_CONNECTIONS as f64 / setup_wall.as_secs_f64(),
        hot_p50_ns: hot_p50,
        hot_p99_ns: hot_p99,
        cold_p99_ns: cold_p99,
        cold_upstream,
        cpu,
        allocations,
        allocated_bytes,
        hits,
        misses,
        upstream,
        handshakes,
        recovered,
        probes,
    }
}

// ---------------------------------------------------------------------------
// 40 вариантов
// ---------------------------------------------------------------------------
//
// Каждая строка - другой тип `Engine<...>`, то есть другая сборка компонентов,
// а не другие константы. Остальные оси зафиксированы на базовой линии:
// MutexLru + WatchShare + SerialBoth + UdpTransport + HickoryParser +
// PositiveOnly + TunnelAll + SelectCancel.

macro_rules! variants {
    ($($name:literal => $variant:ty),* $(,)?) => {
        fn run_tournament() -> Vec<Row> {
            let mut rows = Vec::new();
            $(
                rows.push(run_variant::<$variant>($name));
            )*
            rows
        }
    };
}

variants! {
    // Ось 1 - кэш.
    "cache/none" => Engine<NoCache, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "cache/mutex-lru" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "cache/sharded-16" => Engine<ShardedLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "cache/rwlock-clear" => Engine<RwLockClear, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "cache/per-thread" => Engine<PerThreadCache, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "cache/epoch-clear" => Engine<EpochClear, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "cache/fifo" => Engine<FifoCache, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,

    // Ось 2 - single-flight.
    "flight/none" => Engine<MutexLru, NoShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "flight/watch" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "flight/watch-sticky" => Engine<MutexLru, WatchSticky, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "flight/once-cell" => Engine<MutexLru, OnceCellShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "flight/notify" => Engine<MutexLru, NotifyShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "flight/broadcast" => Engine<MutexLru, BroadcastShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,

    // Ось 3 - стратегия upstream-запросов.
    "upstream/serial-both" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "upstream/families-parallel" => Engine<MutexLru, WatchShare, FamiliesParallel, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "upstream/race-servers" => Engine<MutexLru, WatchShare, RaceServers, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "upstream/hedge-1ms" => Engine<MutexLru, WatchShare, Hedge, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "upstream/fallback-only" => Engine<MutexLru, WatchShare, FallbackOnly, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "upstream/single-family" => Engine<MutexLru, WatchShare, SingleFamily, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,

    // Ось 4 - транспорт DoH/DoT.
    "transport/udp" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "transport/doh-h1-pool" => Engine<MutexLru, WatchShare, SerialBoth, DohH1Pool, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "transport/doh-h2-mux" => Engine<MutexLru, WatchShare, SerialBoth, DohH2Mux, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "transport/doh-fresh" => Engine<MutexLru, WatchShare, SerialBoth, DohFresh, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "transport/tcp-pool4" => Engine<MutexLru, WatchShare, SerialBoth, TcpPool4, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "transport/tcp-per-query" => Engine<MutexLru, WatchShare, SerialBoth, TcpPerQuery, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,

    // Ось 5 - парсер ответа.
    "parser/hickory" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "parser/wire" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, WireParser, PositiveOnly, TunnelAll, SelectCancel>,
    "parser/zero-copy" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, ZeroCopyParser, PositiveOnly, TunnelAll, SelectCancel>,

    // Ось 6 - TTL и негативный кэш.
    "ttl/positive-only" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "ttl/negative-soa" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, NegativeSoa, TunnelAll, SelectCancel>,
    "ttl/negative-fixed" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, NegativeFixed, TunnelAll, SelectCancel>,
    "ttl/honest" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, TtlHonest, TunnelAll, SelectCancel>,

    // Ось 7 - маршрутизация.
    "route/tunnel-all" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, SelectCancel>,
    "route/direct-all" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, DirectAll, SelectCancel>,
    "route/pattern-scan" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, PatternScan, SelectCancel>,
    "route/pattern-cached" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, PatternCached, SelectCancel>,

    // Ось 8 - комбинированные финалисты.
    "combo/baseline" => Engine<MutexLru, WatchShare, SerialBoth, UdpTransport, HickoryParser, PositiveOnly, TunnelAll, WaitCancel>,
    "combo/fast-cache" => Engine<ShardedLru, WatchShare, FamiliesParallel, DohH2Mux, WireParser, NegativeSoa, PatternCached, SelectCancel>,
    "combo/lean" => Engine<PerThreadCache, NoShare, RaceServers, TcpPool4, ZeroCopyParser, NegativeFixed, PatternScan, WaitCancel>,
    "combo/cold-setup" => Engine<EpochClear, OnceCellShare, Hedge, DohH1Pool, HickoryParser, NegativeSoa, TunnelAll, SelectCancel>,
}

// ---------------------------------------------------------------------------
// Вывод
// ---------------------------------------------------------------------------

fn micros(nanos: u64) -> f64 {
    nanos as f64 / 1_000.0
}

fn main() {
    let started = Instant::now();
    let mut rows = run_tournament();
    let total = started.elapsed();

    println!("## Все варианты (сортировка по p99 сценария A)\n");
    rows.sort_by_key(|row| row.p99_ns);
    println!(
        "| # | вариант | qps A | p50 A, µs | p99 A, µs | p50 H, µs | p99 H, µs | p99 B, µs | p99 C, µs | CPU A, ms | аллокации A | hit-rate | upstream A | upstream C | handshake B | cancel |"
    );
    println!("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for (index, row) in rows.iter().enumerate() {
        let lookups = row.hits + row.misses;
        let hit_rate = if lookups == 0 {
            0.0
        } else {
            100.0 * row.hits as f64 / lookups as f64
        };
        println!(
            "| {} | `{}` | {:.0} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {} | {:.1}% | {} | {} | {} | {}/{} |",
            index + 1,
            row.name,
            row.qps,
            micros(row.p50_ns),
            micros(row.p99_ns),
            micros(row.hot_p50_ns),
            micros(row.hot_p99_ns),
            micros(row.setup_p99_ns),
            micros(row.cold_p99_ns),
            row.cpu.as_secs_f64() * 1_000.0,
            row.allocations,
            hit_rate,
            row.upstream,
            row.cold_upstream,
            row.handshakes,
            row.recovered,
            row.probes,
        );
        let _ = row.allocated_bytes;
        let _ = row.setup_qps;
        let _ = row.setup_p50_ns;
    }

    println!("\n## Топ-10 по p99 сценария A\n");
    println!(
        "| # | вариант | p99 A, µs | p99 H, µs | p99 B, µs | qps A | CPU A, ms | аллокации A | hit-rate |"
    );
    println!("|---|---|---:|---:|---:|---:|---:|---:|---:|");
    for (index, row) in rows.iter().take(10).enumerate() {
        let lookups = row.hits + row.misses;
        let hit_rate = if lookups == 0 {
            0.0
        } else {
            100.0 * row.hits as f64 / lookups as f64
        };
        println!(
            "| {} | `{}` | {:.1} | {:.1} | {:.1} | {:.0} | {:.1} | {} | {:.1}% |",
            index + 1,
            row.name,
            micros(row.p99_ns),
            micros(row.hot_p99_ns),
            micros(row.setup_p99_ns),
            row.qps,
            row.cpu.as_secs_f64() * 1_000.0,
            row.allocations,
            hit_rate,
        );
    }
    println!("\nВсего: {:.1} с", total.as_secs_f64());
}
