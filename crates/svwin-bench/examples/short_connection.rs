//! Турнир структурных вариантов пути короткого соединения: SOCKS5-хендшейк и
//! запись VLESS-заголовка первого пакета.
//!
//! Стенд поднимает в одном процессе три роли:
//!
//! - клиент: 1000 коротких соединений подряд (connect → SOCKS5 greeting →
//!   CONNECT → payload → echo → close), замер p50/p95/p99 от старта connect до
//!   ответа SOCKS5 (`setup`) и до эха (`total`);
//! - SOCKS5-сервер варианта: accept-loop, разбор greeting/запроса, reply,
//!   запись VLESS-заголовка, relay;
//! - mock VLESS-сервер: разбирает заголовок запроса, проверяет цель,
//!   подключается к ней, отдаёт заголовок ответа вместе с первым payload и
//!   релеит поток; за ним обычный TCP echo.
//!
//! Вариант задаётся [`Spec`]: реализация каждого этапа выбрана из нескольких
//! структурно разных (разбор одним read / read_exact по полям / BufReader /
//! BytesMut, header+payload двумя write / writev / одним буфером, eager или
//! lazy заголовок, порядок reply относительно connect, TCP_NODELAY, accept
//! по одному / батчем / пулом, DNS до или после reply с кэшем, timeout или
//! select вокруг стадий).
//!
//! Запуск:
//!
//! ```bash
//! cargo run --release -p svwin-bench --example short_connection
//! cargo run --release -p svwin-bench --example short_connection -- --variants s01,s32 --connections 1000
//! cargo run --release -p svwin-bench --example short_connection -- --production
//! cargo run --release -p svwin-bench --example short_connection -- --throughput --variants s01,s32
//! ```
//!
//! Syscall на соединение считаются снаружи (`strace -f -c` на прогон
//! `--variants <id> --connections 300 --sessions 1`), сам стенд их не видит.

use std::collections::HashMap;
use std::io::{self, IoSlice};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker, ready};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use svwin_core::outbound::Target;
use svwin_proto::vless::{VLESS_VERSION, VlessAddress};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use uuid::Uuid;

/// SOCKS5 version byte.
const SOCKS_VERSION: u8 = 5;
/// First payload of every connection: one short request.
const PAYLOAD: &[u8] = b"ping-payload-0123456789abcdef";
/// User id of the VLESS header.
const UUID_BYTES: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
/// Largest SOCKS5 request or VLESS header this stand parses.
const MAX_READ: usize = 512;
/// Handshake deadline of the guard variants.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-connection client deadline: a hung variant fails the run instead of
/// hanging the whole tournament.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

fn uuid() -> Uuid {
    Uuid::from_bytes(UUID_BYTES)
}

// ---------------------------------------------------------------------------
// VLESS request header encoding
// ---------------------------------------------------------------------------

/// Addons protobuf of the `xtls-rprx-vision` flow: `Addons { Flow = 1 }`.
const VISION_ADDONS: [u8; 18] = [
    0x0a, 0x10, b'x', b't', b'l', b's', b'-', b'r', b'p', b'r', b'x', b'-', b'v', b'i', b's', b'i',
    b'o', b'n',
];

/// Fixed head of the VLESS request header: version, uuid, addons, command.
fn vless_prefix(addons: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 16 + 1 + addons.len() + 1);
    out.push(VLESS_VERSION);
    out.extend_from_slice(&UUID_BYTES);
    out.push(addons.len() as u8);
    out.extend_from_slice(addons);
    out.push(1); // VlessCommand::Tcp
    out
}

/// VLESS address encoding (`ATYP`: 1 = IPv4, 2 = domain, 3 = IPv6).
fn put_vless_address(out: &mut Vec<u8>, address: &VlessAddress) {
    match address {
        VlessAddress::Ipv4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        VlessAddress::Ipv6(ip) => {
            out.push(3);
            out.extend_from_slice(&ip.octets());
        }
        VlessAddress::Domain(name) => {
            out.push(2);
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
        }
    }
}

/// Baseline: the production shape, `VlessRequestHeader::encode` into a fresh
/// `BytesMut` (per-call addons Vec + buffer growth).
fn encode_per_call(target: &Target, vision: bool) -> Bytes {
    use svwin_proto::vless::{VlessCommand, VlessRequestHeader};
    let addons = if vision {
        VISION_ADDONS.to_vec()
    } else {
        Vec::new()
    };
    let header = VlessRequestHeader {
        version: VLESS_VERSION,
        uuid: uuid(),
        addons,
        command: VlessCommand::Tcp,
        port: target.port,
        address: target.address.clone(),
    };
    let mut out = BytesMut::new();
    header.encode(&mut out).expect("encode header");
    out.freeze()
}

/// Precomputed prefix: only port and address are encoded per connection.
fn encode_with_prefix(prefix: &[u8], target: &Target) -> Bytes {
    let mut out = BytesMut::with_capacity(prefix.len() + 2 + 1 + 16);
    out.put_slice(prefix);
    out.put_u16(target.port);
    let mut address = Vec::with_capacity(1 + 16);
    put_vless_address(&mut address, &target.address);
    out.put_slice(&address);
    out.freeze()
}

/// Precomputed prefix encoded into a stack buffer: no heap allocation.
fn encode_in_place(prefix: &[u8], target: &Target, out: &mut [u8; MAX_READ]) -> usize {
    let mut len = 0;
    out[..prefix.len()].copy_from_slice(prefix);
    len += prefix.len();
    out[len..len + 2].copy_from_slice(&target.port.to_be_bytes());
    len += 2;
    let mut address = Vec::with_capacity(1 + 16);
    put_vless_address(&mut address, &target.address);
    out[len..len + address.len()].copy_from_slice(&address);
    len + address.len()
}

// ---------------------------------------------------------------------------
// Mock VLESS server and echo backend
// ---------------------------------------------------------------------------

/// Reads one VLESS request header; returns `(command, address, port)`.
async fn read_vless_request(stream: &mut TcpStream) -> io::Result<(u8, VlessAddress, u16)> {
    let mut head = [0u8; 1 + 16 + 1];
    stream.read_exact(&mut head).await?;
    if head[0] != VLESS_VERSION {
        return Err(proto("vless version"));
    }
    let addons_len = head[17] as usize;
    if addons_len > 0 {
        let mut addons = vec![0u8; addons_len];
        stream.read_exact(&mut addons).await?;
    }
    let mut command_port = [0u8; 3];
    stream.read_exact(&mut command_port).await?;
    let command = command_port[0];
    let port = u16::from_be_bytes([command_port[1], command_port[2]]);
    let mut atyp = [0u8; 1];
    stream.read_exact(&mut atyp).await?;
    let address = match atyp[0] {
        1 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            VlessAddress::Ipv4(Ipv4Addr::from(octets))
        }
        2 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            let name = String::from_utf8(name).map_err(|_| proto("vless domain"))?;
            VlessAddress::Domain(name.into())
        }
        3 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            VlessAddress::Ipv6(Ipv6Addr::from(octets))
        }
        other => return Err(proto(&format!("vless atyp {other}"))),
    };
    Ok((command, address, port))
}

/// Last successful target address of one mock VLESS server.
type TargetCache = Mutex<Option<((VlessAddress, u16), SocketAddr)>>;

/// Connects to the target of a VLESS header, trying every resolved address.
///
/// The mock is a stand-in for a remote server: its own resolver work must not
/// pollute the client-side DNS variants, so a successful target address is
/// remembered per mock server.
async fn connect_target(
    address: &VlessAddress,
    port: u16,
    cache: &TargetCache,
) -> io::Result<TcpStream> {
    let key = (address.clone(), port);
    let hit = {
        let cache = cache.lock().unwrap();
        match cache.as_ref() {
            Some((cached, address)) if *cached == key => Some(*address),
            _ => None,
        }
    };
    if let Some(address) = hit {
        return TcpStream::connect(address).await;
    }
    match address {
        VlessAddress::Ipv4(ip) => TcpStream::connect((*ip, port)).await,
        VlessAddress::Ipv6(ip) => TcpStream::connect((*ip, port)).await,
        VlessAddress::Domain(name) => {
            let mut last = None;
            for address in tokio::net::lookup_host((&**name, port)).await? {
                match TcpStream::connect(address).await {
                    Ok(stream) => {
                        *cache.lock().unwrap() = Some((key, address));
                        return Ok(stream);
                    }
                    Err(error) => last = Some(error),
                }
            }
            Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address")))
        }
    }
}

/// Mock VLESS server: validates every request header against `expected`,
/// connects to the target and relays, sending the response header together
/// with the first downlink payload (as Xray does).
async fn spawn_vless_server(
    errors: Arc<Mutex<Vec<String>>>,
    expected: Arc<Mutex<Target>>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind vless");
    let address = listener.local_addr().expect("vless addr");
    let target_cache: Arc<TargetCache> = Arc::new(Mutex::new(None));
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                return;
            };
            let errors = Arc::clone(&errors);
            let expected = Arc::clone(&expected);
            let target_cache = Arc::clone(&target_cache);
            tokio::spawn(async move {
                let header = match read_vless_request(&mut client).await {
                    Ok(header) => header,
                    Err(error) => {
                        errors
                            .lock()
                            .unwrap()
                            .push(format!("vless header: {error}"));
                        return;
                    }
                };
                let (command, target_address, target_port) = header;
                let want = expected.lock().unwrap().clone();
                if command != 1 || target_address != want.address || target_port != want.port {
                    errors.lock().unwrap().push(format!(
                        "vless target {command} {target_address:?}:{target_port} != 1 {:?}:{}",
                        want.address, want.port
                    ));
                    return;
                }
                let target = match connect_target(&target_address, target_port, &target_cache).await
                {
                    Ok(target) => target,
                    Err(error) => {
                        errors
                            .lock()
                            .unwrap()
                            .push(format!("vless target: {error}"));
                        return;
                    }
                };
                relay_with_response(client, target).await;
            });
        }
    });
    address
}

/// Relays client ↔ target, prefixing the first downlink chunk with the VLESS
/// response header.
async fn relay_with_response(client: TcpStream, target: TcpStream) {
    let (mut client_read, mut client_write) = client.into_split();
    let (mut target_read, mut target_write) = target.into_split();
    let uplink = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut client_read, &mut target_write).await;
        let _ = target_write.shutdown().await;
    });
    let downlink = tokio::spawn(async move {
        let mut buffer = vec![0u8; 16 * 1024];
        let mut first = true;
        loop {
            let read = match target_read.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            let result = if first {
                first = false;
                let mut out = Vec::with_capacity(2 + read);
                out.extend_from_slice(&[VLESS_VERSION, 0]);
                out.extend_from_slice(&buffer[..read]);
                client_write.write_all(&out).await
            } else {
                client_write.write_all(&buffer[..read]).await
            };
            if result.is_err() {
                break;
            }
        }
    });
    let _ = tokio::join!(uplink, downlink);
}

/// Plain TCP echo backend: the target every connection talks to.
async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let address = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 64 * 1024];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if socket.write_all(&buffer[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    address
}

fn proto(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

// ---------------------------------------------------------------------------
// SOCKS5 client of the stand
// ---------------------------------------------------------------------------

/// One measured connection: time to the SOCKS5 reply and to the echo.
#[derive(Debug, Clone, Copy)]
struct Sample {
    setup: Duration,
    total: Duration,
}

fn encode_socks_request(target: &Target) -> Vec<u8> {
    let mut out = vec![SOCKS_VERSION, 1, 0];
    match &target.address {
        VlessAddress::Ipv4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        VlessAddress::Ipv6(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        VlessAddress::Domain(name) => {
            out.push(3);
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    out
}

/// Opens one SOCKS5 tunnel; returns the stream, the reply code and the time
/// from connect start to the reply.
async fn socks_open(proxy: SocketAddr, target: &Target) -> io::Result<(TcpStream, u8, Duration)> {
    let start = Instant::now();
    let mut stream = TcpStream::connect(proxy).await?;
    stream.set_nodelay(true)?;
    stream.write_all(&[SOCKS_VERSION, 1, 0]).await?;
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await?;
    if method != [SOCKS_VERSION, 0] {
        return Err(proto("socks5 method rejected"));
    }
    stream.write_all(&encode_socks_request(target)).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != SOCKS_VERSION {
        return Err(proto("socks5 reply version"));
    }
    let code = head[1];
    match head[3] {
        1 => {
            let mut rest = [0u8; 4 + 2];
            stream.read_exact(&mut rest).await?;
        }
        4 => {
            let mut rest = [0u8; 16 + 2];
            stream.read_exact(&mut rest).await?;
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut rest).await?;
        }
        other => return Err(proto(&format!("socks5 atyp {other}"))),
    }
    Ok((stream, code, start.elapsed()))
}

/// One complete short connection: tunnel, payload, echo.
async fn client_once(proxy: SocketAddr, target: &Target, payload: &[u8]) -> io::Result<Sample> {
    let start = Instant::now();
    let (mut stream, code, setup) = socks_open(proxy, target).await?;
    if code != 0 {
        return Err(proto(&format!("socks5 connect refused: {code}")));
    }
    stream.write_all(payload).await?;
    let mut echoed = vec![0u8; payload.len()];
    stream.read_exact(&mut echoed).await?;
    if echoed != payload {
        return Err(proto("echo mismatch"));
    }
    Ok(Sample {
        setup,
        total: start.elapsed(),
    })
}

/// [`client_once`] bounded by [`CLIENT_TIMEOUT`].
async fn client_sample(proxy: SocketAddr, target: &Target) -> io::Result<Sample> {
    match tokio::time::timeout(CLIENT_TIMEOUT, client_once(proxy, target, PAYLOAD)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "client timeout")),
    }
}

// ---------------------------------------------------------------------------
// SOCKS5 server variants
// ---------------------------------------------------------------------------

/// How the greeting and the request are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parse {
    /// `read_exact` per field (production baseline).
    Seq,
    /// One read per stage into a carried stack buffer.
    Single,
    /// `try_read` fast path, then the carried stack buffer.
    Fast,
    /// `BufReader` around the whole handshake.
    BufReader,
    /// `BytesMut` + `read_buf` state machine.
    BytesMut,
}

/// Whether the SOCKS5 reply is written before or after the tunnel connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    /// Reply only after the outbound stream exists (production semantics).
    ReplyAfterConnect,
    /// Optimistic reply first; a failed connect just closes the connection.
    ReplyBeforeConnect,
}

/// How the VLESS request header is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Encoding {
    /// `VlessRequestHeader::encode` per connection.
    PerCall,
    /// Precomputed prefix + port/address.
    Prefix,
    /// Precomputed prefix encoded into a stack buffer.
    InPlace,
}

/// How the VLESS request header leaves with the first payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteMode {
    /// Header write, then payload write (production baseline).
    TwoWrites,
    /// One `write_vectored` of header + payload.
    Vectored,
    /// Header + payload copied into one buffer, one write.
    OneBuffer,
}

/// When the VLESS request header is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderTiming {
    /// With the first payload write.
    Lazy,
    /// Before the SOCKS5 reply.
    EagerBeforeReply,
    /// Right after the SOCKS5 reply.
    EagerAfterReply,
}

/// Where `TCP_NODELAY` is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Nodelay {
    /// In the accept loop (production baseline).
    OnAccept,
    /// Never.
    Never,
    /// At the start of the connection task.
    InTask,
    /// On the client and on the tunnel socket.
    Both,
}

/// Accept loop shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptMode {
    /// Accept one, acquire a permit, spawn.
    Spawn,
    /// Accept one, then every ready connection, spawn with the permit inside.
    Batch,
    /// Fixed worker pool fed by a channel.
    Pool,
    /// Spawn first, acquire the permit inside the task.
    SpawnTryPermit,
    /// Listener created with an explicit `SO_REUSEADDR`.
    ReuseAddr,
}

/// Where the proxy endpoint address comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DialMode {
    /// IP literal, no resolver.
    Ip,
    /// Domain, resolved on every connection.
    Domain,
    /// Domain, resolved once and cached by the winning address.
    DomainCached,
}

/// Cancellation/timeout shape around the handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Guard {
    /// No guard (production baseline).
    None,
    /// `timeout` around handshake + request.
    Timeout,
    /// `select!` with a cancellation branch.
    Select,
}

/// One structural variant of the short-connection path.
#[derive(Debug, Clone, Copy)]
struct Spec {
    id: &'static str,
    desc: &'static str,
    parse: Parse,
    order: Order,
    encoding: Encoding,
    write: WriteMode,
    timing: HeaderTiming,
    nodelay: Nodelay,
    accept: AcceptMode,
    dial: DialMode,
    guard: Guard,
    vision: bool,
}

/// Shared state of one variant's server.
#[derive(Clone)]
struct Ctx {
    /// Proxy endpoint the outbound dials (the mock VLESS server).
    proxy: SocketAddr,
    /// Host name of the proxy endpoint in the DNS variants.
    proxy_host: String,
    dns_cache: Arc<Mutex<HashMap<String, SocketAddr>>>,
    prefix_plain: Arc<Vec<u8>>,
    prefix_vision: Arc<Vec<u8>>,
}

/// Reads exactly `need` bytes into `buf` from the front, keeping the rest.
struct PrefixedReader {
    buf: [u8; MAX_READ],
    start: usize,
    end: usize,
}

impl PrefixedReader {
    fn new() -> Self {
        Self {
            buf: [0u8; MAX_READ],
            start: 0,
            end: 0,
        }
    }

    fn available(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }

    /// Fills until at least `need` bytes are available.
    async fn fill(&mut self, stream: &mut TcpStream, need: usize) -> io::Result<()> {
        while self.end - self.start < need {
            if self.start > 0 {
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            let read = stream.read(&mut self.buf[self.end..]).await?;
            if read == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "socks5: eof"));
            }
            self.end += read;
        }
        Ok(())
    }

    /// [`Self::fill`] with a `try_read` fast path.
    async fn fill_fast(&mut self, stream: &mut TcpStream, need: usize) -> io::Result<()> {
        while self.end - self.start < need {
            if self.start > 0 {
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            let read = match stream.try_read(&mut self.buf[self.end..]) {
                Ok(read) => read,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    stream.read(&mut self.buf[self.end..]).await?
                }
                Err(error) => return Err(error),
            };
            if read == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "socks5: eof"));
            }
            self.end += read;
        }
        Ok(())
    }

    fn consume(&mut self, count: usize) {
        self.start += count;
    }
}

/// Parses a complete SOCKS5 request (`CONNECT` only on this path).
fn parse_socks_request(buf: &[u8]) -> io::Result<Target> {
    if buf.len() < 4 || buf[0] != SOCKS_VERSION || buf[2] != 0 {
        return Err(proto("socks5 request header"));
    }
    if buf[1] != 1 {
        return Err(proto("socks5: only CONNECT is measured"));
    }
    let (address, port_offset) = match buf[3] {
        1 => (
            VlessAddress::Ipv4(Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7])),
            8,
        ),
        4 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[4..20]);
            (VlessAddress::Ipv6(Ipv6Addr::from(octets)), 20)
        }
        3 => {
            let len = buf[4] as usize;
            let name = std::str::from_utf8(&buf[5..5 + len]).map_err(|_| proto("socks5 domain"))?;
            (VlessAddress::Domain(name.into()), 5 + len)
        }
        other => return Err(proto(&format!("socks5 atyp {other}"))),
    };
    Ok(Target {
        address,
        port: u16::from_be_bytes([buf[port_offset], buf[port_offset + 1]]),
    })
}

fn check_greeting(buf: &[u8]) -> io::Result<()> {
    if buf[0] != SOCKS_VERSION {
        return Err(proto("socks5 version"));
    }
    if !buf[2..2 + buf[1] as usize].contains(&0) {
        return Err(proto("socks5: no acceptable method"));
    }
    Ok(())
}

/// Baseline: `read_exact` for every field (production shape).
async fn socks_seq(stream: &mut TcpStream) -> io::Result<Target> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != SOCKS_VERSION {
        return Err(proto("socks5 version"));
    }
    let mut methods = [0u8; 255];
    let methods = &mut methods[..head[1] as usize];
    stream.read_exact(methods).await?;
    if !methods.contains(&0) {
        stream.write_all(&[SOCKS_VERSION, 0xff]).await?;
        return Err(proto("socks5: no acceptable method"));
    }
    stream.write_all(&[SOCKS_VERSION, 0]).await?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != SOCKS_VERSION || head[2] != 0 {
        return Err(proto("socks5 request header"));
    }
    if head[1] != 1 {
        return Err(proto("socks5: only CONNECT is measured"));
    }
    let address = match head[3] {
        1 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            VlessAddress::Ipv4(Ipv4Addr::from(octets))
        }
        4 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            VlessAddress::Ipv6(Ipv6Addr::from(octets))
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            let name = String::from_utf8(name).map_err(|_| proto("socks5 domain"))?;
            VlessAddress::Domain(name.into())
        }
        other => return Err(proto(&format!("socks5 atyp {other}"))),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(Target {
        address,
        port: u16::from_be_bytes(port),
    })
}

/// Reads the request through an already-filled [`PrefixedReader`].
async fn request_single(stream: &mut TcpStream, reader: &mut PrefixedReader) -> io::Result<Target> {
    reader.fill(stream, 4).await?;
    let atyp = reader.available()[3];
    let need = match atyp {
        1 => 4 + 4 + 2,
        4 => 4 + 16 + 2,
        3 => {
            reader.fill(stream, 5).await?;
            4 + 1 + reader.available()[4] as usize + 2
        }
        other => return Err(proto(&format!("socks5 atyp {other}"))),
    };
    reader.fill(stream, need).await?;
    let target = parse_socks_request(&reader.available()[..need])?;
    reader.consume(need);
    Ok(target)
}

/// One read per stage into a carried stack buffer.
async fn socks_single(stream: &mut TcpStream) -> io::Result<Target> {
    let mut reader = PrefixedReader::new();
    reader.fill(stream, 2).await?;
    let methods = reader.available()[1] as usize;
    reader.fill(stream, 2 + methods).await?;
    check_greeting(reader.available())?;
    reader.consume(2 + methods);
    stream.write_all(&[SOCKS_VERSION, 0]).await?;
    request_single(stream, &mut reader).await
}

/// `try_read` fast path, then the carried stack buffer.
async fn socks_fast(stream: &mut TcpStream) -> io::Result<Target> {
    let mut reader = PrefixedReader::new();
    reader.fill_fast(stream, 2).await?;
    let methods = reader.available()[1] as usize;
    reader.fill_fast(stream, 2 + methods).await?;
    check_greeting(reader.available())?;
    reader.consume(2 + methods);
    stream.write_all(&[SOCKS_VERSION, 0]).await?;
    reader.fill_fast(stream, 4).await?;
    let atyp = reader.available()[3];
    let need = match atyp {
        1 => 4 + 4 + 2,
        4 => 4 + 16 + 2,
        3 => {
            reader.fill_fast(stream, 5).await?;
            4 + 1 + reader.available()[4] as usize + 2
        }
        other => return Err(proto(&format!("socks5 atyp {other}"))),
    };
    reader.fill_fast(stream, need).await?;
    let target = parse_socks_request(&reader.available()[..need])?;
    reader.consume(need);
    Ok(target)
}

/// `BufReader` around the whole handshake.
async fn socks_bufreader(stream: &mut TcpStream) -> io::Result<Target> {
    let mut reader = BufReader::new(stream);
    let mut head = [0u8; 2];
    reader.read_exact(&mut head).await?;
    if head[0] != SOCKS_VERSION {
        return Err(proto("socks5 version"));
    }
    let mut methods = [0u8; 255];
    let methods = &mut methods[..head[1] as usize];
    reader.read_exact(methods).await?;
    if !methods.contains(&0) {
        reader.get_mut().write_all(&[SOCKS_VERSION, 0xff]).await?;
        return Err(proto("socks5: no acceptable method"));
    }
    reader.get_mut().write_all(&[SOCKS_VERSION, 0]).await?;

    let mut head = [0u8; 4];
    reader.read_exact(&mut head).await?;
    if head[0] != SOCKS_VERSION || head[2] != 0 {
        return Err(proto("socks5 request header"));
    }
    if head[1] != 1 {
        return Err(proto("socks5: only CONNECT is measured"));
    }
    let address = match head[3] {
        1 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            VlessAddress::Ipv4(Ipv4Addr::from(octets))
        }
        4 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            VlessAddress::Ipv6(Ipv6Addr::from(octets))
        }
        3 => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            reader.read_exact(&mut name).await?;
            let name = String::from_utf8(name).map_err(|_| proto("socks5 domain"))?;
            VlessAddress::Domain(name.into())
        }
        other => return Err(proto(&format!("socks5 atyp {other}"))),
    };
    let mut port = [0u8; 2];
    reader.read_exact(&mut port).await?;
    Ok(Target {
        address,
        port: u16::from_be_bytes(port),
    })
}

/// `BytesMut` + `read_buf` state machine.
async fn socks_bytesmut(stream: &mut TcpStream) -> io::Result<Target> {
    let mut buf = BytesMut::with_capacity(MAX_READ);
    loop {
        if buf.len() >= 2 {
            let methods = buf[1] as usize;
            if buf.len() >= 2 + methods {
                check_greeting(&buf)?;
                buf.advance(2 + methods);
                stream.write_all(&[SOCKS_VERSION, 0]).await?;
                break;
            }
        }
        if stream.read_buf(&mut buf).await? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "socks5: eof"));
        }
    }
    loop {
        if buf.len() >= 4 {
            let need = match buf[3] {
                1 => Some(10),
                4 => Some(22),
                3 if buf.len() >= 5 => Some(7 + buf[4] as usize),
                3 => None,
                other => return Err(proto(&format!("socks5 atyp {other}"))),
            };
            if let Some(need) = need
                && buf.len() >= need
            {
                let target = parse_socks_request(&buf[..need])?;
                buf.advance(need);
                return Ok(target);
            }
        }
        if stream.read_buf(&mut buf).await? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "socks5: eof"));
        }
    }
}

async fn socks_handshake(spec: &Spec, stream: &mut TcpStream) -> io::Result<Target> {
    match spec.parse {
        Parse::Seq => socks_seq(stream).await,
        Parse::Single => socks_single(stream).await,
        Parse::Fast => socks_fast(stream).await,
        Parse::BufReader => socks_bufreader(stream).await,
        Parse::BytesMut => socks_bytesmut(stream).await,
    }
}

fn socks_reply(code: u8) -> [u8; 10] {
    [SOCKS_VERSION, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

async fn write_reply(stream: &mut TcpStream, code: u8) -> io::Result<()> {
    stream.write_all(&socks_reply(code)).await
}

fn reply_code(error: &io::Error) -> u8 {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => 0x05,
        io::ErrorKind::NetworkUnreachable => 0x03,
        io::ErrorKind::HostUnreachable | io::ErrorKind::TimedOut => 0x04,
        _ => 0x01,
    }
}

/// Dials the proxy endpoint; domain variants resolve it first.
async fn connect(ctx: &Ctx, spec: &Spec) -> io::Result<TcpStream> {
    match spec.dial {
        DialMode::Ip => TcpStream::connect(ctx.proxy).await,
        DialMode::Domain => dial_domain(ctx, false).await,
        DialMode::DomainCached => dial_domain(ctx, true).await,
    }
}

async fn dial_domain(ctx: &Ctx, cached: bool) -> io::Result<TcpStream> {
    // The guard must not live across the await: the connection future is Send.
    let hit = if cached {
        ctx.dns_cache.lock().unwrap().get(&ctx.proxy_host).copied()
    } else {
        None
    };
    if let Some(address) = hit {
        return TcpStream::connect(address).await;
    }
    let mut last = None;
    for address in tokio::net::lookup_host((ctx.proxy_host.as_str(), ctx.proxy.port())).await? {
        match TcpStream::connect(address).await {
            Ok(stream) => {
                if cached {
                    ctx.dns_cache
                        .lock()
                        .unwrap()
                        .insert(ctx.proxy_host.clone(), address);
                }
                return Ok(stream);
            }
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address")))
}

/// Encodes the VLESS request header with the variant's strategy.
fn encode_request(spec: &Spec, ctx: &Ctx, target: &Target) -> Bytes {
    let prefix = if spec.vision {
        &ctx.prefix_vision
    } else {
        &ctx.prefix_plain
    };
    match spec.encoding {
        Encoding::PerCall => encode_per_call(target, spec.vision),
        Encoding::Prefix => encode_with_prefix(prefix, target),
        Encoding::InPlace => {
            let mut buf = [0u8; MAX_READ];
            let len = encode_in_place(prefix, target, &mut buf);
            Bytes::copy_from_slice(&buf[..len])
        }
    }
}

/// Stream adapter: strips the VLESS response header on read and writes the
/// request header with the first payload according to [`WriteMode`].
struct HeaderStream<S> {
    inner: S,
    header: Bytes,
    mode: WriteMode,
    buffered: BytesMut,
    response_consumed: bool,
    pending: BytesMut,
}

impl<S> HeaderStream<S> {
    fn new(inner: S, header: Bytes, mode: WriteMode) -> Self {
        Self {
            inner,
            header,
            mode,
            buffered: BytesMut::new(),
            response_consumed: false,
            pending: BytesMut::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HeaderStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.response_consumed {
                if this.buffered.len() >= 2 {
                    let addons_len = this.buffered[1] as usize;
                    if this.buffered.len() >= 2 + addons_len {
                        this.buffered.advance(2 + addons_len);
                        this.response_consumed = true;
                        continue;
                    }
                }
                let mut scratch = [0u8; 512];
                let mut read_buf = ReadBuf::new(&mut scratch);
                ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read_buf))?;
                let filled = read_buf.filled().len();
                if filled == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vless response header truncated",
                    )));
                }
                this.buffered.extend_from_slice(&scratch[..filled]);
                continue;
            }
            if !this.buffered.is_empty() {
                let len = buf.remaining().min(this.buffered.len());
                buf.put_slice(&this.buffered.split_to(len));
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
    }
}

impl<S: AsyncWrite + Unpin> HeaderStream<S> {
    fn poll_header(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while !self.header.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.header) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(written)) => self.header.advance(written),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while !self.pending.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(written)) => self.pending.advance(written),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_write_vectored_header(
        &mut self,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            if self.header.is_empty() {
                return Pin::new(&mut self.inner).poll_write(cx, buf);
            }
            let header_len = self.header.len();
            let result = {
                let chain = [IoSlice::new(&self.header), IoSlice::new(buf)];
                Pin::new(&mut self.inner).poll_write_vectored(cx, &chain)
            };
            match result {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(written)) if written < header_len => {
                    self.header.advance(written);
                }
                Poll::Ready(Ok(written)) => {
                    self.header.clear();
                    if written > header_len {
                        return Poll::Ready(Ok(written - header_len));
                    }
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HeaderStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match this.mode {
            WriteMode::TwoWrites => {
                ready!(this.poll_header(cx))?;
                Pin::new(&mut this.inner).poll_write(cx, buf)
            }
            WriteMode::Vectored => this.poll_write_vectored_header(cx, buf),
            WriteMode::OneBuffer => {
                ready!(this.poll_pending(cx))?;
                if !this.header.is_empty() {
                    this.pending.extend_from_slice(&this.header);
                    this.pending.extend_from_slice(buf);
                    this.header.clear();
                    // Accepted into the bounded pending buffer; drained best
                    // effort, flush() finishes the rest.
                    match this.poll_pending(cx) {
                        Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(buf.len())),
                    }
                } else {
                    Pin::new(&mut this.inner).poll_write(cx, buf)
                }
            }
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let [buf] = bufs else {
            let this = &mut *self;
            ready!(this.poll_pending(cx))?;
            ready!(this.poll_header(cx))?;
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        };
        self.poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_header(cx))?;
        ready!(this.poll_pending(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Handles one SOCKS5 connection of the variant.
async fn handle(
    spec: &Spec,
    ctx: &Ctx,
    mut client: TcpStream,
    _permit: OwnedSemaphorePermit,
) -> io::Result<()> {
    if spec.nodelay == Nodelay::InTask {
        client.set_nodelay(true)?;
    }
    let target = match spec.guard {
        Guard::None => socks_handshake(spec, &mut client).await?,
        Guard::Timeout => {
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, socks_handshake(spec, &mut client)).await
            {
                Ok(result) => result?,
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "socks5 handshake timeout",
                    ));
                }
            }
        }
        Guard::Select => tokio::select! {
            result = socks_handshake(spec, &mut client) => result?,
            () = std::future::pending::<()>() => unreachable!("pending never resolves"),
        },
    };

    match spec.order {
        Order::ReplyAfterConnect => {
            let mut remote = match connect(ctx, spec).await {
                Ok(remote) => remote,
                Err(error) => {
                    let _ = write_reply(&mut client, reply_code(&error)).await;
                    return Ok(());
                }
            };
            if spec.nodelay == Nodelay::Both {
                remote.set_nodelay(true)?;
            }
            let header = encode_request(spec, ctx, &target);
            match spec.timing {
                HeaderTiming::EagerBeforeReply => {
                    remote.write_all(&header).await?;
                    write_reply(&mut client, 0).await?;
                }
                HeaderTiming::EagerAfterReply => {
                    write_reply(&mut client, 0).await?;
                    remote.write_all(&header).await?;
                }
                HeaderTiming::Lazy => write_reply(&mut client, 0).await?,
            }
            let header = if spec.timing == HeaderTiming::Lazy {
                header
            } else {
                Bytes::new()
            };
            let mut remote = HeaderStream::new(remote, header, spec.write);
            svwin_core::relay::copy_relay(&mut client, &mut remote).await?;
        }
        Order::ReplyBeforeConnect => {
            write_reply(&mut client, 0).await?;
            let mut remote = match connect(ctx, spec).await {
                Ok(remote) => remote,
                Err(_) => return Ok(()),
            };
            if spec.nodelay == Nodelay::Both {
                remote.set_nodelay(true)?;
            }
            let header = encode_request(spec, ctx, &target);
            let header = match spec.timing {
                HeaderTiming::Lazy => header,
                // No stream existed before the reply: both eager modes write
                // right after connect.
                HeaderTiming::EagerBeforeReply | HeaderTiming::EagerAfterReply => {
                    remote.write_all(&header).await?;
                    Bytes::new()
                }
            };
            let mut remote = HeaderStream::new(remote, header, spec.write);
            svwin_core::relay::copy_relay(&mut client, &mut remote).await?;
        }
    }
    Ok(())
}

/// Accepted connection plus its connection slot.
type Job = (TcpStream, OwnedSemaphorePermit);

fn spawn_with_permit(
    spec: Arc<Spec>,
    ctx: Arc<Ctx>,
    stream: TcpStream,
    permit: OwnedSemaphorePermit,
) {
    tokio::spawn(async move {
        let _ = handle(&spec, &ctx, stream, permit).await;
    });
}

fn spawn_try_permit(spec: Arc<Spec>, ctx: Arc<Ctx>, stream: TcpStream, sem: Arc<Semaphore>) {
    tokio::spawn(async move {
        let Ok(permit) = sem.acquire_owned().await else {
            return;
        };
        let _ = handle(&spec, &ctx, stream, permit).await;
    });
}

/// Non-blocking accept for the batching loop.
fn try_accept(listener: &TcpListener) -> Option<io::Result<(TcpStream, SocketAddr)>> {
    let mut cx = TaskContext::from_waker(Waker::noop());
    match listener.poll_accept(&mut cx) {
        Poll::Ready(result) => Some(result),
        Poll::Pending => None,
    }
}

/// The variant's accept loop.
async fn serve(spec: Arc<Spec>, listener: TcpListener, ctx: Arc<Ctx>, sem: Arc<Semaphore>) {
    match spec.accept {
        AcceptMode::Pool => {
            let (tx, rx) = mpsc::channel::<Job>(64);
            let rx = Arc::new(tokio::sync::Mutex::new(rx));
            for _ in 0..4 {
                let rx = Arc::clone(&rx);
                let spec = Arc::clone(&spec);
                let ctx = Arc::clone(&ctx);
                tokio::spawn(async move {
                    loop {
                        let job = { rx.lock().await.recv().await };
                        let Some((stream, permit)) = job else {
                            return;
                        };
                        let _ = handle(&spec, &ctx, stream, permit).await;
                    }
                });
            }
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                if spec.nodelay == Nodelay::OnAccept {
                    let _ = stream.set_nodelay(true);
                }
                let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                    return;
                };
                if tx.send((stream, permit)).await.is_err() {
                    return;
                }
            }
        }
        AcceptMode::Batch => loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            if spec.nodelay == Nodelay::OnAccept {
                let _ = stream.set_nodelay(true);
            }
            spawn_try_permit(
                Arc::clone(&spec),
                Arc::clone(&ctx),
                stream,
                Arc::clone(&sem),
            );
            while let Some(Ok((stream, _))) = try_accept(&listener) {
                if spec.nodelay == Nodelay::OnAccept {
                    let _ = stream.set_nodelay(true);
                }
                spawn_try_permit(
                    Arc::clone(&spec),
                    Arc::clone(&ctx),
                    stream,
                    Arc::clone(&sem),
                );
            }
        },
        AcceptMode::SpawnTryPermit => loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            if spec.nodelay == Nodelay::OnAccept {
                let _ = stream.set_nodelay(true);
            }
            spawn_try_permit(
                Arc::clone(&spec),
                Arc::clone(&ctx),
                stream,
                Arc::clone(&sem),
            );
        },
        AcceptMode::Spawn | AcceptMode::ReuseAddr => loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            if spec.nodelay == Nodelay::OnAccept {
                let _ = stream.set_nodelay(true);
            }
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                return;
            };
            spawn_with_permit(Arc::clone(&spec), Arc::clone(&ctx), stream, permit);
        },
    }
}

/// Binds a listener with an explicit `SO_REUSEADDR` (std already sets it on
/// Unix; this variant proves the setsockopt costs nothing at runtime).
fn bind_reuseaddr(address: SocketAddr) -> TcpListener {
    use std::os::fd::FromRawFd;
    let SocketAddr::V4(address) = address else {
        panic!("ipv4 only");
    };
    // SAFETY: plain libc socket setup; every call is checked and the fd is
    // owned by the returned listener.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0, "socket");
        let one: libc::c_int = 1;
        let rc = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        assert_eq!(rc, 0, "setsockopt");
        let mut raw: libc::sockaddr_in = std::mem::zeroed();
        raw.sin_family = libc::AF_INET as libc::sa_family_t;
        raw.sin_port = address.port().to_be();
        raw.sin_addr.s_addr = u32::from_ne_bytes(address.ip().octets());
        let rc = libc::bind(
            fd,
            (&raw as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        assert_eq!(rc, 0, "bind");
        assert_eq!(libc::listen(fd, 1024), 0, "listen");
        let listener = std::net::TcpListener::from_raw_fd(fd);
        listener.set_nonblocking(true).expect("nonblocking");
        TcpListener::from_std(listener).expect("tokio listener")
    }
}

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

/// One row of the tournament.
#[derive(Debug, Clone)]
struct VariantResult {
    id: &'static str,
    desc: &'static str,
    ok: bool,
    setup_p50: f64,
    setup_p99: f64,
    p50: f64,
    p95: f64,
    p99: f64,
    cpu_us: f64,
    errors: Vec<String>,
}

fn percentile(sorted: &[u64], fraction: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let index = ((sorted.len() as f64 - 1.0) * fraction).round() as usize;
    sorted[index]
}

fn median(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

fn cpu_time() -> Duration {
    // SAFETY: getrusage fills the provided struct.
    unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_SELF, &mut usage);
        let user =
            usage.ru_utime.tv_sec as u64 * 1_000_000_000 + usage.ru_utime.tv_usec as u64 * 1_000;
        let system =
            usage.ru_stime.tv_sec as u64 * 1_000_000_000 + usage.ru_stime.tv_usec as u64 * 1_000;
        Duration::from_nanos(user + system)
    }
}

/// A running variant server plus the target the client asks for.
struct Stand {
    socks: SocketAddr,
    target: Target,
    server: tokio::task::JoinHandle<()>,
}

async fn start_stand(spec: &Spec) -> Stand {
    let echo = spawn_echo().await;
    let errors = Arc::new(Mutex::new(Vec::new()));
    let target = if spec.dial == DialMode::Ip {
        Target {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: echo.port(),
        }
    } else {
        Target {
            address: VlessAddress::Domain("localhost".into()),
            port: echo.port(),
        }
    };
    let expected = Arc::new(Mutex::new(target.clone()));
    let vless = spawn_vless_server(errors.clone(), expected.clone()).await;
    let ctx = Arc::new(Ctx {
        proxy: vless,
        proxy_host: "localhost".to_string(),
        dns_cache: Arc::new(Mutex::new(HashMap::new())),
        prefix_plain: Arc::new(vless_prefix(&[])),
        prefix_vision: Arc::new(vless_prefix(&VISION_ADDONS)),
    });
    let listener = match spec.accept {
        AcceptMode::ReuseAddr => bind_reuseaddr("127.0.0.1:0".parse().expect("addr")),
        _ => TcpListener::bind("127.0.0.1:0").await.expect("bind socks"),
    };
    let socks = listener.local_addr().expect("socks addr");
    let server = tokio::spawn(serve(
        Arc::new(*spec),
        listener,
        ctx,
        Arc::new(Semaphore::new(512)),
    ));
    Stand {
        socks,
        target,
        server,
    }
}

/// Happy path plus the optimistic-reply error semantics.
async fn check_semantics(spec: &Spec, stand: &Stand) -> Result<(), String> {
    client_once(stand.socks, &stand.target, PAYLOAD)
        .await
        .map_err(|error| format!("happy path: {error}"))?;

    // A SOCKS server whose proxy endpoint is unreachable must answer with an
    // error (strict) or, for the optimistic reply order, with a success reply
    // followed by a close.
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let address = listener.local_addr().map_err(|e| e.to_string())?;
        drop(listener);
        address
    };
    let echo = {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| e.to_string())?;
        let address = listener.local_addr().map_err(|e| e.to_string())?;
        drop(listener);
        address
    };
    let target = Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: echo.port(),
    };
    let errors = Arc::new(Mutex::new(Vec::new()));
    let expected = Arc::new(Mutex::new(target.clone()));
    let vless = spawn_vless_server(errors, expected).await;
    let ctx = Ctx {
        proxy: closed,
        proxy_host: "localhost".to_string(),
        dns_cache: Arc::new(Mutex::new(HashMap::new())),
        prefix_plain: Arc::new(vless_prefix(&[])),
        prefix_vision: Arc::new(vless_prefix(&VISION_ADDONS)),
    };
    let _ = vless;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let socks = listener.local_addr().map_err(|e| e.to_string())?;
    let server = tokio::spawn(serve(
        Arc::new(*spec),
        listener,
        Arc::new(ctx),
        Arc::new(Semaphore::new(8)),
    ));
    let outcome = async {
        let (mut stream, code, _) = socks_open(socks, &target).await?;
        if code != 0 {
            return Ok::<(), io::Error>(());
        }
        if spec.order == Order::ReplyAfterConnect {
            return Err(proto("refused connect answered with success"));
        }
        // Optimistic order: success was already sent, the server must close.
        let _ = stream.write_all(PAYLOAD).await;
        let mut byte = [0u8; 1];
        match stream.read(&mut byte).await {
            Ok(0) | Err(_) => Ok(()),
            Ok(_) => Err(proto("optimistic reply kept the stream open")),
        }
    }
    .await;
    server.abort();
    outcome.map_err(|error| format!("refused path: {error}"))
}

async fn run_variant(spec: Spec, connections: usize, sessions: usize) -> VariantResult {
    let stand = start_stand(&spec).await;
    let mut errors = Vec::new();
    let mut ok = true;
    if let Err(error) = check_semantics(&spec, &stand).await {
        ok = false;
        errors.push(error);
    }
    let warmup = (connections / 20).clamp(10, 100);
    for _ in 0..warmup {
        if let Err(error) = client_sample(stand.socks, &stand.target).await {
            ok = false;
            errors.push(format!("warmup: {error}"));
            break;
        }
    }
    let mut totals: Vec<Vec<u64>> = Vec::new();
    let mut setups: Vec<Vec<u64>> = Vec::new();
    let mut cpu: Vec<f64> = Vec::new();
    for _ in 0..sessions {
        let cpu_start = cpu_time();
        let mut session_totals = Vec::with_capacity(connections);
        let mut session_setups = Vec::with_capacity(connections);
        for _ in 0..connections {
            match client_sample(stand.socks, &stand.target).await {
                Ok(sample) => {
                    session_setups.push(sample.setup.as_nanos() as u64);
                    session_totals.push(sample.total.as_nanos() as u64);
                }
                Err(error) => {
                    ok = false;
                    if errors.len() < 8 {
                        errors.push(format!("session: {error}"));
                    }
                    session_setups.push(u64::MAX);
                    session_totals.push(u64::MAX);
                }
            }
        }
        let elapsed = cpu_time().saturating_sub(cpu_start);
        cpu.push(elapsed.as_secs_f64() * 1e6 / connections as f64);
        session_totals.sort_unstable();
        session_setups.sort_unstable();
        totals.push(session_totals);
        setups.push(session_setups);
    }
    stand.server.abort();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let mut p50s: Vec<f64> = totals
        .iter()
        .map(|s| percentile(s, 0.50) as f64 / 1000.0)
        .collect();
    let mut p95s: Vec<f64> = totals
        .iter()
        .map(|s| percentile(s, 0.95) as f64 / 1000.0)
        .collect();
    let mut p99s: Vec<f64> = totals
        .iter()
        .map(|s| percentile(s, 0.99) as f64 / 1000.0)
        .collect();
    let mut setup_p50s: Vec<f64> = setups
        .iter()
        .map(|s| percentile(s, 0.50) as f64 / 1000.0)
        .collect();
    let mut setup_p99s: Vec<f64> = setups
        .iter()
        .map(|s| percentile(s, 0.99) as f64 / 1000.0)
        .collect();
    VariantResult {
        id: spec.id,
        desc: spec.desc,
        ok,
        setup_p50: median(&mut setup_p50s),
        setup_p99: median(&mut setup_p99s),
        p50: median(&mut p50s),
        p95: median(&mut p95s),
        p99: median(&mut p99s),
        cpu_us: median(&mut cpu),
        errors,
    }
}

/// Runs the baseline path for `duration` so CPU frequency and the relay buffer
/// pool are warm before the first measured variant.
async fn prewarm(duration: Duration) {
    if duration.is_zero() {
        return;
    }
    let stand = start_stand(&base()).await;
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        let _ = client_sample(stand.socks, &stand.target).await;
    }
    stand.server.abort();
    tokio::time::sleep(Duration::from_millis(20)).await;
}

/// Streams `mib` MiB through one tunnel and back; returns MiB/s.
async fn run_throughput(spec: &Spec, mib: usize) -> Result<f64, String> {
    let stand = start_stand(spec).await;
    let total = mib * 1024 * 1024;
    let start = Instant::now();
    let (stream, code, _) = socks_open(stand.socks, &stand.target)
        .await
        .map_err(|error| error.to_string())?;
    if code != 0 {
        return Err(format!("connect refused: {code}"));
    }
    let (mut reader, mut writer) = stream.into_split();
    let writer_task = tokio::spawn(async move {
        let chunk = vec![0x5au8; 64 * 1024];
        let mut sent = 0;
        while sent < total {
            let len = (total - sent).min(chunk.len());
            writer.write_all(&chunk[..len]).await?;
            sent += len;
        }
        writer.shutdown().await
    });
    let mut received = 0;
    let mut buffer = vec![0u8; 64 * 1024];
    while received < total {
        let read = reader
            .read(&mut buffer)
            .await
            .map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        received += read;
    }
    writer_task
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())?;
    stand.server.abort();
    if received != total {
        return Err(format!("short transfer: {received}/{total}"));
    }
    let seconds = start.elapsed().as_secs_f64();
    Ok(mib as f64 / seconds)
}

/// Production path: the real `socks5::serve` with a real `VlessOutbound`
/// pointed at the mock VLESS server.
async fn run_production(connections: usize, sessions: usize) -> VariantResult {
    use svwin_core::outbound::vless::VlessOutbound;
    use svwin_core::outbound::{NoopProtector, Outbound, SharedProtector};
    use svwin_core::router::{OutboundSet, Router};
    use svwin_core::routing::RoutingTable;
    use svwin_desktop::socks5::{self, Socks5Options};
    use svwin_proto::config::Endpoint;

    let echo = spawn_echo().await;
    let errors = Arc::new(Mutex::new(Vec::new()));
    let target = Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port: echo.port(),
    };
    let expected = Arc::new(Mutex::new(target.clone()));
    let vless = spawn_vless_server(errors.clone(), expected).await;
    let protector: SharedProtector = Arc::new(NoopProtector);
    let outbound = VlessOutbound::new_with_endpoint(
        Endpoint {
            host: "127.0.0.1".to_string(),
            port: vless.port(),
        },
        uuid(),
        None,
        None,
        protector,
    );
    let mut set = OutboundSet::default();
    set.insert("vless", Arc::new(outbound) as Arc<dyn Outbound>)
        .expect("insert outbound");
    let router = Arc::new(Router::from_parts(
        set,
        RoutingTable::new(Vec::new(), "vless", None),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind socks");
    let socks = listener.local_addr().expect("socks addr");
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server = tokio::spawn(async move {
        let _ = socks5::serve(listener, router, Socks5Options::default(), shutdown_rx).await;
    });

    let mut ok = true;
    if let Err(error) = client_once(socks, &target, PAYLOAD).await {
        ok = false;
        errors
            .lock()
            .unwrap()
            .push(format!("production happy path: {error}"));
    }
    let warmup = (connections / 20).clamp(10, 100);
    for _ in 0..warmup {
        if client_sample(socks, &target).await.is_err() {
            ok = false;
        }
    }
    let mut totals: Vec<Vec<u64>> = Vec::new();
    let mut setups: Vec<Vec<u64>> = Vec::new();
    let mut cpu: Vec<f64> = Vec::new();
    for _ in 0..sessions {
        let cpu_start = cpu_time();
        let mut session_totals = Vec::with_capacity(connections);
        let mut session_setups = Vec::with_capacity(connections);
        for _ in 0..connections {
            match client_sample(socks, &target).await {
                Ok(sample) => {
                    session_setups.push(sample.setup.as_nanos() as u64);
                    session_totals.push(sample.total.as_nanos() as u64);
                }
                Err(error) => {
                    ok = false;
                    if errors.lock().unwrap().len() < 8 {
                        errors.lock().unwrap().push(format!("production: {error}"));
                    }
                    session_setups.push(u64::MAX);
                    session_totals.push(u64::MAX);
                }
            }
        }
        let elapsed = cpu_time().saturating_sub(cpu_start);
        cpu.push(elapsed.as_secs_f64() * 1e6 / connections as f64);
        session_totals.sort_unstable();
        session_setups.sort_unstable();
        totals.push(session_totals);
        setups.push(session_setups);
    }
    let _ = shutdown_tx.send(true);
    let _ = server.await;

    let mut p50s: Vec<f64> = totals
        .iter()
        .map(|s| percentile(s, 0.50) as f64 / 1000.0)
        .collect();
    let mut p95s: Vec<f64> = totals
        .iter()
        .map(|s| percentile(s, 0.95) as f64 / 1000.0)
        .collect();
    let mut p99s: Vec<f64> = totals
        .iter()
        .map(|s| percentile(s, 0.99) as f64 / 1000.0)
        .collect();
    let mut setup_p50s: Vec<f64> = setups
        .iter()
        .map(|s| percentile(s, 0.50) as f64 / 1000.0)
        .collect();
    let mut setup_p99s: Vec<f64> = setups
        .iter()
        .map(|s| percentile(s, 0.99) as f64 / 1000.0)
        .collect();
    VariantResult {
        id: "prod",
        desc: "production path: socks5::serve + VlessOutbound против mock VLESS",
        ok,
        setup_p50: median(&mut setup_p50s),
        setup_p99: median(&mut setup_p99s),
        p50: median(&mut p50s),
        p95: median(&mut p95s),
        p99: median(&mut p99s),
        cpu_us: median(&mut cpu),
        errors: errors.lock().unwrap().clone(),
    }
}

// ---------------------------------------------------------------------------
// Variant table
// ---------------------------------------------------------------------------

fn base() -> Spec {
    Spec {
        id: "s01",
        desc: "",
        parse: Parse::Seq,
        order: Order::ReplyAfterConnect,
        encoding: Encoding::PerCall,
        write: WriteMode::TwoWrites,
        timing: HeaderTiming::Lazy,
        nodelay: Nodelay::OnAccept,
        accept: AcceptMode::Spawn,
        dial: DialMode::Ip,
        guard: Guard::None,
        vision: false,
    }
}

fn specs() -> Vec<Spec> {
    let b = base();
    vec![
        Spec {
            id: "s01",
            desc: "базовая линия: read_exact по полям, reply → lazy header, 2 write, nodelay в accept, spawn, IP",
            ..b
        },
        Spec {
            id: "s02",
            desc: "один read на приветствие и один на запрос (переносимый буфер)",
            parse: Parse::Single,
            ..b
        },
        Spec {
            id: "s03",
            desc: "try_read fast path + переносимый буфер",
            parse: Parse::Fast,
            ..b
        },
        Spec {
            id: "s04",
            desc: "BufReader на весь хендшейк",
            parse: Parse::BufReader,
            ..b
        },
        Spec {
            id: "s05",
            desc: "BytesMut + read_buf, машина состояний",
            parse: Parse::BytesMut,
            ..b
        },
        Spec {
            id: "s06",
            desc: "lazy header+payload одним writev",
            write: WriteMode::Vectored,
            ..b
        },
        Spec {
            id: "s07",
            desc: "lazy header+payload одним буфером",
            write: WriteMode::OneBuffer,
            ..b
        },
        Spec {
            id: "s08",
            desc: "prefix заголовка + lazy writev",
            encoding: Encoding::Prefix,
            write: WriteMode::Vectored,
            ..b
        },
        Spec {
            id: "s09",
            desc: "in-place заголовок + lazy writev",
            encoding: Encoding::InPlace,
            write: WriteMode::Vectored,
            ..b
        },
        Spec {
            id: "s10",
            desc: "eager header до reply",
            timing: HeaderTiming::EagerBeforeReply,
            ..b
        },
        Spec {
            id: "s11",
            desc: "eager header сразу после reply",
            timing: HeaderTiming::EagerAfterReply,
            ..b
        },
        Spec {
            id: "s12",
            desc: "без TCP_NODELAY",
            nodelay: Nodelay::Never,
            ..b
        },
        Spec {
            id: "s13",
            desc: "TCP_NODELAY в задаче соединения",
            nodelay: Nodelay::InTask,
            ..b
        },
        Spec {
            id: "s14",
            desc: "TCP_NODELAY на клиентском и туннельном сокетах",
            nodelay: Nodelay::Both,
            ..b
        },
        Spec {
            id: "s15",
            desc: "accept батчем (try_accept)",
            accept: AcceptMode::Batch,
            ..b
        },
        Spec {
            id: "s16",
            desc: "пул из 4 воркеров вместо spawn",
            accept: AcceptMode::Pool,
            ..b
        },
        Spec {
            id: "s17",
            desc: "permit внутри задачи вместо accept-loop",
            accept: AcceptMode::SpawnTryPermit,
            ..b
        },
        Spec {
            id: "s18",
            desc: "listener через libc с SO_REUSEADDR",
            accept: AcceptMode::ReuseAddr,
            ..b
        },
        Spec {
            id: "s19",
            desc: "timeout вокруг handshake",
            guard: Guard::Timeout,
            ..b
        },
        Spec {
            id: "s20",
            desc: "select! с веткой отмены",
            guard: Guard::Select,
            ..b
        },
        Spec {
            id: "s21",
            desc: "прокси-хост доменом, резолв на каждое соединение",
            dial: DialMode::Domain,
            ..b
        },
        Spec {
            id: "s22",
            desc: "прокси-хост доменом, кэш адреса",
            dial: DialMode::DomainCached,
            ..b
        },
        Spec {
            id: "s23",
            desc: "reply до connect + домен прокси",
            order: Order::ReplyBeforeConnect,
            dial: DialMode::Domain,
            ..b
        },
        Spec {
            id: "s24",
            desc: "reply до connect + eager header после connect",
            order: Order::ReplyBeforeConnect,
            timing: HeaderTiming::EagerAfterReply,
            ..b
        },
        Spec {
            id: "s25",
            desc: "reply до connect + lazy header",
            order: Order::ReplyBeforeConnect,
            ..b
        },
        Spec {
            id: "s26",
            desc: "reply до connect + разбор одним read",
            order: Order::ReplyBeforeConnect,
            parse: Parse::Single,
            ..b
        },
        Spec {
            id: "s27",
            desc: "домен с кэшем + eager header до reply",
            dial: DialMode::DomainCached,
            timing: HeaderTiming::EagerBeforeReply,
            ..b
        },
        Spec {
            id: "s28",
            desc: "vision addons: prefix + lazy writev",
            vision: true,
            encoding: Encoding::Prefix,
            write: WriteMode::Vectored,
            ..b
        },
        Spec {
            id: "s29",
            desc: "vision addons: per-call + два write",
            vision: true,
            ..b
        },
        Spec {
            id: "s30",
            desc: "vision addons: in-place + один буфер",
            vision: true,
            encoding: Encoding::InPlace,
            write: WriteMode::OneBuffer,
            ..b
        },
        Spec {
            id: "s31",
            desc: "single read + writev + prefix",
            parse: Parse::Single,
            encoding: Encoding::Prefix,
            write: WriteMode::Vectored,
            ..b
        },
        Spec {
            id: "s32",
            desc: "single read + writev + in-place",
            parse: Parse::Single,
            encoding: Encoding::InPlace,
            write: WriteMode::Vectored,
            ..b
        },
        Spec {
            id: "s33",
            desc: "fast read + writev + prefix + nodelay в задаче",
            parse: Parse::Fast,
            encoding: Encoding::Prefix,
            write: WriteMode::Vectored,
            nodelay: Nodelay::InTask,
            ..b
        },
        Spec {
            id: "s34",
            desc: "single read + writev + prefix + пул воркеров",
            parse: Parse::Single,
            encoding: Encoding::Prefix,
            write: WriteMode::Vectored,
            accept: AcceptMode::Pool,
            ..b
        },
        Spec {
            id: "s35",
            desc: "single read + writev + prefix + пул + nodelay в задаче",
            parse: Parse::Single,
            encoding: Encoding::Prefix,
            write: WriteMode::Vectored,
            accept: AcceptMode::Pool,
            nodelay: Nodelay::InTask,
            ..b
        },
        Spec {
            id: "s36",
            desc: "single read + один буфер + in-place",
            parse: Parse::Single,
            encoding: Encoding::InPlace,
            write: WriteMode::OneBuffer,
            ..b
        },
        Spec {
            id: "s37",
            desc: "single read + eager после reply + writev + prefix",
            parse: Parse::Single,
            encoding: Encoding::Prefix,
            write: WriteMode::Vectored,
            timing: HeaderTiming::EagerAfterReply,
            ..b
        },
        Spec {
            id: "s38",
            desc: "single read + eager до reply + writev + prefix",
            parse: Parse::Single,
            encoding: Encoding::Prefix,
            write: WriteMode::Vectored,
            timing: HeaderTiming::EagerBeforeReply,
            ..b
        },
        Spec {
            id: "s39",
            desc: "BytesMut разбор + writev + prefix",
            parse: Parse::BytesMut,
            encoding: Encoding::Prefix,
            write: WriteMode::Vectored,
            ..b
        },
        Spec {
            id: "s40",
            desc: "single read + writev + prefix + SO_REUSEADDR + select",
            parse: Parse::Single,
            encoding: Encoding::Prefix,
            write: WriteMode::Vectored,
            accept: AcceptMode::ReuseAddr,
            guard: Guard::Select,
            ..b
        },
    ]
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

struct Args {
    variants: Option<Vec<String>>,
    shuffle: Option<u64>,
    connections: usize,
    sessions: usize,
    prewarm_ms: u64,
    production: bool,
    throughput: bool,
    list: bool,
}

fn parse_args() -> Args {
    let mut args = Args {
        variants: None,
        shuffle: None,
        connections: 1000,
        sessions: 3,
        prewarm_ms: 3000,
        production: false,
        throughput: false,
        list: false,
    };
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut index = 0;
    while index < raw.len() {
        match raw[index].as_str() {
            "--variants" => {
                args.variants = Some(raw[index + 1].split(',').map(str::to_string).collect());
                index += 2;
            }
            "--connections" => {
                args.connections = raw[index + 1].parse().expect("connections");
                index += 2;
            }
            "--sessions" => {
                args.sessions = raw[index + 1].parse().expect("sessions");
                index += 2;
            }
            "--shuffle" => {
                args.shuffle = Some(raw[index + 1].parse().expect("shuffle"));
                index += 2;
            }
            "--prewarm-ms" => {
                args.prewarm_ms = raw[index + 1].parse().expect("prewarm-ms");
                index += 2;
            }
            "--production" => {
                args.production = true;
                index += 1;
            }
            "--throughput" => {
                args.throughput = true;
                index += 1;
            }
            "--list" => {
                args.list = true;
                index += 1;
            }
            other => panic!("unknown argument: {other}"),
        }
    }
    args
}

fn print_results(results: &[VariantResult]) {
    println!("| id | p50 µs | p95 µs | p99 µs | setup p50 | setup p99 | CPU µs | ok | описание |");
    println!("|---|---:|---:|---:|---:|---:|---:|---|---|");
    let mut sorted: Vec<&VariantResult> = results.iter().collect();
    sorted.sort_by(|a, b| a.p50.total_cmp(&b.p50));
    for result in sorted {
        println!(
            "| {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {} | {} |",
            result.id,
            result.p50,
            result.p95,
            result.p99,
            result.setup_p50,
            result.setup_p99,
            result.cpu_us,
            if result.ok { "ok" } else { "FAIL" },
            result.desc
        );
        for error in &result.errors {
            println!("  ! {}: {error}", result.id);
        }
    }
}

fn main() {
    let args = parse_args();
    if args.list {
        for spec in specs() {
            println!("{}\t{}", spec.id, spec.desc);
        }
        return;
    }
    let runtime = Runtime::new().expect("runtime");
    runtime.block_on(prewarm(Duration::from_millis(args.prewarm_ms)));
    if args.production {
        let result = runtime.block_on(run_production(args.connections, args.sessions));
        print_results(&[result]);
        return;
    }
    if args.throughput {
        let selected: Vec<Spec> = specs()
            .into_iter()
            .filter(|spec| match &args.variants {
                Some(ids) => ids.iter().any(|id| id == spec.id),
                None => true,
            })
            .collect();
        for spec in selected {
            match runtime.block_on(run_throughput(&spec, 100)) {
                Ok(mibs) => println!("| {} | {mibs:.1} MiB/s | {}", spec.id, spec.desc),
                Err(error) => println!("| {} | FAIL: {error} | {}", spec.id, spec.desc),
            }
        }
        return;
    }
    let mut selected: Vec<Spec> = specs()
        .into_iter()
        .filter(|spec| match &args.variants {
            Some(ids) => ids.iter().any(|id| id == spec.id),
            None => true,
        })
        .collect();
    if let Some(seed) = args.shuffle {
        // Fisher-Yates with a small LCG: reproducible order without a crate.
        let mut state = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        for index in (1..selected.len()).rev() {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let pick = ((state >> 33) as usize) % (index + 1);
            selected.swap(index, pick);
        }
    }
    let mut results = Vec::with_capacity(selected.len());
    for spec in selected {
        eprintln!("running {} ...", spec.id);
        results.push(runtime.block_on(run_variant(spec, args.connections, args.sessions)));
    }
    print_results(&results);
}
