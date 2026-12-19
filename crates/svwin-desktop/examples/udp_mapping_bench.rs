//! UDP ASSOCIATE mapping bench (T344): endpoint-dependent vs
//! endpoint-independent mapping through the real SOCKS5 relay.
//!
//! The outbound is a mock whose UDP session wraps one real unconnected UDP
//! socket - exactly what a full-cone NAT gives: one external port for every
//! destination of the association. Two local echo backends record the source
//! port they see, so the mapping behaviour is observed from outside, and the
//! game/DNS patterns measure the relay's added latency and loss.
//!
//! ```text
//! cargo run --release --example udp_mapping_bench
//! ```

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use svwin_core::outbound::{OpenUdpFuture, Outbound, OutboundError, Target, UdpSession};
use svwin_core::router::{OutboundSet, Router};
use svwin_core::routing::RoutingTable;
use svwin_desktop::socks5::{self, Socks5Options, UdpMappingMode};
use svwin_proto::vless::VlessAddress;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;

/// Outbound whose UDP sessions are one real unconnected socket: the
/// external mapping of a full-cone NAT.
struct ConeOutbound {
    opens: Arc<AtomicUsize>,
}

struct ConeSession {
    socket: UdpSocket,
    target: Target,
    buffer: Vec<u8>,
}

fn socket_addr(target: &Target) -> Result<SocketAddr, OutboundError> {
    match &target.address {
        VlessAddress::Ipv4(ip) => Ok(SocketAddr::new(IpAddr::V4(*ip), target.port)),
        VlessAddress::Ipv6(ip) => Ok(SocketAddr::new(IpAddr::V6(*ip), target.port)),
        VlessAddress::Domain(_) => Err(OutboundError::Unsupported(
            "bench uses IP destinations".to_string(),
        )),
    }
}

impl UdpSession for ConeSession {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let destination = socket_addr(&self.target)?;
            self.socket.send_to(payload, destination).await?;
            Ok(())
        })
    }

    fn recv(&mut self) -> Pin<Box<dyn Future<Output = Result<Bytes, OutboundError>> + Send + '_>> {
        Box::pin(async move {
            let (read, _) = self.socket.recv_from(&mut self.buffer).await?;
            Ok(Bytes::copy_from_slice(&self.buffer[..read]))
        })
    }

    fn multi_destination(&self) -> bool {
        true
    }

    fn send_to<'a>(
        &'a mut self,
        target: &'a Target,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let destination = socket_addr(target)?;
            self.socket.send_to(payload, destination).await?;
            Ok(())
        })
    }

    fn recv_from(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<(Target, Bytes), OutboundError>> + Send + '_>> {
        Box::pin(async move {
            let (read, from) = self.socket.recv_from(&mut self.buffer).await?;
            let address = match from.ip() {
                IpAddr::V4(ip) => VlessAddress::Ipv4(ip),
                IpAddr::V6(ip) => VlessAddress::Ipv6(ip),
            };
            Ok((
                Target {
                    address,
                    port: from.port(),
                },
                Bytes::copy_from_slice(&self.buffer[..read]),
            ))
        })
    }
}

impl Outbound for ConeOutbound {
    fn connect<'a>(
        &'a self,
        _target: Target,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<svwin_core::outbound::BoxedStream, OutboundError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async { Err(OutboundError::Unsupported("tcp".to_string())) })
    }

    fn open_udp<'a>(&'a self, target: Target) -> OpenUdpFuture<'a> {
        Box::pin(async move {
            self.opens.fetch_add(1, Ordering::Relaxed);
            let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
            Ok(Box::new(ConeSession {
                socket,
                target,
                buffer: vec![0u8; 65_535],
            }) as Box<dyn UdpSession>)
        })
    }

    fn udp_endpoint_independent(&self) -> bool {
        true
    }
}

/// Echo backend that records the source port of every datagram it sees.
async fn spawn_echo(seen: Arc<Mutex<Vec<u16>>>) -> SocketAddr {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("echo");
    let addr = socket.local_addr().expect("addr");
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((read, from)) = socket.recv_from(&mut buffer).await {
            seen.lock().unwrap().push(from.port());
            let _ = socket.send_to(&buffer[..read], from).await;
        }
    });
    addr
}

/// One UDP ASSOCIATE: returns the relay address and the client socket.
async fn associate(proxy: SocketAddr) -> (TcpStream, UdpSocket, SocketAddr) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut control = TcpStream::connect(proxy).await.expect("control");
    control.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0u8; 2];
    control.read_exact(&mut method).await.expect("method");
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .expect("associate");
    let mut reply = [0u8; 10];
    control.read_exact(&mut reply).await.expect("reply");
    assert_eq!(reply[1], 0, "UDP ASSOCIATE must succeed");
    let relay = SocketAddr::from((
        [reply[4], reply[5], reply[6], reply[7]],
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("client");
    (control, client, relay)
}

fn local_target(port: u16) -> Target {
    Target {
        address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
        port,
    }
}

/// Sends one datagram and waits for its reply; `None` on timeout.
async fn round_trip(
    client: &UdpSocket,
    relay: SocketAddr,
    target: &Target,
    payload: &[u8],
) -> Option<Duration> {
    let started = std::time::Instant::now();
    let mut datagram = socks5::encode_udp_header(target);
    datagram.extend_from_slice(payload);
    client.send_to(&datagram, relay).await.ok()?;
    let mut buffer = [0u8; 2048];
    let received = tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut buffer))
        .await
        .ok()?
        .ok()?;
    let _ = socks5::parse_udp_datagram(&buffer[..received.0]).ok()?;
    Some(started.elapsed())
}

fn percentile(sorted: &[Duration], fraction: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let index = ((sorted.len() - 1) as f64 * fraction).round() as usize;
    sorted[index].as_secs_f64() * 1000.0
}

struct Pattern {
    name: &'static str,
    sent: usize,
    lost: usize,
    p50: f64,
    p95: f64,
    p99: f64,
}

async fn game_pattern(client: &UdpSocket, relay: SocketAddr, targets: &[Target]) -> Pattern {
    let mut latencies = Vec::new();
    let mut lost = 0;
    let total = 300;
    for index in 0..total {
        let target = &targets[index % targets.len()];
        let mut payload = [0u8; 200];
        payload[..4].copy_from_slice(&(index as u32).to_be_bytes());
        match round_trip(client, relay, target, &payload).await {
            Some(latency) => latencies.push(latency),
            None => lost += 1,
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    latencies.sort_unstable();
    Pattern {
        name: "game 200 B / 5 ms",
        sent: total,
        lost,
        p50: percentile(&latencies, 0.50),
        p95: percentile(&latencies, 0.95),
        p99: percentile(&latencies, 0.99),
    }
}

async fn dns_pattern(client: &UdpSocket, relay: SocketAddr, targets: &[Target]) -> Pattern {
    // DNS and QUIC in one association: 16-byte queries back to back, then
    // MTU-sized ones.
    let mut latencies = Vec::new();
    let mut lost = 0;
    let mut total = 0;
    for (size, count) in [(16usize, 150usize), (1200, 50)] {
        for index in 0..count {
            total += 1;
            let target = &targets[index % targets.len()];
            let payload = vec![0xABu8; size];
            match round_trip(client, relay, target, &payload).await {
                Some(latency) => latencies.push(latency),
                None => lost += 1,
            }
        }
    }
    latencies.sort_unstable();
    Pattern {
        name: "dns/quic 16+1200 B",
        sent: total,
        lost,
        p50: percentile(&latencies, 0.50),
        p95: percentile(&latencies, 0.95),
        p99: percentile(&latencies, 0.99),
    }
}

async fn run(mode: UdpMappingMode) -> (HashSet<u16>, usize, Pattern, Pattern) {
    let first_seen = Arc::new(Mutex::new(Vec::new()));
    let second_seen = Arc::new(Mutex::new(Vec::new()));
    let first = spawn_echo(Arc::clone(&first_seen)).await;
    let second = spawn_echo(Arc::clone(&second_seen)).await;

    let outbound = Arc::new(ConeOutbound {
        opens: Arc::new(AtomicUsize::new(0)),
    });
    let mut set = OutboundSet::default();
    set.insert("cone", outbound.clone() as Arc<dyn Outbound>)
        .expect("insert");
    let router = Arc::new(Router::from_parts(
        set,
        RoutingTable::new(Vec::new(), "cone", None),
    ));

    let options = Socks5Options {
        listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        udp_mapping: mode,
        ..Socks5Options::default()
    };
    let listener = socks5::bind(&options).await.expect("bind");
    let proxy = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = tokio::spawn(async move {
        let _ = socks5::serve(listener, router, options, shutdown_rx).await;
    });

    let (_control, client, relay) = associate(proxy).await;
    let first_target = local_target(first.port());
    let second_target = local_target(second.port());
    // Three datagrams to each backend: EDM gives one upstream socket per
    // destination, EIM one for the whole association.
    for _ in 0..3 {
        let _ = round_trip(&client, relay, &first_target, b"map").await;
        let _ = round_trip(&client, relay, &second_target, b"map").await;
    }
    let observed: HashSet<u16> = first_seen
        .lock()
        .unwrap()
        .iter()
        .chain(second_seen.lock().unwrap().iter())
        .copied()
        .collect();
    let opens = outbound.opens.load(Ordering::Relaxed);

    let targets = [first_target, second_target];
    let game = game_pattern(&client, relay, &targets).await;
    let dns = dns_pattern(&client, relay, &targets).await;

    shutdown_tx.send(true).expect("shutdown");
    let _ = server.await;
    (observed, opens, game, dns)
}

#[tokio::main]
async fn main() {
    for (label, mode) in [
        ("endpoint-dependent", UdpMappingMode::EndpointDependent),
        (
            "endpoint-independent (address-restricted)",
            UdpMappingMode::AddressRestricted,
        ),
    ] {
        let (ports, opens, game, dns) = run(mode).await;
        println!("## {label}\n");
        println!("| metric | value |");
        println!("|---|---:|");
        println!("| upstream sessions | {opens} |");
        println!(
            "| external ports seen by 2 destinations | {} ({ports:?}) |",
            ports.len()
        );
        for pattern in [&game, &dns] {
            println!(
                "| {} loss | {:.1} % |",
                pattern.name,
                100.0 * pattern.lost as f64 / pattern.sent.max(1) as f64
            );
            println!(
                "| {} RTT p50/p95/p99 | {:.3} / {:.3} / {:.3} ms |",
                pattern.name, pattern.p50, pattern.p95, pattern.p99
            );
        }
        println!();
    }
}
