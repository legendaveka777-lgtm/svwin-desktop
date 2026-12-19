//! Live DNS parity checks against the Xray oracle.
//!
//! The Xray binary is driven through a `dns` inbound and answers from the same
//! local mock upstreams as [`DnsResolver`], so server selection, expected IP
//! filtering and `skipFallback` are compared on behavior, not on our reading of
//! the Xray source. Skipped when the oracle binary is not installed.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::json;
use svwin_transport::dns::{DnsConfig, DnsResolver, DomainPattern, Upstream};
use svwin_transport::protect::NoopProtector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use crate::outbound::xray_lab::{free_port, start_xray};

/// One mock DNS server on loopback: UDP (our resolver) and TCP with the
/// RFC 7766 length prefix (Xray's `tcp+local://` nameserver) on the same port.
struct MockDns {
    addr: SocketAddr,
    #[allow(dead_code)]
    queries: Arc<AtomicUsize>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for MockDns {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

type Answer = Arc<dyn Fn(&str) -> Ipv4Addr + Send + Sync>;

/// Spawns a DNS server that answers A queries with `answer(name)` and AAAA
/// queries with an empty NOERROR reply.
async fn mock_dns(answer: impl Fn(&str) -> Ipv4Addr + Send + Sync + 'static) -> MockDns {
    let answer: Answer = Arc::new(answer);
    // The resolver and the Xray nameserver must share a port, but a free UDP
    // port is not necessarily free for TCP: retry a few ephemeral ports.
    let (socket, addr, listener) = {
        let mut attempt = 0;
        loop {
            let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind mock dns");
            let addr = socket.local_addr().expect("mock dns addr");
            match TcpListener::bind(addr).await {
                Ok(listener) => break (socket, addr, listener),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse && attempt < 32 => {
                    attempt += 1;
                    drop(socket);
                }
                Err(error) => panic!("bind mock dns tcp: {error}"),
            }
        }
    };
    let queries = Arc::new(AtomicUsize::new(0));

    let counter = Arc::clone(&queries);
    let udp_answer = Arc::clone(&answer);
    let udp = tokio::spawn(async move {
        let mut buffer = [0u8; 1500];
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            counter.fetch_add(1, Ordering::Relaxed);
            let Some(reply) = dns_reply(&buffer[..len], &*udp_answer) else {
                continue;
            };
            let _ = socket.send_to(&reply, peer).await;
        }
    });

    let counter = Arc::clone(&queries);
    let tcp = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let counter = Arc::clone(&counter);
            let answer = Arc::clone(&answer);
            tokio::spawn(async move {
                loop {
                    let mut length = [0u8; 2];
                    if stream.read_exact(&mut length).await.is_err() {
                        return;
                    }
                    let mut message = vec![0u8; usize::from(u16::from_be_bytes(length))];
                    if stream.read_exact(&mut message).await.is_err() {
                        return;
                    }
                    counter.fetch_add(1, Ordering::Relaxed);
                    let Some(reply) = dns_reply(&message, &*answer) else {
                        continue;
                    };
                    let Ok(length) = u16::try_from(reply.len()) else {
                        return;
                    };
                    if stream.write_all(&length.to_be_bytes()).await.is_err()
                        || stream.write_all(&reply).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });

    MockDns {
        addr,
        queries,
        tasks: vec![udp, tcp],
    }
}

/// Position just past the question section and the query type.
fn question_end(message: &[u8]) -> Option<(usize, u16)> {
    let mut position = 12;
    loop {
        let length = *message.get(position)? as usize;
        position += 1;
        if length == 0 {
            break;
        }
        if length & 0xc0 != 0 {
            return None;
        }
        position = position.checked_add(length)?;
    }
    let query_type = u16::from_be_bytes([*message.get(position)?, *message.get(position + 1)?]);
    Some((position + 4, query_type))
}

/// Question name of a query, lowercase, without the trailing dot.
fn question_name(message: &[u8]) -> Option<String> {
    let mut position = 12;
    let mut labels = Vec::new();
    loop {
        let length = *message.get(position)? as usize;
        position += 1;
        if length == 0 {
            break;
        }
        if length & 0xc0 != 0 {
            return None;
        }
        let label = message.get(position..position + length)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        position += length;
    }
    Some(labels.join(".").to_ascii_lowercase())
}

/// Builds a reply for `query`: one A record for A questions, an empty NOERROR
/// answer otherwise.
fn dns_reply(query: &[u8], answer: &(impl Fn(&str) -> Ipv4Addr + ?Sized)) -> Option<Vec<u8>> {
    let (end, query_type) = question_end(query)?;
    let mut reply = Vec::with_capacity(end + 16);
    reply.extend_from_slice(query.get(..2)?);
    reply.extend_from_slice(&[0x81, 0x80]); // QR, RD, RA, NOERROR
    reply.extend_from_slice(&[0, 1]); // one question
    let name = question_name(query)?;
    let answer = (query_type == 1).then(|| answer(&name));
    reply.extend_from_slice(&u16::from(answer.is_some()).to_be_bytes());
    reply.extend_from_slice(&[0, 0, 0, 0]);
    reply.extend_from_slice(query.get(12..end)?);
    if let Some(address) = answer {
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        reply.extend_from_slice(&60u32.to_be_bytes());
        reply.extend_from_slice(&4u16.to_be_bytes());
        reply.extend_from_slice(&address.octets());
    }
    Some(reply)
}

/// Skips one (possibly compressed) name.
fn skip_name(message: &[u8], mut position: usize) -> Option<usize> {
    loop {
        let length = *message.get(position)? as usize;
        if length == 0 {
            return Some(position + 1);
        }
        if length & 0xc0 == 0xc0 {
            return Some(position + 2);
        }
        position = position.checked_add(1 + length)?;
    }
}

/// First A-record address of a reply.
fn first_a(message: &[u8]) -> Option<Ipv4Addr> {
    let questions = u16::from_be_bytes([*message.get(4)?, *message.get(5)?]);
    let answers = u16::from_be_bytes([*message.get(6)?, *message.get(7)?]);
    let mut position = 12;
    for _ in 0..questions {
        position = skip_name(message, position)? + 4;
    }
    for _ in 0..answers {
        position = skip_name(message, position)?;
        let record_type =
            u16::from_be_bytes([*message.get(position)?, *message.get(position + 1)?]);
        let length =
            u16::from_be_bytes([*message.get(position + 8)?, *message.get(position + 9)?]) as usize;
        position += 10;
        let data = message.get(position..position + length)?;
        if record_type == 1 && length == 4 {
            return Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
        }
        position += length;
    }
    None
}

/// Raw A query for `name`.
fn query(name: &str, id: u16) -> Vec<u8> {
    let mut message = vec![
        (id >> 8) as u8,
        id as u8,
        0x01,
        0x00, // RD
        0,
        1, // one question
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    for label in name.split('.') {
        message.push(label.len() as u8);
        message.extend_from_slice(label.as_bytes());
    }
    message.push(0);
    message.extend_from_slice(&[0, 1, 0, 1]); // A, IN
    message
}

/// Sends an A query over UDP and returns the first answer address.
async fn ask_udp(server: SocketAddr, name: &str) -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.ok()?;
    socket.connect(server).await.ok()?;
    socket.send(&query(name, 0x42)).await.ok()?;
    let mut buffer = [0u8; 1500];
    let len = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buffer))
        .await
        .ok()?
        .ok()?;
    first_a(&buffer[..len])
}

fn resolver(upstreams: Vec<Upstream>) -> DnsResolver {
    DnsResolver::new(
        DnsConfig {
            upstreams,
            // Cross-crate tests do not see svwin-transport's `cfg(test)`, so
            // the default persistent-cache path would be the developer's real
            // one: a parity test must never read or write it.
            persist_cache: false,
            ..DnsConfig::default()
        },
        Arc::new(NoopProtector),
    )
}

/// The parity helper must not use the default persistent-cache file.
///
/// Checked in a child process: the environment override
/// (`SVWIN_DNS_CACHE_FILE`) is set for that process only, never mutated
/// under the feet of the other tests of this binary.
#[test]
fn parity_resolver_never_persists_to_the_default_cache_file() {
    if std::env::var_os("SVWIN_DNS_PARITY_PERSIST_CHILD").is_some() {
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "svwin-dns-parity-persist-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("dns-cache.bin");
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .arg("dns_parity::parity_resolver_persist_child")
        .arg("--exact")
        .env("SVWIN_DNS_CACHE_FILE", &path)
        .env("SVWIN_DNS_PARITY_PERSIST_CHILD", "1")
        .output()
        .expect("run child test");
    let persisted = path.exists();
    let _ = std::fs::remove_dir_all(&dir);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "child test failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "the child test did not run:\n{stdout}"
    );
    assert!(
        !persisted,
        "the parity helper persisted into the default cache file"
    );
}

/// Child half of [`parity_resolver_never_persists_to_the_default_cache_file`]:
/// with the cache-file override pointing at a private temp file, one resolved
/// answer plus a flush must leave no file behind when persistence is off.
#[tokio::test]
async fn parity_resolver_persist_child() {
    if std::env::var_os("SVWIN_DNS_PARITY_PERSIST_CHILD").is_none() {
        return; // only meaningful under the parent test
    }
    let path = std::env::var_os("SVWIN_DNS_CACHE_FILE")
        .map(std::path::PathBuf::from)
        .expect("parent sets the cache-file override");
    let upstream = mock_dns(|_| Ipv4Addr::new(1, 2, 3, 4)).await;
    let resolver = resolver(vec![Upstream::plain(upstream.addr)]);
    resolver
        .resolve(&query("persist.example", 0x42))
        .await
        .expect("resolve");
    resolver.flush_persistent_cache().expect("flush");
    assert!(
        !path.exists(),
        "persisted to {path:?} although the helper disables persistence"
    );
}

async fn ask_resolver(resolver: &DnsResolver, name: &str) -> Option<Ipv4Addr> {
    let reply = resolver.resolve(&query(name, 0x42)).await.ok()?;
    first_a(&reply)
}

#[tokio::test]
async fn domain_selection_expected_ips_and_skip_fallback_match_xray() {
    // A is filtered by expectedIPs, B is domain-selective and never a
    // fallback, C is the last resort. `filtered.*` makes A answer outside the
    // expected range so it must be rejected.
    let a = mock_dns(|name| {
        if name.starts_with("filtered") {
            Ipv4Addr::new(1, 1, 1, 1)
        } else {
            Ipv4Addr::new(10, 9, 9, 9)
        }
    })
    .await;
    let b = mock_dns(|_| Ipv4Addr::new(2, 2, 2, 2)).await;
    let c = mock_dns(|_| Ipv4Addr::new(10, 1, 2, 3)).await;

    let port = free_port().await;
    let config = json!({
        "log": { "loglevel": "warning" },
        "dns": {
            "servers": [
                {
                    "address": format!("tcp+local://127.0.0.1:{}", a.addr.port()),
                    "expectedIPs": ["10.0.0.0/8"]
                },
                {
                    "address": format!("tcp+local://127.0.0.1:{}", b.addr.port()),
                    "domains": ["domain:special.example"],
                    "skipFallback": true
                },
                { "address": format!("tcp+local://127.0.0.1:{}", c.addr.port()) }
            ]
        },
        // A dokodemo-door inbound feeds the "dns" outbound: it hijacks A/AAAA
        // and resolves them through Xray's DNS client, which is exactly the
        // behavior under comparison.
        "inbounds": [{
            "port": port,
            "protocol": "dokodemo-door",
            "settings": { "address": "8.8.8.8", "port": 53, "network": "tcp,udp" }
        }],
        "outbounds": [{ "protocol": "dns", "tag": "dns-out", "settings": {} }]
    });
    let Some(_xray) = start_xray("dns-parity", port, config).await else {
        return;
    };
    let xray_addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("xray addr");

    let ours = resolver(vec![
        Upstream::plain(a.addr).with_expected_ips(vec!["10.0.0.0/8".parse().expect("network")]),
        Upstream::plain(b.addr)
            .with_domains(vec![
                DomainPattern::parse("special.example").expect("domain"),
            ])
            .with_skip_fallback(true),
        Upstream::plain(c.addr),
    ]);

    let cases = [
        // Domain-selective server first, even though A would answer.
        ("special.example", Ipv4Addr::new(2, 2, 2, 2)),
        // A's answer is inside expectedIPs.
        ("other.example", Ipv4Addr::new(10, 9, 9, 9)),
        // A is rejected, B skipped, C answers.
        ("filtered.example", Ipv4Addr::new(10, 1, 2, 3)),
    ];
    for (name, want) in cases {
        let xray_answer = ask_udp(xray_addr, name).await;
        let our_answer = ask_resolver(&ours, name).await;
        assert_eq!(xray_answer, Some(want), "Xray answer for {name}");
        assert_eq!(our_answer, Some(want), "our answer for {name}");
    }
}
