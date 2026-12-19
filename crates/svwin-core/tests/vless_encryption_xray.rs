//! Interop test: `svwin_core`'s VLESS encryption client against a real
//! Xray-server (26.x) VLESS inbound with `mlkem768x25519plus` decryption.
//!
//! The test is self-contained: it asks `xray vlessenc` for an ML-KEM-768
//! key pair, starts an Xray server on loopback, a local HTTP echo server and a
//! loopback SOCKS5 relay for the server's outbound (this Xray build blackholes
//! private destinations reached through `freedom`), then speaks raw VLESS
//! through [`ClientInstance::handshake`].
//!
//! Covered for every `native`/`xorpub`/`random` mode:
//! - 1-RTT: two fresh full handshakes;
//! - 0-RTT: first dial full, second dial replays the server ticket — proven by
//!   the counting proxy, which sees the second client flight skip the
//!   ~1.1 KiB ML-KEM ciphertext.
//!
//! Skipped (returns green) when no Xray binary is available, so plain
//! `cargo test` stays hermetic. Override the path with `XRAY_BIN`.
//!
//! Run: `cargo test -p svwin-core --test vless_encryption_xray -- --nocapture`

use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use svwin_core::outbound::vless::encryption::{ClientInstance, EncryptionConfig};

const UUID: &str = "7f3b6a8e-3c1d-4a52-9b0f-2e7d5c4a1b60";
const MARKER: &[u8] = b"svwin-vless-enc-ok";
const MODES: [&str; 3] = ["native", "xorpub", "random"];

fn xray_bin() -> Option<String> {
    if let Ok(path) = std::env::var("XRAY_BIN") {
        return Some(path);
    }
    let default = "/opt/happ/bin/core/xray";
    std::path::Path::new(default)
        .exists()
        .then(|| default.into())
}

/// Kills a spawned Xray process on drop.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// One `xray vlessenc` run yields an X25519 pair and an ML-KEM-768 pair.
/// The last pair belongs to the PQ authentication we test.
fn generate_keys(xray: &str) -> (String, String) {
    let output = Command::new(xray)
        .arg("vlessenc")
        .output()
        .expect("run xray vlessenc");
    assert!(output.status.success(), "xray vlessenc failed");
    let text = String::from_utf8_lossy(&output.stdout);
    let field = |name: &str| -> String {
        let line = text
            .lines()
            .rfind(|line| line.contains(&format!("\"{name}\":")))
            .unwrap_or_else(|| panic!("no {name} line in xray vlessenc output"));
        let value = line.split('"').nth(3).expect("quoted value");
        value.to_string()
    };
    (field("decryption"), field("encryption"))
}

/// Replaces the `<native|xorpub|random>` and `<1rtt|0rtt|Ns>` fields.
fn with_mode(value: &str, mode: &str, rtt: Option<&str>) -> String {
    let mut parts: Vec<&str> = value.split('.').collect();
    parts[1] = mode;
    if let Some(rtt) = rtt {
        parts[2] = rtt;
    }
    parts.join(".")
}

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

async fn wait_port(port: u16) {
    for _ in 0..200 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("port {port} did not open");
}

/// Minimal HTTP server: answers every request with [`MARKER`] and closes.
async fn spawn_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let port = listener.local_addr().expect("echo addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let response = format!(
                    "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    MARKER.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.write_all(MARKER).await;
                let _ = socket.flush().await;
                let _ = socket.shutdown().await;
            });
        }
    });
    port
}

/// Loopback SOCKS5 CONNECT relay, used as the Xray server's outbound.
async fn spawn_relay() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("relay bind");
    let port = listener.local_addr().expect("relay addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if client.read_exact(&mut head).await.is_err() || head[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                client.write_all(b"\x05\x00").await.ok();
                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() || req[3] != 1 {
                    return;
                }
                let mut addr = [0u8; 4];
                if client.read_exact(&mut addr).await.is_err() {
                    return;
                }
                let mut port = [0u8; 2];
                if client.read_exact(&mut port).await.is_err() {
                    return;
                }
                let host = format!("{}.{}.{}.{}", addr[0], addr[1], addr[2], addr[3]);
                let port = u16::from_be_bytes(port);
                let Ok(mut upstream) = TcpStream::connect((host.as_str(), port)).await else {
                    client.write_all(b"\x05\x01\x00\x01\0\0\0\0\0\0").await.ok();
                    return;
                };
                client.write_all(b"\x05\x00\x00\x01\0\0\0\0\0\0").await.ok();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    port
}

/// TCP proxy that counts upstream (client → server) bytes per connection.
/// Returns its port; `counts[i]` is the client→server byte total of the i-th
/// accepted connection.
async fn spawn_counting_proxy(upstream_port: u16) -> (u16, Arc<Vec<AtomicUsize>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
    let port = listener.local_addr().expect("proxy addr").port();
    let counts: Arc<Vec<AtomicUsize>> = Arc::new((0..8).map(|_| AtomicUsize::new(0)).collect());
    let counter = Arc::clone(&counts);
    tokio::spawn(async move {
        let mut index = 0usize;
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let slot = index;
            index += 1;
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let Ok(mut upstream) = TcpStream::connect(("127.0.0.1", upstream_port)).await
                else {
                    return;
                };
                let (mut client_read, mut client_write) = client.split();
                let (mut upstream_read, mut upstream_write) = upstream.split();
                let up = {
                    let counter = Arc::clone(&counter);
                    async move {
                        let mut buf = vec![0u8; 16 * 1024];
                        loop {
                            match client_read.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    counter.get(slot).map(|c| c.fetch_add(n, Ordering::Relaxed));
                                    if upstream_write.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        let _ = upstream_write.shutdown().await;
                    }
                };
                let down = async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        match upstream_read.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if client_write.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = client_write.shutdown().await;
                };
                tokio::join!(up, down);
            });
        }
    });
    (port, counts)
}

fn vless_request(target_port: u16) -> Vec<u8> {
    let uuid = Uuid::parse_str(UUID).expect("uuid").into_bytes();
    let mut req = Vec::with_capacity(64 + 64);
    req.push(0); // version
    req.extend_from_slice(&uuid);
    req.push(0); // no addons
    req.push(1); // command: TCP
    req.extend_from_slice(&target_port.to_be_bytes());
    req.push(1); // address type: IPv4
    req.extend_from_slice(&[127, 0, 0, 1]);
    req.extend_from_slice(b"GET / HTTP/1.0\r\nHost: loopback\r\nConnection: close\r\n\r\n");
    req
}

/// Runs one VLESS request over a fresh connection and returns the body bytes.
async fn dial(client: &ClientInstance, server_port: u16, target_port: u16) -> Vec<u8> {
    let tcp = tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(("127.0.0.1", server_port)),
    )
    .await
    .expect("connect timeout")
    .expect("connect");
    tcp.set_nodelay(true).ok();
    let mut stream = client.handshake(tcp).await.expect("encryption handshake");
    stream
        .write_all(&vless_request(target_port))
        .await
        .expect("write request");
    stream.flush().await.expect("flush request");

    let mut body = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(remaining, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                body.extend_from_slice(&buf[..n]);
                if body.windows(MARKER.len()).any(|w| w == MARKER) {
                    break;
                }
            }
            Ok(Err(err)) => panic!("read failed: {err}"),
            Err(_) => break,
        }
    }
    body
}

fn start_xray(
    xray: &str,
    config: &serde_json::Value,
    name: &str,
) -> (KillOnDrop, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "svwin-vless-enc-{}-{name}-{}",
        std::process::id(),
        free_port()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("server.json");
    std::fs::write(&path, serde_json::to_vec_pretty(config).expect("json")).expect("write config");
    let log = std::fs::File::create(dir.join("server.log")).expect("log file");
    let child = Command::new(xray)
        .args(["run", "-c"])
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn xray");
    (KillOnDrop(child), dir)
}

fn server_config(decryption: &str, listen_port: u16, relay_port: u16) -> serde_json::Value {
    json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": listen_port,
            "protocol": "vless",
            "settings": {"decryption": decryption, "clients": [{"id": UUID}]},
            "streamSettings": {"network": "tcp", "security": "none"}
        }],
        "outbounds": [{
            "protocol": "socks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": relay_port}]}
        }]
    })
}

#[tokio::test]
async fn xray_mlkem_client_round_trips() {
    let Some(xray) = xray_bin() else {
        eprintln!("skipping: no Xray binary (set XRAY_BIN)");
        return;
    };
    let (server_decryption, client_encryption) = generate_keys(&xray);
    assert!(
        client_encryption.contains("mlkem768x25519plus"),
        "unexpected encryption: {client_encryption}"
    );

    let echo_port = spawn_echo().await;
    let relay_port = spawn_relay().await;

    for mode in MODES {
        let server_port = free_port();
        let decryption = with_mode(&server_decryption, mode, None);
        let (guard, dir) = start_xray(
            &xray,
            &server_config(&decryption, server_port, relay_port),
            mode,
        );
        wait_port(server_port).await;
        let (proxy_port, counts) = spawn_counting_proxy(server_port).await;

        for rtt in ["1rtt", "0rtt"] {
            let encryption = with_mode(&client_encryption, mode, Some(rtt));
            let client = ClientInstance::new(
                EncryptionConfig::parse(&encryption)
                    .expect("parse config")
                    .expect("encryption enabled"),
            )
            .expect("client instance");

            let first = dial(&client, proxy_port, echo_port).await;
            assert!(
                first.windows(MARKER.len()).any(|w| w == MARKER),
                "{mode}/{rtt}: first dial got no marker, body={:?}; server log: {}",
                String::from_utf8_lossy(&first[..first.len().min(400)]),
                std::fs::read_to_string(dir.join("server.log")).unwrap_or_default()
            );
            let second = dial(&client, proxy_port, echo_port).await;
            assert!(
                second.windows(MARKER.len()).any(|w| w == MARKER),
                "{mode}/{rtt}: second dial got no marker; server log: {}",
                std::fs::read_to_string(dir.join("server.log")).unwrap_or_default()
            );

            eprintln!("{mode}/{rtt}: both dials returned the marker");
        }

        // The counting proxy saw two connections per rtt case: 1rtt dials and
        // 0rtt dials. The 0rtt second dial must skip the ML-KEM ciphertext.
        let totals: Vec<usize> = counts.iter().map(|c| c.load(Ordering::Relaxed)).collect();
        eprintln!("{mode}: client->server bytes per dial: {totals:?}");
        let full = totals[0].min(totals[1]).min(totals[2]);
        let resumed = totals[3]; // 0rtt: second dial (ticket)
        assert!(
            full > resumed + 800,
            "{mode}: 0rtt second dial sent {resumed} bytes, no savings over the smallest full \
             handshake ({full}) — the ticket was not replayed"
        );

        drop(guard);
    }
}
