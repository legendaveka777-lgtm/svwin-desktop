//! Idle driver wakeups + echo latency for an established mKCP session (T226).
//!
//! Measures the client driver's `rounds()` counter delta over a quiet
//! window (one round == one driver-loop iteration == one tick expiry that
//! reached the loop), then sequential echo roundtrips on the same session
//! for p50/p99.
//!
//! Run: `cargo run --release -p svwin-bench --example mkcp_idle -- 10 1000`

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use svwin_core::transport::mkcp::{MkcpConfig, MkcpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::timeout;

fn percentile(mut samples: Vec<Duration>, pct: f64) -> Duration {
    samples.sort();
    let index = ((samples.len() as f64 * pct).ceil() as usize).saturating_sub(1);
    samples[index.min(samples.len() - 1)]
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let idle_secs: u64 = args.get(1).and_then(|v| v.parse().ok()).unwrap_or(10);
    let echo_n: usize = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(1000);

    let config = MkcpConfig {
        conv: 7,
        // Same 10 ms update interval as the mkcp unit tests; the
        // production default (100 ms) would dominate echo latency and
        // hide any tick-related regression.
        interval: Duration::from_millis(10),
        idle_timeout: Duration::from_secs(300),
        ..MkcpConfig::default()
    };
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind echo");
    let server_addr: SocketAddr = socket.local_addr().expect("echo addr");
    let server = MkcpStream::from_socket(socket, config.clone()).expect("start echo");
    tokio::spawn(async move {
        let (mut reader, mut writer) = tokio::io::split(server);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(len) => {
                    if writer.write_all(&buf[..len]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut client = MkcpStream::connect_addr(server_addr, config)
        .await
        .expect("connect");
    let mut buf = [0u8; 5];
    client.write_all(b"hello").await.expect("write");
    timeout(Duration::from_secs(5), client.read_exact(&mut buf))
        .await
        .expect("echo timed out")
        .expect("read");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let before = client.rounds();
    let wall = Instant::now();
    tokio::time::sleep(Duration::from_secs(idle_secs)).await;
    let elapsed = wall.elapsed();
    let rounds = client.rounds() - before;
    println!(
        "mkcp idle: rounds={} over {:.3}s ({:.3}/s)",
        rounds,
        elapsed.as_secs_f64(),
        rounds as f64 / elapsed.as_secs_f64()
    );

    let mut samples = Vec::with_capacity(echo_n);
    for _ in 0..echo_n {
        let started = Instant::now();
        client.write_all(b"hello").await.expect("write");
        timeout(Duration::from_secs(5), client.read_exact(&mut buf))
            .await
            .expect("echo timed out")
            .expect("read");
        samples.push(started.elapsed());
    }
    println!(
        "mkcp echo n={} p50={:?} p99={:?} max={:?}",
        echo_n,
        percentile(samples.clone(), 0.50),
        percentile(samples.clone(), 0.99),
        samples.iter().max().copied().unwrap_or_default()
    );
}
