//! T217: меряет relay между двумя TCP-сокетами на loopback — `splice(2)`
//! против userspace-copy. Один проход: писатель -> relay -> sink, данные
//! проверяются побайтно (сумма по паттерну). CPU — `/proc/self/stat`
//! (utime+stime всего процесса, включая blocking-поток splice).
//!
//! Сценарии: full-speed и throttled (писатель режет скорость до
//! `BENCH_THROTTLE_MBIT`, по умолчанию 100 Мбит/с), пинг-понг латентность
//! (p50/p99/max). Переменные: `BENCH_BYTES` (по умолчанию 100 МиБ),
//! `BENCH_REPS`, `BENCH_THROTTLE_MBIT` (0 — без троттлинга), `BENCH_ROUNDS`.

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[cfg(target_os = "linux")]
fn cpu_seconds() -> f64 {
    // CLOCK_PROCESS_CPUTIME_ID суммирует user+system по всем потокам; у неё
    // наносекундное разрешение против 10мс у /proc/self/stat.
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "clock_gettime failed");
    ts.tv_sec as f64 + ts.tv_nsec as f64 / 1e9
}

#[cfg(not(target_os = "linux"))]
fn cpu_seconds() -> f64 {
    0.0
}

struct Sample {
    mode: &'static str,
    scenario: &'static str,
    bytes: usize,
    secs: f64,
    cpu_secs: f64,
    corrupt: bool,
}

impl Sample {
    fn mbit(&self) -> f64 {
        self.bytes as f64 * 8.0 / 1e6 / self.secs
    }

    fn cpu_per_mbit(&self) -> f64 {
        self.cpu_secs / (self.bytes as f64 * 8.0 / 1e6)
    }
}

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let client = TcpStream::connect(addr).await.expect("connect");
    let (accepted, _) = listener.accept().await.expect("accept");
    (client, accepted)
}

async fn run_once(mode: &'static str, bytes: usize, throttle_mbit: u32) -> Sample {
    let (mut client, relay_a) = pair().await;
    let (relay_b, mut sink) = pair().await;
    let policy = svwin_core::relay::StreamPolicy {
        connection_idle: Duration::from_secs(60),
        downlink_only: Duration::from_secs(10),
        uplink_only: Duration::from_secs(10),
    };
    let relay = tokio::spawn(async move {
        let mut a = relay_a;
        let mut b = relay_b;
        match mode {
            "splice" => svwin_core::relay::splice_relay(&a, &b, policy, None)
                .await
                .expect("splice relay"),
            _ => svwin_core::relay::copy_relay(&mut a, &mut b)
                .await
                .expect("copy relay"),
        }
    });
    // Паттерн с периодом 251 считается один раз вне замеряемого окна, sink
    // сверяет его memcmp по сегментам мотива — иначе генерация и побайтовая
    // проверка забивают CPU процесса и разница relay не видна.
    let sink_task = tokio::spawn(async move {
        let motif: Vec<u8> = (0..251u32).map(|i| i as u8).collect();
        let mut buf = vec![0u8; 256 * 1024];
        let mut total: usize = 0;
        let mut corrupt = false;
        loop {
            match sink.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let mut done = 0;
                    while done < n {
                        let motif_pos = (total + done) % motif.len();
                        let take = (motif.len() - motif_pos).min(n - done);
                        if buf[done..done + take] != motif[motif_pos..motif_pos + take] {
                            corrupt = true;
                        }
                        done += take;
                    }
                    total += n;
                }
                Err(error) => panic!("sink read: {error}"),
            }
        }
        (total, corrupt)
    });
    let chunk_len = 256 * 1024usize;
    let chunk_interval = if throttle_mbit > 0 {
        Duration::from_secs_f64(chunk_len as f64 * 8.0 / f64::from(throttle_mbit) / 1e6)
    } else {
        Duration::ZERO
    };
    // Буфер-паттерн, длина кратна периоду: повторная запись сохраняет поток.
    let pattern_len = 251 * 4096;
    let pattern: Vec<u8> = (0..pattern_len).map(|i| (i % 251) as u8).collect();
    let started = Instant::now();
    let cpu_at_start = cpu_seconds();
    let mut written = 0usize;
    let mut offset = 0usize;
    while written < bytes {
        // Пишем троттлинг-кусками: интервал ниже рассчитан на chunk_len.
        let take = chunk_len.min(pattern.len() - offset).min(bytes - written);
        client
            .write_all(&pattern[offset..offset + take])
            .await
            .expect("client write");
        offset += take;
        if offset == pattern.len() {
            offset = 0;
        }
        written += take;
        if !chunk_interval.is_zero() {
            tokio::time::sleep(chunk_interval).await;
        }
    }
    client.shutdown().await.expect("client half-close");
    let relay_counts = relay.await.expect("relay task");
    let (sink_total, sink_corrupt) = sink_task.await.expect("sink task");
    let secs = started.elapsed().as_secs_f64();
    let cpu = cpu_seconds() - cpu_at_start;
    let corrupt = sink_corrupt || sink_total != bytes || relay_counts.0 != bytes as u64;
    Sample {
        mode: if mode == "splice" { "splice" } else { "copy" },
        scenario: if throttle_mbit > 0 {
            "throttled"
        } else {
            "full"
        },
        bytes,
        secs,
        cpu_secs: cpu,
        corrupt,
    }
}

fn percentile(mut samples: Vec<f64>, pct: f64) -> f64 {
    samples.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
    if samples.is_empty() {
        return 0.0;
    }
    let idx = ((pct / 100.0) * (samples.len() - 1) as f64).round() as usize;
    samples[idx.min(samples.len() - 1)]
}

async fn pingpong(mode: &'static str, rounds: usize) -> (f64, f64, f64) {
    let (mut client, relay_a) = pair().await;
    let (relay_b, mut server) = pair().await;
    let echo = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            match server.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if server.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    let policy = svwin_core::relay::StreamPolicy {
        connection_idle: Duration::from_secs(60),
        downlink_only: Duration::from_secs(10),
        uplink_only: Duration::from_secs(10),
    };
    let relay = tokio::spawn(async move {
        let mut a = relay_a;
        let mut b = relay_b;
        match mode {
            "splice" => {
                let _ = svwin_core::relay::splice_relay(&a, &b, policy, None).await;
            }
            _ => {
                let _ = svwin_core::relay::copy_relay(&mut a, &mut b).await;
            }
        }
    });
    let payload = [7u8; 4096];
    let mut buf = [0u8; 4096];
    let mut lat = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let started = Instant::now();
        client.write_all(&payload).await.expect("write");
        client.read_exact(&mut buf).await.expect("read");
        assert_eq!(buf, payload);
        lat.push(started.elapsed().as_secs_f64() * 1e6);
    }
    drop(client);
    let _ = relay.await;
    echo.abort();
    (
        percentile(lat.clone(), 50.0),
        percentile(lat.clone(), 99.0),
        lat.into_iter().fold(0.0, f64::max),
    )
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    #[cfg(not(target_os = "linux"))]
    {
        println!("splice_bench: Linux-only");
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let bytes: usize = std::env::var("BENCH_BYTES")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(100 * 1024 * 1024);
        let reps: usize = std::env::var("BENCH_REPS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(2);
        let throttle: u32 = std::env::var("BENCH_THROTTLE_MBIT")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(100);
        let rounds: usize = std::env::var("BENCH_ROUNDS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(2000);

        println!("| scenario | mode | MiB | Mbit/s | CPU s | CPU us/Mbit | corrupt |");
        println!("|---|---|---|---|---|---|---|");
        let mut samples = Vec::new();
        for scenario_throttle in [0, throttle] {
            for _ in 0..reps {
                for mode in ["copy", "splice"] {
                    let sample = run_once(mode, bytes, scenario_throttle).await;
                    println!(
                        "| {} | {} | {} | {:.0} | {:.3} | {:.2} | {} |",
                        sample.scenario,
                        sample.mode,
                        sample.bytes / (1024 * 1024),
                        sample.mbit(),
                        sample.cpu_secs,
                        sample.cpu_per_mbit() * 1e6,
                        sample.corrupt,
                    );
                    assert!(!sample.corrupt, "data corruption in {}", sample.mode);
                    samples.push(sample);
                }
            }
        }
        for (scenario, mode) in [
            ("full", "copy"),
            ("full", "splice"),
            ("throttled", "copy"),
            ("throttled", "splice"),
        ] {
            let group: Vec<&Sample> = samples
                .iter()
                .filter(|s| s.scenario == scenario && s.mode == mode)
                .collect();
            if group.is_empty() {
                continue;
            }
            let mbit = percentile(group.iter().map(|s| s.mbit()).collect(), 50.0);
            let cpu = percentile(group.iter().map(|s| s.cpu_per_mbit() * 1e6).collect(), 50.0);
            println!("median {scenario}/{mode}: {mbit:.0} Mbit/s, cpu {cpu:.2} us/Mbit");
        }
        for mode in ["copy", "splice"] {
            let (p50, p99, max) = pingpong(mode, rounds).await;
            println!(
                "pingpong {mode}: p50={p50:.1}us p99={p99:.1}us max={max:.1}us (rounds={rounds})"
            );
        }
    }
}
