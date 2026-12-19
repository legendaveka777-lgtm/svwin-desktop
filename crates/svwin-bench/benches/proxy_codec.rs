//! Микробенчмарки записи чанков через кодек VMess и Shadowsocks.
//!
//! Инстанс кодека создаётся публичным API outbound-а: коннект к loopback-серверу,
//! который только вычитывает байты. Замеряет полный путь `poll_write`:
//! шифрование AEAD, кадрирование записи и запись в сокет. Connect вынесен в
//! setup `iter_batched` и не входит в замер.

use std::hint::black_box;
use std::sync::Arc;

use base64::Engine as _;
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use svwin_core::outbound::shadowsocks::{ShadowsocksOutbound, Ss2022Method};
use svwin_core::outbound::vmess::VmessOutbound;
use svwin_core::outbound::{BoxedStream, NoopProtector, SharedProtector, Target};
use svwin_proto::config::{Endpoint, SecretString, SsMethod, VmessCipher};
use svwin_proto::vless::VlessAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use uuid::Uuid;

const CHUNK: usize = 8 * 1024;

fn protector() -> SharedProtector {
    Arc::new(NoopProtector)
}

fn endpoint(port: u16) -> Endpoint {
    Endpoint {
        host: "127.0.0.1".to_string(),
        port,
    }
}

fn target() -> Target {
    Target {
        address: VlessAddress::Ipv4("127.0.0.1".parse().expect("valid IPv4")),
        port: 443,
    }
}

/// Loopback server that accepts connections and drains everything.
async fn sink() -> Endpoint {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 64 * 1024];
                while matches!(socket.read(&mut buf).await, Ok(read) if read > 0) {}
            });
        }
    });
    endpoint(address.port())
}

fn bench_vmess_write(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let server = runtime.block_on(sink());
    let outbound = VmessOutbound::new_with_endpoint(
        server.clone(),
        Uuid::nil(),
        VmessCipher::Aes128Gcm,
        None,
        protector(),
    )
    .expect("vmess outbound");
    let payload = vec![0xABu8; CHUNK];
    c.bench_function("vmess_write_chunk_8k", |b| {
        b.iter_batched(
            || {
                runtime
                    .block_on(outbound.connect_to(&server, target()))
                    .expect("connect")
            },
            |mut stream: BoxedStream| {
                runtime
                    .block_on(stream.write_all(black_box(&payload)))
                    .expect("write");
            },
            BatchSize::PerIteration,
        )
    });
}

fn bench_shadowsocks_write(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let server = runtime.block_on(sink());
    let outbound = ShadowsocksOutbound::new(
        server.clone(),
        SsMethod::Aes128Gcm,
        SecretString::new("benchmark-password"),
        protector(),
    )
    .expect("shadowsocks outbound");
    let payload = vec![0xCDu8; CHUNK];
    c.bench_function("shadowsocks_write_chunk_8k", |b| {
        b.iter_batched(
            || {
                runtime
                    .block_on(outbound.connect_to(&server, target()))
                    .expect("connect")
            },
            |mut stream: BoxedStream| {
                runtime
                    .block_on(stream.write_all(black_box(&payload)))
                    .expect("write");
            },
            BatchSize::PerIteration,
        )
    });
}

/// Joins raw PSKs into the `iPSK1:...:uPSK` password form.
fn psk_chain(keys: &[&[u8]]) -> SecretString {
    let encoded: Vec<String> = keys
        .iter()
        .map(|key| base64::engine::general_purpose::STANDARD.encode(key))
        .collect();
    SecretString::new(encoded.join(":"))
}

/// Cost of one AEAD-2022 connection setup with and without EIH layers: the
/// difference is the per-connection EIH overhead.
fn bench_shadowsocks_2022_connect(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let server = runtime.block_on(sink());
    let single = ShadowsocksOutbound::new_2022(
        server.clone(),
        Ss2022Method::Aes128Gcm,
        psk_chain(&[&[0x11; 16]]),
        protector(),
    )
    .expect("ss2022 outbound");
    let eih = ShadowsocksOutbound::new_2022(
        server.clone(),
        Ss2022Method::Aes128Gcm,
        psk_chain(&[&[0x11; 16], &[0x22; 16], &[0x33; 16]]),
        protector(),
    )
    .expect("ss2022 EIH outbound");

    let mut group = c.benchmark_group("ss2022_connect");
    group.bench_function("single_psk", |b| {
        b.iter(|| {
            runtime
                .block_on(single.connect_to(&server, target()))
                .expect("connect")
        })
    });
    group.bench_function("eih_3_psk", |b| {
        b.iter(|| {
            runtime
                .block_on(eih.connect_to(&server, target()))
                .expect("connect")
        })
    });
    group.finish();
}

/// Write path with and without EIH layers: EIH is per connection, the data
/// path must keep the single-PSK cost.
fn bench_shadowsocks_2022_eih_write(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let server = runtime.block_on(sink());
    let single = ShadowsocksOutbound::new_2022(
        server.clone(),
        Ss2022Method::Aes128Gcm,
        psk_chain(&[&[0x11; 16]]),
        protector(),
    )
    .expect("ss2022 outbound");
    let eih = ShadowsocksOutbound::new_2022(
        server.clone(),
        Ss2022Method::Aes128Gcm,
        psk_chain(&[&[0x11; 16], &[0x22; 16], &[0x33; 16]]),
        protector(),
    )
    .expect("ss2022 EIH outbound");
    let payload = vec![0xCDu8; CHUNK];

    let mut group = c.benchmark_group("ss2022_write_chunk_8k");
    for (name, outbound) in [("single_psk", &single), ("eih_3_psk", &eih)] {
        group.bench_function(name, |b| {
            b.iter_batched(
                || {
                    runtime
                        .block_on(outbound.connect_to(&server, target()))
                        .expect("connect")
                },
                |mut stream: BoxedStream| {
                    runtime
                        .block_on(stream.write_all(black_box(&payload)))
                        .expect("write");
                },
                BatchSize::PerIteration,
            )
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_vmess_write,
    bench_shadowsocks_write,
    bench_shadowsocks_2022_connect,
    bench_shadowsocks_2022_eih_write
);
criterion_main!(benches);
