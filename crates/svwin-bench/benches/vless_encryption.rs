//! VLESS Encryption (`mlkem768x25519plus`) benchmarks against the production
//! module in `svwin-core` (T151).
//!
//! The handshake numbers are client **CPU** time (thread CPU clock): the
//! reference server runs on a runtime worker, so wall time would include the
//! peer. Benchmarks:
//!
//! - primitives the handshake is built from (`ml-kem`, `x25519-dalek`,
//!   BLAKE3, `aes-gcm`/`chacha20poly1305` as the record ciphers this build of
//!   the module uses), so a regression can be attributed;
//! - 1-RTT and 0-RTT client/server handshake CPU via the real
//!   `ClientInstance`/`ServerInstance` over an in-memory duplex;
//! - record-layer write/read throughput through the real `EncryptedStream`
//!   at 8 KiB (the record size), 64 KiB and 1 MiB, against a raw copy;
//! - 1000 dials on a 4-worker runtime.
//!
//! Padding is pinned to a 35-byte block without gaps (see
//! `svwin_bench::vless_encryption`); the default schedule sleeps 0–111 ms per
//! fragment and would swamp the handshake measurement.
//!
//! ```bash
//! CARGO_BUILD_JOBS=2 cargo bench --bench vless_encryption -- handshake
//! CARGO_BUILD_JOBS=2 cargo bench --bench vless_encryption -- record
//! CARGO_BUILD_JOBS=2 cargo bench --bench vless_encryption -- workers
//! ```

use std::hint::black_box;
use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _};
use aws_lc_rs::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, UnboundKey};
use chacha20poly1305::ChaCha20Poly1305;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::{EncapsulationKey, MlKem768};
use svwin_bench::vless_encryption::{CpuClock, DUPLEX_CAPACITY, Loopback};
use svwin_core::outbound::vless::encryption::Rtt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::{Builder, Runtime};

const KIB8: usize = 8 * 1024;
const KIB64: usize = 64 * 1024;
const MIB1: usize = 1024 * 1024;

/// Runtime the handshake benches drive; the server half needs a worker while
/// the client future is polled by `block_on` on the criterion thread.
fn runtime(workers: usize) -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .expect("runtime")
}

/// Client-side 1-RTT/0-RTT handshake CPU for one dial.
fn client_cpu_once(rt: &Runtime, lb: &Loopback) -> Duration {
    let (client_io, server_io) = tokio::io::duplex(DUPLEX_CAPACITY);
    let server = Arc::clone(&lb.server);
    let server_task = rt.spawn(async move { server.handshake(server_io).await });
    let clock = CpuClock::start();
    let client = rt
        .block_on(lb.client_handshake(client_io))
        .expect("client handshake");
    let cpu = clock.elapsed();
    let server = rt
        .block_on(server_task)
        .expect("server task")
        .expect("server handshake");
    drop((client, server));
    cpu
}

/// Server-side handshake CPU for one dial; the client runs on a worker.
fn server_cpu_once(rt: &Runtime, lb: &Loopback) -> Duration {
    let (client_io, server_io) = tokio::io::duplex(DUPLEX_CAPACITY);
    let server = lb.server.clone();
    let dial = lb.clone();
    let client_task = rt.spawn(async move { dial.client_handshake(client_io).await });
    let clock = CpuClock::start();
    let server_stream = rt
        .block_on(server.handshake(server_io))
        .expect("server handshake");
    let cpu = clock.elapsed();
    let client = rt.block_on(client_task).expect("client task");
    drop((client.ok(), server_stream));
    cpu
}

/// Criterion's `iter_custom`: return the summed CPU time of `iters` dials.
fn cpu_total(iters: u64, mut once: impl FnMut() -> Duration) -> Duration {
    let mut total = Duration::ZERO;
    for _ in 0..iters {
        total += once();
    }
    total
}

fn bench_primitives(c: &mut Criterion) {
    let (dk, ek) = MlKem768::generate_keypair();
    let ek_bytes = ek.to_bytes();
    let (ciphertext, _) = ek.encapsulate();

    let mut group = c.benchmark_group("vless_enc_primitive");
    group.bench_function("mlkem768_encapsulate", |b| {
        b.iter(|| black_box(ek.encapsulate()))
    });
    group.bench_function("mlkem768_decapsulate", |b| {
        b.iter(|| black_box(dk.decapsulate(black_box(&ciphertext))))
    });
    group.bench_function("mlkem768_import_ek", |b| {
        b.iter(|| {
            black_box(EncapsulationKey::<MlKem768>::new_from_slice(black_box(&ek_bytes)).unwrap())
        })
    });
    let x_secret = x25519_dalek::StaticSecret::random();
    let x_public = x25519_dalek::PublicKey::from(&x_secret);
    group.bench_function("x25519_keygen", |b| {
        b.iter(|| {
            let secret = x25519_dalek::StaticSecret::random();
            black_box(x25519_dalek::PublicKey::from(&secret))
        })
    });
    group.bench_function("x25519_dh", |b| {
        b.iter(|| black_box(x_secret.diffie_hellman(black_box(&x_public))))
    });
    group.bench_function("blake3_derive_64b", |b| {
        b.iter(|| black_box(blake3::derive_key("VLESS", black_box(&[0x11u8; 64]))))
    });
    group.finish();

    // Record ciphers this build of the module selects between. 8 KiB is one
    // record; the throughput is what the record layer can reach at best.
    let key = [0x42u8; 32];
    let aes = Aes256Gcm::new_from_slice(&key).expect("32-byte key");
    let chacha = ChaCha20Poly1305::new_from_slice(&key).expect("32-byte key");
    let record = vec![0x5au8; KIB8];
    let nonce = [0u8; 12];
    let mut group = c.benchmark_group("vless_enc_cipher_8kib");
    group.throughput(Throughput::Bytes(KIB8 as u64));
    group.bench_function("aes256gcm_crate", |b| {
        b.iter(|| {
            black_box(
                aes.encrypt(
                    &nonce.into(),
                    Payload {
                        msg: black_box(&record),
                        aad: &[],
                    },
                )
                .unwrap(),
            )
        })
    });
    group.bench_function("chacha20poly1305_crate", |b| {
        b.iter(|| {
            black_box(
                chacha
                    .encrypt(
                        &nonce.into(),
                        Payload {
                            msg: black_box(&record),
                            aad: &[],
                        },
                    )
                    .unwrap(),
            )
        })
    });
    // What the module uses after T151; the reference number is 11.4 GB/s for
    // AES-256-GCM and 3.3 GB/s for ChaCha20-Poly1305 at 8 KiB.
    let aes_lc = {
        let key = UnboundKey::new(&AES_256_GCM, &key).expect("32-byte key");
        LessSafeKey::new(key)
    };
    let chacha_lc = {
        let key = UnboundKey::new(&CHACHA20_POLY1305, &key).expect("32-byte key");
        LessSafeKey::new(key)
    };
    let mut sealed = vec![0x5au8; KIB8];
    group.bench_function("aes256gcm_aws_lc", |b| {
        b.iter(|| {
            black_box(
                aes_lc
                    .seal_in_place_separate_tag(
                        aws_lc_rs::aead::Nonce::assume_unique_for_key(nonce),
                        Aad::empty(),
                        black_box(&mut sealed),
                    )
                    .unwrap(),
            )
        })
    });
    group.bench_function("chacha20poly1305_aws_lc", |b| {
        b.iter(|| {
            black_box(
                chacha_lc
                    .seal_in_place_separate_tag(
                        aws_lc_rs::aead::Nonce::assume_unique_for_key(nonce),
                        Aad::empty(),
                        black_box(&mut sealed),
                    )
                    .unwrap(),
            )
        })
    });
    group.finish();
}

fn bench_handshake(c: &mut Criterion) {
    let rt = runtime(2);
    let one = Loopback::new(Rtt::One);
    let zero = Loopback::new(Rtt::Zero);
    // The first dial caches the ticket, the second replays it. Prove the
    // server really replays it: a stale ticket silently falls back to 1-RTT.
    rt.block_on(zero.connect());
    rt.block_on(zero.connect());
    let replays = zero.zero_rtt_count();
    assert!(replays > 0, "0-RTT ticket was not accepted by the server");

    let mut group = c.benchmark_group("vless_enc_handshake_cpu");
    group.sample_size(50);
    group.bench_function("1rtt_client", |b| {
        b.iter_custom(|iters| cpu_total(iters, || client_cpu_once(&rt, &one)))
    });
    group.bench_function("1rtt_server", |b| {
        b.iter_custom(|iters| cpu_total(iters, || server_cpu_once(&rt, &one)))
    });
    // A 0-RTT ticket is single-use: timing `client_cpu_once` directly
    // alternates a replay with a full exchange (the next dial has no ticket),
    // so the old number was a mix of both. Prime a fresh ticket with an
    // untimed full dial before every measured replay.
    group.bench_function("0rtt_client", |b| {
        b.iter_custom(|iters| {
            cpu_total(iters, || {
                rt.block_on(zero.connect_full());
                client_cpu_once(&rt, &zero)
            })
        })
    });
    group.bench_function("0rtt_server", |b| {
        b.iter_custom(|iters| {
            cpu_total(iters, || {
                rt.block_on(zero.connect_full());
                server_cpu_once(&rt, &zero)
            })
        })
    });
    group.finish();
}

fn bench_records(c: &mut Criterion) {
    let rt = runtime(2);
    let lb = Loopback::new(Rtt::One);
    let (mut client_write, server_stream) = rt.block_on(lb.connect());
    // Drain the ciphertext without decrypting it: the number is the write
    // half of the record layer, not the peer's read cost.
    let mut raw = server_stream.into_inner();
    rt.spawn(async move {
        let _ = tokio::io::copy(&mut raw, &mut tokio::io::sink()).await;
    });

    let payload = vec![0xa5u8; MIB1];
    let mut group = c.benchmark_group("vless_enc_record_write");

    group.throughput(Throughput::Bytes(MIB1 as u64));
    group.bench_function("raw_copy_1mib", |b| {
        let mut out = Vec::with_capacity(MIB1 + 64);
        b.iter(|| {
            out.clear();
            out.extend_from_slice(black_box(&payload));
            black_box(out.len())
        })
    });
    for (name, size) in [("8kib", KIB8), ("64kib", KIB64), ("1mib", MIB1)] {
        let input = &payload[..size];
        group.throughput(Throughput::Bytes(size as u64));
        let stream = &mut client_write;
        group.bench_function(format!("encrypted_{name}"), |b| {
            b.iter(|| {
                rt.block_on(stream.write_all(black_box(input)))
                    .expect("write")
            })
        });
    }
    group.finish();

    // Same record layer with the cipher pinned: how much of the T151 win
    // reaches the stream, framing overhead included.
    for (name, use_aes) in [("aes256gcm", true), ("chacha20poly1305", false)] {
        let lb = Loopback::new_with_cipher(Rtt::One, use_aes);
        let (mut stream, server_stream) = rt.block_on(lb.connect());
        let mut raw = server_stream.into_inner();
        rt.spawn(async move {
            let _ = tokio::io::copy(&mut raw, &mut tokio::io::sink()).await;
        });
        let mut group = c.benchmark_group(format!("vless_enc_record_write_{name}"));
        group.throughput(Throughput::Bytes(MIB1 as u64));
        let group_stream = &mut stream;
        group.bench_function("encrypted_1mib", |b| {
            b.iter(|| {
                rt.block_on(group_stream.write_all(black_box(&payload)))
                    .expect("write")
            })
        });
        group.finish();
    }
}

fn bench_record_read(c: &mut Criterion) {
    let rt = runtime(2);
    let lb = Loopback::new(Rtt::One);
    let (mut client_read, server_stream) = rt.block_on(lb.connect());
    let payload = vec![0x3cu8; MIB1];
    let writer_payload = payload.clone();
    let writer = rt.spawn(async move {
        let mut stream = server_stream;
        loop {
            if stream.write_all(&writer_payload).await.is_err() {
                return;
            }
        }
    });

    let mut group = c.benchmark_group("vless_enc_record_read");
    group.throughput(Throughput::Bytes(MIB1 as u64));
    let mut buf = vec![0u8; MIB1];
    group.bench_function("client_1mib", |b| {
        b.iter(|| {
            rt.block_on(client_read.read_exact(black_box(&mut buf)))
                .expect("read")
        })
    });
    group.finish();
    writer.abort();
}

fn bench_workers(c: &mut Criterion) {
    let rt = runtime(4);
    let lb = Loopback::new(Rtt::One);
    let mut group = c.benchmark_group("vless_enc_1000_dials_4_workers");
    group.sample_size(10);
    group.bench_function("inline", |b| {
        b.iter(|| {
            rt.block_on(async {
                let mut chains = Vec::with_capacity(4);
                for _ in 0..4 {
                    let lb = &lb;
                    chains.push(async move {
                        for _ in 0..250 {
                            black_box(lb.connect().await);
                        }
                    });
                }
                for chain in chains {
                    chain.await;
                }
            })
        })
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_primitives,
    bench_handshake,
    bench_records,
    bench_record_read,
    bench_workers
);
criterion_main!(benches);
