//! Микробенчмарк копирования relay: `copy_bidirectional` поверх in-memory duplex.
//!
//! Это тот же примитив, которым `svwin_core::relay::relay_tcp` перекачивает байты
//! между TUN-потоком и outbound-ом; duplex убирает из замера сеть и syscall-ы.

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use tokio::io::{AsyncWriteExt, copy_bidirectional, duplex};
use tokio::runtime::Runtime;

const CAPACITY: usize = 128 * 1024;
const PAYLOAD: usize = 64 * 1024;

fn bench_relay_copy(c: &mut Criterion) {
    let runtime = Runtime::new().expect("runtime");
    let payload = vec![0x5Au8; PAYLOAD];
    c.bench_function("relay_copy_bidirectional_64k", |b| {
        b.iter_batched(
            || {
                // две duplex-пары: клиент ↔ relay ↔ outbound
                let (mut client, relay_in) = duplex(CAPACITY);
                let (relay_out, mut outbound) = duplex(CAPACITY);
                let data = payload.clone();
                let outbound = runtime.block_on(async move {
                    client.write_all(&data).await.expect("prefill");
                    drop(client);
                    // Полудуплексный outbound: направление outbound → relay закрыто,
                    // иначе `copy_bidirectional` ждал бы вечного Pending.
                    outbound.shutdown().await.expect("shutdown outbound");
                    outbound
                });
                (relay_in, relay_out, outbound)
            },
            |(mut relay_in, mut relay_out, outbound)| {
                runtime.block_on(async move {
                    let copied = copy_bidirectional(&mut relay_in, &mut relay_out)
                        .await
                        .expect("copy");
                    drop(outbound);
                    copied
                })
            },
            BatchSize::SmallInput,
        )
    });
}

criterion_group!(benches, bench_relay_copy);
criterion_main!(benches);
