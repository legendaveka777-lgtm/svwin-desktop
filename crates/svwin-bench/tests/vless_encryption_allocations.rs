//! Allocation stand for VLESS Encryption (same shape as `tests/allocations.rs`).
//!
//! A counting global allocator measures the heap traffic of the production
//! client handshake and of a 1 MiB write through `EncryptedStream`, with the
//! output buffers already warm. The numbers include the in-memory duplex and
//! the tokio task the reference server runs on, so they are an upper bound on
//! the module's own allocations.
//!
//! ```bash
//! cargo test -p svwin-bench --test vless_encryption_allocations -- --nocapture
//! ```

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use svwin_bench::vless_encryption::DUPLEX_CAPACITY;
use svwin_bench::vless_encryption::Loopback;
use svwin_core::outbound::vless::encryption::Rtt;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tokio::runtime::Builder;

struct Counting;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn count<T>(operation: impl FnOnce() -> T) -> (usize, T) {
    let before = ALLOCS.load(Ordering::Relaxed);
    let value = operation();
    let after = ALLOCS.load(Ordering::Relaxed);
    (after - before, value)
}

#[test]
fn vless_encryption_allocations() {
    let rt = Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let loopback = Loopback::new(Rtt::One);

    // Control: the in-memory transport alone.
    let (duplex_allocs, _) = count(|| {
        rt.block_on(async {
            let (client, server) = duplex(DUPLEX_CAPACITY);
            drop((client, server));
        })
    });

    let (handshake_allocs, (mut client, mut server)) = count(|| rt.block_on(loopback.connect()));

    // Read side: queue a burst of records first, then count only the client's
    // reads, so the reference server's writes are outside the window.
    let burst = vec![0x3cu8; 6 * 8 * 1024];
    let mut read_back = vec![0u8; burst.len()];
    rt.block_on(async {
        server.write_all(&burst).await.expect("server burst");
        server.flush().await.expect("server flush");
    });
    let (read_allocs, _) = count(|| rt.block_on(client.read_exact(&mut read_back)));
    assert_eq!(read_back, burst, "read burst differs");

    // Drain the ciphertext without decrypting it, so the measured 1 MiB write
    // covers only the client record layer.
    let mut raw = server.into_inner();
    let reader = rt.spawn(async move {
        let mut sink = tokio::io::sink();
        let _ = tokio::io::copy(&mut raw, &mut sink).await;
    });

    let payload = vec![0x5au8; 1024 * 1024];
    // Warm every buffer in the write path; later writes must not allocate.
    rt.block_on(async {
        client.write_all(&payload).await.expect("warm-up write");
        client.flush().await.expect("warm-up flush");
    });
    let (write_allocs, _) = count(|| {
        rt.block_on(async {
            client.write_all(&payload).await.expect("write");
            client.flush().await.expect("flush");
        })
    });
    drop(client);
    reader.abort();

    println!("| operation | allocations |");
    println!("|---|---:|");
    println!("| duplex pair only (control) | {duplex_allocs} |");
    println!("| 1-RTT handshake (client + reference server + duplex) | {handshake_allocs} |");
    println!("| 6-record read burst through EncryptedStream | {read_allocs} |");
    println!("| 1 MiB write through EncryptedStream, warm buffers | {write_allocs} |");

    // The read path decrypts in place inside the stream's own buffer: a read
    // burst must not touch the heap at all.
    assert!(
        read_allocs <= 2,
        "6-record read burst allocated {read_allocs} times"
    );

    // Current production behaviour: `Aead::seal_ad_append` seals into a fresh
    // `Vec` and copies it into the stream buffer, so one 8 KiB record costs
    // one allocation (128 per MiB). The bound catches a regression beyond
    // that; it must be tightened to <= 2 once T151 seals in place.
    let records = payload.len().div_ceil(8 * 1024);
    assert!(
        handshake_allocs <= 128,
        "1-RTT handshake allocated {handshake_allocs} times"
    );
    assert!(
        write_allocs <= records + 8,
        "1 MiB write allocated {write_allocs} times, expected <= {} (one per record)",
        records + 8
    );
}
