//! Regression test for hot-path allocations.
//!
//! A counting global allocator bounds the heap traffic of the VMess and
//! Shadowsocks write paths and of the VLESS request decoder. The thresholds
//! are generous compared to the measured values (VMess 0.0, SS 0.0, VLESS 1.0
//! allocations per operation) so a loaded machine cannot flake the test, while
//! a return of the old per-record `to_vec()`/`vec![]` (VMess 12, SS 4) is
//! caught immediately.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::BytesMut;
use svwin_core::outbound::shadowsocks::ShadowsocksOutbound;
use svwin_core::outbound::vmess::VmessOutbound;
use svwin_core::outbound::{BoxedStream, NoopProtector, SharedProtector, Target};
use svwin_core::sniff::{SniffingConfig, sniff_tcp};
use svwin_proto::config::{Endpoint, SecretString, SsMethod, VmessCipher};
use svwin_proto::vless::{VLESS_VERSION, VlessAddress, VlessCommand, VlessRequestHeader};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use uuid::Uuid;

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

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn allocations() -> usize {
    ALLOCS.load(Ordering::Relaxed)
}

fn protector() -> SharedProtector {
    Arc::new(NoopProtector)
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
    let port = listener.local_addr().expect("local addr").port();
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
    Endpoint {
        host: "127.0.0.1".to_string(),
        port,
    }
}

/// Writes `payload` `iterations` times after warm-up and returns allocations
/// per write.
fn measure_writes(stream: &mut BoxedStream, runtime: &Runtime, payload: &[u8]) -> f64 {
    for _ in 0..50 {
        runtime
            .block_on(stream.write_all(payload))
            .expect("warm-up write");
    }
    const ITERATIONS: usize = 200;
    let before = allocations();
    for _ in 0..ITERATIONS {
        runtime
            .block_on(stream.write_all(black_box(payload)))
            .expect("write");
    }
    (allocations() - before) as f64 / ITERATIONS as f64
}

#[test]
fn hot_paths_do_not_allocate_per_operation() {
    let runtime = Runtime::new().expect("runtime");
    let payload = vec![0xABu8; 8 * 1024];

    // Sniffing re-examines the bytes cached so far after every read: the
    // worst case is a 32 KiB HTTP-looking header block without a Host line.
    // Rebuilding the lowercased copy and the line vector on every call is
    // O(n) work and two allocations per read; the scan must be allocation
    // free.
    let config = SniffingConfig::default();
    let mut request = b"GET / HTTP/1.1\r\n".to_vec();
    while request.len() < 32 * 1024 {
        request.extend_from_slice(b"X-Header: value\r\n");
    }
    let before = allocations();
    const SNIFFS: usize = 1_000;
    for _ in 0..SNIFFS {
        black_box(sniff_tcp(black_box(&request), black_box(&config)));
    }
    let sniff = (allocations() - before) as f64 / SNIFFS as f64;

    let plain = vec![0x42u8; 32 * 1024];
    let before = allocations();
    for _ in 0..SNIFFS {
        black_box(sniff_tcp(black_box(&plain), black_box(&config)));
    }
    let sniff_unknown = (allocations() - before) as f64 / SNIFFS as f64;

    // VLESS request decode: one allocation for the domain `Box<str>` is part
    // of the public address type; anything above that is a regression.
    let header = VlessRequestHeader {
        version: VLESS_VERSION,
        uuid: Uuid::nil(),
        addons: Vec::new(),
        command: VlessCommand::Tcp,
        port: 443,
        address: VlessAddress::Domain("example.com".into()),
    };
    let mut wire = BytesMut::new();
    header.encode(&mut wire).expect("encode");
    let wire = wire.freeze();
    let before = allocations();
    const DECODES: usize = 1_000;
    for _ in 0..DECODES {
        let mut input = wire.clone();
        black_box(VlessRequestHeader::decode(&mut input)).expect("decode");
    }
    let vless = (allocations() - before) as f64 / DECODES as f64;

    let server = runtime.block_on(sink());
    let vmess = {
        let outbound = VmessOutbound::new_with_endpoint(
            server.clone(),
            Uuid::nil(),
            VmessCipher::Aes128Gcm,
            None,
            protector(),
        )
        .expect("vmess outbound");
        let mut stream = runtime
            .block_on(outbound.connect_to(&server, target()))
            .expect("connect vmess");
        measure_writes(&mut stream, &runtime, &payload)
    };
    let shadowsocks = {
        let outbound = ShadowsocksOutbound::new(
            server.clone(),
            SsMethod::Aes128Gcm,
            SecretString::new("benchmark-password"),
            protector(),
        )
        .expect("shadowsocks outbound");
        let mut stream = runtime
            .block_on(outbound.connect_to(&server, target()))
            .expect("connect shadowsocks");
        measure_writes(&mut stream, &runtime, &payload)
    };

    eprintln!(
        "allocs/op: vless_request_decode={vless:.3} vmess_write_8k={vmess:.3} \
         shadowsocks_write_8k={shadowsocks:.3} sniff_http_32k={sniff:.3} \
         sniff_unknown_32k={sniff_unknown:.3}"
    );
    assert!(sniff < 0.5, "sniff_tcp (HTTP) allocates {sniff:.3} per op");
    assert!(
        sniff_unknown < 0.5,
        "sniff_tcp (unknown) allocates {sniff_unknown:.3} per op"
    );
    assert!(vless < 2.0, "VLESS decode allocates {vless:.3} per op");
    assert!(vmess < 1.0, "VMess write allocates {vmess:.3} per op");
    assert!(
        shadowsocks < 1.0,
        "Shadowsocks write allocates {shadowsocks:.3} per op"
    );
}
