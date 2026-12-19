//! Sniffing cost on the first bytes of a TCP flow.
//!
//! This is the added latency before the first byte reaches the outbound when
//! the protocol is recognized immediately: the parser runs on bytes that were
//! already read, so the cost is the parse itself. Each case goes through the
//! full `sniff_tcp` dispatch (HTTP/2, HTTP/1, TLS, BitTorrent) as the relay
//! calls it.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use svwin_core::sniff::{SniffingConfig, sniff_tcp};

/// h2c preface, SETTINGS and a HEADERS block with `:authority` as a literal.
fn http2_request() -> Vec<u8> {
    let authority = b"bench.example";
    let mut block = vec![0x41, authority.len() as u8];
    block.extend_from_slice(authority);
    let mut request = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    request.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]); // SETTINGS
    request.extend_from_slice(&(block.len() as u32).to_be_bytes()[1..]);
    request.extend_from_slice(&[1, 0x4, 0, 0, 0, 1]); // HEADERS, END_HEADERS
    request.extend_from_slice(&block);
    request
}

/// A BEP 3 handshake with a fixed info hash.
fn bittorrent_handshake() -> Vec<u8> {
    let mut handshake = vec![19];
    handshake.extend_from_slice(b"BitTorrent protocol");
    handshake.extend_from_slice(&[0u8; 8]);
    handshake.extend_from_slice(&[3u8; 20]);
    handshake.extend_from_slice(&[b'p'; 20]);
    handshake
}

fn sniff(c: &mut Criterion) {
    let config = SniffingConfig::default();
    let http1 = b"GET / HTTP/1.1\r\nHost: bench.example\r\n\r\n";
    let http2 = http2_request();
    let bittorrent = bittorrent_handshake();
    let mut group = c.benchmark_group("sniff");
    group.bench_function("http1_host", |b| {
        b.iter(|| sniff_tcp(black_box(http1), black_box(&config)))
    });
    group.bench_function("http2_authority", |b| {
        b.iter(|| sniff_tcp(black_box(&http2), black_box(&config)))
    });
    group.bench_function("bittorrent_handshake", |b| {
        b.iter(|| sniff_tcp(black_box(&bittorrent), black_box(&config)))
    });
    group.finish();
}

criterion_group!(benches, sniff);
criterion_main!(benches);
