//! Микробенчмарки VLESS-кодека (`svwin-proto::vless`).

use std::hint::black_box;
use std::net::Ipv4Addr;

use bytes::BytesMut;
use criterion::{Criterion, criterion_group, criterion_main};
use svwin_proto::vless::{
    VLESS_VERSION, VlessAddress, VlessCommand, VlessRequestHeader, VlessResponseHeader,
};
use uuid::Uuid;

fn uuid() -> Uuid {
    Uuid::from_bytes([
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ])
}

fn domain_request() -> VlessRequestHeader {
    VlessRequestHeader {
        version: VLESS_VERSION,
        uuid: uuid(),
        addons: Vec::new(),
        command: VlessCommand::Tcp,
        port: 443,
        address: VlessAddress::Domain("example.com".into()),
    }
}

fn ipv4_request() -> VlessRequestHeader {
    VlessRequestHeader {
        version: VLESS_VERSION,
        uuid: uuid(),
        addons: Vec::new(),
        command: VlessCommand::Tcp,
        port: 443,
        address: VlessAddress::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
    }
}

fn encoded(header: &VlessRequestHeader) -> bytes::Bytes {
    let mut out = BytesMut::new();
    header.encode(&mut out).expect("header encodes");
    out.freeze()
}

fn bench_request_encode(c: &mut Criterion) {
    let domain = domain_request();
    let ipv4 = ipv4_request();
    let mut group = c.benchmark_group("vless_request_encode");
    group.bench_function("domain", |b| {
        b.iter(|| {
            let mut out = BytesMut::with_capacity(64);
            black_box(&domain).encode(&mut out).expect("encodes");
            black_box(out)
        })
    });
    group.bench_function("ipv4", |b| {
        b.iter(|| {
            let mut out = BytesMut::with_capacity(64);
            black_box(&ipv4).encode(&mut out).expect("encodes");
            black_box(out)
        })
    });
    group.finish();
}

fn bench_request_decode(c: &mut Criterion) {
    let domain = encoded(&domain_request());
    let ipv4 = encoded(&ipv4_request());
    let mut group = c.benchmark_group("vless_request_decode");
    group.bench_function("domain", |b| {
        b.iter(|| {
            let mut input = black_box(&domain).clone();
            black_box(VlessRequestHeader::decode(&mut input)).expect("decodes")
        })
    });
    group.bench_function("ipv4", |b| {
        b.iter(|| {
            let mut input = black_box(&ipv4).clone();
            black_box(VlessRequestHeader::decode(&mut input)).expect("decodes")
        })
    });
    group.finish();
}

fn bench_response(c: &mut Criterion) {
    let header = VlessResponseHeader {
        version: VLESS_VERSION,
        addons: Vec::new(),
    };
    let wire = {
        let mut out = BytesMut::new();
        header.encode(&mut out).expect("encodes");
        out.freeze()
    };
    let mut group = c.benchmark_group("vless_response");
    group.bench_function("encode", |b| {
        b.iter(|| {
            let mut out = BytesMut::with_capacity(8);
            black_box(&header).encode(&mut out).expect("encodes");
            black_box(out)
        })
    });
    group.bench_function("decode", |b| {
        b.iter(|| {
            let mut input = black_box(&wire).clone();
            black_box(VlessResponseHeader::decode(&mut input)).expect("decodes")
        })
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_request_encode,
    bench_request_decode,
    bench_response
);
criterion_main!(benches);
