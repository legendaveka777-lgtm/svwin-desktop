//! Микробенчмарки HWID-заголовков и credential JWT
//! (`svwin_core::hwid`).

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use svwin_core::hwid::{DeviceMeta, HwidChannelMode, credential_jwt, hwid_headers};
use svwin_identity::{Hwid, HwidMode, IdentityConfig, resolve};

const HWID: &str = "9774d56d682e549c";

fn hwid() -> Hwid {
    resolve(
        &IdentityConfig {
            mode: HwidMode::Custom,
            custom_value: Some(HWID.to_owned()),
            preset_value: None,
        },
        None,
    )
    .expect("HWID resolves")
}

fn meta() -> DeviceMeta {
    DeviceMeta {
        os: "Android".to_owned(),
        os_version: "14".to_owned(),
        model: "Pixel 8".to_owned(),
        bundle_id: "su.svwin".to_owned(),
        api_version: 34,
    }
}

fn bench_headers(c: &mut Criterion) {
    let hwid = hwid();
    let meta = meta();
    let mut group = c.benchmark_group("hwid_headers");
    group.bench_function("header_mode", |b| {
        b.iter(|| {
            black_box(
                hwid_headers(black_box(&hwid), black_box(&meta), HwidChannelMode::Header)
                    .expect("header mode"),
            )
        })
    });
    group.bench_function("cookie_mode", |b| {
        b.iter(|| {
            black_box(
                hwid_headers(black_box(&hwid), black_box(&meta), HwidChannelMode::Cookie)
                    .expect("cookie mode"),
            )
        })
    });
    group.finish();
}

fn bench_jwt(c: &mut Criterion) {
    let hwid = hwid();
    let secret = b"benchmark-hmac-secret";
    c.bench_function("credential_jwt_hs256", |b| {
        b.iter(|| {
            black_box(
                credential_jwt(
                    black_box(&hwid),
                    black_box("sub-1"),
                    black_box("svwin"),
                    black_box(1_700_000_000),
                    black_box(secret),
                )
                .expect("JWT encodes"),
            )
        })
    });
}

criterion_group!(benches, bench_headers, bench_jwt);
criterion_main!(benches);
