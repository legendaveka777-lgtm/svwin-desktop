//! Микробенчмарки HWID-резолва (`svwin-identity`).

use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use svwin_bench::identity::{HwidMode, IdentityConfig, resolve};

const ANDROID_ID: &str = "15879a36a8874158a115fc02dbd180e8";

fn resolve_custom_default(c: &mut Criterion) {
    let config = IdentityConfig::default();
    c.bench_function("resolve_custom_default", |b| {
        b.iter(|| {
            let hwid = resolve(black_box(&config), black_box(None)).unwrap();
            black_box(hwid)
        })
    });
}

fn resolve_auto_android_id(c: &mut Criterion) {
    let config = IdentityConfig {
        mode: HwidMode::Auto,
        custom_value: None,
        preset_value: None,
    };
    let android_id = Some(ANDROID_ID);
    c.bench_function("resolve_auto_android_id", |b| {
        b.iter(|| {
            let hwid = resolve(black_box(&config), black_box(android_id)).unwrap();
            black_box(hwid)
        })
    });
}

fn resolve_custom_32hex(c: &mut Criterion) {
    let config = IdentityConfig {
        mode: HwidMode::Custom,
        custom_value: Some(ANDROID_ID.to_string()),
        preset_value: None,
    };
    c.bench_function("resolve_custom_32hex", |b| {
        b.iter(|| {
            let hwid = resolve(black_box(&config), black_box(None)).unwrap();
            black_box(hwid)
        })
    });
}

criterion_group!(
    benches,
    resolve_custom_default,
    resolve_auto_android_id,
    resolve_custom_32hex
);
criterion_main!(benches);
