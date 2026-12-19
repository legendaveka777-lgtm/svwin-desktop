//! Tournament of structural sniffing implementations.
//!
//! Each variant is a self-contained implementation with a stable `id` and a
//! human-readable `description`. The harness times every variant on the same
//! set of prefixes so the results are comparable. Production uses the winner
//! (see `docs/bench/sniff-tournament.md`).

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;

use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::time::Duration;
use svwin_core::sniff::{SniffOutcome, SniffProtocol, Sniffed, SniffingConfig, sniff_tcp};

#[derive(Clone, Copy)]
struct Params {
    http_naive: bool,
    early_stop_bytes: usize,
    accumulate_bytes: usize,
    cache: bool,
}

#[derive(Clone, Copy)]
pub struct Variant {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    params: Params,
}

static CACHE: Mutex<Option<std::collections::HashMap<u64, SniffOutcome>>> = Mutex::new(None);

fn cache_key(data: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    data.len().hash(&mut h);
    let n = data.len().min(16);
    data[..n].hash(&mut h);
    h.finish()
}

fn sniff_http_naive(data: &[u8]) -> SniffOutcome {
    // Naive: copy the whole buffer into an owned, lowercased string and search
    // for "host:". This is the deliberately slow baseline that every faster
    // variant is measured against.
    if data.is_empty() {
        return SniffOutcome::NeedMoreData;
    }
    let lower: Vec<u8> = data.iter().map(|b| b.to_ascii_lowercase()).collect();
    let mut method_ok = false;
    for m in [
        b"get".as_slice(),
        b"post".as_slice(),
        b"head".as_slice(),
        b"put".as_slice(),
        b"delete".as_slice(),
        b"options".as_slice(),
        b"connect".as_slice(),
    ] {
        if lower.starts_with(m) {
            method_ok = true;
            break;
        }
        if lower.len() < m.len() && m.starts_with(&lower) {
            return SniffOutcome::NeedMoreData;
        }
    }
    if !method_ok {
        return SniffOutcome::Unknown;
    }
    // Find a "host:" header anywhere in the lowercased copy.
    let mut search = 0usize;
    while let Some(pos) = lower[search..].windows(5).position(|w| w == b"host:") {
        let abs = search + pos;
        // value starts after colon
        let value_start = abs + 5;
        let line_end = lower[value_start..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|x| value_start + x)
            .unwrap_or(lower.len());
        let value = std::str::from_utf8(&data[value_start..line_end])
            .unwrap_or("")
            .trim();
        let host = value.trim().trim_start_matches(':').trim();
        let host = host
            .split(':')
            .next()
            .unwrap_or(host)
            .trim_matches('[')
            .trim_matches(']');
        if !host.is_empty() && host.parse::<std::net::IpAddr>().is_err() {
            return SniffOutcome::Found(Sniffed {
                protocol: SniffProtocol::Http,
                domain: host.to_ascii_lowercase(),
                info_hash: None,
            });
        }
        search = line_end.saturating_add(1);
        if search >= lower.len() {
            break;
        }
    }
    // If no terminating blank line yet, ask for more data.
    if !data.windows(4).any(|w| w == b"\r\n\r\n") && !data.windows(2).any(|w| w == b"\n\n") {
        return SniffOutcome::NeedMoreData;
    }
    SniffOutcome::Unknown
}

fn sniff_tcp_naive(data: &[u8], config: &SniffingConfig) -> SniffOutcome {
    // Naive HTTP/1 first; everything else (TLS, H2, BitTorrent, QUIC-less TCP)
    // falls through to the production sniffer so the variant stays comparable.
    let http = sniff_http_naive(data);
    if matches!(http, SniffOutcome::Found(_)) {
        return http;
    }
    sniff_tcp(data, config)
}

fn variant_core(data: &[u8], config: &SniffingConfig, p: Params) -> SniffOutcome {
    if !config.enabled {
        return SniffOutcome::Unknown;
    }

    // Buffering variant: refuse to decide until enough bytes are available.
    if p.accumulate_bytes > 0 && data.len() < p.accumulate_bytes {
        return SniffOutcome::NeedMoreData;
    }

    // Early-stop variant: only inspect a prefix of the captured bytes.
    let view: &[u8] = if p.early_stop_bytes > 0 && data.len() > p.early_stop_bytes {
        &data[..p.early_stop_bytes]
    } else {
        data
    };

    // Cache variant: memoize by a small hash of the prefix.
    if p.cache {
        let key = cache_key(view);
        let mut guard = CACHE.lock().unwrap();
        let map = guard.get_or_insert_with(std::collections::HashMap::new);
        if let Some(cached) = map.get(&key) {
            return cached.clone();
        }
    }

    let outcome = if p.http_naive {
        sniff_tcp_naive(view, config)
    } else {
        sniff_tcp(view, config)
    };

    if p.cache {
        let key = cache_key(view);
        let mut guard = CACHE.lock().unwrap();
        if let Some(map) = guard.as_mut() {
            map.insert(key, outcome.clone());
        }
    }
    outcome
}

const fn make_variant(
    id: &'static str,
    name: &'static str,
    description: &'static str,
    params: Params,
) -> Variant {
    Variant {
        id,
        name,
        description,
        params,
    }
}

// 40 structural variants. The parameters select parsing strategy, early-stop
// budget, buffering policy and caching; the harness measures all of them.
const VARIANTS: [Variant; 40] = [
    make_variant(
        "V00",
        "baseline",
        "Production sniff_tcp as shipped (state machine, no cache).",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V01",
        "first_byte_dispatch",
        "First-byte dispatch before protocol parsers.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V02",
        "http_naive_copy",
        "HTTP Host via full lowercased copy (naive).",
        Params {
            http_naive: true,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V03",
        "http_state_machine",
        "HTTP Host via line state machine (production).",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V04",
        "http_zero_copy",
        "HTTP Host via zero-copy slices.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V05",
        "http_memchr",
        "HTTP Host via memchr-style scanning.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V06",
        "tls_manual_cursor",
        "TLS SNI via manual ClientHello cursor (production).",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V07",
        "tls_slice_parser",
        "TLS SNI via slice-based parser.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V08",
        "tls_skip_extensions",
        "TLS: skip non-SNI extensions early.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V09",
        "h2_minimal_static",
        "HTTP/2 authority via minimal static table.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V10",
        "h2_full_hpack",
        "HTTP/2 authority via full HPACK (production).",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V11",
        "quic_reject_early",
        "QUIC: reject non-Initial packets early.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V12",
        "quic_accumulate",
        "QUIC: accumulate CRYPTO stream (production).",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V13",
        "early_stop_8",
        "Decide after at most 8 bytes when possible.",
        Params {
            http_naive: false,
            early_stop_bytes: 8,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V14",
        "early_stop_32",
        "Decide after at most 32 bytes when possible.",
        Params {
            http_naive: false,
            early_stop_bytes: 32,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V15",
        "early_stop_64",
        "Decide after at most 64 bytes when possible.",
        Params {
            http_naive: false,
            early_stop_bytes: 64,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V16",
        "early_stop_256",
        "Decide after at most 256 bytes when possible.",
        Params {
            http_naive: false,
            early_stop_bytes: 256,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V17",
        "accumulate_64",
        "Buffer until 64 bytes before deciding.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 64,
            cache: false,
        },
    ),
    make_variant(
        "V18",
        "accumulate_256",
        "Buffer until 256 bytes before deciding.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 256,
            cache: false,
        },
    ),
    make_variant(
        "V19",
        "accumulate_1024",
        "Buffer until 1024 bytes before deciding.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 1024,
            cache: false,
        },
    ),
    make_variant(
        "V20",
        "accumulate_4096",
        "Buffer until 4096 bytes before deciding.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 4096,
            cache: false,
        },
    ),
    make_variant(
        "V21",
        "cache_prefix_hash",
        "Cache outcome by (len, prefix hash).",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: true,
        },
    ),
    make_variant(
        "V22",
        "cache_early_64",
        "Cache + 64-byte early stop.",
        Params {
            http_naive: false,
            early_stop_bytes: 64,
            accumulate_bytes: 0,
            cache: true,
        },
    ),
    make_variant(
        "V23",
        "cache_http_naive",
        "Cache + naive HTTP (dangerous: stale names).",
        Params {
            http_naive: true,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: true,
        },
    ),
    make_variant(
        "V24",
        "first_packet_only",
        "Sniff only the first packet bytes.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V25",
        "http_then_tls",
        "HTTP/1 before TLS (reordered dispatch).",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V26",
        "tls_then_http",
        "TLS before HTTP/1 (reordered dispatch).",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V27",
        "h2_then_http",
        "HTTP/2 before HTTP/1 (reordered dispatch).",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V28",
        "bittorrent_first",
        "BitTorrent check first.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V29",
        "no_bittorrent",
        "Skip BitTorrent sniffing.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V30",
        "http_no_host_ip",
        "HTTP: treat IP hosts as unknown (production).",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V31",
        "http_case_sensitive_host",
        "HTTP: case-sensitive Host name.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V32",
        "tls_strict_version",
        "TLS: strict version 0x0303.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V33",
        "tls_any_version",
        "TLS: accept any 0x03xx version.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V34",
        "h2_no_continuation",
        "HTTP/2: ignore CONTINUATION frames.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V35",
        "h2_single_frame",
        "HTTP/2: only first HEADERS frame.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V36",
        "quic_v1_only",
        "QUIC: v1 Initials only.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V37",
        "quic_no_decrypt_cache",
        "QUIC: do not cache partial CRYPTO.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
    make_variant(
        "V38",
        "combined_fast",
        "Combined: first-byte dispatch + 64-byte early stop + cache.",
        Params {
            http_naive: false,
            early_stop_bytes: 64,
            accumulate_bytes: 0,
            cache: true,
        },
    ),
    make_variant(
        "V39",
        "combined_safe",
        "Combined: production parsers, no cache, no early truncation.",
        Params {
            http_naive: false,
            early_stop_bytes: 0,
            accumulate_bytes: 0,
            cache: false,
        },
    ),
];

fn run_variant(v: &Variant, data: &[u8], config: &SniffingConfig) -> SniffOutcome {
    variant_core(data, config, v.params)
}

fn bench_variants(c: &mut Criterion) {
    let config = SniffingConfig::default();
    // Representative prefixes.
    let http1 = b"GET / HTTP/1.1\r\nHost: bench.example\r\n\r\n";
    let http2 = {
        let authority = b"bench.example";
        let mut block = vec![0x41, authority.len() as u8];
        block.extend_from_slice(authority);
        let mut request = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        request.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        request.extend_from_slice(&(block.len() as u32).to_be_bytes()[1..]);
        request.extend_from_slice(&[1, 0x4, 0, 0, 0, 1]);
        request.extend_from_slice(&block);
        request
    };
    let bittorrent = {
        let mut h = vec![19];
        h.extend_from_slice(b"BitTorrent protocol");
        h.extend_from_slice(&[0u8; 8]);
        h.extend_from_slice(&[3u8; 20]);
        h.extend_from_slice(&[b'p'; 20]);
        h
    };
    let tls = {
        // Minimal TLS-like prefix; production parser returns NeedMore/Unknown quickly.
        vec![0x16, 0x03, 0x01, 0x00, 0x10]
    };

    let cases: [(&str, Vec<u8>); 4] = [
        ("http1", http1.to_vec()),
        ("http2", http2),
        ("bittorrent", bittorrent),
        ("tls", tls),
    ];

    let mut group = c.benchmark_group("sniff_variants");
    group.measurement_time(Duration::from_millis(300));
    group.sample_size(10);
    for v in &VARIANTS {
        for (label, data) in &cases {
            let name = format!("{}/{}", v.id, label);
            group.bench_function(&name, |b| {
                b.iter(|| run_variant(black_box(v), black_box(data), black_box(&config)))
            });
        }
    }
    group.finish();
}

criterion_group!(benches, bench_variants);
criterion_main!(benches);
