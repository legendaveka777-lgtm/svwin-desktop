//! Property-style round-trip tests for the config parser and serializer.
//!
//! For every protocol the parser knows, a deterministic xorshift64 generator
//! produces random-but-valid Xray-JSON from the allowed domain. The property:
//!
//! `parse(json) == parse(to_json(parse(json)))`
//!
//! i.e. `to_json` loses no field of the internal model. The generator is
//! inline (no new dependency), so a failure is reproducible from the seed and
//! the iteration number in the panic message.
//!
//! Invalid inputs are covered too: they must return `Err` with a non-empty
//! message, never panic.

use std::collections::HashSet;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};

use base64::Engine as _;
use serde_json::{Map, Value, json};

use svwin_proto::config::{ConfigError, parse_config, parse_outbound_value};

/// Iterations per property. Enough to cross every branch of the generators
/// while keeping the whole file well under a second.
const ITERATIONS: usize = 120;

/// Deterministic xorshift64 (Marsaglia). Fixed seeds make failures replayable.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        assert_ne!(seed, 0, "xorshift64 needs a non-zero seed");
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut state = self.0;
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        self.0 = state;
        state
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() % bound as u64) as usize
        }
    }

    fn boolean(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }

    fn range(&mut self, low: u64, high: u64) -> u64 {
        debug_assert!(low <= high);
        low + self.next_u64() % (high - low + 1)
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn text(value: &str) -> Value {
    Value::String(value.to_owned())
}

fn token(rng: &mut Rng, max_len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-";
    let len = 1 + rng.below(max_len);
    (0..len)
        .map(|_| ALPHABET[rng.below(ALPHABET.len())] as char)
        .collect()
}

fn uuid_string(rng: &mut Rng) -> String {
    let mut bytes = [0u8; 16];
    for byte in &mut bytes {
        *byte = rng.next_u64() as u8;
    }
    // Any bit pattern is a valid UUID; format it the canonical way.
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn random_bytes(rng: &mut Rng, len: usize) -> Vec<u8> {
    (0..len).map(|_| rng.next_u64() as u8).collect()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// A hostname or an IP literal; the security layer cares which one it is.
fn host(rng: &mut Rng) -> String {
    match rng.below(4) {
        0 => format!("{}.example.com", token(rng, 10)),
        1 => format!("{}.example.net", token(rng, 8)),
        2 => format!(
            "{}.{}.{}.{}",
            rng.range(1, 223),
            rng.range(0, 255),
            rng.range(0, 255),
            rng.range(1, 255)
        ),
        _ => "2001:db8::1".to_string(),
    }
}

fn port(rng: &mut Rng) -> u64 {
    rng.range(1, 65535)
}

// ---------------------------------------------------------------------------
// Transport and security
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Shape {
    tcp: bool,
    mkcp: bool,
    grpc: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sec {
    None,
    Tls,
    Reality,
    ShadowTls,
}

fn stream_settings(rng: &mut Rng, allow_mkcp: bool) -> (Map<String, Value>, Shape) {
    let mut stream = Map::new();
    let choice = rng.below(if allow_mkcp { 6 } else { 5 });
    let shape = match choice {
        0 => {
            stream.insert("network".to_owned(), text("tcp"));
            Shape {
                tcp: true,
                mkcp: false,
                grpc: false,
            }
        }
        1 => {
            stream.insert("network".to_owned(), text("ws"));
            let mut ws = Map::new();
            ws.insert("path".to_owned(), text(&format!("/{}", token(rng, 8))));
            if rng.boolean() {
                let mut headers = Map::new();
                headers.insert(
                    "Host".to_owned(),
                    text(&format!("{}.example.com", token(rng, 6))),
                );
                if rng.boolean() {
                    headers.insert("Sec-WebSocket-Protocol".to_owned(), text("early-data"));
                }
                ws.insert("headers".to_owned(), Value::Object(headers));
            }
            stream.insert("wsSettings".to_owned(), Value::Object(ws));
            Shape {
                tcp: false,
                mkcp: false,
                grpc: false,
            }
        }
        2 => {
            stream.insert("network".to_owned(), text("grpc"));
            stream.insert(
                "grpcSettings".to_owned(),
                json!({ "serviceName": format!("svc{}", rng.below(100)) }),
            );
            Shape {
                tcp: false,
                mkcp: false,
                grpc: true,
            }
        }
        3 => {
            stream.insert("network".to_owned(), text("httpupgrade"));
            let mut http = Map::new();
            if rng.boolean() {
                http.insert("host".to_owned(), text("cdn.example.com"));
            }
            if rng.boolean() {
                http.insert("path".to_owned(), text("/up"));
            }
            if !http.is_empty() {
                stream.insert("httpupgradeSettings".to_owned(), Value::Object(http));
            }
            Shape {
                tcp: false,
                mkcp: false,
                grpc: false,
            }
        }
        4 => {
            stream.insert("network".to_owned(), text("xhttp"));
            let mut xhttp = Map::new();
            match rng.below(3) {
                1 => {
                    xhttp.insert("mode".to_owned(), text("packet-up"));
                }
                2 => {
                    xhttp.insert("mode".to_owned(), text("stream-up"));
                }
                _ => {}
            }
            if rng.boolean() {
                xhttp.insert("host".to_owned(), text("edge.example.com"));
            }
            if rng.boolean() {
                xhttp.insert("path".to_owned(), text("/x"));
            }
            if rng.boolean() {
                let mut extra = Map::new();
                if rng.boolean() {
                    extra.insert("uplinkHTTPMethod".to_owned(), text("GET"));
                }
                if rng.boolean() {
                    extra.insert("xPaddingBytes".to_owned(), text("50-500"));
                }
                if rng.boolean() {
                    extra.insert("xPaddingMethod".to_owned(), text("tokenish"));
                }
                if rng.boolean() {
                    // A field the model does not interpret: it must survive
                    // the round trip through `XhttpExtra::other`.
                    extra.insert(
                        "xmux".to_owned(),
                        json!({ "maxConcurrency": rng.range(1, 32) }),
                    );
                }
                xhttp.insert("extra".to_owned(), Value::Object(extra));
            }
            if !xhttp.is_empty() {
                stream.insert("xhttpSettings".to_owned(), Value::Object(xhttp));
            }
            Shape {
                tcp: false,
                mkcp: false,
                grpc: false,
            }
        }
        _ => {
            stream.insert("network".to_owned(), text("mkcp"));
            let mut kcp = Map::new();
            kcp.insert("mtu".to_owned(), json!(rng.range(50, 1500)));
            kcp.insert("tti".to_owned(), json!(rng.range(10, 5000)));
            kcp.insert("uplinkCapacity".to_owned(), json!(rng.range(0, 100)));
            kcp.insert("downlinkCapacity".to_owned(), json!(rng.range(0, 100)));
            kcp.insert("congestion".to_owned(), Value::Bool(rng.boolean()));
            kcp.insert("readBufferSize".to_owned(), json!(rng.range(1, 1024)));
            kcp.insert("writeBufferSize".to_owned(), json!(rng.range(1, 1024)));
            let header = *rng.pick(&[
                "none",
                "srtp",
                "utp",
                "wechat-video",
                "dtls",
                "wireguard",
                "dns",
            ]);
            kcp.insert("header".to_owned(), json!({ "type": header }));
            if rng.boolean() {
                kcp.insert("seed".to_owned(), text(&token(rng, 12)));
            }
            stream.insert("kcpSettings".to_owned(), Value::Object(kcp));
            Shape {
                tcp: false,
                mkcp: true,
                grpc: false,
            }
        }
    };
    (stream, shape)
}

/// Adds a random security layer compatible with `shape`, adjusting `host` when
/// the parser wants a domain (gRPC over TLS needs an explicit ALPN).
fn apply_security(
    rng: &mut Rng,
    stream: &mut Map<String, Value>,
    shape: Shape,
    host: &mut String,
) -> Sec {
    let mut choice = if shape.mkcp { 0 } else { rng.below(4) };
    // REALITY and ShadowTLS are TCP-only (V6), the parser rejects them on other
    // transports, so fall back to plain TLS instead of generating invalid input.
    if (choice == 2 || choice == 3) && !shape.tcp {
        choice = 1;
    }
    let host_is_ip = host.parse::<IpAddr>().is_ok();
    // gRPC over TLS needs an explicit h2 ALPN (V7); a domain endpoint removes
    // the serverName requirement.
    if shape.grpc && host_is_ip {
        *host = format!("{}.example.com", token(rng, 8));
    }

    match choice {
        0 => Sec::None,
        1 => {
            stream.insert("security".to_owned(), text("tls"));
            let mut tls = Map::new();
            let server_name = if rng.boolean() {
                Some(format!("{}.example.com", token(rng, 8)))
            } else {
                None
            };
            if let Some(name) = &server_name {
                tls.insert("serverName".to_owned(), text(name));
            } else if host.parse::<IpAddr>().is_ok() {
                // An IP endpoint is accepted without serverName; a domain
                // still exercises the SNI fallback.
                *host = format!("{}.example.com", token(rng, 8));
            }
            if shape.grpc || rng.boolean() {
                let alpn: Vec<&str> = if shape.grpc {
                    vec!["h2"]
                } else {
                    vec![*rng.pick(&["h2", "http/1.1", "h3"])]
                };
                tls.insert("alpn".to_owned(), json!(alpn));
            }
            if rng.boolean() {
                tls.insert("allowInsecure".to_owned(), Value::Bool(true));
            }
            if rng.boolean() {
                tls.insert("minVersion".to_owned(), text("1.2"));
            }
            if rng.boolean() {
                tls.insert(
                    "fingerprint".to_owned(),
                    text(rng.pick(&["chrome", "firefox"])),
                );
            }
            stream.insert("tlsSettings".to_owned(), Value::Object(tls));
            Sec::Tls
        }
        2 => {
            stream.insert("security".to_owned(), text("reality"));
            let mut reality = Map::new();
            reality.insert(
                "publicKey".to_owned(),
                text(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random_bytes(rng, 32)),
                ),
            );
            if rng.boolean() {
                let short_id_len = rng.below(9);
                reality.insert(
                    "shortId".to_owned(),
                    text(&hex(&random_bytes(rng, short_id_len))),
                );
            }
            if rng.boolean() {
                reality.insert("serverName".to_owned(), text("www.example.com"));
            }
            if rng.boolean() {
                reality.insert("fingerprint".to_owned(), text("chrome"));
            }
            if rng.boolean() {
                reality.insert("spiderX".to_owned(), text("/"));
            }
            if rng.below(10) == 0 {
                reality.insert(
                    "mldsa65Verify".to_owned(),
                    text(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .encode(random_bytes(rng, 1952)),
                    ),
                );
            }
            stream.insert("realitySettings".to_owned(), Value::Object(reality));
            Sec::Reality
        }
        _ => {
            stream.insert("security".to_owned(), text("shadowtls"));
            let server_name = if host.parse::<IpAddr>().is_ok() || rng.boolean() {
                Some(format!("{}.example.com", token(rng, 8)))
            } else {
                None
            };
            let mut shadow = Map::new();
            if let Some(name) = &server_name {
                shadow.insert("serverName".to_owned(), text(name));
            }
            shadow.insert("password".to_owned(), text(&token(rng, 12)));
            shadow.insert("version".to_owned(), json!(3));
            stream.insert("shadowtlsSettings".to_owned(), Value::Object(shadow));
            Sec::ShadowTls
        }
    }
}

// ---------------------------------------------------------------------------
// Shared outbound fields
// ---------------------------------------------------------------------------

fn mux_json(rng: &mut Rng) -> Value {
    let mut mux = Map::new();
    mux.insert("enabled".to_owned(), Value::Bool(rng.boolean()));
    if rng.boolean() {
        mux.insert("concurrency".to_owned(), json!(rng.range(1, 65535)));
    }
    if rng.boolean() {
        mux.insert("xudpConcurrency".to_owned(), json!(rng.range(0, 65535)));
    }
    match rng.below(4) {
        1 => {
            mux.insert("xudpProxyUDP443".to_owned(), text("reject"));
        }
        2 => {
            mux.insert("xudpProxyUDP443".to_owned(), text("skip"));
        }
        3 => {
            mux.insert("xudpProxyUDP443".to_owned(), text("allow"));
        }
        _ => {}
    }
    Value::Object(mux)
}

fn sockopt_json(rng: &mut Rng) -> Option<Value> {
    let mut sockopt = Map::new();
    if rng.boolean() {
        sockopt.insert("mark".to_owned(), json!(rng.range(0, u32::MAX as u64)));
    }
    if rng.boolean() {
        sockopt.insert("tcpNoDelay".to_owned(), Value::Bool(rng.boolean()));
    }
    if rng.boolean() {
        sockopt.insert("tcpFastOpen".to_owned(), Value::Bool(rng.boolean()));
    }
    if rng.boolean() {
        sockopt.insert(
            "domainStrategy".to_owned(),
            text(rng.pick(&["UseIP", "UseIPv4", "UseIPv6", "AsIs"])),
        );
    }
    if rng.boolean() {
        sockopt.insert(
            "happyEyeballs".to_owned(),
            text(rng.pick(&["auto", "on", "off"])),
        );
    }
    if rng.boolean() {
        sockopt.insert("dialTimeout".to_owned(), json!(rng.range(0, 60)));
    }
    if sockopt.is_empty() {
        None
    } else {
        Some(Value::Object(sockopt))
    }
}

fn finish(
    rng: &mut Rng,
    protocol: &str,
    settings: Value,
    stream: Map<String, Value>,
    with_mux: bool,
    with_sockopt: bool,
) -> Value {
    let mut outbound = Map::new();
    if rng.boolean() {
        outbound.insert("tag".to_owned(), text(&format!("node-{}", rng.below(1000))));
    }
    outbound.insert("protocol".to_owned(), text(protocol));
    outbound.insert("settings".to_owned(), settings);
    outbound.insert("streamSettings".to_owned(), Value::Object(stream));
    if with_mux {
        outbound.insert("mux".to_owned(), mux_json(rng));
    }
    if with_mux && rng.boolean() {
        let mut preconnect = Map::new();
        preconnect.insert("mode".to_owned(), text(rng.pick(&["auto", "on", "off"])));
        if rng.boolean() {
            preconnect.insert("connections".to_owned(), json!(rng.range(1, 4)));
        }
        if rng.boolean() {
            preconnect.insert("ttlSeconds".to_owned(), json!(rng.range(1, 60)));
        }
        outbound.insert("preconnect".to_owned(), Value::Object(preconnect));
    }
    if with_sockopt && let Some(sockopt) = sockopt_json(rng) {
        outbound.insert("sockopt".to_owned(), sockopt);
    }
    Value::Object(outbound)
}

// ---------------------------------------------------------------------------
// Per-protocol generators
// ---------------------------------------------------------------------------

fn vless_outbound(rng: &mut Rng) -> Value {
    let (mut stream, shape) = stream_settings(rng, true);
    let mut endpoint = host(rng);
    let security = apply_security(rng, &mut stream, shape, &mut endpoint);
    let vision = shape.tcp && matches!(security, Sec::Tls | Sec::Reality) && rng.boolean();
    let mut user = Map::new();
    user.insert("id".to_owned(), text(&uuid_string(rng)));
    if vision {
        user.insert("flow".to_owned(), text("xtls-rprx-vision"));
    }
    user.insert("encryption".to_owned(), text("none"));
    let settings = json!({
        "vnext": [{ "address": endpoint, "port": port(rng), "users": [Value::Object(user)] }]
    });
    finish(rng, "vless", settings, stream, true, true)
}

fn vmess_outbound(rng: &mut Rng) -> Value {
    let (mut stream, shape) = stream_settings(rng, false);
    let mut endpoint = host(rng);
    apply_security(rng, &mut stream, shape, &mut endpoint);
    let user = json!({
        "id": uuid_string(rng),
        "alterId": rng.range(0, 64),
        "security": rng.pick(&["auto", "aes-128-gcm", "chacha20-poly1305", "none"]),
    });
    let settings = json!({
        "vnext": [{ "address": endpoint, "port": port(rng), "users": [user] }]
    });
    finish(rng, "vmess", settings, stream, true, true)
}

fn trojan_outbound(rng: &mut Rng) -> Value {
    let (mut stream, shape) = stream_settings(rng, false);
    let mut endpoint = host(rng);
    apply_security(rng, &mut stream, shape, &mut endpoint);
    let settings = json!({
        "servers": [{ "address": endpoint, "port": port(rng), "password": token(rng, 16) }]
    });
    finish(rng, "trojan", settings, stream, true, true)
}

fn shadowsocks_outbound(rng: &mut Rng, methods: &[&str]) -> Value {
    let mut server = Map::new();
    server.insert("address".to_owned(), text(&host(rng)));
    server.insert("port".to_owned(), json!(port(rng)));
    server.insert("method".to_owned(), text(rng.pick(methods)));
    server.insert("password".to_owned(), text(&token(rng, 16)));
    if rng.boolean() {
        let name = token(rng, 8);
        if rng.boolean() {
            server.insert(
                "plugin".to_owned(),
                text(&format!("{name};obfs={}", token(rng, 6))),
            );
        } else {
            server.insert("plugin".to_owned(), text(&name));
        }
    }
    server.insert("uot".to_owned(), Value::Bool(rng.boolean()));

    let mut outbound = Map::new();
    if rng.boolean() {
        outbound.insert("tag".to_owned(), text(&format!("ss-{}", rng.below(1000))));
    }
    outbound.insert("protocol".to_owned(), text("shadowsocks"));
    outbound.insert(
        "settings".to_owned(),
        json!({ "servers": [Value::Object(server)] }),
    );
    outbound.insert("mux".to_owned(), mux_json(rng));
    Value::Object(outbound)
}

fn tuic_outbound(rng: &mut Rng) -> Value {
    let endpoint = host(rng);
    let server_name = if endpoint.parse::<IpAddr>().is_ok() || rng.boolean() {
        Some(format!("{}.example.com", token(rng, 8)))
    } else {
        None
    };
    let mut tls = Map::new();
    if let Some(name) = &server_name {
        tls.insert("serverName".to_owned(), text(name));
    }
    if rng.boolean() {
        tls.insert(
            "alpn".to_owned(),
            json!([*rng.pick(&["h3", "h2", "http/1.1"])]),
        );
    }
    if rng.boolean() {
        tls.insert("allowInsecure".to_owned(), Value::Bool(true));
    }
    if rng.boolean() {
        tls.insert("minVersion".to_owned(), text("1.2"));
    }
    let settings = json!({
        "address": endpoint,
        "port": port(rng),
        "uuid": uuid_string(rng),
        "password": token(rng, 16),
        "congestion_control": rng.pick(&["cubic", "new_reno", "bbr"]),
        "udp_relay_mode": rng.pick(&["native", "quic"]),
    });
    let mut outbound = Map::new();
    if rng.boolean() {
        outbound.insert("tag".to_owned(), text(&format!("tuic-{}", rng.below(1000))));
    }
    outbound.insert("protocol".to_owned(), text("tuic"));
    outbound.insert("settings".to_owned(), settings);
    outbound.insert(
        "streamSettings".to_owned(),
        json!({ "network": "tcp", "security": "tls", "tlsSettings": Value::Object(tls) }),
    );
    Value::Object(outbound)
}

fn wireguard_outbound(rng: &mut Rng) -> Value {
    let engine = base64::engine::general_purpose::STANDARD;
    let peers: Vec<Value> = (0..rng.below(3) + 1)
        .map(|_| {
            let mut peer = Map::new();
            peer.insert(
                "publicKey".to_owned(),
                text(&engine.encode(random_bytes(rng, 32))),
            );
            peer.insert(
                "endpoint".to_owned(),
                text(&format!(
                    "203.0.113.{}:{}",
                    rng.range(1, 254),
                    rng.range(1, 65535)
                )),
            );
            let allowed: Vec<Value> = (0..rng.below(3))
                .map(|_| text(rng.pick(&["0.0.0.0/0", "::/0", "10.0.0.0/8", "192.168.0.0/16"])))
                .collect();
            peer.insert("allowedIPs".to_owned(), Value::Array(allowed));
            if rng.boolean() {
                peer.insert("keepAlive".to_owned(), json!(rng.range(0, 65535)));
            }
            Value::Object(peer)
        })
        .collect();
    let mut settings = Map::new();
    settings.insert(
        "secretKey".to_owned(),
        text(&engine.encode(random_bytes(rng, 32))),
    );
    settings.insert("peers".to_owned(), Value::Array(peers));
    if rng.boolean() {
        settings.insert("mtu".to_owned(), json!(rng.range(0, 65535)));
    }
    let mut outbound = Map::new();
    if rng.boolean() {
        outbound.insert("tag".to_owned(), text(&format!("wg-{}", rng.below(1000))));
    }
    outbound.insert("protocol".to_owned(), text("wireguard"));
    outbound.insert("settings".to_owned(), Value::Object(settings));
    Value::Object(outbound)
}

fn random_outbound(rng: &mut Rng) -> Value {
    match rng.below(9) {
        0 => vless_outbound(rng),
        1 => vmess_outbound(rng),
        2 => trojan_outbound(rng),
        3 => shadowsocks_outbound(
            rng,
            &[
                "aes-128-gcm",
                "aes-256-gcm",
                "chacha20-poly1305",
                "2022-blake3-aes-128-gcm",
            ],
        ),
        4 => tuic_outbound(rng),
        5 => wireguard_outbound(rng),
        6 => json!({ "protocol": "freedom" }),
        7 => json!({ "protocol": "blackhole" }),
        _ => jwt_anytls(rng),
    }
}

/// AnyTLS: TLS is mandatory and the password must be non-empty.
fn jwt_anytls(rng: &mut Rng) -> Value {
    let endpoint = host(rng);
    let server_name = if endpoint.parse::<IpAddr>().is_ok() || rng.boolean() {
        Some(format!("{}.example.com", token(rng, 8)))
    } else {
        None
    };
    let mut tls = Map::new();
    if let Some(name) = &server_name {
        tls.insert("serverName".to_owned(), text(name));
    }
    let settings = json!({
        "servers": [{ "address": endpoint, "port": port(rng), "password": token(rng, 12) }]
    });
    let mut outbound = Map::new();
    if rng.boolean() {
        outbound.insert(
            "tag".to_owned(),
            text(&format!("anytls-{}", rng.below(1000))),
        );
    }
    outbound.insert("protocol".to_owned(), text("anytls"));
    outbound.insert("settings".to_owned(), settings);
    outbound.insert(
        "streamSettings".to_owned(),
        json!({ "network": "tcp", "security": "tls", "tlsSettings": Value::Object(tls) }),
    );
    Value::Object(outbound)
}

// ---------------------------------------------------------------------------
// Config sections
// ---------------------------------------------------------------------------

fn dns_json(rng: &mut Rng) -> Value {
    let mut dns = Map::new();
    let mut servers = Vec::new();
    for _ in 0..rng.below(4) {
        if rng.boolean() {
            servers.push(text(&format!(
                "{}.{}.{}.{}",
                rng.range(1, 223),
                rng.range(0, 255),
                rng.range(0, 255),
                rng.range(1, 255)
            )));
            continue;
        }
        let mut server = Map::new();
        server.insert(
            "address".to_owned(),
            text(rng.pick(&[
                "https://doh.example/dns-query",
                "udp://1.1.1.1:53",
                "tcp://8.8.8.8",
            ])),
        );
        if rng.boolean() {
            server.insert(
                "domains".to_owned(),
                json!([*rng.pick(&["full:example.com", "domain:example.org"])]),
            );
        }
        if rng.boolean() {
            server.insert("expectedIPs".to_owned(), json!(["10.0.0.0/8"]));
        }
        if rng.boolean() {
            server.insert("unexpectedIPs".to_owned(), json!(["10.1.0.0/16"]));
        }
        if rng.boolean() {
            server.insert("skipFallback".to_owned(), Value::Bool(true));
        }
        servers.push(Value::Object(server));
    }
    if !servers.is_empty() {
        dns.insert("servers".to_owned(), Value::Array(servers));
    }
    if rng.boolean() {
        dns.insert(
            "queryStrategy".to_owned(),
            text(rng.pick(&["UseIP", "UseIPv4", "UseIPv6", "UseSys"])),
        );
    }
    if rng.boolean() {
        dns.insert("enableParallelQuery".to_owned(), Value::Bool(true));
    }
    if rng.boolean() {
        dns.insert("serveStale".to_owned(), Value::Bool(true));
    }
    if rng.boolean() {
        dns.insert("serveExpiredTTL".to_owned(), json!(rng.range(0, 86400)));
    }
    Value::Object(dns)
}

fn routing_json(rng: &mut Rng) -> Value {
    let mut routing = Map::new();
    let mut rules = Vec::new();
    for _ in 0..rng.below(4) {
        let mut rule = Map::new();
        if rng.boolean() {
            if rng.boolean() {
                // Xray's StringList also takes a bare string.
                rule.insert(
                    "domain".to_owned(),
                    text(rng.pick(&["full:example.com", "keyword:ads", "domain:example.org"])),
                );
            } else {
                rule.insert(
                    "domain".to_owned(),
                    json!([*rng.pick(&["full:example.com", "keyword:ads", "domain:example.org"])]),
                );
            }
        }
        if rng.boolean() {
            rule.insert(
                "ip".to_owned(),
                json!([*rng.pick(&["10.0.0.0/8", "2001:db8::1"])]),
            );
        }
        if rng.boolean() {
            if rng.boolean() {
                rule.insert("port".to_owned(), json!(rng.range(1, 65535)));
            } else {
                rule.insert("port".to_owned(), text("443,8443"));
            }
        }
        if rng.boolean() {
            rule.insert(
                "network".to_owned(),
                text(rng.pick(&["tcp", "udp", "tcp,udp"])),
            );
        }
        if rng.boolean() {
            rule.insert(
                "protocol".to_owned(),
                json!([*rng.pick(&["bittorrent", "http", "tls"])]),
            );
        }
        rule.insert(
            "outboundTag".to_owned(),
            text(rng.pick(&["proxy", "direct", "block"])),
        );
        rules.push(Value::Object(rule));
    }
    if !rules.is_empty() {
        routing.insert("rules".to_owned(), Value::Array(rules));
    }
    if rng.boolean() {
        routing.insert(
            "domainStrategy".to_owned(),
            text(rng.pick(&["AsIs", "IPIfNonMatch", "IPOnDemand"])),
        );
    }
    Value::Object(routing)
}

fn geo_json(rng: &mut Rng) -> Value {
    let mut geo = Map::new();
    if rng.boolean() {
        geo.insert("geoip".to_owned(), text("/data/geoip.dat"));
    }
    if rng.boolean() {
        geo.insert("geosite".to_owned(), text("/data/geosite.dat"));
    }
    Value::Object(geo)
}

fn config_json_with(rng: &mut Rng, outbounds: Vec<Value>, sections: bool) -> Value {
    let mut root = Map::new();
    root.insert("api_version".to_owned(), json!(1));
    root.insert("outbounds".to_owned(), Value::Array(outbounds));
    if sections {
        if rng.boolean() {
            root.insert("routing".to_owned(), routing_json(rng));
        }
        if rng.boolean() {
            root.insert("geo".to_owned(), geo_json(rng));
        }
        if rng.boolean() {
            root.insert("dns".to_owned(), dns_json(rng));
        }
        if rng.boolean() {
            root.insert(
                "identity".to_owned(),
                json!({ "hwid": token(rng, 8), "mode": *rng.pick(&["auto", "custom", "preset"]) }),
            );
        }
        if rng.boolean() {
            root.insert("ipv6".to_owned(), Value::Bool(rng.boolean()));
        }
    }
    Value::Object(root)
}

fn config_json(rng: &mut Rng) -> Value {
    let count = rng.below(3);
    let outbounds: Vec<Value> = (0..count)
        .map(|index| {
            let mut outbound = random_outbound(rng);
            // Tags must be unique across outbounds; `freedom`/`blackhole` have
            // no tag field and are known by their canonical names.
            let canonical = !matches!(
                outbound.get("protocol").and_then(Value::as_str),
                Some("freedom" | "blackhole")
            );
            if canonical && let Value::Object(map) = &mut outbound {
                map.insert("tag".to_owned(), text(&format!("node-{index}")));
            }
            outbound
        })
        .collect();
    config_json_with(rng, outbounds, true)
}

// ---------------------------------------------------------------------------
// Round-trip helpers
// ---------------------------------------------------------------------------

fn outbound_round_trip(value: Value) {
    let parsed = parse_outbound_value(&value)
        .unwrap_or_else(|error| panic!("parse failed for {value}: {error}"));
    let rendered = parsed.to_xray_json();
    let reparsed = parse_outbound_value(&rendered)
        .unwrap_or_else(|error| panic!("reparse failed for {rendered} (from {value}): {error}"));
    assert_eq!(
        reparsed, parsed,
        "outbound round trip lost fields\ninput: {value}\nrendered: {rendered}"
    );
}

fn config_round_trip(value: Value) {
    let input = value.to_string();
    let parsed =
        parse_config(&input).unwrap_or_else(|error| panic!("parse failed for {input}: {error}"));
    let rendered = parsed.config.to_json();
    let rendered_text = rendered.to_string();
    let reparsed = parse_config(&rendered_text).unwrap_or_else(|error| {
        panic!("reparse failed for {rendered_text} (from {input}): {error}")
    });
    assert_eq!(
        reparsed.config, parsed.config,
        "config round trip lost fields\ninput: {input}\nrendered: {rendered_text}"
    );
}

fn check_outbound_property(seed: u64, generator: fn(&mut Rng) -> Value) {
    let mut rng = Rng::new(seed);
    for iteration in 0..ITERATIONS {
        let value = generator(&mut rng);
        let cloned = value.clone();
        if catch_unwind(AssertUnwindSafe(|| outbound_round_trip(value))).is_err() {
            panic!("failed at iteration {iteration} with input {cloned}");
        }
    }
}

fn check_config_property(seed: u64, generator: fn(&mut Rng) -> Value) {
    let mut rng = Rng::new(seed);
    for iteration in 0..ITERATIONS {
        let value = generator(&mut rng);
        let cloned = value.clone();
        if catch_unwind(AssertUnwindSafe(|| config_round_trip(value))).is_err() {
            panic!("failed at iteration {iteration} with input {cloned}");
        }
    }
}

// ---------------------------------------------------------------------------
// One property per protocol
// ---------------------------------------------------------------------------

#[test]
fn vless_round_trip_property() {
    check_outbound_property(0x51E55, vless_outbound);
}

#[test]
fn vmess_round_trip_property() {
    check_outbound_property(0x52E55, vmess_outbound);
}

#[test]
fn trojan_round_trip_property() {
    check_outbound_property(0x7207A, trojan_outbound);
}

#[test]
fn shadowsocks_aead_round_trip_property() {
    check_outbound_property(0x55AEAD, |rng| {
        shadowsocks_outbound(
            rng,
            &[
                "aes-128-gcm",
                "aes-256-gcm",
                "chacha20-poly1305",
                "xchacha20-poly1305",
            ],
        )
    });
}

#[test]
fn shadowsocks_2022_round_trip_property() {
    check_outbound_property(0x552022, |rng| {
        shadowsocks_outbound(
            rng,
            &[
                "2022-blake3-aes-128-gcm",
                "2022-blake3-aes-256-gcm",
                "2022-blake3-chacha20-poly1305",
            ],
        )
    });
}

#[test]
fn tuic_round_trip_property() {
    check_outbound_property(0x7C1C, tuic_outbound);
}

#[test]
fn wireguard_round_trip_property() {
    check_outbound_property(0x11E3, wireguard_outbound);
}

#[test]
fn anytls_round_trip_property() {
    check_outbound_property(0xA11, jwt_anytls);
}

/// Hysteria2 is not implemented by `svwin-proto`: every plausible document
/// must be rejected as `UnknownProtocol`, with the protocol in the message.
#[test]
fn hysteria2_is_rejected_with_context() {
    let mut rng = Rng::new(0x4A2);
    for _ in 0..ITERATIONS {
        let value = json!({
            "tag": format!("hy2-{}", rng.below(100)),
            "protocol": "hysteria2",
            "settings": {
                "servers": [{
                    "address": host(&mut rng),
                    "port": port(&mut rng),
                    "password": token(&mut rng, 12),
                }],
            },
            "streamSettings": {
                "security": "tls",
                "tlsSettings": { "serverName": "hy2.example.com" },
            },
        });
        let result = catch_unwind(AssertUnwindSafe(|| parse_outbound_value(&value)));
        match result {
            Ok(Err(ConfigError::UnknownProtocol { protocol, .. })) => {
                assert_eq!(protocol, "hysteria2");
            }
            Ok(Err(other)) => panic!("expected UnknownProtocol for {value}, got {other}"),
            Ok(Ok(parsed)) => panic!("hysteria2 must not parse, got {parsed:?}"),
            Err(_) => panic!("parse_outbound_value panicked on {value}"),
        }
    }
}

#[test]
fn mux_round_trip_property() {
    check_config_property(0x0D5, |rng| {
        let mut outbound = vless_outbound(rng);
        if let Value::Object(map) = &mut outbound {
            map.insert("mux".to_owned(), mux_json(rng));
        }
        config_json_with(rng, vec![outbound], false)
    });
}

#[test]
fn dns_round_trip_property() {
    check_config_property(0xD05, |rng| {
        let outbound = vless_outbound(rng);
        let mut config = config_json_with(rng, vec![outbound], false);
        if let Value::Object(map) = &mut config {
            map.insert("dns".to_owned(), dns_json(rng));
        }
        config
    });
}

#[test]
fn routing_round_trip_property() {
    check_config_property(0x207, |rng| {
        let outbound = vless_outbound(rng);
        let mut config = config_json_with(rng, vec![outbound], false);
        if let Value::Object(map) = &mut config {
            map.insert("routing".to_owned(), routing_json(rng));
            if rng.boolean() {
                map.insert("geo".to_owned(), geo_json(rng));
            }
        }
        config
    });
}

#[test]
fn whole_config_round_trip_property() {
    check_config_property(0xC0F, config_json);
}

// ---------------------------------------------------------------------------
// Invalid inputs
// ---------------------------------------------------------------------------

/// Every invalid document must come back as `Err` whose message carries the
/// failing field or value, never as a panic.
#[test]
fn invalid_configs_are_errors_with_context() {
    let cases: &[(&str, &str)] = &[
        ("not json", "$"),
        ("[]", "$"),
        ("{}", "api_version"),
        (r#"{"api_version":null}"#, "api_version"),
        (r#"{"api_version":"1"}"#, "api_version"),
        (r#"{"api_version":2}"#, "2"),
        (r#"{"api_version":1,"outbounds":{}}"#, "outbounds"),
        (
            r#"{"api_version":1,"outbounds":[{"protocol":"vless","settings":{}}]}"#,
            "vnext",
        ),
        (
            r#"{"api_version":1,"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a","port":0,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]}}]}"#,
            "port",
        ),
        (
            r#"{"api_version":1,"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a","port":1,"users":[{"id":"nope"}]}]}}]}"#,
            "id",
        ),
        (
            r#"{"api_version":1,"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a","port":1,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]},"streamSettings":{"network":"carrier-pigeon"}}]}"#,
            "network",
        ),
        (
            r#"{"api_version":1,"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a","port":1,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]},"streamSettings":{"security":"reality","realitySettings":{"publicKey":"not-base64url"}}}]}"#,
            "publicKey",
        ),
        (
            r#"{"api_version":1,"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a","port":1,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]},"streamSettings":{"security":"tls","tlsSettings":{"minVersion":"1.1"}}}]}"#,
            "minVersion",
        ),
        (
            r#"{"api_version":1,"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a","port":1,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]},"mux":{"concurrency":0}}]}"#,
            "concurrency",
        ),
        (
            r#"{"api_version":1,"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a","port":1,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]},"mux":{"xudpProxyUDP443":"maybe"}}]}"#,
            "xudpProxyUDP443",
        ),
        (
            r#"{"api_version":1,"outbounds":[{"protocol":"teleport"}]}"#,
            "teleport",
        ),
        (
            r#"{"api_version":1,"outbounds":[{"tag":"x","protocol":"freedom"},{"tag":"x","protocol":"blackhole"}]}"#,
            "x",
        ),
        (r#"{"api_version":1,"dns":{"servers":42}}"#, "dns.servers"),
        (
            r#"{"api_version":1,"routing":{"rules":[{"port":{}, "outboundTag":"p"}]}}"#,
            "routing.rules[0].port",
        ),
        (r#"{"api_version":1,"identity":"nope"}"#, "identity"),
        (r#"{"api_version":1,"ipv6":"yes"}"#, "ipv6"),
    ];

    for (input, needle) in cases {
        let result = catch_unwind(AssertUnwindSafe(|| parse_config(input)));
        match result {
            Ok(Err(error)) => {
                let message = error.to_string();
                assert!(!message.is_empty(), "empty error for {input}");
                assert!(
                    message.contains(needle),
                    "error for {input} lacks {needle:?}: {message}"
                );
            }
            Ok(Ok(_)) => panic!("expected an error for {input}"),
            Err(_) => panic!("parse_config panicked on {input}"),
        }
    }
}

fn junk(rng: &mut Rng) -> Value {
    match rng.below(9) {
        0 => Value::Null,
        1 => Value::Bool(rng.boolean()),
        2 => json!(0),
        3 => json!(-1),
        4 => json!(u64::MAX),
        5 => json!(1e308),
        6 => text(""),
        7 => Value::Array(vec![Value::Null, json!(1), text("x")]),
        _ => json!({ "unexpected": { "deep": [null, true, 1e308] } }),
    }
}

/// Replaces one random node of `value` with junk, or recurses into a child.
fn mutate(rng: &mut Rng, value: &mut Value) {
    match value {
        Value::Object(map) => {
            if !map.is_empty() && rng.below(3) == 0 {
                let key = map
                    .keys()
                    .nth(rng.below(map.len()))
                    .cloned()
                    .expect("non-empty");
                if let Some(slot) = map.get_mut(&key) {
                    if rng.boolean() {
                        *slot = junk(rng);
                    } else {
                        mutate(rng, slot);
                    }
                }
            } else {
                for child in map.values_mut() {
                    if rng.boolean() {
                        mutate(rng, child);
                    }
                }
            }
        }
        Value::Array(items) => {
            if !items.is_empty() && rng.below(2) == 0 {
                let index = rng.below(items.len());
                if rng.boolean() {
                    items[index] = junk(rng);
                } else {
                    mutate(rng, &mut items[index]);
                }
            } else {
                for child in items {
                    if rng.boolean() {
                        mutate(rng, child);
                    }
                }
            }
        }
        _ => *value = junk(rng),
    }
}

/// Mutated documents either parse (and then still round-trip) or fail with a
/// non-empty message; they never panic.
#[test]
fn mutated_outbounds_never_panic() {
    let mut rng = Rng::new(0x0D7A);
    for iteration in 0..500 {
        let mut value = random_outbound(&mut rng);
        mutate(&mut rng, &mut value);
        let cloned = value.clone();
        let result = catch_unwind(AssertUnwindSafe(|| parse_outbound_value(&value)));
        match result {
            Ok(Ok(parsed)) => {
                let rendered = parsed.to_xray_json();
                let reparsed = parse_outbound_value(&rendered).unwrap_or_else(|error| {
                    panic!("iteration {iteration}: parsed value does not round-trip: {error}\n{cloned}\n{rendered}")
                });
                assert_eq!(reparsed, parsed, "iteration {iteration}: {cloned}");
            }
            Ok(Err(error)) => {
                assert!(
                    !error.to_string().is_empty(),
                    "iteration {iteration}: {cloned}"
                );
            }
            Err(_) => panic!("iteration {iteration}: parse_outbound_value panicked on {cloned}"),
        }
    }
}

/// Same for whole configs, including the section parsers.
#[test]
fn mutated_configs_never_panic() {
    let mut rng = Rng::new(0xC0D);
    for iteration in 0..300 {
        let mut value = config_json(&mut rng);
        mutate(&mut rng, &mut value);
        let cloned = value.clone();
        let input = value.to_string();
        let result = catch_unwind(AssertUnwindSafe(|| parse_config(&input)));
        match result {
            Ok(Ok(parsed)) => {
                let rendered = parsed.config.to_json().to_string();
                let reparsed = parse_config(&rendered).unwrap_or_else(|error| {
                    panic!("iteration {iteration}: parsed config does not round-trip: {error}\n{cloned}\n{rendered}")
                });
                assert_eq!(
                    reparsed.config, parsed.config,
                    "iteration {iteration}: {cloned}"
                );
            }
            Ok(Err(error)) => {
                assert!(
                    !error.to_string().is_empty(),
                    "iteration {iteration}: {cloned}"
                );
            }
            Err(_) => panic!("iteration {iteration}: parse_config panicked on {cloned}"),
        }
    }
}

/// Tags of outbounds in a generated config are unique by construction; this
/// guards the generator itself (a duplicate would make `parse_config` fail for
/// a reason unrelated to round-tripping).
#[test]
fn generated_config_tags_are_unique() {
    let mut rng = Rng::new(0x7A65);
    for _ in 0..ITERATIONS {
        let value = config_json(&mut rng);
        let mut seen = HashSet::new();
        if let Some(items) = value.get("outbounds").and_then(Value::as_array) {
            for item in items {
                if let Some(tag) = item
                    .get("tag")
                    .and_then(Value::as_str)
                    .filter(|tag| !tag.is_empty())
                {
                    assert!(seen.insert(tag.to_owned()), "duplicate tag {tag}");
                }
            }
        }
    }
}

/// The serializer emits `api_version` and the sections a config actually has;
/// defaults stay omitted so a minimal config renders minimally.
#[test]
fn minimal_config_renders_minimally() {
    let input = r#"{"api_version":1}"#;
    let parsed = parse_config(input).expect("minimal config");
    let rendered = parsed.config.to_json();
    assert_eq!(rendered["api_version"], json!(1));
    assert!(rendered.get("outbounds").is_some());
    assert!(rendered.get("routing").is_none());
    assert!(rendered.get("dns").is_none());
    assert!(rendered.get("geo").is_none());
}
