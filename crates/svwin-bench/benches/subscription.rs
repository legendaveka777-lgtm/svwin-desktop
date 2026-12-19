//! Микробенчмарки парсера подписок (`svwin_subscription`).
//!
//! Фикстуры - реальные форматы провайдеров: base64-обёрнутый JSON, share-список
//! из 43 строк, Clash YAML и meta-заголовки ответа. Каждая фикстура сначала
//! разбирается один раз (проверка, что она валидна), затем парсится в цикле.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use svwin_subscription::parse_subscription;

/// `base64` от JSON-массива из 10 VLESS/WS/TLS outbound-ов.
const BASE64_JSON: &str = "W3sidGFnIjoibm9kZS0xIiwicHJvdG9jb2wiOiJ2bGVzcyIsInNldHRpbmdzIjp7InZuZXh0IjpbeyJhZGRyZXNzIjoiMTk4LjUxLjEwMC4xIiwicG9ydCI6NDQzLCJ1c2VycyI6W3siaWQiOiIwMDAwMDAwMS0xMTExLTQxMTEtODExMS0xMTExMTExMTExMTEifV19XX0sInN0cmVhbVNldHRpbmdzIjp7Im5ldHdvcmsiOiJ3cyIsInNlY3VyaXR5IjoidGxzIiwidGxzU2V0dGluZ3MiOnsic2VydmVyTmFtZSI6ImNkbjAuZXhhbXBsZS5jb20ifSwid3NTZXR0aW5ncyI6eyJwYXRoIjoiL3dzMCJ9fX0seyJ0YWciOiJub2RlLTIiLCJwcm90b2NvbCI6InZsZXNzIiwic2V0dGluZ3MiOnsidm5leHQiOlt7ImFkZHJlc3MiOiIxOTguNTEuMTAwLjIiLCJwb3J0Ijo0NDMsInVzZXJzIjpbeyJpZCI6IjAwMDAwMDAyLTExMTEtNDExMS04MTExLTExMTExMTExMTExMSJ9XX1dfSwic3RyZWFtU2V0dGluZ3MiOnsibmV0d29yayI6IndzIiwic2VjdXJpdHkiOiJ0bHMiLCJ0bHNTZXR0aW5ncyI6eyJzZXJ2ZXJOYW1lIjoiY2RuMS5leGFtcGxlLmNvbSJ9LCJ3c1NldHRpbmdzIjp7InBhdGgiOiIvd3MxIn19fSx7InRhZyI6Im5vZGUtMyIsInByb3RvY29sIjoidmxlc3MiLCJzZXR0aW5ncyI6eyJ2bmV4dCI6W3siYWRkcmVzcyI6IjE5OC41MS4xMDAuMyIsInBvcnQiOjQ0MywidXNlcnMiOlt7ImlkIjoiMDAwMDAwMDMtMTExMS00MTExLTgxMTEtMTExMTExMTExMTExIn1dfV19LCJzdHJlYW1TZXR0aW5ncyI6eyJuZXR3b3JrIjoid3MiLCJzZWN1cml0eSI6InRscyIsInRsc1NldHRpbmdzIjp7InNlcnZlck5hbWUiOiJjZG4yLmV4YW1wbGUuY29tIn0sIndzU2V0dGluZ3MiOnsicGF0aCI6Ii93czIifX19LHsidGFnIjoibm9kZS00IiwicHJvdG9jb2wiOiJ2bGVzcyIsInNldHRpbmdzIjp7InZuZXh0IjpbeyJhZGRyZXNzIjoiMTk4LjUxLjEwMC40IiwicG9ydCI6NDQzLCJ1c2VycyI6W3siaWQiOiIwMDAwMDAwNC0xMTExLTQxMTEtODExMS0xMTExMTExMTExMTEifV19XX0sInN0cmVhbVNldHRpbmdzIjp7Im5ldHdvcmsiOiJ3cyIsInNlY3VyaXR5IjoidGxzIiwidGxzU2V0dGluZ3MiOnsic2VydmVyTmFtZSI6ImNkbjMuZXhhbXBsZS5jb20ifSwid3NTZXR0aW5ncyI6eyJwYXRoIjoiL3dzMyJ9fX0seyJ0YWciOiJub2RlLTUiLCJwcm90b2NvbCI6InZsZXNzIiwic2V0dGluZ3MiOnsidm5leHQiOlt7ImFkZHJlc3MiOiIxOTguNTEuMTAwLjUiLCJwb3J0Ijo0NDMsInVzZXJzIjpbeyJpZCI6IjAwMDAwMDA1LTExMTEtNDExMS04MTExLTExMTExMTExMTExMSJ9XX1dfSwic3RyZWFtU2V0dGluZ3MiOnsibmV0d29yayI6IndzIiwic2VjdXJpdHkiOiJ0bHMiLCJ0bHNTZXR0aW5ncyI6eyJzZXJ2ZXJOYW1lIjoiY2RuNC5leGFtcGxlLmNvbSJ9LCJ3c1NldHRpbmdzIjp7InBhdGgiOiIvd3M0In19fSx7InRhZyI6Im5vZGUtNiIsInByb3RvY29sIjoidmxlc3MiLCJzZXR0aW5ncyI6eyJ2bmV4dCI6W3siYWRkcmVzcyI6IjE5OC41MS4xMDAuNiIsInBvcnQiOjQ0MywidXNlcnMiOlt7ImlkIjoiMDAwMDAwMDYtMTExMS00MTExLTgxMTEtMTExMTExMTExMTExIn1dfV19LCJzdHJlYW1TZXR0aW5ncyI6eyJuZXR3b3JrIjoid3MiLCJzZWN1cml0eSI6InRscyIsInRsc1NldHRpbmdzIjp7InNlcnZlck5hbWUiOiJjZG41LmV4YW1wbGUuY29tIn0sIndzU2V0dGluZ3MiOnsicGF0aCI6Ii93czUifX19LHsidGFnIjoibm9kZS03IiwicHJvdG9jb2wiOiJ2bGVzcyIsInNldHRpbmdzIjp7InZuZXh0IjpbeyJhZGRyZXNzIjoiMTk4LjUxLjEwMC43IiwicG9ydCI6NDQzLCJ1c2VycyI6W3siaWQiOiIwMDAwMDAwNy0xMTExLTQxMTEtODExMS0xMTExMTExMTExMTEifV19XX0sInN0cmVhbVNldHRpbmdzIjp7Im5ldHdvcmsiOiJ3cyIsInNlY3VyaXR5IjoidGxzIiwidGxzU2V0dGluZ3MiOnsic2VydmVyTmFtZSI6ImNkbjYuZXhhbXBsZS5jb20ifSwid3NTZXR0aW5ncyI6eyJwYXRoIjoiL3dzNiJ9fX0seyJ0YWciOiJub2RlLTgiLCJwcm90b2NvbCI6InZsZXNzIiwic2V0dGluZ3MiOnsidm5leHQiOlt7ImFkZHJlc3MiOiIxOTguNTEuMTAwLjgiLCJwb3J0Ijo0NDMsInVzZXJzIjpbeyJpZCI6IjAwMDAwMDA4LTExMTEtNDExMS04MTExLTExMTExMTExMTExMSJ9XX1dfSwic3RyZWFtU2V0dGluZ3MiOnsibmV0d29yayI6IndzIiwic2VjdXJpdHkiOiJ0bHMiLCJ0bHNTZXR0aW5ncyI6eyJzZXJ2ZXJOYW1lIjoiY2RuNy5leGFtcGxlLmNvbSJ9LCJ3c1NldHRpbmdzIjp7InBhdGgiOiIvd3M3In19fSx7InRhZyI6Im5vZGUtOSIsInByb3RvY29sIjoidmxlc3MiLCJzZXR0aW5ncyI6eyJ2bmV4dCI6W3siYWRkcmVzcyI6IjE5OC41MS4xMDAuOSIsInBvcnQiOjQ0MywidXNlcnMiOlt7ImlkIjoiMDAwMDAwMDktMTExMS00MTExLTgxMTEtMTExMTExMTExMTExIn1dfV19LCJzdHJlYW1TZXR0aW5ncyI6eyJuZXR3b3JrIjoid3MiLCJzZWN1cml0eSI6InRscyIsInRsc1NldHRpbmdzIjp7InNlcnZlck5hbWUiOiJjZG44LmV4YW1wbGUuY29tIn0sIndzU2V0dGluZ3MiOnsicGF0aCI6Ii93czgifX19LHsidGFnIjoibm9kZS0xMCIsInByb3RvY29sIjoidmxlc3MiLCJzZXR0aW5ncyI6eyJ2bmV4dCI6W3siYWRkcmVzcyI6IjE5OC41MS4xMDAuMTAiLCJwb3J0Ijo0NDMsInVzZXJzIjpbeyJpZCI6IjAwMDAwMDEwLTExMTEtNDExMS04MTExLTExMTExMTExMTExMSJ9XX1dfSwic3RyZWFtU2V0dGluZ3MiOnsibmV0d29yayI6IndzIiwic2VjdXJpdHkiOiJ0bHMiLCJ0bHNTZXR0aW5ncyI6eyJzZXJ2ZXJOYW1lIjoiY2RuOS5leGFtcGxlLmNvbSJ9LCJ3c1NldHRpbmdzIjp7InBhdGgiOiIvd3M5In19fV0=";

/// Clash/Mihomo YAML с четырьмя типами прокси.
const CLASH_YAML: &str = r#"
port: 7890
socks-port: 7891
allow-lan: false
mode: Rule
log-level: info
proxies:
  - name: ss-hk
    type: ss
    server: hk.example.com
    port: 8388
    cipher: aes-128-gcm
    password: secret-1
    udp: true
  - name: vless-de
    type: vless
    server: de.example.com
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    servername: de.example.com
    network: ws
    ws-opts:
      path: /ws
  - name: trojan-us
    type: trojan
    server: us.example.com
    port: 8443
    password: secret-2
    sni: us.example.com
  - name: vmess-sg
    type: vmess
    server: sg.example.com
    port: 443
    uuid: 22222222-2222-4222-8222-222222222222
    alterId: 0
    cipher: auto
    tls: true
    servername: sg.example.com
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - ss-hk
      - vless-de
      - trojan-us
      - vmess-sg
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - MATCH,DIRECT
"#;

/// 43 share-строки: vless/ws/tls, trojan/tls и shadowsocks по кругу.
fn share_list(lines: usize) -> String {
    let mut body = String::new();
    for index in 0..lines {
        let octet = (index % 250) + 1;
        match index % 3 {
            0 => body.push_str(&format!(
                "vless://11111111-1111-4111-8111-111111111111@203.0.113.{octet}:443\
                 ?type=ws&security=tls&sni=cdn{index}.example.com&path=%2Fws#DE-{index}\n"
            )),
            1 => body.push_str(&format!(
                "trojan://secret-pass@203.0.114.{octet}:8443\
                 ?security=tls&sni=t{index}.example.com#US-{index}\n"
            )),
            _ => body.push_str(&format!(
                "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@203.0.115.{octet}:8388#SG-{index}\n"
            )),
        }
    }
    body
}

fn meta_headers() -> Vec<(String, String)> {
    vec![
        ("Profile-Title".to_string(), "My provider".to_string()),
        ("Profile-Update-Interval".to_string(), "12".to_string()),
        (
            "subscription-userinfo".to_string(),
            "upload=123456789; download=987654321; total=107374182400; expire=1767225600"
                .to_string(),
        ),
        (
            "support-url".to_string(),
            "https://support.example.com".to_string(),
        ),
        (
            "profile-web-page-url".to_string(),
            "https://provider.example.com".to_string(),
        ),
    ]
}

fn bench_base64_json(c: &mut Criterion) {
    let parsed = parse_subscription(BASE64_JSON.as_bytes(), &[]).expect("base64 JSON parses");
    assert_eq!(parsed.items.len(), 10, "fixture has 10 outbounds");
    c.bench_function("subscription_parse_base64_json_10", |b| {
        b.iter(|| {
            black_box(
                parse_subscription(black_box(BASE64_JSON.as_bytes()), &[]).expect("base64 JSON"),
            )
        })
    });
}

fn bench_share_list(c: &mut Criterion) {
    let body = share_list(43);
    let parsed = parse_subscription(body.as_bytes(), &[]).expect("share list parses");
    assert_eq!(parsed.items.len(), 43, "fixture has 43 share links");
    c.bench_function("subscription_parse_share_list_43", |b| {
        b.iter(|| {
            black_box(parse_subscription(black_box(body.as_bytes()), &[]).expect("share list"))
        })
    });
}

fn bench_clash_yaml(c: &mut Criterion) {
    let parsed = parse_subscription(CLASH_YAML.as_bytes(), &[]).expect("Clash YAML parses");
    assert_eq!(parsed.items.len(), 4, "fixture has 4 Clash proxies");
    c.bench_function("subscription_parse_clash_yaml_4", |b| {
        b.iter(|| {
            black_box(
                parse_subscription(black_box(CLASH_YAML.as_bytes()), &[]).expect("Clash YAML"),
            )
        })
    });
}

fn bench_meta_headers(c: &mut Criterion) {
    let body = "vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443\
                ?security=tls&sni=cdn.example.com#DE-1\n";
    let headers = meta_headers();
    let parsed = parse_subscription(body.as_bytes(), &headers).expect("meta fixture parses");
    assert!(parsed.meta.title.is_some(), "title header is read");
    assert!(parsed.meta.userinfo.is_some(), "userinfo header is read");
    c.bench_function("subscription_parse_meta_headers", |b| {
        b.iter(|| {
            black_box(
                parse_subscription(black_box(body.as_bytes()), black_box(&headers))
                    .expect("meta headers"),
            )
        })
    });
}

criterion_group!(
    benches,
    bench_base64_json,
    bench_share_list,
    bench_clash_yaml,
    bench_meta_headers
);
criterion_main!(benches);
