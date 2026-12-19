# SvWin Desktop

VPN-клиент для Linux на собственном Rust-ядре: системный туннель (TUN) или
локальный SOCKS5/HTTP-прокси, CLI и графическое окно на egui. Ядро общее с
Android-версией — [legendaveka777-lgtm/svwin](https://github.com/legendaveka777-lgtm/svwin),
весь сетевой код собирается в этом репозитории.

Версия **1.5.3** — стабильная сборка для повседневного использования.

## Режимы работы

| Режим | Что делает | Права |
|---|---|---|
| **SOCKS5** (по умолчанию) | поднимает прокси `127.0.0.1:1080`; к нему подключаются приложения | без root |
| **TUN** (`--tun`) | создаёт системный интерфейс и направляет в туннель весь трафик машины | root |

В TUN-режиме используется policy routing: служебные соединения клиента
помечаются fwmark и не попадают в собственный туннель. При остановке
интерфейс, маршруты и DNS возвращаются в исходное состояние.

## Установка и сборка

Нужны Rust 1.91+ и Linux-заголовки для TUN.

```bash
cargo build --release -p svwin-desktop                  # CLI
cargo build --release -p svwin-desktop --features gui   # CLI + GUI (egui)
```

Из релизов можно скачать готовый архив `svwin-desktop-<версия>-linux-x86_64.tar.gz`
с бинарями `svwin-desktop` и `svwin-desktop-gui`.

## Использование

```bash
# весь трафик ПК через туннель (нужен root)
sudo svwin-desktop run --tun --config "<подписка или share-ссылка>"

# локальный SOCKS5 без root
svwin-desktop run --socks 127.0.0.1:1080 --config "<подписка>"

# замерить задержки серверов и выбрать лучший
svwin-desktop ping --config "<подписка>" --sort

# графическое окно
svwin-desktop-gui
```

CLI также умеет `bench`, `control` (управление через Unix-сокет), `apps`
(per-app split tunneling) и `hwid`. В SOCKS5-режиме приложения ходят через
туннель только если настроены на прокси (в браузере — SOCKS5 `127.0.0.1:1080`
с удалённым DNS).

## Возможности и протоколы

- VLESS (XTLS-Vision, REALITY), VMess, Trojan, Shadowsocks (AEAD и 2022),
  Hysteria2, TUIC v5, AnyTLS, naive, WireGuard, ShadowTLS v3, mKCP.
- Транспорты: TCP, WebSocket, gRPC, HTTPUpgrade, XHTTP (h1/h2), mKCP;
  TLS/REALITY поверх TCP, QUIC для Hysteria2/TUIC; mux.cool и XUDP;
  0-RTT для Hysteria2/TUIC.
- Собственный userspace TCP/IP-стек (smoltcp), TUN и UDP-relay.
- DNS UDP/TCP/DoH, sniffing HTTP/1, TLS, QUIC, HTTP/2 и BitTorrent.
- Подписки и share-ссылки, HWID-заголовок для серверов, которые его требуют.
- Health-мониторинг и автопереключение: одиночный сбой — предупреждение,
  переключение — после двух провалов подряд и только без активного трафика.
- IPv6 в туннеле, выбор сервера по реальному пингу, GUI со списком серверов,
  пингом, статусом, журналом и иконкой в трее.
- SOCKS5/HTTP-прокси, per-app маршрутизация, watchdog маршрутов, `io-uring`
  data plane на Linux, jemalloc в release-сборке.

## Реализация ядра

Ядро — Rust workspace (`edition 2024`, `rust-version 1.91`).

### Путь пакета

1. `svwin-transport::tun` читает/пишет пакеты TUN; при активном `io-uring`
   TUN и relay-сокеты обслуживаются одним кольцом на воркер: provided buffers,
   пакетные `submit`, зарегистрированные файлы, готовые completion'ы без
   future на каждый пакет (`dp2`). Кольца TUN: RX 256 слотов, TX 512, слот
   `max(2 КиБ, MTU + 64)`; кольцо `io_uring`: 128 RX/TX записей, 64
   provided-буфера (16 крупных по 16 КиБ), батчи по 32.
2. `fragment` собирает IPv4/IPv6-фрагменты до netstack (до 16 сегментов на
   датаграмму, бюджет `max_bytes` на очередь сборки) и фрагментирует IPv6 на
   выходе; `buffer`/`memory`/`shard` дают пулы буферов, бюджеты памяти и
   шардирование состояния.
3. `smoltcp 0.14` поднимает TCP/IP в userspace; соединения приложений
   становятся потоками ядра. Пределы стека: до 1024 TCP- и 1024 UDP-сокетов,
   accept-очередь 128, бюджет TCP-потоков 32 МиБ, пул сокетов 4 МиБ; при
   `delay = 0` от smoltcp цикл делает не больше 1024 немедленных поллов,
   затем ждёт 10 мс или событие TX.
4. `svwin-core::outbound` оборачивает поток в выбранный протокол, `mux`/`XUDP`
   мультиплексируют соединения поверх одного туннеля, `relay` ведёт сессии и
   учёт трафика, `router`/`routing` выбирают выход по правилам, geoip/geosite
   и приложениям. `mux.cool` v1 (`v1.mux.cool:9527`): бюджет очереди 8 МиБ,
   входная очередь 64 кадра (до 512 КиБ), concurrency 8, idle 16 с. Кэш
   решений маршрутизации — 8192 записи; доменные ключи длиннее 255 байт не
   кэшируются.
5. `pacing` (token bucket + BBR-подобный контроллер) размазывает пакетную
   отправку: окна min-RTT и max-BW, `BDP = min_rtt × max_bw`, усиление окна
   2,0 в обычном режиме, 2,25 в ProbeBW_UP и 0,5 в ProbeRtt, четыре состояния
   Startup → Drain → ProbeBw → ProbeRtt, гистерезис смены скорости 10 %.
   `regime` выбирает окна/буферы/таймауты/batching до горячего пути: 12
   профилей (2 класса устройства × 3 класса RTT с репрезентативами 15/60/200 мс
   × 2 класса потерь), окно стека 64–128 КиБ на десктопе при бюджете 32 МиБ.
   `gso` (буфер до 65 535 Б, до 64 сегментов), `zc_tx` (`MSG_ZEROCOPY`),
   `tun_mtu` и `protect` отвечают за низкоуровневую отправку, GSO/zero-copy и
   защиту сокетов от петли в TUN; `TCP_NOTSENT_LOWAT = 1 МиБ`.

### Транспорт и TLS

- `rustls 0.23.48` + `aws-lc-rs 1.19.0`, AES-GCM/ChaCha20-Poly1305; REALITY
  через `shaped-rustls 0.23.4600`: восемь профилей uTLS (Chrome 133,
  Firefox 148, Safari 26.3, iOS 14, Android 11 OkHttp, Edge 106, 360 11,
  QQ 11.1) плюс `random`/`randomized`, проверка сертификата сервера, включая
  ML-DSA-65 (1952-байтовый публичный ключ); QUIC через `quinn 0.11.12` для
  Hysteria2/TUIC.
- `dns.rs` — UDP/TCP/DoH-резолвер с кэшем: 5 с на попытку upstream и 10 с на
  цепочку, UDP-пул ≤8 на upstream, DoH h2-пул ≤2 на authority с idle 60 с,
  персистентный кэш ≤512 КиБ, TTL по умолчанию 300 с, отрицательный ≤300 с.
  `sniff.rs` — определение домена по SNI, Host, HTTP/2, QUIC и BitTorrent.
- Протоколы и конфиги вынесены в `svwin-proto`; `svwin-subscription` отвечает
  за загрузку/разбор подписок, Clash-конфигов и share-ссылок.

### Десктопный слой

`svwin-desktop` содержит CLI, egui-GUI, SOCKS5/HTTP-прокси, TUN-клиент с
policy routing и control-сокетом, settings/state-хранилище, per-app split
tunneling, route watchdog и supervisor. Это 29 Rust-файлов и ~39 тыс. строк
(`socks5.rs` ~6,6 тыс., `http_proxy.rs` ~0,7 тыс.). Сборка идёт с
`panic = "abort"` и fat LTO в release-профиле, аллокатор — jemalloc.

## Цифры и замеры

Всё снято на release-сборке под AMD Ryzen 5 8400F (6C/12T), CachyOS; машина
общая, поэтому абсолютные числа сравнимы только внутри одного окна, а
отношения устойчивее абсолютов. У каждой строки указан стенд или команда.

| Метрика | Значение | Стенд / источник |
|---|---|---|
| Простой GUI | **0 пробуждений/с** от потоков SvWin, **0 CPU-тиков за 60 с**; трей — 0 пробуждений за 65 с; движок в простое не тикает | Xvfb `:99`, release `--features gui`, снимки `/proc/<pid>/task/*/schedstat` |
| relay, loopback | **199,9 MiB/s**; roundtrip 64 КиБ p50 **0,305 мс**, p99 **0,447 мс**; **2,98 мкс CPU/пакет** | `cargo bench -p svwin-bench --bench transport_stack -- relay_throughput`, 10 с прогрев + 30 с |
| 15-минутный soak | RSS **24,7 → 24,9 МиБ** (HWM 26,9), PSS 20,5; fd 99 → 94; ≤8 потоков; **~153 MiB/s** down и up; TTFB p50 **2,2 мс** | `scripts/bench/local-soak.py`, 900 с, 40 download + 8 upload, обрывы сокетов и рестарты сервера |
| A/B soak против Xray-клиента | RSS **22,0** против **46,3 МиБ** (×2,10); потоки 8 против 18; fd 55 против 95; CPU 19,7 % против 27,1 %; TTFB p50 2,5 против 2,9 мс | 3 раунда × 60 с, чередование |
| Download, loopback против Xray REALITY+Vision | **10 228 [9 492–11 150] Мбит/с** против **8 012 [7 478–8 410]**; CPU **67,9** против **84,6 мкс/Мбит** | локальный Xray-сервер, один прогон, медиана |
| Download, живой сервер США | **34,3 Мбит/с** против **32,9** у Xray 26.10.31; CPU **2,50** против **6,56 мс/МиБ**; TTFB p50 **148** против **421 мс**; RSS **11,8** против **32,7 МиБ** | VLESS+REALITY+Vision, 8 МиБ, 5 раундов × 4 скачивания |
| TUN на живом сервере | WAN-предел **36–72 Мбит/с** по окнам; MTU 1280/1500/9000 проходят одинаковые оракулы; MTU 9000: p99 **89 мс**, 0 потерь UDP/NTP, +3–4 МиБ RSS | `scripts/bench/tun-e2e.sh`, netns + veth, FI-сервер |
| SOCKS5/HTTP inbound | внешний стресс release-демона: **53/53** проверок; HTTP-прокси **13/13** | loopback-стенд, release-бинарь |
| Rust-тесты `svwin-desktop` | **378 passed, 0 failed, 8 ignored** дважды; GUI-фильтры: control **26**, tun **58** (7 ignored) | `cargo test -p svwin-desktop --lib`, `--features gui` |
| Rust-тесты workspace | **2789 passed, 0 failed, 152 ignored** | `cargo test` по крейтам, 2026-12-17 |
| Код | **8 крейтов, 285 Rust-файлов, 289 796 строк**; **174** файла с тестами (в том числе 49 интеграционных и 29 бенчмарков) | `find crates -name '*.rs' \| wc -l`, `wc -l` |
| Release-бинарь CLI | **16 873 248 Б** | `cargo build --release -p svwin-desktop`, 2026-12-17 |
| Конфигурация сборки | edition 2024, rust-version 1.91, версия workspace 1.5.3; release: fat LTO, 1 codegen unit, `panic = "abort"`, jemalloc | `Cargo.toml` |
| Зависимости | rustls 0.23.48, shaped-rustls 0.23.4600, quinn 0.11.12, smoltcp 0.14.0, tokio 1.54.1, io-uring 0.7.17, aws-lc-rs 1.19.0, ml-dsa 0.1.3 | `Cargo.lock` |

## Структура репозитория

| Путь | Назначение |
|---|---|
| `crates/svwin-desktop` | CLI, GUI, SOCKS5/HTTP, TUN, control-сокет, настройки |
| `crates/svwin-core` | Оркестрация туннеля, relay, mux/XUDP, протоколы, router, автовыбор, health |
| `crates/svwin-transport` | TUN, smoltcp-netstack, `io-uring` data plane, pacing/regime, fragment, DNS, sniff, TLS/REALITY, WireGuard, GSO/zero-copy |
| `crates/svwin-proto` | Модели протоколов и конфигураций |
| `crates/svwin-subscription` | Подписки, Clash-конфиги, share-ссылки, редакция секретов |
| `crates/svwin-identity` | HWID и метаданные устройства |
| `crates/svwin-bench` | Criterion-бенчмарки, стенды пакетного пути и relay |

## Тесты и проверки

```bash
cargo test --workspace --locked
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
cargo deny check
```

В репозитории юнит-тесты в модулях, интеграционные наборы в `crates/*/tests/`
(стек, relay, mux, DNS, REALITY/TLS, WireGuard, RoS/подписки), property-тесты
(`proptest`) и бенчмарки `svwin-bench` (mux, relay, pacing, sniff, DNS,
QUIC congestion control, SOCKS5-путь и др.) — 174 Rust-файла с тестами
(в том числе 49 наборов в `tests/` и 29 бенчмарков). CI в
`.github/workflows/ci.yml` прогоняет fmt, clippy, тесты и `cargo deny`.

## Лицензия

Проект распространяется по лицензии **Apache License 2.0**. Полный текст — в
файле [LICENSE](LICENSE).
