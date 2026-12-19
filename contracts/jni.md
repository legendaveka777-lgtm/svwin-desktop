# Контракт: JNI-граница Android ↔ Rust-ядро

- Версия: 0.7.0 (draft; фиксируется после G2 MVP)
- Владелец: crate `svwin-jni`
- Стороны: `android/` (Kotlin) ↔ `crates/svwin-*` (Rust)

## Поверхность (Kotlin)

```kotlin
package su.svwin.core

object NativeCore {
    external fun version(): String
    external fun initPlatformTls(context: Context)             // 0.4.0, Android only
    external fun startVpn(fd: Int, configJson: String, protector: VpnService?): Long // handle, 0 = ошибка
    external fun stop(handle: Long)
    external fun stats(handle: Long): String                    // JSON
    external fun rebind(handle: Long, networkMtu: Int): String   // 0.13.0, T225: быстрый путь смены сети, JSON
    external fun ping(host: String, port: Int, timeoutMs: Long): Long // 0.5.0, мс или -1
    external fun pingReal(outboundJson: String, host: String, port: Int, timeoutMs: Long): String // 0.6.0, JSON
    external fun probeIpv6(outboundJson: String, host: String, port: Int, timeoutMs: Long): String // 0.10.0, JSON
    external fun speedProbe(outboundJson: String, bytes: Int, timeoutMs: Long): String // 0.11.0, JSON
    external fun speedProbeBatch(candidatesJson: String, bytes: Int, timeoutMs: Long): String // 0.11.0, JSON
    external fun banditRank(stateJson: String, keysJson: String, count: Int, seed: Long): String // 0.12.0, JSON
    external fun banditRecord(stateJson: String, key: String, success: Boolean, mbps: Double, rttMs: Double): String // 0.12.0, JSON
    external fun banditPreferred(stateJson: String, keysJson: String, nowSecs: Long): String // 0.14.0, JSON
    external fun dumpLogs(): String                            // 0.8.0, in-memory ring buffer

    // subscription-v1 (аддитивно в 0.2.0)
    external fun loadSubscription(url: String, identityJson: String): String              // JSON
    external fun parseSubscription(bodyBase64: String, headersJson: String, identityJson: String): String // JSON
}
```

## Форматы

- `configJson` — UTF-8 JSON, схема `config-v1`: `{ "api_version": 1, "ipv6": true, "mtu": 1500, "outbounds": [...], "dns": {...}, "routing": {...}, "geo": {"geoip": "<path>", "geosite": "<path>"}, "identity": {"hwid": "...", "mode": "auto|custom|preset"} }`. `ipv6` необязателен (по умолчанию `true`): `false` означает IPv4-only туннель — DNS не отдаёт AAAA, а приложение не назначает IPv6-адрес на TUN (маршрут `::/0` при этом остаётся в туннеле, чтобы IPv6 не утекал мимо VPN). `mtu` необязателен (по умолчанию 1500, допустимо 576..=65535): MTU TUN-интерфейса, который выставил embedder; ядро согласует с ним стек, кольца, MSS и квант пейсинга, поэтому значение должно совпадать с MTU, заданным `VpnService.Builder.setMtu`. `pacing` необязателен (`auto|on|off`, по умолчанию `auto`): политика пейсинга отправки — `auto` включает пейсинг на путях с RTT/потерями и снимает его на чистом канале, если он теряет >2% пропускной способности; `on`/`off` принудительно. `device_class` необязателен (`auto|phone|desktop`, по умолчанию `auto`): класс ресурсов устройства, из которого выбирается режим памяти/сокетов TUN-стека (`svwin_transport::regime::RegimeParams`); `auto` на Android всегда `phone`, на остальных системах класс определяется по RAM и числу CPU. `phone`/`desktop` фиксируют класс явно (тесты, embedder, который уже знает устройство). `geo` необязателен: локальные пути к v2ray `geoip.dat`/`geosite.dat`; файлы читаются лениво, и без них правила `geoip:`/`geosite:` не матчатся. Категории, названные правилами, декодируются при старте, поэтому ошибка файла или опечатка в коде → `IllegalArgumentException`.
- `stats` → базовые поля контракта `{"rx_bytes": <u64>, "tx_bytes": <u64>, "uptime_ms": <u64>, "active_connections": <u32>}` плюс аддитивная диагностика: `"dns_queries"`, `"dns_answered"`, `"dns_failed"`, `"udp_dropped"` (UDP без relay в сессии), `"udp_stack_dropped"` (дропы очередей/отправки netstack), `"geoip_categories"`/`"geosite_categories"` (сколько категорий geo-данных загружено к старту сессии, 0 без них), `"net_rebinds"`/`"last_rebind_ms"`/`"rebind_tunnels_dropped"`/`"quic_sockets_rebound"`/`"quic_rebind_failures"` (счётчики быстрого пути смены сети, T225/0.13.0). Потребители обязаны игнорировать неизвестные поля.
- `rebind(handle, networkMtu)` (0.13.0, T225) → JSON-отчёт `{"ok": true, "elapsed_ms": <u64>, "tunnels_dropped": <usize>, "pools_cleared": <usize>, "quic_sockets_rebound": <usize>, "quic_rebind_failures": <usize>, "network_mtu": <u32>, "rebinds": <u64>}`. Семантика: физический IP сменился под живым туннелем — ядро переоткрывает пулённые физические сокеты на месте (preconnect/mux/XHTTP-пулы сброшены, живые QUIC-эндпоинты получают новый UDP-сокет и мигрируют по RFC 9000 §9), TUN, стек и VpnService не пересоздаются; кэши TLS-resumption и тикетов VLESS-Encryption сохраняются. `networkMtu` — новый MTU линка (0 = неизвестно), только диагностика: живой TUN этим вызовом не ресайзится. Неизвестный handle → `IllegalStateException`: вызывающий обязан откатиться к полному рестарту туннеля. Старые `.so` без символа бросают `LinkageError` — тот же откат. Вызывать не с main-потока (бинды сокетов).
- Ошибки: Java-исключение (`IllegalArgumentException` / `IllegalStateException`) с текстом; объектных графов через границу нет.

### subscription-v1 (0.2.0)

`identityJson` — подмножество `identity-v1` (`docs/design/identity-subscriptions.md` §2.2):

```json
{
  "api_version": 1,
  "config": {"mode": "custom", "custom_value": "1", "preset_value": null},
  "hwid": {"master_enabled": true, "per_subscription_override": null, "cookie_mode": null},
  "device": {"android_id": null, "os_version": null, "device_model": null, "device_os": null,
             "app_version": "1.5.1"}
}
```

- `config` отсутствует → дефолт `custom` + `"1"`; `mode` — `auto`, `custom` или `preset`.
- `device.android_id` нужен только для `auto`; `device.os_version`, `device.device_model` и
  `device.device_os` (`android`/`androidtv`) уходят в Happ-совместимые заголовки `X-Ver-OS`,
  `X-Device-model`, `X-Device-OS` (`Android`/`AndroidTV`). Пустые и не-ASCII значения
  пропускаются. `device.app_version` (Android передаёт `BuildConfig.VERSION_NAME`) уходит в
  `X-App-Version`; если поле отсутствует, пустое или не header-safe, используется версия
  Rust-крейта (совместимость со старыми вызывающими).
- `api_version` опционален; если задан и не равен 1 → `IllegalArgumentException`.
- `hwid` опционален (0.6.0): `master_enabled` — глобальный мастер (дефолт `true`),
  `per_subscription_override` и `cookie_mode` — `bool` или `null` (наследовать). Неверный тип →
  `IllegalArgumentException`. `master_enabled=false` — жёсткий kill-switch (design §3.6): HWID
  не отправляется, meta и per-sub override его не включают. При включённом мастере приоритет:
  `per_subscription_override` → meta провайдера (`subscription-send-hwid-enabled`,
  `subscription-hwid-in-cookie-enable`) → отправка по умолчанию (Cookie-режим по умолчанию
  выключен).

`headersJson` — meta-заголовки ответа:

```json
{"profile-title": "Demo", "subscription-userinfo": "upload=1; download=2; total=3; expire=4"}
```

- JSON-объект имя → строка; `""` или `null` означают «заголовков нет», `null`-значения пропускаются.
- Имена регистронезависимы, значения трактуются как значения HTTP-заголовков (включая префикс `base64:`).

`bodyBase64` — base64 тела подписки: standard или URL-safe, с padding или без, ASCII-пробелы
игнорируются.

Ответ `subscription-loaded-v1`:

```json
{
  "api_version": 1,
  "identity": "1",
  "hwid": {"mode": "header", "send": true, "cookie": false},
  "meta": {
    "title": "Demo",
    "update_interval_hours": 24,
    "userinfo": {"upload": 1, "download": 2, "total": 3, "expire": 4},
    "support_url": null,
    "web_page_url": null,
    "fallback_url": null,
    "host": null,
    "subscription_send_hwid_enabled": null,
    "subscription_hwid_in_cookie_enable": null
  },
  "warnings": ["duplicate tag \"dup\" renamed to \"dup-2\""],
  "outbounds": [
    {"tag": "🇩🇪 Германия | Frankfurt", "name": "🇩🇪 Германия | Frankfurt", "protocol": "vless", "raw": {"tag": "🇩🇪 Германия | Frankfurt", "protocol": "vless", "settings": {"vnext": [{"address": "203.0.113.10", "port": 443, "users": [{"id": "…", "encryption": "none"}]}]}, "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "cdn.example.com"}}}}
  ]
}
```

- `identity` — разрешённый HWID; уходит в `X-HWID` или `Cookie`, либо не уходит никуда при
  `hwid.mode = "omit"`.
- `hwid` (0.6.0) — эффективные флаги отправки после применения `identityJson.hwid` и meta:
  `mode` = `header` (`X-HWID`), `cookie` (`Cookie`) или `omit` (HWID не отправляется),
  `send` — отправляется ли HWID вообще, `cookie` — выбран ли Cookie-канал.
  При загрузке URL HWID добавляется в заголовки запроса (`X-HWID` или `Cookie`) или не
  добавляется при `omit`; meta из URL учитывается до запроса, ответные заголовки — в `hwid`
  ответа (они важнее URL).
- `meta` — meta-параметры из заголовков; отсутствующие поля = `null`.
  `subscription_send_hwid_enabled`/`subscription_hwid_in_cookie_enable` — разобранные
  `subscription-send-hwid-enabled`/`subscription-hwid-in-cookie-enable`; неверное значение
  игнорируется (`null`).
- `warnings` — некритичные замечания пайплайна (например, переименованные дубли тегов).
- `outbounds[].tag` — итоговый уникальный тег после дедупликации; у `direct`/`block` пустой (они не адресуются).
- `outbounds[].name` — display-имя провайдера: фрагмент share-ссылки (percent-decoded,
  unicode/флаги как есть) или `remarks`/`tag`/`name` JSON-записи. Дубли имён сохраняют
  исходное имя, суффикс `-2` получает только `tag`; без имени — итоговый `tag`, а у
  `direct`/`block` (пустой `tag`) канонические `direct`/`block`.
- `outbounds[].protocol` — `vless`, `vmess`, `shadowsocks`, `trojan`, `wireguard`, `direct` или `block`.
- `outbounds[].raw` — нормализованный Xray-JSON outbound (`OutboundConfig::to_xray_json`),
  **всегда** объект, в том числе для share-ссылок; содержит итоговый `tag` и учётные данные,
  поэтому обрабатывается как секрет. `parse_outbound_value(raw)` возвращает исходный
  типизированный outbound. Типизированный outbound как объект через границу не передаётся.


Сеть: `loadSubscription` ходит только по `https://`; `http://` разрешён только для loopback
(`localhost`, `127.0.0.0/8`, `::1`) ради локальных мок-серверов в тестах. Политика загрузки
(`svwin-subscription`): таймаут 15 с, лимит тела 10 MiB, до 5 редиректов, понижение на `http`
запрещено; при редиректе на другой origin (scheme/host/port) `X-HWID`, `Cookie` и
`Authorization` вырезаются.

Потоки: `loadSubscription` блокирующий (сеть) и выполняется на процессном tokio-runtime через
`Handle::block_on`. Kotlin обязан вызывать его из фонового потока вне tokio-runtime (например,
`Dispatchers.IO`); вызов из потока внутри runtime → `IllegalStateException`, не паника.
`parseSubscription` не ходит в сеть и может вызываться с любого потока.

Ошибки subscription-вызовов (текст не содержит URL и HWID):

| Причина | Исключение |
|---|---|
| невалидный URL, base64, JSON заголовков/identity; неизвестный `api_version`; пустая или нераспознанная подписка; ошибка разрешения HWID | `IllegalArgumentException` |
| HTTP-статус ≠ 2xx; сеть/TLS/таймаут; тело больше лимита; runtime недоступен или вызов вложен в runtime | `IllegalStateException` |

### ping(host, port, timeoutMs) (0.5.0)

TCP-connect проба для списка серверов (задержка и фильтрация). Возвращает время
TCP-handshake в миллисекундах (округление вверх, минимум 1) или `-1` при таймауте,
отказе, ошибке разрешения имени/защиты сокета или невалидных аргументах
(`host` пустой, `port` вне `1..=65535`, `timeoutMs <= 0`).

- Если туннель активен, сокет пробы защищается его `protector` (как исходящие
  соединения ядра); иначе — без защиты.
- Вызов блокирующий: Kotlin запускает его из фонового потока вне tokio-runtime.
- Ошибки не бросаются: результат `-1` вместо исключения.

### pingReal(outboundJson, host, port, timeoutMs) (0.6.0)

Правдоподобная проба задержки для списка серверов. `outboundJson` — нормализованный
Xray-JSON outbound из подписки (тот же `raw`, что в `subscription-loaded-v1`);
`host`/`port` — endpoint прокси, уже извлечённый Kotlin (`OutboundEndpoint`), чтобы
TCP-baseline работал и для outbound'ов, которые ядро не умеет строить (WireGuard,
Hysteria2 и т.п.). Возвращает JSON:

```json
{"tcp_ms": 12, "real_ms": 145, "error": null, "error_kind": null}
```

- `tcp_ms` — TCP-handshake до `host:port` (как `ping`); `-1` при ошибке.
- `real_ms` — реальный путь трафика: handshake outbound'а (VLESS + TLS/REALITY,
  если настроены), VLESS-заголовок, HTTP `GET /generate_204`; время до первого
  байта ответа. `-1` при ошибке, таймауте или неподдерживаемом outbound'е.
- `error` — причина, по которой реальная проба не дала задержку (`null` при успехе).
  Невалидный JSON, нулевой таймаут и вызов из tokio-runtime возвращают `-1`/`-1`
  с текстом ошибки, без исключения.
- `error_kind` — машиночитаемый класс ошибки: `timeout`, `unsupported`, `blocked`
  или `error` (`null` при успехе). Потребители обязаны игнорировать неизвестные
  значения.
- TCP-baseline выполняется всегда, даже если outbound невалиден или не
  поддерживается; real-проба запускается только когда outbound собирается.
- Обе пробы идут параллельно под одним `timeoutMs`; сокеты защищаются protector'ом
  активного туннеля, если он есть.
- Вызов блокирующий: Kotlin запускает его из фонового потока вне tokio-runtime.

### probeIpv6(outboundJson, host, port, timeoutMs) (0.10.0)

Проба IPv6-доступа через outbound, без опоры на IPv6-адрес TUN (тот может быть
выключен). `host` — IP-литерал (в приложении `2606:4700:4700::1111`), `port` —
порт цели. Ядро открывает outbound из `outboundJson`, подключается к цели и
отправляет простой HTTP-запрос; успех — любой ответный байт HTTP-статуса
(код не важен: цель проверки — замкнутый round trip, а не 204-endpoint).
Возвращает JSON:

```json
{"ok": true, "ms": 42, "error": null}
```

- `ok` — цель ответила; `ms` — время до первого байта (округление вверх), `-1`
  при провале; `error` — причина провала (`null` при успехе).
- Невалидный JSON/адрес, нулевой таймаут и вызов из tokio-runtime возвращают
  `ok=false` с текстом в `error`, без исключения.
- Сокет защищается protector'ом активного туннеля, если он есть.
- Вызов блокирующий: Kotlin запускает его из фонового потока вне tokio-runtime.

### speedProbe(outboundJson, bytes, timeoutMs) (0.11.0)

Проба скорости скачивания через outbound одного сервера (для «авторежима»:
пинг не равен скорости). Ядро открывает outbound из `outboundJson`,
подключается к нейтральному endpoint'у `speed.cloudflare.com:80`
(`GET /__down?bytes=<bytes>`, тот же plain-HTTP приём, что у ping-пробы:
внутренний поток уже несётся зашифрованным outbound'ом), скачивает тело
целиком и считает Мбит/с по времени от открытия потока до последнего
байта тела. В запросе нет секретов: единственный параметр — размер; URL и
outbound JSON никуда не логируются и не возвращаются. Возвращает JSON:

```json
{"mbps": 32.123, "bytes": 524288, "elapsed_ms": 131, "error": null, "error_kind": null}
```

- `mbps` — скорость в мегабитах/сек (3 знака на проводе); `-1` при провале
  (невалидный/неподдерживаемый outbound, таймаут, короткое тело, не-200).
  `bytes`/`elapsed_ms` тогда `0`/`-1`.
- `error` — причина провала (`null` при успехе); `error_kind` — класс:
  `timeout`, `unsupported`, `blocked`, `cancelled` или `error` (`null`
  при успехе).
- `bytes <= 0` → размер по умолчанию (512 КиБ); слишком большой размер
  клампится до 8 МиБ на границе JNI. Нулевой `timeoutMs` и вызов из
  tokio-runtime возвращают `mbps=-1` с текстом в `error`, без исключения.
- Сокеты защищаются protector'ом активного туннеля, если он есть.
- Вызов блокирующий: Kotlin запускает его из фонового потока вне tokio-runtime.

### speedProbeBatch(candidatesJson, bytes, timeoutMs) (0.11.0)

Батч-вариант `speedProbe` для списка кандидатов: `candidatesJson` — JSON-массив
`{"tag": String, "outbound": <raw outbound object>}` (тот же нормализованный
outbound, что в `pingReal`, вложенный объектом). Не более трёх проб идут
параллельно. Возвращает JSON-массив в том же порядке:
`{"tag": ..., "mbps": ..., "bytes": ..., "elapsed_ms": ..., "error": ...,
"error_kind": ...}` — по одному элементу на кандидата; кандидат, которого
не удалось собрать, получает собственную запись с ошибкой и не валит батч.
Документ не-массив → `[]`. Вызов блокирующий, как у `speedProbe`.

### banditRank(stateJson, keysJson, count, seed) (0.12.0)

Одно решение Thompson sampling авторежима по сохранённому состоянию
`stateJson` (документ версии 1 из `banditRecord`/предыдущего вызова;
пустая строка = холодный старт). `keysJson` — JSON-массив ключей серверов
(`tag@endpoint`), `count` — сколько ключей нужно в порядке, `seed` — зёрно
сэмплера. Возвращает JSON
`{"state": String, "order": [String], "cold": Boolean}`: обновлённое
состояние для персистентности, ключи лучшими вперёд и признак того, что
данных ещё мало и нужно обычное ранжирование по пингу/скорости.
Битый `stateJson`/`keysJson` не бросает исключение: стартует холодный
селектор. Вызов не блокирующий (чистая математика).

С 0.14.0 сервер в кулдауне после живого провала пропускается, пока есть
готовый другой; если остывают все — возвращается ближайший к истечению
(кулдаун не бан). Это то же правило, что у десктопного селектора.

### banditRecord(stateJson, key, success, mbps, rttMs) (0.12.0)

Записывает одну попытку подключения в состояние бандита и возвращает
обновлённый документ. `success` различает успех и провал; `mbps`/`rttMs`
измерены только при успехе (отрицательное значение = неизвестно).
Пустой `key` оставляет состояние без изменений, битый `stateJson`
начинает новое. Исключений не бросает.

С 0.14.0 провал учитывается как живой провал сервера: posterior падает, а
arm уходит в ограниченный экспоненциальный кулдаун (60 с, ×2 за подряд,
кап 30 мин). Успех снимает кулдаун; исход добавляется только при наличии
измерения (`mbps`/`rttMs`) — голое «подключилось» не разбавляет сигнал
скорости хорошего сервера.

### banditPreferred(stateJson, keysJson, nowSecs) (0.14.0)

Детерминированный порядок предпочтения для failover: тот же posterior, но
без случайного сэмпла. `keysJson` — JSON-массив ключей, `nowSecs` — время
решения (unix-секунды) для кулдауна. Возвращает JSON
`{"order": [String], "cold": Boolean}`: не остывающие серверы первыми, затем
по среднему posterior, ничьи — в порядке входа; при остывании всех
ближайший к истечению всё равно первый. Состояние не меняется, битый вход
даёт холодный порядок без исключения.

### dumpLogs() (0.8.0)

Возвращает in-memory ring buffer диагностики ядра: последние строки уровней
info/warn/error (10 000 строк, ≤ 1 MiB; в release остаются warn/error,
SEC-PRIV-10), самые старые первыми, через `\n`. Каждая строка проходит
редакцию до записи: HWID/UUID маскируются, URL сохраняет только scheme и host,
заголовки (`Authorization`, `Cookie`, `X-HWID`) и значения ключей-секретов
заменяются на `…`. Пустая строка, если ядро ещё ничего не залогировало.
Вызов не блокирующий; ошибок не бросает (при отсутствии символа в `.so` Kotlin
получает `LinkageError`, как и для `ping`).

### initPlatformTls(context) (0.4.0)

Инициализирует системный проверяльщик сертификатов (`rustls-platform-verifier`) контекстом
приложения. Обязателен до первого TLS-соединения из нативного ядра (загрузка подписки, VLESS+TLS):
без него проверка сертификата падает с паникой внутри зависимости. Вызов идемпотентен;
`MainActivity.onCreate` и `SvWinVpnService.onCreate` передают `applicationContext`.

### protect(fd) (0.3.0)
Туннель забирает `0.0.0.0/0`, поэтому исходящие сокеты ядра (TCP к VLESS-серверу
или цели direct, UDP к DNS-upstream) обязаны быть исключены из него через
`VpnService.protect(fd)`. Иначе пакет уходит в собственный TUN, стек открывает
ещё один исходящий сокет, и соединение зацикливается.

- `protector` в `startVpn` — `VpnService`, владеющий `fd`; `null` означает «не
  защищать» и допускается только на хосте/в тестах.
- Rust вызывает `protect(int): Boolean` на каждом созданном сокете **до**
  `connect`/отправки первого байта. `false` или исключение Java → `ProtectError`:
  сокет закрывается, соединение не открывается.
- Объект `protector` удерживается global-ссылкой ровно на время жизни
  экземпляра туннеля и освобождается в `stop`.

## Правила

1. `fd` принадлежит `VpnService`: Rust читает/пишет, но не закрывает — закрывает Java.
2. Один активный `startVpn` на процесс; повторный вызов → `IllegalStateException`.
3. Вызовы потокобезопасны; `stop` идемпотентен.
4. Строки передачи — UTF-8; никаких долгоживущих local/global JNI-ссылок за пределами вызова. Исключение — global-ссылка на `protector` в `startVpn`: она живёт до `stop` (см. protect(fd)).
5. `api_version` в конфиге обязателен: Rust отказывает неизвестной мажорной версии.
6. Rust не вызывает обратно в Java (кроме явного callback-интерфейса, который появится отдельно и будет версионироваться).
7. Минимальная JNI-поверхность: всё, что можно, живёт в платформо-независимых crates и тестируется на хосте.
8. Блокирующие вызовы (`loadSubscription`) Kotlin запускает только из фонового потока вне tokio-runtime; см. subscription-v1.

## Изменения

Ломающее изменение = мажорная версия схемы + двухключевое согласование (владелец контракта + архитектор), см. ADR-процесс.

Журнал: 0.2.0 — аддитивно добавлены `loadSubscription` и `parseSubscription` (subscription-v1). 0.3.0 — `startVpn` принимает `protector: VpnService?`; ломающее изменение сигнатуры, Kotlin и Rust должны собираться вместе. 0.4.0 — аддитивно добавлен `initPlatformTls(context)` для инициализации системного TLS-верификатора. 0.5.0 — аддитивно добавлен `ping`; `subscription-loaded-v1.outbounds[]` получили `name`, а `raw` теперь всегда нормализованный Xray-JSON (не `null` для share-ссылок). 0.6.0 — аддитивно добавлен `pingReal(outboundJson, host, port, timeoutMs)` (правдоподобная проба через outbound с TCP-fallback). 0.7.0 — аддитивно: `identityJson.hwid` (мастер, per-sub override, Cookie-режим), `subscription-loaded-v1.hwid` с эффективными флагами; HWID уходит в `X-HWID`/`Cookie` заголовках запроса подписки согласно флагам. 0.8.0 — аддитивно добавлен `dumpLogs()` (кольцевой буфер диагностики с редакцией секретов). 0.9.0 — аддитивно: необязательный `config-v1.geo` с путями к `geoip.dat`/`geosite.dat`; `stats` получил `geoip_categories`/`geosite_categories`. 0.10.0 — аддитивно добавлен `probeIpv6(outboundJson, host, port, timeoutMs)` (проверка IPv6-доступа через outbound). 0.11.0 — аддитивно добавлены `speedProbe(outboundJson, bytes, timeoutMs)` и `speedProbeBatch(candidatesJson, bytes, timeoutMs)` (замер скорости скачивания через outbound; батч — не более 3 проб параллельно). 0.12.0 — аддитивно добавлены `banditRank(stateJson, keysJson, count, seed)` и `banditRecord(stateJson, key, success, mbps, rttMs)` (Thompson sampling выбора сервера в авторежиме; состояние передаётся строкой, персистентность — на стороне Kotlin).
0.13.0 — аддитивно: `rebind(handle, networkMtu)` (T225, быстрый путь смены сети: rebind пулённых сокетов и миграция QUIC без рестарта стека/TUN; откат вызывающего к полному рестарту при ошибке); `stats` получил `net_rebinds`-семейство полей.
0.14.0 — аддитивно добавлен `banditPreferred(stateJson, keysJson, nowSecs)` (детерминированный порядок failover по тому же posterior); `banditRank` учитывает кулдаун, а провал в `banditRecord` ставит ограниченный кулдаун (поведение расширено, сигнатуры не изменены).
