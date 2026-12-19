# svwin-transport

Транспортный слой SvWin: TUN, userspace netstack, DNS, TLS и REALITY-клиент.

## REALITY: зависимость от форка `shaped-rustls`

REALITY требует управления ClientHello (фиксированные random/session id/key share,
финализатор session id), которого в stock rustls нет. Поэтому модуль
`src/reality/` использует форк rustls - `shaped-rustls`, версия запинена точно:
`=0.23.4600` (база rustls 0.23.46).

**Это неаудированный форк одного автора.** Он изолирован в `src/reality/`:
обычный TLS (`src/tls.rs`) остаётся на upstream rustls + `tokio-rustls` и никогда
не использует форк. В одном бинаре сосуществуют две версии rustls под разными
именами пакетов - это ожидаемо.

Последствия, которые нужно держать в виду:

- security-релизы rustls доходят до форка только после rebase - нужен свой
  процесс обновления и проверки diff против upstream;
- `cargo audit` не сопоставит RustSec-advisories с пакетом `shaped-rustls`;
  аудит базовой версии rustls нужно делать отдельно;
- лицензия форка: `Apache-2.0 OR ISC OR MIT`.

Протокольная часть и результаты спайка: `docs/design/reality.md` и
`docs/design/reality-poc.md`.
