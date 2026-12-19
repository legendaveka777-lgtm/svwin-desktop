# svwin-reality-poc

Спайк T35: REALITY-клиент на Rust поверх форка rustls
[`shaped-rustls`](https://crates.io/crates/shaped-rustls) 0.23.4600.

Отдельный crate со своим `[workspace]`: не входит в основной workspace и не
затрагивает боевые crates.

```bash
cargo build
./lab/run-lab.sh   # стенд Xray REALITY + decoy + backend, 7 проверок
```

CLI:

```
svwin-reality-poc --server HOST:PORT --pubkey BASE64URL --short-id HEX --sni NAME \
  --uuid UUID --target HOST:PORT [--path /] [--decoy-ca PEM] \
  [--expect reality|decoy|invalid] [--timeout SECS] [--no-mlkem-share] \
  [--client-version X.Y.Z] [--client-time UNIX] [--dump-hello FILE]
```

Результаты и ограничения: `docs/design/reality-poc.md`.
