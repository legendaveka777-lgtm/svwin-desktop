| owner | hard | resident | kind | released by |
|---|---:|---:|---|---|
| `stack-rings` | 8 MiB | 0 | hard | idle trim of the packet rings (1 s), drop of the stack |
| `tcp-stream` | 32 MiB | 0 | hard | stream chunk drop (RAII permit) |
| `tcp-socket-pool` | 4 MiB | 0 | hard | pool drain after 1 s without reuse |
| `tcp-socket-buf` | 160 MiB | 0 | soft | TCP idle timeout / socket close |
| `udp-queues` | 8 MiB | 0 | declared | socket release after 60 s idle, queue drain |
| `mux-inbound` | 8 MiB | 0 | hard | QueuePermit drop (stream read or close) |
| `tls-buffers` | 4 MiB | 1 MiB | hard | pool cap; buffers are dropped beyond 16 idle |
| `tls-sessions` | 4 MiB | 4 MiB | cache | TTL expiry, 128 endpoints, 8 tickets each |
| `dns-cache` | 2 MiB | 2 MiB | cache | TTL expiry, 1024 entries, network change |
| `hello-templates` | 256 KiB | 256 KiB | cache | 8-entry LRU eviction |
| `routing-cache` | 2 MiB | 2 MiB | cache | TTL (60 s), LRU at 8192 entries, geo generation change |
| `preconnect` | 8 MiB | 0 | exception | TTL (30 s), take, auto gate |
| `geo` | 0 | 0 | exception | MADV_DONTNEED after index scan; process exit |
| `jemalloc` | 0 | 0 | exception | decay (dirty/muzzy pages) |
