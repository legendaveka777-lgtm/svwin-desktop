//! Prints the regime table as Markdown: the source of the table in
//! `docs/bench/regimes.md`.
//!
//! ```bash
//! cargo run -p svwin-transport --example regime_table
//! ```

use svwin_transport::regime::Regime;

fn main() {
    println!(
        "| regime | tcp_socket_buf | tcp_buffer_max | tcp_buffer_budget | stream_budget | max_tcp_sockets | accept | backlog | batch | max_queues | notsent_lowat | user_timeout | keepalive | rto max | preconnect | mux | pacing |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---|---:|---|");
    for regime in Regime::ALL {
        let p = regime.params();
        println!(
            "| `{regime}` | {} KiB | {} KiB | {} MiB | {} MiB | {} | {} | {} | {} | {} | {} KiB | {} s | {}/{}/{} s | {} s | {} | {} | {:?} |",
            p.tcp_socket_buf / 1024,
            p.tcp_buffer_max / 1024,
            p.tcp_buffer_budget / (1024 * 1024),
            p.stream_budget / (1024 * 1024),
            p.max_tcp_sockets,
            p.tcp_accept_queue,
            p.tcp_listen_backlog,
            p.batch,
            p.max_queues,
            p.notsent_lowat_bytes / 1024,
            p.user_timeout_ms / 1000,
            p.keepalive_idle_secs,
            p.keepalive_interval_secs,
            p.keepalive_probes,
            p.rto_max.as_secs(),
            if p.preconnect { "on" } else { "off" },
            p.mux_concurrency,
            p.pacing,
        );
    }
}
