//! `svwin-desktop-gui`: the egui desktop window.

// Global allocator (T185, docs/bench/allocator.md): same selection as the
// CLI binary — jemalloc by default in release builds, system otherwise.
#[cfg(all(feature = "allocator-mimalloc", feature = "allocator-jemalloc"))]
compile_error!("enable at most one allocator-* feature");
#[cfg(all(feature = "allocator-mimalloc", feature = "allocator-snmalloc"))]
compile_error!("enable at most one allocator-* feature");
#[cfg(all(feature = "allocator-jemalloc", feature = "allocator-snmalloc"))]
compile_error!("enable at most one allocator-* feature");

#[cfg(all(feature = "allocator-mimalloc", not(debug_assertions)))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(feature = "allocator-jemalloc", not(debug_assertions)))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(all(feature = "allocator-snmalloc", not(debug_assertions)))]
#[global_allocator]
static GLOBAL: snmalloc_rs::SnMalloc = snmalloc_rs::SnMalloc;

/// jemalloc tunables chosen by T370 (docs/bench/1.5-memory.md): same as the
/// CLI binary in `main.rs`.
#[cfg(all(feature = "allocator-jemalloc", not(debug_assertions)))]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static MALLOC_CONF: &[u8; 70] =
    b"narenas:4,background_thread:true,dirty_decay_ms:1000,muzzy_decay_ms:0\0";

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use svwin_desktop::gui;
use svwin_desktop::gui::engine::{Command, EngineHandle, EngineOptions, Settings};

/// SvWin desktop GUI.
#[derive(Debug, Parser)]
#[command(
    name = "svwin-desktop-gui",
    version,
    about = "SvWin desktop GUI (egui): connect, servers, settings, statistics"
)]
struct Cli {
    /// Subscription URL, share link or configuration path (pre-filled).
    config: Option<String>,
    /// SOCKS5 listen port.
    #[arg(long, default_value_t = 1080)]
    socks_port: u16,
    /// Route through a TUN interface (Linux, root).
    #[arg(long)]
    tun: bool,
    /// Start the engine, print the state and exit without opening a window.
    #[arg(long)]
    smoke: bool,
    /// Render one frame, save it as a PNG and exit (visual checks).
    #[arg(long, value_name = "PATH")]
    screenshot: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp_millis()
        .init();
    let options = EngineOptions {
        subscription: cli.config,
        settings: Settings {
            socks_port: cli.socks_port,
            tun: cli.tun,
            ..Settings::default()
        },
        // Startup cache-first load (T228), beside the settings file.
        subscription_cache: svwin_desktop::subcache::SubscriptionCache::new_default().map(Arc::new),
    };
    if cli.smoke {
        return smoke(options);
    }
    match gui::run(options, cli.screenshot) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Headless check: starts the engine and prints how long it took to answer.
fn smoke(options: EngineOptions) -> ExitCode {
    let started = std::time::Instant::now();
    let engine = EngineHandle::spawn(options);
    std::thread::sleep(std::time::Duration::from_millis(10));
    let state = engine.snapshot();
    println!(
        "engine ready in {} ms: phase={:?} servers={} socks=127.0.0.1:{}",
        started.elapsed().as_millis(),
        state.phase,
        state.servers.len(),
        state.settings.socks_port
    );
    engine.send(Command::Quit);
    ExitCode::SUCCESS
}
