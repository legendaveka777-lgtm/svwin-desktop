//! `svwin-desktop` command line: run, ping, bench, apps, hwid and control.

// Global allocator (T185, docs/bench/allocator.md): jemalloc by default in
// release builds; debug builds and `--no-default-features` use the system
// allocator. At most one `allocator-*` feature may be enabled.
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

// T379: jemalloc options embedded in the binary. Dirty pages are returned to
// the OS after one second instead of the ten-second default, so an idle tunnel
// drops back to its baseline RSS soon after a burst. Reuse inside the second
// still hits the dirty pages, and the 1 GiB bulk A/B in
// docs/bench/1.5-memory-v2.md shows no throughput regression.
//
// T408: `narenas:2` (default is 4 x cores = 48 here). Each arena carries its
// own metadata and extent state, which is exactly the anonymous memory an idle
// daemon holds: measured 1.88 -> 1.38 MiB idle, 8.38 -> 7.12 MiB with 500
// open flows, 3.90 -> 2.62 MiB after they close, at a neutral 1 GiB bulk
// (8 alternating A/B pairs, median ratio 0.996) - docs/bench/1.5-memory-v3.md.
#[cfg(all(feature = "allocator-jemalloc", not(debug_assertions)))]
mod jemalloc_options {
    use std::ffi::c_char;

    const CONFIG: &[u8] =
        b"narenas:2,background_thread:true,dirty_decay_ms:1000,muzzy_decay_ms:1000\0";
    // SAFETY: NUL-terminated bytes with static storage, read by jemalloc
    // before `main` as a `const char *`.
    const CONF: &c_char = unsafe { &*CONFIG.as_ptr().cast() };

    // jemalloc-sys is built with the `_rjem_` symbol prefix on this target;
    // an unprefixed build reads the plain symbol, so both are provided.
    #[unsafe(export_name = "_rjem_malloc_conf")]
    static PREFIXED: Option<&c_char> = Some(CONF);
    #[unsafe(export_name = "malloc_conf")]
    static UNPREFIXED: Option<&c_char> = Some(CONF);

    /// Purges every arena: free extents are `madvise`d back to the OS now
    /// instead of waiting for a future allocation to trigger decay. Called
    /// only when the data plane has been idle; a clean arena makes it a
    /// cheap no-op.
    pub fn purge() {
        use std::ptr;
        // `arenas.narenas` is an unsigned (u32) mallctl value.
        let mut arenas: u32 = 0;
        let mut len = std::mem::size_of::<u32>();
        // SAFETY: `arenas.narenas` is a usize; the buffer and length match.
        let status = unsafe {
            tikv_jemalloc_sys::mallctl(
                c"arenas.narenas".as_ptr(),
                ptr::addr_of_mut!(arenas).cast(),
                &mut len,
                ptr::null_mut(),
                0,
            )
        };
        if status != 0 {
            log::debug!("jemalloc: arenas.narenas failed ({status})");
            return;
        }
        for arena in 0..arenas {
            let name = std::ffi::CString::new(format!("arena.{arena}.purge"))
                .expect("no interior NUL in a mallctl name");
            // SAFETY: `arena.<i>.purge` takes no input and returns nothing.
            let status = unsafe {
                tikv_jemalloc_sys::mallctl(
                    name.as_ptr(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    0,
                )
            };
            if status != 0 {
                log::debug!("jemalloc: arena.{arena}.purge failed ({status})");
            }
        }
        log::debug!("jemalloc: purged {arenas} arenas after idle");
    }
}

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use svwin_core::bandit::ServerBandit;
use svwin_core::outbound::{NoopProtector, OutboundFactory, SharedProtector};
use svwin_core::router::Router;
use svwin_core::startup::StartupTimings;
use svwin_desktop::cli::{
    AppsArgs, AppsModeArg, BenchArgs, Cli, Command, ControlAction, ControlArgs, DEFAULT_SOCKS,
    HwidArgs, PingArgs, RunArgs,
};
use svwin_desktop::config::{self, LoadOptions, LoadedConfig};
use svwin_desktop::control::{self, ControlRequest};
use svwin_desktop::perapp;
use svwin_desktop::ping::{self as calibration, Calibrator, ProbeOptions, RealProber};
use svwin_desktop::settings::{AppsMode, Settings};
use svwin_desktop::socks5::{self, Socks5Options, Socks5Stats, bind_sharded, serve_sharded};
use svwin_desktop::subcache::SubscriptionCache;
use svwin_desktop::supervisor::{
    BanditFeedback, FailoverFeedback, FailoverOutbound, MonitorConfig, ProbePath, TrafficMeter,
    spawn_monitor,
};
use svwin_proto::config::{OutboundConfig, PreconnectMode};
use svwin_transport::regime::{DeviceClass, Regime, RegimeCache};
use tokio::sync::watch;

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(error) = cli.validate() {
        eprintln!("error: {error}");
        return ExitCode::FAILURE;
    }
    if let Err(error) = init_logging(&cli.log_level) {
        eprintln!("error: {error}");
        return ExitCode::FAILURE;
    }
    let Cli {
        workers,
        settings: settings_path,
        command,
        ..
    } = cli;
    // `hwid` and `apps` are pure settings/file work: building the
    // multi-thread tunnel runtime (up to 4 worker threads) for them only
    // slows a command that finishes in milliseconds (T291).
    match command {
        Command::Apps(args) => {
            let mut settings = load_settings(settings_path.as_deref());
            finish(apps(args, &mut settings, settings_path.as_deref()))
        }
        Command::Hwid(args) => {
            let mut settings = load_settings(settings_path.as_deref());
            finish(hwid(args, &mut settings, settings_path.as_deref()))
        }
        command => {
            // Bounded workers (T186): `min(4, cores)` unless `--workers` or
            // `SVWIN_WORKERS` says otherwise; see `svwin_core::runtime`.
            let workers = svwin_core::runtime::resolve_desktop_workers(
                workers,
                svwin_core::runtime::env_workers_override(),
                svwin_core::runtime::available_cores(),
            );
            let runtime =
                match svwin_core::runtime::build_tunnel_runtime("svwin-desktop", Some(workers)) {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        eprintln!("error: cannot create the tokio runtime: {error}");
                        return ExitCode::FAILURE;
                    }
                };
            finish(runtime.block_on(dispatch(command, settings_path.as_deref(), workers)))
        }
    }
}

fn finish(result: Result<(), Box<dyn std::error::Error>>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Settings from `--settings` or the default path.
fn load_settings(settings_path: Option<&Path>) -> Settings {
    match settings_path {
        Some(path) => Settings::load_from(path),
        None => Settings::load(),
    }
}

fn init_logging(level: &str) -> Result<(), log::SetLoggerError> {
    let mut builder = env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or(level.to_owned()),
    );
    builder.format_timestamp_millis();
    builder.try_init()
}

async fn dispatch(
    command: Command,
    settings_path: Option<&Path>,
    workers: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut timings = StartupTimings::new();
    let settings_started = Instant::now();
    let mut settings = load_settings(settings_path);
    timings.record_elapsed("settings", settings_started);
    match command {
        Command::Run(args) => run(args, &settings, settings_path, timings, workers).await,
        Command::Ping(args) => ping(args, &settings, settings_path).await,
        Command::Bench(args) => bench(args).await,
        Command::Apps(args) => apps(args, &mut settings, settings_path),
        Command::Hwid(args) => hwid(args, &mut settings, settings_path),
        Command::Control(args) => control(args).await,
    }
}

/// Saves the settings, warning instead of failing the command.
fn save_settings(settings: &Settings, path: Option<&Path>) {
    let result = match path {
        Some(path) => settings.save_to(path),
        None => settings.save(),
    };
    if let Err(error) = result {
        log::warn!("settings: cannot save: {error}");
    }
}

/// Configuration source: `--config`, else the saved subscription.
fn resolve_source(
    config: Option<String>,
    settings: &Settings,
) -> Result<String, Box<dyn std::error::Error>> {
    match config {
        Some(config) if !config.trim().is_empty() => Ok(config),
        _ => Ok(settings.subscription()?.to_owned()),
    }
}

/// HWID of the load: an explicit flag wins, otherwise the saved settings.
fn identity(
    hwid: Option<String>,
    hwid_file: Option<PathBuf>,
    settings: &Settings,
) -> Result<(Option<String>, Option<PathBuf>), Box<dyn std::error::Error>> {
    if hwid.is_none() && hwid_file.is_none() {
        let value = settings.resolve_hwid()?;
        return Ok((Some(value.as_str().to_owned()), None));
    }
    Ok((hwid, hwid_file))
}

/// Remembers the source after a successful load.
fn remember_subscription(source: &str, settings: &Settings, settings_path: Option<&Path>) {
    let source = source.trim();
    let changed = settings.subscription_url.as_deref() != Some(source);
    if !changed {
        return;
    }
    let mut updated = settings.clone();
    if updated.remember_subscription(source) {
        save_settings(&updated, settings_path);
        log::info!("subscription saved to the settings");
    }
}

/// Loads a configuration source with the CLI identity options, the saved
/// subscription `User-Agent` preferences and, optionally, the daemon protector
/// for the subscription download.
///
/// `use_cache` (T228, the `run` daemon path only): serve a subscription URL
/// from the on-disk cache immediately and refresh it in the background, so
/// startup does not wait for the provider. Explicit commands (`ping`) pass
/// `false` and always fetch fresh.
async fn load(
    args_config: &str,
    hwid: Option<String>,
    hwid_file: Option<PathBuf>,
    protector: Option<SharedProtector>,
    settings: &Settings,
    use_cache: bool,
) -> Result<LoadedConfig, Box<dyn std::error::Error>> {
    let mut options = LoadOptions {
        hwid,
        hwid_file,
        protector,
        user_agent: settings.subscription_user_agent.clone(),
        user_agents: settings.subscription_user_agents.clone(),
        ..LoadOptions::default()
    };
    if use_cache && let Some(cache) = SubscriptionCache::new_default() {
        options.cache = Some(Arc::new(cache));
        options.cache_refresh_in_background = true;
    }
    let loaded = config::load(args_config, &options).await?;
    for warning in &loaded.warnings {
        log::warn!("config: {warning}");
    }
    Ok(loaded)
}

/// Remembers the provider `User-Agent` that worked for this host, so the next
/// refresh does not repeat the fallback discovery.
fn remember_user_agent(
    source: &str,
    loaded: &LoadedConfig,
    settings: &Settings,
    settings_path: Option<&Path>,
) {
    let Some((host, agent)) = &loaded.subscription_user_agent else {
        return;
    };
    let mut updated = settings.clone();
    if updated.remember_subscription_agent(source, agent) {
        save_settings(&updated, settings_path);
        log::info!("subscription: User-Agent for {host} saved");
    }
}

/// Bandit state of `run --ping`, next to the ping cache: the same cache
/// directory, and it holds only server tags and posteriors (no secrets).
fn bandit_state_path() -> Option<PathBuf> {
    calibration::PingCache::path().map(|path| path.with_file_name("bandit.json"))
}

/// Seed of the Thompson sampler for one process: time-based in production,
/// so two runs do not repeat the same exploration order.
fn bandit_seed() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos() as u64)
}

/// Outcome of the startup server selection.
struct ServerChoice {
    /// Measured latency when the ping selector ran (the regime seed).
    rtt: Option<Duration>,
    /// Live feedback for the running tunnel: the selector state that the
    /// failover and the health monitor update, when a selector ran.
    feedback: Option<Arc<dyn FailoverFeedback>>,
}

/// Default-route selection shared by run and ping.
///
/// Returns the measured latency of the selection when `ping` ran (the
/// regime detector's first RTT sample), `None` otherwise.
///
/// `bandit_preload` (T228): the bandit state file, already loading on a
/// blocking task since before the subscription fetch — awaited here, at the
/// point of use, so the two overlap instead of adding up.
async fn choose_server(
    loaded: &mut LoadedConfig,
    server: Option<&str>,
    ping: bool,
    protector: SharedProtector,
    bandit_preload: Option<tokio::task::JoinHandle<Option<ServerBandit>>>,
) -> Result<ServerChoice, Box<dyn std::error::Error>> {
    if let Some(tag) = server {
        config::select_by_tag(&mut loaded.outbounds, tag)?;
        // The tolerant router would skip an unusable explicit choice and fall
        // back to another server; say why instead of silently ignoring it.
        if let Some(chosen) = loaded.outbounds.first() {
            OutboundFactory::new(protector.clone())
                .build(chosen)
                .map_err(|error| format!("server {tag:?} cannot be used: {error}"))?;
        }
        log::info!("server: {tag}");
        Ok(ServerChoice {
            rtt: None,
            feedback: None,
        })
    } else if ping {
        let seed = bandit_seed();
        let path = bandit_state_path();
        let mut bandit = match bandit_preload {
            Some(task) => task
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| ServerBandit::new(seed)),
            None => path
                .as_deref()
                .and_then(|path| ServerBandit::load(path, seed).ok().flatten())
                .unwrap_or_else(|| ServerBandit::new(seed)),
        };
        let selection = config::select_by_bandit(
            &mut loaded.outbounds,
            Duration::from_secs(5),
            protector,
            &mut bandit,
            config::BANDIT_TOP_CANDIDATES,
        )
        .await;
        // Persist the learned outcomes even when nothing answered: the next
        // run must not repeat the same dead candidates.
        if let Some(path) = &path {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(error) = bandit.save(path) {
                log::warn!("bandit state not saved: {error}");
            }
        }
        let selection = selection?;
        log::info!(
            "server: {} ({} ms{}, probed {}{})",
            selection.tag,
            selection.latency.as_millis().max(1),
            selection
                .mbps
                .map(|mbps| format!(", {mbps:.1} Mbit/s"))
                .unwrap_or_default(),
            selection.probed,
            if selection.from_bandit {
                ", bandit"
            } else {
                ", cold start"
            }
        );
        // The running tunnel keeps feeding the same state (T434): a dial or
        // probe failure cools the server down, a success clears it, and the
        // on-disk ping cache of a failed server is invalidated with it.
        let mut feedback = BanditFeedback::new(
            bandit,
            path.clone(),
            Arc::new(svwin_desktop::refresh::now_unix_secs),
        );
        if let Some(cache) = calibration::PingCache::path() {
            feedback = feedback.with_ping_cache(cache);
        }
        Ok(ServerChoice {
            rtt: Some(selection.latency),
            feedback: Some(Arc::new(feedback)),
        })
    } else {
        // No selector this run, but the failover can still learn from the
        // running tunnel: when a bandit state exists, keep updating it so the
        // next auto-select starts from what this session saw (T434).
        let feedback: Option<Arc<dyn FailoverFeedback>> = bandit_state_path().and_then(|path| {
            let seed = bandit_seed();
            let bandit = ServerBandit::load(&path, seed).ok().flatten()?;
            let mut feedback = BanditFeedback::new(
                bandit,
                Some(path),
                Arc::new(svwin_desktop::refresh::now_unix_secs),
            );
            if let Some(cache) = calibration::PingCache::path() {
                feedback = feedback.with_ping_cache(cache);
            }
            let feedback: Arc<dyn FailoverFeedback> = Arc::new(feedback);
            Some(feedback)
        });
        Ok(ServerChoice {
            rtt: None,
            feedback,
        })
    }
}

/// Whether the TUN path announces IPv6.
///
/// Two independent switches must agree: the configuration (`ipv6` of the
/// subscription/config document, [`LoadedConfig::ipv6`]) can forbid it - a
/// provider without IPv6 endpoints - and the user's session preference
/// (`settings.ipv6`, the GUI/CLI switch) can turn it off. The TUN mode used
/// to read the configuration alone, so the user's switch never reached it
/// (the T476 observation handed to T475); the MTU fallback inside
/// `svwin_desktop::tun::run` still applies on top of this.
fn tun_ipv6(settings_ipv6: bool, config_ipv6: bool) -> bool {
    settings_ipv6 && config_ipv6
}

/// Application list of the per-app TUN: `--split-apps FILE`, else settings.
fn split_apps(
    file: Option<&Path>,
    settings: &Settings,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let Some(file) = file else {
        return Ok(settings.tunnel_apps()?);
    };
    let apps = perapp::load_apps_file(file)
        .map_err(|error| format!("cannot read {}: {error}", file.display()))?;
    if apps.is_empty() {
        return Err(format!(
            "{} lists no applications; per-app mode needs at least one `comm` name",
            file.display()
        )
        .into());
    }
    Ok(apps)
}

/// Router plus the failover set wrapped in front of its default outbound.
struct BuiltRouter {
    router: Router,
    failover: Option<Arc<FailoverOutbound>>,
}

/// Builds the router and wraps the default outbound in the failover set.
fn build_router(
    loaded: &LoadedConfig,
    protector: SharedProtector,
    failover_enabled: bool,
    strict: bool,
    preconnect: svwin_proto::config::PreconnectMode,
    feedback: Option<Arc<dyn FailoverFeedback>>,
    selection: Option<watch::Sender<String>>,
) -> Result<BuiltRouter, Box<dyn std::error::Error>> {
    let mut router = if strict {
        Router::new_strict_with_preconnect(
            &loaded.outbounds,
            &loaded.routing,
            protector,
            preconnect,
        )?
    } else {
        Router::new_with_pacing_and_preconnect(
            &loaded.outbounds,
            &loaded.routing,
            protector,
            None,
            loaded.pacing,
            preconnect,
        )?
    };
    if !failover_enabled {
        return Ok(BuiltRouter {
            router,
            failover: None,
        });
    }
    let default_tag = router.default_tag().to_owned();
    let mut servers = Vec::new();
    for outbound in &loaded.outbounds {
        if matches!(outbound, OutboundConfig::Direct | OutboundConfig::Block) {
            continue;
        }
        if let Some(built) = router.outbound(outbound.tag()) {
            servers.push((outbound.tag().to_owned(), built));
        }
    }
    if !servers.iter().any(|(tag, _)| tag == &default_tag) {
        return Ok(BuiltRouter {
            router,
            failover: None,
        });
    }
    let mut failover = FailoverOutbound::new(servers)?;
    if let Some(feedback) = feedback {
        failover.attach_feedback(feedback);
    }
    if let Some(selection) = selection {
        failover.attach_selection(selection);
    }
    let failover = Arc::new(failover);
    router.replace_outbound(
        &default_tag,
        Arc::clone(&failover) as Arc<dyn svwin_core::outbound::Outbound>,
    );
    Ok(BuiltRouter {
        router,
        failover: Some(failover),
    })
}

async fn run(
    args: RunArgs,
    settings: &Settings,
    settings_path: Option<&Path>,
    mut timings: StartupTimings,
    workers: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let phase_started = Instant::now();
    let source = resolve_source(args.config, settings)?;
    let (hwid, hwid_file) = identity(args.hwid, args.hwid_file, settings)?;
    let socks = args.socks.unwrap_or(DEFAULT_SOCKS);
    // T228: with `--ping`, the bandit state file loads now, in parallel with
    // the subscription fetch below, instead of after it.
    let bandit_preload = if args.ping && args.server.is_none() {
        let path = bandit_state_path();
        let seed = bandit_seed();
        Some(tokio::task::spawn_blocking(move || {
            path.as_deref()
                .and_then(|path| ServerBandit::load(path, seed).ok().flatten())
        }))
    } else {
        None
    };
    // Every daemon socket must leave through the same route as the daemon:
    // TUN mode marks with its own mark, SOCKS mode marks whenever a system
    // tunnel is detected and the process may set SO_MARK.
    //
    // The TUN mark/table are chosen before the first socket exists: another
    // SvWin instance or a system VPN may already own the legacy pair, and the
    // mark is baked into every socket at creation.
    #[cfg(target_os = "linux")]
    let tun_ids = if args.tun {
        let ids = svwin_desktop::tun::select_ids(settings.tun_mark, settings.tun_table)
            .map_err(|error| format!("TUN routing ids: {error}"))?;
        log::info!(
            "TUN routing: fwmark {:#x}, table {}, rule priorities {}/{}",
            ids.mark,
            ids.table,
            ids.priorities.bypass,
            ids.priorities.tunnel
        );
        Some(ids)
    } else {
        None
    };
    let protector: SharedProtector = if args.tun {
        #[cfg(target_os = "linux")]
        {
            Arc::new(svwin_desktop::tun::MarkProtector {
                mark: tun_ids.expect("selected for TUN mode").mark,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err("TUN mode is only implemented on Linux".into());
        }
    } else {
        let access = svwin_desktop::mark::DaemonAccess::detect(settings.mark);
        access.log();
        access.protector()
    };
    // The SOCKS data plane resolves through the subscription's DNS servers
    // (T320), marked like every other daemon socket; `build_router` consumes
    // the protector below, so keep the handle the resolver needs.
    let socks_dns_protector = protector.clone();
    // The background refresher re-loads with the startup identity/options;
    // keep clones before `load` and `build_router` consume the originals.
    let refresh_hwid = hwid.clone();
    let refresh_protector = protector.clone();
    // The phase covers protector detection plus the load itself: on a cache
    // hit the load is a file read + parse, on a miss it is the provider fetch.
    let mut loaded = load(
        &source,
        hwid,
        hwid_file,
        Some(protector.clone()),
        settings,
        true,
    )
    .await?;
    timings.record_elapsed("subscription", phase_started);
    remember_subscription(&source, settings, settings_path);
    remember_user_agent(&source, &loaded, settings, settings_path);
    if loaded.outbounds.is_empty() {
        return Err("configuration has no outbound".into());
    }
    let select_started = Instant::now();
    let choice = choose_server(
        &mut loaded,
        args.server.as_deref(),
        args.ping,
        protector.clone(),
        bandit_preload,
    )
    .await?;
    let selected_rtt = choice.rtt;
    timings.record_elapsed("server-select", select_started);

    // Regime resolution: a remembered profile for this network wins (it was
    // measured on it), otherwise the latency just measured by the server
    // selection seeds the first estimate, otherwise the class baseline. The
    // device class always comes from this machine. This is the only place
    // the decision is made; everything downstream reads plain numbers.
    let regime_identity = svwin_desktop::tun::default_route_identity();
    let regime_cache = RegimeCache::from_settings(&settings.regimes);
    let device = DeviceClass::detect();
    let regime = match regime_cache.get(&regime_identity.key()) {
        Some(cached) => Regime::new(device, cached.rtt, cached.loss),
        None => selected_rtt.map_or_else(
            || Regime::baseline(device),
            |rtt| Regime::from_measurements(device, rtt, f64::NAN),
        ),
    };
    log::info!(
        "regime: {regime} ({}; device {})",
        if regime_cache.get(&regime_identity.key()).is_some() {
            "cached"
        } else if selected_rtt.is_some() {
            "measured at startup"
        } else {
            "class baseline"
        },
        device.as_str()
    );
    // `auto` preconnect follows the regime; an explicit user choice wins.
    let preconnect = match settings.preconnect {
        PreconnectMode::Auto if !regime.params().preconnect => PreconnectMode::Off,
        mode => mode,
    };
    let shutdown = shutdown_signal();
    // The failover publishes its active server here, so the background
    // refresher re-applies the server the tunnel actually uses instead of
    // the one frozen at startup (T434).
    let initial_tag = loaded
        .outbounds
        .first()
        .map(|outbound| outbound.tag().to_owned())
        .unwrap_or_default();
    let (active_tag_tx, active_tag_rx) = watch::channel(initial_tag);
    // Background subscription refresh: a refreshed snapshot replaces the
    // store only — the router built below keeps serving the startup config
    // until the next connection, so a refresh never restarts the tunnel.
    let refresh_task = if !args.no_sub_refresh && config::is_subscription_url(&source) {
        use std::sync::Mutex as StdMutex;
        let mut refresh_settings = settings.clone();
        refresh_settings.remember_subscription(&source);
        if let Some((_, agent)) = &loaded.subscription_user_agent {
            refresh_settings.remember_subscription_agent(&source, agent);
        }
        let store = Arc::new(svwin_desktop::refresh::ConfigStore::new(loaded.clone()));
        let selected_tag = args.server.clone().or_else(|| {
            loaded
                .outbounds
                .first()
                .map(|outbound| outbound.tag().to_owned())
        });
        let refresh_config = svwin_desktop::refresh::AutoRefreshConfig {
            selected_tag,
            live_tag: Some(active_tag_rx),
            ..svwin_desktop::refresh::AutoRefreshConfig::new(
                source.clone(),
                LoadOptions {
                    hwid: refresh_hwid,
                    protector: Some(refresh_protector),
                    user_agent: settings.subscription_user_agent.clone(),
                    user_agents: settings.subscription_user_agents.clone(),
                    ..LoadOptions::default()
                },
            )
        };
        Some(svwin_desktop::refresh::spawn_auto_refresh(
            store,
            refresh_config,
            Arc::new(StdMutex::new(refresh_settings)),
            settings_path.map(Path::to_owned),
            shutdown.clone(),
        ))
    } else {
        None
    };
    let router_started = Instant::now();
    let BuiltRouter { router, failover } = build_router(
        &loaded,
        protector,
        !args.no_health,
        args.strict_config,
        preconnect,
        choice.feedback,
        Some(active_tag_tx),
    )?;
    timings.record_elapsed("router", router_started);
    let default_server = router.default_tag().to_owned();
    let router = Arc::new(router);

    // The probe must take the same path as user traffic: through the local
    // SOCKS server in SOCKS mode, through the TUN in TUN mode.
    let socks_stats = Arc::new(Socks5Stats::default());
    let traffic = TrafficMeter::new();
    let bind_started = Instant::now();
    let listeners = if args.tun {
        None
    } else {
        // Bound before the monitor so its first probe can use it. With
        // `--reuseport` this is one SO_REUSEPORT socket per worker, each with
        // its own accept queue (T340).
        traffic.attach(Arc::clone(&socks_stats));
        Some(
            bind_sharded(&Socks5Options {
                listen: socks,
                reuse_port: args.reuseport,
                listeners: workers,
                ..Socks5Options::default()
            })
            .await?,
        )
    };
    if !args.tun {
        timings.record_elapsed("bind", bind_started);
    }
    // T379: return allocator pages once the data plane has been idle.
    spawn_idle_purge(shutdown.clone());
    // Ready to serve: this is the "startup complete" line the bench times.
    timings.log("cli run");
    // B1 (T379): one line with every memory owner that holds bytes, plus RSS.
    svwin_transport::memory::ledger().log_summary("startup");

    let mut health = None;
    let monitor = match (&failover, args.no_health) {
        (Some(failover), false) => {
            let config = MonitorConfig {
                interval: Duration::from_secs(args.health_interval),
                timeout: Duration::from_secs(args.health_timeout),
                path: if args.tun {
                    ProbePath::Tunnel
                } else {
                    ProbePath::Socks5(socks)
                },
                traffic: traffic.clone(),
                ..MonitorConfig::default()
            };
            let (task, snapshots) = spawn_monitor(Arc::clone(failover), config, shutdown.clone());
            log_status(snapshots.clone());
            health = Some(snapshots);
            Some(task)
        }
        _ => None,
    };

    if args.tun {
        #[cfg(target_os = "linux")]
        {
            let apps = split_apps(args.split_apps.as_deref(), settings)?;
            let control_socket = args.control_socket.or_else(control::default_socket_path);
            let ids = tun_ids.expect("selected for TUN mode");
            let options = svwin_desktop::tun::TunOptions {
                mark: ids.mark,
                table: ids.table,
                priorities: ids.priorities,
                ipv6: tun_ipv6(settings.ipv6, loaded.ipv6),
                mtu: settings.mtu,
                traffic: Some(traffic),
                split_apps: apps,
                control_socket,
                server: Some(default_server),
                health,
                gso: args.tun_gso.into(),
                queues: args.tun_queues,
                pacing: loaded.pacing,
                regime,
                regime_cache,
                regime_settings: settings_path.map(Path::to_owned),
                ..svwin_desktop::tun::TunOptions::default()
            };
            svwin_desktop::tun::run(&loaded, Arc::clone(&router), options, shutdown.clone())
                .await?;
        }
    } else {
        // The subscription's DNS servers, through the same resolver the TUN
        // path uses: IPIfNonMatch needs a second pass in SOCKS mode too.
        #[cfg(target_os = "linux")]
        let dns = svwin_desktop::tun::resolver_for_socks(&loaded, socks_dns_protector).await;
        #[cfg(not(target_os = "linux"))]
        let dns = {
            drop(socks_dns_protector);
            None
        };
        let options = Socks5Options {
            listen: socks,
            stats: Some(socks_stats),
            dns,
            reuse_port: args.reuseport,
            listeners: workers,
            udp_mapping: args.udp_mapping.into(),
            lazy_reply: args.socks_lazy_reply,
            ..Socks5Options::default()
        };
        log::info!("SOCKS5 listening on {socks}");
        log::info!("{}", socks5::app_proxy_hint(socks));
        serve_sharded(
            listeners.expect("bound above"),
            Arc::clone(&router),
            options,
            shutdown.clone(),
        )
        .await?;
    }

    if let Some(monitor) = monitor {
        monitor.abort();
    }
    if let Some(refresh) = refresh_task {
        refresh.abort();
    }
    Ok(())
}

/// Spawns the idle allocator purger (T379).
///
/// Every 5 s it samples the process CPU time; after 10 s of a flat sample it
/// purges jemalloc's arenas. Decay already returns most dirty pages, a purge
/// also releases the extents kept for reuse - measured in
/// `docs/bench/1.5-memory-v2.md` as the difference between ~4 MiB and the
/// ~2 MiB baseline after a 1000-flow burst. CPU time (not byte totals) is the
/// signal because idle connections carry no bytes but also cost no CPU: a
/// burst or a busy relay keeps the sample moving. A no-op without the
/// jemalloc allocator (debug builds, `--no-default-features`).
fn spawn_idle_purge(shutdown: watch::Receiver<bool>) {
    #[cfg(all(feature = "allocator-jemalloc", not(debug_assertions)))]
    tokio::spawn(async move {
        const SAMPLE: Duration = Duration::from_secs(5);
        const IDLE: Duration = Duration::from_secs(10);
        let mut last = svwin_desktop::bench::process_cpu_seconds();
        let mut idle_since = Instant::now();
        loop {
            tokio::time::sleep(SAMPLE).await;
            if *shutdown.borrow() {
                return;
            }
            let now = svwin_desktop::bench::process_cpu_seconds();
            if now == last {
                if idle_since.elapsed() >= IDLE {
                    jemalloc_options::purge();
                    idle_since = Instant::now();
                }
            } else {
                last = now;
                idle_since = Instant::now();
            }
        }
    });
    #[cfg(not(all(feature = "allocator-jemalloc", not(debug_assertions))))]
    let _ = shutdown;
}

/// Logs monitor snapshots until the channel closes.
fn log_status(mut snapshots: watch::Receiver<svwin_desktop::supervisor::MonitorSnapshot>) {
    tokio::spawn(async move {
        loop {
            let snapshot = snapshots.borrow_and_update().clone();
            let servers = snapshot
                .servers
                .iter()
                .map(|server| {
                    format!(
                        "{}={:?}{}",
                        server.tag,
                        server.health,
                        if server.active { "*" } else { "" }
                    )
                })
                .collect::<Vec<_>>()
                .join(" ");
            log::info!("servers: {servers}");
            if snapshots.changed().await.is_err() {
                return;
            }
        }
    });
}

async fn ping(
    args: PingArgs,
    settings: &Settings,
    settings_path: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let source = resolve_source(args.config, settings)?;
    let (hwid, hwid_file) = identity(args.hwid, args.hwid_file, settings)?;
    let protector = svwin_desktop::mark::DaemonAccess::detect(settings.mark).protector();
    // `ping` measures now: always fetch fresh, never serve the cache (T228).
    let mut loaded = load(&source, hwid, hwid_file, Some(protector), settings, false).await?;
    remember_user_agent(&source, &loaded, settings, settings_path);
    let outbounds: Vec<OutboundConfig> = match &args.server {
        Some(tag) => {
            config::select_by_tag(&mut loaded.outbounds, tag)?;
            vec![loaded.outbounds[0].clone()]
        }
        None => loaded.outbounds.clone(),
    };
    let options = ProbeOptions {
        timeout: Duration::from_secs(args.timeout),
        force: args.no_cache,
        ..ProbeOptions::default()
    };
    let access = calibration::probe_access(settings.mark, settings.socks_addr()).await;
    if let calibration::ProbeAccess::Unavailable(note) = &access {
        // The subscription itself loaded: list the servers, so the report
        // still answers "which servers does this provider give me" while
        // nothing can measure them.
        let servers: Vec<calibration::ServerPing> = outbounds
            .iter()
            .filter(|outbound| !matches!(outbound, OutboundConfig::Direct | OutboundConfig::Block))
            .map(|outbound| calibration::ServerPing {
                tag: outbound.tag().to_owned(),
                name: outbound.tag().to_owned(),
                country: calibration::country_code(outbound.tag()),
                tcp_ms: None,
                real_ms: None,
                error: Some("не проверен".to_owned()),
            })
            .collect();
        print_ping_table(&servers);
        println!("{note}");
        return Ok(());
    }
    if let Some(note) = access.note() {
        println!("{note}");
    }
    let runner: Arc<dyn calibration::ProbeRunner> = match &access {
        calibration::ProbeAccess::Socks(proxy) => {
            Arc::new(calibration::SocksProber::new(*proxy, None))
        }
        _ => Arc::new(RealProber::new(access.protector())),
    };
    let mut calibrator = Calibrator::new();
    let mut servers = calibrator
        .calibrate(&source, &outbounds, &options, runner)
        .await;
    if args.available {
        servers = calibration::only_available(servers);
    }
    if args.sort {
        calibration::sort_by_latency(&mut servers);
    }
    print_ping_table(&servers);
    Ok(())
}

/// Prints the calibration report as an aligned table.
fn print_ping_table(servers: &[calibration::ServerPing]) {
    let width = servers
        .iter()
        .map(|server| server.tag.chars().count())
        .max()
        .unwrap_or(3)
        .max(3);
    println!(
        "{:<width$}  {:<2}  {:>6}  {:>6}  ERROR",
        "TAG", "CC", "TCP", "REAL"
    );
    for server in servers {
        println!(
            "{:<width$}  {:<2}  {:>6}  {:>6}  {}",
            server.tag,
            server.country.as_deref().unwrap_or("--"),
            server
                .tcp_ms
                .map_or_else(|| "-".to_owned(), |ms| ms.to_string()),
            server
                .real_ms
                .map_or_else(|| "-".to_owned(), |ms| ms.to_string()),
            server.error.as_deref().unwrap_or(""),
        );
    }
}

fn apps(
    args: AppsArgs,
    settings: &mut Settings,
    settings_path: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut changed = false;
    if let Some(mode) = args.mode {
        settings.apps_mode = match mode {
            AppsModeArg::All => AppsMode::All,
            AppsModeArg::Selected => AppsMode::Selected,
        };
        changed = true;
    }
    if let Some(list) = &args.select {
        settings.set_selected_apps(list.split(','));
        settings.apps_mode = AppsMode::Selected;
        changed = true;
    }
    if args.clear {
        settings.set_selected_apps(std::iter::empty::<String>());
        changed = true;
    }
    if changed {
        save_settings(settings, settings_path);
        println!(
            "режим: {}; выбрано: {}",
            settings.apps_mode.label(),
            if settings.selected_apps.is_empty() {
                "ничего".to_owned()
            } else {
                settings.selected_apps.join(", ")
            }
        );
    }
    let selected = settings.selected_apps.clone();
    if args.all {
        let mut processes = perapp::scan_processes(Path::new("/proc"));
        processes.sort_by(|left, right| left.comm.cmp(&right.comm).then(left.pid.cmp(&right.pid)));
        for process in processes {
            let mark = if selected.iter().any(|app| app == &process.comm) {
                "[x]"
            } else {
                "[ ]"
            };
            println!("{mark} {:>7}  {}", process.pid, process.comm);
        }
        return Ok(());
    }
    let apps = perapp::list_apps(&selected);
    if apps.is_empty() {
        println!("графические приложения не найдены");
        return Ok(());
    }
    for app in apps {
        let mark = if app.selected { "[x]" } else { "[ ]" };
        let icon = app
            .icon
            .as_deref()
            .map_or_else(String::new, |icon| format!("  {}", icon.display()));
        println!(
            "{mark} {:>7}  {:<28} {}{icon}",
            app.pid, app.display_name, app.comm
        );
    }
    Ok(())
}

fn hwid(
    args: HwidArgs,
    settings: &mut Settings,
    settings_path: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut changed = false;
    if args.auto {
        settings.reset_hwid_to_auto();
        changed = true;
    }
    if let Some(value) = &args.custom {
        settings.set_custom_hwid(value)?;
        changed = true;
    }
    if let Some(value) = &args.preset {
        if value.trim().is_empty() {
            return Err("--preset must not be empty".into());
        }
        settings.set_preset_hwid(value);
        changed = true;
    }
    if changed {
        save_settings(settings, settings_path);
    }
    let masked = settings
        .masked_hwid()
        .unwrap_or_else(|| "недоступен".to_owned());
    println!("режим: {}", settings.hwid_mode.label());
    println!("HWID:  {masked}");
    let path = settings_path
        .map(Path::to_owned)
        .or_else(Settings::config_path);
    if let Some(path) = path {
        println!("файл:  {}", path.display());
    }
    Ok(())
}

async fn control(args: ControlArgs) -> Result<(), Box<dyn std::error::Error>> {
    let path = args
        .socket
        .or_else(control::default_socket_path)
        .ok_or("control socket path is unknown: set XDG_RUNTIME_DIR or pass --socket")?;
    let request = match args.action {
        ControlAction::Status => ControlRequest::Status,
        ControlAction::AddPid { pid } => ControlRequest::AddPid(pid),
        ControlAction::RemovePid { pid } => ControlRequest::RemovePid(pid),
        ControlAction::SetApps { apps } => ControlRequest::SetApps(apps),
    };
    let status = control::request(&path, &request).await?;
    println!("{}", serde_json::to_string_pretty(&status.to_json())?);
    Ok(())
}

async fn bench(args: BenchArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.against_xray {
        let repo = match args.repo {
            Some(repo) => repo,
            None => std::env::current_dir()?,
        };
        svwin_desktop::bench::run_xray_harness(&repo, &args.sizes, args.xray_runs)?;
        return Ok(());
    }
    let protector: SharedProtector = Arc::new(NoopProtector);
    let router = Router::new(&[OutboundConfig::Direct], &Default::default(), protector)?;
    let report = svwin_desktop::bench::socks_bench(
        Arc::new(router),
        args.mib * 1024 * 1024,
        args.runs,
        Socks5Options::default(),
    )
    .await?;
    print!("{}", report.to_markdown());
    Ok(())
}

/// Resolves when SIGINT or SIGTERM arrives; the receiver is handed to the
/// data plane.
fn shutdown_signal() -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            let mut term =
                match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                    Ok(signal) => signal,
                    Err(error) => {
                        log::warn!("cannot listen for SIGTERM: {error}");
                        let _ = tokio::signal::ctrl_c().await;
                        let _ = tx.send(true);
                        return;
                    }
                };
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        log::info!("shutdown requested");
        let _ = tx.send(true);
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::tun_ipv6;

    /// The TUN IPv6 switch is the conjunction of the user's setting and the
    /// configuration: either one off means off. Before the fix only the
    /// configuration was read, so `settings.ipv6 = false` still routed IPv6.
    #[test]
    fn the_tun_ipv6_switch_needs_settings_and_config_to_agree() {
        assert!(tun_ipv6(true, true));
        assert!(
            !tun_ipv6(false, true),
            "the GUI/CLI switch off must reach the TUN path"
        );
        assert!(
            !tun_ipv6(true, false),
            "a configuration without IPv6 stays off"
        );
        assert!(!tun_ipv6(false, false));
    }
}
