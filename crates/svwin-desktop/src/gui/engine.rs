//! Tunnel engine of the desktop GUI.
//!
//! The engine owns a tokio runtime on its own thread. The UI thread talks to
//! it only through [`Command`]s (an unbounded channel) and reads snapshots of
//! [`EngineState`] under a short-lived mutex: no network, DNS or file I/O ever
//! runs on the UI thread, and nothing is fetched before the user asks for it.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command as ProcessCommand, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use svwin_core::bandit::{BanditOutcome, FailureClass, ServerBandit};
use svwin_core::outbound::{NoopProtector, OutboundFactory, SharedProtector};
use svwin_core::ping::{ping_outbound, probe_target};
use svwin_core::router::Router;
use svwin_proto::config::OutboundConfig;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use super::logs::{LOG_CAPACITY, LogLevel, LogLine, RingBuffer};
use crate::config::{
    self, BANDIT_SPEED_BYTES, BANDIT_SPEED_CANDIDATES, BANDIT_SPEED_TIE_FRACTION,
    BANDIT_SPEED_TIMEOUT, BANDIT_SPEED_TTL, LoadOptions, LoadedConfig,
};
use crate::control::{self, ControlRequest, ControlStatus};
use crate::ping::{
    self as calibration, ProbeAccess, ProbeOptions, ProbeRunner, RealProber, ServerPing,
    SocksProber,
};
use crate::socks5::{self, Socks5Options, Socks5Stats};
use crate::supervisor::{
    BanditFeedback, FailoverFeedback, FailoverOutbound, Health, MonitorConfig, ProbePath,
    TrafficMeter, spawn_monitor,
};

/// Tick of a running tunnel or TUN daemon: byte counters and the daemon's
/// exit are checked once a second.
const TUN_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Period of the engine tick, or `None` when there is nothing to poll.
///
/// An idle engine (no tunnel, no TUN daemon) then sleeps on its command and
/// event channels instead of waking up four times a second: the GUI is
/// event-driven, and a wakeup that only re-reads two `None`s is pure battery
/// cost. A running tunnel needs its counters once a second; the TUN daemon
/// rides the same tick - its exit is noticed within a second, the same
/// latency as its statistics, and its control socket is asked once a second.
fn tick_period(has_tunnel: bool, has_tun: bool) -> Option<Duration> {
    (has_tunnel || has_tun).then_some(TUN_POLL_INTERVAL)
}

/// Connection state shown by the GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Tunnel off.
    Disconnected,
    /// Startup load from the subscription cache is running (T228); the
    /// tunnel stays off and the servers appear as soon as the cache parses.
    Loading,
    /// Tunnel starting.
    Connecting,
    /// A probe, a subscription load or a connectivity check is running.
    Checking,
    /// Tunnel on.
    Connected,
    /// Last action failed; the message is in [`EngineState::error`].
    Error,
}

impl Phase {
    /// Russian label of the status badge.
    pub fn label(self) -> &'static str {
        match self {
            Self::Disconnected => "Отключено",
            Self::Loading => "Загрузка",
            Self::Connecting => "Подключение",
            Self::Checking => "Проверка",
            Self::Connected => "Подключено",
            Self::Error => "Ошибка",
        }
    }

    /// Whether the tunnel is up or coming up.
    pub fn is_on(self) -> bool {
        matches!(self, Self::Connected | Self::Connecting)
    }
}

pub use crate::settings::{HwidChoice, Settings, Theme};

/// Writes a file readable by its owner only: it carries the subscription
/// token and the HWID.
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(text.as_bytes())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, text)
    }
}

/// One server row.
#[derive(Debug, Clone)]
pub struct ServerEntry {
    /// Routing tag (name from the subscription).
    pub tag: String,
    /// Protocol label (`VLESS`, `Trojan`, ...).
    pub protocol: &'static str,
    /// Last measured latency.
    pub ping_ms: Option<u64>,
    /// Last measured (or cached) download speed, Mbit/s.
    pub speed_mbps: Option<f64>,
    /// Seconds left of the bandit cooldown after a live failure.
    pub cooldown_secs: u64,
    /// Health reported by the monitor.
    pub health: Health,
    /// Whether it currently receives new connections.
    pub active: bool,
}

/// Protocol label shown in the connection details panel.
fn protocol_name(outbound: &OutboundConfig) -> &'static str {
    match outbound {
        OutboundConfig::Vless { .. } => "VLESS",
        OutboundConfig::Vmess { .. } => "VMess",
        OutboundConfig::Shadowsocks { .. } => "Shadowsocks",
        OutboundConfig::Trojan { .. } => "Trojan",
        OutboundConfig::AnyTls { .. } => "AnyTLS",
        OutboundConfig::Naive { .. } => "naive",
        OutboundConfig::Tuic { .. } => "TUIC",
        OutboundConfig::WireGuard { .. } => "WireGuard",
        OutboundConfig::Direct => "direct",
        OutboundConfig::Block => "block",
    }
}

/// Bandit state of the GUI, next to the ping cache it shares with the CLI
/// (`run --ping`): the same document, holding only server tags and
/// posteriors (no secrets).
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

/// Unix time in seconds, the clock of every bandit decision.
fn now_secs() -> u64 {
    crate::refresh::now_unix_secs()
}

/// Loads the bandit document at `path`; a missing or corrupt file is `None`.
fn load_bandit(path: Option<&Path>, seed: u64) -> Option<ServerBandit> {
    let path = path?;
    ServerBandit::load(path, seed).ok().flatten()
}

/// Persists the bandit document; the parent directory is created on demand
/// and a write error is only logged (the in-memory state keeps working).
fn save_bandit(bandit: &ServerBandit, path: Option<&Path>) {
    let Some(path) = path else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(error) = bandit.save(path) {
        log::warn!("bandit state not saved: {error}");
    }
}

/// Live feedback shared by the GUI failover and the bandit selector.
fn bandit_feedback(
    bandit: ServerBandit,
    bandit_path: Option<PathBuf>,
    ping_cache: Option<PathBuf>,
) -> Arc<dyn FailoverFeedback> {
    let mut feedback =
        BanditFeedback::new(bandit, bandit_path, Arc::new(crate::refresh::now_unix_secs));
    if let Some(path) = ping_cache {
        feedback = feedback.with_ping_cache(path);
    }
    Arc::new(feedback)
}

/// Feeds one calibration into the bandit: an answered server clears its
/// cooldown and records one success with the measured speed (when any) and
/// latency; a server that did not answer is a live failure with cooldown.
fn record_ping_outcomes(
    bandit: &mut ServerBandit,
    pings: &[ServerPing],
    speeds: &HashMap<String, f64>,
    now: u64,
) {
    for ping in pings {
        match ping.real_ms {
            Some(ms) => {
                bandit.clear_cooldown(&ping.tag);
                bandit.record(
                    &ping.tag,
                    BanditOutcome::Success {
                        mbps: speeds.get(&ping.tag).copied(),
                        rtt_ms: Some(ms as f64),
                    },
                );
            }
            None => bandit.record_live_failure(&ping.tag, FailureClass::Server, now),
        }
    }
}

/// Copies the bandit's short-lived speed memory and cooldown into the rows.
fn apply_bandit_view(servers: &mut [ServerEntry], bandit: &ServerBandit, now: u64) {
    for server in servers {
        server.speed_mbps = bandit.cached_speed(&server.tag, now, BANDIT_SPEED_TTL);
        server.cooldown_secs = bandit.cooldown_remaining(&server.tag, now);
    }
}

/// Best server by the same rule as the auto selector: a measured speed
/// beats a better ping, speeds within [`BANDIT_SPEED_TIE_FRACTION`] are tied
/// and the smallest latency wins; without any speed the smallest latency
/// wins. Servers without a ping answer never win.
fn best_server(servers: &[ServerEntry]) -> Option<String> {
    let answered: Vec<(usize, &ServerEntry)> = servers
        .iter()
        .enumerate()
        .filter(|(_, server)| server.ping_ms.is_some())
        .collect();
    if answered.is_empty() {
        return None;
    }
    let measured: Vec<(usize, &ServerEntry)> = answered
        .iter()
        .filter(|(_, server)| server.speed_mbps.is_some())
        .copied()
        .collect();
    if let Some(best) = measured
        .iter()
        .filter_map(|(_, server)| server.speed_mbps)
        .max_by(f64::total_cmp)
    {
        let threshold = best * (1.0 - BANDIT_SPEED_TIE_FRACTION);
        return measured
            .into_iter()
            .filter(|(_, server)| server.speed_mbps.unwrap_or(0.0) >= threshold)
            .min_by_key(|(index, server)| (server.ping_ms.unwrap_or(u64::MAX), *index))
            .map(|(_, server)| server.tag.clone());
    }
    answered
        .into_iter()
        .min_by_key(|(index, server)| {
            (
                u8::from(server.health != Health::Healthy),
                server.ping_ms.unwrap_or(u64::MAX),
                *index,
            )
        })
        .map(|(_, server)| server.tag.clone())
}

/// Measures the download speed of the best-pinging candidates, bounded by
/// the selector's own constants (three candidates, 8 s total budget, 5 s per
/// probe, 300 s cache). Measurements go into the bandit's speed memory.
async fn probe_speeds(
    bandit: &mut ServerBandit,
    outbounds: &[OutboundConfig],
    pings: &[ServerPing],
    protector: SharedProtector,
    now: u64,
) -> HashMap<String, f64> {
    let mut candidates: Vec<&ServerPing> =
        pings.iter().filter(|ping| ping.real_ms.is_some()).collect();
    candidates.sort_by_key(|ping| (ping.real_ms.unwrap_or(u64::MAX), ping.tag.clone()));
    let factory = OutboundFactory::new(protector);
    let mut measured = HashMap::new();
    let mut remaining = config::BANDIT_SPEED_BUDGET;
    for ping in candidates.into_iter().take(BANDIT_SPEED_CANDIDATES) {
        if let Some(mbps) = bandit.cached_speed(&ping.tag, now, BANDIT_SPEED_TTL) {
            measured.insert(ping.tag.clone(), mbps);
            continue;
        }
        if remaining.is_zero() {
            break;
        }
        let Some(outbound) = outbounds.iter().find(|outbound| outbound.tag() == ping.tag) else {
            continue;
        };
        let Ok(built) = factory.build(outbound) else {
            continue;
        };
        let started = Instant::now();
        if let Ok(mbps) = svwin_core::speed::speed_probe(
            &built as &dyn svwin_core::outbound::Outbound,
            BANDIT_SPEED_BYTES,
            BANDIT_SPEED_TIMEOUT.min(remaining),
        )
        .await
            && mbps.is_finite()
            && mbps > 0.0
        {
            bandit.remember_speed(&ping.tag, mbps, now);
            measured.insert(ping.tag.clone(), mbps);
        }
        remaining = remaining.saturating_sub(started.elapsed());
    }
    measured
}

/// Traffic counters.
#[derive(Debug, Clone, Default)]
pub struct Stats {
    /// Bytes sent into the tunnel.
    pub up_bytes: u64,
    /// Bytes received from the tunnel.
    pub down_bytes: u64,
    /// Currently open connections.
    pub active_connections: u64,
    /// Connections since connect.
    pub total_connections: u64,
    /// Time since connect.
    pub uptime: Duration,
    /// Whether the data plane answered; `false` means the GUI shows `—`
    /// instead of zeros.
    pub available: bool,
}

/// Shared snapshot of everything the GUI draws.
#[derive(Debug, Clone)]
pub struct EngineState {
    /// Connection status.
    pub phase: Phase,
    /// Message of the last failure.
    pub error: Option<String>,
    /// Subscription URL or share link typed by the user.
    pub subscription: String,
    /// Loaded servers.
    pub servers: Vec<ServerEntry>,
    /// Tag of the default server.
    pub selected: Option<String>,
    /// Settings.
    pub settings: Settings,
    /// Traffic counters.
    pub stats: Stats,
    /// Bounded event log, newest last.
    pub log: RingBuffer<LogLine>,
    /// Set by the tray: the window should come to the front.
    pub focus_requested: bool,
    /// Set on quit: the window closes.
    pub quit: bool,
    /// Result of the last connectivity check.
    pub check_result: Option<String>,
    /// Source of the loaded configuration.
    pub source: Option<String>,
    /// Hardware id sent to the subscription server.
    pub hwid: Option<String>,
    /// Non-fatal parser warnings.
    pub warnings: Vec<String>,
    /// PID of the running TUN daemon, when the whole-PC mode is up.
    pub tun_pid: Option<u32>,
    /// Server with the lowest measured latency, if any.
    pub best: Option<String>,
    /// Result of the last calibration: a note for the user, `None` before the
    /// first run.
    pub ping_note: Option<String>,
    /// Whether a calibration is running.
    pub calibrating: bool,
}

impl EngineState {
    fn new(options: &EngineOptions) -> Self {
        Self {
            phase: Phase::Disconnected,
            error: None,
            subscription: options.subscription.clone().unwrap_or_default(),
            servers: Vec::new(),
            selected: None,
            settings: options.settings.clone(),
            stats: Stats::default(),
            log: RingBuffer::new(LOG_CAPACITY),
            focus_requested: false,
            quit: false,
            check_result: None,
            source: None,
            hwid: None,
            warnings: Vec::new(),
            tun_pid: None,
            best: None,
            ping_note: None,
            calibrating: false,
        }
    }
}

/// Startup options of the GUI binary.
#[derive(Debug, Clone, Default)]
pub struct EngineOptions {
    /// Pre-filled subscription source.
    pub subscription: Option<String>,
    /// Initial settings.
    pub settings: Settings,
    /// Subscription body cache for the startup load (T228): a hit publishes
    /// the servers immediately and refreshes in the background; `None`
    /// keeps the load-always-fresh behaviour.
    pub subscription_cache: Option<Arc<crate::subcache::SubscriptionCache>>,
}

/// Commands sent by the UI or the tray to the engine.
#[derive(Debug)]
pub enum Command {
    /// Replaces the subscription field.
    SetSubscription(String),
    /// Loads the current subscription.
    Load,
    /// Startup load (T228): serve the subscription from the disk cache if
    /// one exists, then refresh it in the background; a cache miss falls
    /// back to [`Command::Load`].
    LoadCached,
    /// Makes `tag` the default server.
    SelectServer(String),
    /// Latency-probes every server.
    Probe,
    /// Starts the tunnel.
    Connect,
    /// Stops the tunnel.
    Disconnect,
    /// Connects when off, disconnects when on.
    ToggleConnect,
    /// Probes the selected server once.
    Check,
    /// Replaces the settings (boxed: one small command instead of the whole
    /// settings document inline, clippy::large_enum_variant).
    UpdateSettings(Box<Settings>),
    /// Switches between the whole-PC (TUN) and SOCKS5 modes.
    SetMode(bool),
    /// Replaces the per-app split tunneling selection.
    SetApps(Vec<String>),
    /// Clears the event log.
    ClearLog,
    /// Closes the application.
    Quit,
}

/// Wakes the UI to redraw (registered by the GUI with its egui context).
pub type RepaintCallback = Arc<dyn Fn() + Send + Sync>;

/// Handle owned by the UI thread.
#[derive(Clone)]
pub struct EngineHandle {
    commands: mpsc::UnboundedSender<Command>,
    state: Arc<Mutex<EngineState>>,
    /// Bumped (after the state lock is released) by every engine mutation:
    /// [`Self::snapshot`] reuses the cached `Arc` while it is unchanged, and
    /// the registered repaint callback fires so an idle window redraws only
    /// when something actually changed (T291).
    version: Arc<AtomicU64>,
    cached: Arc<Mutex<(u64, Arc<EngineState>)>>,
    repaint: Arc<Mutex<Option<RepaintCallback>>>,
    /// Same events as [`Self::version`], awaitable: the tray sleeps here
    /// instead of polling the version twice a second.
    changes: Arc<tokio::sync::Notify>,
}

impl EngineHandle {
    /// Starts the engine thread and its runtime.
    pub fn spawn(options: EngineOptions) -> Self {
        let (commands, receiver) = mpsc::unbounded_channel();
        let initial = EngineState::new(&options);
        let cached_snapshot = Arc::new(initial.clone());
        let state = Arc::new(Mutex::new(initial));
        let engine_state = Arc::clone(&state);
        let subscription_cache = options.subscription_cache.clone();
        let version = Arc::new(AtomicU64::new(0));
        let repaint: Arc<Mutex<Option<RepaintCallback>>> = Arc::new(Mutex::new(None));
        let changes = Arc::new(tokio::sync::Notify::new());
        let engine_version = Arc::clone(&version);
        let engine_repaint = Arc::clone(&repaint);
        let engine_changes = Arc::clone(&changes);
        std::thread::Builder::new()
            .name("svwin-engine".to_owned())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        log::error!("engine: cannot create the tokio runtime: {error}");
                        return;
                    }
                };
                runtime.block_on(
                    Engine::new(
                        receiver,
                        engine_state,
                        subscription_cache,
                        engine_version,
                        engine_repaint,
                        engine_changes,
                    )
                    .run(),
                );
            })
            .expect("engine thread");
        Self {
            commands,
            state,
            version,
            cached: Arc::new(Mutex::new((0, cached_snapshot))),
            repaint,
            changes,
        }
    }

    /// Current state as an immutable snapshot (short lock, no I/O): while the
    /// engine version is unchanged the cached `Arc` is returned as-is, so a
    /// frame that follows an input-only repaint clones nothing (T291).
    pub fn snapshot(&self) -> Arc<EngineState> {
        let version = self.version.load(Ordering::Acquire);
        {
            let cached = self
                .cached
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cached.0 == version {
                return Arc::clone(&cached.1);
            }
        }
        let cloned = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // Read the version while holding the lock: a writer bumps it only
            // after releasing the lock, so a mutation included in this clone
            // cannot be marked with a stale version.
            let version = self.version.load(Ordering::Acquire);
            let cloned = Arc::new(state.clone());
            (version, cloned)
        };
        let mut cached = self
            .cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cached.0 < cloned.0 {
            *cached = cloned;
        }
        Arc::clone(&cached.1)
    }

    /// Monotonic state version (see [`Self::snapshot`]).
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    /// Registers the callback invoked after every state mutation (the GUI
    /// passes `ctx.request_repaint`); `None` clears it.
    pub fn set_repaint_callback(&self, callback: Option<RepaintCallback>) {
        *self
            .repaint
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = callback;
    }

    /// Fires the registered repaint callback, if any. Background UI helpers
    /// (app scan, split-tunnel apply) call this when their result lands.
    pub fn wake_repaint(&self) {
        fire_repaint(&self.repaint);
    }

    /// Resolves on the next engine state change (the tray waits here instead
    /// of polling [`Self::version`]). A change that happened before the first
    /// poll is not lost: `Notify` keeps one permit.
    pub async fn wait_for_change(&self) {
        self.changes.notified().await;
    }

    /// Sends a command; never blocks the UI thread.
    pub fn send(&self, command: Command) {
        let _ = self.commands.send(command);
    }

    /// Shared state, for the tray thread.
    pub fn shared_state(&self) -> Arc<Mutex<EngineState>> {
        Arc::clone(&self.state)
    }

    /// Asks the UI to bring the window to the front (tray "show window").
    pub fn request_focus(&self) {
        {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .focus_requested = true;
        }
        self.version.fetch_add(1, Ordering::AcqRel);
        self.changes.notify_one();
        self.wake_repaint();
    }

    /// Clears the tray's "show the window" request.
    pub fn clear_focus(&self) {
        {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .focus_requested = false;
        }
        self.version.fetch_add(1, Ordering::AcqRel);
        self.changes.notify_one();
    }
}

/// Invokes the registered repaint callback outside the slot lock.
fn fire_repaint(slot: &Mutex<Option<RepaintCallback>>) {
    let callback = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(callback) = callback {
        callback();
    }
}

/// Engine-side lock on the shared state: dropping it (after the state lock
/// itself is released) bumps the version and wakes the UI (T291).
struct StateGuard<'a> {
    inner: Option<std::sync::MutexGuard<'a, EngineState>>,
    version: &'a AtomicU64,
    repaint: &'a Mutex<Option<RepaintCallback>>,
    changes: &'a tokio::sync::Notify,
}

impl std::ops::Deref for StateGuard<'_> {
    type Target = EngineState;

    fn deref(&self) -> &EngineState {
        self.inner.as_deref().expect("state guard alive")
    }
}

impl std::ops::DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut EngineState {
        self.inner.as_deref_mut().expect("state guard alive")
    }
}

impl Drop for StateGuard<'_> {
    fn drop(&mut self) {
        // Release the state lock before bumping: `snapshot()` reads the
        // version under the lock, and this order keeps that race benign.
        drop(self.inner.take());
        self.version.fetch_add(1, Ordering::AcqRel);
        // One permit: a waiter that has not polled yet still sees the change.
        self.changes.notify_one();
        fire_repaint(self.repaint);
    }
}

/// Event from a background task back to the engine loop.
enum Event {
    /// The SOCKS5/TUN data plane ended.
    DataPlane(Result<(), String>),
    /// The background subscription refresh of a `LoadCached` finished (T228).
    /// `generation` identifies the load it belongs to: a manual load that
    /// started later bumps the engine generation and this event is dropped.
    Refreshed {
        generation: u64,
        source: String,
        result: Result<Box<LoadedConfig>, String>,
    },
}

/// Handles of a running tunnel.
struct Tunnel {
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    stats: Arc<Socks5Stats>,
    started: Instant,
}

impl Tunnel {
    fn stop(self) {
        let _ = self.shutdown.send(true);
        for task in self.tasks {
            task.abort();
        }
    }
}

/// Privileged TUN daemon started through `sudo -n`.
struct TunProcess {
    child: Child,
    pid: u32,
    stderr: Arc<Mutex<String>>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl TunProcess {
    /// Starts `sudo -n <binary> run --tun --config <source>`.
    fn spawn(
        binary: &Path,
        source: &str,
        settings: Option<&Path>,
        server: Option<&str>,
        apps_file: Option<&Path>,
        control_socket: Option<&Path>,
    ) -> Result<Self, String> {
        let mut command = ProcessCommand::new("sudo");
        command.args(tun_arguments(
            binary,
            source,
            settings,
            server,
            apps_file,
            control_socket,
        ));
        command.stdin(Stdio::null());
        Self::spawn_command(command)
    }

    fn spawn_command(mut command: ProcessCommand) -> Result<Self, String> {
        command.stdout(Stdio::null()).stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|error| format!("не удалось запустить демон TUN: {error}"))?;
        let pid = child.id();
        let stderr = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&stderr);
        let reader = child.stderr.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut buffer = [0u8; 512];
                loop {
                    match pipe.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(length) => {
                            let text = String::from_utf8_lossy(&buffer[..length]);
                            let mut sink = sink
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            sink.push_str(&text);
                            let excess = sink.len().saturating_sub(4096);
                            if excess > 0 {
                                sink.drain(..excess);
                            }
                        }
                    }
                }
            })
        });
        Ok(Self {
            child,
            pid,
            stderr,
            reader,
        })
    }

    fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().ok().flatten()
    }

    /// Last diagnostic lines written by the daemon, prefixed with a colon.
    fn diagnostics(&mut self) -> String {
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let text = self
            .stderr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        if lines.is_empty() {
            return String::new();
        }
        let tail = lines[lines.len().saturating_sub(3)..].join("; ");
        format!(": {tail}")
    }

    /// Sends SIGTERM, waits for the daemon, then kills it if it ignores the signal.
    fn stop(&mut self) {
        #[cfg(target_os = "linux")]
        // SAFETY: `pid` is the live child spawned above; the signal does not
        // touch memory. A reaped pid returns ESRCH and is ignored.
        unsafe {
            libc::kill(self.pid as i32, libc::SIGTERM);
        }
        for _ in 0..15 {
            if self.exited().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if self.exited().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl Drop for TunProcess {
    fn drop(&mut self) {
        // The engine is the only owner of the privileged daemon: when it goes
        // away (quit, or the GUI dropping the command channel) the daemon must
        // not survive as an orphaned root process holding the TUN interface,
        // routes and DNS settings. `stop` is a no-op for an exited child.
        self.stop();
    }
}

/// Command line of the privileged daemon (also used by tests).
fn tun_arguments(
    binary: &Path,
    source: &str,
    settings: Option<&Path>,
    server: Option<&str>,
    apps_file: Option<&Path>,
    control_socket: Option<&Path>,
) -> Vec<String> {
    let mut args = vec!["-n".to_owned(), binary.display().to_string()];
    if let Some(settings) = settings {
        args.push("--settings".to_owned());
        args.push(settings.display().to_string());
    }
    args.push("run".to_owned());
    args.push("--tun".to_owned());
    args.push("--log-level".to_owned());
    args.push("warn".to_owned());
    if settings.is_none() {
        args.push("--config".to_owned());
        args.push(source.to_owned());
    }
    if let Some(server) = server {
        args.push("--server".to_owned());
        args.push(server.to_owned());
    }
    if let Some(apps) = apps_file {
        args.push("--split-apps".to_owned());
        args.push(apps.display().to_string());
    }
    if let Some(socket) = control_socket {
        args.push("--control-socket".to_owned());
        args.push(socket.display().to_string());
    }
    args
}

/// Features of the `svwin-desktop` binary next to the GUI.
#[derive(Clone, Copy, Debug, Default)]
struct DaemonFeatures {
    /// `--settings`: the subscription stays out of the process list.
    settings: bool,
    /// `--split-apps` and `--control-socket`.
    split: bool,
}

/// Probes `svwin-desktop run --help` once per connect.
fn daemon_features(binary: &Path) -> DaemonFeatures {
    let output = ProcessCommand::new(binary).args(["run", "--help"]).output();
    let Ok(output) = output else {
        return DaemonFeatures::default();
    };
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    DaemonFeatures {
        settings: text.contains("--settings"),
        split: text.contains("--split-apps"),
    }
}

/// Plain list file read by the TUN daemon (`--split-apps`).
fn split_apps_path() -> Option<PathBuf> {
    Settings::config_path().map(|path| path.with_file_name("split-apps.txt"))
}

/// Settings document handed to the privileged TUN daemon.
///
/// The daemon resolves the HWID itself from `hwid.mode`/`value`/`preset` (see
/// [`Settings::from_document`]), so the identity never appears on the command
/// line. When the saved HWID cannot be resolved the daemon gets `auto` and the
/// failure is logged instead of aborting the connection.
fn tun_settings_document(settings: &Settings, source: &str) -> serde_json::Value {
    let hwid = match settings.resolve_hwid() {
        Ok(hwid) => {
            log::debug!(
                "TUN daemon HWID: {}",
                crate::settings::mask_hwid(hwid.as_str())
            );
            serde_json::json!({
                "mode": settings.hwid_mode.as_str(),
                "value": settings.hwid_value,
                "preset": settings.preset_value,
            })
        }
        Err(error) => {
            log::warn!("HWID: {error}; the TUN daemon falls back to auto");
            serde_json::json!({"mode": "auto"})
        }
    };
    serde_json::json!({
        "hwid": hwid,
        "subscription": {"url": source},
        "tunnel": {"apps_mode": "all", "apps": []},
        // Network preferences of the session: the daemon reads them with the
        // same `Settings::from_document` as the GUI, and without them it fell
        // back to its defaults (IPv6 on, MTU 1500, mark 1) - the GUI's choice
        // never reached the TUN path (T476).
        "ipv6": settings.ipv6,
        "mtu": settings.mtu,
        "mark": settings.mark,
        "tun_mark": settings.tun_mark,
        "tun_table": settings.tun_table,
    })
}

/// Writes the subscription and the saved HWID to a private settings file so
/// neither the token nor the identity appears in the process list of the
/// privileged daemon.
fn write_tun_settings(source: &str, settings: &Settings) -> Result<PathBuf, String> {
    let path = Settings::config_path()
        .map(|path| path.with_file_name("desktop-gui-tun.json"))
        .ok_or_else(|| "нет каталога настроек".to_owned())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| format!("каталог настроек: {error}"))?;
    }
    let document = tun_settings_document(settings, source);
    let text = serde_json::to_string_pretty(&document)
        .map_err(|error| format!("настройки TUN: {error}"))?;
    write_private(&path, &text)
        .map_err(|error| format!("настройки TUN {}: {error}", path.display()))?;
    Ok(path)
}

fn write_split_apps(apps: &[String]) -> Result<PathBuf, String> {
    let path = split_apps_path().ok_or_else(|| "нет каталога настроек".to_owned())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| format!("каталог настроек: {error}"))?;
    }
    let mut text = String::new();
    for app in apps {
        if !app.trim().is_empty() {
            text.push_str(app.trim());
            text.push('\n');
        }
    }
    std::fs::write(&path, text)
        .map_err(|error| format!("список приложений {}: {error}", path.display()))?;
    Ok(path)
}

/// Path of the `svwin-desktop` binary next to the GUI executable.
fn desktop_binary() -> PathBuf {
    if let Some(value) = std::env::var_os("SVWIN_DESKTOP_BIN")
        && !value.is_empty()
    {
        return PathBuf::from(value);
    }
    if let Ok(executable) = std::env::current_exe() {
        let sibling = executable.with_file_name("svwin-desktop");
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("svwin-desktop")
}

/// Adds the SOCKS5 fallback hint to a TUN failure.
fn tun_hint(reason: &str) -> String {
    format!(
        "{reason}. Проверьте sudo, cgroup и nft; либо переключитесь на режим «Только приложения (SOCKS5)»."
    )
}

/// Parser warnings that are provider noise, not user-facing problems.
fn is_debug_warning(warning: &str) -> bool {
    let lower = warning.to_lowercase();
    lower.contains("duplicate tag") || lower.contains("дубликат тега")
}

struct Engine {
    commands: mpsc::UnboundedReceiver<Command>,
    events_tx: mpsc::UnboundedSender<Event>,
    events_rx: mpsc::UnboundedReceiver<Event>,
    state: Arc<Mutex<EngineState>>,
    version: Arc<AtomicU64>,
    repaint: Arc<Mutex<Option<RepaintCallback>>>,
    changes: Arc<tokio::sync::Notify>,
    /// Last stats publish that bumped the version (1 s floor, T291).
    stats_published_at: Option<Instant>,
    loaded: Option<LoadedConfig>,
    tunnel: Option<Tunnel>,
    tun: Option<TunProcess>,
    /// Control socket of the TUN daemon (live statistics).
    control_socket: PathBuf,
    calibrator: crate::ping::Calibrator,
    /// Subscription cache for the startup load (T228), if configured.
    subscription_cache: Option<Arc<crate::subcache::SubscriptionCache>>,
    /// Bumped by every user-initiated load (T228): a background refresh
    /// event carrying an older generation is dropped, never applied over
    /// the user's newer load.
    load_generation: u64,
}

impl Engine {
    fn new(
        commands: mpsc::UnboundedReceiver<Command>,
        state: Arc<Mutex<EngineState>>,
        subscription_cache: Option<Arc<crate::subcache::SubscriptionCache>>,
        version: Arc<AtomicU64>,
        repaint: Arc<Mutex<Option<RepaintCallback>>>,
        changes: Arc<tokio::sync::Notify>,
    ) -> Self {
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        Self {
            commands,
            events_tx,
            events_rx,
            state,
            version,
            repaint,
            changes,
            stats_published_at: None,
            loaded: None,
            tunnel: None,
            tun: None,
            control_socket: super::split::socket_path(),
            calibrator: crate::ping::Calibrator::new(),
            subscription_cache,
            load_generation: 0,
        }
    }

    async fn run(mut self) {
        loop {
            // No tick while idle: the select then waits on the channels only,
            // so an unwatched window costs zero wakeups.
            let tick = tick_period(self.tunnel.is_some(), self.tun.is_some());
            tokio::select! {
                command = self.commands.recv() => match command {
                    Some(command) => {
                        if self.handle(command).await {
                            break;
                        }
                    }
                    None => break,
                },
                event = self.events_rx.recv() => {
                    if let Some(event) = event {
                        self.on_event(event);
                    }
                },
                _ = async {
                    match tick {
                        Some(period) => tokio::time::sleep(period).await,
                        None => std::future::pending().await,
                    }
                } => {
                    self.poll_tun();
                    self.poll_tun_stats().await;
                    self.publish_stats();
                }
            }
        }
        if let Some(tunnel) = self.tunnel.take() {
            tunnel.stop();
        }
    }

    /// Applies one command; returns `true` on quit.
    async fn handle(&mut self, command: Command) -> bool {
        match command {
            Command::Quit => {
                self.disconnect();
                // The window closes on this flag (`GuiApp::ui`); the tray's
                // "Выход" sends this command, so without it the engine stopped
                // but the window stayed open with dead controls.
                self.lock().quit = true;
                return true;
            }
            Command::SetSubscription(source) => self.set_subscription(source),
            Command::Load => self.load().await,
            Command::LoadCached => self.load_cached().await,
            Command::SelectServer(tag) => self.select(&tag),
            Command::Probe => self.probe().await,
            Command::Connect => self.connect().await,
            Command::Disconnect => self.disconnect(),
            Command::ToggleConnect => {
                if self.phase().is_on() {
                    self.disconnect();
                } else {
                    self.connect().await;
                }
            }
            Command::Check => self.check().await,
            Command::UpdateSettings(settings) => self.update_settings(*settings),
            Command::SetMode(tun) => self.set_mode(tun),
            Command::SetApps(apps) => self.set_apps(apps),
            Command::ClearLog => self.clear_log(),
        }
        false
    }

    fn on_event(&mut self, event: Event) {
        match event {
            Event::Refreshed {
                generation,
                source,
                result,
            } => self.on_refreshed(generation, source, result),
            Event::DataPlane(result) => {
                if self.tunnel.is_none() {
                    return;
                }
                if let Some(tunnel) = self.tunnel.take() {
                    tunnel.stop();
                }
                match result {
                    Ok(()) => self.set_phase(Phase::Disconnected),
                    Err(error) => self.fail(format!("туннель остановлен: {error}")),
                }
            }
        }
    }

    fn lock(&self) -> StateGuard<'_> {
        StateGuard {
            inner: Some(
                self.state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            ),
            version: &self.version,
            repaint: &self.repaint,
            changes: &self.changes,
        }
    }

    /// Raw lock for conditional publishes: the caller bumps the version (and
    /// wakes the UI) itself, only when the published value changed (T291).
    fn lock_raw(&self) -> std::sync::MutexGuard<'_, EngineState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn bump_and_wake(&self) {
        self.version.fetch_add(1, Ordering::AcqRel);
        self.changes.notify_one();
        fire_repaint(&self.repaint);
    }

    fn phase(&self) -> Phase {
        self.lock().phase
    }

    fn set_phase(&self, phase: Phase) {
        self.lock().phase = phase;
    }

    fn log(&self, message: impl Into<String>) {
        let message = message.into();
        log::info!("gui engine: {message}");
        let mut state = self.lock();
        state.log.push(LogLine::new(LogLevel::Info, message));
    }

    fn warn_log(&self, message: impl Into<String>) {
        let message = message.into();
        log::warn!("gui engine: {message}");
        let mut state = self.lock();
        state.log.push(LogLine::new(LogLevel::Warn, message));
    }

    fn fail(&self, message: impl Into<String>) {
        let message = super::logs::sanitize(&message.into());
        log::warn!("gui engine: {message}");
        let mut state = self.lock();
        state.phase = Phase::Error;
        state.error = Some(message.clone());
        state.log.push(LogLine::new(LogLevel::Error, message));
    }

    fn clear_log(&self) {
        self.lock().log.clear();
    }

    fn set_subscription(&mut self, source: String) {
        let source = source.trim().to_owned();
        let changed = {
            let mut state = self.lock();
            state.subscription.clone_from(&source);
            if state.settings.subscription_text() == source {
                false
            } else {
                state.settings.subscription_url = (!source.is_empty()).then(|| source.clone());
                true
            }
        };
        if changed && let Err(error) = self.lock().settings.save() {
            log::warn!("gui settings: cannot save subscription: {error}");
        }
    }

    fn set_mode(&mut self, tun: bool) {
        if self.phase().is_on() {
            self.disconnect();
        }
        let saved = {
            let mut state = self.lock();
            state.settings.tun = tun;
            if state.phase == Phase::Error {
                state.phase = Phase::Disconnected;
                state.error = None;
            }
            state.settings.clone()
        };
        if let Err(error) = saved.save() {
            log::warn!("gui settings: cannot save mode: {error}");
        }
    }

    fn set_apps(&mut self, apps: Vec<String>) {
        let saved = {
            let mut state = self.lock();
            state
                .settings
                .set_selected_apps(apps.iter().map(String::as_str));
            state.settings.apps_mode = if state.settings.selected_apps.is_empty() {
                crate::settings::AppsMode::All
            } else {
                crate::settings::AppsMode::Selected
            };
            state.settings.clone()
        };
        if let Err(error) = saved.save() {
            log::warn!("gui settings: cannot save applications: {error}");
        }
        if self.tun.is_some() {
            match super::split::apply(&apps) {
                Ok(()) => self.log(format!("сплит-туннель: {} приложений", apps.len())),
                Err(error) => self.warn_log(format!("сплит-туннель: {error}")),
            }
        }
    }

    fn update_settings(&mut self, settings: Settings) {
        let reconnect = {
            let mut state = self.lock();
            let old = state.settings.clone();
            let reconnect = old.socks_port != settings.socks_port
                || old.tun != settings.tun
                || old.ipv6 != settings.ipv6
                || old.mtu != settings.mtu;
            state.settings = settings;
            reconnect
        };
        if reconnect && self.tunnel.is_some() {
            self.log("настройки сети изменены: переподключитесь");
        }
    }

    /// Publishes a loaded configuration into the shared state: server rows,
    /// selection (the first server, or the kept one when `keep_selection`
    /// and it still exists), HWID and warnings. Returns `false` — without
    /// touching the state — when the configuration has no proxy server.
    fn publish_loaded(&self, loaded: &LoadedConfig, source: &str, keep_selection: bool) -> bool {
        let servers: Vec<ServerEntry> = loaded
            .outbounds
            .iter()
            .filter(|outbound| !matches!(outbound, OutboundConfig::Direct | OutboundConfig::Block))
            .map(|outbound| ServerEntry {
                tag: outbound.tag().to_owned(),
                protocol: protocol_name(outbound),
                ping_ms: None,
                speed_mbps: None,
                cooldown_secs: 0,
                health: Health::Unknown,
                active: false,
            })
            .collect();
        if servers.is_empty() {
            return false;
        }
        let kept = keep_selection
            .then(|| self.lock().selected.clone())
            .flatten();
        let selected = kept
            .filter(|tag| servers.iter().any(|server| &server.tag == tag))
            .unwrap_or_else(|| servers[0].tag.clone());
        {
            let mut state = self.lock();
            state.servers = servers;
            state.selected = Some(selected);
            state.source = Some(source.to_owned());
            state.hwid = Some(loaded.hwid.as_str().to_owned());
            state.warnings = loaded
                .warnings
                .iter()
                .filter(|warning| !is_debug_warning(warning))
                .cloned()
                .collect();
            state.error = None;
            // A running tunnel keeps its phase: the new list only feeds the
            // next connection, and a `Disconnected` phase here would hide the
            // disconnect button of the live tunnel.
            if self.tunnel.is_none() && self.tun.is_none() {
                state.phase = Phase::Disconnected;
            }
            state.check_result = None;
        }
        true
    }

    /// Logs the parser warnings of a loaded configuration (debug-level noise
    /// stays in the log file, the rest reaches the user).
    fn log_loaded_warnings(&self, loaded: &LoadedConfig) {
        for warning in &loaded.warnings {
            if is_debug_warning(warning) {
                log::debug!("gui engine: {warning}");
            } else {
                self.warn_log(format!("предупреждение: {warning}"));
            }
        }
    }

    /// Options of a subscription load: the saved HWID reaches the request;
    /// a value that cannot be resolved must not block loading the servers.
    fn load_options(&self) -> LoadOptions {
        match Settings::load().load_options() {
            Ok(options) => options,
            Err(error) => {
                self.warn_log(format!("HWID: {error}; загрузка без HWID"));
                LoadOptions::default()
            }
        }
    }

    /// Startup load (T228): publish the cached subscription immediately
    /// (phase `Loading` while it parses), then refresh it in the background.
    /// A cache miss — or no cache configured — is exactly [`Self::load`].
    async fn load_cached(&mut self) {
        let Some(cache) = self.subscription_cache.clone() else {
            return self.load().await;
        };
        let source = self.lock().subscription.trim().to_owned();
        if source.is_empty() {
            self.fail("введите URL подписки или ссылку");
            return;
        }
        self.load_generation += 1;
        let generation = self.load_generation;
        self.set_phase(Phase::Loading);
        let options = self.load_options();
        let (cache_clone, source_clone, options_clone) =
            (Arc::clone(&cache), source.clone(), options.clone());
        let cached = tokio::task::spawn_blocking(move || {
            config::load_from_cache(&source_clone, &options_clone, &cache_clone)
        })
        .await
        .ok()
        .flatten();
        let Some(loaded) = cached else {
            self.log("кэш подписки пуст: загружаю с сервера");
            return self.load().await;
        };
        if !self.publish_loaded(&loaded, &source, false) {
            self.fail("в конфигурации нет серверов");
            return;
        }
        self.log_loaded_warnings(&loaded);
        let count = loaded.outbounds.len();
        self.loaded = Some(loaded);
        self.log(format!("подписка загружена из кэша: {count} серверов"));
        let events = self.events_tx.clone();
        tokio::spawn(async move {
            let result = config::refresh_subscription(&source, &options, &cache)
                .await
                .map(Box::new)
                .map_err(|error| error.to_string());
            let _ = events.send(Event::Refreshed {
                generation,
                source,
                result,
            });
        });
    }

    /// Applies a background-refresh result (T228) unless a newer user load
    /// superseded it, the tunnel is running on the cached configuration, or
    /// the subscription text changed meanwhile. Failures keep the cached
    /// servers and only log — the cache file was not updated either.
    fn on_refreshed(
        &mut self,
        generation: u64,
        source: String,
        result: Result<Box<LoadedConfig>, String>,
    ) {
        if generation != self.load_generation {
            log::debug!("gui engine: background refresh superseded by a newer load");
            return;
        }
        if self.tunnel.is_some() || self.tun.is_some() {
            self.log("подписка обновлена в фоне; применится при следующем подключении");
            return;
        }
        match result {
            Ok(loaded) => {
                if self.lock().subscription.trim() != source {
                    log::debug!("gui engine: background refresh for a superseded source");
                    return;
                }
                if self.publish_loaded(&loaded, &source, true) {
                    self.log_loaded_warnings(&loaded);
                    self.loaded = Some(*loaded);
                    self.log("подписка обновлена в фоне");
                } else {
                    self.warn_log(
                        "обновление подписки в фоне: нет серверов; оставлена кэшированная",
                    );
                    if self.phase() == Phase::Loading {
                        self.set_phase(Phase::Disconnected);
                    }
                }
            }
            Err(error) => {
                self.warn_log(format!("обновление подписки в фоне не удалось: {error}"));
                if self.phase() == Phase::Loading {
                    self.set_phase(Phase::Disconnected);
                }
            }
        }
    }

    /// Reports a failed subscription load while the UI stays usable.
    ///
    /// A load can run while a tunnel is up (the user pressed "Загрузить/
    /// Обновить"): the running tunnel is untouched, so its phase must stay
    /// `Connected` - switching to `Error` makes the disconnect button
    /// unreachable (it renders "Подключить", which refuses to start because a
    /// tunnel already exists).
    fn report_load_error(&self, error: &crate::config::ConfigError) {
        if self.tunnel.is_some() || self.tun.is_some() {
            self.warn_log(format!(
                "подписка: {error}; текущий туннель продолжает работать"
            ));
        } else {
            self.fail(format!("подписка: {error}"));
        }
    }

    async fn load(&mut self) {
        let source = self.lock().subscription.trim().to_owned();
        if source.is_empty() {
            self.fail("введите URL подписки или ссылку");
            return;
        }
        // A manual load supersedes any background refresh still in flight.
        self.load_generation += 1;
        self.set_phase(Phase::Checking);
        let options = self.load_options();
        match config::load(&source, &options).await {
            Ok(loaded) => {
                if !self.publish_loaded(&loaded, &source, false) {
                    self.fail("в конфигурации нет серверов");
                    return;
                }
                self.log_loaded_warnings(&loaded);
                self.log(format!(
                    "загружено {} серверов из {source}",
                    loaded.outbounds.len()
                ));
                self.loaded = Some(loaded);
            }
            Err(error) => self.report_load_error(&error),
        }
    }

    fn select(&mut self, tag: &str) {
        let Some(loaded) = self.loaded.as_mut() else {
            return;
        };
        if let Err(error) = config::select_by_tag(&mut loaded.outbounds, tag) {
            self.fail(error.to_string());
            return;
        }
        let order: Vec<String> = loaded
            .outbounds
            .iter()
            .map(|o| o.tag().to_owned())
            .collect();
        let connected = self.tunnel.is_some();
        {
            let mut state = self.lock();
            state.selected = Some(tag.to_owned());
            reorder_servers(&mut state.servers, &order);
        }
        if connected {
            self.log("сервер выбран: применится после переподключения");
        }
    }

    /// Calibrates every server: TCP and real probes, 16 at a time, then sorts
    /// by real latency (TCP fallback) and remembers the best one.
    ///
    /// The probe is also the GUI's entry into the shared bandit policy: the
    /// servers are probed in the bandit's preference order (a cooling server
    /// last), the outcomes train the posterior, the best candidates get one
    /// throughput measurement, and the list then shows speed and cooldown next
    /// to the health the monitor publishes. The same `bandit.json` is what the
    /// running failover keeps updating.
    async fn probe(&mut self) {
        let Some(loaded) = &self.loaded else {
            self.fail("сначала загрузите подписку");
            return;
        };
        let mut outbounds = loaded.outbounds.clone();
        let (source, mark, socks, active) = {
            let state = self.lock();
            let active = state
                .servers
                .iter()
                .find(|server| server.active)
                .or_else(|| {
                    state
                        .selected
                        .as_ref()
                        .and_then(|tag| state.servers.iter().find(|server| &server.tag == tag))
                })
                .map(|server| server.tag.clone());
            (
                state.source.clone().unwrap_or_default(),
                state.settings.mark,
                state.settings.socks_addr(),
                active,
            )
        };
        let access = calibration::probe_access(mark, socks).await;
        let restore = !self.phase().is_on() && self.phase() != Phase::Error;
        if restore {
            self.set_phase(Phase::Checking);
        }
        self.lock().calibrating = true;
        let runner: Arc<dyn ProbeRunner> = match &access {
            ProbeAccess::Unavailable(note) => {
                {
                    let mut state = self.lock();
                    state.calibrating = false;
                    state.ping_note = Some(note.clone());
                    state.best = None;
                }
                if restore {
                    self.set_phase(Phase::Disconnected);
                }
                self.warn_log(note.clone());
                return;
            }
            ProbeAccess::Socks(proxy) => Arc::new(SocksProber::new(*proxy, active)),
            _ => Arc::new(RealProber::new(access.protector())),
        };
        // The bandit is an optimization: without a state file this is a cold
        // selector that only learns from this run.
        let bandit_path = bandit_state_path();
        let seed = bandit_seed();
        let mut bandit =
            load_bandit(bandit_path.as_deref(), seed).unwrap_or_else(|| ServerBandit::new(seed));
        let now = now_secs();
        let tags: Vec<String> = outbounds.iter().map(|o| o.tag().to_owned()).collect();
        if !bandit.is_cold(&tags) {
            let preferred = bandit.preferred_order(&tags, now);
            let position: HashMap<&str, usize> = preferred
                .iter()
                .enumerate()
                .map(|(index, tag)| (tag.as_str(), index))
                .collect();
            outbounds.sort_by_key(|outbound| {
                position.get(outbound.tag()).copied().unwrap_or(usize::MAX)
            });
        }
        let options = ProbeOptions {
            force: true,
            ..ProbeOptions::default()
        };
        let pings = self
            .calibrator
            .calibrate(&source, &outbounds, &options, runner)
            .await;
        let speeds = if matches!(access, ProbeAccess::Socks(_)) {
            // Through the local SOCKS server there is no outbound to build
            // for a speed probe: the ping ranking stands, as before.
            HashMap::new()
        } else {
            probe_speeds(&mut bandit, &outbounds, &pings, access.protector(), now).await
        };
        record_ping_outcomes(&mut bandit, &pings, &speeds, now);
        save_bandit(&bandit, bandit_path.as_deref());
        let measured = pings.iter().filter(|ping| ping.latency().is_some()).count();
        let real = pings.iter().filter(|ping| ping.is_available()).count();
        let best = {
            let mut state = self.lock();
            apply_calibration(&mut state.servers, &pings);
            apply_bandit_view(&mut state.servers, &bandit, now);
            let best = best_server(&state.servers);
            state.best = best.clone();
            state.ping_note = Some(
                access
                    .note()
                    .unwrap_or_else(|| format!("пинг: {} серверов, 16 параллельно", pings.len())),
            );
            state.calibrating = false;
            best
        };
        if restore {
            self.set_phase(Phase::Disconnected);
        }
        self.log(format!(
            "пинг: {measured}/{} измерено (real {real}), скорость у {}, лучший {}",
            pings.len(),
            speeds.len(),
            best.as_deref().unwrap_or("—")
        ));
    }

    async fn check(&mut self) {
        let Some(loaded) = &self.loaded else {
            self.fail("сначала загрузите подписку");
            return;
        };
        let Some(outbound) = loaded
            .outbounds
            .iter()
            .find(|o| !matches!(o, OutboundConfig::Direct | OutboundConfig::Block))
            .cloned()
        else {
            self.fail("нет сервера для проверки");
            return;
        };
        let tag = outbound.tag().to_owned();
        let (mark, socks) = {
            let state = self.lock();
            (state.settings.mark, state.settings.socks_addr())
        };
        let access = calibration::probe_access(mark, socks).await;
        let restore = !self.phase().is_on() && self.phase() != Phase::Error;
        if restore {
            self.set_phase(Phase::Checking);
        }
        let result = match &access {
            ProbeAccess::Unavailable(note) => Err(note.clone()),
            ProbeAccess::Socks(proxy) => {
                calibration::ping_socks(*proxy, probe_target(), Duration::from_secs(3))
                    .await
                    .map_err(|error| error.to_string())
            }
            _ => {
                let factory = OutboundFactory::new(access.protector());
                match factory.build(&outbound) {
                    Ok(built) => ping_outbound(&built, probe_target(), Duration::from_secs(3))
                        .await
                        .map_err(|error| error.to_string()),
                    Err(error) => Err(format!("сервер не поддерживается: {error}")),
                }
            }
        };
        let message = match result {
            Ok(latency) => format!("{tag}: связь есть, {} мс", latency.as_millis().max(1)),
            Err(error) => format!("{tag}: нет связи ({error})"),
        };
        {
            let mut state = self.lock();
            state.check_result = Some(message.clone());
        }
        if restore {
            self.set_phase(Phase::Disconnected);
        }
        self.log(message);
    }

    /// Monitor configuration of a GUI tunnel.
    ///
    /// The probe walks the same path as user traffic - the local SOCKS5
    /// server in SOCKS mode, the TUN policy route in whole-PC mode (the GUI
    /// itself only starts a monitor for the SOCKS tunnel; the TUN daemon has
    /// its own) - and carries the live byte counters, so a probe is skipped
    /// while traffic flows (T144/T243) exactly like the CLI. The old
    /// `MonitorConfig::default()` probed the direct host path and never saw
    /// traffic: a broken SOCKS tunnel could look healthy and a healthy one
    /// could be switched away by a direct-path outage.
    fn monitor_config(settings: &Settings, stats: Arc<Socks5Stats>) -> MonitorConfig {
        let path = if settings.tun {
            ProbePath::Tunnel
        } else {
            ProbePath::Socks5(settings.socks_addr())
        };
        let traffic = TrafficMeter::new();
        traffic.attach(stats);
        MonitorConfig {
            path,
            traffic,
            ..MonitorConfig::default()
        }
    }

    async fn connect(&mut self) {
        if self.tunnel.is_some() || self.tun.is_some() {
            return;
        }
        if self.phase() == Phase::Loading {
            // The cached subscription is still parsing (T228): say so instead
            // of failing with "load the subscription first".
            self.warn_log("подписка ещё загружается");
            return;
        }
        let settings = self.lock().settings.clone();
        if settings.tun {
            self.connect_tun(&settings).await;
            return;
        }
        let Some(loaded) = &self.loaded else {
            self.fail("сначала загрузите подписку");
            return;
        };
        if loaded.outbounds.is_empty() {
            self.fail("в конфигурации нет серверов");
            return;
        }
        self.set_phase(Phase::Connecting);

        let protector: SharedProtector = Arc::new(NoopProtector);

        let mut router = match Router::new_with_pacing_and_preconnect(
            &loaded.outbounds,
            &loaded.routing,
            protector,
            None,
            loaded.pacing,
            settings.preconnect,
        ) {
            Ok(router) => router,
            Err(error) => {
                self.fail(format!("маршрутизатор: {error}"));
                return;
            }
        };
        let failover = self.attach_failover(&mut router, loaded);
        let router = Arc::new(router);
        let (shutdown, shutdown_rx) = watch::channel(false);
        let stats = Arc::new(Socks5Stats::default());
        let mut tasks = Vec::new();

        let options = Socks5Options {
            listen: settings.socks_addr(),
            stats: Some(Arc::clone(&stats)),
            ..Socks5Options::default()
        };
        let listener = match socks5::bind(&options).await {
            Ok(listener) => listener,
            Err(error) => {
                self.fail(format!("SOCKS5: {error}"));
                return;
            }
        };
        self.log(format!("SOCKS5 слушает {}", settings.socks_addr()));
        let router = Arc::clone(&router);
        let shutdown_watch = shutdown_rx.clone();
        let events = self.events_tx.clone();
        tasks.push(tokio::spawn(async move {
            let result = socks5::serve(listener, router, options, shutdown_watch)
                .await
                .map_err(|error| error.to_string());
            let _ = events.send(Event::DataPlane(result));
        }));

        if let Some(failover) = failover {
            let monitor = Self::monitor_config(&settings, Arc::clone(&stats));
            let (monitor, mut snapshots) = spawn_monitor(failover, monitor, shutdown_rx.clone());
            tasks.push(monitor);
            let state = Arc::clone(&self.state);
            let version = Arc::clone(&self.version);
            let repaint = Arc::clone(&self.repaint);
            tasks.push(tokio::spawn(async move {
                while snapshots.changed().await.is_ok() {
                    let snapshot = snapshots.borrow_and_update().clone();
                    {
                        let mut state = state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        for server in &mut state.servers {
                            if let Some(status) =
                                snapshot.servers.iter().find(|s| s.tag == server.tag)
                            {
                                server.health = status.health;
                                server.active = status.active;
                                if let Some(ms) = status.latency_ms {
                                    server.ping_ms = Some(ms);
                                }
                            }
                        }
                    }
                    version.fetch_add(1, Ordering::AcqRel);
                    fire_repaint(&repaint);
                }
            }));
        }

        self.tunnel = Some(Tunnel {
            shutdown,
            tasks,
            stats,
            started: Instant::now(),
        });
        {
            let mut state = self.lock();
            state.phase = Phase::Connected;
            state.error = None;
            state.stats = Stats::default();
        }
        self.log(format!("туннель запущен (SOCKS5 :{})", settings.socks_port));
    }

    /// Starts the privileged TUN daemon through `sudo -n`.
    async fn connect_tun(&mut self, settings: &Settings) {
        let source = self.lock().subscription.trim().to_owned();
        if source.is_empty() {
            self.fail("сначала укажите и загрузите подписку");
            return;
        }
        if !self.phase().is_on() {
            self.set_phase(Phase::Connecting);
        }
        let selected = self.lock().selected.clone();
        let binary = desktop_binary();
        let features = daemon_features(&binary);
        let tun_settings = if features.settings {
            match write_tun_settings(&source, settings) {
                Ok(path) => Some(path),
                Err(error) => {
                    self.fail(tun_hint(&error));
                    return;
                }
            }
        } else {
            None
        };
        let apps_file = if settings.selected_apps.is_empty() {
            None
        } else if !features.split {
            self.warn_log(
                "демон TUN не поддерживает выбор приложений: подключение для всего ПК".to_owned(),
            );
            None
        } else {
            match write_split_apps(&settings.selected_apps) {
                Ok(path) => Some(path),
                Err(error) => {
                    self.fail(tun_hint(&error));
                    return;
                }
            }
        };
        // The socket carries live statistics even without split apps; it is
        // also the per-app control channel when a selection exists.
        let control_socket = features.split.then(super::split::socket_path);
        let process = match TunProcess::spawn(
            &binary,
            &source,
            tun_settings.as_deref(),
            selected.as_deref(),
            apps_file.as_deref(),
            control_socket.as_deref(),
        ) {
            Ok(process) => process,
            Err(error) => {
                self.fail(tun_hint(&error));
                return;
            }
        };
        let pid = process.pid;
        // The daemon creates the interface and the routing rules during the
        // first moments; a quick exit means the setup failed.
        tokio::time::sleep(Duration::from_millis(800)).await;
        let mut process = process;
        if let Some(status) = process.exited() {
            let details = process.diagnostics();
            let reason = format!(
                "TUN не запустился (код {:?}){details}",
                status.code().unwrap_or(-1)
            );
            self.fail(tun_hint(&reason));
            return;
        }
        self.tun = Some(process);
        {
            let mut state = self.lock();
            state.phase = Phase::Connected;
            state.error = None;
            state.tun_pid = Some(pid);
            state.stats = Stats::default();
        }
        self.log(format!("TUN поднят (pid {pid}, режим «весь ПК»)"));

        let apps = settings.selected_apps.clone();
        if !apps.is_empty() {
            match super::split::apply(&apps) {
                Ok(()) => self.log(format!("сплит-туннель: {} приложений", apps.len())),
                Err(error) => self.warn_log(format!("сплит-туннель: {error}")),
            }
        }
    }

    /// Stops a TUN daemon and surfaces its exit status.
    fn poll_tun(&mut self) {
        let Some(process) = &mut self.tun else {
            return;
        };
        let Some(status) = process.exited() else {
            return;
        };
        let mut process = self.tun.take().expect("tun process");
        {
            let mut state = self.lock();
            state.tun_pid = None;
            state.stats.available = false;
        }
        let details = process.diagnostics();
        if status.success() {
            self.set_phase(Phase::Disconnected);
            self.log("TUN остановлен");
        } else {
            let reason = format!(
                "TUN остановился (код {:?}){details}",
                status.code().unwrap_or(-1)
            );
            self.fail(tun_hint(&reason));
        }
    }

    /// Polls the TUN daemon once per tick and publishes its counters.
    ///
    /// The daemon serves them on the control socket; without a socket (or on
    /// any protocol error) the stats are marked unavailable so the GUI draws
    /// `—` instead of zeros. The tick is already the one-second cadence of
    /// the counters, so there is no second clock here.
    async fn poll_tun_stats(&mut self) {
        if self.tun.is_none() {
            return;
        }
        match tun_status(&self.control_socket).await {
            Ok(status) => self.lock().stats = stats_from_status(&status),
            Err(error) => {
                log::debug!("gui engine: TUN status: {error}");
                self.lock().stats.available = false;
            }
        }
    }

    /// Wraps the default outbound in the failover set, like the CLI.
    fn attach_failover(
        &self,
        router: &mut Router,
        loaded: &LoadedConfig,
    ) -> Option<Arc<FailoverOutbound>> {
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
            return None;
        }
        let mut failover = FailoverOutbound::new(servers).ok()?;
        // The same return path the CLI attaches (T434): a failed dial or probe
        // cools the server down in the persisted bandit and drops its stale
        // ping-cache entry, so the next selection does not resurrect it. A
        // fresh state is created when none exists yet: the file is a cache of
        // tags and posteriors, and the session's own failures are the first
        // evidence worth keeping.
        if let Some(path) = bandit_state_path() {
            let seed = bandit_seed();
            let bandit = load_bandit(Some(&path), seed).unwrap_or_else(|| ServerBandit::new(seed));
            failover.attach_feedback(bandit_feedback(
                bandit,
                Some(path),
                calibration::PingCache::path(),
            ));
        }
        let failover = Arc::new(failover);
        router.replace_outbound(
            &default_tag,
            Arc::clone(&failover) as Arc<dyn svwin_core::outbound::Outbound>,
        );
        Some(failover)
    }

    fn disconnect(&mut self) {
        let running = self.tunnel.take();
        if let Some(tunnel) = running {
            tunnel.stop();
            self.log("туннель остановлен");
        }
        if let Some(mut process) = self.tun.take() {
            process.stop();
            self.log("TUN остановлен");
        }
        let mut state = self.lock();
        state.tun_pid = None;
        if state.phase != Phase::Error {
            state.phase = Phase::Disconnected;
        }
        state.stats = Stats::default();
        for server in &mut state.servers {
            server.active = false;
            server.health = Health::Unknown;
        }
    }

    fn publish_stats(&mut self) {
        let Some(tunnel) = &self.tunnel else {
            return;
        };
        let stats = &tunnel.stats;
        let snapshot = Stats {
            up_bytes: stats.up_bytes.load(std::sync::atomic::Ordering::Relaxed),
            down_bytes: stats.down_bytes.load(std::sync::atomic::Ordering::Relaxed),
            active_connections: stats
                .active_connections
                .load(std::sync::atomic::Ordering::Relaxed),
            total_connections: stats
                .total_connections
                .load(std::sync::atomic::Ordering::Relaxed),
            uptime: tunnel.started.elapsed(),
            available: true,
        };
        // The tick runs every 250 ms, but an idle connected tunnel redraws
        // at most once a second (and only when the counters moved): the
        // version bump is what wakes the UI, so skip it for no-ops (T291).
        let now = Instant::now();
        let changed = {
            let mut state = self.lock_raw();
            let counters_moved = state.stats.up_bytes != snapshot.up_bytes
                || state.stats.down_bytes != snapshot.down_bytes
                || state.stats.active_connections != snapshot.active_connections
                || state.stats.total_connections != snapshot.total_connections
                || state.stats.available != snapshot.available;
            let due = self
                .stats_published_at
                .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(1));
            if counters_moved || due {
                state.stats = snapshot;
                true
            } else {
                false
            }
        };
        if changed {
            self.stats_published_at = Some(now);
            self.bump_and_wake();
        }
    }
}

/// Reads the live status from a TUN daemon control socket.
///
/// # Errors
///
/// [`control::ControlError`] when the socket is missing or answers badly.
pub async fn tun_status(path: &Path) -> Result<ControlStatus, control::ControlError> {
    control::request(path, &ControlRequest::Status).await
}

/// Maps a TUN daemon status onto the GUI counters.
///
/// The stack counts from the device side: `rx_bytes` is what applications
/// sent into the tunnel (uplink) and `tx_bytes` is what they received
/// (downlink).
pub fn stats_from_status(status: &ControlStatus) -> Stats {
    Stats {
        up_bytes: status.rx_bytes,
        down_bytes: status.tx_bytes,
        active_connections: status.connections,
        total_connections: status.total_connections,
        uptime: Duration::from_millis(status.uptime_ms),
        available: true,
    }
}

/// Selects the server `tag` in an already loaded configuration (used by tests).
pub fn reorder_servers(servers: &mut [ServerEntry], order: &[String]) {
    servers.sort_by_key(|server| {
        order
            .iter()
            .position(|tag| tag == &server.tag)
            .unwrap_or(usize::MAX)
    });
}

/// Copies calibration results into the server rows and returns the tag of the
/// best server (lowest real latency, TCP fallback).
pub fn apply_calibration(servers: &mut [ServerEntry], pings: &[ServerPing]) -> Option<String> {
    let best = pings
        .iter()
        .filter(|ping| ping.latency().is_some())
        .min_by_key(|ping| {
            (
                u8::from(!ping.is_available()),
                ping.latency().unwrap_or(u64::MAX),
            )
        })
        .map(|ping| ping.tag.clone());
    for ping in pings {
        if let Some(server) = servers.iter_mut().find(|server| server.tag == ping.tag) {
            server.ping_ms = ping.latency();
            if ping.is_available() {
                server.health = Health::Healthy;
            }
        }
    }
    best
}

/// Human byte size.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["Б", "КиБ", "МиБ", "ГиБ", "ТиБ"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[0])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Human duration (`1ч 02м 03с`).
pub fn format_uptime(uptime: Duration) -> String {
    let seconds = uptime.as_secs();
    let (hours, minutes, seconds) = (seconds / 3600, (seconds % 3600) / 60, seconds % 60);
    if hours > 0 {
        format!("{hours}ч {minutes:02}м {seconds:02}с")
    } else {
        format!("{minutes}м {seconds:02}с")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, SocketAddr};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn formats_bytes() {
        assert_eq!(format_bytes(0), "0 Б");
        assert_eq!(format_bytes(1023), "1023 Б");
        assert_eq!(format_bytes(1024), "1.0 КиБ");
        assert_eq!(format_bytes(3 * 1024 * 1024), "3.0 МиБ");
    }

    #[test]
    fn formats_uptime() {
        assert_eq!(format_uptime(Duration::from_secs(5)), "0м 05с");
        assert_eq!(format_uptime(Duration::from_secs(62)), "1м 02с");
        assert_eq!(format_uptime(Duration::from_secs(3723)), "1ч 02м 03с");
    }

    /// The idle engine has no tick at all: the GUI loop parks on its channels
    /// instead of waking four times a second (measured 84 wakeups / 10 s).
    #[test]
    fn tick_period_is_none_while_idle() {
        assert_eq!(tick_period(false, false), None);
        assert_eq!(
            tick_period(true, false),
            Some(TUN_POLL_INTERVAL),
            "a live SOCKS5 tunnel publishes counters once a second"
        );
        assert_eq!(
            tick_period(false, true),
            Some(TUN_POLL_INTERVAL),
            "the TUN daemon rides the same one-second tick"
        );
        assert_eq!(tick_period(true, true), Some(TUN_POLL_INTERVAL));
    }

    /// The GUI monitor must probe the tunnel the user traffic goes through
    /// and see its counters; the default config probed the direct path.
    #[test]
    fn monitor_probes_the_user_path_and_sees_traffic() {
        let stats = Arc::new(Socks5Stats::default());
        let settings = Settings {
            socks_port: 1088,
            tun: false,
            ..Settings::default()
        };
        let config = Engine::monitor_config(&settings, Arc::clone(&stats));
        assert_eq!(config.path, ProbePath::Socks5(settings.socks_addr()));
        assert!(
            config.traffic.totals().is_some(),
            "the data-plane counters are attached, so probes pause under traffic"
        );
        let settings = Settings {
            tun: true,
            ..Settings::default()
        };
        assert_eq!(
            Engine::monitor_config(&settings, stats).path,
            ProbePath::Tunnel
        );
    }

    /// The tray waits for engine changes instead of polling the version.
    #[tokio::test]
    async fn a_state_change_wakes_the_event_wait() {
        let engine = EngineHandle::spawn(EngineOptions::default());
        let waiter = engine.clone();
        let task = tokio::spawn(async move { waiter.wait_for_change().await });
        // No registration race: a permit sent before the waiter polls is kept.
        engine.request_focus();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("wait_for_change must wake on a state change")
            .expect("wait task");
        engine.send(Command::Quit);
    }

    fn fake_status() -> ControlStatus {
        ControlStatus {
            running: true,
            tun: "tun9".to_owned(),
            cgroup: String::new(),
            apps: Vec::new(),
            pids: Vec::new(),
            rx_bytes: 4_096,
            tx_bytes: 8_192,
            connections: 2,
            total_connections: 5,
            uptime_ms: 1_500,
            server: Some("server".to_owned()),
            health: Some("healthy".to_owned()),
        }
    }

    #[test]
    fn tun_status_maps_stack_directions_to_gui_counters() {
        let stats = stats_from_status(&fake_status());
        // The stack's rx is what the GUI shows as uplink, tx as downlink.
        assert_eq!((stats.up_bytes, stats.down_bytes), (4_096, 8_192));
        assert_eq!((stats.active_connections, stats.total_connections), (2, 5));
        assert_eq!(stats.uptime, Duration::from_millis(1_500));
        assert!(stats.available);
    }

    #[tokio::test]
    async fn tun_status_reads_counters_from_the_control_socket() {
        let dir = temp_dir("tun-status");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("svwin-tun.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("bind");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let (reader, mut writer) = stream.into_split();
            let mut reader = tokio::io::BufReader::new(reader);
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read");
            assert_eq!(line.trim(), r#"{"cmd":"status"}"#);
            let response = crate::control::ControlResponse::Ok(fake_status());
            writer
                .write_all(format!("{}\n", response.to_json()).as_bytes())
                .await
                .expect("write");
        });
        let status = tun_status(&path).await.expect("status");
        assert_eq!((status.rx_bytes, status.tx_bytes), (4_096, 8_192));
        assert_eq!(status.connections, 2);
        assert_eq!(status.uptime_ms, 1_500);
        server.await.expect("server");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn tun_status_reports_a_missing_socket() {
        let dir = temp_dir("tun-missing");
        std::fs::create_dir_all(&dir).expect("dir");
        let error = tun_status(&dir.join("missing.sock"))
            .await
            .expect_err("missing");
        assert!(matches!(
            error,
            crate::control::ControlError::Unavailable { .. }
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn phase_labels_are_russian() {
        assert_eq!(Phase::Disconnected.label(), "Отключено");
        assert_eq!(Phase::Loading.label(), "Загрузка");
        assert_eq!(Phase::Connecting.label(), "Подключение");
        assert_eq!(Phase::Checking.label(), "Проверка");
        assert_eq!(Phase::Connected.label(), "Подключено");
        assert_eq!(Phase::Error.label(), "Ошибка");
    }

    #[test]
    fn socks_address_is_loopback() {
        let settings = Settings {
            socks_port: 1088,
            ..Settings::default()
        };
        assert_eq!(settings.socks_addr().to_string(), "127.0.0.1:1088");
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "svwin-desktop-settings-{}-{id}-{name}",
            std::process::id()
        ))
    }

    #[test]
    fn settings_round_trip_save_load() {
        let dir = temp_dir("round-trip");
        let path = dir.join("desktop-gui.json");
        let settings = Settings {
            theme: Theme::Light,
            socks_port: 1088,
            tun: true,
            ipv6: false,
            mtu: 1400,
            tray: false,
            ..Settings::default()
        };
        settings.save_to(&path).expect("save");
        assert_eq!(Settings::load_from(&path), settings);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn settings_file_is_private_because_it_holds_the_subscription() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("private");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("desktop-gui.json");
        let settings = Settings {
            subscription_url: Some("https://example.com/sub?token=secret".to_owned()),
            ..Settings::default()
        };
        settings.save_to(&path).expect("save");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_settings_file_gives_defaults() {
        let dir = temp_dir("corrupt");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("desktop-gui.json");
        std::fs::write(&path, "{ not json").expect("write");
        assert_eq!(Settings::load_from(&path), Settings::default());
        std::fs::write(&path, r#"{"socks_port": 0, "mtu": 10}"#).expect("write");
        assert_eq!(Settings::load_from(&path), Settings::default());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn broken_or_empty_json_is_rejected_without_panic() {
        for text in [
            "",
            "   ",
            "{",
            "[]",
            "null",
            "42",
            "\"dark\"",
            "{\"theme\":",
            "{\"theme\": null}",
        ] {
            assert!(Settings::from_json(text).is_err(), "accepted: {text:?}");
        }
    }

    #[test]
    fn broken_or_empty_file_gives_defaults() {
        let dir = temp_dir("broken-file");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("desktop-gui.json");
        for text in ["", "   ", "{ not json", "[]", "null", "42", "{\"theme\":"] {
            std::fs::write(&path, text).expect("write");
            assert_eq!(
                Settings::load_from(&path),
                Settings::default(),
                "text: {text:?}"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_file_gives_defaults() {
        let dir = temp_dir("missing");
        assert_eq!(
            Settings::load_from(&dir.join("does-not-exist.json")),
            Settings::default()
        );
    }

    #[test]
    fn unknown_field_policy_is_strict_import_tolerant_load() {
        let fields =
            r#""theme":"dark","socks_port":1080,"tun":true,"ipv6":true,"mtu":1500,"tray":true"#;
        let with_extra = format!("{{{fields},\"extra\":1}}");
        // Strict import rejects unknown fields.
        assert!(Settings::from_json(&with_extra).is_err());
        // Tolerant load ignores them and keeps the known values.
        let dir = temp_dir("unknown-field");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("desktop-gui.json");
        std::fs::write(&path, with_extra).expect("write");
        assert_eq!(Settings::load_from(&path), Settings::default());
        let _ = std::fs::remove_dir_all(dir);
    }

    fn settings_json(mtu: &str, socks_port: &str) -> String {
        format!(
            r#"{{"theme":"dark","socks_port":{socks_port},"tun":false,"ipv6":true,"mtu":{mtu},"tray":true}}"#
        )
    }

    #[test]
    fn mtu_and_port_boundaries_are_enforced_on_import() {
        for (mtu, port) in [
            ("0", "1080"),
            ("1", "1080"),
            ("65536", "1080"),
            ("-1", "1080"),
            ("1.5", "1080"),
            ("1500", "0"),
            ("1500", "65536"),
            ("1500", "-1"),
            ("1500", "1.5"),
        ] {
            assert!(
                Settings::from_json(&settings_json(mtu, port)).is_err(),
                "accepted mtu={mtu} port={port}"
            );
        }
        let min = Settings::from_json(&settings_json("576", "1")).expect("lowest values");
        assert_eq!((min.mtu, min.socks_port), (576, 1));
        let max = Settings::from_json(&settings_json("65535", "65535")).expect("highest values");
        assert_eq!((max.mtu, max.socks_port), (65535, 65535));
    }

    #[test]
    fn out_of_range_fields_fall_back_to_defaults_on_load() {
        let default = Settings::default();
        let dir = temp_dir("out-of-range");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("desktop-gui.json");
        // Each invalid field keeps its own default; the others are still read.
        for (mtu, port) in [
            ("0", "1080"),
            ("1", "1080"),
            ("65536", "1080"),
            ("1500", "0"),
            ("1500", "65536"),
        ] {
            std::fs::write(&path, settings_json(mtu, port)).expect("write");
            let loaded = Settings::load_from(&path);
            assert_eq!(loaded.mtu, default.mtu, "mtu={mtu}");
            assert_eq!(loaded.socks_port, default.socks_port, "port={port}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn negative_numbers_are_rejected() {
        // There are no timeout settings in the GUI format; negative numbers in
        // any numeric field must not be accepted.
        for text in [
            r#"{"theme":"dark","socks_port":-1,"tun":false,"ipv6":true,"mtu":1500,"tray":true}"#,
            r#"{"theme":"dark","socks_port":1080,"tun":false,"ipv6":true,"mtu":-1500,"tray":true}"#,
        ] {
            assert!(Settings::from_json(text).is_err(), "accepted: {text}");
        }
        let dir = temp_dir("negative");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("desktop-gui.json");
        std::fs::write(
            &path,
            r#"{"theme":"dark","socks_port":-1,"tun":true,"ipv6":true,"mtu":-1500,"tray":true}"#,
        )
        .expect("write");
        assert_eq!(Settings::load_from(&path), Settings::default());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn old_format_without_new_fields_is_migrated_on_load() {
        // No version field exists: an old file with fewer keys loads field by
        // field, and every missing key keeps its default.
        let dir = temp_dir("old-format");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("desktop-gui.json");
        std::fs::write(&path, r#"{"theme":"light","socks_port":2080,"tun":true}"#).expect("write");
        assert_eq!(
            Settings::load_from(&path),
            Settings {
                theme: Theme::Light,
                socks_port: 2080,
                tun: true,
                ..Settings::default()
            }
        );
        // The strict import path requires the full current format.
        assert!(Settings::import_from(&path).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn export_import_round_trips_every_theme() {
        let dir = temp_dir("themes");
        let path = dir.join("settings-export.json");
        for theme in Theme::ALL {
            let settings = Settings {
                theme,
                socks_port: 1088,
                tun: true,
                ipv6: false,
                mtu: 1400,
                tray: false,
                ..Settings::default()
            };
            settings.save_to(&path).expect("export");
            assert_eq!(Settings::import_from(&path).expect("import"), settings);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn settings_export_import_round_trip() {
        let dir = temp_dir("export-import");
        let path = dir.join("settings-export.json");
        let settings = Settings {
            theme: Theme::System,
            socks_port: 2080,
            tun: true,
            ipv6: false,
            mtu: 1300,
            tray: false,
            ..Settings::default()
        };
        settings.save_to(&path).expect("export");
        assert_eq!(Settings::import_from(&path).expect("import"), settings);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn invalid_import_is_rejected_without_changing_settings() {
        let current = Settings {
            socks_port: 1088,
            ..Settings::default()
        };
        let mut applied = current.clone();
        for text in [
            "{ not json",
            r#"{"theme": "dark"}"#,
            r#"{"theme": "neon", "socks_port": 1080, "tun": false, "ipv6": true, "mtu": 1500, "tray": true}"#,
            r#"{"theme": "dark", "socks_port": 0, "tun": false, "ipv6": true, "mtu": 1500, "tray": true}"#,
            r#"{"theme": "dark", "socks_port": 1080, "tun": false, "ipv6": true, "mtu": 10, "tray": true}"#,
            r#"{"theme": "dark", "socks_port": 1080, "tun": "yes", "ipv6": true, "mtu": 1500, "tray": true}"#,
            r#"{"theme": "dark", "socks_port": 1080, "tun": false, "ipv6": true, "mtu": 1500, "tray": true, "extra": 1}"#,
        ] {
            assert!(Settings::from_json(text).is_err(), "accepted: {text}");
            // The GUI applies an import only on Ok, so a rejected file changes nothing.
            if let Ok(imported) = Settings::from_json(text) {
                applied = imported;
            }
        }
        assert_eq!(applied, current);

        let dir = temp_dir("invalid-import");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("settings-export.json");
        std::fs::write(&path, "{ not json").expect("write");
        if let Ok(imported) = Settings::import_from(&path) {
            applied = imported;
        }
        assert_eq!(applied, current);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reset_restores_defaults() {
        let mut settings = Settings {
            theme: Theme::Light,
            socks_port: 2080,
            tun: true,
            ipv6: false,
            mtu: 1300,
            tray: false,
            ..Settings::default()
        };
        settings.reset();
        assert_eq!(settings, Settings::default());
    }

    #[test]
    fn rejects_invalid_settings() {
        let invalid_port = Settings {
            socks_port: 0,
            ..Settings::default()
        };
        assert!(invalid_port.validate().is_err());
        let small_mtu = Settings {
            mtu: crate::settings::MIN_MTU - 1,
            ..Settings::default()
        };
        assert!(small_mtu.validate().is_err());
        let large_mtu = Settings {
            mtu: crate::settings::MAX_MTU + 1,
            ..Settings::default()
        };
        assert!(large_mtu.validate().is_err());
        let valid = Settings {
            socks_port: 65535,
            mtu: crate::settings::MAX_MTU,
            ..Settings::default()
        };
        assert!(valid.validate().is_ok());
    }

    #[test]
    fn reorders_servers_by_tag() {
        let entry = |tag: &str| ServerEntry {
            tag: tag.to_owned(),
            protocol: "VLESS",
            ping_ms: None,
            speed_mbps: None,
            cooldown_secs: 0,
            health: Health::Unknown,
            active: false,
        };
        let mut servers = vec![entry("a"), entry("b"), entry("c")];
        reorder_servers(
            &mut servers,
            &["c".to_owned(), "a".to_owned(), "b".to_owned()],
        );
        let tags: Vec<&str> = servers.iter().map(|s| s.tag.as_str()).collect();
        assert_eq!(tags, ["c", "a", "b"]);
    }

    #[test]
    fn calibration_prefers_real_latency_then_tcp() {
        let entry = |tag: &str| ServerEntry {
            tag: tag.to_owned(),
            protocol: "VLESS",
            ping_ms: None,
            speed_mbps: None,
            cooldown_secs: 0,
            health: Health::Unknown,
            active: false,
        };
        let ping = |tag: &str, tcp: Option<u64>, real: Option<u64>| ServerPing {
            tag: tag.to_owned(),
            name: tag.to_owned(),
            country: None,
            tcp_ms: tcp,
            real_ms: real,
            error: real.is_none().then(|| "timeout".to_owned()),
        };
        let mut servers = vec![entry("slow"), entry("fast"), entry("tcp-only")];
        let pings = vec![
            ping("slow", Some(10), Some(300)),
            ping("fast", Some(20), Some(40)),
            ping("tcp-only", Some(5), None),
        ];
        assert_eq!(
            apply_calibration(&mut servers, &pings).as_deref(),
            Some("fast")
        );
        assert_eq!(servers[0].ping_ms, Some(300));
        assert_eq!(servers[1].ping_ms, Some(40));
        assert_eq!(servers[2].ping_ms, Some(5));

        // Without any real answer the TCP baseline decides.
        let mut servers = vec![entry("slow"), entry("fast")];
        let pings = vec![ping("slow", Some(90), None), ping("fast", Some(30), None)];
        assert_eq!(
            apply_calibration(&mut servers, &pings).as_deref(),
            Some("fast")
        );
    }

    fn server_entry(tag: &str, ping_ms: Option<u64>, speed_mbps: Option<f64>) -> ServerEntry {
        ServerEntry {
            tag: tag.to_owned(),
            protocol: "VLESS",
            ping_ms,
            speed_mbps,
            cooldown_secs: 0,
            health: Health::Unknown,
            active: false,
        }
    }

    #[test]
    fn probe_outcomes_train_the_bandit_and_start_a_cooldown() {
        let mut bandit = ServerBandit::new(7);
        let ping = |tag: &str, real: Option<u64>| ServerPing {
            tag: tag.to_owned(),
            name: tag.to_owned(),
            country: None,
            tcp_ms: real.or(Some(10)),
            real_ms: real,
            error: real.is_none().then(|| "timeout".to_owned()),
        };
        let speeds = HashMap::from([("good".to_owned(), 42.0)]);

        record_ping_outcomes(
            &mut bandit,
            &[ping("good", Some(40)), ping("dead", None)],
            &speeds,
            1_000,
        );

        assert!(!bandit.suspect("good", 1_000));
        assert!(
            bandit.suspect("dead", 1_000),
            "a failed probe cools the arm"
        );
        assert!(
            bandit.arm("good").expect("arm").mean() > 0.5,
            "an answer with speed rewards the arm"
        );
    }

    #[test]
    fn bandit_view_shows_cached_speed_and_cooldown() {
        let mut bandit = ServerBandit::new(3);
        bandit.remember_speed("a", 55.0, 100);
        bandit.record_live_failure("b", FailureClass::Server, 100);
        let mut servers = vec![
            server_entry("a", Some(20), None),
            server_entry("b", None, None),
        ];

        apply_bandit_view(&mut servers, &bandit, 101);

        assert_eq!(servers[0].speed_mbps, Some(55.0));
        assert_eq!(servers[0].cooldown_secs, 0);
        assert!(servers[1].cooldown_secs > 0);
        assert_eq!(servers[1].speed_mbps, None);
    }

    #[test]
    fn best_server_prefers_measured_speed_then_ping() {
        // A clearly faster server wins even with the worse ping.
        let servers = vec![
            server_entry("fast-ping", Some(10), Some(5.0)),
            server_entry("fast-speed", Some(80), Some(50.0)),
        ];
        assert_eq!(best_server(&servers).as_deref(), Some("fast-speed"));

        // Speeds within the tie fraction go to the better ping.
        let servers = vec![
            server_entry("low-ping", Some(10), Some(46.0)),
            server_entry("high-ping", Some(80), Some(50.0)),
        ];
        assert_eq!(best_server(&servers).as_deref(), Some("low-ping"));

        // Without speeds the smallest latency wins; unmeasured never wins,
        // and a real answer beats a lower TCP-only baseline.
        let servers = vec![
            server_entry("slow", Some(90), None),
            server_entry("fast", Some(30), None),
            server_entry("unmeasured", None, None),
        ];
        assert_eq!(best_server(&servers).as_deref(), Some("fast"));
        let mut tcp_only = server_entry("tcp-only", Some(5), None);
        tcp_only.health = Health::Unknown;
        let mut real = server_entry("real", Some(40), None);
        real.health = Health::Healthy;
        assert_eq!(
            best_server(&[tcp_only, real]).as_deref(),
            Some("real"),
            "a real answer outranks a lower TCP-only baseline"
        );
        assert_eq!(best_server(&[]), None);
    }

    #[test]
    fn bandit_feedback_learns_from_a_failure_and_drops_the_ping_cache() {
        let dir = temp_dir("bandit-feedback");
        std::fs::create_dir_all(&dir).expect("dir");
        let bandit_path = dir.join("bandit.json");
        let ping_path = dir.join("ping-cache.json");
        let mut bandit = ServerBandit::new(9);
        bandit.record(
            "dead",
            BanditOutcome::Success {
                mbps: Some(10.0),
                rtt_ms: Some(50.0),
            },
        );
        bandit.save(&bandit_path).expect("bandit save");
        let ping = |tag: &str| ServerPing {
            tag: tag.to_owned(),
            name: tag.to_owned(),
            country: None,
            tcp_ms: Some(10),
            real_ms: Some(10),
            error: None,
        };
        let mut cache = calibration::PingCache::load_from(&ping_path);
        cache.insert(
            "dead".to_owned(),
            ping("dead"),
            std::time::SystemTime::now(),
        );
        cache.insert(
            "alive".to_owned(),
            ping("alive"),
            std::time::SystemTime::now(),
        );
        cache.save_to(&ping_path).expect("cache save");

        let feedback = bandit_feedback(bandit, Some(bandit_path.clone()), Some(ping_path.clone()));
        feedback.connect_failed("dead", FailureClass::Server);
        drop(feedback);

        let loaded = ServerBandit::load(&bandit_path, 9)
            .expect("load")
            .expect("state");
        assert!(loaded.suspect("dead", now_secs()));
        let cache = calibration::PingCache::load_from(&ping_path);
        assert_eq!(cache.len(), 1, "only the failed server's entry is dropped");
        assert!(
            cache
                .fresh(
                    "alive",
                    std::time::SystemTime::now(),
                    calibration::CACHE_TTL
                )
                .is_some()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn duplicate_tag_warnings_stay_in_the_debug_log() {
        assert!(is_debug_warning(
            r#"duplicate tag "Канада" renamed to "Канада-2""#
        ));
        assert!(is_debug_warning("дубликат тега: X"));
        assert!(!is_debug_warning(
            "unsupported encryption \"mlkem768x25519plus\""
        ));
    }

    #[test]
    fn subscription_and_apps_are_persisted_with_the_settings() {
        let dir = temp_dir("subscription");
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("settings.json");
        let mut settings = Settings::default();
        assert!(settings.remember_subscription("https://example.com/sub"));
        settings.set_selected_apps(["firefox", "telegram"]);
        settings.save_to(&path).expect("save");
        let loaded = Settings::load_from(&path);
        assert_eq!(loaded.subscription_text(), settings.subscription_text());
        assert_eq!(loaded.selected_apps, settings.selected_apps);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn strict_import_keeps_subscription_optional() {
        let base =
            r#""theme":"dark","socks_port":1080,"tun":true,"ipv6":true,"mtu":1500,"tray":true"#;
        let without = Settings::from_json(&format!("{{{base}}}")).expect("old export");
        assert!(without.subscription_text().is_empty());
        assert!(without.selected_apps.is_empty());
        let with = Settings::from_json(&format!(
            "{{{base},\"subscription\":\"https://example.com/sub\",\"apps\":[\"firefox\"]}}"
        ))
        .expect("new export");
        assert_eq!(with.subscription_text(), "https://example.com/sub");
        assert_eq!(with.selected_apps, ["firefox"]);
        assert!(Settings::from_json(&format!("{{{base},\"subscription\":5}}")).is_err());
    }

    #[test]
    fn tun_settings_document_carries_the_saved_hwid() {
        let hex = "0123456789abcdef0123456789abcdef";
        let mut settings = Settings::default();
        settings.set_custom_hwid(hex).expect("valid custom");
        let document = tun_settings_document(&settings, "https://example.com/sub?token=x");
        assert_eq!(document["hwid"]["mode"], "custom");
        assert_eq!(document["hwid"]["value"], hex);
        assert_eq!(
            document["subscription"]["url"],
            "https://example.com/sub?token=x"
        );

        settings.set_preset_hwid("preset-hwid");
        let document = tun_settings_document(&settings, "vless://x@host:443");
        assert_eq!(document["hwid"]["mode"], "preset");
        assert_eq!(document["hwid"]["preset"], "preset-hwid");

        // The daemon reads the document with `Settings::from_document`.
        let parsed = Settings::from_document(&document);
        assert_eq!(parsed.hwid_mode, HwidChoice::Preset);
        assert_eq!(parsed.preset_value, "preset-hwid");
        assert_eq!(parsed.subscription_text(), "vless://x@host:443");
    }

    /// The daemon reads the document with `Settings::from_document`: the
    /// GUI's network preferences must survive that trip (T476).
    #[test]
    fn tun_settings_document_forwards_the_network_preferences() {
        let settings = Settings {
            ipv6: false,
            mtu: 1280,
            mark: 0x5300,
            tun_mark: Some(2),
            tun_table: Some(100),
            ..Settings::default()
        };
        let document = tun_settings_document(&settings, "vless://x@host:443");
        let parsed = Settings::from_document(&document);
        assert!(!parsed.ipv6, "IPv6 off must reach the TUN daemon");
        assert_eq!(parsed.mtu, 1280);
        assert_eq!(parsed.mark, 0x5300);
        assert_eq!(parsed.tun_mark, Some(2));
        assert_eq!(parsed.tun_table, Some(100));
    }

    #[test]
    fn tun_settings_document_falls_back_to_auto_for_an_empty_hwid() {
        let mut settings = Settings {
            hwid_mode: HwidChoice::Custom,
            hwid_value: "   ".to_owned(),
            ..Settings::default()
        };
        let document = tun_settings_document(&settings, "https://example.com/sub");
        assert_eq!(document["hwid"]["mode"], "auto");
        assert!(document["hwid"].get("value").is_none());
        assert_eq!(document["subscription"]["url"], "https://example.com/sub");
        settings.reset_hwid_to_auto();
        let document = tun_settings_document(&settings, "https://example.com/sub");
        assert_eq!(document["hwid"]["mode"], "auto");
    }

    #[cfg(unix)]
    #[test]
    fn tun_settings_file_is_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("svwin-tun-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("tun.json");
        write_private(&path, r#"{"subscription":{"url":"https://example.com"}}"#).expect("write");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tun_command_line_runs_the_daemon_as_root() {
        let args = tun_arguments(
            Path::new("/usr/bin/svwin-desktop"),
            "https://example.com/sub?token=secret",
            Some(Path::new("/home/q/.config/svwin/desktop-gui-tun.json")),
            Some("🇸🇪 Швеция-2"),
            None,
            None,
        );
        assert_eq!(
            args,
            [
                "-n",
                "/usr/bin/svwin-desktop",
                "--settings",
                "/home/q/.config/svwin/desktop-gui-tun.json",
                "run",
                "--tun",
                "--log-level",
                "warn",
                "--server",
                "🇸🇪 Швеция-2",
            ]
        );
        assert!(!args.iter().any(|arg| arg.contains("token")));
        let args = tun_arguments(
            Path::new("svwin-desktop"),
            "vless://x@host:443",
            None,
            None,
            None,
            None,
        );
        assert!(!args.iter().any(|arg| arg == "--server"));
        assert!(!args.iter().any(|arg| arg == "--socks"));
        let args = tun_arguments(
            Path::new("svwin-desktop"),
            "vless://x@host:443",
            Some(Path::new("tun.json")),
            None,
            Some(Path::new("/tmp/apps.txt")),
            Some(Path::new("/run/user/1000/svwin-tun.sock")),
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--split-apps", "/tmp/apps.txt"])
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--control-socket", "/run/user/1000/svwin-tun.sock"])
        );
    }

    #[test]
    fn tun_process_surfaces_stderr_and_exit_code() {
        let mut command = ProcessCommand::new("sh");
        command
            .arg("-c")
            .arg("echo 'TUN: operation not permitted' >&2; exit 3");
        let mut process = TunProcess::spawn_command(command).expect("spawn");
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = process.exited() {
                break status;
            }
            assert!(Instant::now() < deadline, "process did not exit");
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(3));
        let details = process.diagnostics();
        assert!(details.contains("operation not permitted"), "{details}");
    }

    #[test]
    fn tun_process_stop_terminates_the_daemon() {
        let mut command = ProcessCommand::new("sh");
        command.arg("-c").arg("sleep 30");
        let mut process = TunProcess::spawn_command(command).expect("spawn");
        std::thread::sleep(Duration::from_millis(50));
        assert!(process.exited().is_none());
        process.stop();
        assert!(process.exited().is_some());
    }

    /// Waits until `check` accepts the shared state.
    async fn wait_for(
        state: &Arc<Mutex<EngineState>>,
        mut check: impl FnMut(&EngineState) -> bool,
    ) -> EngineState {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let snapshot = state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if check(&snapshot) {
                return snapshot;
            }
            assert!(Instant::now() < deadline, "engine did not reach the state");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Runs a SOCKS5 CONNECT through `port` and returns the echoed payload.
    async fn socks_echo(port: u16, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("socks");
        stream.write_all(&[5, 1, 0]).await.expect("greeting");
        let mut method = [0u8; 2];
        stream.read_exact(&mut method).await.expect("method");
        assert_eq!(method, [5, 0]);
        let mut request = vec![5, 1, 0, 1];
        match target.ip() {
            IpAddr::V4(ip) => request.extend_from_slice(&ip.octets()),
            IpAddr::V6(_) => panic!("IPv4 test target"),
        }
        request.extend_from_slice(&target.port().to_be_bytes());
        stream.write_all(&request).await.expect("request");
        let mut reply = [0u8; 10];
        stream.read_exact(&mut reply).await.expect("reply");
        assert_eq!(reply[1], 0, "SOCKS5 CONNECT refused");
        stream.write_all(payload).await.expect("payload");
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.expect("echo");
        echoed
    }

    /// Set in the environment of the isolated worker process: the fd/thread
    /// test re-executes itself alone and measures there (see the test).
    #[cfg(target_os = "linux")]
    const FD_THREAD_WORKER_ENV: &str = "SVWIN_FD_THREAD_WORKER";

    /// Repeated connect/disconnect cycles must return every descriptor and
    /// thread: a tunnel owns a listener, tasks and channels, and a leak would
    /// only show after many reconnects (the desktop toggles the tunnel all
    /// day). The warmup cycle absorbs one-time runtime state.
    ///
    /// `/proc/self/fd` and `/proc/self/task` are process-wide, and the suite
    /// runs tests in parallel: sampled next to a neighbour, the difference
    /// measures the neighbour, not this engine (T555 saw `fd leak: 43 -> 66`
    /// at 12 threads; with a 32-descriptor neighbour held for 6 s this test
    /// failed 1/10 runs). So the measurement runs in a dedicated child process
    /// of the same test binary: `--exact` starts only this test there and the
    /// counters belong to it alone. The parent only checks the child's
    /// verdict; the marker line guards against a filter matching no test.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn connect_disconnect_cycles_do_not_leak_fds_or_threads() {
        if std::env::var_os(FD_THREAD_WORKER_ENV).is_none() {
            let executable = std::env::current_exe().expect("test executable");
            let output = ProcessCommand::new(executable)
                .args([
                    "--exact",
                    "gui::engine::tests::connect_disconnect_cycles_do_not_leak_fds_or_threads",
                    "--nocapture",
                ])
                .env(FD_THREAD_WORKER_ENV, "1")
                .output()
                .expect("spawn the isolated worker");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                stdout.contains("fd-thread-worker"),
                "the isolated worker did not run:\n{stdout}{stderr}"
            );
            assert!(
                output.status.success(),
                "the isolated worker failed ({}):\n{stdout}{stderr}",
                output.status
            );
            return;
        }
        let count = |path: &str| {
            std::fs::read_dir(path)
                .map(|entries| entries.count())
                .unwrap_or(0)
        };
        // Sample the minimum over a short window so that a descriptor closed
        // asynchronously after `Disconnected` does not look like a baseline.
        let settled = |path: &str| {
            let mut min = usize::MAX;
            for _ in 0..20 {
                min = min.min(count(path));
                std::thread::sleep(Duration::from_millis(25));
            }
            min
        };
        let engine = EngineHandle::spawn(EngineOptions {
            subscription: Some(
                r#"{"api_version":1,"outbounds":[
                    {"tag":"direct","protocol":"freedom"},
                    {"tag":"dead","protocol":"vless","settings":{"vnext":[
                        {"address":"127.0.0.1","port":9,
                         "users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]}}
                ]}"#
                .to_owned(),
            ),
            settings: Settings {
                socks_port: 0, // ephemeral: no port reuse between cycles
                tun: false,
                tray: false,
                ..Settings::default()
            },
            ..EngineOptions::default()
        });
        let shared = engine.shared_state();
        engine.send(Command::LoadCached);
        wait_for(&shared, |s| !s.servers.is_empty()).await;
        let cycle = || {
            let engine = engine.clone();
            let shared = Arc::clone(&shared);
            async move {
                engine.send(Command::Connect);
                wait_for(&shared, |s| s.phase == Phase::Connected).await;
                engine.send(Command::Disconnect);
                wait_for(&shared, |s| s.phase == Phase::Disconnected).await;
            }
        };
        cycle().await;
        let (fds, threads) = (settled("/proc/self/fd"), settled("/proc/self/task"));
        for _ in 0..10 {
            cycle().await;
        }
        let fds_after = settled("/proc/self/fd");
        let threads_after = settled("/proc/self/task");
        println!("fd-thread-worker fds={fds}->{fds_after} threads={threads}->{threads_after}");
        assert!(fds_after <= fds, "fd leak: {fds} -> {fds_after}");
        assert!(
            threads_after <= threads,
            "thread leak: {threads} -> {threads_after}"
        );
        engine.send(Command::Quit);
    }

    #[tokio::test]
    async fn connects_relays_and_counts_traffic() {
        // Echo server the SOCKS5 client talks to.
        let echo = TcpListener::bind("127.0.0.1:0").await.expect("echo");
        let echo_addr = echo.local_addr().expect("echo addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = echo.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 64];
                    while let Ok(length) = socket.read(&mut buffer).await {
                        if length == 0 || socket.write_all(&buffer[..length]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let port = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("port");
            probe.local_addr().expect("port addr").port()
        };
        let (commands, receiver) = mpsc::unbounded_channel();
        let state = Arc::new(Mutex::new(EngineState::new(&EngineOptions::default())));
        let mut engine = Engine::new(
            receiver,
            Arc::clone(&state),
            None,
            Arc::new(AtomicU64::new(0)),
            Arc::new(Mutex::new(None)),
            Arc::new(tokio::sync::Notify::new()),
        );
        // Direct outbound: no subscription server is needed for the relay.
        let json = r#"{"api_version":1,"outbounds":[{"tag":"direct","protocol":"freedom"}]}"#;
        engine.loaded = Some(
            crate::config::load(json, &LoadOptions::default())
                .await
                .expect("config"),
        );
        {
            let mut state = state.lock().expect("state");
            state.servers = vec![ServerEntry {
                tag: "direct".to_owned(),
                protocol: "direct",
                ping_ms: None,
                speed_mbps: None,
                cooldown_secs: 0,
                health: Health::Unknown,
                active: false,
            }];
            state.selected = Some("direct".to_owned());
            state.settings.socks_port = port;
            state.settings.tray = false;
            state.settings.tun = false;
        }
        let task = tokio::spawn(engine.run());
        commands.send(Command::Connect).expect("connect");
        wait_for(&state, |s| s.phase == Phase::Connected).await;
        assert_eq!(socks_echo(port, echo_addr, b"ping").await, b"ping");

        // The stats tick runs every 250 ms.
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let stats = state.lock().expect("state").stats.clone();
            if stats.down_bytes >= 4 && stats.up_bytes >= 4 && stats.total_connections >= 1 {
                break;
            }
            assert!(Instant::now() < deadline, "stats not published: {stats:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        commands.send(Command::Disconnect).expect("disconnect");
        commands.send(Command::Quit).expect("quit");
        drop(commands);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    // --- startup cache load (T228) ---

    const CACHED_LINK: &str = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:443\
         ?encryption=none&security=tls&sni=example.com#Cached%20Server";
    const FRESH_LINK: &str = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:443\
         ?encryption=none&security=tls&sni=example.com#Fresh%20Server";

    fn seeded_cache(
        name: &str,
        source: &str,
        body: &str,
    ) -> Arc<crate::subcache::SubscriptionCache> {
        let dir = temp_dir(name);
        let cache = Arc::new(crate::subcache::SubscriptionCache::at(
            dir.join("subscription-cache.json"),
        ));
        assert!(cache.store(source, body.as_bytes(), &[]), "seed cache");
        cache
    }

    #[tokio::test]
    async fn load_cached_publishes_cached_servers_immediately() {
        // The source is unreachable (plain http is refused by policy and the
        // port is closed): the cached body must still publish, and the
        // failed background refresh must not turn the phase into Error.
        let source = "http://127.0.0.1:1/sub";
        let cache = seeded_cache("load-cached-hit", source, &format!("{CACHED_LINK}\n"));
        let engine = EngineHandle::spawn(EngineOptions {
            subscription: Some(source.to_owned()),
            subscription_cache: Some(cache),
            ..EngineOptions::default()
        });
        let shared = engine.shared_state();
        engine.send(Command::LoadCached);
        let state = wait_for(&shared, |s| {
            s.phase == Phase::Disconnected && !s.servers.is_empty()
        })
        .await;
        assert!(
            state.servers[0].tag.contains("Cached"),
            "cached body published: {:?}",
            state.servers[0].tag
        );
        // Give the doomed refresh its moment; the cached servers stay.
        tokio::time::sleep(Duration::from_millis(700)).await;
        let state = engine.snapshot();
        assert_eq!(
            state.phase,
            Phase::Disconnected,
            "refresh failure is not an engine error"
        );
        assert_eq!(state.servers.len(), 1);
        assert!(state.servers[0].tag.contains("Cached"));
        engine.send(Command::Quit);
    }

    #[tokio::test]
    async fn load_cached_miss_falls_back_to_a_fresh_load() {
        let dir = temp_dir("load-cached-miss");
        let cache = Arc::new(crate::subcache::SubscriptionCache::at(
            dir.join("subscription-cache.json"),
        ));
        let engine = EngineHandle::spawn(EngineOptions {
            subscription: Some(FRESH_LINK.to_owned()),
            subscription_cache: Some(cache),
            ..EngineOptions::default()
        });
        let shared = engine.shared_state();
        engine.send(Command::LoadCached);
        let state = wait_for(&shared, |s| !s.servers.is_empty()).await;
        assert!(
            state.servers[0].tag.contains("Fresh"),
            "{:?}",
            state.servers[0].tag
        );
        engine.send(Command::Quit);
    }

    #[tokio::test]
    async fn load_cached_without_a_cache_is_a_plain_load() {
        let engine = EngineHandle::spawn(EngineOptions {
            subscription: Some(FRESH_LINK.to_owned()),
            ..EngineOptions::default()
        });
        let shared = engine.shared_state();
        engine.send(Command::LoadCached);
        let state = wait_for(&shared, |s| !s.servers.is_empty()).await;
        assert!(state.servers[0].tag.contains("Fresh"));
        engine.send(Command::Quit);
    }

    #[tokio::test]
    async fn refreshed_event_respects_the_load_generation() {
        let source = "https://provider.example/sub";
        let cache = seeded_cache("refreshed-gen", source, &format!("{CACHED_LINK}\n"));
        let (commands, receiver) = mpsc::unbounded_channel();
        let state = Arc::new(Mutex::new(EngineState::new(&EngineOptions {
            subscription: Some(source.to_owned()),
            ..EngineOptions::default()
        })));
        let mut engine = Engine::new(
            receiver,
            Arc::clone(&state),
            Some(cache),
            Arc::new(AtomicU64::new(0)),
            Arc::new(Mutex::new(None)),
            Arc::new(tokio::sync::Notify::new()),
        );
        let cached = crate::config::load(CACHED_LINK, &LoadOptions::default())
            .await
            .expect("cached config");
        assert!(engine.publish_loaded(&cached, source, false));
        engine.loaded = Some(cached);
        let fresh = crate::config::load(FRESH_LINK, &LoadOptions::default())
            .await
            .expect("fresh config");

        // A refresh from an older generation (a manual load started after
        // it) must not clobber the servers the user is looking at.
        engine.load_generation = 7;
        engine.on_refreshed(6, source.to_owned(), Ok(Box::new(fresh.clone())));
        let snapshot = state.lock().expect("state").clone();
        assert!(
            snapshot.servers[0].tag.contains("Cached"),
            "stale refresh dropped"
        );

        // The current generation applies, keeping the selection logic.
        engine.on_refreshed(7, source.to_owned(), Ok(Box::new(fresh)));
        let snapshot = state.lock().expect("state").clone();
        assert!(
            snapshot.servers[0].tag.contains("Fresh"),
            "current refresh applied"
        );
        assert_eq!(snapshot.phase, Phase::Disconnected);
        drop(commands);
    }

    #[tokio::test]
    async fn refreshed_event_for_another_source_is_dropped() {
        let (commands, receiver) = mpsc::unbounded_channel();
        let state = Arc::new(Mutex::new(EngineState::new(&EngineOptions {
            subscription: Some("https://new.example/sub".to_owned()),
            ..EngineOptions::default()
        })));
        let mut engine = Engine::new(
            receiver,
            Arc::clone(&state),
            None,
            Arc::new(AtomicU64::new(0)),
            Arc::new(Mutex::new(None)),
            Arc::new(tokio::sync::Notify::new()),
        );
        let fresh = crate::config::load(FRESH_LINK, &LoadOptions::default())
            .await
            .expect("fresh config");
        engine.load_generation = 3;
        engine.on_refreshed(3, "https://old.example/sub".to_owned(), Ok(Box::new(fresh)));
        let snapshot = state.lock().expect("state").clone();
        assert!(
            snapshot.servers.is_empty(),
            "a superseded source never publishes"
        );
        drop(commands);
    }

    /// A tunnel handle without tasks: enough to make `tunnel.is_some()` true.
    fn fake_tunnel() -> Tunnel {
        let (shutdown, _receiver) = watch::channel(false);
        Tunnel {
            shutdown,
            tasks: Vec::new(),
            stats: Arc::new(Socks5Stats::default()),
            started: Instant::now(),
        }
    }

    /// Engine with a running (fake) tunnel and a connected UI phase.
    fn connected_engine() -> (Engine, Arc<Mutex<EngineState>>) {
        let (_commands, receiver) = mpsc::unbounded_channel();
        let state = Arc::new(Mutex::new(EngineState::new(&EngineOptions::default())));
        {
            let mut shared = state.lock().expect("state");
            shared.phase = Phase::Connected;
            // The tunnel is stopped by the test, never started (no sudo, no
            // real listener).
            shared.settings.tun = false;
            shared.settings.socks_port = 0;
        }
        let mut engine = Engine::new(
            receiver,
            Arc::clone(&state),
            None,
            Arc::new(AtomicU64::new(0)),
            Arc::new(Mutex::new(None)),
            Arc::new(tokio::sync::Notify::new()),
        );
        engine.tunnel = Some(fake_tunnel());
        (engine, state)
    }

    #[tokio::test]
    async fn a_reload_while_connected_keeps_the_tunnel_stoppable() {
        let (mut engine, state) = connected_engine();
        let loaded = crate::config::load(FRESH_LINK, &LoadOptions::default())
            .await
            .expect("config");

        assert!(engine.publish_loaded(&loaded, "test", false));

        assert_eq!(
            state.lock().expect("state").phase,
            Phase::Connected,
            "a reload must not mark the running tunnel as off"
        );
        engine.handle(Command::ToggleConnect).await;
        assert!(
            engine.tunnel.is_none(),
            "the disconnect button must still reach the running tunnel"
        );
    }

    #[tokio::test]
    async fn a_failed_reload_while_connected_keeps_the_tunnel_stoppable() {
        let (mut engine, state) = connected_engine();

        engine.report_load_error(&crate::config::ConfigError::Invalid("bad body".to_owned()));

        assert_eq!(
            state.lock().expect("state").phase,
            Phase::Connected,
            "a failed reload must not mark the running tunnel as off"
        );
        engine.handle(Command::ToggleConnect).await;
        assert!(engine.tunnel.is_none());
    }

    #[tokio::test]
    async fn quitting_flags_the_window_to_close() {
        let (mut engine, state) = connected_engine();
        assert!(!state.lock().expect("state").quit);
        assert!(engine.handle(Command::Quit).await, "quit ends the loop");
        assert!(
            state.lock().expect("state").quit,
            "the GUI closes the window only on this flag"
        );
        assert!(engine.tunnel.is_none(), "quit disconnects first");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dropping_the_engine_stops_the_tun_daemon() {
        let (_commands, receiver) = mpsc::unbounded_channel();
        let state = Arc::new(Mutex::new(EngineState::new(&EngineOptions::default())));
        let mut engine = Engine::new(
            receiver,
            state,
            None,
            Arc::new(AtomicU64::new(0)),
            Arc::new(Mutex::new(None)),
            Arc::new(tokio::sync::Notify::new()),
        );
        let mut command = ProcessCommand::new("sh");
        command.arg("-c").arg("sleep 30");
        let process = TunProcess::spawn_command(command).expect("spawn");
        let pid = process.pid;
        engine.tun = Some(process);

        drop(engine);

        // SAFETY: signal 0 only probes whether the pid exists; nothing is
        // sent to another process.
        let alive = unsafe { libc::kill(pid as libc::pid_t, 0) } == 0;
        assert!(!alive, "the privileged TUN daemon survived the engine");
    }
}
