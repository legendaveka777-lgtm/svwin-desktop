//! Server latency calibration by ping.
//!
//! [`Calibrator`] probes every proxy outbound of a configuration in parallel
//! ([`ProbeOptions::concurrency`], 16 by default), keeps a five-minute cache
//! and returns one [`ServerPing`] per server with the fields the GUI needs:
//! `tag`, `name`, `country`, `tcp_ms`, `real_ms` and `error`.
//!
//! Two probes run per server, exactly like the Android client: a plain TCP
//! handshake to the proxy endpoint (`tcp_ms`, also works for protocols this
//! build cannot construct) and a full outbound handshake plus an HTTP
//! `GET /generate_204` (`real_ms`, the latency a user actually sees).
//!
//! The cache lives in `~/.cache/svwin-desktop/ping-cache.json` (or
//! `$XDG_CACHE_HOME/...`) and is keyed by a hash of the configuration source,
//! so subscription tokens never reach the cache file. A second call within
//! [`ProbeOptions::ttl`] reuses the measurements; `force` (the GUI "refresh"
//! button, `ping --no-cache`) re-probes everything.

use std::collections::BTreeMap;
use std::future::Future;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use svwin_core::outbound::{
    BoxedStream, Outbound, OutboundError, OutboundFactory, SharedProtector, Target,
};
use svwin_core::ping::{ping_outbound, ping_tcp, probe_target};
use svwin_proto::config::OutboundConfig;
use svwin_proto::vless::VlessAddress;
use tokio::task::JoinSet;

use crate::mark::{can_mark, system_tunnel_mark};
use crate::socks5;

/// Lifetime of a cached measurement.
pub const CACHE_TTL: Duration = Duration::from_secs(300);

/// Simultaneous probes when [`ProbeOptions::concurrency`] is not changed.
pub const DEFAULT_CONCURRENCY: usize = 16;

/// Default probe timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// File name of the cache inside its directory.
const CACHE_FILE: &str = "ping-cache.json";

/// One server with its measured latency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerPing {
    /// Outbound tag.
    pub tag: String,
    /// Display name (the subscription remark; the tag carries it).
    pub name: String,
    /// Two-letter country code parsed from the name, if any.
    pub country: Option<String>,
    /// Plain TCP handshake, milliseconds.
    pub tcp_ms: Option<u64>,
    /// Full outbound handshake and HTTP probe, milliseconds.
    pub real_ms: Option<u64>,
    /// Why the real probe failed, if it did.
    pub error: Option<String>,
}

impl ServerPing {
    /// Whether the proxy itself answered. A server that only completed the TCP
    /// handshake (an unsupported protocol, a rejected login) is not available.
    pub fn is_available(&self) -> bool {
        self.real_ms.is_some()
    }

    /// Latency used for sorting: the real probe, else the TCP baseline.
    pub fn latency(&self) -> Option<u64> {
        self.real_ms.or(self.tcp_ms)
    }
}

/// Outcome of the two probes, independent of the protocol.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeOutcome {
    /// Plain TCP handshake, milliseconds.
    pub tcp_ms: Option<u64>,
    /// Full outbound probe, milliseconds.
    pub real_ms: Option<u64>,
    /// Why the real probe failed.
    pub error: Option<String>,
}

/// Runs the two probes of one server.
///
/// The trait keeps the calibration testable without a network: production code
/// uses [`RealProber`], tests use a mock.
pub trait ProbeRunner: Send + Sync {
    /// Probes `outbound` and returns both latencies.
    fn probe<'a>(
        &'a self,
        outbound: &'a OutboundConfig,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = ProbeOutcome> + Send + 'a>>;
}

/// Probe runner that dials the real servers.
pub struct RealProber {
    protector: SharedProtector,
}

impl RealProber {
    /// Creates a runner whose sockets use `protector` (the tunnel's protector
    /// when one is active, otherwise [`svwin_core::outbound::NoopProtector`]).
    pub fn new(protector: SharedProtector) -> Self {
        Self { protector }
    }
}

impl ProbeRunner for RealProber {
    fn probe<'a>(
        &'a self,
        outbound: &'a OutboundConfig,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = ProbeOutcome> + Send + 'a>> {
        Box::pin(async move {
            let endpoint = endpoint(outbound);
            let factory = OutboundFactory::new(self.protector.clone());
            let (built, build_error) = match factory.build(outbound) {
                Ok(built) => (Some(built), None),
                Err(error) => (None, Some(format!("unsupported: {error}"))),
            };
            let tcp = async {
                let (host, port) = endpoint?;
                ping_tcp(host, port, timeout, self.protector.as_ref())
                    .await
                    .ok()
                    .map(millis)
            };
            let real = async {
                match &built {
                    Some(outbound) => Some(ping_outbound(outbound, probe_target(), timeout).await),
                    None => None,
                }
            };
            let (tcp_ms, real) = tokio::join!(tcp, real);
            if let Some(error) = build_error {
                return ProbeOutcome {
                    tcp_ms,
                    real_ms: None,
                    error: Some(error),
                };
            }
            match real {
                Some(Err(error)) => ProbeOutcome {
                    tcp_ms,
                    real_ms: None,
                    error: Some(error.to_string()),
                },
                Some(Ok(latency)) => ProbeOutcome {
                    tcp_ms,
                    real_ms: Some(millis(latency)),
                    error: None,
                },
                None => ProbeOutcome {
                    tcp_ms,
                    real_ms: None,
                    error: Some("probe did not run".to_owned()),
                },
            }
        })
    }
}

/// How probe sockets avoid the system tunnel.
///
/// When our TUN is active, a plain probe socket is routed into it and the
/// handshake to a server dies inside the tunnel. The probe must take the same
/// exit as the daemon: `SO_MARK` with the tunnel mark when the process may set
/// it, or the local SOCKS5 server of the GUI when it may not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeAccess {
    /// No system tunnel is active: plain sockets.
    Direct,
    /// The tunnel is active and `SO_MARK` is permitted: mark probe sockets.
    Marked(u32),
    /// The tunnel is active but `SO_MARK` is not permitted: probe through the
    /// local SOCKS5 server.
    Socks(SocketAddr),
    /// The tunnel is active and nothing can bypass it.
    Unavailable(String),
}

impl ProbeAccess {
    /// Protector for outbound sockets of the probe.
    pub fn protector(&self) -> SharedProtector {
        match self {
            Self::Marked(mark) => {
                #[cfg(target_os = "linux")]
                {
                    return Arc::new(crate::tun::MarkProtector { mark: *mark });
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = mark;
                }
            }
            Self::Direct | Self::Socks(_) | Self::Unavailable(_) => {}
        }
        Arc::new(svwin_core::outbound::NoopProtector)
    }

    /// One-line explanation for the log, `None` when nothing special applies.
    pub fn note(&self) -> Option<String> {
        match self {
            Self::Direct => None,
            Self::Marked(mark) => Some(format!(
                "пинг через SO_MARK {mark}: обход системного туннеля"
            )),
            Self::Socks(addr) => Some(format!(
                "пинг через локальный SOCKS {addr}: нет прав на SO_MARK"
            )),
            Self::Unavailable(note) => Some(note.clone()),
        }
    }
}

/// Whether something accepts TCP connections at `addr`.
async fn reachable(addr: SocketAddr) -> bool {
    tokio::time::timeout(
        Duration::from_millis(300),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .is_ok_and(|result| result.is_ok())
}

/// Picks the probe path for the current host: direct, marked, or through the
/// local SOCKS5 server.
pub async fn probe_access(mark: u32, socks: SocketAddr) -> ProbeAccess {
    let Some(mark) = system_tunnel_mark(mark) else {
        return ProbeAccess::Direct;
    };
    if can_mark(mark) {
        return ProbeAccess::Marked(mark);
    }
    if reachable(socks).await {
        return ProbeAccess::Socks(socks);
    }
    ProbeAccess::Unavailable(format!(
        "пинг недоступен, пока системный туннель активен: нет прав на SO_MARK {mark}, локальный SOCKS {socks} не запущен"
    ))
}

/// SOCKS5 outbound used for the fallback probe.
struct SocksOutbound {
    proxy: SocketAddr,
}

impl Outbound for SocksOutbound {
    fn connect<'a>(
        &'a self,
        target: Target,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedStream, OutboundError>> + Send + 'a>> {
        Box::pin(async move {
            let stream = socks5::open_tunnel(self.proxy, &target)
                .await
                .map_err(|error| OutboundError::Io(io::Error::other(error)))?;
            Ok(Box::new(stream) as BoxedStream)
        })
    }
}

/// Real probe through a local SOCKS5 server (`GET /generate_204`).
///
/// # Errors
///
/// See [`svwin_core::ping::PingError`].
pub async fn ping_socks(
    proxy: SocketAddr,
    target: Target,
    timeout: Duration,
) -> Result<Duration, svwin_core::ping::PingError> {
    let outbound = SocksOutbound { proxy };
    ping_outbound(&outbound, target, timeout).await
}

fn address_of(host: &str) -> VlessAddress {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        VlessAddress::Ipv4(ip)
    } else if let Ok(ip) = host.parse::<Ipv6Addr>() {
        VlessAddress::Ipv6(ip)
    } else {
        VlessAddress::Domain(host.into())
    }
}

/// Prober for the fallback path: per-server TCP through the local SOCKS5
/// server, and one real HTTP probe for the active server.
pub struct SocksProber {
    proxy: SocketAddr,
    active_tag: Option<String>,
}

impl SocksProber {
    /// Creates a prober through `proxy`; `active_tag` is the server the
    /// running tunnel currently uses (its real probe is measurable).
    pub fn new(proxy: SocketAddr, active_tag: Option<String>) -> Self {
        Self { proxy, active_tag }
    }
}

impl ProbeRunner for SocksProber {
    fn probe<'a>(
        &'a self,
        outbound: &'a OutboundConfig,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = ProbeOutcome> + Send + 'a>> {
        Box::pin(async move {
            let tag = outbound.tag().to_owned();
            let endpoint = endpoint(outbound);
            let tcp = async {
                let (host, port) = endpoint?;
                let target = Target {
                    address: address_of(host),
                    port,
                };
                let started = std::time::Instant::now();
                let result =
                    tokio::time::timeout(timeout, socks5::open_tunnel(self.proxy, &target)).await;
                matches!(result, Ok(Ok(_))).then(|| millis(started.elapsed()))
            };
            let real = async {
                if self.active_tag.as_deref() != Some(tag.as_str()) {
                    return None;
                }
                ping_socks(self.proxy, probe_target(), timeout)
                    .await
                    .ok()
                    .map(millis)
            };
            let (tcp_ms, real_ms) = tokio::join!(tcp, real);
            ProbeOutcome {
                tcp_ms,
                real_ms,
                error: None,
            }
        })
    }
}

/// Tunables of one calibration.
#[derive(Debug, Clone)]
pub struct ProbeOptions {
    /// Timeout of one probe.
    pub timeout: Duration,
    /// Simultaneous probes.
    pub concurrency: usize,
    /// How long a cached measurement stays valid.
    pub ttl: Duration,
    /// Ignore the cache.
    pub force: bool,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            concurrency: DEFAULT_CONCURRENCY,
            ttl: CACHE_TTL,
            force: false,
        }
    }
}

/// Probes `outbounds` in parallel and returns one result per proxy outbound,
/// in input order.
///
/// `Direct` and `Block` are not servers and are skipped. At most
/// `options.concurrency` probes run at the same time.
pub async fn probe_servers(
    outbounds: &[OutboundConfig],
    runner: Arc<dyn ProbeRunner>,
    options: &ProbeOptions,
) -> Vec<ServerPing> {
    let candidates: Vec<OutboundConfig> = outbounds
        .iter()
        .filter(|outbound| !is_control(outbound))
        .cloned()
        .collect();
    let mut outcomes: Vec<Option<ProbeOutcome>> = vec![None; candidates.len()];
    let limit = options.concurrency.max(1);
    let mut tasks: JoinSet<(usize, ProbeOutcome)> = JoinSet::new();
    let mut next = 0;
    loop {
        while tasks.len() < limit && next < candidates.len() {
            let position = next;
            let outbound = candidates[position].clone();
            let runner = Arc::clone(&runner);
            let timeout = options.timeout;
            tasks.spawn(async move {
                let outcome = runner.probe(&outbound, timeout).await;
                (position, outcome)
            });
            next += 1;
        }
        let Some(joined) = tasks.join_next().await else {
            break;
        };
        if let Ok((position, outcome)) = joined
            && let Some(slot) = outcomes.get_mut(position)
        {
            *slot = Some(outcome);
        }
    }
    candidates
        .iter()
        .zip(outcomes)
        .map(|(outbound, outcome)| server_ping(outbound, outcome.unwrap_or_default()))
        .collect()
}

fn server_ping(outbound: &OutboundConfig, outcome: ProbeOutcome) -> ServerPing {
    let tag = outbound.tag().to_owned();
    ServerPing {
        name: tag.clone(),
        country: country_code(&tag),
        tag,
        tcp_ms: outcome.tcp_ms,
        real_ms: outcome.real_ms,
        error: outcome.error,
    }
}

/// Sorts available servers by latency, unavailable ones last; ties keep the
/// input order.
pub fn sort_by_latency(servers: &mut [ServerPing]) {
    servers.sort_by_key(|server| match server.latency() {
        Some(millis) if server.is_available() => (0u8, millis),
        _ => (1u8, u64::MAX),
    });
}

/// Keeps only servers whose proxy answered.
pub fn only_available(servers: Vec<ServerPing>) -> Vec<ServerPing> {
    servers
        .into_iter()
        .filter(ServerPing::is_available)
        .collect()
}

/// Two-letter country code from a flag emoji or a `US-` style prefix.
pub fn country_code(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    for pair in chars.windows(2) {
        let (a, b) = (pair[0] as u32, pair[1] as u32);
        if (0x1F1E6..=0x1F1FF).contains(&a) && (0x1F1E6..=0x1F1FF).contains(&b) {
            let first = char::from_u32('A' as u32 + a - 0x1F1E6)?;
            let second = char::from_u32('A' as u32 + b - 0x1F1E6)?;
            return Some(format!("{first}{second}"));
        }
    }
    let trimmed = text.trim_start_matches(|c: char| !c.is_ascii_alphabetic());
    let code: String = trimmed
        .chars()
        .take(2)
        .collect::<String>()
        .to_ascii_uppercase();
    let boundary = trimmed
        .chars()
        .nth(2)
        .is_none_or(|c| matches!(c, '-' | '_' | ' ' | '|' | ']' | ':'));
    (code.len() == 2 && code.chars().all(|c| c.is_ascii_uppercase()) && boundary).then_some(code)
}

/// One cached latencies entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedPing {
    /// Server result.
    pub ping: ServerPing,
    /// When it was measured.
    pub measured_at: SystemTime,
}

/// Five-minute latency cache.
#[derive(Debug, Clone, Default)]
pub struct PingCache {
    entries: BTreeMap<String, CachedPing>,
}

impl PingCache {
    /// Default cache file: `$XDG_CACHE_HOME/svwin-desktop/ping-cache.json`,
    /// else `~/.cache/svwin-desktop/ping-cache.json`.
    pub fn path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_CACHE_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))?;
        Some(base.join("svwin-desktop").join(CACHE_FILE))
    }

    /// Loads the cache from [`Self::path`]; a missing or corrupt file gives an
    /// empty cache.
    pub fn load() -> Self {
        Self::path().map_or_else(Self::default, |path| Self::load_from(&path))
    }

    /// Loads the cache from `path`; a missing or corrupt file gives an empty
    /// cache.
    pub fn load_from(path: &Path) -> Self {
        let Ok(text) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        let Ok(document) = serde_json::from_str::<serde_json::Value>(&text) else {
            return Self::default();
        };
        let Some(entries) = document
            .get("entries")
            .and_then(serde_json::Value::as_array)
        else {
            return Self::default();
        };
        let mut cache = Self::default();
        for entry in entries {
            let Some(key) = entry.get("key").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let measured_at = entry
                .get("measured_at")
                .and_then(serde_json::Value::as_u64)
                .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_millis(seconds)));
            let Some(measured_at) = measured_at else {
                continue;
            };
            let ping = ServerPing {
                tag: entry
                    .get("tag")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                name: entry
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                country: entry
                    .get("country")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                tcp_ms: entry.get("tcp_ms").and_then(serde_json::Value::as_u64),
                real_ms: entry.get("real_ms").and_then(serde_json::Value::as_u64),
                error: entry
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
            };
            cache
                .entries
                .insert(key.to_owned(), CachedPing { ping, measured_at });
        }
        cache
    }

    /// Saves the cache to [`Self::path`]; a missing cache directory is created.
    ///
    /// # Errors
    ///
    /// I/O errors from creating the directory or writing the file.
    pub fn save(&self) -> io::Result<()> {
        let path = Self::path()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no cache directory"))?;
        self.save_to(&path)
    }

    /// Saves the cache to `path`; a missing directory is created.
    ///
    /// # Errors
    ///
    /// I/O errors from creating the directory or writing the file.
    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        let entries: Vec<serde_json::Value> = self
            .entries
            .iter()
            .map(|(key, entry)| {
                let measured_at = entry
                    .measured_at
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |duration| duration.as_millis());
                serde_json::json!({
                    "key": key,
                    "tag": entry.ping.tag,
                    "name": entry.ping.name,
                    "country": entry.ping.country,
                    "tcp_ms": entry.ping.tcp_ms,
                    "real_ms": entry.ping.real_ms,
                    "error": entry.ping.error,
                    "measured_at": u64::try_from(measured_at).unwrap_or(u64::MAX),
                })
            })
            .collect();
        let document = serde_json::json!({"version": 1, "entries": entries});
        let text = serde_json::to_string_pretty(&document)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let name = path
            .file_name()
            .map_or_else(|| CACHE_FILE.into(), |name| name.to_string_lossy());
        let temporary = path.with_file_name(format!(".{name}.tmp.{}", std::process::id()));
        std::fs::write(&temporary, text)?;
        if let Err(error) = std::fs::rename(&temporary, path) {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        Ok(())
    }

    /// A cached result that is younger than `ttl`.
    pub fn fresh(&self, key: &str, now: SystemTime, ttl: Duration) -> Option<&ServerPing> {
        let entry = self.entries.get(key)?;
        let age = now
            .duration_since(entry.measured_at)
            .unwrap_or(Duration::ZERO);
        (age < ttl).then_some(&entry.ping)
    }

    /// Stores one measurement.
    pub fn insert(&mut self, key: String, ping: ServerPing, now: SystemTime) {
        self.entries.insert(
            key,
            CachedPing {
                ping,
                measured_at: now,
            },
        );
    }

    /// Drops every entry measured for server `tag`; returns how many were
    /// removed.
    ///
    /// The tag is stored with each result, so a server that just failed loses
    /// its cached latency whichever subscription key it was measured under.
    pub fn invalidate_tag(&mut self, tag: &str) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.ping.tag != tag);
        before - self.entries.len()
    }

    /// Drops entries older than `ttl`.
    pub fn prune(&mut self, now: SystemTime, ttl: Duration) {
        self.entries.retain(|_, entry| {
            now.duration_since(entry.measured_at)
                .unwrap_or(Duration::ZERO)
                < ttl
        });
    }

    /// Number of cached entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Calibration with a persistent cache.
///
/// The GUI keeps one instance for its lifetime and calls [`Self::calibrate`];
/// the CLI creates one per run. Cached measurements younger than the TTL are
/// reused, everything else is probed and written back.
#[derive(Debug, Default)]
pub struct Calibrator {
    cache: PingCache,
    cache_path: Option<PathBuf>,
}

impl Calibrator {
    /// Creates a calibrator with the default cache file.
    pub fn new() -> Self {
        Self {
            cache: PingCache::load(),
            cache_path: PingCache::path(),
        }
    }

    /// Creates a calibrator with an explicit cache file (tests, embeddings).
    pub fn with_cache_path(path: PathBuf) -> Self {
        Self {
            cache: PingCache::load_from(&path),
            cache_path: Some(path),
        }
    }

    /// Creates a calibrator with an in-memory cache (no file is written).
    pub fn in_memory() -> Self {
        Self::default()
    }

    /// Drops the cached measurements of `tag` from memory and from the cache
    /// file, so the next calibration re-probes a server that just failed.
    /// Returns how many entries were removed.
    pub fn invalidate_tag(&mut self, tag: &str) -> usize {
        let removed = self.cache.invalidate_tag(tag);
        if removed > 0
            && let Some(path) = &self.cache_path
            && let Err(error) = self.cache.save_to(path)
        {
            log::debug!("ping cache: cannot write {}: {error}", path.display());
        }
        removed
    }

    /// Calibrates `outbounds` for `source`, reusing fresh cache entries.
    ///
    /// # Errors
    ///
    /// Never fails: probe failures are reported per server in
    /// [`ServerPing::error`], and a cache write error is only logged.
    pub async fn calibrate(
        &mut self,
        source: &str,
        outbounds: &[OutboundConfig],
        options: &ProbeOptions,
        runner: Arc<dyn ProbeRunner>,
    ) -> Vec<ServerPing> {
        self.calibrate_at(source, outbounds, options, runner, SystemTime::now())
            .await
    }

    /// [`Self::calibrate`] with an explicit clock (tests).
    pub async fn calibrate_at(
        &mut self,
        source: &str,
        outbounds: &[OutboundConfig],
        options: &ProbeOptions,
        runner: Arc<dyn ProbeRunner>,
        now: SystemTime,
    ) -> Vec<ServerPing> {
        let hashed = source_hash(source);
        let indices: Vec<usize> = outbounds
            .iter()
            .enumerate()
            .filter(|(_, outbound)| !is_control(outbound))
            .map(|(index, _)| index)
            .collect();
        let keys: Vec<String> = indices
            .iter()
            .map(|index| cache_key(&hashed, &outbounds[*index]))
            .collect();
        let mut results: BTreeMap<usize, ServerPing> = BTreeMap::new();
        let mut to_probe: Vec<OutboundConfig> = Vec::new();
        let mut probe_indices: Vec<usize> = Vec::new();
        for (slot, index) in indices.iter().enumerate() {
            if !options.force
                && let Some(cached) = self.cache.fresh(&keys[slot], now, options.ttl)
            {
                results.insert(*index, cached.clone());
                continue;
            }
            to_probe.push(outbounds[*index].clone());
            probe_indices.push(*index);
        }
        if !to_probe.is_empty() {
            let probed = probe_servers(&to_probe, runner, options).await;
            for (position, ping) in probed.into_iter().enumerate() {
                let index = probe_indices[position];
                self.cache.insert(keys[position].clone(), ping.clone(), now);
                results.insert(index, ping);
            }
        }
        self.cache.prune(now, options.ttl);
        if let Some(path) = &self.cache_path
            && let Err(error) = self.cache.save_to(path)
        {
            log::debug!("ping cache: cannot write {}: {error}", path.display());
        }
        results.values().cloned().collect()
    }
}

/// Hash of the configuration source; keeps subscription tokens out of the
/// cache file.
fn source_hash(source: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    source.hash(&mut hasher);
    hasher.finish()
}

fn cache_key(source_hash: &u64, outbound: &OutboundConfig) -> String {
    let (host, port) = endpoint(outbound).unwrap_or(("", 0));
    format!(
        "{source_hash:016x}:{}:{host}:{port}",
        outbound.tag().replace(':', "_")
    )
}

fn is_control(outbound: &OutboundConfig) -> bool {
    matches!(outbound, OutboundConfig::Direct | OutboundConfig::Block)
}

/// Proxy endpoint of an outbound for the TCP baseline.
fn endpoint(outbound: &OutboundConfig) -> Option<(&str, u16)> {
    match outbound {
        OutboundConfig::Vless { base, .. }
        | OutboundConfig::Vmess { base, .. }
        | OutboundConfig::Trojan { base, .. }
        | OutboundConfig::AnyTls { base, .. }
        | OutboundConfig::Naive { base, .. } => Some((&base.endpoint.host, base.endpoint.port)),
        OutboundConfig::Shadowsocks { endpoint, .. } | OutboundConfig::Tuic { endpoint, .. } => {
            Some((&endpoint.host, endpoint.port))
        }
        OutboundConfig::WireGuard { peers, .. } => {
            let peer = peers.first()?;
            let (host, port) = peer.endpoint.as_deref()?.rsplit_once(':')?;
            Some((host.trim_matches(['[', ']']), port.parse().ok()?))
        }
        OutboundConfig::Direct | OutboundConfig::Block => None,
    }
}

fn millis(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_micros().div_ceil(1000))
        .unwrap_or(u64::MAX)
        .max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use svwin_proto::config::parse_config;

    const CONFIG: &str = r#"{"api_version":1,"outbounds":[
        {"tag":"NL-1","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,
          "users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]}},
        {"tag":"DE-1","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":444,
          "users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]}},
        {"tag":"US-1","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":445,
          "users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]}}
    ]}"#;

    struct MockProber {
        calls: AtomicUsize,
        latency: u64,
        fail: bool,
    }

    impl MockProber {
        fn new(latency: u64, fail: bool) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                latency,
                fail,
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl ProbeRunner for MockProber {
        fn probe<'a>(
            &'a self,
            _outbound: &'a OutboundConfig,
            _timeout: Duration,
        ) -> Pin<Box<dyn Future<Output = ProbeOutcome> + Send + 'a>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.fail {
                    ProbeOutcome {
                        tcp_ms: Some(1),
                        real_ms: None,
                        error: Some("mock failure".to_owned()),
                    }
                } else {
                    ProbeOutcome {
                        tcp_ms: Some(self.latency),
                        real_ms: Some(self.latency + 10),
                        error: None,
                    }
                }
            })
        }
    }

    fn outbounds() -> Vec<OutboundConfig> {
        parse_config(CONFIG).expect("config").config.outbounds
    }

    #[tokio::test]
    async fn probes_every_server_and_caches_for_five_minutes() {
        let path = std::env::temp_dir().join(format!(
            "svwin-desktop-ping-cache-{}-{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let mut calibrator = Calibrator::with_cache_path(path.clone());
        let runner = MockProber::new(40, false);
        let options = ProbeOptions::default();
        let now = SystemTime::now();
        let first = calibrator
            .calibrate_at(
                "https://example.com/sub?token=secret",
                &outbounds(),
                &options,
                runner.clone(),
                now,
            )
            .await;
        assert_eq!(first.len(), 3);
        assert_eq!(runner.calls(), 3);
        assert!(first.iter().all(|ping| ping.real_ms == Some(50)));

        let second = calibrator
            .calibrate_at(
                "https://example.com/sub?token=secret",
                &outbounds(),
                &options,
                runner.clone(),
                now + Duration::from_secs(299),
            )
            .await;
        assert_eq!(second, first);
        assert_eq!(runner.calls(), 3, "fresh cache must not re-probe");

        let third = calibrator
            .calibrate_at(
                "https://example.com/sub?token=secret",
                &outbounds(),
                &options,
                runner.clone(),
                now + Duration::from_secs(301),
            )
            .await;
        assert_eq!(third.len(), 3);
        assert_eq!(runner.calls(), 6, "expired entries are re-probed");

        let cache_text = std::fs::read_to_string(&path).expect("cache file");
        assert!(!cache_text.contains("secret"), "token leaked: {cache_text}");
        let reloaded = PingCache::load_from(&path);
        assert_eq!(reloaded.len(), 3);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn different_sources_do_not_share_cache_entries() {
        let calibrator = Calibrator::in_memory();
        let options = ProbeOptions::default();
        let now = SystemTime::now();
        let runner = MockProber::new(10, false);
        let mut calibrator = calibrator;
        let _ = calibrator
            .calibrate_at(
                "https://one/sub",
                &outbounds(),
                &options,
                runner.clone(),
                now,
            )
            .await;
        let _ = calibrator
            .calibrate_at(
                "https://two/sub",
                &outbounds(),
                &options,
                runner.clone(),
                now,
            )
            .await;
        assert_eq!(runner.calls(), 6);
    }

    #[tokio::test]
    async fn force_ignores_the_cache() {
        let mut calibrator = Calibrator::in_memory();
        let runner = MockProber::new(10, false);
        let now = SystemTime::now();
        calibrator
            .calibrate_at(
                "src",
                &outbounds(),
                &ProbeOptions::default(),
                runner.clone(),
                now,
            )
            .await;
        let forced = ProbeOptions {
            force: true,
            ..ProbeOptions::default()
        };
        calibrator
            .calibrate_at("src", &outbounds(), &forced, runner.clone(), now)
            .await;
        assert_eq!(runner.calls(), 6);
    }

    #[tokio::test]
    async fn concurrency_is_capped() {
        struct SlowProber {
            active: AtomicUsize,
            peak: AtomicUsize,
        }
        impl ProbeRunner for SlowProber {
            fn probe<'a>(
                &'a self,
                _outbound: &'a OutboundConfig,
                _timeout: Duration,
            ) -> Pin<Box<dyn Future<Output = ProbeOutcome> + Send + 'a>> {
                Box::pin(async move {
                    let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
                    self.peak.fetch_max(active, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    self.active.fetch_sub(1, Ordering::SeqCst);
                    ProbeOutcome {
                        tcp_ms: Some(1),
                        real_ms: Some(2),
                        error: None,
                    }
                })
            }
        }
        let prober = Arc::new(SlowProber {
            active: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        });
        let options = ProbeOptions {
            concurrency: 2,
            ..ProbeOptions::default()
        };
        let result = probe_servers(&outbounds(), prober.clone(), &options).await;
        assert_eq!(result.len(), 3);
        assert!(prober.peak.load(Ordering::SeqCst) <= 2);
    }

    #[test]
    fn sorting_puts_available_servers_first() {
        let mut servers = vec![
            ServerPing {
                tag: "slow".to_owned(),
                name: "slow".to_owned(),
                country: None,
                tcp_ms: Some(300),
                real_ms: Some(300),
                error: None,
            },
            ServerPing {
                tag: "dead".to_owned(),
                name: "dead".to_owned(),
                country: None,
                tcp_ms: Some(1),
                real_ms: None,
                error: Some("timeout".to_owned()),
            },
            ServerPing {
                tag: "fast".to_owned(),
                name: "fast".to_owned(),
                country: Some("NL".to_owned()),
                tcp_ms: Some(10),
                real_ms: Some(40),
                error: None,
            },
        ];
        sort_by_latency(&mut servers);
        assert_eq!(
            servers
                .iter()
                .map(|server| server.tag.as_str())
                .collect::<Vec<_>>(),
            vec!["fast", "slow", "dead"]
        );
        let available = only_available(servers);
        assert_eq!(available.len(), 2);
        assert!(available.iter().all(ServerPing::is_available));
    }

    #[test]
    fn endpoint_hosts_become_probe_addresses() {
        assert!(matches!(
            address_of("127.0.0.1"),
            VlessAddress::Ipv4(ip) if ip == Ipv4Addr::LOCALHOST
        ));
        assert!(matches!(address_of("::1"), VlessAddress::Ipv6(_)));
        assert!(matches!(
            address_of("example.com"),
            VlessAddress::Domain(domain) if &*domain == "example.com"
        ));
    }

    #[test]
    fn probe_access_explains_itself() {
        assert!(ProbeAccess::Direct.note().is_none());
        assert!(
            ProbeAccess::Marked(1)
                .note()
                .is_some_and(|note| note.contains("SO_MARK 1"))
        );
        let socks: SocketAddr = "127.0.0.1:1080".parse().expect("addr");
        assert!(
            ProbeAccess::Socks(socks)
                .note()
                .is_some_and(|note| note.contains("127.0.0.1:1080"))
        );
        let note = "пинг недоступен, пока системный туннель активен".to_owned();
        assert_eq!(ProbeAccess::Unavailable(note.clone()).note(), Some(note));
    }

    /// Local HTTP server answering `204 No Content`.
    async fn http_204() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("http");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let mut buffer = [0u8; 1024];
                    let _ = socket.read(&mut buffer).await;
                    let _ = socket
                        .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        addr
    }

    /// Local SOCKS5 server sending everything direct.
    async fn direct_socks() -> (SocketAddr, tokio::sync::watch::Sender<bool>) {
        use svwin_core::outbound::direct::DirectOutbound;
        use svwin_core::router::{OutboundSet, Router};
        use svwin_core::routing::RoutingTable;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("socks");
        let addr = listener.local_addr().expect("addr");
        let protector: SharedProtector = Arc::new(svwin_core::outbound::NoopProtector);
        let mut set = OutboundSet::default();
        set.insert(
            "direct",
            Arc::new(DirectOutbound::new(protector)) as Arc<dyn Outbound>,
        )
        .expect("insert");
        let router = Arc::new(Router::from_parts(
            set,
            RoutingTable::new(Vec::new(), "direct", None),
        ));
        let (tx, rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let _ = socks5::serve(listener, router, socks5::Socks5Options::default(), rx).await;
        });
        (addr, tx)
    }

    #[tokio::test]
    async fn socks_prober_measures_tcp_through_the_local_proxy() {
        let http = http_204().await;
        let (proxy, shutdown) = direct_socks().await;
        let config = format!(
            r#"{{"api_version":1,"outbounds":[{{"tag":"local","protocol":"vless","settings":{{"vnext":[{{"address":"127.0.0.1","port":{},"users":[{{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}}]}}]}}}}]}}"#,
            http.port()
        );
        let outbounds = parse_config(&config).expect("config").config.outbounds;
        let prober = SocksProber::new(proxy, None);
        let outcome = prober.probe(&outbounds[0], Duration::from_secs(2)).await;
        assert!(outcome.tcp_ms.is_some(), "{outcome:?}");
        assert!(outcome.real_ms.is_none(), "{outcome:?}");
        let _ = shutdown.send(true);
    }

    #[tokio::test]
    async fn ping_socks_reaches_an_http_target_through_the_proxy() {
        let http = http_204().await;
        let (proxy, shutdown) = direct_socks().await;
        let target = Target {
            address: VlessAddress::Ipv4(Ipv4Addr::LOCALHOST),
            port: http.port(),
        };
        let latency = ping_socks(proxy, target, Duration::from_secs(2))
            .await
            .expect("probe");
        assert!(latency.as_millis() < 2000);
        let _ = shutdown.send(true);
    }

    #[test]
    fn country_codes_come_from_flags_and_prefixes() {
        assert_eq!(country_code("🇳🇱 Netherlands"), Some("NL".to_owned()));
        assert_eq!(country_code("US-1"), Some("US".to_owned()));
        assert_eq!(country_code("de | Berlin"), Some("DE".to_owned()));
        assert_eq!(country_code("node-1"), None);
        assert_eq!(country_code(""), None);
    }

    #[test]
    fn unavailable_servers_report_an_error() {
        let mut cache = PingCache::default();
        assert!(cache.is_empty());
        cache.insert(
            "k".to_owned(),
            ServerPing {
                tag: "t".to_owned(),
                name: "t".to_owned(),
                country: None,
                tcp_ms: Some(5),
                real_ms: None,
                error: Some("timeout".to_owned()),
            },
            SystemTime::now(),
        );
        assert_eq!(cache.len(), 1);
        assert_eq!(
            cache
                .fresh("k", SystemTime::now(), CACHE_TTL)
                .map(|ping| ping.error.clone()),
            Some(Some("timeout".to_owned()))
        );
        assert!(
            cache
                .fresh("missing", SystemTime::now(), CACHE_TTL)
                .is_none()
        );
    }

    #[test]
    fn invalidating_a_tag_drops_only_that_server_and_persists() {
        let path = std::env::temp_dir().join(format!(
            "svwin-ping-invalidate-{}-{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let now = SystemTime::now();
        let entry = |tag: &str| ServerPing {
            tag: tag.to_owned(),
            name: tag.to_owned(),
            country: None,
            tcp_ms: Some(5),
            real_ms: Some(15),
            error: None,
        };
        let mut cache = PingCache::default();
        cache.insert("k1".to_owned(), entry("a"), now);
        cache.insert("k2".to_owned(), entry("a"), now);
        cache.insert("k3".to_owned(), entry("b"), now);
        assert_eq!(cache.invalidate_tag("a"), 2);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.invalidate_tag("missing"), 0);
        cache.save_to(&path).expect("save");
        let reloaded = PingCache::load_from(&path);
        assert_eq!(reloaded.len(), 1);
        assert_eq!(
            reloaded
                .fresh("k3", SystemTime::now(), CACHE_TTL)
                .map(|p| p.tag.as_str()),
            Some("b")
        );
        let _ = std::fs::remove_file(&path);

        // The calibrator writes the invalidation back to its cache file.
        let mut calibrator = Calibrator::with_cache_path(path.clone());
        calibrator.cache.insert("k4".to_owned(), entry("c"), now);
        calibrator.cache.save_to(&path).expect("seed");
        assert_eq!(calibrator.invalidate_tag("c"), 1);
        assert_eq!(PingCache::load_from(&path).len(), 0, "file rewritten");
        let _ = std::fs::remove_file(&path);
    }
}
