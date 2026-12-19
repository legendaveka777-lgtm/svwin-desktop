//! Optional TUN mode (Linux): full-tunnel data plane with automatic restore.
//!
//! The mode creates a TUN interface, runs the shared smoltcp netstack over it
//! and moves the system's default route and DNS into it. Traffic from the
//! daemon itself (proxy outbounds, DNS upstreams) must not enter the tunnel,
//! or it would loop: every daemon socket is marked with `SO_MARK`
//! ([`MarkProtector`]) and a policy rule sends marked packets through the
//! original main table while everything else uses a dedicated table with the
//! TUN as default route.
//!
//! [`SystemGuard`] records what it changed and restores it on drop, so an
//! error or SIGINT cannot leave the machine without network. The route plan
//! itself ([`route_plan`]) is pure data and tested without root.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use svwin_transport::regime::{Regime, RegimeCache};

/// Legacy routing table of the first TUN implementation.
///
/// New instances pick a free table from [`TUNNEL_TABLE_BASE`] instead; the
/// constant remains the fallback of the per-application defaults.
pub const TUNNEL_TABLE: u32 = 100;
/// Conventional firewall mark of a system VPN (settings fallback).
pub const TUNNEL_MARK: u32 = 1;
/// First firewall mark of the automatic TUN range (`0x5300..=0x53ff`).
pub const TUNNEL_MARK_BASE: u32 = 0x5300;
/// First routing table of the automatic TUN range (`1000..=1255`).
pub const TUNNEL_TABLE_BASE: u32 = 1000;
/// Number of mark/table slots in the automatic range.
pub const TUNNEL_SLOTS: u32 = 256;
/// First priority of the automatic policy-rule range.
pub const TUNNEL_RULE_BASE: u32 = 5000;
/// Last priority of the automatic policy-rule range.
pub const TUNNEL_RULE_END: u32 = 5500;
/// Number of adjacent priority pairs in the automatic range.
const TUNNEL_RULE_PAIRS: u32 = (TUNNEL_RULE_END - TUNNEL_RULE_BASE).div_ceil(2);

/// Priorities of the two policy rules of one TUN instance.
///
/// The bypass rule keeps daemon sockets (marked with [`TunnelIds::mark`]) on
/// the physical route; the tunnel rule sends every other packet into
/// [`TunnelIds::table`]. The bypass rule always comes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RulePriorities {
    /// `fwmark <mark> lookup main`.
    pub bypass: u32,
    /// `lookup <table>`.
    pub tunnel: u32,
}

impl Default for RulePriorities {
    fn default() -> Self {
        Self {
            bypass: TUNNEL_RULE_BASE,
            tunnel: TUNNEL_RULE_BASE + 1,
        }
    }
}

/// Firewall mark, routing table and rule priorities of one TUN instance.
///
/// The mark/table pair is chosen at startup from the free slots of the
/// automatic range (or from explicit overrides), so several instances and a
/// system VPN can coexist: each one owns its mark, its table and the rules
/// naming them. The priorities are chosen from the free numbers of
/// [`TUNNEL_RULE_BASE`]..=[`TUNNEL_RULE_END`] and placed around the rules of
/// other VPNs so this tunnel is actually selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelIds {
    /// Firewall mark (`SO_MARK`) of daemon sockets.
    pub mark: u32,
    /// Policy routing table holding the TUN default route.
    pub table: u32,
    /// Priorities of the two policy rules naming `mark` and `table`.
    pub priorities: RulePriorities,
}

/// Bounds other VPNs put on where this instance's policy rules may go.
///
/// Read from `ip rule show` of both address families; the fields are `None`
/// when no foreign rule constrains that side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RuleSpace {
    /// Highest priority among rules selecting another VPN's mark. Our tunnel
    /// rule must come after them, or their marked traffic enters our table.
    pub last_foreign_marked: Option<u32>,
    /// Lowest priority among rules of other VPNs without a mark selector.
    /// Our rules must come before them, or unmarked traffic never reaches
    /// our table.
    pub first_foreign_catch_all: Option<u32>,
}

/// Occupancy view the id selection reads.
///
/// Implemented by the live system (`SystemProbe` on Linux) and by fakes in
/// tests, so the choice itself is verified without root or a network
/// namespace.
pub trait IdProbe {
    /// Whether a policy rule already uses `mark`.
    fn mark_in_use(&self, mark: u32) -> bool;
    /// Whether a policy rule or a route already uses `table`.
    fn table_in_use(&self, table: u32) -> bool;
    /// Whether any policy rule already uses `priority`.
    fn priority_in_use(&self, _priority: u32) -> bool {
        false
    }
    /// Neighbouring rules that bound where this instance's rules may go.
    fn rule_space(&self) -> RuleSpace {
        RuleSpace::default()
    }
}

/// Why no TUN mark/table could be chosen.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// The mark is taken by another rule.
    #[error("fwmark {0:#x} is already used by another policy rule")]
    MarkInUse(u32),
    /// The table holds routes or is named by another rule.
    #[error("routing table {0} is already in use by another tunnel")]
    TableInUse(u32),
    /// Every slot of the automatic range is taken.
    #[error(
        "no free fwmark/table slot in {TUNNEL_MARK_BASE:#x}../{TUNNEL_TABLE_BASE}.. ({TUNNEL_SLOTS} slots)"
    )]
    Exhausted,
    /// Mark 0 cannot be used as a tunnel id.
    #[error("tun_mark must not be 0")]
    ZeroMark,
    /// Table 0 is the kernel's unspecified table.
    #[error("tun_table must not be 0")]
    ZeroTable,
    /// The host state could not be read.
    #[error("cannot inspect the routing state: {0}")]
    Probe(String),
}

/// Whether `mark` is inside the automatic range.
fn in_mark_range(mark: u32) -> bool {
    (TUNNEL_MARK_BASE..TUNNEL_MARK_BASE + TUNNEL_SLOTS).contains(&mark)
}

/// Whether `table` is inside the automatic range.
fn in_table_range(table: u32) -> bool {
    (TUNNEL_TABLE_BASE..TUNNEL_TABLE_BASE + TUNNEL_SLOTS).contains(&table)
}

/// Chooses a free mark/table pair, honouring explicit overrides.
///
/// Without overrides the first slot whose mark and table are both free wins.
/// An override fixes that id and the other one is taken from its paired slot
/// when free, else from the first free slot. Explicit ids are never silently
/// reused: an occupied one is an error, not a conflict to clean up.
///
/// # Errors
///
/// [`IdError`] when an override is invalid or occupied, or the range is full.
pub fn select_ids_with(
    probe: &dyn IdProbe,
    mark: Option<u32>,
    table: Option<u32>,
) -> Result<TunnelIds, IdError> {
    if mark == Some(0) {
        return Err(IdError::ZeroMark);
    }
    if table == Some(0) {
        return Err(IdError::ZeroTable);
    }
    if let Some(mark) = mark
        && probe.mark_in_use(mark)
    {
        return Err(IdError::MarkInUse(mark));
    }
    if let Some(table) = table
        && probe.table_in_use(table)
    {
        return Err(IdError::TableInUse(table));
    }
    // A given id suggests its paired slot first, so `tun_mark=0x5303` lands on
    // table 1003 when that one is free.
    let preferred = mark
        .filter(|mark| in_mark_range(*mark))
        .map(|mark| mark - TUNNEL_MARK_BASE)
        .or_else(|| {
            table
                .filter(|table| in_table_range(*table))
                .map(|table| table - TUNNEL_TABLE_BASE)
        });
    let pair = match (mark, table) {
        (Some(mark), Some(table)) => (mark, table),
        (Some(mark), None) => (mark, first_free_table(probe, preferred)?),
        (None, Some(table)) => (first_free_mark(probe, preferred)?, table),
        (None, None) => first_free_pair(probe)?,
    };
    // The slot of the mark/table pair also orders the rule priorities, so an
    // instance that had to move to the next slot does not reuse the previous
    // one's numbers.
    let slot = if in_mark_range(pair.0) {
        pair.0 - TUNNEL_MARK_BASE
    } else if in_table_range(pair.1) {
        pair.1 - TUNNEL_TABLE_BASE
    } else {
        0
    };
    Ok(TunnelIds {
        mark: pair.0,
        table: pair.1,
        priorities: select_priorities(probe, slot),
    })
}

/// Chooses the priorities of the two policy rules, preferring the pair that
/// belongs to `slot`.
///
/// The preferred range is [`TUNNEL_RULE_BASE`]..=[`TUNNEL_RULE_END`], one
/// adjacent pair per slot. The tunnel rule must come after every rule of
/// another VPN that selects a mark (its marked traffic keeps its table) and
/// before every foreign catch-all rule (unmarked traffic reaches our table);
/// the bypass rule goes right before the tunnel rule.
///
/// When no pair of the range fits that window, the tunnel rule is clamped
/// into it and the bypass rule takes the nearest free priority above. When no
/// window exists at all (a foreign mark rule after a foreign catch-all), the
/// tunnel rule is still placed before the catch-all: a working tunnel wins,
/// and the caller reports the trade-off.
fn select_priorities(probe: &dyn IdProbe, slot: u32) -> RulePriorities {
    let space = probe.rule_space();
    let low = space.last_foreign_marked.map_or(1, |p| p.saturating_add(1));
    let high = space
        .first_foreign_catch_all
        .map_or(u32::MAX, |p| p.saturating_sub(1));
    let preferred = slot % TUNNEL_RULE_PAIRS;
    for offset in 0..TUNNEL_RULE_PAIRS {
        let index = (preferred + offset) % TUNNEL_RULE_PAIRS;
        let bypass = TUNNEL_RULE_BASE + index * 2;
        let tunnel = bypass + 1;
        if tunnel >= low
            && tunnel <= high
            && !probe.priority_in_use(bypass)
            && !probe.priority_in_use(tunnel)
        {
            return RulePriorities { bypass, tunnel };
        }
    }
    let target = TUNNEL_RULE_BASE + 1 + preferred * 2;
    let target = if low <= high {
        target.clamp(low, high)
    } else {
        high
    }
    .max(2);
    let tunnel = (2..=target)
        .rev()
        .find(|priority| !probe.priority_in_use(*priority))
        .unwrap_or(target);
    let bypass = (1..tunnel)
        .rev()
        .find(|priority| !probe.priority_in_use(*priority))
        .unwrap_or_else(|| tunnel.saturating_sub(1).max(1));
    RulePriorities { bypass, tunnel }
}

/// Iterates the slots starting at `preferred` (wrapping once around).
fn slots(preferred: Option<u32>) -> impl Iterator<Item = u32> {
    let start = preferred.unwrap_or(0) % TUNNEL_SLOTS;
    (0..TUNNEL_SLOTS).map(move |offset| (start + offset) % TUNNEL_SLOTS)
}

fn first_free_table(probe: &dyn IdProbe, preferred: Option<u32>) -> Result<u32, IdError> {
    slots(preferred)
        .map(|slot| TUNNEL_TABLE_BASE + slot)
        .find(|table| !probe.table_in_use(*table))
        .ok_or(IdError::Exhausted)
}

fn first_free_mark(probe: &dyn IdProbe, preferred: Option<u32>) -> Result<u32, IdError> {
    slots(preferred)
        .map(|slot| TUNNEL_MARK_BASE + slot)
        .find(|mark| !probe.mark_in_use(*mark))
        .ok_or(IdError::Exhausted)
}

fn first_free_pair(probe: &dyn IdProbe) -> Result<(u32, u32), IdError> {
    slots(None)
        .map(|slot| (TUNNEL_MARK_BASE + slot, TUNNEL_TABLE_BASE + slot))
        .find(|(mark, table)| !probe.mark_in_use(*mark) && !probe.table_in_use(*table))
        .ok_or(IdError::Exhausted)
}

/// One external command of the network plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    /// Program name (`ip`).
    pub program: String,
    /// Arguments.
    pub args: Vec<String>,
}

impl CommandSpec {
    pub(crate) fn new(program: &str, args: &[&str]) -> Self {
        Self {
            program: program.to_owned(),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        }
    }
}

/// Runs one plan command, returning its stderr on failure.
pub(crate) fn run_spec(command: &CommandSpec) -> std::io::Result<()> {
    let output = std::process::Command::new(&command.program)
        .args(&command.args)
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    Err(std::io::Error::other(format!(
        "{} {}: {}",
        command.program,
        command.args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

/// Setup and teardown commands of the TUN routing change.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetPlan {
    /// Commands applied in order after the interface exists.
    pub setup: Vec<CommandSpec>,
    /// Commands that undo [`setup`](Self::setup), in order.
    pub restore: Vec<CommandSpec>,
}

/// Builds the policy-routing plan for `tun_name`.
///
/// The main table keeps the original default route; `table` gets the TUN
/// default. Marked sockets (the daemon) use main, everything else uses the
/// tunnel table. When `ipv6` is off, IPv6 is blackholed in the tunnel table
/// instead of routed, so nothing leaks around the tunnel.
///
/// The restore half removes exactly what setup added: the default route of
/// this interface and the two rules naming `mark`/`table`. It never flushes a
/// table, so routes another instance or VPN put there survive.
pub fn route_plan(
    tun_name: &str,
    table: u32,
    mark: u32,
    priorities: RulePriorities,
    ipv6: bool,
) -> NetPlan {
    let table = table.to_string();
    let mark = mark.to_string();
    let bypass = priorities.bypass.to_string();
    let tunnel = priorities.tunnel.to_string();
    let ipv6_route = if ipv6 {
        CommandSpec::new(
            "ip",
            &[
                "-6", "route", "add", "default", "dev", tun_name, "table", &table,
            ],
        )
    } else {
        CommandSpec::new(
            "ip",
            &[
                "-6",
                "route",
                "add",
                "blackhole",
                "default",
                "table",
                &table,
            ],
        )
    };
    let ipv6_route_restore = if ipv6 {
        CommandSpec::new(
            "ip",
            &[
                "-6", "route", "del", "default", "dev", tun_name, "table", &table,
            ],
        )
    } else {
        CommandSpec::new(
            "ip",
            &[
                "-6",
                "route",
                "del",
                "blackhole",
                "default",
                "table",
                &table,
            ],
        )
    };
    let setup = vec![
        CommandSpec::new(
            "ip",
            &["route", "add", "default", "dev", tun_name, "table", &table],
        ),
        CommandSpec::new(
            "ip",
            &[
                "rule", "add", "fwmark", &mark, "lookup", "main", "priority", &bypass,
            ],
        ),
        CommandSpec::new(
            "ip",
            &["rule", "add", "lookup", &table, "priority", &tunnel],
        ),
        ipv6_route,
        CommandSpec::new(
            "ip",
            &[
                "-6", "rule", "add", "fwmark", &mark, "lookup", "main", "priority", &bypass,
            ],
        ),
        CommandSpec::new(
            "ip",
            &["-6", "rule", "add", "lookup", &table, "priority", &tunnel],
        ),
    ];
    let restore = vec![
        CommandSpec::new(
            "ip",
            &["-6", "rule", "del", "lookup", &table, "priority", &tunnel],
        ),
        CommandSpec::new(
            "ip",
            &[
                "-6", "rule", "del", "fwmark", &mark, "lookup", "main", "priority", &bypass,
            ],
        ),
        ipv6_route_restore,
        CommandSpec::new(
            "ip",
            &["rule", "del", "lookup", &table, "priority", &tunnel],
        ),
        CommandSpec::new(
            "ip",
            &[
                "rule", "del", "fwmark", &mark, "lookup", "main", "priority", &bypass,
            ],
        ),
        CommandSpec::new(
            "ip",
            &["route", "del", "default", "dev", tun_name, "table", &table],
        ),
    ];
    NetPlan { setup, restore }
}

/// Packet-ring slots per stack on the GSO/GRO path (T347,
/// `docs/bench/tun-buffer-sizing.md`).
///
/// On the multiqueue GSO stand these depths beat the stack defaults
/// (256/512) by a paired +27..33% at 64 flows (7/7 and 9/9 within-rep wins,
/// two configs) with ~15% less RSS, and are neutral on the single-flow and
/// short-connection profiles — but on the plain (no-GSO) path the same
/// shrink *loses* 7-12%. The shrink is therefore applied only where a
/// vnet/GSO device was actually negotiated; the plain path and Android keep
/// the stack defaults.
///
/// T422 lowered the RX depth from 64 to 16: the reader takes a full batch of
/// RX slots right after the first packet, so the depth is also the
/// worst-case eager batch (one slot is a whole 64 KiB super-packet: 16 x
/// 64 KiB = 1 MiB instead of 4 MiB). A single kernel IPv6 router
/// solicitation triggers it in an idle tunnel. The TUN soak at 32 streams
/// measured no throughput or CPU change and ~11 MiB less RSS under load
/// (`docs/bench/1.5-tun-pss.md`). Absorption at the measured per-shard rate
/// (~200k pkt/s) is 16 slots ≈ 75 µs, plus the kernel TUN queue (500) in
/// front of the reader; a full TX ring leaves the packet in smoltcp (TCP
/// backpressure), it does not drop.
const GSO_RX_RING_SLOTS: usize = 16;
/// TX counterpart of [`GSO_RX_RING_SLOTS`].
const GSO_TX_RING_SLOTS: usize = 128;

/// Number of TUN queues (`tun_queues`).
///
/// A multi-queue TUN gives every queue its own netstack, so the kernel's
/// 5-tuple hash shards the data plane across cores. More queues are not free:
/// each stack owns fixed packet rings (~1.5 MiB), so the default caps them at
/// four and one queue keeps the historical single-stack path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QueueCount {
    /// Pick from the machine: `min(4, max(1, cores / 2))`.
    #[default]
    Auto,
    /// Use exactly this many queues; 1 is the single-queue path.
    Fixed(usize),
}

impl QueueCount {
    /// Highest accepted queue count; the per-stack rings make each queue cost
    /// memory and beyond a handful the kernel hash has too few buckets.
    pub const MAX: usize = 32;

    /// Parses `auto`, `off` (one queue) or a queue count.
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim().to_ascii_lowercase();
        match value.as_str() {
            "auto" => Some(Self::Auto),
            "off" => Some(Self::Fixed(1)),
            _ => value
                .parse::<usize>()
                .ok()
                .map(|count| Self::Fixed(count.clamp(1, Self::MAX))),
        }
    }

    /// Concrete queue count for a machine with `cores` CPUs.
    ///
    /// `Fixed` is honoured as given (clamped to [`Self::MAX`]); `Auto` halves
    /// the cores (one queue per two cores), with at least one and at most
    /// four queues.
    pub fn resolve(self, cores: usize) -> usize {
        match self {
            Self::Auto => (cores / 2).clamp(1, 4),
            Self::Fixed(count) => count.clamp(1, Self::MAX),
        }
    }
}

impl std::fmt::Display for QueueCount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Fixed(count) => write!(f, "{count}"),
        }
    }
}

impl std::str::FromStr for QueueCount {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
            .ok_or_else(|| format!("expected auto, off or 1..={}, got {value:?}", Self::MAX))
    }
}

/// Smallest MTU an IPv6 interface may have (RFC 8200 §5).
///
/// The kernel refuses to assign an IPv6 address to an interface below it
/// (`RTNETLINK answers: Invalid argument`), so a TUN with a smaller MTU can
/// never route IPv6 - see [`effective_ipv6`].
pub const IPV6_MIN_MTU: usize = 1280;

/// IPv6 as it can actually run on an interface of `mtu`.
///
/// `settings.mtu` accepts 576..=65535 for IPv4's sake, and IPv6 is on by
/// default: without this check a legal small MTU would abort the whole TUN
/// mode at the first `ip -6 addr add`. Below the IPv6 minimum the run keeps
/// the switch off instead - IPv6 is blackholed in the tunnel table and AAAA
/// answers are suppressed, exactly like an explicit `ipv6: false` - and logs
/// why, so applications fall back to IPv4 immediately instead of waiting on a
/// path that cannot exist.
fn effective_ipv6(requested: bool, mtu: usize) -> bool {
    requested && mtu >= IPV6_MIN_MTU
}

/// Default-route identity of the host, for the per-network regime cache.
///
/// Cross-platform wrapper: on Linux it reads the kernel route tables, every
/// other platform has no route source here and returns the empty identity
/// (the cache then has a single entry).
pub fn default_route_identity() -> svwin_transport::regime::NetworkIdentity {
    #[cfg(target_os = "linux")]
    {
        linux::default_route_identity()
    }
    #[cfg(not(target_os = "linux"))]
    {
        svwin_transport::regime::NetworkIdentity::default()
    }
}

/// Tunables of the TUN mode.
#[derive(Debug, Clone)]
pub struct TunOptions {
    /// Interface name; `None` lets the kernel pick one (`tun0`...).
    pub name: Option<String>,
    /// Interface MTU.
    pub mtu: usize,
    /// Number of TUN queues (multi-queue sharding).
    pub queues: QueueCount,
    /// TUN segmentation offload mode (GSO/GRO).
    pub gso: svwin_transport::gso::GsoMode,
    /// Address assigned to the interface inside the tunnel.
    pub ipv4: Ipv4Addr,
    /// Prefix length of [`ipv4`](Self::ipv4).
    pub prefix: u8,
    /// IPv6 address of the stack.
    pub ipv6_addr: Ipv6Addr,
    /// Whether IPv6 is routed into the tunnel (otherwise it is blackholed).
    pub ipv6: bool,
    /// In-tunnel DNS address handed to applications.
    pub dns: IpAddr,
    /// Policy routing table.
    pub table: u32,
    /// Socket mark of daemon traffic.
    pub mark: u32,
    /// Priorities of the two policy rules naming `mark` and `table`.
    pub priorities: RulePriorities,
    /// Simultaneous relayed TCP connections.
    pub max_connections: usize,
    /// Optional meter of the stack's rx/tx counters for the health monitor.
    pub traffic: Option<crate::supervisor::TrafficMeter>,
    /// Application names (`/proc/<pid>/comm`) carried by the tunnel. Empty
    /// means a full tunnel; non-empty switches to the per-application mode
    /// (cgroup v2 + nftables `meta cgroup`).
    pub split_apps: Vec<String>,
    /// Live control socket (statistics in every TUN mode, PID/application
    /// commands in the per-application mode).
    pub control_socket: Option<std::path::PathBuf>,
    /// Active server tag reported over the control socket.
    pub server: Option<String>,
    /// Health snapshots of the failover monitor reported over the control
    /// socket; the newest snapshot wins over [`server`](Self::server).
    pub health: Option<tokio::sync::watch::Receiver<crate::supervisor::MonitorSnapshot>>,
    /// Pacing policy of the stack -> device write path.
    pub pacing: svwin_transport::pacing::PacingMode,
    /// Connection regime resolved before the data plane starts: the stack
    /// buffers, budgets, timeouts, batching and mux width all come from it.
    pub regime: Regime,
    /// Regimes remembered per network; the live detector writes back into it.
    pub regime_cache: RegimeCache,
    /// Settings file the cache is persisted to; `None` keeps it in memory.
    pub regime_settings: Option<std::path::PathBuf>,
}

impl Default for TunOptions {
    fn default() -> Self {
        Self {
            name: None,
            mtu: 1500,
            queues: QueueCount::Auto,
            gso: svwin_transport::gso::GsoMode::Auto,
            ipv4: Ipv4Addr::new(10, 0, 0, 2),
            prefix: 24,
            ipv6_addr: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
            ipv6: true,
            dns: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            table: TUNNEL_TABLE_BASE,
            mark: TUNNEL_MARK_BASE,
            priorities: RulePriorities::default(),
            max_connections: 256,
            traffic: None,
            split_apps: Vec::new(),
            control_socket: None,
            server: None,
            health: None,
            pacing: svwin_transport::pacing::PacingMode::Auto,
            regime: Regime::DEFAULT,
            regime_cache: RegimeCache::new(),
            regime_settings: None,
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{MarkProtector, SystemGuard, TunError, run, select_ids};

/// DNS resolver for the SOCKS mode: built from the subscription's DNS
/// servers with the daemon's socket protector (T320).
///
/// Reuses the TUN path's upstream policy (domain-selective servers,
/// expected/unexpected IPs, DoH pool), so both modes resolve identically and
/// no query leaks to a server the subscription did not configure.
#[cfg(target_os = "linux")]
pub async fn resolver_for_socks(
    config: &crate::config::LoadedConfig,
    protector: svwin_transport::protect::SharedProtector,
) -> Option<std::sync::Arc<svwin_transport::dns::DnsResolver>> {
    linux::build_resolver_with(config, protector, config.ipv6).await
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::{AsRawFd, RawFd};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use svwin_core::relay::{RelayError, SessionStats, run_session};
    use svwin_core::router::Router;
    use svwin_transport::dns::{
        DnsConfig as ResolverConfig, DnsResolver, DomainPattern, QueryStrategy, Upstream,
        parse_ip_network,
    };
    use svwin_transport::protect::{ProtectError, SocketProtector};
    use svwin_transport::regime::{
        CachedRegime, NetworkIdentity, RegimeController, RegimeSample, RegimeUpdate,
        key_fingerprint,
    };
    use svwin_transport::stack::{
        Ipv4Cidr, Ipv6Cidr, NetStack, ShutdownHandle, StackConfig, StackError, StackStats,
        StackStatsHandle,
    };
    use svwin_transport::tun::{RawTunFd, TunDevice, open_multi_queue_with};
    use thiserror::Error;
    use tokio::sync::watch;
    use url::Url;

    use super::{
        CommandSpec, GSO_RX_RING_SLOTS, GSO_TX_RING_SLOTS, IPV6_MIN_MTU, IdError, IdProbe, NetPlan,
        QueueCount, RulePriorities, RuleSpace, TunOptions, TunnelIds, effective_ipv6, route_plan,
        run_spec, select_ids_with,
    };
    use crate::config::LoadedConfig;
    use crate::control::{self, ControlRequest, ControlStatus};
    use crate::perapp::{self, PerAppGuard, PidTracker};
    use crate::supervisor::{Health, MonitorSnapshot, TrafficCounters, TrafficMeter};

    /// Path of the resolver configuration.
    const RESOLV_CONF: &str = "/etc/resolv.conf";
    /// Upper bound for stopping a queue set before its sessions are aborted.
    const SESSION_STOP_TIMEOUT: Duration = Duration::from_secs(5);
    /// Wait before retrying a failed queue restart.
    const RESTART_RETRY: Duration = Duration::from_secs(5);

    /// Errors of the TUN mode.
    #[derive(Debug, Error)]
    pub enum TunError {
        /// TUN mode needs root (or `CAP_NET_ADMIN`).
        #[error("TUN mode requires root (CAP_NET_ADMIN): run with sudo")]
        NotRoot,
        /// The interface could not be created.
        #[error("cannot create the TUN interface: {0}")]
        Device(String),
        /// A system command failed while changing routes or DNS.
        #[error("system network change failed: {0}")]
        System(String),
        /// The netstack failed.
        #[error("netstack: {0}")]
        Stack(#[from] StackError),
        /// The relay session failed.
        #[error("relay: {0}")]
        Relay(String),
        /// The stack did not expose its shutdown handle.
        #[error("netstack has no shutdown handle")]
        NoShutdown,
        /// The per-application mode cannot work on this host.
        #[error("per-app tunnel: {0}")]
        PerApp(String),
        /// The live control socket could not be created.
        #[error("control socket: {0}")]
        Control(String),
    }

    /// Live occupancy of firewall marks and routing tables on this host.
    ///
    /// Policy rules are read once for both address families; a table counts
    /// as used when a rule names it or when it holds any route. Both checks
    /// matter: a table can keep routes after its rule is gone, and a rule can
    /// name a table that is momentarily empty.
    #[derive(Debug)]
    pub struct SystemProbe {
        rules: Vec<RuleEntry>,
    }

    /// The parts of one `ip rule` line the selection cares about.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct RuleEntry {
        priority: u32,
        mark: Option<u32>,
        table: Option<u32>,
    }

    impl RuleEntry {
        /// Whether a SvWin instance placed this rule: its mark or its table
        /// belongs to the automatic range.
        fn ours(&self) -> bool {
            self.mark.is_some_and(super::in_mark_range)
                || self.table.is_some_and(super::in_table_range)
        }
    }

    impl SystemProbe {
        /// Reads the policy rules of both address families.
        ///
        /// # Errors
        ///
        /// The `ip` command is missing or failed.
        pub fn capture() -> io::Result<Self> {
            let mut rules = Vec::new();
            for family in [None, Some("-6")] {
                let mut command = std::process::Command::new("ip");
                if let Some(family) = family {
                    command.arg(family);
                }
                let output = command.args(["rule", "show"]).output()?;
                if !output.status.success() {
                    return Err(io::Error::other(format!(
                        "ip rule show: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    )));
                }
                rules.extend(
                    String::from_utf8_lossy(&output.stdout)
                        .lines()
                        .filter_map(parse_rule_entry),
                );
            }
            Ok(Self { rules })
        }

        /// Whether `table` holds any route of either family.
        fn table_has_routes(&self, table: u32) -> bool {
            let table = table.to_string();
            for family in [None, Some("-6")] {
                let mut command = std::process::Command::new("ip");
                if let Some(family) = family {
                    command.arg(family);
                }
                match command.args(["route", "show", "table", &table]).output() {
                    Ok(output) if output.status.success() => {
                        if !String::from_utf8_lossy(&output.stdout).trim().is_empty() {
                            return true;
                        }
                    }
                    Ok(output) => {
                        // A missing FIB table is empty, not an opaque failure.
                        if family.is_none()
                            && !String::from_utf8_lossy(&output.stderr)
                                .contains("FIB table does not exist")
                        {
                            return true;
                        }
                    }
                    // An unreadable IPv4 table may hide routes; without an
                    // IPv6 stack there cannot be any IPv6 route.
                    Err(_) if family.is_none() => return true,
                    Err(_) => {}
                }
            }
            false
        }
    }

    impl IdProbe for SystemProbe {
        fn mark_in_use(&self, mark: u32) -> bool {
            self.rules.iter().any(|rule| rule.mark == Some(mark))
        }

        fn table_in_use(&self, table: u32) -> bool {
            self.rules.iter().any(|rule| rule.table == Some(table)) || self.table_has_routes(table)
        }

        fn priority_in_use(&self, priority: u32) -> bool {
            self.rules.iter().any(|rule| rule.priority == priority)
        }

        fn rule_space(&self) -> RuleSpace {
            let mut space = RuleSpace::default();
            for rule in self.rules.iter().filter(|rule| !rule.ours()) {
                if rule.mark.is_some() {
                    space.last_foreign_marked = space.last_foreign_marked.max(Some(rule.priority));
                } else if rule.table != Some(255) {
                    // `lookup local` cannot match a remote packet, so it does
                    // not bound where our rules may go.
                    space.first_foreign_catch_all = Some(
                        space
                            .first_foreign_catch_all
                            .map_or(rule.priority, |p| p.min(rule.priority)),
                    );
                }
            }
            space
        }
    }

    /// Chooses a free mark/table pair for this TUN instance.
    ///
    /// `mark`/`table` are the `tun_mark`/`tun_table` overrides; `None` picks
    /// from the automatic range.
    ///
    /// # Errors
    ///
    /// [`IdError`] when the host state cannot be read, an override is taken or
    /// every slot is in use.
    pub fn select_ids(mark: Option<u32>, table: Option<u32>) -> Result<TunnelIds, IdError> {
        let probe = SystemProbe::capture().map_err(|error| IdError::Probe(error.to_string()))?;
        let ids = select_ids_with(&probe, mark, table)?;
        let space = probe.rule_space();
        if let Some(foreign) = space.last_foreign_marked
            && ids.priorities.tunnel <= foreign
        {
            log::warn!(
                "another VPN's mark rule at priority {foreign} is after the SvWin tunnel rule {}: its marked traffic may enter the SvWin tunnel",
                ids.priorities.tunnel
            );
        }
        if let Some(foreign) = space.first_foreign_catch_all
            && ids.priorities.tunnel >= foreign
        {
            log::warn!(
                "another VPN's default rule at priority {foreign} still wins over the SvWin tunnel rule {}",
                ids.priorities.tunnel
            );
        }
        Ok(ids)
    }

    /// Parses `100:` plus `fwmark 0x5300[/0xff]` and `lookup 1000` from one
    /// rule line.
    fn parse_rule_entry(line: &str) -> Option<RuleEntry> {
        let mut tokens = line.split_whitespace();
        let priority = tokens.next()?.strip_suffix(':')?.parse().ok()?;
        let mut mark = None;
        let mut table = None;
        while let Some(token) = tokens.next() {
            match token {
                "fwmark" => mark = tokens.next().and_then(parse_mark_value),
                "lookup" => table = tokens.next().and_then(parse_table_value),
                _ => {}
            }
        }
        Some(RuleEntry {
            priority,
            mark,
            table,
        })
    }

    /// Parses a rule mark (`0x1`, `0x1/0xff` or decimal).
    fn parse_mark_value(value: &str) -> Option<u32> {
        let value = value.split('/').next()?;
        match value.strip_prefix("0x") {
            Some(hex) => u32::from_str_radix(hex, 16).ok(),
            None => value.parse().ok(),
        }
    }

    /// Parses a table number or one of the kernel's table names.
    fn parse_table_value(value: &str) -> Option<u32> {
        match value {
            "main" => Some(254),
            "local" => Some(255),
            "default" => Some(253),
            _ => value.parse().ok(),
        }
    }

    #[cfg(test)]
    mod probe_tests {
        use super::{RuleEntry, SystemProbe, parse_rule_entry};
        use crate::tun::{IdProbe, RuleSpace};

        #[test]
        fn rule_lines_are_parsed() {
            assert_eq!(
                parse_rule_entry("100:\tfrom all fwmark 0x5300 lookup main"),
                Some(RuleEntry {
                    priority: 100,
                    mark: Some(0x5300),
                    table: Some(254)
                })
            );
            assert_eq!(
                parse_rule_entry("200:\tfrom all lookup 1000"),
                Some(RuleEntry {
                    priority: 200,
                    mark: None,
                    table: Some(1000)
                })
            );
            assert_eq!(
                parse_rule_entry("100:\tfrom all fwmark 0x1/0xff lookup 100"),
                Some(RuleEntry {
                    priority: 100,
                    mark: Some(1),
                    table: Some(100)
                })
            );
            assert_eq!(
                parse_rule_entry("0:\tfrom all lookup local"),
                Some(RuleEntry {
                    priority: 0,
                    mark: None,
                    table: Some(255)
                })
            );
            assert_eq!(parse_rule_entry(""), None);
            assert_eq!(
                parse_rule_entry("32766:\tfrom all lookup main"),
                Some(RuleEntry {
                    priority: 32766,
                    mark: None,
                    table: Some(254)
                })
            );
        }

        #[test]
        fn foreign_rule_space_ignores_our_rules_and_local() {
            let probe = SystemProbe {
                rules: vec![
                    RuleEntry {
                        priority: 0,
                        mark: None,
                        table: Some(255),
                    },
                    RuleEntry {
                        priority: 100,
                        mark: Some(1),
                        table: Some(254),
                    },
                    RuleEntry {
                        priority: 200,
                        mark: None,
                        table: Some(100),
                    },
                    // Our own rules of a previous instance: not foreign.
                    RuleEntry {
                        priority: 5000,
                        mark: Some(0x5300),
                        table: Some(254),
                    },
                    RuleEntry {
                        priority: 5001,
                        mark: None,
                        table: Some(1000),
                    },
                    RuleEntry {
                        priority: 32766,
                        mark: None,
                        table: Some(254),
                    },
                ],
            };
            assert_eq!(
                probe.rule_space(),
                RuleSpace {
                    last_foreign_marked: Some(100),
                    first_foreign_catch_all: Some(200),
                }
            );
            assert!(probe.priority_in_use(5000));
            assert!(!probe.priority_in_use(5002));
        }
    }

    /// Sets `SO_MARK` on every daemon socket so policy routing keeps it out
    /// of the tunnel.
    #[derive(Debug, Clone, Copy)]
    pub struct MarkProtector {
        /// Mark value.
        pub mark: u32,
    }

    impl SocketProtector for MarkProtector {
        fn protect(&self, fd: RawFd) -> Result<(), ProtectError> {
            let value = self.mark as libc::c_int;
            // SAFETY: `fd` is a live socket owned by the caller for the whole
            // call; the option value points at a stack `c_int` of the exact
            // length passed to the kernel.
            let result = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    (&raw const value).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if result != 0 {
                let error = io::Error::last_os_error();
                log::warn!(
                    "cannot mark socket with SO_MARK {}: {error}; its traffic may loop into the system tunnel",
                    self.mark
                );
                return Err(ProtectError::new(fd, format!("SO_MARK failed: {error}")));
            }
            Ok(())
        }
    }

    /// Applies the routing/DNS change and restores it on drop.
    #[derive(Debug)]
    pub struct SystemGuard {
        plan: NetPlan,
        resolv: Option<(PathBuf, Vec<u8>)>,
        active: bool,
    }

    impl SystemGuard {
        /// Applies the plan for `tun_name` and points DNS at `dns`.
        ///
        /// # Errors
        ///
        /// [`TunError::System`] when a setup command fails; the already applied
        /// commands are rolled back before returning.
        pub fn apply(
            tun_name: &str,
            table: u32,
            mark: u32,
            priorities: RulePriorities,
            ipv6: bool,
            ipv6_addr: Ipv6Addr,
            dns: IpAddr,
        ) -> Result<Self, TunError> {
            let resolv_path = PathBuf::from(RESOLV_CONF);
            let resolv = std::fs::read(&resolv_path)
                .ok()
                .map(|body| (resolv_path, body));
            let mut guard = Self {
                plan: route_plan(tun_name, table, mark, priorities, ipv6),
                resolv,
                active: true,
            };
            if ipv6 {
                // The stack answers from this address; the kernel needs it on
                // the interface to deliver the replies to applications.
                let addr = format!("{ipv6_addr}/64");
                guard.plan.setup.insert(
                    0,
                    CommandSpec::new("ip", &["-6", "addr", "add", &addr, "dev", tun_name]),
                );
                guard.plan.restore.push(CommandSpec::new(
                    "ip",
                    &["-6", "addr", "del", &addr, "dev", tun_name],
                ));
            }
            for command in guard.plan.setup.clone() {
                if let Err(error) = run_spec(&command) {
                    guard.restore();
                    return Err(TunError::System(format!("{command:?}: {error}")));
                }
            }
            if let Err(error) = write_resolv_conf(dns) {
                log::warn!("cannot update {RESOLV_CONF}: {error}; DNS may still be intercepted");
            }
            Ok(guard)
        }

        /// Restores routes, rules and the resolver file. Idempotent.
        pub fn restore(&mut self) {
            if !self.active {
                return;
            }
            self.active = false;
            for command in &self.plan.restore {
                if let Err(error) = run_spec(command) {
                    log::debug!("restore {command:?}: {error}");
                }
            }
            if let Some((path, body)) = &self.resolv
                && let Err(error) = std::fs::write(path, body)
            {
                log::warn!("cannot restore {}: {error}", path.display());
            }
        }
    }

    impl Drop for SystemGuard {
        fn drop(&mut self) {
            self.restore();
        }
    }

    fn write_resolv_conf(dns: IpAddr) -> io::Result<()> {
        std::fs::write(
            Path::new(RESOLV_CONF),
            format!("nameserver {dns}\noptions timeout:1 attempts:2\n"),
        )
    }

    /// Whether the process may create interfaces.
    fn have_root() -> bool {
        // SAFETY: `geteuid` has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }

    /// Queue count of one TUN: `auto` follows the regime (which knows the
    /// device class), an explicit count from the user or CLI always wins.
    fn resolve_queues(options: &TunOptions, cores: usize) -> usize {
        match options.queues {
            QueueCount::Auto => options.regime.params().queues(cores),
            fixed => fixed.resolve(cores),
        }
    }

    /// Runs the TUN data plane until `shutdown` fires.
    ///
    /// Multi-queue is tried first when the resolved queue count is above one;
    /// any failure before the routing change falls back to the single-queue
    /// path, which is the historical behaviour.
    ///
    /// # Errors
    ///
    /// [`TunError`] when the interface, the stack or the routing setup fails.
    pub async fn run(
        config: &LoadedConfig,
        router: Arc<Router>,
        mut options: TunOptions,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), TunError> {
        if !have_root() {
            return Err(TunError::NotRoot);
        }
        let ipv6 = effective_ipv6(options.ipv6, options.mtu);
        if ipv6 != options.ipv6 {
            log::warn!(
                "TUN MTU {} is below the IPv6 minimum ({IPV6_MIN_MTU}): IPv6 stays blackholed for this run (AAAA suppressed)",
                options.mtu
            );
            options.ipv6 = ipv6;
        }
        let cores = std::thread::available_parallelism().map_or(1, |cores| cores.get());
        let queues = resolve_queues(&options, cores);
        if queues > 1 {
            match MultiPlane::create(&options, queues) {
                Ok((plane, devices)) => {
                    return run_sharded(config, router, options, shutdown, plane, devices).await;
                }
                Err(error) => log::warn!(
                    "multi-queue TUN ({queues} queues) unavailable: {error}; falling back to one queue"
                ),
            }
        }
        run_single(config, router, options, shutdown).await
    }

    /// One-queue data plane over the `tun` crate (the historical path).
    async fn run_single(
        config: &LoadedConfig,
        router: Arc<Router>,
        options: TunOptions,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), TunError> {
        if !have_root() {
            return Err(TunError::NotRoot);
        }
        let resolver = build_resolver(config, options.mark, options.ipv6).await;

        let mut tun_config = tun::Configuration::default();
        tun_config
            .address(options.ipv4)
            .netmask(prefix_mask(options.prefix))
            .mtu(u16::try_from(options.mtu).unwrap_or(1500))
            .up();
        if let Some(name) = &options.name {
            tun_config.tun_name(name);
        }
        #[cfg(target_os = "linux")]
        tun_config.platform_config(|platform| {
            platform.ensure_root_privileges(true);
        });
        // `IFF_VNET_HDR` can only be chosen when the interface is created:
        // `TUNSETIFF` on an attached single-queue descriptor returns `EEXIST`
        // and attaching a second one returns `EBUSY`. So the GSO attempt is a
        // creation parameter; `auto` recreates the interface once when the
        // kernel rejects the offload mask.
        let create = |vnet: bool| -> Result<(tun::Device, String), TunError> {
            let mut config = tun_config.clone();
            #[cfg(target_os = "linux")]
            config.platform_config(|platform| {
                platform.vnet_hdr(vnet);
            });
            let device =
                tun::create(&config).map_err(|error| TunError::Device(error.to_string()))?;
            use tun::AbstractDevice as _;
            let name = device
                .tun_name()
                .map_err(|error| TunError::Device(error.to_string()))?;
            Ok((device, name))
        };
        let mut wants_gso = options.gso != svwin_transport::gso::GsoMode::Off;
        let (mut created, mut tun_name) = match create(wants_gso) {
            Ok(pair) => pair,
            Err(error) => {
                if !wants_gso || options.gso != svwin_transport::gso::GsoMode::Auto {
                    return Err(error);
                }
                log::info!(
                    "TUN with IFF_VNET_HDR could not be created ({error}); retrying without it"
                );
                wants_gso = false;
                create(false)?
            }
        };
        let mut gso = None;
        if wants_gso {
            match svwin_transport::gso::apply_offload(created.as_raw_fd()) {
                Ok(offload) => {
                    log::info!(
                        "TUN {tun_name}: vnet header + offload 0x{:x} (tso4={}, tso6={}, uso={})",
                        offload.mask,
                        offload.tso4(),
                        offload.tso6(),
                        offload.uso(),
                    );
                    gso = Some(offload);
                }
                Err(error) => {
                    if options.gso == svwin_transport::gso::GsoMode::On {
                        return Err(TunError::Device(format!(
                            "tun_gso=on but the kernel refused GSO: {error}"
                        )));
                    }
                    log::info!(
                        "TUN {tun_name}: segmentation offload unavailable ({error}); recreating without it"
                    );
                    drop(created);
                    let plain = create(false)?;
                    created = plain.0;
                    tun_name = plain.1;
                    wants_gso = false;
                }
            }
        }
        if !wants_gso {
            log::info!(
                "TUN {tun_name}: per-packet path (tun_gso={})",
                options.gso.as_str()
            );
        }
        // The interface is kept alive by the duplicated descriptor: the
        // `tun` crate device is only needed for configuration and the name.
        let raw = svwin_transport::tun::RawTunFd::duplicate_fd(created.as_raw_fd())
            .map_err(|error| TunError::Device(error.to_string()))?;
        drop(created);
        let gso_mask = gso.as_ref().map(|o| o.mask);
        let device = svwin_transport::tun::TunDevice::open(raw, options.mtu, 64, gso_mask)
            .map_err(|error| TunError::Device(error.to_string()))?;

        let mut stack_config = base_stack_config(&options);
        if gso_mask.is_some() {
            stack_config.rx_ring_slots = GSO_RX_RING_SLOTS;
            stack_config.tx_ring_slots = GSO_TX_RING_SLOTS;
        }
        let stack = NetStack::spawn(device, stack_config);
        let shared_stats = SharedStats::default();
        shared_stats.set(vec![stack.stats_handle()]);
        if let Some(traffic) = &options.traffic {
            traffic.attach(Arc::new(shared_stats.clone()));
        }
        let shutdown_handle = stack.shutdown_handle().ok_or(TunError::NoShutdown)?;
        // The control handler reports the live counters of this stack, not the
        // health probe's own traffic estimates.
        let facts = ControlFacts {
            tun: tun_name.clone(),
            started: Instant::now(),
            stats: shared_stats,
            server: options.server.clone(),
            health: options.health.clone(),
        };
        let guard = setup_guard(&options, &tun_name, shutdown.clone()).await?;
        let control = setup_control(&options, &guard, facts, shutdown.clone())?;

        let stats = Arc::new(SessionStats::default());
        let mut session = tokio::spawn(run_session(
            stack,
            Arc::clone(&router),
            options.max_connections,
            resolver,
            stats,
        ));
        // The single-queue path needs the same route tracking as the sharded
        // one: without a health monitor nothing else would rebind the
        // physical sockets after a network change (T358).
        let mut watcher = RouteWatcher::spawn();
        let mut watching = true;
        loop {
            tokio::select! {
                result = &mut session => {
                    match result {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => log::warn!("relay session failed: {error}"),
                        Err(error) => log::warn!("relay task failed: {error}"),
                    }
                    break;
                }
                changed = shutdown.changed() => {
                    if changed.is_ok() && *shutdown.borrow() {
                        log::info!("shutting down TUN");
                    }
                    shutdown_handle.shutdown();
                    let _ = (&mut session).await;
                    break;
                }
                changed = watcher.changed(), if watching => {
                    if changed.is_err() {
                        // The watcher task ended: stop selecting on it
                        // instead of spinning on a closed channel.
                        watching = false;
                    } else if let Some(stats) =
                        rebind_on_route_change(&router, options.health.is_some())
                    {
                        log::info!(
                            "network change: rebound physical sockets in place (tunnels_dropped={}, pools_cleared={}, quic_rebound={}, quic_failed={})",
                            stats.tunnels_dropped,
                            stats.pools_cleared,
                            stats.quic_sockets_rebound,
                            stats.quic_rebind_failures,
                        );
                    } else {
                        log::info!(
                            "network change: the health monitor rebinds the physical sockets"
                        );
                    }
                }
            }
        }
        if let Some((task, path, node)) = control {
            task.abort();
            // Only the socket this tunnel created is removed: two instances
            // (or a swapped path) must not take each other's socket down.
            control::remove_if_ours(&path, node);
        }
        // The restore path runs ip commands and rewrites resolv.conf.
        match guard {
            TunnelGuard::Full(guard) => {
                let _ = tokio::task::spawn_blocking(move || drop(guard)).await;
            }
            TunnelGuard::PerApp { state, watcher } => {
                watcher.abort();
                let _ = tokio::task::spawn_blocking(move || drop(state)).await;
            }
        }
        Ok(())
    }

    /// DNS resolver shared by every stack; `None` when no upstream is known.
    async fn build_resolver(
        config: &LoadedConfig,
        mark: u32,
        ipv6: bool,
    ) -> Option<Arc<DnsResolver>> {
        let protector: Arc<dyn SocketProtector> = Arc::new(MarkProtector { mark });
        build_resolver_with(config, protector, ipv6).await
    }

    /// DNS resolver over the config's servers, protected by `protector`.
    ///
    /// Shared by the TUN mode (its own mark) and the SOCKS mode (the daemon
    /// protector), so both paths use the same upstream policy, TTLs and
    /// no-leak rules.
    pub(super) async fn build_resolver_with(
        config: &LoadedConfig,
        protector: Arc<dyn SocketProtector>,
        ipv6: bool,
    ) -> Option<Arc<DnsResolver>> {
        let upstreams = dns_upstreams(config).await;
        if upstreams.is_empty() {
            return None;
        }
        Some(Arc::new(DnsResolver::new(
            ResolverConfig {
                upstreams,
                query_strategy: QueryStrategy::from_config(config.dns.query_strategy.as_deref()),
                ipv6,
                parallel_query: config.dns.parallel_query,
                serve_stale: config.dns.serve_stale,
                serve_expired_ttl: std::time::Duration::from_secs(u64::from(
                    config.dns.serve_expired_ttl,
                )),
                ..ResolverConfig::default()
            },
            protector,
        )))
    }

    /// Stack configuration of the TUN, independent of the queue count.
    fn base_stack_config(options: &TunOptions) -> StackConfig {
        let mut config = StackConfig {
            mtu: options.mtu,
            ipv4: Ipv4Cidr::new(options.ipv4, options.prefix),
            ipv6: Ipv6Cidr::new(options.ipv6_addr, 64),
            gateway: Ipv4Addr::new(
                options.ipv4.octets()[0],
                options.ipv4.octets()[1],
                options.ipv4.octets()[2],
                1,
            ),
            gateway_v6: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            dns: match options.dns {
                IpAddr::V4(ip) => vec![IpAddr::V4(ip)],
                IpAddr::V6(ip) => vec![IpAddr::V6(ip)],
            },
            pacing: svwin_transport::pacing::PacingConfig::default().with_mode(options.pacing),
            ..StackConfig::default()
        };
        // The regime resolves to plain numbers here, once; the packet path
        // never sees the regime itself.
        options.regime.params().apply_to_stack(&mut config);
        config
    }

    /// Per-queue stack configuration: the memory budgets are split over the
    /// shards so N stacks keep the single-stack footprint (T230).
    fn sharded_stack_config(options: &TunOptions, shards: usize, gso: bool) -> StackConfig {
        let mut config = base_stack_config(options);
        if gso {
            config.rx_ring_slots = GSO_RX_RING_SLOTS;
            config.tx_ring_slots = GSO_TX_RING_SLOTS;
        }
        let shards = shards.max(1);
        // Divide what the regime resolved, not the crate defaults: the sum
        // over the shards must keep the single-stack footprint the regime
        // chose (the comment above), and a phone regime deliberately runs a
        // smaller budget than a desktop one.
        config.stream_budget = (config.stream_budget / shards).max(1);
        config.max_tcp_sockets = (config.max_tcp_sockets / shards).max(1);
        config.tcp_listen_backlog = (config.tcp_listen_backlog / shards).max(1);
        config.tcp_accept_queue = (config.tcp_accept_queue / shards).max(1);
        if let Some(mut autotune) = config.tcp_buffer_autotune {
            autotune.growth_budget = (autotune.growth_budget / shards).max(1);
            config.tcp_buffer_autotune = Some(autotune);
        }
        config
    }

    /// Assigns the address, MTU and up state the `tun` crate used to set on
    /// the single-queue path.
    fn configure_interface(name: &str, options: &TunOptions) -> Result<(), TunError> {
        let address = format!("{}/{}", options.ipv4, options.prefix);
        let mtu = options.mtu.to_string();
        for command in [
            CommandSpec::new("ip", &["link", "set", "dev", name, "mtu", mtu.as_str()]),
            CommandSpec::new("ip", &["addr", "add", address.as_str(), "dev", name]),
            CommandSpec::new("ip", &["link", "set", "dev", name, "up"]),
        ] {
            run_spec(&command)
                .map_err(|error| TunError::System(format!("{command:?}: {error}")))?;
        }
        Ok(())
    }

    /// Applies the offload mask to every queue, requiring one common mask.
    fn apply_offload_all(queues: &[RawTunFd]) -> Result<u32, TunError> {
        let mut mask = None;
        for queue in queues {
            let offload = svwin_transport::gso::apply_offload(queue.as_raw_fd())
                .map_err(|error| TunError::Device(format!("TUNSETOFFLOAD: {error}")))?;
            match mask {
                None => {
                    log::info!(
                        "TUN queue {}: offload 0x{:x} (tso4={}, tso6={}, uso={})",
                        queue.as_raw_fd(),
                        offload.mask,
                        offload.tso4(),
                        offload.tso6(),
                        offload.uso()
                    );
                    mask = Some(offload.mask);
                }
                Some(first) if first != offload.mask => {
                    return Err(TunError::Device(format!(
                        "queues negotiated different offload masks: {first:#x} vs {:#x}",
                        offload.mask
                    )));
                }
                Some(_) => {}
            }
        }
        mask.ok_or_else(|| TunError::Device("no TUN queue".to_owned()))
    }

    /// Wraps queue descriptors into packet devices.
    fn queue_devices(
        fds: Vec<RawTunFd>,
        mtu: usize,
        offload: Option<u32>,
    ) -> Result<Vec<TunDevice>, TunError> {
        fds.into_iter()
            .map(|fd| TunDevice::open(fd, mtu, 64, offload))
            .map(|device| device.map_err(|error| TunError::Device(error.to_string())))
            .collect()
    }

    /// Opens `queues` descriptors, negotiating the vnet header when GSO is
    /// requested; `auto` retries without it on any failure.
    fn open_queues(
        options: &TunOptions,
        queues: usize,
    ) -> Result<(String, Vec<RawTunFd>, bool, Option<u32>), TunError> {
        let requested = options.name.as_deref().unwrap_or("");
        let wants_gso = options.gso != svwin_transport::gso::GsoMode::Off;
        if wants_gso {
            match open_multi_queue_with(requested, queues, true) {
                Ok(tun) => match apply_offload_all(tun.queues()) {
                    Ok(mask) => {
                        let name = tun.name().to_owned();
                        return Ok((name, tun.into_parts().1, true, Some(mask)));
                    }
                    Err(error) => {
                        if options.gso == svwin_transport::gso::GsoMode::On {
                            return Err(error);
                        }
                        log::info!(
                            "TUN {}: segmentation offload unavailable ({error}); recreating without it",
                            tun.name()
                        );
                    }
                },
                Err(error) => {
                    if options.gso == svwin_transport::gso::GsoMode::On {
                        return Err(TunError::Device(error.to_string()));
                    }
                    log::info!(
                        "TUN with IFF_VNET_HDR could not be created ({error}); retrying without it"
                    );
                }
            }
        }
        let tun = open_multi_queue_with(requested, queues, false)
            .map_err(|error| TunError::Device(error.to_string()))?;
        let name = tun.name().to_owned();
        Ok((name, tun.into_parts().1, false, None))
    }

    /// One multi-queue TUN interface kept across queue recreation.
    ///
    /// The anchor descriptor is a duplicate of one queue that nobody reads: it
    /// keeps the interface (addresses, MTU, routes, DNS) alive while the stacks
    /// are stopped and recreated after a network change.
    struct MultiPlane {
        name: String,
        queues: usize,
        vnet: bool,
        /// Duplicate of one queue held for the lifetime of the plane: it keeps
        /// the interface (and its addresses/routes) alive across a queue
        /// recreation, and is never read.
        #[allow(dead_code)]
        anchor: RawTunFd,
    }

    impl MultiPlane {
        /// Creates the interface, configures it and returns the plane with one
        /// packet device per queue.
        fn create(options: &TunOptions, queues: usize) -> Result<(Self, Vec<TunDevice>), TunError> {
            let (name, fds, vnet, offload) = open_queues(options, queues)?;
            // Dropping the descriptors removes the interface again when this
            // fails, so a fallback starts from a clean slate.
            configure_interface(&name, options)?;
            let anchor = RawTunFd::duplicate_fd(fds[0].as_raw_fd())
                .map_err(|error| TunError::Device(error.to_string()))?;
            let devices = queue_devices(fds, options.mtu, offload)?;
            log::info!(
                "TUN {name}: {queues} queues, {}",
                if vnet { "vnet header" } else { "per-packet" }
            );
            Ok((
                Self {
                    name,
                    queues,
                    vnet,
                    anchor,
                },
                devices,
            ))
        }

        /// Opens a fresh set of queues on the live interface.
        fn reopen(&self, options: &TunOptions) -> Result<Vec<TunDevice>, TunError> {
            // Every queue of one interface must carry the same flags as the
            // first one, so the vnet choice is the original one.
            let tun = open_multi_queue_with(&self.name, self.queues, self.vnet)
                .map_err(|error| TunError::Device(error.to_string()))?;
            let fds = tun.into_parts().1;
            let offload = if self.vnet {
                Some(apply_offload_all(&fds)?)
            } else {
                None
            };
            queue_devices(fds, options.mtu, offload)
        }
    }

    /// Live counters of the active data plane.
    ///
    /// One stack is the one-element case; with several TUN queues the view
    /// sums them. The set is replaced when the queues are recreated, so the
    /// control socket and the traffic meter keep one stable handle.
    #[derive(Debug, Clone, Default)]
    struct SharedStats(Arc<Mutex<Vec<StackStatsHandle>>>);

    impl SharedStats {
        fn set(&self, handles: Vec<StackStatsHandle>) {
            *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = handles;
        }

        fn snapshot(&self) -> StackStats {
            let handles = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            handles.iter().map(StackStatsHandle::snapshot).fold(
                StackStats::default(),
                |mut total, shard| {
                    total.merge(shard);
                    total
                },
            )
        }
    }

    impl TrafficCounters for SharedStats {
        fn totals(&self) -> (u64, u64) {
            let stats = self.snapshot();
            (stats.rx_bytes, stats.tx_bytes)
        }
    }

    /// Running relay sessions over every queue's stack.
    struct SessionSet {
        sessions: tokio::task::JoinSet<Result<(), RelayError>>,
        shutdowns: Vec<ShutdownHandle>,
    }

    impl SessionSet {
        /// Whether no session is running (all ended or none was spawned).
        fn is_empty(&self) -> bool {
            self.sessions.is_empty()
        }

        /// Shuts every stack down and waits for its session to finish.
        ///
        /// A session that ignores the shutdown is aborted after
        /// [`SESSION_STOP_TIMEOUT`], so a wedged relay cannot block a queue
        /// restart forever.
        async fn stop(&mut self) {
            for shutdown in &self.shutdowns {
                shutdown.shutdown();
            }
            self.shutdowns.clear();
            let drain = async { while self.sessions.join_next().await.is_some() {} };
            if tokio::time::timeout(SESSION_STOP_TIMEOUT, drain)
                .await
                .is_err()
            {
                log::warn!(
                    "TUN sessions did not stop within {SESSION_STOP_TIMEOUT:?}; aborting them"
                );
                self.sessions.abort_all();
                while self.sessions.join_next().await.is_some() {}
            }
        }
    }

    /// Spawns one stack and one relay session per device.
    ///
    /// `max_connections` is a session-wide limit: it is split over the shards
    /// so the total stays the same.
    #[allow(clippy::too_many_arguments)]
    fn spawn_sessions(
        devices: Vec<TunDevice>,
        config: &StackConfig,
        router: &Arc<Router>,
        resolver: &Option<Arc<DnsResolver>>,
        stats: &SharedStats,
        session_stats: &Arc<SessionStats>,
        max_connections: usize,
    ) -> Result<SessionSet, TunError> {
        let shards = devices.len().max(1);
        let per_shard = max_connections.div_ceil(shards).max(1);
        let mut stacks = Vec::with_capacity(devices.len());
        let mut handles = Vec::with_capacity(devices.len());
        let mut shutdowns = Vec::with_capacity(devices.len());
        for device in devices {
            let stack = NetStack::spawn(device, config.clone());
            handles.push(stack.stats_handle());
            shutdowns.push(stack.shutdown_handle().ok_or(TunError::NoShutdown)?);
            stacks.push(stack);
        }
        stats.set(handles);
        let mut sessions = tokio::task::JoinSet::new();
        for stack in stacks {
            sessions.spawn(run_session(
                stack,
                Arc::clone(router),
                per_shard,
                resolver.clone(),
                Arc::clone(session_stats),
            ));
        }
        Ok(SessionSet {
            sessions,
            shutdowns,
        })
    }

    /// Polls the default-route fingerprint and signals changes.
    struct RouteWatcher {
        changes: watch::Receiver<u64>,
        task: tokio::task::JoinHandle<()>,
    }

    impl RouteWatcher {
        /// Starts after the routing guard is applied, so its own rules and
        /// table-100 routes are part of the baseline.
        fn spawn() -> Self {
            let (tx, changes) = watch::channel(crate::supervisor::route_fingerprint());
            let task = tokio::spawn(async move {
                let mut last = *tx.borrow();
                let mut ticker = tokio::time::interval(Duration::from_secs(1));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    ticker.tick().await;
                    let current = crate::supervisor::route_fingerprint();
                    if current != last {
                        last = current;
                        if tx.send(current).is_err() {
                            break;
                        }
                    }
                }
            });
            Self { changes, task }
        }

        async fn changed(&mut self) -> Result<(), watch::error::RecvError> {
            self.changes.changed().await
        }
    }

    impl Drop for RouteWatcher {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Rebinds the physical sockets after a default-route change, unless a
    /// health monitor is running: it watches the same fingerprint (T225) and
    /// owns that rebind already, and doing it twice would migrate every QUIC
    /// endpoint twice.
    fn rebind_on_route_change(
        router: &Router,
        health: bool,
    ) -> Option<svwin_core::outbound::RebindStats> {
        (!health).then(|| router.rebind())
    }

    #[cfg(test)]
    mod route_tests {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use svwin_core::outbound::{
            BoxedStream, NoopProtector, Outbound, OutboundError, RebindStats, Target,
        };
        use svwin_core::router::Router;
        use svwin_proto::config::{OutboundConfig, RoutingConfig};

        use crate::tun::linux::rebind_on_route_change;

        /// Outbound that counts `rebind` calls and refuses connections.
        #[derive(Default)]
        struct RebindCounter(AtomicUsize);

        impl Outbound for RebindCounter {
            fn connect<'a>(
                &'a self,
                _target: Target,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<BoxedStream, OutboundError>>
                        + Send
                        + 'a,
                >,
            > {
                Box::pin(async { Err(OutboundError::Unsupported("test".to_owned())) })
            }

            fn rebind(&self) -> RebindStats {
                self.0.fetch_add(1, Ordering::SeqCst);
                RebindStats::default()
            }
        }

        /// T358: a route change rebinds the physical sockets on the
        /// single-queue path, and only when the health monitor does not own
        /// the rebind.
        #[test]
        fn route_change_rebinds_unless_health_owns_it() {
            let counter = Arc::new(RebindCounter::default());
            let mut router = Router::new(
                &[OutboundConfig::Direct],
                &RoutingConfig::default(),
                Arc::new(NoopProtector),
            )
            .expect("router");
            assert!(router.replace_outbound("direct", Arc::clone(&counter) as Arc<dyn Outbound>));

            assert!(rebind_on_route_change(&router, true).is_none());
            assert_eq!(counter.0.load(Ordering::SeqCst), 0, "health owns it");

            assert!(rebind_on_route_change(&router, false).is_some());
            assert_eq!(counter.0.load(Ordering::SeqCst), 1, "rebound once");
        }
    }

    /// How often the regime detector samples the path.
    ///
    /// Three cheap reads per tick (a health snapshot, the traffic counter, the
    /// kernel TCP segment counters), never per packet: 30 s is far below the
    /// time scale on which RTT or loss classes change and far above any
    /// measurement noise.
    const REGIME_SAMPLE_INTERVAL: Duration = Duration::from_secs(30);

    /// Default-route identity of the host, used as the per-network cache key.
    ///
    /// The interface plus the gateway changes exactly when the network does,
    /// and needs no D-Bus/NetworkManager. Android can supply an SSID/operator
    /// through [`NetworkIdentity`] instead.
    pub(super) fn default_route_identity() -> NetworkIdentity {
        if let Some((interface, gateway)) = default_route_v4() {
            return NetworkIdentity::from_interface(&interface, Some(IpAddr::V4(gateway)));
        }
        if let Some(interface) = default_route_v6() {
            return NetworkIdentity::from_interface(&interface, None);
        }
        NetworkIdentity::default()
    }

    /// `(interface, gateway)` of the IPv4 default route, lowest metric first.
    fn default_route_v4() -> Option<(String, Ipv4Addr)> {
        let text = std::fs::read_to_string("/proc/net/route").ok()?;
        let mut best: Option<(u32, String, Ipv4Addr)> = None;
        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 8 {
                continue;
            }
            let Ok(destination) = u32::from_str_radix(fields[1], 16) else {
                continue;
            };
            let Ok(mask) = u32::from_str_radix(fields[7], 16) else {
                continue;
            };
            if destination != 0 || mask != 0 {
                continue;
            }
            let Ok(metric) = fields[6].parse::<u32>() else {
                continue;
            };
            let Ok(gateway) = u32::from_str_radix(fields[2], 16) else {
                continue;
            };
            let gateway = Ipv4Addr::from(gateway.to_le_bytes());
            if best.as_ref().is_none_or(|(best, _, _)| metric < *best) {
                best = Some((metric, fields[0].to_owned(), gateway));
            }
        }
        best.map(|(_, interface, gateway)| (interface, gateway))
    }

    /// Interface of the IPv6 default route.
    fn default_route_v6() -> Option<String> {
        let text = std::fs::read_to_string("/proc/net/ipv6_route").ok()?;
        for line in text.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }
            let is_default = fields[0].bytes().all(|byte| byte == b'0')
                && fields[1].bytes().all(|byte| byte == b'0');
            if is_default {
                return Some(fields[9].to_owned());
            }
        }
        None
    }

    /// `(RetransSegs, OutSegs)` of the kernel TCP counters.
    ///
    /// In TUN mode every tunneled TCP flow crosses these counters in this
    /// netns, so the delta ratio over one tick is a real loss proxy for the
    /// physical path. One file read per tick, outside the packet path.
    fn read_tcp_segments() -> Option<(u64, u64)> {
        let text = std::fs::read_to_string("/proc/net/snmp").ok()?;
        let mut header: Option<Vec<String>> = None;
        for line in text.lines() {
            if !line.starts_with("Tcp:") {
                continue;
            }
            let fields: Vec<String> = line["Tcp:".len()..]
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            match &header {
                None => header = Some(fields),
                Some(names) => {
                    let retrans = names.iter().position(|name| name == "RetransSegs")?;
                    let out = names.iter().position(|name| name == "OutSegs")?;
                    let value = |index: usize| fields.get(index)?.parse::<u64>().ok();
                    return Some((value(retrans)?, value(out)?));
                }
            }
        }
        None
    }

    /// One regime sample from evidence the tunnel already produces.
    ///
    /// RTT is the last successful health-probe latency (the real path through
    /// the proxy), loss is the retransmit ratio since the previous tick and
    /// bandwidth is the traffic delta over it. Any missing piece stays
    /// unknown (`NaN`/`None`) instead of being guessed.
    fn regime_sample(
        options: &TunOptions,
        last_traffic: &mut Option<(u64, u64)>,
        last_segments: &mut Option<(u64, u64)>,
        last_at: &mut Instant,
    ) -> Option<RegimeSample> {
        let rtt_ms = options.health.as_ref().and_then(|health| {
            let snapshot = health.borrow();
            snapshot
                .servers
                .iter()
                .find(|server| server.active)
                .and_then(|server| server.latency_ms)
        })?;
        let elapsed = last_at.elapsed().max(Duration::from_millis(1));
        *last_at = Instant::now();
        let traffic = options.traffic.as_ref().and_then(TrafficMeter::totals);
        let bandwidth = match (traffic, *last_traffic) {
            (Some((tx, rx)), Some((last_tx, last_rx))) if tx + rx > last_tx + last_rx => {
                Some(((tx + rx - last_tx - last_rx) as f64 / elapsed.as_secs_f64()) as u64)
            }
            _ => None,
        };
        *last_traffic = traffic;
        let segments = read_tcp_segments();
        let loss = match (segments, *last_segments) {
            (Some((retrans, out)), Some((last_retrans, last_out))) if out > last_out + 64 => {
                let ratio = (retrans.saturating_sub(last_retrans)) as f64 / (out - last_out) as f64;
                Some(ratio.clamp(0.0, 1.0))
            }
            _ => None,
        };
        *last_segments = segments;
        Some(RegimeSample {
            rtt: Duration::from_millis(rtt_ms),
            loss: loss.unwrap_or(f64::NAN),
            bandwidth_bytes_per_sec: bandwidth,
        })
    }

    /// Writes a confirmed switch into the settings file (best effort: a
    /// read-only config directory must not stop the tunnel).
    fn persist_regime(options: &mut TunOptions, regime: &RegimeController, sample: RegimeSample) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let entry = CachedRegime {
            regime: regime.regime(),
            rtt_ms: u32::try_from(sample.rtt.as_millis()).unwrap_or(u32::MAX),
            loss_permille: if sample.loss.is_nan() {
                0
            } else {
                (sample.loss * 1000.0).round() as u16
            },
            updated_unix: now,
        };
        options
            .regime_cache
            .insert(default_route_identity().key(), entry);
        let Some(path) = &options.regime_settings else {
            return;
        };
        if let Err(error) =
            crate::settings::Settings::save_regime_cache(path, &options.regime_cache)
        {
            log::warn!("regime: cannot persist the cache: {error}");
        }
    }

    /// What woke the sharded TUN loop.
    enum QueueEvent {
        /// The process is shutting down.
        Shutdown,
        /// At least one relay session ended.
        SessionsEnded,
        /// The default route changed.
        RouteChanged,
        /// A failed queue restart is due for another attempt.
        Retry,
        /// The 30 s regime sampling tick fired.
        RegimeSample,
    }

    /// Opens a fresh queue set and starts its stacks without touching the
    /// running one.
    ///
    /// The caller swaps and only then stops the old set (make-before-break);
    /// an error leaves the old set serving.
    #[allow(clippy::too_many_arguments)]
    fn restart_sessions(
        plane: &MultiPlane,
        options: &TunOptions,
        stack_config: &StackConfig,
        router: &Arc<Router>,
        resolver: &Option<Arc<DnsResolver>>,
        shared_stats: &SharedStats,
        session_stats: &Arc<SessionStats>,
    ) -> Result<SessionSet, TunError> {
        let devices = plane.reopen(options)?;
        spawn_sessions(
            devices,
            stack_config,
            router,
            resolver,
            shared_stats,
            session_stats,
            options.max_connections,
        )
    }

    /// Replaces the running queue set with a freshly started one.
    ///
    /// The new set must already be serving when this is called: the old one
    /// is stopped only after the swap (make-before-break). A failed open
    /// leaves the old set untouched and returns the error.
    async fn swap_restart<F>(sessions: &mut SessionSet, open: F) -> Result<(), TunError>
    where
        F: FnOnce() -> Result<SessionSet, TunError>,
    {
        let fresh = open()?;
        let mut old = std::mem::replace(sessions, fresh);
        old.stop().await;
        Ok(())
    }

    /// Serves the TUN over several queues.
    ///
    /// A default-route change rebinds the physical sockets in place
    /// ([`Router::rebind`]) and keeps the stacks: established connections
    /// survive as long as their sockets do, and the TUN interface is local to
    /// the tunnel, so it has nothing to follow. When a session actually ends,
    /// the queue set is restarted make-before-break: the new queues are up
    /// before the old ones are stopped, and a failed restart keeps the old set
    /// (and retries) instead of stopping the tunnel.
    async fn run_sharded(
        config: &LoadedConfig,
        router: Arc<Router>,
        mut options: TunOptions,
        mut shutdown: watch::Receiver<bool>,
        plane: MultiPlane,
        devices: Vec<TunDevice>,
    ) -> Result<(), TunError> {
        let resolver = build_resolver(config, options.mark, options.ipv6).await;
        let mut regime = RegimeController::new(options.regime);
        let mut stack_config = sharded_stack_config(&options, plane.queues, plane.vnet);
        let mut regime_tick = tokio::time::interval(REGIME_SAMPLE_INTERVAL);
        regime_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // The first tick of an interval is immediate; the sample needs a
        // full interval of traffic behind it.
        regime_tick.tick().await;
        let mut last_traffic = options.traffic.as_ref().and_then(TrafficMeter::totals);
        let mut last_segments = read_tcp_segments();
        let mut last_at = Instant::now();
        let shared_stats = SharedStats::default();
        let session_stats = Arc::new(SessionStats::default());
        let mut sessions = spawn_sessions(
            devices,
            &stack_config,
            &router,
            &resolver,
            &shared_stats,
            &session_stats,
            options.max_connections,
        )?;
        let guard = setup_guard(&options, &plane.name, shutdown.clone()).await?;
        let facts = ControlFacts {
            tun: plane.name.clone(),
            started: Instant::now(),
            stats: shared_stats.clone(),
            server: options.server.clone(),
            health: options.health.clone(),
        };
        let control = setup_control(&options, &guard, facts, shutdown.clone())?;
        let mut watcher = RouteWatcher::spawn();
        let mut retry_at: Option<Instant> = None;
        loop {
            // A disabled retry branch still needs a future; it is armed only
            // when a restart failed (`retry_at`).
            let retry_deadline = retry_at.unwrap_or_else(|| Instant::now() + RESTART_RETRY);
            let sessions_running = !sessions.is_empty();
            let event = tokio::select! {
                biased;
                changed = shutdown.changed() => {
                    if changed.is_ok() && *shutdown.borrow() {
                        log::info!("shutting down TUN");
                    }
                    QueueEvent::Shutdown
                }
                joined = sessions.sessions.join_next(), if sessions_running => {
                    match joined {
                        Some(Ok(Ok(()))) | None => {}
                        Some(Ok(Err(error))) => log::warn!("relay session failed: {error}"),
                        Some(Err(error)) => log::warn!("relay task failed: {error}"),
                    }
                    QueueEvent::SessionsEnded
                }
                changed = watcher.changed() => {
                    if changed.is_err() {
                        QueueEvent::Shutdown
                    } else {
                        QueueEvent::RouteChanged
                    }
                }
                () = tokio::time::sleep_until(tokio::time::Instant::from_std(retry_deadline)), if retry_at.is_some() => QueueEvent::Retry,
                _ = regime_tick.tick() => QueueEvent::RegimeSample,
            };
            match event {
                QueueEvent::Shutdown => break,
                QueueEvent::RouteChanged => {
                    // A new default route is a new network: the regime detector
                    // restarts, reuses the cached profile of that network if
                    // any, and the next queue restart picks the result up.
                    let identity = default_route_identity();
                    let cached = options.regime_cache.get(&identity.key());
                    let decision = regime.on_network_change(cached);
                    log::info!("{decision} (network {})", key_fingerprint(&identity.key()));
                    options.regime = regime.regime();
                    stack_config = sharded_stack_config(&options, plane.queues, plane.vnet);
                    last_traffic = options.traffic.as_ref().and_then(TrafficMeter::totals);
                    last_segments = read_tcp_segments();
                    last_at = Instant::now();
                    // The stacks are local to the tunnel: only the outbound
                    // physical layer follows the new default route. Pooled
                    // sockets are rebound in place and established flows keep
                    // their sockets (T225), so no session is stopped here.
                    // With a health monitor running, it owns that rebind
                    // already (it watches the same fingerprint); doing it
                    // twice would migrate every QUIC endpoint twice.
                    if options.health.is_some() {
                        log::info!(
                            "network change: keeping {} TUN queues on {}; the health monitor rebinds the physical sockets",
                            plane.queues,
                            plane.name
                        );
                    } else {
                        let stats = router.rebind();
                        log::info!(
                            "network change: rebound physical sockets in place (tunnels_dropped={}, pools_cleared={}, quic_rebound={}, quic_failed={}); keeping {} TUN queues on {}",
                            stats.tunnels_dropped,
                            stats.pools_cleared,
                            stats.quic_sockets_rebound,
                            stats.quic_rebind_failures,
                            plane.queues,
                            plane.name
                        );
                    }
                    if retry_at.is_some() {
                        retry_at = Some(Instant::now());
                    }
                }
                QueueEvent::RegimeSample => {
                    let Some(sample) = regime_sample(
                        &options,
                        &mut last_traffic,
                        &mut last_segments,
                        &mut last_at,
                    ) else {
                        continue;
                    };
                    match regime.observe(sample, Instant::now()) {
                        RegimeUpdate::Switched(decision) => {
                            log::info!("{decision}");
                            options.regime = regime.regime();
                            stack_config = sharded_stack_config(&options, plane.queues, plane.vnet);
                            persist_regime(&mut options, &regime, sample);
                        }
                        RegimeUpdate::Held { pending } => {
                            log::debug!("regime: {pending} confirmed, waiting for the cooldown");
                        }
                        RegimeUpdate::Stable(_) => {}
                    }
                }
                QueueEvent::SessionsEnded | QueueEvent::Retry => {
                    log::warn!("TUN queue set ended; restarting it make-before-break");
                    let restarted = swap_restart(&mut sessions, || {
                        restart_sessions(
                            &plane,
                            &options,
                            &stack_config,
                            &router,
                            &resolver,
                            &shared_stats,
                            &session_stats,
                        )
                    })
                    .await;
                    match restarted {
                        Ok(()) => {
                            retry_at = None;
                            log::info!("TUN queues restarted on {}", plane.name);
                        }
                        Err(error) => {
                            log::warn!(
                                "cannot restart the TUN queues: {error}; keeping the current set and retrying in {RESTART_RETRY:?}"
                            );
                            retry_at = Some(Instant::now() + RESTART_RETRY);
                        }
                    }
                }
            }
        }
        sessions.stop().await;
        if let Some((task, path, node)) = control {
            task.abort();
            // Only the socket this tunnel created is removed: two instances
            // (or a swapped path) must not take each other's socket down.
            control::remove_if_ours(&path, node);
        }
        match guard {
            TunnelGuard::Full(guard) => {
                let _ = tokio::task::spawn_blocking(move || drop(guard)).await;
            }
            TunnelGuard::PerApp { state, watcher } => {
                watcher.abort();
                let _ = tokio::task::spawn_blocking(move || drop(state)).await;
            }
        }
        Ok(())
    }

    /// Applies the routing (or cgroup) change of the TUN mode.
    async fn setup_guard(
        options: &TunOptions,
        tun_name: &str,
        shutdown: watch::Receiver<bool>,
    ) -> Result<TunnelGuard, TunError> {
        // ip/route commands and resolv.conf writes are blocking: keep them
        // off the async workers.
        let (table, mark, ipv6, ipv6_addr, dns) = (
            options.table,
            options.mark,
            options.ipv6,
            options.ipv6_addr,
            options.dns,
        );
        let priorities = options.priorities;
        if options.split_apps.is_empty() {
            let guard_name = tun_name.to_owned();
            let guard = tokio::task::spawn_blocking(move || {
                SystemGuard::apply(&guard_name, table, mark, priorities, ipv6, ipv6_addr, dns)
            })
            .await
            .map_err(|error| TunError::System(error.to_string()))??;
            log::info!(
                "TUN {tun_name} up: table {} default, rules {}/{} (bypass/tunnel), DNS {}",
                options.table,
                options.priorities.bypass,
                options.priorities.tunnel,
                options.dns
            );
            return Ok(TunnelGuard::Full(guard));
        }
        let apps = options.split_apps.clone();
        let app_count = apps.len();
        let guard_name = tun_name.to_owned();
        let (guard, tracker, moved) =
            tokio::task::spawn_blocking(move || -> Result<_, TunError> {
                let env = perapp::detect().map_err(|error| TunError::PerApp(error.to_string()))?;
                let mut guard = PerAppGuard::apply(&env, &guard_name, table, mark, ipv6, ipv6_addr)
                    .map_err(|error| TunError::PerApp(error.to_string()))?;
                let mut tracker = PidTracker::new(&apps);
                let processes = perapp::scan_processes(Path::new("/proc"));
                let fresh = tracker.observe(&processes);
                let moved = guard
                    .move_pids(&fresh)
                    .map_err(|error| TunError::PerApp(error.to_string()))?;
                Ok((guard, tracker, moved))
            })
            .await
            .map_err(|error| TunError::System(error.to_string()))??;
        let cgroup = guard.cgroup_dir().display().to_string();
        log::info!(
            "per-app TUN {tun_name} up: cgroup {cgroup}, {app_count} applications, {moved} processes moved"
        );
        let state = Arc::new(Mutex::new(AppState { guard, tracker }));
        let watcher = spawn_app_watcher(Arc::clone(&state), shutdown);
        Ok(TunnelGuard::PerApp { state, watcher })
    }

    /// Binds the control socket, when one is configured.
    fn setup_control(
        options: &TunOptions,
        guard: &TunnelGuard,
        facts: ControlFacts,
        shutdown: watch::Receiver<bool>,
    ) -> Result<Option<ControlTask>, TunError> {
        // The socket serves statistics in every TUN mode; PID and application
        // commands only exist in the per-application mode.
        match &options.control_socket {
            Some(path) => {
                let bound =
                    control::bind(path).map_err(|error| TunError::Control(error.to_string()))?;
                let handler = match guard {
                    TunnelGuard::PerApp { state, .. } => control_handler(Arc::clone(state), facts),
                    TunnelGuard::Full(_) => status_handler(facts),
                };
                Ok(Some(spawn_control(bound, handler, shutdown)))
            }
            None => {
                if options.split_apps.is_empty() {
                    log::info!("live statistics are disabled: no control socket path");
                } else {
                    log::warn!(
                        "per-app live control is disabled: XDG_RUNTIME_DIR is not set and no --control-socket was passed"
                    );
                }
                Ok(None)
            }
        }
    }

    /// Guard of the active TUN mode.
    enum TunnelGuard {
        /// Full tunnel: routes, rules and DNS of the whole system.
        Full(SystemGuard),
        /// Per-application mode with its cgroup.
        PerApp {
            /// cgroup and tracker shared with the watcher and the control
            /// socket.
            state: Arc<Mutex<AppState>>,
            /// Two-second process watcher.
            watcher: tokio::task::JoinHandle<()>,
        },
    }

    /// Runtime state of the per-application mode.
    struct AppState {
        guard: PerAppGuard,
        tracker: PidTracker,
    }

    /// Live facts every control status is built from.
    #[derive(Clone)]
    struct ControlFacts {
        tun: String,
        started: Instant,
        stats: SharedStats,
        server: Option<String>,
        health: Option<watch::Receiver<MonitorSnapshot>>,
    }

    impl ControlFacts {
        /// Snapshot with the counters of the running stack.
        fn status(&self, cgroup: String, apps: Vec<String>, pids: Vec<u32>) -> ControlStatus {
            let stats = self.stats.snapshot();
            let (server, health) = self.server_health();
            ControlStatus {
                running: true,
                tun: self.tun.clone(),
                cgroup,
                apps,
                pids,
                // The stack counts from the device side: rx is what
                // applications sent into the tunnel, tx is what they got back.
                rx_bytes: stats.rx_bytes,
                tx_bytes: stats.tx_bytes,
                connections: stats.tcp_active,
                total_connections: stats.tcp_accepted,
                uptime_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
                server,
                health,
            }
        }

        /// Active server and its health, preferring the monitor's newest
        /// snapshot over the tag passed at startup.
        fn server_health(&self) -> (Option<String>, Option<String>) {
            server_health(self.health.as_ref(), self.server.as_deref())
        }
    }

    /// Active server and health from a monitor snapshot, or the startup tag.
    pub(super) fn server_health(
        health: Option<&watch::Receiver<MonitorSnapshot>>,
        fallback: Option<&str>,
    ) -> (Option<String>, Option<String>) {
        if let Some(health) = health {
            let snapshot = health.borrow();
            if let Some(server) = snapshot.servers.iter().find(|server| server.active) {
                return (
                    Some(server.tag.clone()),
                    Some(health_name(server.health).to_owned()),
                );
            }
            return (Some(snapshot.active.clone()), Some("unknown".to_owned()));
        }
        (
            fallback.map(str::to_owned),
            fallback.map(|_| "unknown".to_owned()),
        )
    }

    /// Stable label of a health state for the JSON status.
    fn health_name(health: Health) -> &'static str {
        match health {
            Health::Healthy => "healthy",
            Health::Unhealthy => "unhealthy",
            Health::Unknown => "unknown",
        }
    }

    /// The serving task of the control socket, its path and the identity of
    /// its file.
    type ControlTask = (
        tokio::task::JoinHandle<()>,
        PathBuf,
        Option<control::SocketNode>,
    );

    /// Serves the control socket until shutdown, returning its task, path and
    /// socket identity.
    fn spawn_control(
        bound: control::BoundSocket,
        handler: control::Handler,
        shutdown: watch::Receiver<bool>,
    ) -> ControlTask {
        let path = bound.path().to_owned();
        let node = bound.node();
        let task = tokio::spawn(async move {
            if let Err(error) = control::serve_on(bound, handler, shutdown).await {
                log::warn!("control socket stopped: {error}");
            }
        });
        (task, path, node)
    }

    /// Control handler of the full tunnel: statistics only.
    fn status_handler(facts: ControlFacts) -> control::Handler {
        Arc::new(move |request| match request {
            ControlRequest::Status => Ok(facts.status(String::new(), Vec::new(), Vec::new())),
            ControlRequest::AddPid(_)
            | ControlRequest::RemovePid(_)
            | ControlRequest::SetApps(_) => {
                Err("per-app control requires --split-apps (the tunnel is in full mode)".to_owned())
            }
        })
    }

    /// Watches `/proc` for new processes of the selected applications.
    fn spawn_app_watcher(
        state: Arc<Mutex<AppState>>,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let processes = tokio::task::spawn_blocking(|| {
                            perapp::scan_processes(Path::new("/proc"))
                        })
                        .await
                        .unwrap_or_default();
                        let Ok(mut state) = state.lock() else {
                            break;
                        };
                        let fresh = state.tracker.observe(&processes);
                        if fresh.is_empty() {
                            continue;
                        }
                        match state.guard.move_pids(&fresh) {
                            Ok(moved) => log::debug!("per-app: moved {moved} new processes"),
                            Err(error) => log::warn!("per-app: cannot move new processes: {error}"),
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        })
    }

    /// Control socket handler: live statistics plus PID and application
    /// changes.
    fn control_handler(state: Arc<Mutex<AppState>>, facts: ControlFacts) -> control::Handler {
        Arc::new(move |request| {
            let mut state = state.lock().map_err(|error| error.to_string())?;
            match request {
                ControlRequest::Status => {}
                ControlRequest::AddPid(pid) => {
                    state
                        .guard
                        .move_pids(&[pid])
                        .map_err(|error| error.to_string())?;
                    state.tracker.track(pid);
                }
                ControlRequest::RemovePid(pid) => {
                    state
                        .guard
                        .remove_pids(&[pid])
                        .map_err(|error| error.to_string())?;
                    state.tracker.exclude(pid);
                }
                ControlRequest::SetApps(apps) => apply_apps(&mut state, apps)?,
            }
            Ok(facts.status(
                state.guard.cgroup_dir().display().to_string(),
                state.tracker.apps(),
                state.guard.pids(),
            ))
        })
    }

    /// Replaces the application list of a running tunnel.
    fn apply_apps(state: &mut AppState, apps: Vec<String>) -> Result<(), String> {
        state.tracker.set_apps(&apps);
        let selected = state.tracker.apps();
        let processes = perapp::scan_processes(Path::new("/proc"));
        let fresh = state.tracker.observe(&processes);
        if !fresh.is_empty() {
            state
                .guard
                .move_pids(&fresh)
                .map_err(|error| error.to_string())?;
        }
        let mut remove = Vec::new();
        for pid in state.guard.pids() {
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .unwrap_or_default()
                .trim_end()
                .to_owned();
            if !selected.iter().any(|app| app == &comm) {
                remove.push(pid);
            }
        }
        if !remove.is_empty() {
            state
                .guard
                .remove_pids(&remove)
                .map_err(|error| error.to_string())?;
            for pid in &remove {
                state.tracker.forget(*pid);
            }
        }
        Ok(())
    }

    /// Upstream DNS servers: the config's list, or the system resolver.
    async fn dns_upstreams(config: &LoadedConfig) -> Vec<Upstream> {
        let configured: Vec<Upstream> = config
            .dns
            .servers
            .iter()
            .filter_map(parse_upstream)
            .collect();
        if !configured.is_empty() {
            return configured;
        }
        let mut servers = read_resolv_conf(RESOLV_CONF).await;
        if servers.is_empty() || servers.iter().all(IpAddr::is_loopback) {
            // systemd-resolved's stub (127.0.0.53) would send its own upstream
            // queries back into our TUN and loop; the real servers live in
            // this file.
            let real = read_resolv_conf("/run/systemd/resolve/resolv.conf").await;
            if !real.is_empty() {
                servers = real;
            }
        }
        servers
            .into_iter()
            .map(|ip| Upstream::plain(SocketAddr::new(ip, 53)))
            .collect()
    }

    /// Nameservers of one resolver file, in order.
    async fn read_resolv_conf(path: &str) -> Vec<IpAddr> {
        let path = path.to_owned();
        tokio::task::spawn_blocking(move || parse_resolv_conf(&path))
            .await
            .unwrap_or_default()
    }

    /// Nameservers of one resolver file, in order.
    fn parse_resolv_conf(path: &str) -> Vec<IpAddr> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.trim().strip_prefix("nameserver "))
            .filter_map(|value| value.trim().parse::<IpAddr>().ok())
            .collect()
    }

    /// Parses one `dns.servers` entry (same forms as the Android core).
    fn parse_upstream(server: &svwin_proto::config::DnsServerConfig) -> Option<Upstream> {
        let upstream = parse_upstream_address(&server.address)?;
        Some(
            upstream
                .with_domains(
                    server
                        .domains
                        .iter()
                        .filter_map(|domain| DomainPattern::parse(domain))
                        .collect(),
                )
                .with_expected_ips(
                    server
                        .expected_ips
                        .iter()
                        .filter_map(|network| parse_ip_network(network))
                        .collect(),
                )
                .with_unexpected_ips(
                    server
                        .unexpected_ips
                        .iter()
                        .filter_map(|network| parse_ip_network(network))
                        .collect(),
                )
                .with_skip_fallback(server.skip_fallback),
        )
    }

    fn parse_upstream_address(server: &str) -> Option<Upstream> {
        let server = server.trim();
        let (scheme, rest) = match server.split_once("://") {
            Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
            None => (None, server),
        };
        match scheme.as_deref() {
            Some("https") => {
                return Url::parse(&format!("https://{rest}"))
                    .ok()
                    .map(Upstream::doh);
            }
            Some("udp") | None => {}
            Some(_) => return None,
        }
        let plain = rest.trim_end_matches('/');
        if let Ok(address) = plain.parse::<SocketAddr>() {
            return Some(Upstream::plain(address));
        }
        plain
            .parse::<IpAddr>()
            .ok()
            .map(|ip| Upstream::plain(SocketAddr::new(ip, 53)))
    }

    /// Netmask of a prefix length.
    fn prefix_mask(prefix: u8) -> Ipv4Addr {
        let prefix = prefix.min(32);
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        Ipv4Addr::from(mask)
    }

    #[cfg(test)]
    mod queue_tests {
        use super::{MultiPlane, SharedStats, TunOptions};

        /// The stack configuration is the regime, resolved once: every
        /// stack-side field the regime owns is copied, and pacing keeps the
        /// user's explicit `off`.
        #[test]
        fn stack_config_follows_the_regime() {
            use svwin_transport::regime::{DeviceClass, LossClass, Regime, RttClass};

            let regime = Regime::new(DeviceClass::Phone, RttClass::High, LossClass::Lossy);
            let options = TunOptions {
                regime,
                ..TunOptions::default()
            };
            let config = super::base_stack_config(&options);
            let params = regime.params();
            assert_eq!(config.tcp_socket_buf, params.tcp_socket_buf);
            assert_eq!(config.stream_budget, params.stream_budget);
            assert_eq!(config.max_tcp_sockets, params.max_tcp_sockets);
            assert_eq!(
                config.tcp_buffer_autotune.expect("autotune").growth_budget,
                params.tcp_buffer_budget
            );
            // The default pacing mode is auto, so the lossy regime forces it on.
            assert_eq!(config.pacing.mode, svwin_transport::pacing::PacingMode::On);
        }

        /// T347: the GSO ring shrink applies only where GSO was negotiated;
        /// the plain path keeps the stack defaults (256/512).
        #[test]
        fn gso_sharded_config_shrinks_rings_plain_keeps_defaults() {
            let options = TunOptions::default();
            let plain = super::sharded_stack_config(&options, 4, false);
            assert_eq!(plain.rx_ring_slots, 256);
            assert_eq!(plain.tx_ring_slots, 512);
            let gso = super::sharded_stack_config(&options, 4, true);
            assert_eq!(gso.rx_ring_slots, super::GSO_RX_RING_SLOTS);
            assert_eq!(gso.tx_ring_slots, super::GSO_TX_RING_SLOTS);
            assert_eq!((gso.rx_ring_slots, gso.tx_ring_slots), (16, 128));
        }

        /// The per-shard budgets divide what the regime resolved: N shards
        /// keep the single-stack footprint, not N times the crate default.
        /// Before the fix a phone regime on 2 shards got 2 x 16 MiB of stream
        /// budget instead of its 16 MiB total.
        #[test]
        fn sharded_config_splits_the_regime_budgets_not_the_defaults() {
            use svwin_transport::regime::{DeviceClass, Regime};

            let regime = Regime::baseline(DeviceClass::Phone);
            let params = regime.params();
            let options = TunOptions {
                regime,
                ..TunOptions::default()
            };
            for shards in [1usize, 2, 4] {
                let config = super::sharded_stack_config(&options, shards, false);
                assert_eq!(
                    config.stream_budget,
                    (params.stream_budget / shards).max(1),
                    "{shards} shards"
                );
                assert_eq!(
                    config.max_tcp_sockets,
                    (params.max_tcp_sockets / shards).max(1),
                    "{shards} shards"
                );
                // The sum over the shards never exceeds the regime's total
                // (integer division rounds down).
                assert!(config.stream_budget * shards <= params.stream_budget.max(1));
            }
        }

        /// `auto` queues come from the regime; a fixed count is untouched.
        #[test]
        fn auto_queues_follow_the_regime() {
            use svwin_transport::regime::{DeviceClass, Regime};

            let phone = TunOptions {
                regime: Regime::baseline(DeviceClass::Phone),
                queues: crate::tun::QueueCount::Auto,
                ..TunOptions::default()
            };
            assert_eq!(super::resolve_queues(&phone, 12), 2);
            let desktop = TunOptions {
                regime: Regime::baseline(DeviceClass::Desktop),
                ..TunOptions::default()
            };
            assert_eq!(super::resolve_queues(&desktop, 12), 4);
            let fixed = TunOptions {
                queues: crate::tun::QueueCount::Fixed(1),
                ..phone
            };
            assert_eq!(super::resolve_queues(&fixed, 12), 1);
        }

        /// The control socket sees the sum of every queue's counters, and a
        /// queue recreation replaces the set instead of piling up.
        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn shared_stats_aggregate_and_replace() {
            use svwin_transport::shard::packet_channel;
            use svwin_transport::stack::{NetStack, StackConfig};

            let (device0, _in0, _out0) = packet_channel(8);
            let (device1, _in1, _out1) = packet_channel(8);
            let stack0 = NetStack::spawn(device0, StackConfig::default());
            let stack1 = NetStack::spawn(device1, StackConfig::default());
            let shared = SharedStats::default();
            assert_eq!(
                shared.snapshot(),
                svwin_transport::stack::StackStats::default()
            );
            shared.set(vec![stack0.stats_handle(), stack1.stats_handle()]);
            let both = shared.snapshot();
            let sum0 = stack0.stats();
            let sum1 = stack1.stats();
            assert_eq!(both.poll_rounds, sum0.poll_rounds + sum1.poll_rounds);
            // A recreation drops the old queues' handles.
            shared.set(vec![stack1.stats_handle()]);
            assert_eq!(shared.snapshot().poll_rounds, stack1.stats().poll_rounds);
            stack0.shutdown().await.expect("shutdown 0");
            stack1.shutdown().await.expect("shutdown 1");
        }

        /// Recreating the queues on a network change must keep the interface,
        /// its address and its routes: the anchor descriptor outlives the
        /// stacks, so applications do not lose the tunnel configuration.
        #[cfg(target_os = "linux")]
        #[tokio::test]
        #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
        async fn multi_plane_reopens_queues_without_losing_the_interface() {
            let options = TunOptions {
                name: Some(format!("t241r{}", std::process::id() % 100_000)),
                queues: crate::tun::QueueCount::Fixed(2),
                ..TunOptions::default()
            };
            let (plane, first) = MultiPlane::create(&options, 2).expect("create");
            assert_eq!(first.len(), 2);
            let name = plane.name.clone();
            let route = "10.99.0.0/24";
            let status = std::process::Command::new("ip")
                .args(["route", "add", route, "dev", &name])
                .status()
                .expect("ip route");
            assert!(status.success());
            // No queue is attached while the stacks restart; the anchor alone
            // keeps the interface alive. `/sys/class/net` follows the netns of
            // the sysfs mount, not ours, so ask netlink through `ip`.
            let link_exists = |name: &str| {
                std::process::Command::new("ip")
                    .args(["link", "show", "dev", name])
                    .output()
                    .map(|out| out.status.success())
                    .unwrap_or(false)
            };
            assert!(
                link_exists(&name),
                "the interface was not there before the drop"
            );
            drop(first);
            assert!(
                link_exists(&name),
                "the interface disappeared with the queues"
            );
            let second = plane.reopen(&options).expect("reopen");
            assert_eq!(second.len(), 2);
            let routes = std::process::Command::new("ip")
                .args(["route", "show", "dev", &name])
                .output()
                .expect("ip route show");
            assert!(
                String::from_utf8_lossy(&routes.stdout).contains(route),
                "the route did not survive the queue recreation: {}",
                String::from_utf8_lossy(&routes.stdout)
            );
            let addresses = std::process::Command::new("ip")
                .args(["-4", "addr", "show", "dev", &name])
                .output()
                .expect("ip addr show");
            assert!(
                String::from_utf8_lossy(&addresses.stdout).contains("10.0.0.2"),
                "the address did not survive the queue recreation"
            );
        }

        /// A restart opens the new queue set before the old one is stopped,
        /// and a failed open keeps the old set running (rollback).
        #[tokio::test]
        async fn restart_swaps_make_before_break_and_rolls_back_on_error() {
            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, Ordering};

            use svwin_core::relay::RelayError;

            use super::{SessionSet, TunError, swap_restart};

            let drained = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&drained);
            let mut old: tokio::task::JoinSet<Result<(), RelayError>> = tokio::task::JoinSet::new();
            old.spawn(async move {
                tokio::task::yield_now().await;
                flag.store(true, Ordering::SeqCst);
                Ok(())
            });
            let mut sessions = SessionSet {
                sessions: old,
                shutdowns: Vec::new(),
            };

            // Failure: the open returns an error and the old set keeps
            // running; nothing was stopped.
            let failed =
                swap_restart(&mut sessions, || Err(TunError::Device("boom".to_owned()))).await;
            assert!(failed.is_err());
            assert!(!sessions.is_empty(), "old session still running");
            assert!(!drained.load(Ordering::SeqCst));

            // Success: the new set is created first, then the old one drains.
            let opened = Arc::new(AtomicBool::new(false));
            let open_flag = Arc::clone(&opened);
            swap_restart(&mut sessions, || {
                open_flag.store(true, Ordering::SeqCst);
                let mut fresh = tokio::task::JoinSet::new();
                fresh.spawn(async { Ok::<(), RelayError>(()) });
                Ok(SessionSet {
                    sessions: fresh,
                    shutdowns: Vec::new(),
                })
            })
            .await
            .expect("restart");
            assert!(opened.load(Ordering::SeqCst), "the new set was opened");
            assert!(
                drained.load(Ordering::SeqCst),
                "the old set was stopped after the swap"
            );
        }

        /// Reopening while the old queues are still attached has no gap: the
        /// interface is continuously served and every later reopen still gets
        /// a full set (no queue is consumed by the overlap).
        ///
        /// Descriptor counts are not asserted here: this test binary runs
        /// many tests in parallel and the process-wide count is not stable.
        /// The raw open/close leak check lives in
        /// `svwin_transport::tun::tests::multi_queue_open_close_leaks_no_fds`.
        #[cfg(target_os = "linux")]
        #[tokio::test]
        #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
        async fn multi_plane_reopens_make_before_break() {
            let options = TunOptions {
                name: Some(format!("t251m{}", std::process::id() % 100_000)),
                queues: crate::tun::QueueCount::Fixed(2),
                ..TunOptions::default()
            };
            let (plane, first) = MultiPlane::create(&options, 2).expect("create");
            let name = plane.name.clone();
            // The old set is still alive: both sets are attached at once.
            let second = plane.reopen(&options).expect("reopen with the old set");
            assert_eq!(second.len(), 2);
            assert_eq!(first.len(), 2, "the old set is still owned");
            drop(first);
            let third = plane.reopen(&options).expect("reopen after the drop");
            assert_eq!(third.len(), 2);
            let link = std::process::Command::new("ip")
                .args(["link", "show", "dev", &name])
                .output()
                .expect("ip link show");
            assert!(
                link.status.success(),
                "the interface disappeared across the reopens"
            );
        }

        /// A failed reopen leaves the old queues attached and the interface
        /// intact; the caller keeps serving on them.
        #[cfg(target_os = "linux")]
        #[tokio::test]
        #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
        async fn multi_plane_failed_reopen_keeps_the_old_queues() {
            let options = TunOptions {
                name: Some(format!("t251f{}", std::process::id() % 100_000)),
                queues: crate::tun::QueueCount::Fixed(2),
                ..TunOptions::default()
            };
            let (mut plane, first) = MultiPlane::create(&options, 2).expect("create");
            let name = plane.name.clone();
            // A zero-queue reopen cannot attach: it fails before touching the
            // kernel.
            plane.queues = 0;
            assert!(plane.reopen(&options).is_err(), "zero queues must fail");
            plane.queues = 2;
            assert_eq!(first.len(), 2, "the old devices are still owned");
            let link = std::process::Command::new("ip")
                .args(["link", "show", "dev", &name])
                .output()
                .expect("ip link show");
            assert!(
                link.status.success(),
                "the interface disappeared after a failed reopen"
            );
        }

        /// The kernel spreads flows over TUN queues by their hash; every
        /// fragment of one datagram must reach the same queue, or no per-shard
        /// reassembly can ever complete it (T251).
        #[cfg(target_os = "linux")]
        #[tokio::test]
        #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
        async fn fragments_of_one_datagram_share_a_queue() {
            use std::collections::{HashMap, HashSet};
            use tokio::io::AsyncReadExt as _;

            /// IP identification of a fragment, `None` for whole packets.
            fn fragment_id(packet: &[u8]) -> Option<u32> {
                match packet.first()? >> 4 {
                    4 => {
                        let flags = u16::from_be_bytes([packet[6], packet[7]]);
                        (flags & 0x3fff != 0)
                            .then(|| u32::from(u16::from_be_bytes([packet[4], packet[5]])))
                    }
                    6 if packet.len() >= 48 && packet[6] == 44 => {
                        let flags = u16::from_be_bytes([packet[42], packet[43]]);
                        (flags & 0xfff9 != 0).then(|| {
                            u32::from_be_bytes([packet[44], packet[45], packet[46], packet[47]])
                        })
                    }
                    _ => None,
                }
            }

            async fn collect(
                rx: &mut tokio::sync::mpsc::UnboundedReceiver<(usize, Vec<u8>)>,
                count: usize,
            ) -> HashMap<u32, HashSet<usize>> {
                let mut queues: HashMap<u32, HashSet<usize>> = HashMap::new();
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
                let mut fragments = 0;
                while fragments < count {
                    let received = tokio::time::timeout_at(deadline, rx.recv()).await;
                    let Ok(Some((queue, packet))) = received else {
                        break;
                    };
                    let Some(id) = fragment_id(&packet) else {
                        continue;
                    };
                    queues.entry(id).or_default().insert(queue);
                    fragments += 1;
                }
                assert_eq!(fragments, count, "all fragments reached the TUN");
                queues
            }

            let options = TunOptions {
                name: Some(format!("t251q{}", std::process::id() % 100_000)),
                queues: crate::tun::QueueCount::Fixed(4),
                ..TunOptions::default()
            };
            let (plane, devices) = MultiPlane::create(&options, 4).expect("create");
            let name = plane.name.clone();
            let ip = |args: &[&str]| {
                let status = std::process::Command::new("ip")
                    .args(args)
                    .status()
                    .expect("ip");
                assert!(status.success(), "ip {}", args.join(" "));
            };
            ip(&["route", "add", "10.9.9.9/32", "dev", &name]);
            ip(&["-6", "addr", "add", "fd00::1/64", "dev", &name]);
            ip(&["-6", "route", "add", "fd00::9/128", "dev", &name]);

            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let mut readers = Vec::new();
            for (queue, mut device) in devices.into_iter().enumerate() {
                let tx = tx.clone();
                readers.push(tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    loop {
                        match device.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(len) => {
                                if tx.send((queue, buf[..len].to_vec())).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }));
            }
            drop(tx);

            // 3000 bytes over a 1500-byte MTU: three fragments per datagram.
            let socket4 = std::net::UdpSocket::bind("10.0.0.2:0").expect("bind v4");
            socket4
                .send_to(&[0x5Au8; 3000], "10.9.9.9:9999")
                .expect("send v4");
            let queues4 = collect(&mut rx, 3).await;
            let socket6 = std::net::UdpSocket::bind("[fd00::1]:0").expect("bind v6");
            socket6
                .send_to(&[0x33u8; 3000], "[fd00::9]:9999")
                .expect("send v6");
            let queues6 = collect(&mut rx, 3).await;

            for reader in readers {
                reader.abort();
            }
            for (id, queues) in queues4.into_iter().chain(queues6) {
                assert_eq!(
                    queues.len(),
                    1,
                    "fragments of datagram {id} split over queues {queues:?}"
                );
            }
        }
    }

    /// Isolation checks against the real kernel in a throwaway netns.
    ///
    /// Run with
    /// `unshare -Urn cargo test -p svwin-desktop --lib netns -- --ignored`.
    #[cfg(test)]
    mod netns_tests {
        use super::SystemProbe;
        use crate::tun::{
            IdProbe, NetPlan, RulePriorities, TunnelIds, route_plan, run_spec, select_ids_with,
        };

        fn ip(args: &[&str]) -> String {
            let output = std::process::Command::new("ip")
                .args(args)
                .output()
                .expect("run ip");
            assert!(
                output.status.success(),
                "ip {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            );
            String::from_utf8_lossy(&output.stdout).into_owned()
        }

        fn try_ip(args: &[&str]) {
            let _ = std::process::Command::new("ip").args(args).output();
        }

        fn apply(plan: &NetPlan) {
            for command in &plan.setup {
                run_spec(command).unwrap_or_else(|error| panic!("setup {command:?}: {error}"));
            }
        }

        fn restore(plan: &NetPlan) {
            for command in &plan.restore {
                if let Err(error) = run_spec(command) {
                    eprintln!("restore ignored {command:?}: {error}");
                }
            }
        }

        /// Two instances and a system VPN share one namespace: each keeps its
        /// own rules and routes, and a restore never touches the others.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
        fn mark_and_table_isolation() {
            let suffix = std::process::id() % 100_000;
            let a = format!("t260a{suffix}");
            let b = format!("t260b{suffix}");
            for name in [&a, &b] {
                ip(&["link", "add", name, "type", "dummy"]);
                ip(&["link", "set", name, "up"]);
            }
            // A system VPN owns the legacy pair: one rule and one route.
            ip(&[
                "rule", "add", "fwmark", "0x1", "lookup", "main", "priority", "100",
            ]);
            ip(&["route", "add", "10.99.77.0/24", "dev", &b, "table", "100"]);
            // A crashed previous instance left the first slot behind.
            ip(&[
                "rule", "add", "fwmark", "0x5300", "lookup", "main", "priority", "150",
            ]);
            ip(&["route", "add", "10.99.66.0/24", "dev", &b, "table", "1000"]);

            let probe = SystemProbe::capture().expect("probe");
            assert!(probe.mark_in_use(0x5300));
            assert!(probe.table_in_use(1000));
            let ids_a = select_ids_with(&probe, None, None).expect("ids a");
            assert_eq!(
                ids_a,
                TunnelIds {
                    mark: 0x5301,
                    table: 1001,
                    priorities: RulePriorities {
                        bypass: 5002,
                        tunnel: 5003
                    },
                }
            );
            let plan_a = route_plan(&a, ids_a.table, ids_a.mark, ids_a.priorities, false);
            apply(&plan_a);

            let ids_b = select_ids_with(&SystemProbe::capture().expect("probe b"), None, None)
                .expect("ids b");
            assert_eq!(
                ids_b,
                TunnelIds {
                    mark: 0x5302,
                    table: 1002,
                    priorities: RulePriorities {
                        bypass: 5004,
                        tunnel: 5005
                    },
                }
            );
            let plan_b = route_plan(&b, ids_b.table, ids_b.mark, ids_b.priorities, false);
            apply(&plan_b);

            // A route this instance did not add appears in its table, and the
            // main table gets one for the marked-socket smoke test.
            ip(&[
                "route",
                "add",
                "10.99.88.0/24",
                "dev",
                &b,
                "table",
                &ids_a.table.to_string(),
            ]);
            ip(&["route", "add", "192.0.2.0/24", "dev", &b]);

            // Unmarked traffic follows A's tunnel; a socket marked with A's
            // mark is sent back to main by A's policy rule.
            let tunnel = ip(&["route", "get", "192.0.2.55"]);
            assert!(tunnel.contains(&format!("dev {a}")), "{tunnel}");
            let mark = format!("{:#x}", ids_a.mark);
            let marked = ip(&["route", "get", "192.0.2.55", "mark", &mark]);
            assert!(marked.contains(&format!("dev {b}")), "{marked}");

            restore(&plan_a);
            let rules = ip(&["rule", "show"]);
            assert!(!rules.contains("fwmark 0x5301"), "{rules}");
            assert!(!rules.contains("lookup 1001"), "{rules}");
            assert!(rules.contains("fwmark 0x5302"), "{rules}");
            assert!(rules.contains("lookup 1002"), "{rules}");
            assert!(ip(&["route", "show", "table", "100"]).contains("10.99.77.0/24"));
            assert!(
                ip(&["route", "show", "table", "1001"]).contains("10.99.88.0/24"),
                "restore removed a route it did not add"
            );
            assert!(!ip(&["route", "show", "table", "1001"]).contains(&format!("dev {a}")));
            assert!(ip(&["route", "show", "table", "1002"]).contains(&format!("dev {b}")));

            restore(&plan_b);
            assert!(ip(&["route", "show", "table", "100"]).contains("10.99.77.0/24"));
            assert!(ip(&["route", "show", "table", "1001"]).contains("10.99.88.0/24"));

            try_ip(&[
                "rule", "del", "fwmark", "0x1", "lookup", "main", "priority", "100",
            ]);
            try_ip(&[
                "rule", "del", "fwmark", "0x5300", "lookup", "main", "priority", "150",
            ]);
            try_ip(&["route", "del", "10.99.77.0/24", "dev", &b, "table", "100"]);
            try_ip(&["route", "del", "10.99.66.0/24", "dev", &b, "table", "1000"]);
            try_ip(&["route", "del", "10.99.88.0/24", "dev", &b, "table", "1001"]);
            try_ip(&["route", "del", "192.0.2.0/24", "dev", &b]);
            for name in [&a, &b] {
                try_ip(&["link", "del", name]);
            }
        }

        /// Without another VPN the automatic range is used unchanged.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
        fn route_priority_defaults_without_another_vpn() {
            let suffix = std::process::id() % 100_000;
            let ours = format!("t277a{suffix}");
            let phys = format!("t277p{suffix}");
            for name in [&ours, &phys] {
                ip(&["link", "add", name, "type", "dummy"]);
                ip(&["link", "set", name, "up"]);
            }
            ip(&["route", "add", "192.0.2.0/24", "dev", &phys]);

            let ids =
                select_ids_with(&SystemProbe::capture().expect("probe"), None, None).expect("ids");
            assert_eq!(
                ids.priorities,
                RulePriorities {
                    bypass: 5000,
                    tunnel: 5001
                }
            );
            let plan = route_plan(&ours, ids.table, ids.mark, ids.priorities, false);
            apply(&plan);

            let unmarked = ip(&["route", "get", "198.51.100.7"]);
            assert!(unmarked.contains(&format!("dev {ours}")), "{unmarked}");
            let marked = ip(&[
                "route",
                "get",
                "192.0.2.55",
                "mark",
                &format!("{:#x}", ids.mark),
            ]);
            assert!(marked.contains(&format!("dev {phys}")), "{marked}");

            restore(&plan);
            let rules = ip(&["rule", "show"]);
            assert!(
                !rules.contains(&format!("fwmark {:#x}", ids.mark)),
                "{rules}"
            );
            assert!(!rules.contains(&format!("lookup {}", ids.table)), "{rules}");
            try_ip(&["route", "del", "192.0.2.0/24", "dev", &phys]);
            for name in [&ours, &phys] {
                try_ip(&["link", "del", name]);
            }
        }

        /// Another VPN on priorities 100/200 no longer owns unmarked traffic:
        /// SvWin places its rules between the foreign mark rule and the
        /// foreign catch-all, keeps the foreign mark working, and restores
        /// only its own rules.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN; run inside `unshare -Urn`"]
        fn route_priority_wins_next_to_another_vpn() {
            let suffix = std::process::id() % 100_000;
            let ours = format!("t277o{suffix}");
            let foreign = format!("t277f{suffix}");
            for name in [&ours, &foreign] {
                ip(&["link", "add", name, "type", "dummy"]);
                ip(&["link", "set", name, "up"]);
            }
            // Production replica from the T268 audit: mark rule first, then
            // the foreign default for every unmarked packet.
            ip(&[
                "rule", "add", "fwmark", "0x1", "lookup", "main", "priority", "100",
            ]);
            ip(&["rule", "add", "lookup", "100", "priority", "200"]);
            ip(&["route", "add", "default", "dev", &foreign, "table", "100"]);
            ip(&["route", "add", "192.0.2.0/24", "dev", &foreign]);

            let ids =
                select_ids_with(&SystemProbe::capture().expect("probe"), None, None).expect("ids");
            // The 5000 range loses to the foreign default at 200, so the plan
            // is clamped into (100, 200).
            assert_eq!(
                ids.priorities,
                RulePriorities {
                    bypass: 198,
                    tunnel: 199
                }
            );
            let plan = route_plan(&ours, ids.table, ids.mark, ids.priorities, false);
            apply(&plan);

            let rules = ip(&["rule", "show"]);
            let ours_at = rules.find("199:").expect("our tunnel rule");
            let foreign_at = rules.find("200:").expect("foreign rule");
            assert!(ours_at < foreign_at, "{rules}");

            let unmarked = ip(&["route", "get", "198.51.100.7"]);
            assert!(unmarked.contains(&format!("dev {ours}")), "{unmarked}");
            let foreign_marked = ip(&["route", "get", "192.0.2.55", "mark", "0x1"]);
            assert!(
                foreign_marked.contains(&format!("dev {foreign}")),
                "{foreign_marked}"
            );
            let our_marked = ip(&[
                "route",
                "get",
                "192.0.2.55",
                "mark",
                &format!("{:#x}", ids.mark),
            ]);
            assert!(!our_marked.contains(&format!("dev {ours}")), "{our_marked}");

            restore(&plan);
            let rules = ip(&["rule", "show"]);
            assert!(rules.contains("fwmark 0x1"), "{rules}");
            assert!(rules.contains("lookup 100"), "{rules}");
            assert!(
                !rules.contains(&format!("fwmark {:#x}", ids.mark)),
                "{rules}"
            );
            assert!(!rules.contains(&format!("lookup {}", ids.table)), "{rules}");

            try_ip(&[
                "rule", "del", "fwmark", "0x1", "lookup", "main", "priority", "100",
            ]);
            try_ip(&["rule", "del", "lookup", "100", "priority", "200"]);
            try_ip(&["route", "del", "default", "dev", &foreign, "table", "100"]);
            try_ip(&["route", "del", "192.0.2.0/24", "dev", &foreign]);
            for name in [&ours, &foreign] {
                try_ip(&["link", "del", name]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_routes_everything_into_the_tunnel() {
        let plan = route_plan("tun9", 100, 1, RulePriorities::default(), true);
        let setup: Vec<String> = plan
            .setup
            .iter()
            .map(|command| format!("{} {}", command.program, command.args.join(" ")))
            .collect();
        assert_eq!(
            setup,
            vec![
                "ip route add default dev tun9 table 100",
                "ip rule add fwmark 1 lookup main priority 5000",
                "ip rule add lookup 100 priority 5001",
                "ip -6 route add default dev tun9 table 100",
                "ip -6 rule add fwmark 1 lookup main priority 5000",
                "ip -6 rule add lookup 100 priority 5001",
            ]
        );
        let restore: Vec<String> = plan
            .restore
            .iter()
            .map(|command| format!("{} {}", command.program, command.args.join(" ")))
            .collect();
        assert_eq!(
            restore,
            vec![
                "ip -6 rule del lookup 100 priority 5001",
                "ip -6 rule del fwmark 1 lookup main priority 5000",
                "ip -6 route del default dev tun9 table 100",
                "ip rule del lookup 100 priority 5001",
                "ip rule del fwmark 1 lookup main priority 5000",
                "ip route del default dev tun9 table 100",
            ]
        );
    }

    #[test]
    fn plan_uses_the_selected_priorities() {
        let priorities = RulePriorities {
            bypass: 198,
            tunnel: 199,
        };
        let plan = route_plan("tun9", 1000, 0x5300, priorities, true);
        for expected in ["198", "199"] {
            assert!(
                plan.setup
                    .iter()
                    .any(|command| command.args.contains(&expected.to_owned())),
                "setup misses priority {expected}"
            );
            assert!(
                plan.restore
                    .iter()
                    .any(|command| command.args.contains(&expected.to_owned())),
                "restore misses priority {expected}"
            );
        }
    }

    #[test]
    fn restore_never_flushes_a_table() {
        for ipv6 in [true, false] {
            let plan = route_plan("tun9", 1000, 0x5300, RulePriorities::default(), ipv6);
            assert!(
                !plan
                    .restore
                    .iter()
                    .flat_map(|command| command.args.iter())
                    .any(|arg| arg == "flush"),
                "restore must delete exactly its own route, not flush table"
            );
        }
    }

    #[test]
    fn ipv6_off_blackholes_instead_of_routing() {
        let plan = route_plan("tun0", 100, 1, RulePriorities::default(), false);
        assert!(plan.setup.iter().any(|command| command.args
            == ["-6", "route", "add", "blackhole", "default", "table", "100"]));
        assert!(
            !plan
                .setup
                .iter()
                .filter(|command| command.args.first().map(String::as_str) == Some("-6"))
                .any(|command| command.args.contains(&"dev".to_owned()))
        );
    }

    #[test]
    fn custom_table_and_mark_are_used() {
        let plan = route_plan("svwin0", 4242, 7, RulePriorities::default(), true);
        let setup = plan
            .setup
            .iter()
            .flat_map(|command| command.args.iter())
            .cloned()
            .collect::<Vec<_>>();
        assert!(setup.contains(&"4242".to_owned()));
        assert!(setup.contains(&"7".to_owned()));
        assert!(setup.contains(&"svwin0".to_owned()));
    }

    /// Occupancy fake: the sets are the marks, tables and priorities already
    /// taken, `space` is what other VPNs' rules bound.
    #[derive(Default)]
    struct FakeProbe {
        marks: std::collections::BTreeSet<u32>,
        tables: std::collections::BTreeSet<u32>,
        priorities: std::collections::BTreeSet<u32>,
        space: RuleSpace,
    }

    impl IdProbe for FakeProbe {
        fn mark_in_use(&self, mark: u32) -> bool {
            self.marks.contains(&mark)
        }

        fn table_in_use(&self, table: u32) -> bool {
            self.tables.contains(&table)
        }

        fn priority_in_use(&self, priority: u32) -> bool {
            self.priorities.contains(&priority)
        }

        fn rule_space(&self) -> RuleSpace {
            self.space
        }
    }

    fn probe(marks: &[u32], tables: &[u32]) -> FakeProbe {
        FakeProbe {
            marks: marks.iter().copied().collect(),
            tables: tables.iter().copied().collect(),
            ..FakeProbe::default()
        }
    }

    fn probe_with(priorities: &[u32], space: RuleSpace) -> FakeProbe {
        FakeProbe {
            priorities: priorities.iter().copied().collect(),
            space,
            ..FakeProbe::default()
        }
    }

    #[test]
    fn priorities_come_from_the_automatic_range() {
        let ids = select_ids_with(&FakeProbe::default(), None, None).expect("free");
        assert_eq!(
            ids.priorities,
            RulePriorities {
                bypass: TUNNEL_RULE_BASE,
                tunnel: TUNNEL_RULE_BASE + 1
            }
        );
        // The slot of the mark/table pair orders the priority pair too.
        let ids = select_ids_with(&probe(&[TUNNEL_MARK_BASE], &[]), None, None).expect("free");
        assert_eq!(
            ids.priorities,
            RulePriorities {
                bypass: TUNNEL_RULE_BASE + 2,
                tunnel: TUNNEL_RULE_BASE + 3
            }
        );
    }

    #[test]
    fn priorities_fit_between_another_vpns_rules() {
        // Production replica: fwmark rule at 100, catch-all at 200. The
        // automatic range cannot win there, so the tunnel rule goes right
        // before the foreign catch-all and the bypass rule right before it.
        let probe = probe_with(
            &[],
            RuleSpace {
                last_foreign_marked: Some(100),
                first_foreign_catch_all: Some(200),
            },
        );
        let ids = select_ids_with(&probe, None, None).expect("free");
        assert_eq!(
            ids.priorities,
            RulePriorities {
                bypass: 198,
                tunnel: 199
            }
        );
        assert!(ids.priorities.bypass > 100);
        assert!(ids.priorities.tunnel < 200);
    }

    #[test]
    fn a_second_instance_gets_its_own_priority_pair() {
        let first = select_ids_with(&FakeProbe::default(), None, None).expect("first");
        let second = select_ids_with(
            &probe_with(
                &[first.priorities.bypass, first.priorities.tunnel],
                RuleSpace::default(),
            ),
            None,
            None,
        )
        .expect("second");
        assert_ne!(second.priorities, first.priorities);
        assert_eq!(
            second.priorities,
            RulePriorities {
                bypass: TUNNEL_RULE_BASE + 2,
                tunnel: TUNNEL_RULE_BASE + 3
            }
        );
    }

    #[test]
    fn occupied_priorities_are_skipped() {
        let probe = probe_with(&[TUNNEL_RULE_BASE], RuleSpace::default());
        let ids = select_ids_with(&probe, None, None).expect("free");
        assert_eq!(
            ids.priorities,
            RulePriorities {
                bypass: TUNNEL_RULE_BASE + 2,
                tunnel: TUNNEL_RULE_BASE + 3
            }
        );
    }

    #[test]
    fn selection_takes_the_first_free_slot() {
        let ids = select_ids_with(&FakeProbe::default(), None, None).expect("free");
        assert_eq!(
            ids,
            TunnelIds {
                mark: TUNNEL_MARK_BASE,
                table: TUNNEL_TABLE_BASE,
                priorities: RulePriorities::default(),
            }
        );
    }

    #[test]
    fn selection_skips_occupied_marks_and_tables() {
        // A system VPN on the legacy pair is outside the range and ignored;
        // an occupied mark moves to the next slot.
        let ids = select_ids_with(&probe(&[TUNNEL_MARK_BASE], &[]), None, None).expect("free");
        assert_eq!(ids.mark, TUNNEL_MARK_BASE + 1);
        assert_eq!(ids.table, TUNNEL_TABLE_BASE + 1);
        // An occupied table alone also moves the pair: routes without a rule
        // are exactly the stale state the old flush left behind.
        let ids = select_ids_with(&probe(&[], &[TUNNEL_TABLE_BASE]), None, None).expect("free");
        assert_eq!(ids.mark, TUNNEL_MARK_BASE + 1);
        assert_eq!(ids.table, TUNNEL_TABLE_BASE + 1);
        // Two instances: the second one sees the first one's rule and table.
        let second = select_ids_with(
            &probe(&[TUNNEL_MARK_BASE], &[TUNNEL_TABLE_BASE]),
            None,
            None,
        )
        .expect("free");
        assert_ne!(second.mark, TUNNEL_MARK_BASE);
        assert_ne!(second.table, TUNNEL_TABLE_BASE);
    }

    #[test]
    fn overrides_are_honoured_and_validated() {
        let ids = select_ids_with(&FakeProbe::default(), Some(0x5342), Some(4242)).expect("free");
        assert_eq!(ids.mark, 0x5342);
        assert_eq!(ids.table, 4242);
        // An explicit mark keeps its paired table when that one is free.
        let ids = select_ids_with(&FakeProbe::default(), Some(0x5303), None).expect("free");
        assert_eq!(ids.table, 1003);
        // ... and falls back to the next free table otherwise.
        let ids = select_ids_with(&probe(&[], &[1003]), Some(0x5303), None).expect("free");
        assert_eq!(ids.table, 1004);
        assert_eq!(
            select_ids_with(&probe(&[0x5342], &[]), Some(0x5342), Some(4242)),
            Err(IdError::MarkInUse(0x5342))
        );
        assert_eq!(
            select_ids_with(&probe(&[], &[4242]), Some(0x5342), Some(4242)),
            Err(IdError::TableInUse(4242))
        );
        assert_eq!(
            select_ids_with(&FakeProbe::default(), Some(0), None),
            Err(IdError::ZeroMark)
        );
        assert_eq!(
            select_ids_with(&FakeProbe::default(), None, Some(0)),
            Err(IdError::ZeroTable)
        );
    }

    #[test]
    fn exhausted_range_is_an_error() {
        let marks = (TUNNEL_MARK_BASE..TUNNEL_MARK_BASE + TUNNEL_SLOTS).collect::<Vec<_>>();
        let tables = (TUNNEL_TABLE_BASE..TUNNEL_TABLE_BASE + TUNNEL_SLOTS).collect::<Vec<_>>();
        assert_eq!(
            select_ids_with(&probe(&marks, &[]), None, None),
            Err(IdError::Exhausted)
        );
        assert_eq!(
            select_ids_with(&probe(&[], &tables), None, None),
            Err(IdError::Exhausted)
        );
        assert_eq!(
            select_ids_with(&probe(&marks, &[]), Some(TUNNEL_MARK_BASE), None),
            Err(IdError::MarkInUse(TUNNEL_MARK_BASE))
        );
    }

    /// A TUN MTU below the IPv6 minimum cannot carry an IPv6 address (the
    /// kernel refuses the `ip -6 addr add`), so the run keeps IPv6 off
    /// instead of aborting: IPv4 of the same tunnel keeps working.
    #[test]
    fn ipv6_falls_back_below_the_ipv6_minimum_mtu() {
        assert_eq!(IPV6_MIN_MTU, 1280);
        assert!(effective_ipv6(true, 1280));
        assert!(effective_ipv6(true, 1500));
        assert!(effective_ipv6(true, 9000));
        assert!(!effective_ipv6(true, 1279));
        assert!(!effective_ipv6(true, 576));
        assert!(!effective_ipv6(false, 1500));
    }

    #[test]
    fn queue_count_parses_auto_off_and_numbers() {
        assert_eq!(QueueCount::parse("auto"), Some(QueueCount::Auto));
        assert_eq!(QueueCount::parse(" AUTO "), Some(QueueCount::Auto));
        assert_eq!(QueueCount::parse("off"), Some(QueueCount::Fixed(1)));
        assert_eq!(QueueCount::parse("1"), Some(QueueCount::Fixed(1)));
        assert_eq!(QueueCount::parse("4"), Some(QueueCount::Fixed(4)));
        assert_eq!(QueueCount::parse("0"), Some(QueueCount::Fixed(1)));
        assert_eq!(
            QueueCount::parse("999"),
            Some(QueueCount::Fixed(QueueCount::MAX))
        );
        assert_eq!(QueueCount::parse("many"), None);
        assert_eq!("auto".parse::<QueueCount>(), Ok(QueueCount::Auto));
        assert!("many".parse::<QueueCount>().is_err());
    }

    #[test]
    fn queue_count_resolves_the_documented_default() {
        // auto = min(4, max(1, cores/2))
        assert_eq!(QueueCount::Auto.resolve(1), 1);
        assert_eq!(QueueCount::Auto.resolve(2), 1);
        assert_eq!(QueueCount::Auto.resolve(4), 2);
        assert_eq!(QueueCount::Auto.resolve(6), 3);
        assert_eq!(QueueCount::Auto.resolve(8), 4);
        assert_eq!(QueueCount::Auto.resolve(12), 4);
        assert_eq!(QueueCount::Auto.resolve(128), 4);
        // An explicit count wins, one queue is the historical path.
        assert_eq!(QueueCount::Fixed(1).resolve(12), 1);
        assert_eq!(QueueCount::Fixed(3).resolve(12), 3);
        assert_eq!(QueueCount::Fixed(0).resolve(12), 1);
    }

    #[test]
    fn queue_count_displays_round_trips() {
        for value in [QueueCount::Auto, QueueCount::Fixed(1), QueueCount::Fixed(7)] {
            assert_eq!(QueueCount::parse(&value.to_string()), Some(value));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn control_status_prefers_the_monitor_snapshot() {
        use crate::supervisor::{Health, MonitorSnapshot, ServerStatus};

        let server = |tag: &str, health: Health, active: bool| ServerStatus {
            tag: tag.to_owned(),
            health,
            failures: 0,
            latency_ms: None,
            last_error: None,
            active,
        };
        let (_tx, rx) = tokio::sync::watch::channel(MonitorSnapshot {
            active: "b".to_owned(),
            servers: vec![
                server("a", Health::Healthy, false),
                server("b", Health::Unhealthy, true),
            ],
        });
        assert_eq!(
            super::linux::server_health(Some(&rx), Some("fallback")),
            (Some("b".to_owned()), Some("unhealthy".to_owned()))
        );
        assert_eq!(
            super::linux::server_health(None, Some("fallback")),
            (Some("fallback".to_owned()), Some("unknown".to_owned()))
        );
        assert_eq!(super::linux::server_health(None, None), (None, None));
    }
}
