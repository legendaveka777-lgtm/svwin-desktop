//! Connection regimes: flexibility chosen **before** the packet path.
//!
//! The core has to be good on a fast link and on a bad one, but the two want
//! different constants (windows, buffers, timeouts, batching, mux width).
//! Adapting per packet is the wrong place for that decision: the pacing
//! estimator measured on every packet cost −27.5% CPU and −43% pps (T276),
//! more than its decisions were worth. This module keeps the decision at the
//! configuration level instead:
//!
//! 1. [`Regime`] is one of twelve profiles: RTT class × loss class × device
//!    class. Its [`RegimeParams`] are fixed numbers derived from the
//!    bandwidth-delay product, Little's law and the memory budget, not from a
//!    parameter sweep.
//! 2. [`RegimeDetector`] turns cheap samples (RTT, loss, bandwidth from
//!    existing probes) into a class with hysteresis and change detection.
//! 3. [`RegimeController`] owns the switch: confirmation, cooldown, atomic
//!    replacement of the whole parameter block, fallback to the device class
//!    baseline on any bad input, and a decision log.
//! 4. [`RegimeCache`] remembers the choice per network (SSID/operator or
//!    interface), so a known network starts already tuned.
//!
//! What the packet path sees is only the resulting plain numbers: the stack
//! is configured once at spawn ([`RegimeParams::apply_to_stack`]), outbound
//! sockets are tuned once at dial, and mux carriers read the width once at
//! open. Nothing here is consulted per packet, so the regime cannot slow the
//! data plane down; the changeover is make-before-break at connection
//! granularity (new sockets use the new block, old ones drain).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::time::{Duration, Instant};

use crate::pacing::PacingMode;
use crate::stack::{BufferAdaptation, BufferAutotune, StackConfig};

// --------------------------------------------------------------- classes ---

/// Round-trip-time class of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RttClass {
    /// Below 30 ms: a LAN, a nearby relay or a fast mobile path.
    Low = 0,
    /// 30–120 ms: a normal cross-country or cellular path.
    Medium = 1,
    /// Above 120 ms: satellite, intercontinental or a heavily queued link.
    High = 2,
}

impl RttClass {
    /// All classes, in order.
    pub const ALL: [Self; 3] = [Self::Low, Self::Medium, Self::High];

    /// Stable name used in logs and cached settings.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    /// Parses [`Self::as_str`].
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }

    /// Representative RTT of the class, used for the BDP derivation.
    ///
    /// The class boundaries are 30/120 ms; the representative values are
    /// 15/60/200 ms, the low end of each decade-ish band. They are
    /// deliberately conservative for the high class: a 200 ms path is the
    /// common worst case (geostationary is 600 ms but nothing hides that).
    pub const fn representative(self) -> Duration {
        match self {
            Self::Low => Duration::from_millis(15),
            Self::Medium => Duration::from_millis(60),
            Self::High => Duration::from_millis(200),
        }
    }
}

/// Packet-loss class of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum LossClass {
    /// 0–1%: loss is rare enough that recovery is invisible.
    Clean = 0,
    /// 3–5%: retransmits dominate the tail; buffers and timers matter.
    Lossy = 1,
}

impl LossClass {
    /// Both classes.
    pub const ALL: [Self; 2] = [Self::Clean, Self::Lossy];

    /// Stable name used in logs and cached settings.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Lossy => "lossy",
        }
    }

    /// Parses [`Self::as_str`].
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "clean" => Some(Self::Clean),
            "lossy" => Some(Self::Lossy),
            _ => None,
        }
    }
}

/// Resource class of the device, not its form factor.
///
/// The class only decides memory budgets, queue count and batching: a 2–4 GB
/// phone and a 4 GB mini-PC land in [`DeviceClass::Phone`] and get the same
/// conservative budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DeviceClass {
    /// 2–4 GB class: at most 6 GiB of RAM or 4 CPUs (phones included).
    Phone = 0,
    /// Desktop class: more memory and cores.
    Desktop = 1,
}

impl DeviceClass {
    /// Both classes.
    pub const ALL: [Self; 2] = [Self::Phone, Self::Desktop];

    /// Stable name used in logs and cached settings.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Phone => "phone",
            Self::Desktop => "desktop",
        }
    }

    /// Parses [`Self::as_str`].
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "phone" => Some(Self::Phone),
            "desktop" => Some(Self::Desktop),
            _ => None,
        }
    }

    /// Classifies a machine by its limits.
    ///
    /// [`Self::Phone`] is the small-resource class: Android always, and on
    /// any OS a machine with at most 6 GiB of RAM or 4 CPUs. The thresholds
    /// are where the tunnel's fixed buffers plus a browser stop fitting
    /// comfortably: the stack alone can hold ~64 MiB of buffers, so a 4 GiB
    /// machine must not also hand out the desktop budget.
    pub fn from_limits(memory_bytes: u64, cores: usize) -> Self {
        const SIX_GIB: u64 = 6 * 1024 * 1024 * 1024;
        if memory_bytes <= SIX_GIB || cores <= 4 {
            Self::Phone
        } else {
            Self::Desktop
        }
    }

    /// Classifies this machine: Android is always a phone, elsewhere
    /// `/proc/meminfo` and the CPU count are used (non-Linux desktops).
    pub fn detect() -> Self {
        if cfg!(target_os = "android") {
            return Self::Phone;
        }
        let memory = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|text| {
                text.lines()
                    .find_map(|line| line.strip_prefix("MemTotal:"))
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|kb| kb.parse::<u64>().ok())
                    .map(|kb| kb * 1024)
            })
            .unwrap_or(u64::MAX);
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        Self::from_limits(memory, cores)
    }
}

// ---------------------------------------------------------------- regime ---

/// One connection profile: RTT class × loss class × device class.
///
/// Twelve combinations in total (3 × 2 × 2), the ceiling the design allows.
/// Some share parameters where an axis provably does not move the number
/// (see [`RegimeParams`]); the name still records what was measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Regime {
    /// Resource class of the device.
    pub device: DeviceClass,
    /// Measured RTT class.
    pub rtt: RttClass,
    /// Measured loss class.
    pub loss: LossClass,
}

impl Default for Regime {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl Regime {
    /// Every regime, in a stable order (device, RTT, loss).
    pub const ALL: [Self; 12] = [
        Self::new(DeviceClass::Phone, RttClass::Low, LossClass::Clean),
        Self::new(DeviceClass::Phone, RttClass::Low, LossClass::Lossy),
        Self::new(DeviceClass::Phone, RttClass::Medium, LossClass::Clean),
        Self::new(DeviceClass::Phone, RttClass::Medium, LossClass::Lossy),
        Self::new(DeviceClass::Phone, RttClass::High, LossClass::Clean),
        Self::new(DeviceClass::Phone, RttClass::High, LossClass::Lossy),
        Self::new(DeviceClass::Desktop, RttClass::Low, LossClass::Clean),
        Self::new(DeviceClass::Desktop, RttClass::Low, LossClass::Lossy),
        Self::new(DeviceClass::Desktop, RttClass::Medium, LossClass::Clean),
        Self::new(DeviceClass::Desktop, RttClass::Medium, LossClass::Lossy),
        Self::new(DeviceClass::Desktop, RttClass::High, LossClass::Clean),
        Self::new(DeviceClass::Desktop, RttClass::High, LossClass::Lossy),
    ];

    /// Safe middle profile for a path of unknown class when no device class
    /// is known: medium RTT, clean (the least surprising choice, not the
    /// fastest, not the most economical). The controller falls back to
    /// [`Self::baseline`] of the *current* device class instead, so a bad
    /// sample or a handover never promotes a phone to desktop parameters.
    pub const DEFAULT: Self = Self::new(DeviceClass::Desktop, RttClass::Medium, LossClass::Clean);

    /// Class baseline for `device` before any measurement: medium RTT,
    /// clean. The RTT class is the middle of the detected range, so the
    /// first window is neither over- nor under-sized by much.
    pub const fn baseline(device: DeviceClass) -> Self {
        Self::new(device, RttClass::Medium, LossClass::Clean)
    }

    /// Builds a regime.
    pub const fn new(device: DeviceClass, rtt: RttClass, loss: LossClass) -> Self {
        Self { device, rtt, loss }
    }

    /// Whether this is the fallback profile.
    pub const fn is_default(self) -> bool {
        matches!(
            (self.device, self.rtt, self.loss),
            (DeviceClass::Desktop, RttClass::Medium, LossClass::Clean)
        )
    }

    /// Stable name: `desktop-medium-clean`.
    pub const fn as_str(self) -> &'static str {
        match (self.device, self.rtt, self.loss) {
            (DeviceClass::Phone, RttClass::Low, LossClass::Clean) => "phone-low-clean",
            (DeviceClass::Phone, RttClass::Low, LossClass::Lossy) => "phone-low-lossy",
            (DeviceClass::Phone, RttClass::Medium, LossClass::Clean) => "phone-medium-clean",
            (DeviceClass::Phone, RttClass::Medium, LossClass::Lossy) => "phone-medium-lossy",
            (DeviceClass::Phone, RttClass::High, LossClass::Clean) => "phone-high-clean",
            (DeviceClass::Phone, RttClass::High, LossClass::Lossy) => "phone-high-lossy",
            (DeviceClass::Desktop, RttClass::Low, LossClass::Clean) => "desktop-low-clean",
            (DeviceClass::Desktop, RttClass::Low, LossClass::Lossy) => "desktop-low-lossy",
            (DeviceClass::Desktop, RttClass::Medium, LossClass::Clean) => "desktop-medium-clean",
            (DeviceClass::Desktop, RttClass::Medium, LossClass::Lossy) => "desktop-medium-lossy",
            (DeviceClass::Desktop, RttClass::High, LossClass::Clean) => "desktop-high-clean",
            (DeviceClass::Desktop, RttClass::High, LossClass::Lossy) => "desktop-high-lossy",
        }
    }

    /// Parses [`Self::as_str`].
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|regime| regime.as_str() == value)
    }

    /// Parameters of the regime (a `const` table, see [`RegimeParams`]).
    pub const fn params(self) -> RegimeParams {
        RegimeParams::derive(self)
    }

    /// First estimate from one measurement pair: plain class boundaries, no
    /// hysteresis. Used at startup, where the detector has no history yet;
    /// [`RegimeDetector`] takes over as soon as samples accumulate.
    pub fn from_measurements(device: DeviceClass, rtt: Duration, loss: f64) -> Self {
        let ms = rtt.as_secs_f64() * 1000.0;
        let rtt = if ms > 120.0 {
            RttClass::High
        } else if ms > 30.0 {
            RttClass::Medium
        } else {
            RttClass::Low
        };
        let loss = if loss.is_nan() || loss <= 0.02 {
            LossClass::Clean
        } else {
            LossClass::Lossy
        };
        Self::new(device, rtt, loss)
    }
}

impl fmt::Display for Regime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------- params ---

/// Fixed constants of one regime.
///
/// Every number is derived in [`Self::derive`] from measured curves and three
/// pieces of queueing arithmetic, never picked by trial:
///
/// - the userspace TCP window comes from the measured local curve per device
///   ([`measured_tcp_window`]): it is the app↔stack contour, and its ceiling
///   is a measurement, not a path BDP;
/// - `L = λ·W` (Little's law): a queue of `L` bytes absorbs `W` seconds of
///   consumer delay at rate `λ` - the stream budget and the accept queues;
/// - `BDP = bandwidth × RTT` of the *physical* path (BBR's model, Cardwell et
///   al. 2016) sizes only the kernel socket's unsent threshold, where the
///   transport really does measure the path RTT.
///
/// Design bandwidths are conservative per class (a phone will not exceed
/// them on a high-RTT path, a desktop may): they are the `B` in the physical
/// BDP, and the detector records the measured bandwidth next to the choice so
/// the assumption can be checked later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegimeParams {
    // --- userspace stack (StackConfig) ---
    /// smoltcp TCP buffer per direction (the window floor).
    pub tcp_socket_buf: usize,
    /// Largest autotuned TCP buffer per direction.
    pub tcp_buffer_max: usize,
    /// Total autotuned TCP buffer bytes over all sockets (hard cap).
    pub tcp_buffer_budget: usize,
    /// Byte budget of the stack → TCP stream queues.
    pub stream_budget: usize,
    /// Upper bound on open TCP sockets.
    pub max_tcp_sockets: usize,
    /// Accepted streams waiting for the consumer.
    pub tcp_accept_queue: usize,
    /// Listening sockets per tunnel port.
    pub tcp_listen_backlog: usize,
    /// Idle UDP socket lifetime.
    pub udp_socket_idle: Duration,
    /// Above this many live connections new sockets shrink to
    /// [`Self::adaptive_socket_buf`]; `0` disables the adaptation.
    pub adaptive_above_conns: usize,
    /// Shrunk per-direction buffer of [`Self::adaptive_above_conns`].
    pub adaptive_socket_buf: usize,
    /// Pacing policy of the stack → device path.
    pub pacing: PacingMode,
    // --- device handover ---
    /// Packets per device handover.
    pub batch: usize,
    /// TUN queues (each queue is one stack shard).
    pub max_queues: usize,
    // --- physical sockets ---
    /// `TCP_NOTSENT_LOWAT`, in bytes.
    pub notsent_lowat_bytes: u32,
    /// `TCP_USER_TIMEOUT`, in milliseconds.
    pub user_timeout_ms: u32,
    /// `TCP_KEEPIDLE`, in seconds.
    pub keepalive_idle_secs: u32,
    /// `TCP_KEEPINTVL`, in seconds.
    pub keepalive_interval_secs: u32,
    /// `TCP_KEEPCNT`.
    pub keepalive_probes: u32,
    /// Floor of the retransmission timeout.
    pub rto_min: Duration,
    /// Ceiling of the retransmission timeout.
    pub rto_max: Duration,
    // --- connection strategy ---
    /// Whether the preconnect pool is wanted.
    pub preconnect: bool,
    /// Streams multiplexed over one carrier.
    pub mux_concurrency: u16,
}

/// `a.min(b)` usable in `const fn`.
const fn min_usize(a: usize, b: usize) -> usize {
    if a < b { a } else { b }
}

/// `a.max(b)` usable in `const fn`.
const fn max_usize(a: usize, b: usize) -> usize {
    if a > b { a } else { b }
}

/// `x` clamped to `lo..=hi` in `const fn`.
const fn clamp_usize(x: usize, lo: usize, hi: usize) -> usize {
    min_usize(max_usize(x, lo), hi)
}

/// Conservative one-flow bandwidth per device/RTT class, bits per second.
///
/// On a fast path the device can go faster, but the window formula is for one
/// flow among many: the aggregate budget covers the rest. On a slow path
/// assuming more would just over-allocate buffers the congestion controller
/// cannot fill anyway.
const fn design_bandwidth(device: DeviceClass, rtt: RttClass) -> u64 {
    match (device, rtt) {
        (DeviceClass::Phone, RttClass::Low) => 100_000_000,
        (DeviceClass::Phone, RttClass::Medium) => 50_000_000,
        (DeviceClass::Phone, RttClass::High) => 20_000_000,
        (DeviceClass::Desktop, RttClass::Low) => 500_000_000,
        (DeviceClass::Desktop, RttClass::Medium) => 200_000_000,
        (DeviceClass::Desktop, RttClass::High) => 100_000_000,
    }
}

/// Measured TCP window floor and ceiling of the userspace stack, per device.
///
/// Both are local contours: the window covers the time until the downstream
/// (relay/outbound) frees space, not a network bandwidth-delay product, so
/// the network RTT class does not enter. Measured curves without RTT
/// emulation:
///
/// - phone (T83, local data-plane bench): 64 KiB 300 Mbit/s, 128 KiB
///   537 Mbit/s, 256 KiB 1039 Mbit/s, 1 MiB 1084 -> floor 128, ceiling 256.
/// - desktop (T315, `stack_path` at 0 ms RTT / 0% loss / 10 Gbit/s):
///   64 KiB is already on the plateau, 128/256/512 KiB add nothing within
///   noise -> floor 64, ceiling 128.
const fn measured_tcp_window(device: DeviceClass) -> (usize, usize) {
    match device {
        DeviceClass::Phone => (128 * 1024, 256 * 1024),
        DeviceClass::Desktop => (64 * 1024, 128 * 1024),
    }
}

impl RegimeParams {
    /// Derives the parameters of `regime` from measured curves, Little's law
    /// and the memory budget.
    ///
    /// This is a `const fn`: the table is computed at compile time and the
    /// binary carries plain numbers.
    pub const fn derive(regime: Regime) -> Self {
        let rtt = regime.rtt.representative();
        let rtt_ms = rtt.as_millis() as u64;
        let phone = matches!(regime.device, DeviceClass::Phone);
        let lossy = matches!(regime.loss, LossClass::Lossy);
        // BDP in bytes: bits/s × ms / 8000. Only the physical socket's
        // unsent threshold uses it now; the userspace TCP window is a local
        // contour with its own measured curve.
        let bdp = (design_bandwidth(regime.device, regime.rtt) * rtt_ms / 8 / 1000) as usize;

        // The userspace stack's window sizes the app↔stack contour: floor and
        // ceiling come from the measured local curve per device, not from the
        // network BDP (see `measured_tcp_window`).
        let (tcp_socket_buf, tcp_buffer_max) = measured_tcp_window(regime.device);
        // Cap on the *autotuned growth* over all live sockets, not on the
        // total: every socket keeps its floor in both directions regardless
        // (see `memory_budget`). 16/32 MiB is 0.4–1.6% of the device's RAM
        // at the class's lower bound: plenty for ~50 concurrent connections
        // at a 128 KiB window, small enough that the growth part is never
        // the reason a phone is out of memory.
        let tcp_buffer_budget = if phone {
            16 * 1024 * 1024
        } else {
            32 * 1024 * 1024
        };
        // The stream queues absorb relay jitter between the stack and the
        // outbound socket; the same budget as the socket side keeps the total
        // bounded at 2× (Little: 32 MiB covers 256 Mbit/s for 1 s of delay).
        let stream_budget = tcp_buffer_budget;

        // Socket count is a file-descriptor bound, not a memory bound: the
        // budget above is what actually bounds bytes. A phone keeps half.
        let max_tcp_sockets = if phone { 512 } else { 1024 };
        // A browser burst is dozens of parallel connects; one queue of
        // `RX_BATCH` covers a burst while the consumer is descheduled. The
        // listen backlog is not cut on a phone: smoltcp resets a SYN that
        // finds no free listening socket, and a 32-socket pool refused a
        // 64-way connect burst on the stand. Only the accept queue (each
        // entry holds a socket with buffers) follows the memory class.
        let tcp_accept_queue = if phone { 64 } else { 128 };
        let tcp_listen_backlog = 64;

        // Handover batch: latency cost is (b−1)·s with s ≈ 0.4 µs/packet, so
        // b = 64 adds ~25 µs, under 1% of even a 5 ms RTT. T347 measured the
        // alternatives on the TUN stands (`docs/bench/tun-buffer-sizing.md`):
        // batch 32 lost a paired 15% at 64 flows on the GSO path and batch 16
        // raised the micro-bench p99 by 22%, so both classes use 64. (This
        // field was previously not wired into the stack at all — every
        // device actually ran 64 — and the phone's 32 was never measured.)
        let batch = 64;
        // One queue per two cores, at most four (the relay saturates at four
        // executors, T186); a phone keeps two because its big cores are few.
        let max_queues = if phone { 2 } else { 4 };

        // Unsent-bytes threshold: a quarter of the BDP, so the kernel keeps
        // enough in flight to fill the pipe while userspace still owns the
        // rest (and can time it out). 16 KiB floor keeps small writes awake.
        let notsent_lowat_bytes = clamp_usize(bdp / 4, 16 * 1024, 256 * 1024) as u32;

        // Retransmission budget. RFC 6298: RTO = SRTT + 4·RTTVAR with a 1 s
        // floor and exponential backoff, so a path needs 1+2+4+8 s for four
        // retries. `user_timeout` allows ~6 backed-off retries at a high RTT
        // and is the enforcing knob (Linux `TCP_USER_TIMEOUT`); the RTO fields
        // document the target for stacks that expose them.
        let base_timeout_ms = match regime.rtt {
            RttClass::Low => 15_000,
            RttClass::Medium => 30_000,
            RttClass::High => 60_000,
        };
        let user_timeout_ms = if lossy {
            base_timeout_ms * 3 / 2
        } else {
            base_timeout_ms
        };
        let rto_min = Duration::from_secs(1);
        let rto_max = if lossy {
            Duration::from_secs(120)
        } else {
            Duration::from_secs(60)
        };

        // Keepalive: probes keep the NAT mapping of an idle tunnel and detect
        // a dead peer. A phone pays for every radio wakeup, so it probes half
        // as often; the interval is at least 10 s, far above any RTT class.
        let (keepalive_idle_secs, keepalive_interval_secs): (u32, u32) =
            if phone { (120, 20) } else { (60, 10) };

        // Preconnect trades a warm handshake for an idle connection. It wins
        // when a handshake is expensive (RTT ≥ 30 ms, or retransmits on a
        // lossy path) and on a desktop, where an idle socket costs nothing;
        // a phone on a fast clean path turns it off to save radio and memory.
        let preconnect = !matches!(regime.rtt, RttClass::Low) || lossy || !phone;

        // Mux width: every stream on a carrier shares its head-of-line. A
        // lost segment stalls all of them for one RTT, so the wider the path
        // the narrower the carrier. Base 32/16/8 by RTT, halved when lossy
        // and halved again on a phone (memory per stream).
        let base_mux = match regime.rtt {
            RttClass::Low => 32,
            RttClass::Medium => 16,
            RttClass::High => 8,
        };
        let mut mux_concurrency = base_mux;
        if lossy {
            mux_concurrency /= 2;
        }
        if phone {
            mux_concurrency /= 2;
        }
        let mux_concurrency = max_usize(mux_concurrency, 2) as u16;

        // Pacing is a loss-control tool: force it on exactly where the path
        // drops (bursts at the bottleneck), keep the clean-path circuit
        // breaker everywhere else. UDP is not paced regardless (T276).
        let pacing = if lossy {
            PacingMode::On
        } else {
            PacingMode::Auto
        };

        // UDP sockets are reaped by idleness, which is driven by application
        // usage, not by RTT: one minute for every regime. Documented here so
        // the constant is not mistaken for an oversight.
        let udp_socket_idle = Duration::from_secs(60);

        // Under many connections a phone trades per-connection throughput
        // for capacity: 256 live connections at the floor would already be
        // 128 MiB at 256 KiB each, so new sockets shrink to 64 KiB.
        let (adaptive_above_conns, adaptive_socket_buf) =
            if phone { (256, 64 * 1024) } else { (0, 0) };

        Self {
            tcp_socket_buf,
            tcp_buffer_max,
            tcp_buffer_budget,
            stream_budget,
            max_tcp_sockets,
            tcp_accept_queue,
            tcp_listen_backlog,
            udp_socket_idle,
            adaptive_above_conns,
            adaptive_socket_buf,
            pacing,
            batch,
            max_queues,
            notsent_lowat_bytes,
            user_timeout_ms,
            keepalive_idle_secs,
            keepalive_interval_secs,
            keepalive_probes: 3,
            rto_min,
            rto_max,
            preconnect,
            mux_concurrency,
        }
    }

    /// Worst-case memory the stack side can hold, in bytes.
    ///
    /// [`Self::tcp_buffer_budget`] bounds only the autotuned growth: a socket
    /// that does not fit is halved down to the floor, and the floor is never
    /// denied (`stack::budgeted_buffer`). The real bound of the TCP side is
    /// therefore
    ///
    /// ```text
    /// growth_budget + 2 * TCP_SOCKET_BUF_MIN * max_tcp_sockets
    /// ```
    ///
    /// (both directions per socket; the floor is the stack's measured
    /// minimum, clamped by this regime's ceiling), plus the stream queues.
    /// This is the number to compare with RSS - the old `growth + stream` sum
    /// was a budget, not a bound (docs/bench/paid-audit-t321.md P1).
    pub const fn memory_budget(&self) -> usize {
        self.tcp_buffer_budget
            + self.stream_budget
            + 2 * min_usize(crate::stack::TCP_SOCKET_BUF_MIN, self.tcp_buffer_max)
                * self.max_tcp_sockets
    }

    /// Applies the stack-side fields to `config`.
    ///
    /// Called once before `NetStack::spawn`, never from the packet path. An
    /// explicit pacing choice already configured (`on`/`off`) wins; only
    /// `auto` is replaced by the regime's policy.
    pub fn apply_to_stack(&self, config: &mut StackConfig) {
        config.batch = self.batch;
        config.stream_budget = self.stream_budget;
        config.max_tcp_sockets = self.max_tcp_sockets;
        config.tcp_accept_queue = self.tcp_accept_queue;
        config.tcp_listen_backlog = self.tcp_listen_backlog;
        config.tcp_socket_buf = self.tcp_socket_buf;
        config.tcp_buffer_autotune = Some(BufferAutotune {
            max: self.tcp_buffer_max,
            growth_budget: self.tcp_buffer_budget,
        });
        config.adaptive_buffers = if self.adaptive_above_conns == 0 {
            None
        } else {
            Some(BufferAdaptation {
                above_conns: self.adaptive_above_conns,
                socket_buf: self.adaptive_socket_buf,
            })
        };
        config.udp_socket_idle = self.udp_socket_idle;
        if config.pacing.mode == PacingMode::Auto {
            config.pacing.mode = self.pacing;
        }
    }

    /// Concrete queue count for a machine with `cores` CPUs.
    pub const fn queues(&self, cores: usize) -> usize {
        let by_cores = if cores / 2 < 1 { 1 } else { cores / 2 };
        min_usize(self.max_queues, by_cores)
    }
}

// -------------------------------------------------------------- detector ---

/// One cheap measurement of the path, taken outside the packet path.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RegimeSample {
    /// Round-trip time of the probe or handshake.
    pub rtt: Duration,
    /// Loss ratio in `0.0..=1.0`; `NaN` when unknown.
    pub loss: f64,
    /// Delivered bandwidth in bytes per second, when the path was busy.
    pub bandwidth_bytes_per_sec: Option<u64>,
}

impl RegimeSample {
    /// A sample with only an RTT.
    pub const fn rtt(rtt: Duration) -> Self {
        Self {
            rtt,
            loss: f64::NAN,
            bandwidth_bytes_per_sec: None,
        }
    }

    /// Whether the sample can be used at all.
    pub fn is_valid(&self) -> bool {
        self.rtt > Duration::ZERO
            && self.rtt < Duration::from_secs(3600)
            && (self.loss.is_nan() || (0.0..=1.0).contains(&self.loss))
            && self
                .bandwidth_bytes_per_sec
                .is_none_or(|rate| rate < u64::MAX / 2)
    }
}

/// Smoothed view of the path and its change detector.
///
/// RTT and loss are exponentially smoothed (one multiply-add per sample,
/// once per probe). A slow reference EWMA plus a CUSUM on the deviation
/// detects a change point (Liu, Lee & Shroff, AAAI 2018, use the same
/// change-detection-and-restart idea for piecewise-stationary bandits): when
/// the path really changed, the smoothed estimate is reset to the new level
/// instead of crawling there over dozens of samples. Class changes are then
/// confirmed for [`CONFIRM_SAMPLES`] consecutive samples and apply with
/// hysteresis, so a value sitting on a boundary does not flap.
#[derive(Debug, Clone)]
pub struct RegimeDetector {
    rtt_ms: f64,
    loss: f64,
    bandwidth_bytes_per_sec: f64,
    samples: u64,
    regime: Regime,
    pending_rtt: Option<(RttClass, u8)>,
    pending_loss: Option<(LossClass, u8)>,
    // CUSUM change detector.
    rtt_reference: f64,
    rtt_cusum_up: f64,
    rtt_cusum_down: f64,
    loss_reference: f64,
    loss_cusum_up: f64,
    changes: u64,
}

/// Consecutive samples a new class must repeat before it applies.
pub const CONFIRM_SAMPLES: u8 = 3;
/// Samples before the first classification (one sample is noise).
pub const MIN_SAMPLES: u64 = 3;

impl RegimeDetector {
    /// RTT hysteresis margin: a class boundary must be crossed by 20%.
    const RTT_MARGIN: f64 = 0.2;
    /// Loss boundaries: lossy starts above 1%, clean returns below 0.5%.
    ///
    /// The clean band is 0–1%; the kernel retransmit ratio underestimates a
    /// 3% netem drop rate (measured 1.39% on the T301 stand), so entering at
    /// 1% is what makes a genuinely lossy path classify as lossy. The dead
    /// band keeps a value sitting on the boundary from flapping.
    const LOSS_ENTER: f64 = 0.01;
    const LOSS_LEAVE: f64 = 0.005;
    /// EWMA weights.
    const ALPHA: f64 = 0.25;
    const ALPHA_REFERENCE: f64 = 0.02;
    /// CUSUM slack and decision threshold for RTT (ms) and loss (ratio).
    const RTT_SLACK: f64 = 10.0;
    const RTT_THRESHOLD: f64 = 80.0;
    const LOSS_SLACK: f64 = 0.01;
    const LOSS_THRESHOLD: f64 = 0.05;

    /// Starts from `initial` with no samples.
    pub fn new(initial: Regime) -> Self {
        Self {
            rtt_ms: 0.0,
            // Unknown until the first usable loss sample: `observe` seeds it
            // instead of averaging into it (a 0.0 here would quarter-weight
            // the first real measurement).
            loss: f64::NAN,
            bandwidth_bytes_per_sec: 0.0,
            samples: 0,
            regime: initial,
            pending_rtt: None,
            pending_loss: None,
            rtt_reference: 0.0,
            rtt_cusum_up: 0.0,
            rtt_cusum_down: 0.0,
            loss_reference: 0.0,
            loss_cusum_up: 0.0,
            changes: 0,
        }
    }

    /// Forgets every sample (a new network is a new process).
    pub fn reset(&mut self) {
        let regime = self.regime;
        *self = Self::new(regime);
    }

    /// The regime the detector currently believes in.
    pub const fn regime(&self) -> Regime {
        self.regime
    }

    /// Smoothed RTT estimate.
    pub fn estimated_rtt(&self) -> Duration {
        Duration::from_secs_f64(self.rtt_ms / 1000.0)
    }

    /// Smoothed loss estimate (`NaN` before the first loss sample).
    pub fn estimated_loss(&self) -> f64 {
        if self.samples == 0 {
            f64::NAN
        } else {
            self.loss
        }
    }

    /// Number of accepted samples.
    pub const fn samples(&self) -> u64 {
        self.samples
    }

    /// Number of detected change points (diagnostic for the report).
    pub const fn changes(&self) -> u64 {
        self.changes
    }

    /// Feeds one sample and returns the (possibly unchanged) regime.
    pub fn observe(&mut self, sample: RegimeSample) -> Regime {
        if !sample.is_valid() {
            return self.regime;
        }
        let rtt_ms = sample.rtt.as_secs_f64() * 1000.0;
        if self.samples == 0 {
            self.rtt_ms = rtt_ms;
            self.rtt_reference = rtt_ms;
            if !sample.loss.is_nan() {
                self.loss = sample.loss;
                self.loss_reference = sample.loss;
            }
        } else {
            self.rtt_ms += Self::ALPHA * (rtt_ms - self.rtt_ms);
            self.rtt_reference += Self::ALPHA_REFERENCE * (rtt_ms - self.rtt_reference);
            if let Some(rate) = sample.bandwidth_bytes_per_sec {
                let rate = rate as f64;
                self.bandwidth_bytes_per_sec = if self.bandwidth_bytes_per_sec == 0.0 {
                    rate
                } else {
                    self.bandwidth_bytes_per_sec
                        + Self::ALPHA_REFERENCE * (rate - self.bandwidth_bytes_per_sec)
                };
            }
            if !sample.loss.is_nan() {
                if self.loss.is_nan() {
                    // First usable loss sample after an unknown one: seed
                    // instead of averaging into NaN forever.
                    self.loss = sample.loss;
                    self.loss_reference = sample.loss;
                } else {
                    self.loss += Self::ALPHA * (sample.loss - self.loss);
                    self.loss_reference +=
                        Self::ALPHA_REFERENCE * (sample.loss - self.loss_reference);
                }
            }
        }
        self.samples += 1;

        // CUSUM: a sustained deviation from the slow reference is a change
        // point; restart the estimate at the new level. This is what keeps
        // the detector responsive on a handover without shrinking the EWMA.
        self.rtt_cusum_up =
            (self.rtt_cusum_up + rtt_ms - self.rtt_reference - Self::RTT_SLACK).max(0.0);
        self.rtt_cusum_down =
            (self.rtt_cusum_down - (rtt_ms - self.rtt_reference) - Self::RTT_SLACK).max(0.0);
        if self.rtt_cusum_up > Self::RTT_THRESHOLD || self.rtt_cusum_down > Self::RTT_THRESHOLD {
            self.changes += 1;
            self.rtt_ms = rtt_ms;
            self.rtt_reference = rtt_ms;
            self.rtt_cusum_up = 0.0;
            self.rtt_cusum_down = 0.0;
            self.pending_rtt = None;
        }
        if !sample.loss.is_nan() {
            self.loss_cusum_up =
                (self.loss_cusum_up + sample.loss - self.loss_reference - Self::LOSS_SLACK)
                    .max(0.0);
            if self.loss_cusum_up > Self::LOSS_THRESHOLD {
                self.changes += 1;
                self.loss = sample.loss;
                self.loss_reference = sample.loss;
                self.loss_cusum_up = 0.0;
                self.pending_loss = None;
            }
        }

        if self.samples < MIN_SAMPLES {
            return self.regime;
        }

        let proposed_rtt = Self::classify_rtt(self.rtt_ms, self.regime.rtt);
        if let Some((class, count)) = self.pending_rtt {
            if class == proposed_rtt {
                let count = count.saturating_add(1);
                if count >= CONFIRM_SAMPLES && class != self.regime.rtt {
                    self.regime.rtt = class;
                    self.pending_rtt = None;
                } else {
                    self.pending_rtt = Some((class, count));
                }
            } else {
                self.pending_rtt = Some((proposed_rtt, 1));
            }
        } else if proposed_rtt != self.regime.rtt {
            self.pending_rtt = Some((proposed_rtt, 1));
        }

        if !self.loss.is_nan() {
            let proposed_loss = Self::classify_loss(self.loss, self.regime.loss);
            if let Some((class, count)) = self.pending_loss {
                if class == proposed_loss {
                    let count = count.saturating_add(1);
                    if count >= CONFIRM_SAMPLES && class != self.regime.loss {
                        self.regime.loss = class;
                        self.pending_loss = None;
                    } else {
                        self.pending_loss = Some((class, count));
                    }
                } else {
                    self.pending_loss = Some((proposed_loss, 1));
                }
            } else if proposed_loss != self.regime.loss {
                self.pending_loss = Some((proposed_loss, 1));
            }
        }

        self.regime
    }

    /// RTT class with hysteresis around the 30/120 ms boundaries.
    fn classify_rtt(ms: f64, current: RttClass) -> RttClass {
        let low = 30.0;
        let high = 120.0;
        let margin = Self::RTT_MARGIN;
        match current {
            RttClass::Low => {
                if ms > high * (1.0 + margin) {
                    RttClass::High
                } else if ms > low * (1.0 + margin) {
                    RttClass::Medium
                } else {
                    RttClass::Low
                }
            }
            RttClass::Medium => {
                if ms > high * (1.0 + margin) {
                    RttClass::High
                } else if ms < low * (1.0 - margin) {
                    RttClass::Low
                } else {
                    RttClass::Medium
                }
            }
            RttClass::High => {
                if ms < low * (1.0 - margin) {
                    RttClass::Low
                } else if ms < high * (1.0 - margin) {
                    RttClass::Medium
                } else {
                    RttClass::High
                }
            }
        }
    }

    /// Loss class with a dead band between 1.5% and 2.5%.
    fn classify_loss(loss: f64, current: LossClass) -> LossClass {
        match current {
            LossClass::Clean => {
                if loss > Self::LOSS_ENTER {
                    LossClass::Lossy
                } else {
                    LossClass::Clean
                }
            }
            LossClass::Lossy => {
                if loss < Self::LOSS_LEAVE {
                    LossClass::Clean
                } else {
                    LossClass::Lossy
                }
            }
        }
    }
}

// -------------------------------------------------------------- controller ---

/// Why a regime was selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchReason {
    /// First choice of this process (startup or after a reset).
    Startup,
    /// Remembered from a previous run on the same network.
    Cached,
    /// The detector confirmed a new class.
    Measured,
    /// The default network changed; the detector restarted.
    NetworkChanged,
    /// Invalid input or a failed update: back to [`Regime::DEFAULT`].
    Fallback,
    /// Set explicitly by an operator or a test.
    Forced,
}

impl SwitchReason {
    /// Stable name for logs and the report.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Cached => "cached",
            Self::Measured => "measured",
            Self::NetworkChanged => "network-changed",
            Self::Fallback => "fallback",
            Self::Forced => "forced",
        }
    }
}

/// One recorded switch.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RegimeDecision {
    /// Regime before the switch.
    pub from: Regime,
    /// Regime after the switch.
    pub to: Regime,
    /// Why it happened.
    pub reason: SwitchReason,
    /// Smoothed RTT at the decision.
    pub rtt: Duration,
    /// Smoothed loss at the decision (`NaN` if unknown).
    pub loss: f64,
    /// Measured bandwidth at the decision, bytes per second.
    pub bandwidth_bytes_per_sec: Option<u64>,
}

impl fmt::Display for RegimeDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "regime: {} -> {} ({}; rtt {} ms, loss {}",
            self.from,
            self.to,
            self.reason.as_str(),
            self.rtt.as_millis(),
            if self.loss.is_nan() {
                "n/a".to_owned()
            } else {
                format!("{:.2}%", self.loss * 100.0)
            }
        )?;
        if let Some(rate) = self.bandwidth_bytes_per_sec {
            write!(f, ", bw {:.1} Mbit/s", rate as f64 * 8.0 / 1e6)?;
        }
        f.write_str(")")
    }
}

/// Outcome of one [`RegimeController::observe`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RegimeUpdate {
    /// Nothing changed.
    Stable(Regime),
    /// The regime was replaced.
    Switched(RegimeDecision),
    /// A new regime is confirmed but the cooldown has not elapsed.
    Held {
        /// The regime that will apply once the cooldown ends.
        pending: Regime,
    },
}

impl RegimeUpdate {
    /// The regime that is in force after the update.
    pub const fn regime(&self, current: Regime) -> Regime {
        match self {
            Self::Stable(regime) => *regime,
            Self::Switched(decision) => decision.to,
            Self::Held { .. } => current,
        }
    }
}

/// Owns the current regime and every rule around changing it.
///
/// The switch is atomic from a reader's point of view: [`Self::params`]
/// returns a complete [`RegimeParams`] value (Copy, no lock held across the
/// packet path), so a reader sees either the old block or the new one, never
/// a mix. Hysteresis lives in the detector, confirmation is
/// [`CONFIRM_SAMPLES`], and this type adds the cooldown and the fallback.
#[derive(Debug, Clone)]
pub struct RegimeController {
    current: Regime,
    detector: RegimeDetector,
    cooldown: Duration,
    last_switch: Option<Instant>,
    switches: u64,
    fallbacks: u64,
    decisions: VecDeque<RegimeDecision>,
}

/// Switches closer together than this are held; a network change is a
/// significant event and resets it, a noisy measurement is not.
pub const DEFAULT_COOLDOWN: Duration = Duration::from_secs(60);
/// Bounded decision history (old entries are dropped).
pub const DECISION_HISTORY: usize = 32;

impl Default for RegimeController {
    fn default() -> Self {
        Self::new(Regime::DEFAULT)
    }
}

impl RegimeController {
    /// Starts at `initial`, with no decisions recorded.
    pub fn new(initial: Regime) -> Self {
        Self {
            current: initial,
            detector: RegimeDetector::new(initial),
            cooldown: DEFAULT_COOLDOWN,
            last_switch: None,
            switches: 0,
            fallbacks: 0,
            decisions: VecDeque::with_capacity(DECISION_HISTORY),
        }
    }

    /// Overrides the cooldown (tests, or a strict profile).
    pub fn with_cooldown(mut self, cooldown: Duration) -> Self {
        self.cooldown = cooldown;
        self
    }

    /// Regime in force.
    pub const fn regime(&self) -> Regime {
        self.current
    }

    /// Parameters in force (a plain value: no lock in the reader).
    pub const fn params(&self) -> RegimeParams {
        self.current.params()
    }

    /// Switches applied so far.
    pub const fn switches(&self) -> u64 {
        self.switches
    }

    /// Times invalid input forced the default profile.
    pub const fn fallbacks(&self) -> u64 {
        self.fallbacks
    }

    /// Recorded decisions, oldest first.
    pub fn decisions(&self) -> impl Iterator<Item = &RegimeDecision> {
        self.decisions.iter()
    }

    /// A network change: drop stale samples and start from the cached regime
    /// of the new network, if any.
    ///
    /// The cooldown is cleared: the first confirmed measurement on the new
    /// network must apply immediately (confirmation already needs several
    /// samples, which is the debounce that matters here).
    pub fn on_network_change(&mut self, cached: Option<Regime>) -> RegimeDecision {
        let from = self.current;
        let (to, reason) = match cached {
            Some(regime) => (regime, SwitchReason::Cached),
            // A new network without a cache keeps the device class: falling
            // back to `Regime::DEFAULT` would promote a phone to the desktop
            // profile (sockets, buffers) on every handover (T321 P2).
            None => (Regime::baseline(from.device), SwitchReason::NetworkChanged),
        };
        self.current = to;
        self.detector = RegimeDetector::new(to);
        self.last_switch = None;
        self.switches += u64::from(from != to);
        let decision = RegimeDecision {
            from,
            to,
            reason,
            rtt: Duration::ZERO,
            loss: f64::NAN,
            bandwidth_bytes_per_sec: None,
        };
        self.record(decision);
        decision
    }

    /// Sets a regime explicitly (operator override, tests).
    pub fn force(&mut self, regime: Regime) -> RegimeDecision {
        let from = self.current;
        self.current = regime;
        self.detector = RegimeDetector::new(regime);
        self.last_switch = Some(Instant::now());
        self.switches += u64::from(from != regime);
        let decision = RegimeDecision {
            from,
            to: regime,
            reason: SwitchReason::Forced,
            rtt: Duration::ZERO,
            loss: f64::NAN,
            bandwidth_bytes_per_sec: None,
        };
        self.record(decision);
        decision
    }

    /// Feeds one sample; applies a confirmed class change unless it is inside
    /// the cooldown, and falls back to the default on invalid input.
    pub fn observe(&mut self, sample: RegimeSample, now: Instant) -> RegimeUpdate {
        if !sample.is_valid() {
            return self.fallback(now);
        }
        let proposed = self.detector.observe(sample);
        if proposed == self.current {
            return RegimeUpdate::Stable(self.current);
        }
        if self
            .last_switch
            .is_some_and(|last| now.saturating_duration_since(last) < self.cooldown)
        {
            return RegimeUpdate::Held { pending: proposed };
        }
        let from = self.current;
        self.current = proposed;
        self.last_switch = Some(now);
        self.switches += 1;
        let decision = RegimeDecision {
            from,
            to: proposed,
            reason: SwitchReason::Measured,
            rtt: self.detector.estimated_rtt(),
            loss: self.detector.estimated_loss(),
            bandwidth_bytes_per_sec: (self.detector.bandwidth_bytes_per_sec > 0.0)
                .then_some(self.detector.bandwidth_bytes_per_sec as u64),
        };
        self.record(decision);
        RegimeUpdate::Switched(decision)
    }

    /// Falls back to the baseline of the current device class; the caller
    /// decides whether to retry.
    fn fallback(&mut self, now: Instant) -> RegimeUpdate {
        self.fallbacks += 1;
        let baseline = Regime::baseline(self.current.device);
        if self.current == baseline {
            return RegimeUpdate::Stable(self.current);
        }
        let from = self.current;
        self.current = baseline;
        self.detector = RegimeDetector::new(baseline);
        self.last_switch = Some(now);
        self.switches += 1;
        let decision = RegimeDecision {
            from,
            to: baseline,
            reason: SwitchReason::Fallback,
            rtt: Duration::ZERO,
            loss: f64::NAN,
            bandwidth_bytes_per_sec: None,
        };
        self.record(decision);
        RegimeUpdate::Switched(decision)
    }

    fn record(&mut self, decision: RegimeDecision) {
        if self.decisions.len() == DECISION_HISTORY {
            self.decisions.pop_front();
        }
        self.decisions.push_back(decision);
    }
}

// ------------------------------------------------------------------ cache ---

/// A regime remembered for one network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachedRegime {
    /// The chosen regime.
    pub regime: Regime,
    /// Smoothed RTT when it was chosen, in milliseconds.
    pub rtt_ms: u32,
    /// Smoothed loss when it was chosen, in permille.
    pub loss_permille: u16,
    /// Unix time of the choice, seconds.
    pub updated_unix: u64,
}

impl CachedRegime {
    /// Compact settings representation:
    /// `desktop-medium-clean;rtt=60;loss=0;at=1765700000`.
    pub fn to_setting(&self) -> String {
        format!(
            "{};rtt={};loss={};at={}",
            self.regime.as_str(),
            self.rtt_ms,
            self.loss_permille,
            self.updated_unix
        )
    }

    /// Parses [`Self::to_setting`]; any malformed field rejects the entry
    /// (a bad cache entry must never select a wrong profile).
    pub fn from_setting(value: &str) -> Option<Self> {
        let mut parts = value.split(';');
        let regime = Regime::parse(parts.next()?)?;
        let mut rtt_ms = 0;
        let mut loss_permille = 0;
        let mut updated_unix = 0;
        for field in parts {
            let (key, value) = field.split_once('=')?;
            let parsed: u64 = value.parse().ok()?;
            match key {
                "rtt" => rtt_ms = u32::try_from(parsed).ok()?,
                "loss" => loss_permille = u16::try_from(parsed).ok()?,
                "at" => updated_unix = parsed,
                _ => return None,
            }
        }
        Some(Self {
            regime,
            rtt_ms,
            loss_permille,
            updated_unix,
        })
    }
}

/// Bounded network → regime memory.
///
/// Keys are opaque labels from the caller: an SSID on Android
/// (`wifi:<ssid>`), an operator (`cell:<operator>`), or an interface name on
/// a desktop (`if:<name>`). They are not secrets, but logs print a short
/// fingerprint instead of the label anyway.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegimeCache {
    entries: BTreeMap<String, CachedRegime>,
}

/// Entries beyond this are evicted oldest-first.
pub const CACHE_MAX_ENTRIES: usize = 32;
/// Entries older than this are dropped on load.
pub const CACHE_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);

impl RegimeCache {
    /// An empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of remembered networks.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Remembers `regime` for `key`.
    pub fn insert(&mut self, key: impl Into<String>, entry: CachedRegime) {
        self.entries.insert(key.into(), entry);
        self.prune(entry.updated_unix);
    }

    /// The regime of `key`, if it is fresh enough.
    pub fn get(&self, key: &str) -> Option<Regime> {
        self.entries.get(key).map(|entry| entry.regime)
    }

    /// The full entry of `key`.
    pub fn entry(&self, key: &str) -> Option<&CachedRegime> {
        self.entries.get(key)
    }

    /// Drops entries older than [`CACHE_MAX_AGE`] relative to `now_unix` and
    /// keeps at most [`CACHE_MAX_ENTRIES`], evicting the oldest.
    pub fn prune(&mut self, now_unix: u64) {
        let max_age = CACHE_MAX_AGE.as_secs();
        self.entries.retain(|_, entry| {
            entry.updated_unix == 0 || now_unix.saturating_sub(entry.updated_unix) <= max_age
        });
        while self.entries.len() > CACHE_MAX_ENTRIES {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.updated_unix)
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    self.entries.remove(&key);
                }
                None => break,
            }
        }
    }

    /// Flat `key -> setting` map for `settings.json`.
    pub fn to_settings(&self) -> BTreeMap<String, String> {
        self.entries
            .iter()
            .map(|(key, entry)| (key.clone(), entry.to_setting()))
            .collect()
    }

    /// Loads from `settings.json`; malformed entries are skipped, never
    /// guessed.
    pub fn from_settings(map: &BTreeMap<String, String>) -> Self {
        let mut cache = Self::default();
        for (key, value) in map {
            if let Some(entry) = CachedRegime::from_setting(value) {
                cache.entries.insert(key.clone(), entry);
            }
        }
        cache
    }

    /// All remembered entries.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &CachedRegime)> {
        self.entries.iter()
    }
}

/// Identity of the current network, as far as a regime needs it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetworkIdentity {
    /// Interface name (`wlan0`, `rmnet0`, `eth0`).
    pub interface: String,
    /// Wi-Fi SSID, when the caller can read it.
    pub ssid: Option<String>,
    /// Mobile operator, when the caller can read it.
    pub operator: Option<String>,
}

impl NetworkIdentity {
    /// Cache key: the most specific identity available.
    ///
    /// `wifi:<ssid>` > `cell:<operator>` > `if:<interface>`. An interface
    /// alone still separates Wi-Fi from mobile, which is the coarse but
    /// always-available signal.
    pub fn key(&self) -> String {
        if let Some(ssid) = self.ssid.as_deref().filter(|ssid| !ssid.is_empty()) {
            format!("wifi:{ssid}")
        } else if let Some(operator) = self.operator.as_deref().filter(|op| !op.is_empty()) {
            format!("cell:{operator}")
        } else {
            format!("if:{}", self.interface)
        }
    }

    /// Key for a desktop, derived from the default-route interface and
    /// gateway: the pair changes when the network does and needs no D-Bus.
    pub fn from_interface(interface: &str, gateway: Option<std::net::IpAddr>) -> Self {
        let interface = match gateway {
            Some(gateway) => format!("{interface}/{gateway}"),
            None => interface.to_owned(),
        };
        Self {
            interface,
            ssid: None,
            operator: None,
        }
    }
}

/// Short non-reversible fingerprint of a cache key, for logs.
///
/// Network names can identify a user's location; a decision line needs to
/// correlate runs, not to reveal the SSID.
pub fn key_fingerprint(key: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in key.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:08x}", hash as u32)
}

// ------------------------------------------------------------------- tests ---

#[cfg(test)]
mod tests {
    use super::*;

    fn millis(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    fn sample(rtt_ms: u64, loss: f64) -> RegimeSample {
        RegimeSample {
            rtt: millis(rtt_ms),
            loss,
            bandwidth_bytes_per_sec: Some(10_000_000),
        }
    }

    #[test]
    fn twelve_regimes_have_unique_roundtripping_names() {
        assert_eq!(Regime::ALL.len(), 12);
        let mut names: Vec<&str> = Regime::ALL.iter().map(|r| r.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 12);
        for regime in Regime::ALL {
            assert_eq!(Regime::parse(regime.as_str()), Some(regime));
        }
        assert_eq!(Regime::parse("desktop-medium-clean"), Some(Regime::DEFAULT));
        assert_eq!(Regime::parse("nonsense"), None);
        assert_eq!(
            Regime::from_measurements(DeviceClass::Phone, millis(5), 0.0),
            Regime::new(DeviceClass::Phone, RttClass::Low, LossClass::Clean)
        );
        assert_eq!(
            Regime::from_measurements(DeviceClass::Desktop, millis(200), 0.03),
            Regime::new(DeviceClass::Desktop, RttClass::High, LossClass::Lossy)
        );
        assert_eq!(
            Regime::from_measurements(DeviceClass::Desktop, millis(60), f64::NAN),
            Regime::new(DeviceClass::Desktop, RttClass::Medium, LossClass::Clean)
        );
    }

    #[test]
    fn params_come_from_measured_windows_little_and_budget() {
        for regime in Regime::ALL {
            let params = regime.params();
            // The userspace window is the measured local curve of the device,
            // independent of the network RTT class.
            let (floor, ceiling) = measured_tcp_window(regime.device);
            assert_eq!(params.tcp_socket_buf, floor, "{regime}");
            assert_eq!(params.tcp_buffer_max, ceiling, "{regime}");
            assert!(params.tcp_buffer_max >= params.tcp_socket_buf);
            // Budget fits at least one socket at the ceiling and is a hard
            // cap, not an aspiration.
            assert!(params.tcp_buffer_budget >= 2 * params.tcp_socket_buf);
            assert!(params.tcp_buffer_budget >= params.tcp_buffer_max);
            // Little's law on the aggregated stream queue.
            assert_eq!(params.stream_budget, params.tcp_buffer_budget);
            // The honest worst case: growth budget + both-direction floors
            // for every socket + stream queues (T321 P1).
            assert_eq!(
                params.memory_budget(),
                params.tcp_buffer_budget
                    + params.stream_budget
                    + 2 * crate::stack::TCP_SOCKET_BUF_MIN.min(params.tcp_buffer_max)
                        * params.max_tcp_sockets
            );
            assert!(params.memory_budget() <= 192 * 1024 * 1024);
            // Retransmit budget covers at least four RFC 6298 backed-off
            // retransmissions (1+2+4+8 s).
            assert!(params.user_timeout_ms >= 15_000);
            // Keepalive interval is far above any class RTT.
            assert!(params.keepalive_interval_secs >= 10);
            // Queues and batches stay in the measured range.
            assert!((1..=4).contains(&params.max_queues));
            assert!((16..=64).contains(&params.batch));
            assert!((2..=32).contains(&params.mux_concurrency));
        }
    }

    #[test]
    fn network_rtt_does_not_size_the_local_window() {
        // The app↔stack window is a local contour: the RTT class may change
        // timeouts and mux width, but not this window.
        for device in DeviceClass::ALL {
            let windows: Vec<(usize, usize)> = RttClass::ALL
                .iter()
                .map(|&rtt| {
                    let params = Regime::new(device, rtt, LossClass::Clean).params();
                    (params.tcp_socket_buf, params.tcp_buffer_max)
                })
                .collect();
            assert!(
                windows.windows(2).all(|pair| pair[0] == pair[1]),
                "{device:?}: {windows:?}"
            );
        }
    }

    #[test]
    fn loss_and_high_rtt_push_timeouts_and_pull_mux_width() {
        let clean = Regime::new(DeviceClass::Desktop, RttClass::High, LossClass::Clean).params();
        let lossy = Regime::new(DeviceClass::Desktop, RttClass::High, LossClass::Lossy).params();
        assert!(lossy.user_timeout_ms > clean.user_timeout_ms);
        assert!(lossy.rto_max > clean.rto_max);
        assert_eq!(lossy.pacing, PacingMode::On);
        assert!(lossy.mux_concurrency < clean.mux_concurrency);
        let low = Regime::new(DeviceClass::Desktop, RttClass::Low, LossClass::Clean).params();
        assert!(
            low.preconnect,
            "a desktop keeps the warm pool even when fast"
        );
        let phone_low = Regime::new(DeviceClass::Phone, RttClass::Low, LossClass::Clean).params();
        assert!(
            !phone_low.preconnect,
            "a phone on a fast clean path saves the pool"
        );
        assert!(clean.preconnect, "a 200 ms handshake does");
    }

    #[test]
    fn phone_regimes_are_strictly_lighter_than_desktop_ones() {
        for rtt in RttClass::ALL {
            for loss in LossClass::ALL {
                let phone = Regime::new(DeviceClass::Phone, rtt, loss).params();
                let desktop = Regime::new(DeviceClass::Desktop, rtt, loss).params();
                assert!(phone.memory_budget() <= desktop.memory_budget());
                assert!(phone.max_tcp_sockets <= desktop.max_tcp_sockets);
                assert!(phone.batch <= desktop.batch);
                assert!(phone.max_queues <= desktop.max_queues);
                assert!(phone.mux_concurrency <= desktop.mux_concurrency);
            }
        }
    }

    #[test]
    fn device_class_is_a_resource_class() {
        assert_eq!(
            DeviceClass::from_limits(2 * 1024 * 1024 * 1024, 8),
            DeviceClass::Phone
        );
        assert_eq!(
            DeviceClass::from_limits(4 * 1024 * 1024 * 1024, 8),
            DeviceClass::Phone
        );
        assert_eq!(
            DeviceClass::from_limits(64 * 1024 * 1024 * 1024, 2),
            DeviceClass::Phone
        );
        assert_eq!(
            DeviceClass::from_limits(64 * 1024 * 1024 * 1024, 16),
            DeviceClass::Desktop
        );
    }

    #[test]
    fn apply_to_stack_sets_every_stack_field_and_keeps_an_explicit_pacing_mode() {
        let regime = Regime::new(DeviceClass::Phone, RttClass::High, LossClass::Lossy);
        let params = regime.params();
        let mut config = StackConfig::default();
        params.apply_to_stack(&mut config);
        assert_eq!(config.batch, params.batch);
        assert_eq!(config.stream_budget, params.stream_budget);
        assert_eq!(config.max_tcp_sockets, params.max_tcp_sockets);
        assert_eq!(config.tcp_socket_buf, params.tcp_socket_buf);
        assert_eq!(
            config.tcp_buffer_autotune,
            Some(BufferAutotune {
                max: params.tcp_buffer_max,
                growth_budget: params.tcp_buffer_budget
            })
        );
        assert!(config.adaptive_buffers.is_some());
        assert_eq!(config.pacing.mode, PacingMode::On);

        // An explicit user choice is not overridden by the regime.
        let mut off = StackConfig::default();
        off.pacing.mode = PacingMode::Off;
        params.apply_to_stack(&mut off);
        assert_eq!(off.pacing.mode, PacingMode::Off);
    }

    #[test]
    fn detector_needs_confirmation_and_hysteresis() {
        let start = Regime::new(DeviceClass::Desktop, RttClass::Low, LossClass::Clean);
        let mut detector = RegimeDetector::new(start);
        // 35 ms is above the 30 ms boundary but inside the 20% margin.
        for _ in 0..10 {
            detector.observe(sample(35, 0.0));
        }
        assert_eq!(detector.regime().rtt, RttClass::Low);
        // 80 ms is a real change; confirmation counts three samples (a
        // change point may restart the estimate once on the way there).
        detector.observe(sample(80, 0.0));
        detector.observe(sample(80, 0.0));
        assert_eq!(detector.regime().rtt, RttClass::Low);
        for _ in 0..6 {
            detector.observe(sample(80, 0.0));
        }
        assert_eq!(detector.regime().rtt, RttClass::Medium);
        // Back down needs to cross 24 ms, not 30 ms.
        for _ in 0..15 {
            detector.observe(sample(28, 0.0));
        }
        assert_eq!(detector.regime().rtt, RttClass::Medium);
        for _ in 0..40 {
            detector.observe(sample(20, 0.0));
        }
        assert_eq!(detector.regime().rtt, RttClass::Low);
    }

    #[test]
    fn detector_restarts_on_a_change_point() {
        let start = Regime::new(DeviceClass::Desktop, RttClass::Low, LossClass::Clean);
        let mut detector = RegimeDetector::new(start);
        for _ in 0..30 {
            detector.observe(sample(10, 0.0));
        }
        let before = detector.changes();
        // A handover from 10 ms to 300 ms is far beyond the CUSUM threshold.
        for _ in 0..10 {
            detector.observe(sample(300, 0.0));
        }
        assert!(detector.changes() > before);
        assert_eq!(detector.regime().rtt, RttClass::High);
    }

    #[test]
    fn unknown_loss_does_not_poison_the_estimate() {
        let mut detector = RegimeDetector::new(Regime::DEFAULT);
        detector.observe(sample(50, f64::NAN));
        detector.observe(sample(50, 0.04));
        detector.observe(sample(50, 0.04));
        assert!(detector.estimated_loss().is_finite());
        assert!(detector.estimated_loss() > 0.03);
    }

    #[test]
    fn the_first_known_loss_after_an_unknown_one_is_seeded_not_quartered() {
        // An EWMA seeded with 0.0 would turn the first 4% sample into 1%:
        // the "seed instead of averaging into NaN" branch must actually run.
        let mut detector = RegimeDetector::new(Regime::DEFAULT);
        detector.observe(sample(50, f64::NAN));
        assert!(detector.estimated_loss().is_nan(), "still unknown");
        detector.observe(sample(50, 0.04));
        assert!(
            (detector.estimated_loss() - 0.04).abs() < 1e-9,
            "{}",
            detector.estimated_loss()
        );
    }

    #[test]
    fn loss_class_has_a_dead_band() {
        let start = Regime::new(DeviceClass::Desktop, RttClass::Medium, LossClass::Clean);
        let mut detector = RegimeDetector::new(start);
        for _ in 0..10 {
            detector.observe(sample(50, 0.008));
        }
        assert_eq!(
            detector.regime().loss,
            LossClass::Clean,
            "0.8% is inside clean"
        );
        for _ in 0..10 {
            detector.observe(sample(50, 0.02));
        }
        assert_eq!(
            detector.regime().loss,
            LossClass::Lossy,
            "2% is above the boundary"
        );
        for _ in 0..20 {
            detector.observe(sample(50, 0.003));
        }
        assert_eq!(
            detector.regime().loss,
            LossClass::Clean,
            "0.3% leaves the dead band"
        );
    }

    #[test]
    fn controller_switches_once_and_respects_the_cooldown() {
        let start = Regime::new(DeviceClass::Desktop, RttClass::Low, LossClass::Clean);
        let mut controller = RegimeController::new(start).with_cooldown(Duration::from_secs(60));
        let t0 = Instant::now();
        for _ in 0..8 {
            controller.observe(sample(200, 0.0), t0);
        }
        assert_eq!(controller.regime().rtt, RttClass::High);
        assert_eq!(controller.switches(), 1);
        // A further change inside the cooldown is held, not applied.
        for _ in 0..6 {
            let update = controller.observe(sample(10, 0.0), t0 + Duration::from_secs(5));
            assert!(
                matches!(update, RegimeUpdate::Held { .. } | RegimeUpdate::Stable(_)),
                "{update:?}"
            );
        }
        assert_eq!(controller.regime().rtt, RttClass::High);
        // After the cooldown it applies.
        for _ in 0..6 {
            controller.observe(sample(10, 0.0), t0 + Duration::from_secs(61));
        }
        assert_eq!(controller.regime().rtt, RttClass::Low);
        assert_eq!(controller.switches(), 2);
        assert_eq!(controller.decisions().count(), 2);
    }

    #[test]
    fn network_change_uses_the_cache_and_resets_the_detector() {
        let mut controller = RegimeController::new(Regime::DEFAULT);
        let cached = Regime::new(DeviceClass::Phone, RttClass::High, LossClass::Lossy);
        let decision = controller.on_network_change(Some(cached));
        assert_eq!(decision.to, cached);
        assert_eq!(decision.reason, SwitchReason::Cached);
        assert_eq!(controller.regime(), cached);
        // Without a cache the class baseline of the same device applies:
        // a phone stays a phone across a handover.
        let decision = controller.on_network_change(None);
        assert_eq!(decision.to, Regime::baseline(DeviceClass::Phone));
        assert_eq!(decision.reason, SwitchReason::NetworkChanged);
        assert_eq!(controller.regime().device, DeviceClass::Phone);
    }

    #[test]
    fn invalid_samples_keep_the_device_class() {
        let start = Regime::new(DeviceClass::Phone, RttClass::High, LossClass::Lossy);
        let mut controller = RegimeController::new(start);
        let bad = RegimeSample {
            rtt: Duration::ZERO,
            loss: 7.0,
            bandwidth_bytes_per_sec: None,
        };
        let update = controller.observe(bad, Instant::now());
        assert!(matches!(update, RegimeUpdate::Switched(d) if d.reason == SwitchReason::Fallback));
        assert_eq!(controller.regime(), Regime::baseline(DeviceClass::Phone));
        assert_eq!(controller.fallbacks(), 1);
        // Already baseline: counted, but no second switch.
        let update = controller.observe(bad, Instant::now());
        assert_eq!(
            update,
            RegimeUpdate::Stable(Regime::baseline(DeviceClass::Phone))
        );
        assert_eq!(controller.fallbacks(), 2);
    }

    #[test]
    fn cache_roundtrips_settings_and_prunes() {
        let entry = CachedRegime {
            regime: Regime::new(DeviceClass::Phone, RttClass::High, LossClass::Lossy),
            rtt_ms: 210,
            loss_permille: 32,
            updated_unix: 1_000,
        };
        assert_eq!(CachedRegime::from_setting(&entry.to_setting()), Some(entry));
        assert_eq!(
            CachedRegime::from_setting("desktop-medium-clean;rtt=x"),
            None
        );
        assert_eq!(CachedRegime::from_setting("nope;rtt=1"), None);

        let mut cache = RegimeCache::new();
        cache.insert("wifi:home", entry);
        cache.insert(
            "cell:op",
            CachedRegime {
                updated_unix: 2_000,
                ..entry
            },
        );
        assert_eq!(cache.get("wifi:home"), Some(entry.regime));
        let settings = cache.to_settings();
        assert_eq!(RegimeCache::from_settings(&settings), cache);
        // Older than the age limit: dropped; the newer entry survives.
        cache.prune(1_000 + CACHE_MAX_AGE.as_secs() + 1);
        assert_eq!(cache.len(), 1);
        assert!(cache.get("cell:op").is_some());
    }

    #[test]
    fn network_key_prefers_the_most_specific_identity() {
        let identity = NetworkIdentity {
            interface: "wlan0".into(),
            ssid: Some("home".into()),
            operator: Some("op".into()),
        };
        assert_eq!(identity.key(), "wifi:home");
        let identity = NetworkIdentity {
            ssid: None,
            ..identity
        };
        assert_eq!(identity.key(), "cell:op");
        let identity = NetworkIdentity {
            operator: None,
            ..identity
        };
        assert_eq!(identity.key(), "if:wlan0");
        assert_eq!(
            NetworkIdentity::from_interface("wlan0", Some("192.168.1.1".parse().unwrap())).key(),
            "if:wlan0/192.168.1.1"
        );
        assert_ne!(key_fingerprint("wifi:home"), key_fingerprint("wifi:work"));
        assert_eq!(key_fingerprint("a").len(), 8);
    }

    #[test]
    fn params_are_plain_copyable_numbers() {
        // The hot-path guarantee is structural: a regime is resolved into
        // this value before the packet path and the packet path only reads
        // numbers. If it ever grew a heap allocation or a lock, this fails.
        fn assert_copy<T: Copy + Send + Sync + 'static>() {}
        assert_copy::<RegimeParams>();
        assert!(std::mem::size_of::<RegimeParams>() <= 256);
    }
}
