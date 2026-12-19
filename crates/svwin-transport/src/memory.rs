//! One registry of memory owners (north-star B1, T379).
//!
//! Every long-lived allocation in the engine belongs to a named owner. The
//! owner declares a budget here, reports what it currently holds, and the
//! ledger aggregates the reports into one snapshot (`MemoryLedger::snapshot`,
//! logged by [`MemoryLedger::log_summary`]) together with the process RSS.
//!
//! Budgets are declared in [`OWNERS`] and mirrored in the memory report
//! (`docs/bench/1.5-memory-v2.md`) and in this crate's copy of its table
//! (`tests/data/memory-budget-table.md`); the
//! `memory_budget_table_matches_the_report` test fails when they drift apart,
//! so a new pool cannot appear in code without a documented bound (T330's
//! rule, extended from queues to every owner).
//!
//! Kinds:
//! - [`BudgetKind::Hard`] - enforced by construction (backpressure, count
//!   bound) and expected to return to its `resident` figure when idle.
//! - [`BudgetKind::Cache`] - bounded retention that is lazily filled and may
//!   stay warm while idle (TLS tickets, DNS answers).
//! - [`BudgetKind::Soft`] - a worst case that is counted but not enforced by
//!   one shared limit (per-socket floors under a growth budget).
//! - [`BudgetKind::Exception`] - deliberately outside a per-owner bound; the
//!   note says why and who really bounds it. Exceptions are visible, never
//!   silent.
//!
//! Charging is RAII where the owner hands out a resource ([`MemoryPermit`]):
//! a leaked charge is impossible because ownership *is* the accounting, the
//! same invariant the mux queue budget uses. Owners that hold a variable
//! amount in their own structure report it with [`Owner::set`].

use std::collections::HashMap;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// How a budget binds its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetKind {
    /// Enforced by construction; returns to `resident` when idle.
    Hard,
    /// Bounded retention, lazily filled, may stay warm while idle.
    Cache,
    /// Counted worst case without one shared enforcing limit.
    Soft,
    /// Bounded and documented, but not yet wired to a runtime counter: the
    /// gap is visible here instead of being assumed away.
    Declared,
    /// Explicitly outside a per-owner bound (see the note).
    Exception,
}

impl BudgetKind {
    /// Lower-case name used in logs and the report table.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hard => "hard",
            Self::Cache => "cache",
            Self::Soft => "soft",
            Self::Declared => "declared",
            Self::Exception => "exception",
        }
    }
}

/// One owner's declared budget.
#[derive(Debug)]
pub struct OwnerSpec {
    /// Stable name: the key every charge uses.
    pub owner: &'static str,
    /// Ceiling the owner must never exceed while the process runs, in bytes.
    /// For [`BudgetKind::Exception`] this is the best known bound or 0.
    pub hard: u64,
    /// Bytes the owner may keep when there is no work, in bytes.
    pub resident: u64,
    /// How the ceiling binds.
    pub kind: BudgetKind,
    /// Who frees the bytes (drop path, count bound, timer, ...).
    pub released_by: &'static str,
    /// Why the budget is what it is, or why there is an exception.
    pub note: &'static str,
}

const MIB: u64 = 1024 * 1024;
const KIB: u64 = 1_024;

/// Every memory owner of the engine, with its declared budget.
///
/// This table is the single source of truth for the numbers in
/// `docs/bench/1.5-memory-v2.md`. Add an owner here before charging it.
pub const OWNERS: &[OwnerSpec] = &[
    OwnerSpec {
        owner: "stack-rings",
        hard: 8 * MIB,
        resident: 0,
        kind: BudgetKind::Hard,
        released_by: "idle trim of the packet rings (1 s), drop of the stack",
        note: "4 TUN queues x (256 RX + 512 TX) slots x max(2 KiB, MTU+64); slots are \
               allocated on demand and returned after 1 s idle",
    },
    OwnerSpec {
        owner: "tcp-stream",
        hard: 32 * MIB,
        resident: 0,
        kind: BudgetKind::Hard,
        released_by: "stream chunk drop (RAII permit)",
        note: "TCP_STREAM_BUDGET shared by every stack->stream queue; backpressure closes \
               the window instead of growing",
    },
    OwnerSpec {
        owner: "tcp-socket-pool",
        hard: 4 * MIB,
        resident: 0,
        kind: BudgetKind::Hard,
        released_by: "pool drain after 1 s without reuse",
        note: "TCP_SOCKET_POOL_BYTES; whole closed sockets recycled during a burst",
    },
    OwnerSpec {
        owner: "tcp-socket-buf",
        hard: 160 * MIB,
        resident: 0,
        kind: BudgetKind::Soft,
        released_by: "TCP idle timeout / socket close",
        note: "32 MiB growth budget + 2 x 64 KiB floor x 1024 sockets (T330: the floor is \
               outside the growth budget)",
    },
    OwnerSpec {
        owner: "udp-queues",
        hard: 8 * MIB,
        resident: 0,
        kind: BudgetKind::Declared,
        released_by: "socket release after 60 s idle, queue drain",
        note: "UDP in/cmd queues 256 datagrams each plus 32-packet smoltcp socket queues; \
               the per-socket part is count-bounded by MAX_UDP_SOCKETS",
    },
    OwnerSpec {
        owner: "mux-inbound",
        hard: 8 * MIB,
        resident: 0,
        kind: BudgetKind::Hard,
        released_by: "QueuePermit drop (stream read or close)",
        note: "process-wide mux inbound queue budget (T204)",
    },
    OwnerSpec {
        owner: "tls-buffers",
        hard: 4 * MIB,
        resident: MIB,
        kind: BudgetKind::Hard,
        released_by: "pool cap; buffers are dropped beyond 16 idle",
        note: "64 KiB TLS record buffers; 16 idle kept for reuse, the rest returned",
    },
    OwnerSpec {
        owner: "tls-sessions",
        hard: 4 * MIB,
        resident: 4 * MIB,
        kind: BudgetKind::Cache,
        released_by: "TTL expiry, 128 endpoints, 8 tickets each",
        note: "TLS 1.3 ticket cache for resumption; persisted across restarts",
    },
    OwnerSpec {
        owner: "dns-cache",
        hard: 2 * MIB,
        resident: 2 * MIB,
        kind: BudgetKind::Cache,
        released_by: "TTL expiry, 1024 entries, network change",
        note: "answer cache plus the 512 KiB persistent file cap",
    },
    OwnerSpec {
        owner: "hello-templates",
        hard: 256 * KIB,
        resident: 256 * KIB,
        kind: BudgetKind::Cache,
        released_by: "8-entry LRU eviction",
        note: "ClientHello templates per endpoint+fingerprint",
    },
    OwnerSpec {
        owner: "routing-cache",
        hard: 2 * MIB,
        resident: 2 * MIB,
        kind: BudgetKind::Cache,
        released_by: "TTL (60 s), LRU at 8192 entries, geo generation change",
        note: "routing decisions; 8192 entries cost roughly 1-2 MiB (CacheStats.approx_bytes)",
    },
    OwnerSpec {
        owner: "preconnect",
        hard: 8 * MIB,
        resident: 0,
        kind: BudgetKind::Exception,
        released_by: "TTL (30 s), take, auto gate",
        note: "ready tunnels are sockets+TLS state charged to the transport owners; the \
               pool itself only holds the handles",
    },
    OwnerSpec {
        owner: "geo",
        hard: 0,
        resident: 0,
        kind: BudgetKind::Exception,
        released_by: "MADV_DONTNEED after index scan; process exit",
        note: "file-backed mmap: reclaimable, counted in RSS but not an anon owner; decoded \
               categories are bounded by the routing rules",
    },
    OwnerSpec {
        owner: "jemalloc",
        hard: 0,
        resident: 0,
        kind: BudgetKind::Exception,
        released_by: "decay (dirty/muzzy pages)",
        note: "allocator metadata and retained pages; decay returns them, the arena \
               high-water mark is not a pool",
    },
];

/// One owner's live state.
#[derive(Debug)]
pub struct Owner {
    spec: &'static OwnerSpec,
    /// Effective ceiling: the declared one unless an env override changed it.
    hard: AtomicU64,
    current: AtomicU64,
    peak: AtomicU64,
    /// Charges that pushed the owner over its declared ceiling.
    over_budget: AtomicU64,
}

impl Owner {
    /// Stable owner name.
    pub fn name(&self) -> &'static str {
        self.spec.owner
    }

    /// Declared budget of this owner.
    pub fn spec(&self) -> &'static OwnerSpec {
        self.spec
    }

    /// Effective ceiling in bytes (may be overridden at runtime).
    pub fn hard(&self) -> u64 {
        self.hard.load(Ordering::Relaxed)
    }

    /// Replaces the effective ceiling (an env override or a stack instance
    /// count the static table cannot know).
    pub fn set_hard(&self, bytes: u64) {
        self.hard.store(bytes, Ordering::Relaxed);
    }

    /// Bytes currently charged.
    pub fn current(&self) -> u64 {
        self.current.load(Ordering::Relaxed)
    }

    /// Highest bytes ever charged.
    pub fn peak(&self) -> u64 {
        self.peak.load(Ordering::Relaxed)
    }

    /// Charges that exceeded the ceiling.
    pub fn over_budget(&self) -> u64 {
        self.over_budget.load(Ordering::Relaxed)
    }

    /// Charges `bytes` and returns a permit that releases them on drop.
    pub fn charge(&'static self, bytes: usize) -> MemoryPermit {
        let bytes = bytes as u64;
        if bytes == 0 {
            return MemoryPermit {
                owner: None,
                bytes: 0,
            };
        }
        let now = self.current.fetch_add(bytes, Ordering::Relaxed) + bytes;
        self.peak.fetch_max(now, Ordering::Relaxed);
        if now > self.hard() {
            self.over_budget.fetch_add(1, Ordering::Relaxed);
        }
        MemoryPermit {
            owner: Some(self),
            bytes,
        }
    }

    /// Sets the current amount for gauge-style owners (pools, caches) that
    /// already keep their own structure.
    pub fn set(&self, bytes: usize) {
        let bytes = bytes as u64;
        self.current.store(bytes, Ordering::Relaxed);
        self.peak.fetch_max(bytes, Ordering::Relaxed);
        if bytes > self.hard() {
            self.over_budget.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn release(&self, bytes: u64) {
        self.current.fetch_sub(bytes, Ordering::Relaxed);
    }

    /// One row of a snapshot.
    pub fn snapshot(&self) -> OwnerSnapshot {
        OwnerSnapshot {
            owner: self.spec.owner,
            hard: self.hard(),
            resident: self.spec.resident,
            kind: self.spec.kind,
            current: self.current(),
            peak: self.peak(),
            over_budget: self.over_budget(),
        }
    }
}

/// One charge against an owner; dropping it frees the bytes.
#[derive(Debug)]
pub struct MemoryPermit {
    owner: Option<&'static Owner>,
    bytes: u64,
}

impl MemoryPermit {
    /// Bytes this permit holds.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl Drop for MemoryPermit {
    fn drop(&mut self) {
        if let Some(owner) = self.owner {
            owner.release(self.bytes);
        }
    }
}

/// One owner's row in a [`LedgerSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerSnapshot {
    /// Stable owner name.
    pub owner: &'static str,
    /// Effective ceiling.
    pub hard: u64,
    /// Bytes expected to stay resident when idle.
    pub resident: u64,
    /// How the ceiling binds.
    pub kind: BudgetKind,
    /// Bytes currently charged.
    pub current: u64,
    /// Highest bytes ever charged.
    pub peak: u64,
    /// Charges above the ceiling.
    pub over_budget: u64,
}

/// Whole-process view: every owner plus RSS.
#[derive(Debug, Clone, Default)]
pub struct LedgerSnapshot {
    /// Owners in registry order.
    pub owners: Vec<OwnerSnapshot>,
    /// Current RSS of the process, when the platform exposes it.
    pub rss: Option<u64>,
}

impl LedgerSnapshot {
    /// Sum of what every owner holds now.
    pub fn total_current(&self) -> u64 {
        self.owners.iter().map(|owner| owner.current).sum()
    }

    /// Sum of the effective ceilings.
    pub fn total_hard(&self) -> u64 {
        self.owners.iter().map(|owner| owner.hard).sum()
    }

    /// Sum of the expected idle retention of `Hard` owners.
    pub fn hard_resident(&self) -> u64 {
        self.owners
            .iter()
            .filter(|owner| owner.kind == BudgetKind::Hard)
            .map(|owner| owner.resident)
            .sum()
    }

    /// One owner by name.
    pub fn owner(&self, name: &str) -> Option<&OwnerSnapshot> {
        self.owners.iter().find(|owner| owner.owner == name)
    }
}

struct Ledger {
    owners: Vec<Owner>,
    index: HashMap<&'static str, usize>,
}

static LEDGER: LazyLock<MemoryLedger> = LazyLock::new(MemoryLedger::new);

/// The process-wide ledger.
pub fn ledger() -> &'static MemoryLedger {
    &LEDGER
}

/// Registry handle: owns the [`OWNERS`] table and answers lookups.
pub struct MemoryLedger {
    inner: Ledger,
}

impl MemoryLedger {
    fn new() -> Self {
        let mut owners = Vec::with_capacity(OWNERS.len());
        let mut index = HashMap::with_capacity(OWNERS.len());
        for (position, spec) in OWNERS.iter().enumerate() {
            index.insert(spec.owner, position);
            owners.push(Owner {
                spec,
                hard: AtomicU64::new(spec.hard),
                current: AtomicU64::new(0),
                peak: AtomicU64::new(0),
                over_budget: AtomicU64::new(0),
            });
        }
        Self {
            inner: Ledger { owners, index },
        }
    }

    /// Owner by name, `None` when the name was never declared.
    pub fn owner(&self, name: &str) -> Option<&'static Owner> {
        let ledger: &'static Ledger = &LEDGER.inner;
        let position = *ledger.index.get(name)?;
        Some(&ledger.owners[position])
    }

    /// Owner by name; a name that is not in [`OWNERS`] is a programming
    /// error and panics in every build (the table is the contract).
    pub fn must_owner(&self, name: &str) -> &'static Owner {
        self.owner(name)
            .unwrap_or_else(|| panic!("memory owner {name:?} is not declared in memory::OWNERS"))
    }

    /// Charges `bytes` to `name` (see [`Owner::charge`]).
    pub fn charge(&self, name: &str, bytes: usize) -> MemoryPermit {
        self.must_owner(name).charge(bytes)
    }

    /// Sets the current amount of a gauge-style owner.
    pub fn set(&self, name: &str, bytes: usize) {
        self.must_owner(name).set(bytes);
    }

    /// Snapshot of every owner plus RSS.
    pub fn snapshot(&self) -> LedgerSnapshot {
        LedgerSnapshot {
            owners: self.inner.owners.iter().map(Owner::snapshot).collect(),
            rss: rss_bytes(),
        }
    }

    /// Logs one summary line per non-empty owner and the totals.
    pub fn log_summary(&self, context: &str) {
        let snapshot = self.snapshot();
        let mut parts = Vec::new();
        for owner in &snapshot.owners {
            if owner.current == 0 && owner.peak == 0 {
                continue;
            }
            parts.push(format!(
                "{}={}/{}KiB(peak {}KiB{})",
                owner.owner,
                owner.current / 1024,
                owner.hard / 1024,
                owner.peak / 1024,
                if owner.over_budget > 0 {
                    format!(", over {}", owner.over_budget)
                } else {
                    String::new()
                }
            ));
        }
        log::info!(
            "memory[{context}]: rss {}KiB, owners {}KiB/{}KiB ({})",
            snapshot.rss.unwrap_or(0) / 1024,
            snapshot.total_current() / 1024,
            snapshot.total_hard() / 1024,
            if parts.is_empty() {
                "none charged".to_owned()
            } else {
                parts.join(" ")
            }
        );
    }
}

/// Resident set size of this process in bytes, `None` off Linux.
pub fn rss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let rollup = std::fs::read_to_string("/proc/self/smaps_rollup").ok()?;
        for line in rollup.lines() {
            if let Some(value) = line.strip_prefix("Rss:") {
                let kib: u64 = value.trim().trim_end_matches("kB").trim().parse().ok()?;
                return Some(kib * 1024);
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Renders a byte count the way the report table spells it (`8 MiB`,
/// `256 KiB`, `0`). Used by the doc-consistency test.
pub fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        "0".to_owned()
    } else if bytes.is_multiple_of(MIB) {
        format!("{} MiB", bytes / MIB)
    } else if bytes.is_multiple_of(KIB) {
        format!("{} KiB", bytes / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The report table, rendered from [`OWNERS`]; the test below requires it
    /// verbatim in the crate's fixture and in the internal report, when the
    /// checkout has one.
    fn expected_table() -> String {
        let mut table = String::from(
            "| owner | hard | resident | kind | released by |\n|---|---:|---:|---|---|\n",
        );
        for spec in OWNERS {
            table.push_str(&format!(
                "| `{}` | {} | {} | {} | {} |\n",
                spec.owner,
                format_bytes(spec.hard),
                format_bytes(spec.resident),
                spec.kind.as_str(),
                spec.released_by
            ));
        }
        table
    }

    #[test]
    fn owner_names_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for spec in OWNERS {
            assert!(seen.insert(spec.owner), "duplicate owner {:?}", spec.owner);
        }
    }

    #[test]
    fn hard_owners_fit_the_idle_target() {
        // North-star B1: idle RSS <= 5-6 MiB. `Hard` owners are the ones that
        // must return to their resident figure; caches and exceptions are
        // counted separately and are visible in the report.
        let snapshot = ledger().snapshot();
        assert!(
            snapshot.hard_resident() <= 6 * MIB,
            "hard owners keep {} bytes resident, over the 6 MiB idle target",
            snapshot.hard_resident()
        );
    }

    #[test]
    fn everything_fits_the_active_ceiling() {
        // Active ceiling: what the process may hold with 1000 flows and bulk.
        // Includes the socket floor (160 MiB) with headroom.
        let snapshot = ledger().snapshot();
        assert!(
            snapshot.total_hard() <= 256 * MIB,
            "declared budgets sum to {} bytes, over the 256 MiB ceiling",
            snapshot.total_hard()
        );
    }

    #[test]
    fn exceptions_are_justified() {
        for spec in OWNERS
            .iter()
            .filter(|spec| spec.kind == BudgetKind::Exception)
        {
            assert!(
                spec.note.len() > 40,
                "exception {:?} needs a real justification",
                spec.owner
            );
        }
    }

    #[test]
    fn memory_budget_table_matches_the_report() {
        let expected = expected_table();
        // The public mirror has no `docs/`: the crate carries the table the
        // report must contain, so this test compiles and runs from the
        // crate's own files alone.
        let fixture = include_str!("../tests/data/memory-budget-table.md");
        assert_eq!(
            fixture.trim_end(),
            expected.trim_end(),
            "tests/data/memory-budget-table.md is out of date; expected table:\n{expected}"
        );
        // A full checkout also has the internal report. Check it when it is
        // there (path presence, no build-time dependency); the public mirror
        // simply does not have the path.
        let report = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/bench/1.5-memory-v2.md");
        match std::fs::read_to_string(&report) {
            Ok(text) => assert!(
                text.contains(&expected),
                "{} is out of date; expected table:\n{expected}",
                report.display()
            ),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => panic!("cannot read {}: {err}", report.display()),
        }
    }

    #[test]
    fn charge_and_release_are_raii() {
        // `geo` is declared but never charged by this crate, so parallel
        // tests cannot move the numbers this test observes.
        let owner = ledger().must_owner("geo");
        let before = owner.current();
        {
            let _permit = owner.charge(4096);
            assert_eq!(owner.current(), before + 4096);
        }
        assert_eq!(owner.current(), before);
    }

    #[test]
    fn over_budget_is_counted_not_hidden() {
        let owner = ledger().must_owner("jemalloc");
        let before = owner.over_budget();
        let _permit = owner.charge(1);
        assert!(owner.over_budget() > before);
    }

    #[test]
    fn format_bytes_matches_the_table_spelling() {
        assert_eq!(format_bytes(0), "0");
        assert_eq!(format_bytes(8 * MIB), "8 MiB");
        assert_eq!(format_bytes(256 * KIB), "256 KiB");
        assert_eq!(format_bytes(1000), "1000 B");
    }
}
