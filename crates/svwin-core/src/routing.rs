//! MVP routing engine: ordered rules over domain, IP, port, network, app uid
//! and sniffed application protocol.
//!
//! # Matching model
//!
//! Rules are evaluated in declaration order: the first rule that matches wins.
//! Within one rule the matchers of the same kind are OR-ed ([`Rule::domain`],
//! [`Rule::ip`], [`Rule::protocol`]) and different kinds are AND-ed: a flow
//! must satisfy every non-empty matcher of the rule. A flow that matches no
//! rule gets [`RoutingTable::default_tag`].
//!
//! Domain matching follows the usual proxy semantics:
//!
//! - [`DomainRule::Exact`] matches the whole name, case-insensitively;
//! - [`DomainRule::Suffix`] matches the name itself and any subdomain, on label
//!   boundaries (`example.com` matches `a.example.com`, never `notexample.com`);
//! - [`DomainRule::Keyword`] matches a case-insensitive substring;
//! - [`DomainRule::Regex`] matches the pattern (Xray `regexp:`) against the
//!   normalized name.
//!
//! Trailing dots are stripped; names are expected in ASCII/punycode form.
//!
//! # Data structures and complexity
//!
//! - Domains are indexed twice at build time: a reversed-label trie for suffix
//!   rules and a hash map for exact rules. Looking a name up costs `O(L)` for
//!   the `L` labels plus one Aho-Corasick scan of the name for keyword rules.
//! - IP rules become ranges sorted by start with a prefix-max of range ends:
//!   a lookup is a binary search plus a backwards scan bounded by the ranges
//!   that can contain the address, `O(log N + overlap)` per address family.
//!   GeoIP categories instead merge their ranges into disjoint intervals at
//!   load time, so membership is a plain binary search. Rules with only a
//!   port/network/uid selector are indexed by port range.
//! - `match_flow` first collects candidate rule ids from those indexes into a
//!   fixed-size inline buffer, sorts them (`O(C log C)` for `C` candidates) and
//!   checks them in priority order. Geo-gated rules are checked per matching
//!   category (one lookup per distinct code) and can only lower the first
//!   match, so they never overflow the buffer. If more than `INLINE_CANDIDATES`
//!   indexed rules match a single flow, it falls back to a linear scan
//!   (`O(R)`); this keeps the result correct without allocating on the hot
//!   path.
//! - Geo categories are answered by merged indexes in [`GeoData`]: every
//!   loaded GeoSite category shares one hash table of suffix/exact entries,
//!   one keyword automaton and one regex prefilter, and every GeoIP category
//!   shares one interval index. One domain/IP probe therefore yields the set
//!   of matching categories, and the rule walk tests set membership instead
//!   of running a lookup per category. A rule that passes is still verified by
//!   the exact matcher, so the merged answer only prunes. The indexes rebuild
//!   when a category generation changes, on the thread that loads it; a flow
//!   never blocks on a rebuild (it falls back to exact checks).
//! - Decisions are cached: `(domain, ip, port, network, uid) -> rule id` with
//!   a TTL and an LRU bound (see [`CacheConfig`]). A cache hit costs one hash
//!   lookup of a borrowed key — no allocation and no rule probing. The cache
//!   is dropped when the geo data generation changes (a category was loaded
//!   through a shared [`GeoData`] clone after decisions were cached).
//!
//! # Geo data
//!
//! [`GeoData`] reads the v2ray `geoip.dat`/`geosite.dat` protobuf format
//! directly with a small hand-written wire-format reader instead of pulling in
//! `prost`: the schema is four nested messages, so the parser is cheaper than
//! the dependency. Only the fields we need are decoded, unknown fields are
//! skipped.
//!
//! Files are opened lazily: [`GeoData::from_paths`] does no I/O, the first
//! lookup memory-maps the file, scans the mapping once to index category
//! codes, and only the requested categories are decoded (from mapping slices,
//! zero-copy) and cached in memory. On Unix the pages the index scan and
//! each category decode touched are handed back with `MADV_DONTNEED`
//! afterwards, so a 28 MiB pair of `.dat` files does not sit in RSS just
//! because two categories were preloaded; the pages fault back from the
//! page cache if another category is decoded later. A geosite category is
//! stored as one text arena plus small entries (a sorted suffix list, a
//! sorted exact list, keyword and regex lists), so a category with hundreds
//! of thousands of domains costs a few megabytes instead of a trie node per
//! label. Domains keep their v2ray attributes (`cn`, `ads`, ...) as a
//! bitmask and `geosite:code@attr` filters on them, like Xray.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::cmp::Ordering;
use std::collections::VecDeque;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

use ipnet::IpNet;
use rapidhash::fast::RapidHasher;
use rapidhash::{HashMapExt, RapidHashMap};
use regex::{Regex, RegexSet};
use thiserror::Error;

/// Inline candidate capacity; documented in the module-level complexity notes.
const INLINE_CANDIDATES: usize = 64;

// Linear-scan fallbacks taken on this thread (tests only): a geo-heavy
// table must stay on the candidate path.
#[cfg(test)]
thread_local! {
    static LINEAR_FALLBACKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// L4 protocol of a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Network {
    #[default]
    Tcp,
    Udp,
}

/// How the router treats a flow whose domain is known but whose IP is not.
///
/// Mirrors Xray's `routing.domainStrategy`:
///
/// - [`DomainStrategy::AsIs`]: match with whatever the flow carries;
/// - [`DomainStrategy::IpIfNonMatch`]: if no rule matches on the domain,
///   resolve it to an address and run the rules again;
/// - [`DomainStrategy::IpOnDemand`]: an IP matcher may resolve the domain
///   during the first pass, not only as a fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DomainStrategy {
    #[default]
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

impl DomainStrategy {
    /// Xray semantics: unknown names fall back to `AsIs`.
    pub fn from_config(value: Option<&str>) -> Self {
        match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("ipifnonmatch") => Self::IpIfNonMatch,
            Some("ipondemand") => Self::IpOnDemand,
            _ => Self::AsIs,
        }
    }
}

/// Everything the router knows about one flow.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FlowMeta {
    pub domain: Option<String>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub network: Network,
    pub app_uid: Option<u32>,
    /// Application protocol recovered by sniffing (`tls`, `http1`,
    /// `bittorrent`, …); `None` when the flow was not sniffed or nothing was
    /// recognized. `protocol:` routing rules match on it.
    pub protocol: Option<String>,
}

/// One domain matcher inside a [`Rule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainRule {
    Exact(String),
    Suffix(String),
    Keyword(String),
    Regex(RegexRule),
}

/// A compiled `regexp:` matcher.
///
/// Equality compares the pattern text, not the compiled automaton, so a rule
/// table stays comparable and cloneable like every other matcher.
#[derive(Debug, Clone)]
pub struct RegexRule {
    pattern: String,
    regex: Regex,
}

impl RegexRule {
    /// Compiles `pattern` with the RE2-style `regex` syntax Xray uses.
    ///
    /// # Errors
    ///
    /// The underlying [`regex::Error`] for an invalid pattern.
    pub fn new(pattern: impl Into<String>) -> Result<Self, regex::Error> {
        let pattern = pattern.into();
        let regex = Regex::new(&pattern)?;
        Ok(Self { pattern, regex })
    }

    /// The pattern as written in the configuration.
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    fn is_match(&self, domain: &str) -> bool {
        self.regex.is_match(domain)
    }
}

impl PartialEq for RegexRule {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}

impl Eq for RegexRule {}

/// One IP matcher inside a [`Rule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpRule {
    pub cidr: IpNet,
    pub port: Option<RangeInclusive<u16>>,
}

/// One routing rule. Empty matcher lists are ignored; populated ones must all
/// match the flow (see the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub domain: Vec<DomainRule>,
    pub ip: Vec<IpRule>,
    /// GeoSite category codes (`geosite:cn`), resolved against
    /// [`RoutingTable::geo`] at match time.
    pub geo_domain: Vec<String>,
    /// GeoIP category codes (`geoip:cn`), resolved against
    /// [`RoutingTable::geo`] at match time.
    pub geo_ip: Vec<String>,
    /// Sniffed application protocols (`protocol` in Xray), OR-ed. Entries
    /// match by prefix in both directions, like Xray's `StringList.Contains`:
    /// `http` covers `http1`/`http2`.
    pub protocol: Vec<String>,
    pub port: Option<RangeInclusive<u16>>,
    pub network: Option<Network>,
    pub app_uid: Option<Vec<u32>>,
    pub outbound_tag: String,
}

/// Ordered rule table with pre-built domain/IP indexes.
///
/// Build it with [`RoutingTable::new`]. The public fields mirror the config
/// model, but mutating `rules` after the first match makes the cached index
/// (and the decision cache) stale: build a new table instead.
#[derive(Debug, Clone)]
pub struct RoutingTable {
    pub rules: Vec<Rule>,
    pub default_tag: String,
    pub geo: Option<GeoData>,
    index: OnceLock<RuleIndex>,
    decisions: Arc<DecisionCache>,
}

impl RoutingTable {
    /// Builds a table and compiles its indexes eagerly.
    pub fn new(rules: Vec<Rule>, default_tag: impl Into<String>, geo: Option<GeoData>) -> Self {
        Self::new_with_cache(rules, default_tag, geo, CacheConfig::default())
    }

    /// Like [`RoutingTable::new`], with an explicit decision-cache config.
    pub fn new_with_cache(
        rules: Vec<Rule>,
        default_tag: impl Into<String>,
        geo: Option<GeoData>,
        cache: CacheConfig,
    ) -> Self {
        // Patterns are normalized once here, so the per-flow rule check never
        // re-lowercases them.
        let rules: Vec<Rule> = rules
            .into_iter()
            .map(|mut rule| {
                for pattern in &mut rule.domain {
                    match pattern {
                        DomainRule::Exact(value)
                        | DomainRule::Suffix(value)
                        | DomainRule::Keyword(value) => {
                            *value = normalize_domain(value).into_owned();
                        }
                        // The regex is compiled over the raw text; matching
                        // normalizes the name, not the pattern.
                        DomainRule::Regex(_) => {}
                    }
                }
                rule
            })
            .collect();
        let index = OnceLock::from(RuleIndex::build(&rules, geo.as_ref()));
        Self {
            rules,
            default_tag: default_tag.into(),
            geo,
            index,
            decisions: Arc::new(DecisionCache::new(cache)),
        }
    }

    /// Category counters of the loaded geo data, `None` without geo data.
    pub fn geo_stats(&self) -> Option<GeoStats> {
        self.geo.as_ref().map(GeoData::stats)
    }

    /// Decision-cache counters and bound.
    pub fn decision_cache_stats(&self) -> CacheStats {
        self.decisions.stats()
    }

    /// Returns the outbound tag for the flow: the first matching rule, or the
    /// default tag.
    pub fn match_flow(&self, flow: &FlowMeta) -> &str {
        self.match_flow_opt(flow).unwrap_or(&self.default_tag)
    }

    /// Like [`RoutingTable::match_flow`], but `None` when no rule matched:
    /// the caller can then retry with more flow information instead of
    /// accepting the default route.
    pub fn match_flow_opt(&self, flow: &FlowMeta) -> Option<&str> {
        self.match_parts(
            flow.domain.as_deref(),
            flow.dst_ip,
            flow.dst_port,
            flow.network,
            flow.app_uid,
            flow.protocol.as_deref(),
        )
    }

    /// [`RoutingTable::match_flow_opt`] over borrowed parts: no `FlowMeta`
    /// clone (and no domain `String` allocation) on the routing path.
    #[allow(clippy::too_many_arguments)]
    pub fn match_parts(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
        network: Network,
        app_uid: Option<u32>,
        protocol: Option<&str>,
    ) -> Option<&str> {
        // Xray's matchers go through Go's `IPNet.Contains`, which turns an
        // IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) into the IPv4 address
        // with `To4` before matching. Doing the same keeps a v4 rule (for
        // example a REJECT for a private range) from being bypassed by the
        // mapped spelling, and keeps both spellings one cache entry.
        let ip = ip.map(normalize_match_ip);
        let domain = domain.map(normalize_domain);
        let generation = self.geo.as_ref().map_or(0, GeoData::generation);
        let key = CacheKeyRef {
            domain: domain.as_deref().unwrap_or(""),
            has_domain: domain.is_some(),
            ip,
            port,
            network,
            app_uid,
            protocol,
        };
        let hash = key_hash(
            key.domain,
            key.has_domain,
            key.ip,
            key.port,
            key.network,
            key.app_uid,
            key.protocol,
        );
        if let Some(decision) = self.decisions.get(&key, hash, generation) {
            return decision
                .and_then(|id| self.rules.get(id).map(|rule| rule.outbound_tag.as_str()));
        }
        let id = self.match_id(
            domain.as_deref(),
            ip,
            port,
            network,
            app_uid,
            protocol,
            generation,
        );
        self.decisions.insert(key, hash, generation, id);
        id.and_then(|id| self.rules.get(id).map(|rule| rule.outbound_tag.as_str()))
    }

    /// Uncached decision: id of the first matching rule, if any.
    #[allow(clippy::too_many_arguments)]
    fn match_id(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
        network: Network,
        app_uid: Option<u32>,
        protocol: Option<&str>,
        generation: u64,
    ) -> Option<usize> {
        let index = self
            .index
            .get_or_init(|| RuleIndex::build(&self.rules, self.geo.as_ref()));
        let mut candidates = Candidates::new();
        // Lazily built merged-category sets: only flows that reach a geo
        // matcher pay for them, and the exact checks stay the oracle.
        let site_matches = OnceCell::new();
        let ip_matches = OnceCell::new();
        for &id in &index.bare_always {
            candidates.push(id);
        }
        index
            .bare_port
            .for_each_match(u128::from(port), |id| candidates.push(*id));
        if let Some(domain) = domain {
            index
                .domains
                .for_each_match(domain, |id| candidates.push(*id));
        }
        if let Some(ip) = ip {
            index.for_each_ip(ip, |id| candidates.push(*id));
        }

        if candidates.overflowed {
            return self.match_linear(
                domain,
                ip,
                port,
                network,
                app_uid,
                protocol,
                &site_matches,
                &ip_matches,
            );
        }

        let ids = &mut candidates.inline[..candidates.len];
        ids.sort_unstable();
        let mut previous = None;
        let mut best = None;
        for &id in ids.iter() {
            if previous == Some(id) {
                continue;
            }
            previous = Some(id);
            if self.rule_matches(
                id,
                domain,
                ip,
                port,
                network,
                app_uid,
                protocol,
                &site_matches,
                &ip_matches,
            ) {
                best = Some(id);
                break;
            }
        }

        // Geo-gated rules are checked once per matching category, not once
        // per rule, and can only lower the answer. Category lists are ordered
        // by their smallest rule id, so the walk stops as soon as no category
        // can beat `best` (T332/D3): hundreds of `geoip:` rules cost one
        // range lookup per code instead of a linear scan of the whole table.
        let Some(geo) = self.geo.as_ref() else {
            return best;
        };
        if let Some(domain_name) = domain {
            for entry in &index.geo_domain {
                if best.is_some_and(|best| entry.min_id() >= best) {
                    break;
                }
                let matched = match site_matches
                    .get_or_init(|| geo.geosite_matches(domain_name))
                    .contains(entry.hash)
                {
                    Some(matched) => matched,
                    None => geo.geosite_match(domain_name, &entry.code),
                };
                if !matched {
                    continue;
                }
                for &id in &entry.rules {
                    if best.is_some_and(|best| id >= best) {
                        continue;
                    }
                    if self.rule_matches(
                        id,
                        domain,
                        ip,
                        port,
                        network,
                        app_uid,
                        protocol,
                        &site_matches,
                        &ip_matches,
                    ) {
                        best = Some(id);
                    }
                }
            }
        }
        if let Some(address) = ip {
            let fresh = generation == index.geo_generation;
            for entry in &index.geo_ip {
                if best.is_some_and(|best| entry.min_id() >= best) {
                    break;
                }
                let matched = match &entry.ip_set {
                    // The category is already decoded and unchanged: the set
                    // answers directly (no lock, no code hash). A `!`
                    // complement cannot be read off "contains".
                    Some(set) if fresh && !entry.exact => set.matches(address),
                    _ => match ip_matches
                        .get_or_init(|| geo.geoip_matches(address))
                        .contains(entry.hash)
                    {
                        Some(matched) if !entry.exact => matched,
                        _ => geo.geoip_match(address, &entry.code),
                    },
                };
                if !matched {
                    continue;
                }
                for &id in &entry.rules {
                    if best.is_some_and(|best| id >= best) {
                        continue;
                    }
                    if self.rule_matches(
                        id,
                        domain,
                        ip,
                        port,
                        network,
                        app_uid,
                        protocol,
                        &site_matches,
                        &ip_matches,
                    ) {
                        best = Some(id);
                    }
                }
            }
        }
        best
    }

    /// Whether rule `id` fully matches the flow (candidates are only hints).
    #[allow(clippy::too_many_arguments)]
    fn rule_matches(
        &self,
        id: usize,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
        network: Network,
        app_uid: Option<u32>,
        protocol: Option<&str>,
        site_matches: &OnceCell<CategoryMatches>,
        ip_matches: &OnceCell<CategoryMatches>,
    ) -> bool {
        self.rules.get(id).is_some_and(|rule| {
            rule.matches(
                domain,
                ip,
                port,
                network,
                app_uid,
                protocol,
                self.geo.as_ref(),
                site_matches,
                ip_matches,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn match_linear(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
        network: Network,
        app_uid: Option<u32>,
        protocol: Option<&str>,
        site_matches: &OnceCell<CategoryMatches>,
        ip_matches: &OnceCell<CategoryMatches>,
    ) -> Option<usize> {
        #[cfg(test)]
        LINEAR_FALLBACKS.with(|count| count.set(count.get() + 1));
        self.rules.iter().position(|rule| {
            rule.matches(
                domain,
                ip,
                port,
                network,
                app_uid,
                protocol,
                self.geo.as_ref(),
                site_matches,
                ip_matches,
            )
        })
    }
}

/// Configuration of the routing decision cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    /// Maximum cached decisions; `0` disables the cache. At the default of
    /// 8192 entries the cache costs roughly 1–2 MiB.
    pub capacity: usize,
    /// A decision older than this is recomputed on next use. Zero disables
    /// expiry (entries then live until eviction or a geo generation change).
    pub ttl: Duration,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            capacity: 8192,
            ttl: Duration::from_secs(60),
        }
    }
}

/// Counters and size of the decision cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub len: usize,
    pub capacity: usize,
    /// Approximate resident bytes of keys, slots and the hash table.
    pub approx_bytes: usize,
}

/// Longest domain the decision cache stores.
///
/// A real domain name is at most 255 bytes (DNS, SOCKS request, fake-IP
/// mapping), while a sniffed Host/SNI value is bounded only by the sniffer's
/// buffer (tens of KiB). The cache is bounded by entry count, not bytes, so
/// storing such a name whole would multiply its documented 1–2 MiB footprint
/// by a hundred. Longer flows skip the cache and match through the rules.
const MAX_CACHED_DOMAIN: usize = 255;

/// Bounded TTL/LRU cache of routing decisions, keyed by borrowed flow parts.
///
/// The map key is `(domain, ip, port, network, uid)`; a lookup borrows the
/// domain instead of allocating an owned key — allocation happens only when
/// a miss inserts a new entry. Values are rule ids (`None` = no rule
/// matched), so a hit returns a tag borrowed from the table itself.
#[derive(Debug)]
struct DecisionCache {
    config: CacheConfig,
    inner: Mutex<DecisionInner>,
}

#[derive(Debug)]
struct DecisionInner {
    /// 64-bit key hash -> head slot of that hash's chain (`NIL_SLOT` when the
    /// chain is empty). A borrowed probe computes the hash without allocating
    /// an owned key; collisions are resolved by comparing the full stored key
    /// while walking the chain.
    map: RapidHashMap<u64, usize>,
    slots: Vec<Option<DecisionSlot>>,
    free: Vec<usize>,
    /// Ends of the doubly-linked LRU list over slot indices (MRU at `head`).
    head: usize,
    tail: usize,
    len: usize,
    hits: u64,
    misses: u64,
    generation: u64,
}

const NIL_SLOT: usize = usize::MAX;

#[derive(Debug)]
struct DecisionSlot {
    key: DecisionKey,
    hash: u64,
    decision: Option<usize>,
    inserted_at: Instant,
    /// Next slot with the same hash, `NIL_SLOT` at the end of the chain. The
    /// chain is intrusive instead of a `Vec` per hash: one allocation per
    /// cached decision less, and the slots stay contiguous.
    next_hash: usize,
    prev: usize,
    next: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecisionKey {
    domain: Box<str>,
    has_domain: bool,
    ip: Option<IpAddr>,
    port: u16,
    network: Network,
    app_uid: Option<u32>,
    protocol: Option<Box<str>>,
}

/// Borrowed cache key: hashes and compares exactly like [`DecisionKey`].
struct CacheKeyRef<'a> {
    domain: &'a str,
    has_domain: bool,
    ip: Option<IpAddr>,
    port: u16,
    network: Network,
    app_uid: Option<u32>,
    protocol: Option<&'a str>,
}

#[allow(clippy::too_many_arguments)]
fn hash_decision_key<H: Hasher>(
    state: &mut H,
    domain: &str,
    has_domain: bool,
    ip: Option<IpAddr>,
    port: u16,
    network: Network,
    app_uid: Option<u32>,
    protocol: Option<&str>,
) {
    domain.hash(state);
    has_domain.hash(state);
    ip.hash(state);
    port.hash(state);
    network.hash(state);
    app_uid.hash(state);
    protocol.hash(state);
}

#[allow(clippy::too_many_arguments)]
fn key_hash(
    domain: &str,
    has_domain: bool,
    ip: Option<IpAddr>,
    port: u16,
    network: Network,
    app_uid: Option<u32>,
    protocol: Option<&str>,
) -> u64 {
    let mut hasher = RapidHasher::default();
    hash_decision_key(
        &mut hasher,
        domain,
        has_domain,
        ip,
        port,
        network,
        app_uid,
        protocol,
    );
    hasher.finish()
}

fn key_matches(key: &DecisionKey, probe: &CacheKeyRef<'_>) -> bool {
    key.domain.as_ref() == probe.domain
        && key.has_domain == probe.has_domain
        && key.ip == probe.ip
        && key.port == probe.port
        && key.network == probe.network
        && key.app_uid == probe.app_uid
        && key.protocol.as_deref() == probe.protocol
}

impl DecisionCache {
    fn new(config: CacheConfig) -> Self {
        Self {
            config,
            inner: Mutex::new(DecisionInner {
                map: RapidHashMap::with_capacity(config.capacity.min(1024)),
                slots: Vec::new(),
                free: Vec::new(),
                head: NIL_SLOT,
                tail: NIL_SLOT,
                len: 0,
                hits: 0,
                misses: 0,
                generation: 0,
            }),
        }
    }

    /// Cached decision for `key`, if present and fresh. `None` (the outer
    /// one) means "not cached"; `Some(None)` is a cached no-match.
    fn get(&self, key: &CacheKeyRef<'_>, hash: u64, generation: u64) -> Option<Option<usize>> {
        if self.config.capacity == 0 || key.domain.len() > MAX_CACHED_DOMAIN {
            return None;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.generation != generation {
            inner.clear(generation);
            inner.misses += 1;
            return None;
        }
        let Some(slot) = inner.find(hash, key) else {
            inner.misses += 1;
            return None;
        };
        let expired = !self.config.ttl.is_zero()
            && inner.slots[slot]
                .as_ref()
                .is_some_and(|entry| entry.inserted_at.elapsed() >= self.config.ttl);
        if expired {
            inner.remove(slot);
            inner.misses += 1;
            return None;
        }
        let decision = inner.slots[slot].as_ref().expect("slot in map").decision;
        inner.touch(slot);
        inner.hits += 1;
        Some(decision)
    }

    fn insert(&self, key: CacheKeyRef<'_>, hash: u64, generation: u64, decision: Option<usize>) {
        if self.config.capacity == 0 || key.domain.len() > MAX_CACHED_DOMAIN {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if inner.generation != generation {
            inner.clear(generation);
        }
        // Update an existing entry in place: no owned key is built (and no
        // allocation made) for a flow the cache already knows.
        if let Some(slot) = inner.find(hash, &key) {
            if let Some(entry) = &mut inner.slots[slot] {
                entry.decision = decision;
                entry.inserted_at = Instant::now();
            }
            inner.touch(slot);
            return;
        }
        while inner.len >= self.config.capacity {
            let victim = inner.tail;
            if victim == NIL_SLOT {
                break;
            }
            inner.remove(victim);
        }
        let owned = DecisionKey {
            domain: key.domain.into(),
            has_domain: key.has_domain,
            ip: key.ip,
            port: key.port,
            network: key.network,
            app_uid: key.app_uid,
            protocol: key.protocol.map(Into::into),
        };
        let entry = DecisionSlot {
            key: owned,
            hash,
            decision,
            inserted_at: Instant::now(),
            next_hash: NIL_SLOT,
            prev: NIL_SLOT,
            next: NIL_SLOT,
        };
        let slot = match inner.free.pop() {
            Some(slot) => {
                inner.slots[slot] = Some(entry);
                slot
            }
            None => {
                inner.slots.push(Some(entry));
                inner.slots.len() - 1
            }
        };
        let head = inner.map.insert(hash, slot).unwrap_or(NIL_SLOT);
        if let Some(entry) = &mut inner.slots[slot] {
            entry.next_hash = head;
        }
        inner.len += 1;
        inner.push_front(slot);
    }

    fn stats(&self) -> CacheStats {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        // Slots hold the key once; the map adds one entry per key. Count the
        // domain bytes once per live entry plus the table overhead.
        let mut bytes = inner.map.capacity() * (std::mem::size_of::<(u64, usize)>());
        bytes += inner.slots.capacity() * std::mem::size_of::<Option<DecisionSlot>>();
        for slot in inner.slots.iter().flatten() {
            bytes += slot.key.domain.len();
        }
        CacheStats {
            hits: inner.hits,
            misses: inner.misses,
            len: inner.len,
            capacity: self.config.capacity,
            approx_bytes: bytes,
        }
    }
}

impl DecisionInner {
    /// Slot of the entry matching `key` under `hash`, walking that hash's
    /// chain (short: collisions are rare and resolved by full key compare).
    fn find(&self, hash: u64, key: &CacheKeyRef<'_>) -> Option<usize> {
        let mut slot = self.map.get(&hash).copied().unwrap_or(NIL_SLOT);
        while slot != NIL_SLOT {
            let entry = self.slots[slot].as_ref()?;
            if key_matches(&entry.key, key) {
                return Some(slot);
            }
            slot = entry.next_hash;
        }
        None
    }

    fn clear(&mut self, generation: u64) {
        self.map.clear();
        self.slots.clear();
        self.free.clear();
        self.head = NIL_SLOT;
        self.tail = NIL_SLOT;
        self.len = 0;
        self.generation = generation;
    }

    fn touch(&mut self, slot: usize) {
        if self.head == slot {
            return;
        }
        self.unlink(slot);
        self.push_front(slot);
    }

    fn unlink(&mut self, slot: usize) {
        let (prev, next) = self.slots[slot]
            .as_ref()
            .map_or((NIL_SLOT, NIL_SLOT), |entry| (entry.prev, entry.next));
        if prev != NIL_SLOT {
            if let Some(entry) = &mut self.slots[prev] {
                entry.next = next;
            }
        } else {
            self.head = next;
        }
        if next != NIL_SLOT {
            if let Some(entry) = &mut self.slots[next] {
                entry.prev = prev;
            }
        } else {
            self.tail = prev;
        }
        if let Some(entry) = &mut self.slots[slot] {
            entry.prev = NIL_SLOT;
            entry.next = NIL_SLOT;
        }
    }

    fn push_front(&mut self, slot: usize) {
        let old_head = self.head;
        if let Some(entry) = &mut self.slots[slot] {
            entry.prev = NIL_SLOT;
            entry.next = old_head;
        }
        if old_head != NIL_SLOT {
            if let Some(entry) = &mut self.slots[old_head] {
                entry.prev = slot;
            }
        } else {
            self.tail = slot;
        }
        self.head = slot;
    }

    /// Removes the entry in `slot` from the map, the LRU list and the slab.
    fn remove(&mut self, slot: usize) {
        self.unlink(slot);
        self.remove_slot(slot);
    }

    fn remove_slot(&mut self, slot: usize) {
        if let Some(entry) = self.slots[slot].take() {
            self.len -= 1;
            let hash = entry.hash;
            match self.map.get(&hash).copied() {
                Some(head) if head == slot => {
                    if entry.next_hash == NIL_SLOT {
                        self.map.remove(&hash);
                    } else {
                        self.map.insert(hash, entry.next_hash);
                    }
                }
                Some(mut previous) => {
                    // Unlink from the middle of the chain.
                    while let Some(next) = self.slots[previous].as_ref().map(|e| e.next_hash) {
                        if next == slot {
                            if let Some(e) = &mut self.slots[previous] {
                                e.next_hash = entry.next_hash;
                            }
                            break;
                        }
                        previous = next;
                    }
                }
                None => {}
            }
            self.free.push(slot);
        }
    }
}

impl Rule {
    #[allow(clippy::too_many_arguments)]
    fn matches(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
        network: Network,
        app_uid: Option<u32>,
        protocol: Option<&str>,
        geo: Option<&GeoData>,
        site_matches: &OnceCell<CategoryMatches>,
        ip_matches: &OnceCell<CategoryMatches>,
    ) -> bool {
        // Xray's `domain` and `ip` arrays are OR-lists over heterogeneous
        // entries: a rule with `["10.0.0.0/8", "geoip:private"]` matches an
        // address in either. The table keeps CIDR/domain entries and geo
        // categories apart (only the former can be indexed), so the union is
        // restored here instead of requiring both halves.
        if !self.domain.is_empty() || !self.geo_domain.is_empty() {
            let Some(domain) = domain else {
                return false;
            };
            let matched = self.domain.iter().any(|rule| rule.matches(domain))
                || geo.is_some_and(|geo| {
                    self.geo_domain
                        .iter()
                        .any(|code| geosite_code_matches(geo, domain, code, site_matches))
                });
            if !matched {
                return false;
            }
        }
        if !self.ip.is_empty() || !self.geo_ip.is_empty() {
            let Some(ip) = ip else {
                return false;
            };
            let matched = self.ip.iter().any(|rule| rule.matches(ip, port))
                || geo.is_some_and(|geo| {
                    self.geo_ip
                        .iter()
                        .any(|code| geoip_code_matches(geo, ip, code, ip_matches))
                });
            if !matched {
                return false;
            }
        }
        if let Some(range) = &self.port
            && !range.contains(&port)
        {
            return false;
        }
        if let Some(expected) = self.network
            && expected != network
        {
            return false;
        }
        if !self.protocol.is_empty() {
            // Xray matches the sniffed protocol name against the rule list.
            // A flow that was not sniffed carries no protocol and never
            // matches: the rule stays a normal rule instead of becoming a
            // catch-all (a protocol-only rule is a candidate for every flow,
            // but this check rejects the ones without a protocol).
            let Some(protocol) = protocol else {
                return false;
            };
            if !self
                .protocol
                .iter()
                .any(|entry| protocol_name_matches(entry, protocol))
            {
                return false;
            }
        }
        if let Some(uids) = &self.app_uid
            && !app_uid.is_some_and(|uid| uids.contains(&uid))
        {
            return false;
        }
        true
    }
}

/// Whether `code` (a `geosite:` spec, possibly `code@attr`) matches `domain`.
///
/// Uses the merged category set when it is certain (no attributes), and the
/// exact per-category check as the oracle otherwise. The set identifies a
/// category by the 64-bit hash of its case-folded code: a collision between
/// two codes would be a conservative false positive for candidate pruning,
/// and is documented as the one residual assumption of the shortcut.
fn geosite_code_matches(
    geo: &GeoData,
    domain: &str,
    code: &str,
    cached: &OnceCell<CategoryMatches>,
) -> bool {
    if !code.contains('@') {
        let matches = cached.get_or_init(|| geo.geosite_matches(domain));
        if let Some(matched) = matches.contains(code_hash(code.trim())) {
            return matched;
        }
    }
    geo.geosite_match(domain, code)
}

/// Whether `code` (a `geoip:` spec, possibly `!code`) contains `ip`.
fn geoip_code_matches(
    geo: &GeoData,
    ip: IpAddr,
    code: &str,
    cached: &OnceCell<CategoryMatches>,
) -> bool {
    let (bare, reverse) = split_reverse(code);
    if !reverse {
        let matches = cached.get_or_init(|| geo.geoip_matches(ip));
        if let Some(matched) = matches.contains(code_hash(bare.trim())) {
            return matched;
        }
    }
    geo.geoip_match(ip, code)
}

impl DomainRule {
    /// `domain` must already be normalized by [`normalize_domain`].
    fn matches(&self, domain: &str) -> bool {
        match self {
            Self::Exact(pattern) => {
                let pattern = normalize_domain(pattern);
                !pattern.is_empty() && domain == pattern.as_ref()
            }
            Self::Suffix(pattern) => {
                let pattern = normalize_domain(pattern);
                !pattern.is_empty() && suffix_matches(domain, pattern.as_ref())
            }
            Self::Keyword(keyword) => {
                let keyword = normalize_domain(keyword);
                !keyword.is_empty() && domain.contains(keyword.as_ref())
            }
            Self::Regex(regex) => regex.is_match(domain),
        }
    }
}

impl IpRule {
    fn matches(&self, ip: IpAddr, port: u16) -> bool {
        self.cidr.contains(&ip) && self.port.as_ref().is_none_or(|range| range.contains(&port))
    }
}

/// Lowercases a domain and strips one trailing dot, borrowing when unchanged.
fn normalize_domain(domain: &str) -> Cow<'_, str> {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(domain.to_ascii_lowercase())
    } else {
        Cow::Borrowed(domain)
    }
}

/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) as the IPv4 address, everything else
/// unchanged: the `net.IP.To4` normalization Xray's matchers inherit from Go.
fn normalize_match_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Label-boundary suffix match: `example.com` matches `example.com` and
/// `a.example.com`, not `notexample.com`.
fn suffix_matches(domain: &str, suffix: &str) -> bool {
    if domain == suffix {
        return true;
    }
    match domain.strip_suffix(suffix) {
        Some(prefix) => prefix.ends_with('.'),
        None => false,
    }
}

/// Xray's protocol-name match (`StringList.Contains`): case-insensitive
/// prefix in either direction, so `http` covers `http1`/`http2` and an exact
/// name matches itself. Empty entries match nothing.
pub fn protocol_name_matches(configured: &str, sniffed: &str) -> bool {
    let configured = configured.trim();
    let sniffed = sniffed.trim();
    if configured.is_empty() || sniffed.is_empty() {
        return false;
    }
    let (a, b) = (configured.as_bytes(), sniffed.as_bytes());
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    long[..short.len()].eq_ignore_ascii_case(short)
}

/// Candidate rule ids collected for one flow.
struct Candidates {
    inline: [usize; INLINE_CANDIDATES],
    len: usize,
    overflowed: bool,
}

impl Candidates {
    fn new() -> Self {
        Self {
            inline: [0; INLINE_CANDIDATES],
            len: 0,
            overflowed: false,
        }
    }

    fn push(&mut self, id: usize) {
        if self.overflowed {
            return;
        }
        if self.len == INLINE_CANDIDATES {
            self.overflowed = true;
            return;
        }
        self.inline[self.len] = id;
        self.len += 1;
    }
}

/// Inline capacity of [`CategoryMatches`]; a flow that matches more distinct
/// geo categories falls back to per-category checks.
const INLINE_MATCHED_CATEGORIES: usize = 16;

/// Geo categories a flow matched, as case-folded code hashes ([`code_hash`]).
///
/// Produced by the merged geo indexes ([`GeoData::geosite_matches`] and
/// [`GeoData::geoip_matches`]). A hash is enough for the routing walk: it only
/// asks whether a category *may* have matched, and a hash collision merely
/// adds a candidate that the full rule check rejects.
#[derive(Debug, Clone, Copy)]
pub struct CategoryMatches {
    hashes: [u64; INLINE_MATCHED_CATEGORIES],
    len: u8,
    overflow: bool,
    /// False when the merged index was not (yet) available for the current
    /// category generation: [`Self::contains`] then answers `None`.
    complete: bool,
}

impl Default for CategoryMatches {
    fn default() -> Self {
        Self {
            hashes: [0; INLINE_MATCHED_CATEGORIES],
            len: 0,
            overflow: false,
            complete: false,
        }
    }
}

impl CategoryMatches {
    fn new() -> Self {
        Self {
            complete: true,
            ..Self::default()
        }
    }

    /// Whether `hash` matched. `None` means "not certain" (the set overflowed
    /// or no merged index was available): the caller must run the exact
    /// per-category check instead of trusting a `false`.
    pub fn contains(&self, hash: u64) -> Option<bool> {
        if !self.complete || self.overflow {
            return None;
        }
        Some(self.hashes[..self.len as usize].contains(&hash))
    }

    fn push(&mut self, hash: u64) {
        if self.overflow {
            return;
        }
        if self.hashes[..self.len as usize].contains(&hash) {
            return;
        }
        if self.len as usize == INLINE_MATCHED_CATEGORIES {
            self.overflow = true;
            return;
        }
        self.hashes[self.len as usize] = hash;
        self.len += 1;
    }
}

/// Indexes over a rule table, compiled once.
#[derive(Debug, Clone)]
struct RuleIndex {
    domains: DomainIndex<usize>,
    v4: RangeIndex<usize>,
    v6: RangeIndex<usize>,
    /// Rules with neither domain nor IP matchers, no port range and no geo
    /// matcher: they can match any flow and must always be candidates.
    bare_always: Vec<usize>,
    /// Rules with neither domain nor IP matchers but a port range, indexed by
    /// that range so a flow only collects the rules whose port it carries.
    bare_port: RangeIndex<usize>,
    /// GeoSite-gated rule ids per category code: one category match per
    /// distinct code instead of one per rule, and never more candidates than
    /// a flow's categories can produce (T332/D3). Ordered by the smallest
    /// rule id so the match walk can stop early.
    geo_domain: Vec<GeoRuleList>,
    /// GeoIP-gated rule ids per category code, like [`Self::geo_domain`].
    geo_ip: Vec<GeoRuleList>,
    /// [`GeoData::generation`] at build time: the resolved category sets are
    /// only used while it still matches.
    geo_generation: u64,
}

/// Rules gated on one geo category code.
#[derive(Debug, Clone)]
struct GeoRuleList {
    code: Box<str>,
    /// Case-folded hash of the bare code (attributes and `!` stripped), as
    /// [`CategoryMatches`] reports categories.
    hash: u64,
    /// The merged index cannot answer this code alone (the `!` complement
    /// of a GeoIP code): the walk always runs the exact check.
    exact: bool,
    /// Resolved GeoIP category for a `geoip:` list (an `Arc` the category
    /// map already owns: no extra memory), so the walk skips the per-lookup
    /// lock and code hash. Ignored when the geo generation moved since the
    /// index was built.
    ip_set: Option<Arc<GeoIpSet>>,
    /// Rule ids testing `code`, ascending.
    rules: Vec<usize>,
}

impl GeoRuleList {
    /// Smallest rule id in the list; the match walk stops at the first
    /// category whose minimum cannot beat the best match so far.
    fn min_id(&self) -> usize {
        self.rules.first().copied().unwrap_or(usize::MAX)
    }
}

impl RuleIndex {
    fn build(rules: &[Rule], geo: Option<&GeoData>) -> Self {
        let mut domains = DomainIndex::new();
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut bare_always = Vec::new();
        let mut bare_port = Vec::new();
        let mut geo_domain = Vec::new();
        let mut geo_ip = Vec::new();
        let mut geo_domain_slots = RapidHashMap::new();
        let mut geo_ip_slots = RapidHashMap::new();
        for (id, rule) in rules.iter().enumerate() {
            let mut has_selector = false;
            for domain in &rule.domain {
                domains.insert(id, domain);
                has_selector = true;
            }
            for ip in &rule.ip {
                has_selector = true;
                let (start, end) = cidr_bounds(&ip.cidr);
                let entry = RangeEntry {
                    start,
                    end,
                    value: id,
                };
                match ip.cidr {
                    IpNet::V4(_) => v4.push(entry),
                    IpNet::V6(_) => v6.push(entry),
                }
            }
            if !has_selector {
                match &rule.port {
                    // Port-indexed rules re-check geo in `Rule::matches`;
                    // the port already narrows them.
                    Some(range) => bare_port.push(RangeEntry {
                        start: u128::from(*range.start()),
                        end: u128::from(*range.end()),
                        value: id,
                    }),
                    None if rule.geo_domain.is_empty() && rule.geo_ip.is_empty() => {
                        bare_always.push(id)
                    }
                    None => {
                        insert_geo(
                            &mut geo_domain,
                            &mut geo_domain_slots,
                            &rule.geo_domain,
                            id,
                            describe_geosite,
                        );
                        insert_geo(
                            &mut geo_ip,
                            &mut geo_ip_slots,
                            &rule.geo_ip,
                            id,
                            describe_geoip,
                        );
                    }
                }
            } else if !rule.geo_domain.is_empty() || !rule.geo_ip.is_empty() {
                // Geo matchers are not indexed by the domain/IP indexes, so
                // the rule stays a candidate when its geo half matches even
                // if the indexed half does not (T286 OR semantics).
                insert_geo(
                    &mut geo_domain,
                    &mut geo_domain_slots,
                    &rule.geo_domain,
                    id,
                    describe_geosite,
                );
                insert_geo(
                    &mut geo_ip,
                    &mut geo_ip_slots,
                    &rule.geo_ip,
                    id,
                    describe_geoip,
                );
            }
        }
        domains.finish_keywords();
        geo_domain.sort_unstable_by_key(GeoRuleList::min_id);
        geo_ip.sort_unstable_by_key(GeoRuleList::min_id);
        let geo_generation = geo.map_or(0, GeoData::generation);
        if let Some(geo) = geo {
            for entry in &mut geo_ip {
                entry.ip_set = geo.geoip_set(&entry.code).ok().flatten();
            }
        }
        Self {
            domains,
            v4: RangeIndex::from_entries(v4),
            v6: RangeIndex::from_entries(v6),
            bare_always,
            bare_port: RangeIndex::from_entries(bare_port),
            geo_domain,
            geo_ip,
            geo_generation,
        }
    }

    fn for_each_ip(&self, ip: IpAddr, f: impl FnMut(&usize)) {
        match ip {
            IpAddr::V4(v4) => self.v4.for_each_match(u128::from(u32::from(v4)), f),
            IpAddr::V6(v6) => self.v6.for_each_match(u128::from(v6), f),
        }
    }
}

/// Appends `id` to the rule list of every `code`, creating the category entry
/// on first use. `hash` is the code hash the merged geo index reports and
/// `exact` marks codes only the exact matcher can answer.
fn insert_geo(
    entries: &mut Vec<GeoRuleList>,
    slots: &mut RapidHashMap<Box<str>, usize>,
    codes: &[String],
    id: usize,
    describe: impl Fn(&str) -> (u64, bool),
) {
    for code in codes {
        let key = normalize_code(code).into_owned().into_boxed_str();
        let slot = match slots.get(key.as_ref()) {
            Some(&slot) => slot,
            None => {
                let (hash, exact) = describe(code);
                entries.push(GeoRuleList {
                    code: code.trim().into(),
                    hash,
                    exact,
                    ip_set: None,
                    rules: Vec::new(),
                });
                slots.insert(key, entries.len() - 1);
                entries.len() - 1
            }
        };
        entries[slot].rules.push(id);
    }
}

/// Hash and exactness of a `geosite:` code: attributes are handled by the
/// full rule check, so the merged index only has to answer the bare category.
fn describe_geosite(code: &str) -> (u64, bool) {
    let (bare, _) = split_attrs(code);
    (code_hash(bare.trim()), false)
}

/// Hash and exactness of a `geoip:` code: a `!` complement cannot be read off
/// the merged index's "contains" answer, so it keeps the exact check.
fn describe_geoip(code: &str) -> (u64, bool) {
    let (bare, reverse) = split_reverse(code);
    (code_hash(bare.trim()), reverse)
}

/// Reversed-label trie for suffix rules plus hash maps for exact rules and an
/// Aho-Corasick automaton for keyword rules (built once by
/// [`DomainIndex::finish_keywords`]).
#[derive(Debug, Clone)]
struct DomainIndex<V> {
    nodes: Vec<DomainNode<V>>,
    exact: RapidHashMap<Box<str>, Vec<V>>,
    /// Keyword patterns collected at insert time, drained into the automaton
    /// by `finish_keywords`.
    keyword_pending: Vec<(V, Box<str>)>,
    keyword_machine: AhoCorasick,
    keyword_values: Vec<V>,
    /// `regexp:` matchers, scanned linearly when the prefilter hits (rare in
    /// practice).
    regex: Vec<(V, RegexRule)>,
    /// Combined prefilter over the regex patterns: one allocation-free pass
    /// rejects the (common) domains that match no pattern, so the linear scan
    /// only runs for domains that match at least one. `None` when the set does
    /// not compile (then the scan always runs).
    regex_set: Option<RegexSet>,
}

#[derive(Debug, Clone)]
struct DomainNode<V> {
    children: RapidHashMap<Box<str>, usize>,
    suffix: Vec<V>,
}

impl<V> Default for DomainIndex<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> DomainIndex<V> {
    fn new() -> Self {
        Self {
            nodes: vec![DomainNode {
                children: RapidHashMap::new(),
                suffix: Vec::new(),
            }],
            exact: RapidHashMap::new(),
            keyword_pending: Vec::new(),
            keyword_machine: AhoCorasick::default(),
            keyword_values: Vec::new(),
            regex: Vec::new(),
            regex_set: None,
        }
    }

    /// Compiles the collected keyword patterns into the automaton.
    fn finish_keywords(&mut self) {
        if !self.regex.is_empty() {
            self.regex_set = RegexSet::new(self.regex.iter().map(|(_, rule)| rule.pattern())).ok();
        }
        let pending = std::mem::take(&mut self.keyword_pending);
        if pending.is_empty() {
            return;
        }
        self.keyword_machine =
            AhoCorasick::build(pending.iter().map(|(_, pattern)| pattern.as_ref()));
        self.keyword_values = pending.into_iter().map(|(value, _)| value).collect();
    }

    fn insert(&mut self, value: V, rule: &DomainRule) {
        match rule {
            DomainRule::Exact(pattern) => {
                let pattern = normalize_domain(pattern);
                if pattern.is_empty() {
                    return;
                }
                self.exact
                    .entry(pattern.into_owned().into_boxed_str())
                    .or_default()
                    .push(value);
            }
            DomainRule::Suffix(pattern) => {
                let pattern = normalize_domain(pattern);
                if pattern.is_empty() {
                    return;
                }
                let mut node = 0;
                for label in pattern.rsplit('.') {
                    if label.is_empty() {
                        continue;
                    }
                    let next = self.nodes[node].children.get(label).copied();
                    node = match next {
                        Some(next) => next,
                        None => {
                            let next = self.nodes.len();
                            self.nodes.push(DomainNode {
                                children: RapidHashMap::new(),
                                suffix: Vec::new(),
                            });
                            self.nodes[node].children.insert(label.into(), next);
                            next
                        }
                    };
                }
                self.nodes[node].suffix.push(value);
            }
            DomainRule::Keyword(keyword) => {
                let keyword = normalize_domain(keyword);
                if keyword.is_empty() {
                    return;
                }
                self.keyword_pending
                    .push((value, keyword.into_owned().into_boxed_str()));
            }
            DomainRule::Regex(regex) => self.regex.push((value, regex.clone())),
        }
    }

    fn for_each_match(&self, domain: &str, mut f: impl FnMut(&V)) {
        let domain = normalize_domain(domain);
        if !self.regex.is_empty()
            && self
                .regex_set
                .as_ref()
                .is_none_or(|set| set.is_match(domain.as_ref()))
        {
            for (value, regex) in &self.regex {
                if regex.is_match(domain.as_ref()) {
                    f(value);
                }
            }
        }
        if let Some(values) = self.exact.get(domain.as_ref()) {
            for value in values {
                f(value);
            }
        }
        let mut node = 0;
        for label in domain.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            match self.nodes[node].children.get(label) {
                Some(&next) => {
                    node = next;
                    for value in &self.nodes[node].suffix {
                        f(value);
                    }
                }
                None => break,
            }
        }
        if self.keyword_machine.is_empty() {
            // `finish_keywords` was not called (defensive): fall back to the
            // pending list so results stay correct.
            for (value, keyword) in &self.keyword_pending {
                if domain.contains(keyword.as_ref()) {
                    f(value);
                }
            }
        } else {
            self.keyword_machine
                .for_each_match(domain.as_ref(), |pattern| {
                    if let Some(value) = self.keyword_values.get(pattern as usize) {
                        f(value);
                    }
                });
        }
    }
}

/// Aho-Corasick automaton over lowercase byte patterns, built once and
/// scanned in `O(text + hits)`. Text bytes are lowercased on the fly, so
/// callers never allocate a normalized copy. Pattern indices are the
/// insertion order; empty patterns must be filtered by the caller.
#[derive(Debug, Clone, Default)]
struct AhoCorasick {
    /// Per node, byte-sorted `(byte, next)` transitions; node 0 is the root.
    transitions: Vec<Vec<(u8, u32)>>,
    fail: Vec<u32>,
    /// Pattern indices reported at each node (failure-link outputs merged).
    out: Vec<Vec<u32>>,
    patterns: usize,
}

impl AhoCorasick {
    fn build<'a>(patterns: impl IntoIterator<Item = &'a str>) -> Self {
        let mut machine = Self {
            transitions: vec![Vec::new()],
            fail: vec![0],
            out: vec![Vec::new()],
            patterns: 0,
        };
        for pattern in patterns {
            machine.insert(pattern);
        }
        machine.finish();
        machine
    }

    fn insert(&mut self, pattern: &str) {
        let id = self.patterns as u32;
        self.patterns += 1;
        let mut node = 0usize;
        for &byte in pattern.as_bytes() {
            let byte = byte.to_ascii_lowercase();
            node = match self.transitions[node]
                .iter()
                .position(|&(edge, _)| edge == byte)
            {
                Some(pos) => self.transitions[node][pos].1 as usize,
                None => {
                    let next = self.transitions.len() as u32;
                    self.transitions.push(Vec::new());
                    self.fail.push(0);
                    self.out.push(Vec::new());
                    self.transitions[node].push((byte, next));
                    next as usize
                }
            };
        }
        self.out[node].push(id);
    }

    fn finish(&mut self) {
        for edges in &mut self.transitions {
            edges.sort_unstable_by_key(|&(byte, _)| byte);
        }
        let mut queue: VecDeque<u32> = VecDeque::new();
        for &(_, child) in &self.transitions[0] {
            self.fail[child as usize] = 0;
            queue.push_back(child);
        }
        while let Some(node) = queue.pop_front() {
            // Merge the failure node's outputs into this node's.
            let fail_out = self.out[self.fail[node as usize] as usize].clone();
            self.out[node as usize].extend(fail_out);
            let edges = self.transitions[node as usize].clone();
            for (byte, child) in edges {
                let mut fallback = self.fail[node as usize];
                while fallback != 0
                    && Self::goto_in(&self.transitions[fallback as usize], byte).is_none()
                {
                    fallback = self.fail[fallback as usize];
                }
                self.fail[child as usize] =
                    Self::goto_in(&self.transitions[fallback as usize], byte).unwrap_or(0);
                queue.push_back(child);
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.patterns == 0
    }

    fn goto_in(edges: &[(u8, u32)], byte: u8) -> Option<u32> {
        edges
            .binary_search_by_key(&byte, |&(edge, _)| edge)
            .ok()
            .map(|pos| edges[pos].1)
    }

    fn goto(&self, node: u32, byte: u8) -> Option<u32> {
        Self::goto_in(&self.transitions[node as usize], byte)
    }

    /// Reports the index of every pattern ending at each position of `text`.
    fn for_each_match(&self, text: &str, mut f: impl FnMut(u32)) {
        if self.patterns == 0 {
            return;
        }
        let mut state = 0u32;
        for &raw in text.as_bytes() {
            let byte = raw.to_ascii_lowercase();
            loop {
                if let Some(next) = self.goto(state, byte) {
                    state = next;
                    break;
                }
                if state == 0 {
                    break;
                }
                state = self.fail[state as usize];
            }
            for &pattern in &self.out[state as usize] {
                f(pattern);
            }
        }
    }
}

/// Sorted address ranges with a prefix maximum of range ends, so a lookup
/// stops as soon as no earlier range can contain the address.
#[derive(Debug, Clone, Default)]
struct RangeIndex<V> {
    entries: Vec<RangeEntry<V>>,
    prefix_max_end: Vec<u128>,
}

#[derive(Debug, Clone)]
struct RangeEntry<V> {
    start: u128,
    end: u128,
    value: V,
}

impl<V: Copy> RangeIndex<V> {
    fn from_entries(mut entries: Vec<RangeEntry<V>>) -> Self {
        entries.sort_unstable_by_key(|entry| (entry.start, entry.end));
        let mut prefix_max_end = Vec::with_capacity(entries.len());
        let mut max_end = 0u128;
        for entry in &entries {
            max_end = max_end.max(entry.end);
            prefix_max_end.push(max_end);
        }
        Self {
            entries,
            prefix_max_end,
        }
    }

    fn for_each_match(&self, ip: u128, mut f: impl FnMut(&V)) {
        let mut index = self.entries.partition_point(|entry| entry.start <= ip);
        while index > 0 {
            index -= 1;
            if self.prefix_max_end[index] < ip {
                break;
            }
            if self.entries[index].end >= ip {
                f(&self.entries[index].value);
            }
        }
    }
}

/// First and last address of a CIDR, as a `u128` in its own family.
fn cidr_bounds(cidr: &IpNet) -> (u128, u128) {
    match cidr {
        IpNet::V4(net) => {
            let start = u128::from(u32::from(net.network()));
            let host_bits = 32 - u32::from(net.prefix_len());
            (start, start | host_mask(host_bits))
        }
        IpNet::V6(net) => {
            let start = u128::from(net.network());
            let host_bits = 128 - u32::from(net.prefix_len());
            (start, start | host_mask(host_bits))
        }
    }
}

fn host_mask(host_bits: u32) -> u128 {
    if host_bits >= 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    }
}

/// Errors produced while loading v2ray geo data.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GeoError {
    #[error("truncated protobuf at offset {0}")]
    Truncated(usize),
    #[error("invalid varint at offset {0}")]
    InvalidVarint(usize),
    #[error("invalid protobuf tag")]
    InvalidTag,
    #[error("protobuf length does not fit into usize")]
    InvalidLength,
    #[error("unsupported protobuf wire type {0}")]
    UnsupportedWireType(u8),
    #[error("invalid UTF-8 in {0}")]
    Utf8(&'static str),
    #[error("invalid IP byte length {0}")]
    InvalidIpLength(usize),
    #[error("invalid prefix length {prefix} for {family}")]
    InvalidPrefix { prefix: u64, family: &'static str },
    #[error("geo entry has no country code")]
    MissingCountryCode,
    #[error("cannot read {path}: {message}")]
    Io { path: String, message: String },
    #[error("category {code:?} not found in {file}")]
    UnknownCategory { code: String, file: String },
}

/// Counters of the categories currently held by [`GeoData`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GeoStats {
    /// GeoIP categories loaded (from a file or in memory).
    pub geoip: usize,
    /// GeoSite categories loaded.
    pub geosite: usize,
    /// Categories that failed to load; the error is cached and logged once.
    pub failed: usize,
}

/// GeoIP/GeoSite data, loaded lazily from v2ray `.dat` files.
///
/// [`GeoData::from_paths`] does no I/O. The first category lookup memory-maps
/// the file, scans the mapping once to index its codes, then decodes only
/// the requested category (zero-copy from the mapping) and keeps it in
/// memory; later lookups hit the cache. Clones share that cache through an
/// `Arc`, so stats see every category loaded by any clone.
#[derive(Clone, Default)]
pub struct GeoData {
    inner: Arc<GeoInner>,
}

impl fmt::Debug for GeoData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stats = self.stats();
        f.debug_struct("GeoData")
            .field("geoip_file", &self.inner.geoip.path)
            .field("geosite_file", &self.inner.geosite.path)
            .field("geoip_categories", &stats.geoip)
            .field("geosite_categories", &stats.geosite)
            .field("failed_categories", &stats.failed)
            .finish()
    }
}

#[derive(Default)]
struct GeoInner {
    geoip: GeoFile<GeoIpSet>,
    geosite: GeoFile<GeoSite>,
    /// Merged index over every loaded geosite category (see
    /// [`MergedSiteIndex`]); rebuilt lazily when a category generation moved.
    site_index: RwLock<Option<Arc<MergedSiteIndex>>>,
    /// Merged index over every loaded geoip category.
    ip_index: RwLock<Option<Arc<MergedIpIndex>>>,
}

impl GeoData {
    pub fn new() -> Self {
        Self::default()
    }

    /// Geo data read lazily from the given `.dat` files; empty paths are
    /// treated as absent. No file is opened until a category is requested.
    pub fn from_paths(geoip: Option<PathBuf>, geosite: Option<PathBuf>) -> Self {
        let clean = |path: Option<PathBuf>| path.filter(|path| !path.as_os_str().is_empty());
        Self {
            inner: Arc::new(GeoInner {
                geoip: GeoFile::with_path("geoip", clean(geoip)),
                geosite: GeoFile::with_path("geosite", clean(geosite)),
                site_index: RwLock::new(None),
                ip_index: RwLock::new(None),
            }),
        }
    }

    /// Loads a `geoip.dat` payload (v2ray `GeoIPList`) into memory.
    ///
    /// CIDRs stream straight into the per-category range index (no
    /// intermediate `Vec<IpNet>` per entry, no code-keyed map); the decoded
    /// sets are inserted only after the whole payload parses, so a broken
    /// payload loads nothing. A code repeated in the payload (or loaded by
    /// an earlier call) is merged into the existing set.
    pub fn load_geoip(&mut self, data: &[u8]) -> Result<(), GeoError> {
        let mut reader = ProtoReader::new(data);
        let mut decoded: Vec<(Box<str>, GeoIpSet)> = Vec::new();
        while let Some((field, wire)) = reader.next_tag()? {
            if field == 1 && wire == WIRE_LEN {
                let entry = reader.read_len_delimited()?;
                let mut raw = RawGeoIp::default();
                let code = parse_geoip_entry_into(entry, &mut raw)?;
                if code.is_empty() {
                    return Err(GeoError::MissingCountryCode);
                }
                decoded.push((
                    normalize_code(code).into_owned().into_boxed_str(),
                    raw.into_set(),
                ));
            } else {
                reader.skip(wire)?;
            }
        }
        for (code, set) in decoded {
            self.inner.geoip.insert_merged(code, Arc::new(set));
        }
        Ok(())
    }

    /// Loads a `geosite.dat` payload (v2ray `GeoSiteList`) into memory.
    pub fn load_geosite(&mut self, data: &[u8]) -> Result<(), GeoError> {
        let mut reader = ProtoReader::new(data);
        while let Some((field, wire)) = reader.next_tag()? {
            if field == 1 && wire == WIRE_LEN {
                let entry = reader.read_len_delimited()?;
                let code = entry_code(entry)?;
                if code.is_empty() {
                    return Err(GeoError::MissingCountryCode);
                }
                let site = parse_geosite(entry)?;
                self.inner
                    .geosite
                    .insert(normalize_code(&code).into_owned(), Arc::new(site));
            } else {
                reader.skip(wire)?;
            }
        }
        Ok(())
    }

    /// Decodes the categories named by routing rules up front, so a broken
    /// file or a typo in `geoip:`/`geosite:` fails at session start instead of
    /// silently disabling a rule on the first matching flow.
    ///
    /// Codes may carry attributes (`cn@ads`) or a reverse prefix (`!cn`); the
    /// category is loaded once either way.
    pub fn preload<'a>(
        &self,
        geoip: impl IntoIterator<Item = &'a str>,
        geosite: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), GeoError> {
        let cancel = AtomicBool::new(false);
        self.preload_codes(
            &geoip.into_iter().map(ToOwned::to_owned).collect::<Vec<_>>(),
            &geosite
                .into_iter()
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>(),
            &cancel,
        )
    }

    /// Like [`Self::preload`], but the geoip and geosite lists decode on two
    /// threads concurrently (T228).
    ///
    /// Categories inside one file still decode serially — the category cache
    /// write lock held by [`GeoFile::get`] serializes them anyway — so the
    /// win is exactly the overlap of the two files' index scans and decodes.
    /// The first error (geoip before geosite) is returned; categories that
    /// already loaded stay loaded, exactly as with the sequential preload.
    ///
    /// # Errors
    ///
    /// [`GeoError`] for the first category that cannot be loaded.
    pub fn preload_parallel<'a>(
        &self,
        geoip: impl IntoIterator<Item = &'a str> + Clone,
        geosite: impl IntoIterator<Item = &'a str> + Clone,
    ) -> Result<(), GeoError> {
        let geoip: Vec<String> = geoip.into_iter().map(ToOwned::to_owned).collect();
        let geosite: Vec<String> = geosite.into_iter().map(ToOwned::to_owned).collect();
        if geoip.is_empty() || geosite.is_empty() {
            let cancel = AtomicBool::new(false);
            return self.preload_codes(&geoip, &geosite, &cancel);
        }
        let cancel = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let ip = scope.spawn(|| self.preload_codes(&geoip, &[], &cancel));
            let site = scope.spawn(|| self.preload_codes(&[], &geosite, &cancel));
            let ip = ip.join().unwrap_or_else(|_| {
                Err(GeoError::Io {
                    path: "geoip preload thread".to_owned(),
                    message: "thread panicked".to_owned(),
                })
            });
            let site = site.join().unwrap_or_else(|_| {
                Err(GeoError::Io {
                    path: "geosite preload thread".to_owned(),
                    message: "thread panicked".to_owned(),
                })
            });
            ip.and(site)
        })
    }

    /// Starts preloading on a background thread and returns immediately
    /// (T228): the startup critical path no longer waits for the decode.
    ///
    /// Semantics while the preload runs: a routing lookup for a category
    /// that has not landed yet decodes it on demand (the lazy path every
    /// lookup already had), so flows block at most for their own category —
    /// never for the whole named set. A category that fails to load lands in
    /// the failed-category cache; lookups then never match it and the error
    /// is reported through [`GeoPreloadHandle::outcome`] (and logged), not
    /// through startup. Callers that must fail startup on a broken geo file
    /// keep using [`Self::preload`].
    ///
    /// Dropping the handle detaches the thread (it keeps its own `GeoData`
    /// clone); call [`GeoPreloadHandle::cancel`] to stop between categories.
    pub fn preload_deferred(&self, geoip: Vec<String>, geosite: Vec<String>) -> GeoPreloadHandle {
        let cancel = Arc::new(AtomicBool::new(false));
        let outcome: Arc<Mutex<Option<GeoPreloadOutcome>>> = Arc::new(Mutex::new(None));
        let thread_cancel = Arc::clone(&cancel);
        let thread_outcome = Arc::clone(&outcome);
        let geo = self.clone();
        let thread = std::thread::Builder::new()
            .name("svwin-geo-preload".to_owned())
            .spawn(move || {
                let started = Instant::now();
                let counts = (geoip.len(), geosite.len());
                let result = geo.preload_codes(&geoip, &geosite, &thread_cancel);
                let outcome = if thread_cancel.load(AtomicOrdering::Relaxed) {
                    GeoPreloadOutcome::Cancelled
                } else {
                    match &result {
                        Ok(()) => GeoPreloadOutcome::Completed,
                        Err(error) => GeoPreloadOutcome::Failed(error.clone()),
                    }
                };
                match &outcome {
                    GeoPreloadOutcome::Completed => log::info!(
                        "geo preload (background): {} geoip + {} geosite categories in {} ms",
                        counts.0,
                        counts.1,
                        started.elapsed().as_millis()
                    ),
                    GeoPreloadOutcome::Failed(error) => log::warn!(
                        "geo preload (background): failed after {} ms: {error}",
                        started.elapsed().as_millis()
                    ),
                    GeoPreloadOutcome::Cancelled => log::debug!(
                        "geo preload (background): cancelled after {} ms",
                        started.elapsed().as_millis()
                    ),
                }
                if let Ok(mut slot) = thread_outcome.lock() {
                    *slot = Some(outcome);
                }
            });
        let thread = match thread {
            Ok(thread) => Some(thread),
            Err(error) => {
                log::warn!("geo preload (background): cannot spawn thread: {error}");
                if let Ok(mut slot) = outcome.lock() {
                    *slot = Some(GeoPreloadOutcome::Failed(GeoError::Io {
                        path: "geo preload thread".to_owned(),
                        message: error.to_string(),
                    }));
                }
                None
            }
        };
        GeoPreloadHandle {
            cancel,
            outcome,
            thread,
        }
    }

    /// Validates that every named category exists, without decoding any of
    /// them (T228): builds (and caches) the file index — the cheap scan —
    /// and checks membership, so a typo, a missing file or a broken index
    /// still fails at startup while the expensive category *decode* (the
    /// bulk of the eager preload) can move to [`Self::preload_deferred`].
    ///
    /// In-memory-only data (`load_geoip`/`load_geosite`, no file) is not
    /// validated: the eager preload treats a missing in-memory category as
    /// "never matches" (`Ok(None)`), and validation keeps that behaviour.
    ///
    /// # Errors
    ///
    /// [`GeoError::UnknownCategory`] for the first absent category, or the
    /// index/open error of a broken file.
    pub fn validate_categories(
        &self,
        geoip: &[String],
        geosite: &[String],
    ) -> Result<(), GeoError> {
        self.inner
            .geoip
            .validate(geoip.iter().map(|code| split_reverse(code).0.trim()))?;
        self.inner
            .geosite
            .validate(geosite.iter().map(|code| split_attrs(code).0.trim()))
    }

    /// Sequential preload shared by every flavour; `cancel` is checked
    /// between categories (one category decode is not interruptible).
    fn preload_codes(
        &self,
        geoip: &[String],
        geosite: &[String],
        cancel: &AtomicBool,
    ) -> Result<(), GeoError> {
        for code in geoip {
            if cancel.load(AtomicOrdering::Relaxed) {
                return Ok(());
            }
            self.geoip_set(code)?;
        }
        for code in geosite {
            if cancel.load(AtomicOrdering::Relaxed) {
                return Ok(());
            }
            self.geosite_set(code)?;
        }
        // Rebuild the merged indexes here, on the loading thread, so the
        // first routed flow does not pay for it.
        let _ = self.with_site_index(|_| ());
        let _ = self.with_ip_index(|_| ());
        Ok(())
    }

    /// Whether `ip` belongs to the GeoIP category `code`.
    ///
    /// `code` is case-insensitive and may be prefixed with `!` for the
    /// complement (`geoip:!cn`), like Xray. A category that cannot be loaded
    /// never matches, not even through the complement. An IPv4-mapped IPv6
    /// address is matched as its IPv4 address, like Go's `IPNet.Contains`.
    pub fn geoip_match(&self, ip: IpAddr, code: &str) -> bool {
        let ip = normalize_match_ip(ip);
        let (_, reverse) = split_reverse(code);
        let Some(set) = self.geoip_set(code).ok().flatten() else {
            return false;
        };
        set.matches(ip) != reverse
    }

    /// Whether `domain` belongs to the GeoSite category `code`.
    ///
    /// `code` is case-insensitive and may carry `@`-separated attributes
    /// (`cn@ads`): a domain matches only when it has all of them.
    pub fn geosite_match(&self, domain: &str, code: &str) -> bool {
        let Some(site) = self.geosite_set(code).ok().flatten() else {
            return false;
        };
        // Trailing dot stripped by borrow; case is folded inside `matches`.
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        let (_, attrs) = split_attrs(code);
        // Attributes are parsed in place by `matches`; case is folded there
        // too, so the probe name is passed as-is (trailing dot stripped).
        site.matches(domain, attrs)
    }

    /// Categories of the merged index that match `domain`, as code hashes:
    /// the batch form of [`Self::geosite_match`] used by the routing walk.
    ///
    /// The returned set is a conservative superset: an attribute-filtered or
    /// reversed code still needs [`Self::geosite_match`], and
    /// [`CategoryMatches::contains`] answers `None` when the merged index is
    /// not available for the current category generation.
    pub fn geosite_matches(&self, domain: &str) -> CategoryMatches {
        self.with_site_index(|index| index.matches(domain))
            .unwrap_or_default()
    }

    /// Categories of the merged index that contain `ip`, as code hashes: the
    /// batch form of [`Self::geoip_match`] for the routing walk.
    ///
    /// Same contract as [`Self::geosite_matches`]: a `!`-reversed code still
    /// needs the exact check.
    pub fn geoip_matches(&self, ip: IpAddr) -> CategoryMatches {
        let ip = normalize_match_ip(ip);
        self.with_ip_index(|index| index.matches(ip))
            .unwrap_or_default()
    }

    /// Runs `f` on the merged site index for the current generation, rebuilding
    /// it when a category was loaded since the last build.
    ///
    /// `None` when the rebuild could not run right now (another thread holds
    /// the index or the category map): callers fall back to per-category
    /// checks, which are always correct.
    fn with_site_index<R>(&self, f: impl FnOnce(&MergedSiteIndex) -> R) -> Option<R> {
        let generation = self.inner.geosite.generation.load(AtomicOrdering::Relaxed);
        // Never block a flow on a rebuild: a failed try falls back to exact checks.
        if let Ok(index) = self.inner.site_index.try_read()
            && let Some(index) = index.as_ref()
            && index.generation == generation
        {
            return Some(f(index));
        }
        let mut slot = self.inner.site_index.try_write().ok()?;
        let categories = self.inner.geosite.categories.try_read().ok()?;
        // Read the generation under the category lock: writers bump it while
        // holding the write lock, so index and map state agree.
        let generation = self.inner.geosite.generation.load(AtomicOrdering::Relaxed);
        if slot
            .as_ref()
            .is_none_or(|index| index.generation != generation)
        {
            *slot = Some(Arc::new(MergedSiteIndex::build(&categories, generation)));
        }
        let index = slot.as_ref()?;
        Some(f(index))
    }

    /// Like [`Self::with_site_index`], for the merged GeoIP index.
    fn with_ip_index<R>(&self, f: impl FnOnce(&MergedIpIndex) -> R) -> Option<R> {
        let generation = self.inner.geoip.generation.load(AtomicOrdering::Relaxed);
        // Never block a flow on a rebuild: a failed try falls back to exact checks.
        if let Ok(index) = self.inner.ip_index.try_read()
            && let Some(index) = index.as_ref()
            && index.generation == generation
        {
            return Some(f(index));
        }
        let mut slot = self.inner.ip_index.try_write().ok()?;
        let categories = self.inner.geoip.categories.try_read().ok()?;
        let generation = self.inner.geoip.generation.load(AtomicOrdering::Relaxed);
        if slot
            .as_ref()
            .is_none_or(|index| index.generation != generation)
        {
            *slot = Some(Arc::new(MergedIpIndex::build(&categories, generation)));
        }
        let index = slot.as_ref()?;
        Some(f(index))
    }

    /// Monotonic counter bumped whenever a category is inserted or decoded;
    /// the routing decision cache keys its validity on it.
    fn generation(&self) -> u64 {
        self.inner
            .geoip
            .generation
            .load(AtomicOrdering::Relaxed)
            .wrapping_add(self.inner.geosite.generation.load(AtomicOrdering::Relaxed))
    }

    /// Loaded and failed category counters (see [`GeoStats`]).
    pub fn stats(&self) -> GeoStats {
        let (geoip, geoip_failed) = self.inner.geoip.counts();
        let (geosite, geosite_failed) = self.inner.geosite.counts();
        GeoStats {
            geoip,
            geosite,
            failed: geoip_failed + geosite_failed,
        }
    }

    /// Whether no file and no category is loaded.
    pub fn is_empty(&self) -> bool {
        let stats = self.stats();
        self.inner.geoip.path.is_none()
            && self.inner.geosite.path.is_none()
            && stats.geoip == 0
            && stats.geosite == 0
            && stats.failed == 0
    }

    fn geoip_set(&self, spec: &str) -> Result<Option<Arc<GeoIpSet>>, GeoError> {
        let (code, _) = split_reverse(spec);
        // No uppercase copy here: GeoFile looks codes up case-insensitively.
        self.inner.geoip.get(code.trim(), parse_geoip)
    }

    fn geosite_set(&self, spec: &str) -> Result<Option<Arc<GeoSite>>, GeoError> {
        let (code, _) = split_attrs(spec);
        self.inner.geosite.get(code.trim(), parse_geosite)
    }
}

/// Outcome of a background [`GeoData::preload_deferred`] run (T228).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoPreloadOutcome {
    /// Every named category loaded (or was already cached).
    Completed,
    /// A category failed; it is in the failed-category cache and never matches.
    Failed(GeoError),
    /// [`GeoPreloadHandle::cancel`] stopped the run between categories.
    Cancelled,
}

/// Handle of a background geo preload thread (T228).
///
/// Dropping the handle detaches the thread: it keeps its own [`GeoData`]
/// clone and finishes (or fails into the category cache) on its own. Call
/// [`Self::cancel`] to stop it between categories, [`Self::join`] to wait
/// for the [`GeoPreloadOutcome`].
#[derive(Debug)]
pub struct GeoPreloadHandle {
    cancel: Arc<AtomicBool>,
    outcome: Arc<Mutex<Option<GeoPreloadOutcome>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl GeoPreloadHandle {
    /// Whether the preload thread has finished (or could not be spawned).
    pub fn is_finished(&self) -> bool {
        self.thread
            .as_ref()
            .is_none_or(|thread| thread.is_finished())
    }

    /// Requests cancellation; checked between categories, so a category
    /// already decoding still lands in the cache.
    pub fn cancel(&self) {
        self.cancel.store(true, AtomicOrdering::Relaxed);
    }

    /// The outcome once the thread has published it, `None` while running.
    pub fn outcome(&self) -> Option<GeoPreloadOutcome> {
        self.outcome
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Waits for the preload thread and returns its outcome.
    pub fn join(mut self) -> GeoPreloadOutcome {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.outcome()
            .unwrap_or(GeoPreloadOutcome::Failed(GeoError::Io {
                path: "geo preload thread".to_owned(),
                message: "thread ended without an outcome".to_owned(),
            }))
    }
}

/// `!` toggles the complement, as in Xray (`!!cn` is `cn`).
fn split_reverse(spec: &str) -> (&str, bool) {
    let spec = spec.trim();
    let rest = spec.trim_start_matches('!');
    let reverse = (spec.len() - rest.len()) % 2 == 1;
    (rest, reverse)
}

fn split_attrs(spec: &str) -> (&str, &str) {
    match spec.split_once('@') {
        Some((code, attrs)) => (code, attrs),
        None => (spec, ""),
    }
}

/// Uppercases a category code, borrowing when it is already canonical.
fn normalize_code(code: &str) -> Cow<'_, str> {
    let trimmed = code.trim();
    if trimmed.len() != code.len() || trimmed.bytes().any(|byte| byte.is_ascii_lowercase()) {
        Cow::Owned(trimmed.to_ascii_uppercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

/// Category code stored uppercase. Lookups hash the probe code with case
/// folded (see [`code_hash`]) so a lowercase config code (`geosite:cn`) hits
/// without allocating an uppercase copy; collisions compare in full.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CodeKey(Box<str>);

/// Case-folded hash of a category code.
fn code_hash(code: &str) -> u64 {
    let mut hasher = RapidHasher::default();
    hasher.write_usize(code.len());
    for byte in code.bytes() {
        hasher.write_u8(byte.to_ascii_uppercase());
    }
    hasher.finish()
}

/// `code_hash -> entries` map used for category codes and the file index.
type CodeMap<V> = RapidHashMap<u64, Vec<(CodeKey, V)>>;

fn code_map_get<'a, V>(map: &'a CodeMap<V>, code: &str) -> Option<&'a V> {
    map.get(&code_hash(code))?
        .iter()
        .find_map(|(key, value)| key.0.eq_ignore_ascii_case(code).then_some(value))
}

fn code_map_get_mut<'a, V>(map: &'a mut CodeMap<V>, code: &str) -> Option<&'a mut V> {
    map.get_mut(&code_hash(code))?
        .iter_mut()
        .find_map(|(key, value)| key.0.eq_ignore_ascii_case(code).then_some(value))
}

fn code_map_insert<V>(map: &mut CodeMap<V>, key: CodeKey, value: V) {
    let bucket = map.entry(code_hash(&key.0)).or_default();
    if let Some(slot) = bucket
        .iter_mut()
        .find(|(existing, _)| existing.0.eq_ignore_ascii_case(&key.0))
    {
        slot.1 = value;
    } else {
        bucket.push((key, value));
    }
}

/// File bytes behind a `.dat` path: memory-mapped, except that an empty
/// file (which cannot be mapped) is held as an owned empty buffer.
enum GeoSource {
    Mapped(memmap2::Mmap),
    Owned(Vec<u8>),
}

impl GeoSource {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Mapped(mmap) => mmap,
            Self::Owned(bytes) => bytes,
        }
    }

    /// Hands the pages covering `offset..offset+len` back to the kernel
    /// (Unix `MADV_DONTNEED`): file-backed pages leave RSS at once and
    /// fault back from the page cache on the next decode. No-op elsewhere
    /// and for the owned fallback.
    ///
    /// Callers must not hold references into the mapping: category loads
    /// are serialized by the categories write lock, and this runs only
    /// after the index scan / category parse that borrowed the slice
    /// finished.
    fn release_pages(&self, offset: usize, len: usize) {
        #[cfg(unix)]
        if let Self::Mapped(mmap) = self {
            // SAFETY: see the doc comment — no borrow of the mapping is
            // live, and this mapping is private to this `GeoFile`.
            let _ = unsafe {
                mmap.unchecked_advise_range(memmap2::UncheckedAdvice::DontNeed, offset, len)
            };
        }
        #[cfg(not(unix))]
        let _ = (offset, len);
    }
}

/// One category of a `.dat` file, decoded on demand.
struct GeoFile<C> {
    /// `geoip` or `geosite`: only used in error messages.
    kind: &'static str,
    /// The `.dat` file; `None` for in-memory-only data.
    path: Option<PathBuf>,
    /// File bytes, mapped on first use (see [`GeoSource`]).
    source: OnceLock<Result<GeoSource, GeoError>>,
    /// Category code -> entry body range, built by scanning the file once.
    index: OnceLock<Result<CodeMap<FileEntry>, GeoError>>,
    /// Decoded categories (or the error that decoding them raised).
    categories: CategoryCache<C>,
    /// Bumped whenever a category enters the cache (see `GeoData::generation`).
    generation: AtomicU64,
}

/// Decoded category or the error that decoding raised, by category code.
type CategoryCache<C> = RwLock<CodeMap<Result<Arc<C>, GeoError>>>;

/// Where one category entry body lives in a `.dat` file.
#[derive(Debug, Clone, Copy)]
struct FileEntry {
    offset: u64,
    len: usize,
}

impl<C> Default for GeoFile<C> {
    fn default() -> Self {
        Self::new("geo")
    }
}

impl<C> GeoFile<C> {
    fn new(kind: &'static str) -> Self {
        Self {
            kind,
            path: None,
            source: OnceLock::new(),
            index: OnceLock::new(),
            categories: RwLock::new(RapidHashMap::new()),
            generation: AtomicU64::new(0),
        }
    }

    fn with_path(kind: &'static str, path: Option<PathBuf>) -> Self {
        Self {
            path,
            ..Self::new(kind)
        }
    }

    /// Registers an already decoded category (in-memory load).
    fn insert(&self, code: String, value: Arc<C>) {
        code_map_insert(
            &mut self
                .categories
                .write()
                .unwrap_or_else(PoisonError::into_inner),
            CodeKey(code.into_boxed_str()),
            Ok(value),
        );
        self.generation.fetch_add(1, AtomicOrdering::Relaxed);
    }

    /// Returns the category `code` (any case), decoding it from the file on
    /// first use.
    ///
    /// `Ok(None)` means there is no data source at all (no file and nothing
    /// loaded in memory); a file or parse error is cached and returned again.
    fn get(
        &self,
        code: &str,
        parse: impl FnOnce(&[u8]) -> Result<C, GeoError>,
    ) -> Result<Option<Arc<C>>, GeoError> {
        {
            let categories = self
                .categories
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = code_map_get(&categories, code) {
                return entry.clone().map(Some);
            }
        }
        if self.path.is_none() {
            return Ok(None);
        }
        let mut categories = self
            .categories
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = code_map_get(&categories, code) {
            return entry.clone().map(Some);
        }
        // Slow path only: normalize once for the error message and the key.
        let normalized = normalize_code(code).into_owned();
        let result = self.load(&normalized, parse).map(Arc::new);
        if let Err(error) = &result {
            log::warn!("geo {}: {error}", self.kind);
        }
        code_map_insert(
            &mut categories,
            CodeKey(normalized.into_boxed_str()),
            result.clone(),
        );
        self.generation.fetch_add(1, AtomicOrdering::Relaxed);
        result.map(Some)
    }

    fn load(
        &self,
        code: &str,
        parse: impl FnOnce(&[u8]) -> Result<C, GeoError>,
    ) -> Result<C, GeoError> {
        let index = self.index()?;
        let entry = *code_map_get(index, code).ok_or_else(|| GeoError::UnknownCategory {
            code: code.to_string(),
            file: self.file_label(),
        })?;
        let source = self.source()?;
        let start = usize::try_from(entry.offset).map_err(|_| GeoError::InvalidLength)?;
        let end = start
            .checked_add(entry.len)
            .ok_or(GeoError::Truncated(start))?;
        let parsed = {
            let body = source
                .as_slice()
                .get(start..end)
                .ok_or(GeoError::Truncated(start))?;
            parse(body)
        };
        // The parse borrowed the mapping slice; it is finished here, and
        // category loads hold the categories write lock, so no other
        // thread is reading this file's mapping right now.
        source.release_pages(start, entry.len);
        parsed
    }

    fn index(&self) -> Result<&CodeMap<FileEntry>, GeoError> {
        if self.index.get().is_none() {
            let _ = self.index.set(self.build_index());
        }
        match self.index.get().expect("index set above") {
            Ok(index) => Ok(index),
            Err(error) => Err(error.clone()),
        }
    }

    fn source(&self) -> Result<&GeoSource, GeoError> {
        if self.source.get().is_none() {
            let _ = self.source.set(self.open_source());
        }
        match self.source.get().expect("source set above") {
            Ok(source) => Ok(source),
            Err(error) => Err(error.clone()),
        }
    }

    /// Maps the `.dat` file (an empty file stays an owned empty buffer, as
    /// zero-length mappings are not portable). The mapping stays alive for
    /// the lifetime of this `GeoFile`; its pages are page-cache backed and
    /// are released after each scan/decode (see [`GeoSource::release_pages`]).
    fn open_source(&self) -> Result<GeoSource, GeoError> {
        let Some(path) = self.path.as_deref() else {
            return Ok(GeoSource::Owned(Vec::new()));
        };
        let file = std::fs::File::open(path).map_err(|error| io_error(path, error))?;
        let len = file
            .metadata()
            .map_err(|error| io_error(path, error))?
            .len();
        if len == 0 {
            return Ok(GeoSource::Owned(Vec::new()));
        }
        // SAFETY: the mapping is only read, and `.dat` files are bundled
        // static assets: they are never truncated or rewritten in place
        // while a `GeoData` mapping them is alive (an update installs a new
        // file for a new `GeoData`). A file mutated under a live mapping
        // could SIGBUS, exactly as with any mmap reader.
        let mmap = unsafe { memmap2::Mmap::map(&file) }.map_err(|error| io_error(path, error))?;
        Ok(GeoSource::Mapped(mmap))
    }

    /// Walks the top-level entries of the mapping once, recording where
    /// each category body starts. Only the small index stays resident.
    fn build_index(&self) -> Result<CodeMap<FileEntry>, GeoError> {
        if self.path.is_none() {
            return Ok(RapidHashMap::new());
        }
        let source = self.source()?;
        let (index, len) = {
            let data = source.as_slice();
            let mut reader = ProtoReader::new(data);
            let mut index = RapidHashMap::new();
            while let Some((field, wire)) = reader.next_tag()? {
                if wire == WIRE_LEN {
                    let body = reader.read_len_delimited()?;
                    // The entry body starts after the length varint, not at
                    // the position the tag reader stopped at.
                    let offset = reader.pos - body.len();
                    if field == 1 {
                        let code = entry_code(body)?;
                        if !code.is_empty() && code_map_get(&index, &code).is_none() {
                            code_map_insert(
                                &mut index,
                                CodeKey(normalize_code(&code).into_owned().into_boxed_str()),
                                FileEntry {
                                    offset: offset as u64,
                                    len: body.len(),
                                },
                            );
                        }
                    }
                } else {
                    reader.skip(wire)?;
                }
            }
            (index, data.len())
        };
        // Same serialization argument as in `load`: this scan ran under the
        // categories write lock, and no mapping borrow is live any more.
        source.release_pages(0, len);
        Ok(index)
    }

    fn counts(&self) -> (usize, usize) {
        let categories = self
            .categories
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let mut loaded = 0;
        let mut failed = 0;
        for entry in categories.values().flatten() {
            match &entry.1 {
                Ok(_) => loaded += 1,
                Err(_) => failed += 1,
            }
        }
        (loaded, failed)
    }

    /// Checks that every `code` exists in the file index, decoding nothing
    /// (see [`GeoData::validate_categories`]).
    fn validate<'a>(&self, codes: impl IntoIterator<Item = &'a str>) -> Result<(), GeoError> {
        if self.path.is_none() {
            return Ok(());
        }
        let index = self.index()?;
        for code in codes {
            if code_map_get(index, code).is_none() {
                return Err(GeoError::UnknownCategory {
                    code: code.to_string(),
                    file: self.file_label(),
                });
            }
        }
        Ok(())
    }

    fn file_label(&self) -> String {
        self.path
            .as_deref()
            .map_or_else(|| self.kind.to_string(), |path| path.display().to_string())
    }
}

impl GeoFile<GeoIpSet> {
    /// Inserts a geoip set, merging it into an already loaded set for the
    /// same code (a payload may repeat a code, and repeated in-memory loads
    /// must accumulate like the old map-based path did).
    fn insert_merged(&self, code: Box<str>, value: Arc<GeoIpSet>) {
        let mut categories = self
            .categories
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        match code_map_get_mut(&mut categories, &code) {
            Some(Ok(existing)) => *existing = Arc::new(existing.merged_with(&value)),
            _ => code_map_insert(&mut categories, CodeKey(code), Ok(value)),
        }
        self.generation.fetch_add(1, AtomicOrdering::Relaxed);
    }
}

fn io_error(path: &Path, error: std::io::Error) -> GeoError {
    GeoError::Io {
        path: path.display().to_string(),
        message: error.to_string(),
    }
}

/// First `country_code`/`code` field of a `GeoSite`/`GeoIP` entry body.
fn entry_code(data: &[u8]) -> Result<String, GeoError> {
    let mut reader = ProtoReader::new(data);
    while let Some((field, wire)) = reader.next_tag()? {
        if field == 1 && wire == WIRE_LEN {
            return Ok(reader.read_string("geo category code")?.to_string());
        }
        reader.skip(wire)?;
    }
    Ok(String::new())
}

/// One decoded geosite category.
///
/// Values live in one text arena; entries are small `(range, attrs)` records.
/// Suffix entries are sorted by reversed text so a lookup binary-searches each
/// label suffix of the name, exact entries are sorted by text, keyword entries
/// are compiled into an Aho-Corasick automaton at [`GeoSite::finish`], and
/// regex entries (rare) are scanned linearly.
#[derive(Debug, Default)]
struct GeoSite {
    text: String,
    suffix: Vec<SiteEntry>,
    exact: Vec<SiteEntry>,
    keyword: Vec<SiteEntry>,
    keyword_machine: AhoCorasick,
    regex: Vec<RegexEntry>,
    /// Attribute names used by this category; bit `i` is `attrs[i]`.
    attrs: Vec<Box<str>>,
}

#[derive(Debug, Clone, Copy)]
struct SiteEntry {
    start: u32,
    len: u32,
    attrs: u16,
}

#[derive(Debug)]
struct RegexEntry {
    /// Pattern text, kept for the merged index (`RegexSet` compiles from it).
    pattern: Box<str>,
    regex: Regex,
    attrs: u16,
}

impl GeoSite {
    /// Attributes are stored as a `u16` bitmask; the real files use four
    /// names, so the cap is only a guard against pathological input.
    const MAX_ATTRS: usize = 16;

    /// v2ray `Domain.Type`: 0 = plain/substring, 1 = regex, 2 = domain
    /// (suffix), 3 = full (exact).
    fn push(&mut self, kind: u64, value: &str, attrs: &[&str]) {
        let attrs = self.attr_mask(attrs);
        match kind {
            0 | 2 | 3 => {
                let Ok(len) = u32::try_from(value.len()) else {
                    log::warn!("geosite: ignoring an oversized domain");
                    return;
                };
                let Ok(start) = u32::try_from(self.text.len()) else {
                    log::warn!("geosite: category text exceeds 4 GiB, ignoring {value:?}");
                    return;
                };
                if start.checked_add(len).is_none() {
                    log::warn!("geosite: category text exceeds 4 GiB, ignoring {value:?}");
                    return;
                }
                // Files store lowercase domains: borrow the slice into the
                // arena with no temporary allocation on the common path.
                if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
                    self.text
                        .extend(value.chars().map(|c| c.to_ascii_lowercase()));
                } else {
                    self.text.push_str(value);
                }
                let entry = SiteEntry { start, len, attrs };
                match kind {
                    0 => self.keyword.push(entry),
                    2 => self.suffix.push(entry),
                    _ => self.exact.push(entry),
                }
            }
            1 => match Regex::new(value) {
                Ok(regex) => self.regex.push(RegexEntry {
                    pattern: value.into(),
                    regex,
                    attrs,
                }),
                Err(error) => log::warn!("geosite: ignoring invalid regex {value:?}: {error}"),
            },
            other => log::debug!("geosite: ignoring unknown domain type {other}"),
        }
    }

    fn attr_mask(&mut self, attrs: &[&str]) -> u16 {
        let mut mask = 0u16;
        for raw in attrs {
            let attr = raw.trim();
            if attr.is_empty() {
                continue;
            }
            // Interned names are stored lowercase; a case-insensitive hit
            // needs no allocation (the common case: `cn` on many domains).
            let id = match self
                .attrs
                .iter()
                .position(|known| known.eq_ignore_ascii_case(attr))
            {
                Some(id) => id,
                None if self.attrs.len() < Self::MAX_ATTRS => {
                    self.attrs.push(attr.to_ascii_lowercase().into_boxed_str());
                    self.attrs.len() - 1
                }
                None => {
                    log::warn!(
                        "geosite: more than {} attributes, {attr:?} ignored",
                        Self::MAX_ATTRS
                    );
                    continue;
                }
            };
            mask |= 1u16 << id;
        }
        mask
    }

    fn finish(&mut self) {
        let text = &self.text;
        self.suffix
            .sort_unstable_by(|a, b| cmp_reversed(site_text(text, a), site_text(text, b)));
        self.exact
            .sort_unstable_by(|a, b| site_text(text, a).cmp(site_text(text, b)));
        let patterns: Vec<&str> = self
            .keyword
            .iter()
            .map(|entry| site_text(text, entry))
            .collect();
        self.keyword_machine = AhoCorasick::build(patterns);
    }

    fn text_of(&self, entry: &SiteEntry) -> &str {
        site_text(&self.text, entry)
    }

    /// Whether `domain` (any case) is in the category with all attributes
    /// named in `required` (the raw `@`-separated suffix of a
    /// `geosite:code@attr` spec, possibly empty). Attributes are parsed in
    /// place and comparisons lowercase bytes on the fly: the hot match path
    /// allocates nothing for the attribute list, and the only allocation is
    /// a lowercased copy for regex entries when the name carries uppercase.
    fn matches(&self, domain: &str, required: &str) -> bool {
        let Some(mask) = self.required_mask(required) else {
            return false;
        };
        if self.suffix_match(domain, mask) || self.exact_match(domain, mask) {
            return true;
        }
        if !self.keyword_machine.is_empty() {
            let mut found = false;
            self.keyword_machine.for_each_match(domain, |pattern| {
                if let Some(entry) = self.keyword.get(pattern as usize)
                    && entry.attrs & mask == mask
                {
                    found = true;
                }
            });
            if found {
                return true;
            }
        } else if !self.keyword.is_empty()
            && self.keyword.iter().any(|entry| {
                entry.attrs & mask == mask && contains_lower(domain, self.text_of(entry))
            })
        {
            return true;
        }
        if self.regex.is_empty() {
            return false;
        }
        let lowered;
        let haystack = if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
            lowered = domain.to_ascii_lowercase();
            lowered.as_str()
        } else {
            domain
        };
        self.regex
            .iter()
            .any(|entry| entry.attrs & mask == mask && entry.regex.is_match(haystack))
    }

    /// Bitmask of the requested attributes, or `None` when one is unknown to
    /// this category (then no domain can carry it).
    fn required_mask(&self, required: &str) -> Option<u16> {
        let mut mask = 0u16;
        for attr in required.split('@').filter(|attr| !attr.is_empty()) {
            let id = self
                .attrs
                .iter()
                .position(|known| known.eq_ignore_ascii_case(attr))?;
            mask |= 1u16 << id;
        }
        Some(mask)
    }

    fn suffix_match(&self, domain: &str, required: u16) -> bool {
        let mut candidate = domain;
        loop {
            let start = self.suffix.partition_point(|entry| {
                cmp_reversed_lower(self.text_of(entry), candidate) == Ordering::Less
            });
            for entry in &self.suffix[start..] {
                match cmp_reversed_lower(self.text_of(entry), candidate) {
                    Ordering::Equal => {
                        if entry.attrs & required == required {
                            return true;
                        }
                    }
                    Ordering::Greater => break,
                    Ordering::Less => unreachable!("suffix entries are sorted"),
                }
            }
            match candidate.find('.') {
                Some(dot) => candidate = &candidate[dot + 1..],
                None => return false,
            }
        }
    }

    fn exact_match(&self, domain: &str, required: u16) -> bool {
        let start = self
            .exact
            .partition_point(|entry| cmp_lower(self.text_of(entry), domain) == Ordering::Less);
        for entry in &self.exact[start..] {
            match cmp_lower(self.text_of(entry), domain) {
                Ordering::Equal => {
                    if entry.attrs & required == required {
                        return true;
                    }
                }
                Ordering::Greater => return false,
                Ordering::Less => unreachable!("exact entries are sorted"),
            }
        }
        false
    }
}

/// Loaded categories of one `.dat` file, sorted by code (deterministic slot
/// order for merged indexes).
fn loaded_categories<C>(categories: &CodeMap<Result<Arc<C>, GeoError>>) -> Vec<(&str, &Arc<C>)> {
    let mut loaded: Vec<(&str, &Arc<C>)> = Vec::new();
    for bucket in categories.values() {
        for (key, value) in bucket {
            if let Ok(category) = value {
                loaded.push((key.0.as_ref(), category));
            }
        }
    }
    loaded.sort_unstable_by(|a, b| a.0.cmp(b.0));
    loaded
}

/// Static hash index over domain entries.
///
/// Entries are sorted by the 32-bit text hash and packed into one `u64`
/// (`hash << 32 | value`), with a fence directory over the top hash bits: a
/// probe is one directory read plus a binary search inside a short bucket
/// (about 64 entries), never a walk over a long text array.
///
/// The value packs the category slot and the entry index, so a probe can
/// verify the full text: a positive answer is exact, not a hash guess.
struct TextHashIndex {
    entries: Vec<u64>,
    /// `directory[b]` is the first entry of bucket `b`, `directory[b + 1]`
    /// its end.
    directory: Vec<u32>,
    /// Right shift of the hash that yields the bucket index.
    shift: u32,
}

/// Bits of the packed value that hold the entry index.
const ENTRY_BITS: u32 = 20;
/// Mask of the packed entry index.
const ENTRY_MASK: u32 = (1 << ENTRY_BITS) - 1;
/// Largest category slot the packed value can hold.
const MAX_PACKED_SLOT: usize = 1 << (32 - ENTRY_BITS);

/// Hash of one text in lookup orientation.
fn text_hash(bytes: &[u8]) -> u32 {
    let mut hasher = RapidHasher::default();
    hasher.write(bytes);
    hasher.finish() as u32
}

/// Packs a category slot and entry index into the low half of an index
/// entry, `None` when they do not fit (the index is then marked incomplete
/// and every check uses the exact per-category path).
fn pack_value(slot: usize, entry: u32) -> Option<u32> {
    if slot >= MAX_PACKED_SLOT || u64::from(entry) > u64::from(ENTRY_MASK) {
        return None;
    }
    Some((slot as u32) << ENTRY_BITS | entry)
}

impl TextHashIndex {
    /// Builds the index from `(hash, packed value)` pairs.
    fn build(entries: impl IntoIterator<Item = (u32, u32)>) -> Self {
        let mut entries: Vec<u64> = entries
            .into_iter()
            .map(|(hash, value)| (u64::from(hash) << 32) | u64::from(value))
            .collect();
        radix_sort_by_hash(&mut entries);
        let len = entries.len();
        // About 8 entries per bucket: a bucket is one or two cache lines and
        // the directory stays small (len / 8 × 4 bytes).
        let buckets = (len / 8).max(1).next_power_of_two().clamp(64, 1 << 16);
        let shift = 32 - buckets.trailing_zeros();
        let mut directory = vec![0u32; buckets + 1];
        for entry in &entries {
            directory[(((entry >> 32) as u32) >> shift) as usize + 1] += 1;
        }
        for bucket in 0..buckets {
            directory[bucket + 1] += directory[bucket];
        }
        Self {
            entries,
            directory,
            shift,
        }
    }

    /// Calls `f(slot, entry)` for every stored entry sharing `hash`; the
    /// caller compares the full text (a hash can collide).
    fn probe(&self, hash: u32, mut f: impl FnMut(u16, u32)) {
        let bucket = (hash >> self.shift) as usize;
        let start = self.directory[bucket] as usize;
        let end = self.directory[bucket + 1] as usize;
        let bucket = &self.entries[start..end];
        let key = u64::from(hash) << 32;
        let offset = bucket.partition_point(|&entry| entry < key);
        for &entry in &bucket[offset..] {
            if (entry >> 32) as u32 != hash {
                break;
            }
            let value = entry as u32;
            f((value >> ENTRY_BITS) as u16, value & ENTRY_MASK);
        }
    }
}

/// LSD radix sort of index entries by their top 32 bits (the text hash),
/// keeping each packed value with its hash: four linear passes instead of a
/// comparison sort that would miss the cache on every swap.
fn radix_sort_by_hash(entries: &mut Vec<u64>) {
    let len = entries.len();
    if len < 2 {
        return;
    }
    let mut scratch = vec![0u64; len];
    for shift in [32u32, 40, 48, 56] {
        let mut counts = [0usize; 256];
        for &entry in entries.iter() {
            counts[(entry >> shift) as u8 as usize] += 1;
        }
        let mut offset = 0;
        for count in &mut counts {
            let taken = *count;
            *count = offset;
            offset += taken;
        }
        for &entry in entries.iter() {
            let bucket = (entry >> shift) as u8 as usize;
            scratch[counts[bucket]] = entry;
            counts[bucket] += 1;
        }
        std::mem::swap(entries, &mut scratch);
    }
}

/// One loaded category of a merged geo index: the match set reports its
/// case-folded code hash, and the site is kept for full-text verification.
struct MergedSiteSlot {
    hash: u64,
    site: Arc<GeoSite>,
}

impl MergedSiteSlot {
    fn suffix_text(&self, entry: u32) -> &str {
        self.site.text_of(&self.site.suffix[entry as usize])
    }

    fn exact_text(&self, entry: u32) -> &str {
        self.site.text_of(&self.site.exact[entry as usize])
    }
}

/// All loaded GeoSite categories in one suffix hash index, one exact hash
/// index, one Aho-Corasick automaton and one regex matcher.
///
/// This is the static index behind [`GeoData::geosite_matches`]: one domain
/// probe walks the union of the categories instead of each category, so a
/// table with a hundred `geosite:` rules costs one probe per label plus a
/// handful of set lookups, not O(categories · log n).
struct MergedSiteIndex {
    generation: u64,
    /// Category slot: case-folded code hash and the site it names.
    slots: Vec<MergedSiteSlot>,
    /// Suffix entries by reversed text.
    suffix: TextHashIndex,
    /// Exact entries by text.
    exact: TextHashIndex,
    keyword: AhoCorasick,
    /// Category slot of each keyword pattern, parallel to the automaton's
    /// pattern indices.
    keyword_slots: Vec<u16>,
    regex: MergedRegex,
    /// False when the categories or their entries do not fit the packed
    /// value: the index is then empty and [`Self::matches`] reports an
    /// uncertain answer, so every check uses the exact path.
    complete: bool,
}

/// Merged regex matchers.
///
/// `RegexSet::matches` allocates its result set per call, so the index only
/// asks the set `is_match` (allocation-free) and then reports every category
/// that owns a regex: a conservative answer the full rule check narrows down.
struct MergedRegex {
    /// Combined automaton over every loaded regex pattern; `None` when the
    /// set does not compile (then every regex category is reported).
    set: Option<regex::RegexSet>,
    /// Category slots that own at least one regex entry.
    slots: Vec<u16>,
}

impl MergedSiteIndex {
    fn build(categories: &CodeMap<Result<Arc<GeoSite>, GeoError>>, generation: u64) -> Self {
        // Deterministic slot order (code order), so a rebuild is reproducible.
        let loaded = loaded_categories(categories);
        let slots: Vec<MergedSiteSlot> = loaded
            .iter()
            .map(|(code, site)| MergedSiteSlot {
                hash: code_hash(code),
                site: Arc::clone(site),
            })
            .collect();
        // The packed value holds a 12-bit category slot and a 20-bit entry
        // index; with more categories or entries than that the index cannot
        // answer, and every check falls back to the exact path.
        let fits = loaded.len() < MAX_PACKED_SLOT
            && loaded.iter().all(|(_, site)| {
                site.suffix.len() < ENTRY_MASK as usize && site.exact.len() < ENTRY_MASK as usize
            });
        let mut suffix_entries: Vec<(u32, u32)> = Vec::new();
        let mut exact_entries: Vec<(u32, u32)> = Vec::new();
        let mut keyword_patterns: Vec<&str> = Vec::new();
        let mut keyword_slots = Vec::new();
        let mut regex_patterns: Vec<&str> = Vec::new();
        let mut regex_slots = Vec::new();
        for (slot, (_, site)) in loaded.iter().enumerate() {
            let packed_slot = if fits { slot as u16 } else { 0 };
            if fits {
                for (entry, text) in site.suffix.iter().enumerate() {
                    let packed = pack_value(slot, entry as u32).expect("fits checked above");
                    suffix_entries.push((text_hash(site.text_of(text).as_bytes()), packed));
                }
                for (entry, text) in site.exact.iter().enumerate() {
                    let packed = pack_value(slot, entry as u32).expect("fits checked above");
                    exact_entries.push((text_hash(site.text_of(text).as_bytes()), packed));
                }
            }
            for value in &site.keyword {
                keyword_patterns.push(site.text_of(value));
                keyword_slots.push(packed_slot);
            }
            for value in &site.regex {
                regex_patterns.push(&value.pattern);
                if regex_slots.last() != Some(&packed_slot) {
                    regex_slots.push(packed_slot);
                }
            }
        }
        let suffix = TextHashIndex::build(suffix_entries);
        let exact = TextHashIndex::build(exact_entries);
        let keyword = AhoCorasick::build(keyword_patterns);
        let regex = MergedRegex {
            set: match regex::RegexSet::new(&regex_patterns) {
                Ok(set) => Some(set),
                Err(error) => {
                    log::warn!(
                        "geo merged index: regex set does not compile ({error}); \
                         every regex category will be checked exactly"
                    );
                    None
                }
            },
            slots: regex_slots,
        };
        Self {
            generation,
            slots,
            suffix,
            exact,
            keyword,
            keyword_slots,
            regex,
            complete: fits,
        }
    }

    /// One hash probe in the suffix table for one lowercased name suffix.
    fn probe_suffix(&self, needle: &str, out: &mut CategoryMatches) {
        let hash = text_hash(needle.as_bytes());
        self.suffix.probe(hash, |slot, entry| {
            if self.slots[slot as usize].suffix_text(entry) == needle {
                out.push(self.slots[slot as usize].hash);
            }
        });
    }

    /// One hash probe in the exact table.
    fn probe_exact(&self, probe: &str, out: &mut CategoryMatches) {
        let hash = text_hash(probe.as_bytes());
        self.exact.probe(hash, |slot, entry| {
            let text = self.slots[slot as usize].exact_text(entry);
            if text.len() == probe.len() && text.eq_ignore_ascii_case(probe) {
                out.push(self.slots[slot as usize].hash);
            }
        });
    }

    /// Categories whose suffix/exact/keyword/regex entries match `domain`.
    fn matches(&self, domain: &str) -> CategoryMatches {
        let mut out = CategoryMatches::new();
        if !self.complete {
            out.complete = false;
            return out;
        }
        let domain = domain.strip_suffix('.').unwrap_or(domain);
        // Lowercase once (the stored texts are lowercase); the routing path
        // already hands over a normalized name, so this copies only for
        // uppercase probes.
        const MAX_DOMAIN: usize = 255;
        if domain.len() > MAX_DOMAIN {
            out.complete = false;
            return out;
        }
        let mut lowered = [0u8; MAX_DOMAIN];
        let probe = if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
            for (i, byte) in domain.bytes().enumerate() {
                lowered[i] = byte.to_ascii_lowercase();
            }
            std::str::from_utf8(&lowered[..domain.len()]).expect("ASCII stays UTF-8")
        } else {
            domain
        };
        if !probe.is_empty() {
            // Every suffix of the name after a dot, longest last.
            let mut position = probe.len();
            while let Some(dot) = probe[..position].rfind('.') {
                position = dot;
                self.probe_suffix(&probe[position + 1..], &mut out);
            }
            self.probe_suffix(probe, &mut out);
        }

        self.probe_exact(probe, &mut out);

        if !self.keyword.is_empty() {
            self.keyword.for_each_match(probe, |pattern| {
                if let Some(&slot) = self.keyword_slots.get(pattern as usize) {
                    out.push(self.slots[slot as usize].hash);
                }
            });
        }

        if !self.regex.slots.is_empty() {
            let any = match &self.regex.set {
                Some(set) => set.is_match(probe),
                // No combined automaton: be conservative.
                None => true,
            };
            if any {
                for &slot in &self.regex.slots {
                    out.push(self.slots[slot as usize].hash);
                }
            }
        }
        out
    }
}

/// Merged GeoIP index: the disjoint address segments of every loaded category
/// in one sorted table, each segment carrying the category slots active there.
struct MergedIpIndex {
    generation: u64,
    /// Case-folded code hash per slot.
    slots: Vec<u64>,
    v4: MergedIntervals<u32>,
    v6: MergedIntervals<u128>,
    /// False when the index was skipped for size (see
    /// [`MERGED_IP_RANGE_LIMIT`]): [`Self::matches`] then reports an
    /// uncertain answer and the walk checks categories one by one.
    complete: bool,
}

/// Source ranges above which the merged IP index is not built.
///
/// The segments cost roughly 20–30 bytes per source range (address, span,
/// active slots); at this limit the index stays around 1.5–2 MiB. Beyond it
/// the memory is not worth the lookup win: the per-category check is a binary
/// search over the same ranges and the geo codes are few in real profiles.
const MERGED_IP_RANGE_LIMIT: usize = 65_536;

/// Values (active category slots) above which the merged IP index is not
/// built.
///
/// A segment carries one slot per category active in it, so a set of ranges
/// that all overlap makes the sweep emit `O(active²)` values: 40k ranges of a
/// hostile (or merely pathological) payload already cost ~33 MiB, and the
/// range limit alone allows hundreds of MiB. This cap keeps the worst case at
/// 4 MiB of `u32`; when it is hit the index reports itself incomplete and the
/// routing walk falls back to the exact per-category checks, which are always
/// correct.
const MERGED_IP_VALUE_LIMIT: usize = 1 << 20;

/// Sorted disjoint segments of a merged interval index.
///
/// One segment per address range where the set of covering intervals is
/// constant: a lookup is one binary search plus the slots of that segment,
/// with no backwards scan over overlapping ranges.
struct MergedIntervals<T> {
    starts: Vec<T>,
    /// Per segment: range of [`Self::values`].
    spans: Vec<(u32, u32)>,
    values: Vec<u32>,
}

impl<T> Default for MergedIntervals<T> {
    fn default() -> Self {
        Self {
            starts: Vec::new(),
            spans: Vec::new(),
            values: Vec::new(),
        }
    }
}

/// Address arithmetic the merged interval sweep needs: one past a value.
trait Address: Copy + Ord {
    fn add_one(self) -> Option<Self>;
}

impl Address for u32 {
    fn add_one(self) -> Option<Self> {
        self.checked_add(1)
    }
}

impl Address for u128 {
    fn add_one(self) -> Option<Self> {
        self.checked_add(1)
    }
}

impl<T: Address> MergedIntervals<T> {
    /// Sweeps `(start, end, slot)` inclusive ranges into disjoint segments.
    ///
    /// `None` when the active-slot lists would exceed
    /// [`MERGED_IP_VALUE_LIMIT`]: the caller then reports the merged index as
    /// incomplete instead of allocating an unbounded value list.
    fn build(ranges: impl IntoIterator<Item = (T, T, u32)>) -> Option<Self> {
        enum Event<T> {
            Start(T, u32),
            End(T, u32),
        }
        let mut events: Vec<Event<T>> = Vec::new();
        for (start, end, slot) in ranges {
            events.push(Event::Start(start, slot));
            // `end` is the last address of the range: the interval stops just
            // after it. A range ending at the maximum address keeps its slot
            // to the end of the space (no representable `end + 1`).
            if let Some(after) = end.add_one() {
                events.push(Event::End(after, slot));
            }
        }
        events.sort_unstable_by(|a, b| {
            let key = |event: &Event<T>| match event {
                Event::Start(addr, _) | Event::End(addr, _) => *addr,
            };
            // Removals before insertions at the same address: [s, e] ranges.
            let order = |event: &Event<T>| match event {
                Event::End(..) => 0u8,
                Event::Start(..) => 1,
            };
            key(a).cmp(&key(b)).then_with(|| order(a).cmp(&order(b)))
        });
        let mut out = Self {
            starts: Vec::new(),
            spans: Vec::new(),
            values: Vec::new(),
        };
        let mut active: std::collections::BTreeMap<u32, u32> = std::collections::BTreeMap::new();
        let mut index = 0;
        while index < events.len() {
            let addr = match &events[index] {
                Event::Start(addr, _) | Event::End(addr, _) => *addr,
            };
            let mut changed = false;
            while index < events.len() {
                let event_addr = match &events[index] {
                    Event::Start(addr, _) | Event::End(addr, _) => *addr,
                };
                if event_addr != addr {
                    break;
                }
                match &events[index] {
                    Event::Start(_, slot) => {
                        let count = active.entry(*slot).or_insert(0);
                        *count += 1;
                        if *count == 1 {
                            changed = true;
                        }
                    }
                    Event::End(_, slot) => {
                        if let Some(count) = active.get_mut(slot) {
                            *count -= 1;
                            if *count == 0 {
                                active.remove(slot);
                                changed = true;
                            }
                        }
                    }
                }
                index += 1;
            }
            if !changed {
                continue;
            }
            if out.values.len().saturating_add(active.len()) > MERGED_IP_VALUE_LIMIT {
                return None;
            }
            out.starts.push(addr);
            out.spans.push((
                u32::try_from(out.values.len()).unwrap_or(u32::MAX),
                u32::try_from(active.len()).unwrap_or(u32::MAX),
            ));
            out.values.extend(active.keys().copied());
        }
        Some(out)
    }

    fn for_each_match(&self, ip: T, mut f: impl FnMut(u32)) {
        let index = self.starts.partition_point(|&start| start <= ip);
        if index == 0 {
            return;
        }
        let (start, len) = self.spans[index - 1];
        let start = start as usize;
        let len = len as usize;
        for &slot in &self.values[start..start + len] {
            f(slot);
        }
    }
}

impl MergedIpIndex {
    fn build(categories: &CodeMap<Result<Arc<GeoIpSet>, GeoError>>, generation: u64) -> Self {
        let loaded = loaded_categories(categories);
        let slots: Vec<u64> = loaded.iter().map(|(code, _)| code_hash(code)).collect();
        let ranges: usize = loaded.iter().map(|(_, set)| set.ranges.len()).sum();
        if ranges > MERGED_IP_RANGE_LIMIT {
            return Self {
                generation,
                slots,
                v4: MergedIntervals::default(),
                v6: MergedIntervals::default(),
                complete: false,
            };
        }
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (slot, (_, set)) in loaded.iter().enumerate() {
            let slot = slot as u32;
            for (&start, &end) in set.ranges.v4_starts.iter().zip(&set.ranges.v4_ends) {
                v4.push((start, end, slot));
            }
            for (&start, &end) in set.ranges.v6_starts.iter().zip(&set.ranges.v6_ends) {
                v6.push((start, end, slot));
            }
        }
        // The sweep can emit `O(active²)` values on overlapping ranges; the
        // value cap turns that into an incomplete index (exact fallback)
        // instead of an allocation blow-up (T481).
        let v4 = MergedIntervals::build(v4);
        let v6 = if v4.is_some() {
            MergedIntervals::build(v6)
        } else {
            None
        };
        match (v4, v6) {
            (Some(v4), Some(v6)) => Self {
                generation,
                slots,
                v4,
                v6,
                complete: true,
            },
            _ => Self {
                generation,
                slots,
                v4: MergedIntervals::default(),
                v6: MergedIntervals::default(),
                complete: false,
            },
        }
    }

    fn matches(&self, ip: IpAddr) -> CategoryMatches {
        let mut out = CategoryMatches::new();
        if !self.complete {
            out.complete = false;
            return out;
        }
        match ip {
            IpAddr::V4(address) => self.v4.for_each_match(u32::from(address), |slot| {
                out.push(self.slots[slot as usize]);
            }),
            IpAddr::V6(address) => self.v6.for_each_match(u128::from(address), |slot| {
                out.push(self.slots[slot as usize]);
            }),
        }
        out
    }
}

/// Case-insensitive substring test without allocating (fallback path before
/// `finish` builds the automaton).
fn contains_lower(haystack: &str, needle: &str) -> bool {
    // `needle` is stored lowercase.
    haystack
        .as_bytes()
        .windows(needle.len().max(1))
        .any(|window| window.equal_lower(needle))
}

trait EqualLower {
    fn equal_lower(&self, needle: &str) -> bool;
}

impl EqualLower for [u8] {
    fn equal_lower(&self, needle: &str) -> bool {
        self.len() == needle.len()
            && self
                .iter()
                .zip(needle.bytes())
                .all(|(&byte, want)| byte.to_ascii_lowercase() == want)
    }
}

/// Compares two strings with ASCII case folded.
fn cmp_lower(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    for (x, y) in a.iter().zip(b.iter()) {
        let ord = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

fn site_text<'a>(text: &'a str, entry: &SiteEntry) -> &'a str {
    let start = entry.start as usize;
    &text[start..start + entry.len as usize]
}

/// Compares strings from their end, the order suffix domains are stored in.
fn cmp_reversed(a: &str, b: &str) -> Ordering {
    a.bytes().rev().cmp(b.bytes().rev())
}

/// [`cmp_reversed`] with ASCII case folded (stored entries are lowercase,
/// the probe name need not be). Hand loop: the iterator `Map` version cost
/// ~50ns per geosite lookup on the bench category.
fn cmp_reversed_lower(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut i = 0;
    loop {
        match (a.len().checked_sub(i + 1), b.len().checked_sub(i + 1)) {
            (Some(ai), Some(bi)) => {
                let ord = a[ai].to_ascii_lowercase().cmp(&b[bi].to_ascii_lowercase());
                if ord != Ordering::Equal {
                    return ord;
                }
                i += 1;
            }
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (None, None) => return Ordering::Equal,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct GeoIpSet {
    ranges: MergedRanges,
}

impl GeoIpSet {
    fn matches(&self, ip: IpAddr) -> bool {
        self.ranges.contains(ip)
    }

    /// Union of two sets for the same code (repeated payload entries).
    fn merged_with(&self, other: &Self) -> Self {
        Self {
            ranges: self.ranges.merged_with(&other.ranges),
        }
    }
}

/// Disjoint, merged, sorted address intervals per family: membership is one
/// binary search instead of a backwards scan over overlapping ranges.
///
/// IPv4 intervals are stored as `u32`: the v4 half of a real `geoip.dat` is
/// about half of all ranges, and keeping it in the `u128` the v6 space needs
/// would quadruple its share for nothing.
#[derive(Debug, Clone, Default)]
struct MergedRanges {
    v4_starts: Vec<u32>,
    v4_ends: Vec<u32>,
    v6_starts: Vec<u128>,
    v6_ends: Vec<u128>,
}

/// Merges inclusive intervals, coalescing overlaps and adjacent ranges;
/// returns the parallel start/end arrays.
fn merge_intervals<T: Address>(mut entries: Vec<(T, T)>) -> (Vec<T>, Vec<T>) {
    entries.sort_unstable();
    let mut starts: Vec<T> = Vec::new();
    let mut ends: Vec<T> = Vec::new();
    for (start, end) in entries {
        if let Some(last_end) = ends.last_mut() {
            // `add_one` is `None` at the top of the space: a range ending
            // there keeps that address and cannot be adjacent to anything.
            let adjacent = last_end.add_one() == Some(start);
            if start <= *last_end || adjacent {
                if end > *last_end {
                    *last_end = end;
                }
                continue;
            }
        }
        starts.push(start);
        ends.push(end);
    }
    (starts, ends)
}

/// One binary search in a merged interval list.
fn contains_in<T: Address>(starts: &[T], ends: &[T], ip: T) -> bool {
    let index = starts.partition_point(|&start| start <= ip);
    index > 0 && ends[index - 1] >= ip
}

impl MergedRanges {
    fn from_parts(v4: Vec<(u32, u32)>, v6: Vec<(u128, u128)>) -> Self {
        let (v4_starts, v4_ends) = merge_intervals(v4);
        let (v6_starts, v6_ends) = merge_intervals(v6);
        Self {
            v4_starts,
            v4_ends,
            v6_starts,
            v6_ends,
        }
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => contains_in(&self.v4_starts, &self.v4_ends, u32::from(v4)),
            IpAddr::V6(v6) => contains_in(&self.v6_starts, &self.v6_ends, u128::from(v6)),
        }
    }

    fn merged_with(&self, other: &Self) -> Self {
        let pair = |starts: &[u128], ends: &[u128]| -> Vec<(u128, u128)> {
            starts.iter().copied().zip(ends.iter().copied()).collect()
        };
        let mut v4: Vec<(u32, u32)> = self
            .v4_starts
            .iter()
            .copied()
            .zip(self.v4_ends.iter().copied())
            .collect();
        v4.extend(
            other
                .v4_starts
                .iter()
                .copied()
                .zip(other.v4_ends.iter().copied()),
        );
        let mut v6 = pair(&self.v6_starts, &self.v6_ends);
        v6.extend(pair(&other.v6_starts, &other.v6_ends));
        Self::from_parts(v4, v6)
    }

    /// Number of merged intervals across both families.
    fn len(&self) -> usize {
        self.v4_starts.len() + self.v6_starts.len()
    }
}

#[derive(Debug, Default)]
struct RawGeoIp {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl RawGeoIp {
    fn push(&mut self, cidr: IpNet) {
        let (start, end) = cidr_bounds(&cidr);
        match cidr {
            // A v4 bound always fits: it was built from a 32-bit address.
            IpNet::V4(_) => self.v4.push((start as u32, end as u32)),
            IpNet::V6(_) => self.v6.push((start, end)),
        }
    }

    fn into_set(self) -> GeoIpSet {
        GeoIpSet {
            ranges: MergedRanges::from_parts(self.v4, self.v6),
        }
    }
}

/// Streams one `GeoIP` entry body into `raw`: the code is borrowed from
/// `data`, and each CIDR becomes a range entry directly (no intermediate
/// `Vec<IpNet>` for the whole entry).
fn parse_geoip_entry_into<'a>(data: &'a [u8], raw: &mut RawGeoIp) -> Result<&'a str, GeoError> {
    let mut reader = ProtoReader::new(data);
    let mut code = "";
    while let Some((field, wire)) = reader.next_tag()? {
        match (field, wire) {
            (1, WIRE_LEN) => code = reader.read_string("geoip country code")?,
            (2, WIRE_LEN) => {
                let cidr = reader.read_len_delimited()?;
                raw.push(parse_cidr(cidr)?);
            }
            _ => reader.skip(wire)?,
        }
    }
    Ok(code)
}

fn parse_cidr(data: &[u8]) -> Result<IpNet, GeoError> {
    let mut reader = ProtoReader::new(data);
    let mut ip_bytes: &[u8] = &[];
    let mut prefix = 0u64;
    while let Some((field, wire)) = reader.next_tag()? {
        match (field, wire) {
            (1, WIRE_LEN) => ip_bytes = reader.read_len_delimited()?,
            (2, WIRE_VARINT) => prefix = reader.read_varint()?,
            _ => reader.skip(wire)?,
        }
    }
    let addr = match ip_bytes.len() {
        4 => {
            let octets: [u8; 4] = ip_bytes
                .try_into()
                .map_err(|_| GeoError::InvalidIpLength(ip_bytes.len()))?;
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        16 => {
            let octets: [u8; 16] = ip_bytes
                .try_into()
                .map_err(|_| GeoError::InvalidIpLength(ip_bytes.len()))?;
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        other => return Err(GeoError::InvalidIpLength(other)),
    };
    let family = if addr.is_ipv4() { "ipv4" } else { "ipv6" };
    let prefix_len =
        u8::try_from(prefix).map_err(|_| GeoError::InvalidPrefix { prefix, family })?;
    IpNet::new(addr, prefix_len).map_err(|_| GeoError::InvalidPrefix { prefix, family })
}

/// Decodes one `GeoSite` entry body into a matchable category.
fn parse_geosite(data: &[u8]) -> Result<GeoSite, GeoError> {
    let mut reader = ProtoReader::new(data);
    let mut site = GeoSite::default();
    while let Some((field, wire)) = reader.next_tag()? {
        match (field, wire) {
            (1, WIRE_LEN) => {
                reader.read_string("geosite code")?;
            }
            (2, WIRE_LEN) => {
                let domain = reader.read_len_delimited()?;
                parse_geosite_domain(&mut site, domain)?;
            }
            _ => reader.skip(wire)?,
        }
    }
    site.finish();
    Ok(site)
}

fn parse_geosite_domain(site: &mut GeoSite, data: &[u8]) -> Result<(), GeoError> {
    let mut reader = ProtoReader::new(data);
    let mut kind = 0u64;
    // Borrowed slices into the entry body: the domain is copied once into
    // the category arena by `GeoSite::push`, attributes are interned by
    // name — neither needs a per-domain heap allocation.
    let mut value: &str = "";
    let mut attrs: Vec<&str> = Vec::new();
    while let Some((field, wire)) = reader.next_tag()? {
        match (field, wire) {
            (1, WIRE_VARINT) => kind = reader.read_varint()?,
            (2, WIRE_LEN) => value = reader.read_string("geosite domain")?,
            (3, WIRE_LEN) => parse_attribute(&mut attrs, reader.read_len_delimited()?)?,
            _ => reader.skip(wire)?,
        }
    }
    if !value.is_empty() {
        site.push(kind, value, &attrs);
    }
    Ok(())
}

/// `Domain.Attribute`: only the key participates in filtering.
fn parse_attribute<'a>(attrs: &mut Vec<&'a str>, data: &'a [u8]) -> Result<(), GeoError> {
    let mut reader = ProtoReader::new(data);
    while let Some((field, wire)) = reader.next_tag()? {
        match (field, wire) {
            (1, WIRE_LEN) => attrs.push(reader.read_string("geosite attribute")?),
            _ => reader.skip(wire)?,
        }
    }
    Ok(())
}

/// Decodes one `GeoIP` entry body into an address set.
fn parse_geoip(data: &[u8]) -> Result<GeoIpSet, GeoError> {
    let mut raw = RawGeoIp::default();
    parse_geoip_entry_into(data, &mut raw)?;
    Ok(raw.into_set())
}

const WIRE_VARINT: u8 = 0;
const WIRE_LEN: u8 = 2;

/// Minimal protobuf wire-format reader: just enough for the v2ray geo schema.
struct ProtoReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn next_tag(&mut self) -> Result<Option<(u32, u8)>, GeoError> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let tag = self.read_varint()?;
        let field = u32::try_from(tag >> 3).map_err(|_| GeoError::InvalidTag)?;
        let wire = u8::try_from(tag & 7).map_err(|_| GeoError::InvalidTag)?;
        if field == 0 {
            return Err(GeoError::InvalidTag);
        }
        Ok(Some((field, wire)))
    }

    fn read_varint(&mut self) -> Result<u64, GeoError> {
        let mut result = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *self
                .data
                .get(self.pos)
                .ok_or(GeoError::Truncated(self.pos))?;
            self.pos += 1;
            let part = u64::from(byte & 0x7f);
            if shift == 63 && part > 1 {
                return Err(GeoError::InvalidVarint(self.pos - 1));
            }
            result |= part << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
        }
        Err(GeoError::InvalidVarint(self.pos))
    }

    fn read_len_delimited(&mut self) -> Result<&'a [u8], GeoError> {
        let len = usize::try_from(self.read_varint()?).map_err(|_| GeoError::InvalidLength)?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or(GeoError::Truncated(self.pos))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or(GeoError::Truncated(self.pos))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_string(&mut self, what: &'static str) -> Result<&'a str, GeoError> {
        let bytes = self.read_len_delimited()?;
        std::str::from_utf8(bytes).map_err(|_| GeoError::Utf8(what))
    }

    fn skip(&mut self, wire: u8) -> Result<(), GeoError> {
        match wire {
            WIRE_VARINT => {
                self.read_varint()?;
            }
            1 => self.skip_bytes(8)?,
            WIRE_LEN => {
                self.read_len_delimited()?;
            }
            5 => self.skip_bytes(4)?,
            other => return Err(GeoError::UnsupportedWireType(other)),
        }
        Ok(())
    }

    fn skip_bytes(&mut self, count: usize) -> Result<(), GeoError> {
        let end = self
            .pos
            .checked_add(count)
            .ok_or(GeoError::Truncated(self.pos))?;
        if end > self.data.len() {
            return Err(GeoError::Truncated(self.pos));
        }
        self.pos = end;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(tag: &str) -> Rule {
        Rule {
            domain: Vec::new(),
            ip: Vec::new(),
            geo_domain: Vec::new(),
            geo_ip: Vec::new(),
            protocol: Vec::new(),
            port: None,
            network: None,
            app_uid: None,
            outbound_tag: tag.to_string(),
        }
    }

    fn flow(
        domain: Option<&str>,
        ip: Option<&str>,
        port: u16,
        network: Network,
        uid: Option<u32>,
    ) -> FlowMeta {
        FlowMeta {
            domain: domain.map(str::to_string),
            dst_ip: ip.map(|value| value.parse().expect("test IP")),
            dst_port: port,
            network,
            app_uid: uid,
            protocol: None,
        }
    }

    fn tcp(domain: Option<&str>, ip: Option<&str>, port: u16) -> FlowMeta {
        flow(domain, ip, port, Network::Tcp, None)
    }

    fn table(rules: Vec<Rule>) -> RoutingTable {
        RoutingTable::new(rules, "direct", None)
    }

    #[test]
    fn exact_domain_matches_only_that_name() {
        let mut exact = rule("exact");
        exact.domain = vec![DomainRule::Exact("example.com".into())];
        let table = table(vec![exact]);
        assert_eq!(
            table.match_flow(&tcp(Some("example.com"), None, 443)),
            "exact"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("a.example.com"), None, 443)),
            "direct"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("EXAMPLE.COM."), None, 443)),
            "exact"
        );
    }

    #[test]
    fn suffix_domain_matches_self_and_subdomains() {
        let mut suffix = rule("suffix");
        suffix.domain = vec![DomainRule::Suffix("example.com".into())];
        let table = table(vec![suffix]);
        assert_eq!(
            table.match_flow(&tcp(Some("example.com"), None, 80)),
            "suffix"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("a.b.example.com"), None, 80)),
            "suffix"
        );
    }

    #[test]
    fn suffix_domain_respects_label_boundary() {
        let mut suffix = rule("suffix");
        suffix.domain = vec![DomainRule::Suffix("example.com".into())];
        let table = table(vec![suffix]);
        assert_eq!(
            table.match_flow(&tcp(Some("notexample.com"), None, 80)),
            "direct"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("example.com.evil"), None, 80)),
            "direct"
        );
    }

    #[test]
    fn domain_index_keeps_every_key_under_rapidhash() {
        // Both string-keyed maps of `DomainIndex` (suffix trie children and
        // the exact map) use RapidHash. A hash collision must not merge or
        // lose entries: every inserted domain still resolves to exactly its
        // own values.
        let mut index = DomainIndex::new();
        for i in 0..10_000usize {
            index.insert(i, &DomainRule::Suffix(format!("n{i}.collision.example")));
            index.insert(
                i + 10_000,
                &DomainRule::Exact(format!("e{i}.collision.example")),
            );
        }
        index.finish_keywords();
        for i in 0..10_000usize {
            let mut suffix = Vec::new();
            index.for_each_match(&format!("a.n{i}.collision.example"), |v| suffix.push(*v));
            assert_eq!(suffix, vec![i], "suffix {i}");
            let mut exact = Vec::new();
            index.for_each_match(&format!("e{i}.collision.example"), |v| exact.push(*v));
            assert_eq!(exact, vec![i + 10_000], "exact {i}");
        }
    }

    #[test]
    fn keyword_domain_matches_substring() {
        let mut keyword = rule("keyword");
        keyword.domain = vec![DomainRule::Keyword("ads".into())];
        let table = table(vec![keyword]);
        assert_eq!(
            table.match_flow(&tcp(Some("ads.example.com"), None, 80)),
            "keyword"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("my-ADS.example.org"), None, 80)),
            "keyword"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("example.com"), None, 80)),
            "direct"
        );
    }

    #[test]
    fn cidr_matches_ipv4() {
        let mut ip = rule("ipv4");
        ip.ip = vec![IpRule {
            cidr: "10.0.0.0/8".parse().expect("test CIDR"),
            port: None,
        }];
        let table = table(vec![ip]);
        assert_eq!(table.match_flow(&tcp(None, Some("10.1.2.3"), 80)), "ipv4");
        assert_eq!(
            table.match_flow(&tcp(None, Some("192.168.0.1"), 80)),
            "direct"
        );
        // A v4 range must not catch the same u128 value in the v6 family.
        assert_eq!(
            table.match_flow(&tcp(None, Some("::a01:203"), 80)),
            "direct"
        );
    }

    #[test]
    fn cidr_matches_ipv6() {
        let mut ip = rule("ipv6");
        ip.ip = vec![IpRule {
            cidr: "2001:db8::/32".parse().expect("test CIDR"),
            port: None,
        }];
        let table = table(vec![ip]);
        assert_eq!(
            table.match_flow(&tcp(None, Some("2001:db8::1"), 80)),
            "ipv6"
        );
        assert_eq!(
            table.match_flow(&tcp(None, Some("2001:db9::1"), 80)),
            "direct"
        );
        assert_eq!(table.match_flow(&tcp(None, Some("10.0.0.1"), 80)), "direct");
    }

    #[test]
    fn ipv6_cidr_with_port_matches() {
        let mut ip = rule("v6-dns");
        ip.ip = vec![IpRule {
            cidr: "fd00::/8".parse().expect("test CIDR"),
            port: Some(53..=53),
        }];
        let table = table(vec![ip]);
        assert_eq!(table.match_flow(&tcp(None, Some("fd00::1"), 53)), "v6-dns");
        assert_eq!(table.match_flow(&tcp(None, Some("fd00::1"), 80)), "direct");
        assert_eq!(
            table.match_flow(&tcp(None, Some("2001:db8::1"), 53)),
            "direct"
        );
    }

    #[test]
    fn v4_mapped_ipv6_is_matched_as_ipv4_like_xray() {
        // Go's net.IPNet.Contains (Xray's matcher) converts ::ffff:a.b.c.d
        // with IP.To4 before comparing, so a v4 rule must see the mapped
        // spelling - otherwise a REJECT/DIRECT rule could be bypassed.
        let mut ip = rule("v4");
        ip.ip = vec![IpRule {
            cidr: "10.0.0.0/8".parse().expect("test CIDR"),
            port: None,
        }];
        let table = table(vec![ip]);
        assert_eq!(
            table.match_flow(&tcp(None, Some("::ffff:10.1.2.3"), 80)),
            "v4"
        );
        assert_eq!(
            table.match_flow(&tcp(None, Some("::ffff:11.1.2.3"), 80)),
            "direct"
        );
    }

    #[test]
    fn v6_rules_do_not_match_v4_mapped_addresses() {
        // Xray: To4 turns the mapped address into four bytes, so a 16-byte
        // v6 prefix cannot contain it - every v6 rule sees the v4 family.
        let mut mapped = rule("v6-mapped");
        mapped.ip = vec![IpRule {
            cidr: "::ffff:0:0/96".parse().expect("test CIDR"),
            port: None,
        }];
        let mapped_table = table(vec![mapped]);
        assert_eq!(
            mapped_table.match_flow(&tcp(None, Some("::ffff:10.1.2.3"), 80)),
            "direct"
        );

        let mut any_v6 = rule("v6-any");
        any_v6.ip = vec![IpRule {
            cidr: "::/0".parse().expect("test CIDR"),
            port: None,
        }];
        let v6_table = table(vec![any_v6]);
        assert_eq!(
            v6_table.match_flow(&tcp(None, Some("2001:db8::1"), 80)),
            "v6-any"
        );
        assert_eq!(
            v6_table.match_flow(&tcp(None, Some("::ffff:10.1.2.3"), 80)),
            "direct",
            "the mapped spelling is an IPv4 address, not an IPv6 one"
        );
    }

    #[test]
    fn v4_mapped_and_v4_spellings_share_one_cached_decision() {
        let mut ip = rule("v4");
        ip.ip = vec![IpRule {
            cidr: "10.0.0.0/8".parse().expect("test CIDR"),
            port: None,
        }];
        let table = cached_table(vec![ip], 8, Duration::ZERO);
        assert_eq!(
            table.match_flow(&tcp(None, Some("::ffff:10.1.2.3"), 80)),
            "v4"
        );
        let stats = table.decision_cache_stats();
        assert_eq!(stats.misses, 1);
        assert_eq!(table.match_flow(&tcp(None, Some("10.1.2.3"), 80)), "v4");
        assert_eq!(table.decision_cache_stats().hits, stats.hits + 1);
    }

    #[test]
    fn port_range_is_inclusive() {
        let mut port = rule("tls");
        port.port = Some(443..=443);
        let table = table(vec![port]);
        assert_eq!(table.match_flow(&tcp(None, None, 443)), "tls");
        assert_eq!(table.match_flow(&tcp(None, None, 444)), "direct");
    }

    #[test]
    fn ip_rule_can_carry_its_own_port() {
        let mut ip = rule("dns");
        ip.ip = vec![IpRule {
            cidr: "10.0.0.0/8".parse().expect("test CIDR"),
            port: Some(53..=53),
        }];
        let table = table(vec![ip]);
        assert_eq!(table.match_flow(&tcp(None, Some("10.1.2.3"), 53)), "dns");
        assert_eq!(table.match_flow(&tcp(None, Some("10.1.2.3"), 80)), "direct");
    }

    #[test]
    fn network_selects_tcp_or_udp() {
        let mut udp = rule("udp");
        udp.network = Some(Network::Udp);
        let table = table(vec![udp]);
        assert_eq!(
            table.match_flow(&flow(None, None, 443, Network::Udp, None)),
            "udp"
        );
        assert_eq!(
            table.match_flow(&flow(None, None, 443, Network::Tcp, None)),
            "direct"
        );
    }

    #[test]
    fn app_uid_matches_listed_uids_only() {
        let mut uid = rule("uid");
        uid.app_uid = Some(vec![1000, 1001]);
        let table = table(vec![uid]);
        assert_eq!(
            table.match_flow(&flow(None, None, 80, Network::Tcp, Some(1001))),
            "uid"
        );
        assert_eq!(
            table.match_flow(&flow(None, None, 80, Network::Tcp, Some(1002))),
            "direct"
        );
        assert_eq!(table.match_flow(&tcp(None, None, 80)), "direct");
    }

    #[test]
    fn first_matching_rule_wins() {
        let mut first = rule("proxy");
        first.domain = vec![DomainRule::Suffix("example.com".into())];
        let mut second = rule("direct");
        second.domain = vec![DomainRule::Suffix("com".into())];
        let by_suffix = table(vec![first, second]);
        assert_eq!(
            by_suffix.match_flow(&tcp(Some("a.example.com"), None, 80)),
            "proxy"
        );

        let mut first = rule("proxy");
        first.domain = vec![DomainRule::Suffix("example.com".into())];
        first.port = Some(443..=443);
        let mut second = rule("fallback");
        second.domain = vec![DomainRule::Suffix("example.com".into())];
        let by_port = table(vec![first, second]);
        assert_eq!(
            by_port.match_flow(&tcp(Some("example.com"), None, 80)),
            "fallback"
        );
    }

    #[test]
    fn priority_spans_index_kinds() {
        // Exact names come from a hash map, suffixes from a trie and keywords
        // from a linear scan; candidates from all three must still be checked
        // in declaration order.
        let mut suffix = rule("suffix");
        suffix.domain = vec![DomainRule::Suffix("example.com".into())];
        let mut exact = rule("exact");
        exact.domain = vec![DomainRule::Exact("example.com".into())];
        let mut keyword = rule("keyword");
        keyword.domain = vec![DomainRule::Keyword("example".into())];

        let flow = tcp(Some("example.com"), None, 443);
        assert_eq!(
            table(vec![suffix.clone(), exact.clone()]).match_flow(&flow),
            "suffix"
        );
        assert_eq!(
            table(vec![exact.clone(), suffix.clone()]).match_flow(&flow),
            "exact"
        );
        assert_eq!(
            table(vec![keyword.clone(), exact.clone(), suffix.clone()]).match_flow(&flow),
            "keyword"
        );
    }

    #[test]
    fn geo_and_plain_rules_follow_declaration_order() {
        let mut geo = GeoData::new();
        geo.load_geosite(&geosite_file()).expect("geosite");

        let mut plain = rule("plain");
        plain.domain = vec![DomainRule::Suffix("example.com".into())];
        let mut geo_rule = rule("geo");
        geo_rule.geo_domain = vec!["TEST".into()];
        let flow = tcp(Some("a.example.com"), None, 443);

        let plain_first = RoutingTable::new(
            vec![plain.clone(), geo_rule.clone()],
            "direct",
            Some(geo.clone()),
        );
        assert_eq!(plain_first.match_flow(&flow), "plain");

        let geo_first = RoutingTable::new(vec![geo_rule, plain], "direct", Some(geo));
        assert_eq!(geo_first.match_flow(&flow), "geo");
    }

    #[test]
    fn rule_priority_beats_matcher_specificity() {
        let mut broad = rule("broad");
        broad.domain = vec![DomainRule::Suffix("com".into())];
        let mut specific = rule("specific");
        specific.domain = vec![DomainRule::Exact("example.com".into())];

        // The earlier rule wins even though the later one is a more specific
        // matcher, in both declaration orders.
        let broad_first = table(vec![broad.clone(), specific.clone()]);
        assert_eq!(
            broad_first.match_flow(&tcp(Some("example.com"), None, 80)),
            "broad"
        );
        let specific_first = table(vec![specific, broad]);
        assert_eq!(
            specific_first.match_flow(&tcp(Some("example.com"), None, 80)),
            "specific"
        );
    }

    #[test]
    fn overlapping_cidr_priority_follows_rule_order() {
        let mut broad = rule("broad");
        broad.ip = vec![IpRule {
            cidr: "10.0.0.0/8".parse().expect("test CIDR"),
            port: None,
        }];
        let mut narrow = rule("narrow");
        narrow.ip = vec![IpRule {
            cidr: "10.1.2.0/24".parse().expect("test CIDR"),
            port: None,
        }];

        let broad_first = table(vec![broad.clone(), narrow.clone()]);
        assert_eq!(
            broad_first.match_flow(&tcp(None, Some("10.1.2.3"), 80)),
            "broad"
        );
        let narrow_first = table(vec![narrow, broad]);
        assert_eq!(
            narrow_first.match_flow(&tcp(None, Some("10.1.2.3"), 80)),
            "narrow"
        );
    }

    #[test]
    fn real_geo_data_routes_by_priority_and_falls_back() {
        let mut geo = GeoData::new();
        geo.load_geosite(GEOSITE_DAT).expect("real geosite parses");
        geo.load_geoip(GEOIP_DAT).expect("real geoip parses");

        let mut private = rule("private");
        private.geo_ip = vec!["PRIVATE".into()];
        let mut nodejs = rule("nodejs");
        nodejs.geo_domain = vec!["NODEJS".into()];
        let table = RoutingTable::new(vec![private, nodejs], "fallback", Some(geo));

        // Both rules match nodejs.org on a private address: the first wins.
        assert_eq!(
            table.match_flow(&tcp(Some("nodejs.org"), Some("10.0.0.1"), 443)),
            "private"
        );
        // Only the geosite rule matches a public address.
        assert_eq!(
            table.match_flow(&tcp(Some("nodejs.org"), Some("8.8.8.8"), 443)),
            "nodejs"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("example.com"), Some("10.0.0.1"), 443)),
            "private"
        );
        // Nothing matches: the default route, and `match_flow_opt` says so.
        let miss = tcp(Some("example.com"), Some("8.8.8.8"), 443);
        assert_eq!(table.match_flow(&miss), "fallback");
        assert_eq!(table.match_flow_opt(&miss), None);
    }

    #[test]
    fn domain_and_ip_matchers_are_anded() {
        let mut combined = rule("combined");
        combined.domain = vec![DomainRule::Suffix("example.com".into())];
        combined.ip = vec![IpRule {
            cidr: "10.0.0.0/8".parse().expect("test CIDR"),
            port: None,
        }];
        let table = table(vec![combined]);
        assert_eq!(
            table.match_flow(&tcp(Some("a.example.com"), Some("10.1.2.3"), 80)),
            "combined"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("a.example.com"), Some("192.168.0.1"), 80)),
            "direct"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("a.example.com"), None, 80)),
            "direct"
        );
    }

    #[test]
    fn no_match_falls_back_to_default() {
        let mut suffix = rule("proxy");
        suffix.domain = vec![DomainRule::Suffix("example.com".into())];
        let table = table(vec![suffix]);
        assert_eq!(
            table.match_flow(&tcp(Some("other.org"), None, 80)),
            "direct"
        );
    }

    #[test]
    fn empty_table_returns_default() {
        let table = table(Vec::new());
        assert_eq!(
            table.match_flow(&tcp(Some("example.com"), Some("10.0.0.1"), 80)),
            "direct"
        );
    }

    #[test]
    fn candidate_overflow_falls_back_to_linear_scan() {
        // More bare rules than the inline candidate buffer; the last one is
        // the only match, so the linear fallback must find it.
        let mut rules: Vec<Rule> = (0..INLINE_CANDIDATES)
            .map(|_| {
                let mut never = rule("never");
                never.port = Some(1..=1);
                never
            })
            .collect();
        let mut last = rule("last");
        last.port = Some(1234..=1234);
        rules.push(last);
        let table = table(rules);
        assert_eq!(table.match_flow(&tcp(None, None, 1234)), "last");
        assert_eq!(table.match_flow(&tcp(None, None, 1)), "never");
        assert_eq!(table.match_flow(&tcp(None, None, 2)), "direct");
    }

    // --- v2ray geo protobuf -------------------------------------------------

    fn varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    fn tag(field: u32, wire: u8) -> Vec<u8> {
        varint((u64::from(field) << 3) | u64::from(wire))
    }

    fn varint_field(field: u32, value: u64) -> Vec<u8> {
        let mut out = tag(field, WIRE_VARINT);
        out.extend(varint(value));
        out
    }

    fn len_field(field: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = tag(field, WIRE_LEN);
        out.extend(varint(payload.len() as u64));
        out.extend_from_slice(payload);
        out
    }

    fn domain_message(kind: u64, value: &str) -> Vec<u8> {
        let mut message = varint_field(1, kind);
        message.extend(len_field(2, value.as_bytes()));
        message
    }

    fn geosite_file() -> Vec<u8> {
        // 3 = Full/exact, 2 = Domain/suffix, 0 = Plain/keyword, 1 = Regex.
        let mut exact = len_field(1, b"EXACT");
        exact.extend(len_field(2, &domain_message(3, "full.example.com")));
        let mut site = len_field(1, b"TEST");
        site.extend(len_field(2, &domain_message(2, "example.com")));
        site.extend(len_field(2, &domain_message(0, "ads")));
        site.extend(len_field(2, &domain_message(1, "^regex$")));
        let mut file = len_field(1, &exact);
        file.extend(len_field(1, &site));
        file
    }

    fn cidr_message(ip: &[u8], prefix: u64) -> Vec<u8> {
        let mut message = len_field(1, ip);
        message.extend(varint_field(2, prefix));
        message
    }

    fn geoip_file() -> Vec<u8> {
        let mut entry = len_field(1, b"TEST");
        entry.extend(len_field(2, &cidr_message(&[93, 184, 216, 0], 24)));
        let v6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        entry.extend(len_field(2, &cidr_message(&v6, 32)));
        len_field(1, &entry)
    }

    #[test]
    fn geo_matches_from_v2ray_protobuf() {
        let mut geo = GeoData::new();
        geo.load_geosite(&geosite_file()).expect("geosite");
        geo.load_geoip(&geoip_file()).expect("geoip");

        assert!(geo.geosite_match("full.example.com", "EXACT"));
        assert!(!geo.geosite_match("sub.full.example.com", "EXACT"));
        assert!(geo.geosite_match("a.example.com", "TEST"));
        assert!(geo.geosite_match("example.com", "TEST"));
        assert!(!geo.geosite_match("notexample.com", "TEST"));
        assert!(geo.geosite_match("my-ads.example", "TEST"));
        assert!(geo.geosite_match("regex", "TEST"), "regex entries match");
        assert!(!geo.geosite_match("prefix-regex", "TEST"));

        assert!(geo.geoip_match("93.184.216.34".parse().expect("v4"), "TEST"));
        assert!(!geo.geoip_match("93.184.217.1".parse().expect("v4"), "TEST"));
        assert!(geo.geoip_match("2001:db8::1".parse().expect("v6"), "TEST"));
        assert!(!geo.geoip_match("2001:db9::1".parse().expect("v6"), "TEST"));
        assert!(!geo.geoip_match("93.184.216.34".parse().expect("v4"), "OTHER"));
    }

    #[test]
    fn geo_rules_match_loaded_data() {
        let mut geo = GeoData::new();
        geo.load_geosite(&geosite_file()).expect("geosite");
        geo.load_geoip(&geoip_file()).expect("geoip");
        let mut geo_rule = rule("geo");
        geo_rule.geo_domain = vec!["TEST".into()];
        geo_rule.geo_ip = vec!["TEST".into()];
        let table = RoutingTable::new(vec![geo_rule], "direct", Some(geo));
        assert_eq!(
            table.match_flow(&tcp(Some("a.example.com"), Some("93.184.216.34"), 443)),
            "geo"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("other.org"), Some("93.184.216.34"), 443)),
            "direct"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("a.example.com"), Some("1.2.3.4"), 443)),
            "direct"
        );
        // Without loaded data a geo rule never matches.
        let table = RoutingTable::new(
            vec![{
                let mut rule = rule("geo");
                rule.geo_domain = vec!["TEST".into()];
                rule
            }],
            "direct",
            None,
        );
        assert_eq!(
            table.match_flow(&tcp(Some("a.example.com"), None, 443)),
            "direct"
        );
    }

    #[test]
    fn mixed_ip_list_matches_cidr_or_geoip() {
        let mut mixed = rule("mixed");
        mixed.ip = vec![IpRule {
            cidr: "10.0.0.0/8".parse().expect("cidr"),
            port: None,
        }];
        mixed.geo_ip = vec!["TEST".into()];
        // Xray's ip array is a union: without geo data the CIDR half must
        // still match, and the geo-only address must not.
        let table = RoutingTable::new(vec![mixed.clone()], "direct", None);
        assert_eq!(table.match_flow(&tcp(None, Some("10.1.2.3"), 80)), "mixed");
        assert_eq!(
            table.match_flow(&tcp(None, Some("93.184.216.34"), 80)),
            "direct"
        );
        // With geo data an address outside the CIDR matches through the
        // category: the rule stays a candidate even when the index misses.
        let mut geo = GeoData::new();
        geo.load_geoip(&geoip_file()).expect("geoip");
        let table = RoutingTable::new(vec![mixed], "direct", Some(geo));
        assert_eq!(
            table.match_flow(&tcp(None, Some("93.184.216.34"), 80)),
            "mixed"
        );
        assert_eq!(table.match_flow(&tcp(None, Some("1.2.3.4"), 80)), "direct");
    }

    #[test]
    fn mixed_domain_list_matches_suffix_or_geosite() {
        let mut mixed = rule("mixed");
        mixed.domain = vec![DomainRule::Suffix("suffix.example".into())];
        mixed.geo_domain = vec!["TEST".into()];
        let table = RoutingTable::new(vec![mixed.clone()], "direct", None);
        assert_eq!(
            table.match_flow(&tcp(Some("a.suffix.example"), None, 443)),
            "mixed"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("my-ads.example"), None, 443)),
            "direct"
        );
        let mut geo = GeoData::new();
        geo.load_geosite(&geosite_file()).expect("geosite");
        let table = RoutingTable::new(vec![mixed], "direct", Some(geo));
        assert_eq!(
            table.match_flow(&tcp(Some("my-ads.example"), None, 443)),
            "mixed"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("other.org"), None, 443)),
            "direct"
        );
    }

    // --- merged geo index (T413) --------------------------------------------

    /// Codes present in the tiny v2fly geosite fixture.
    const FIXTURE_SITE_CODES: [&str; 5] = [
        "NODEJS",
        "BOOTSTRAP",
        "SECTIGO",
        "CATEGORY-CONTAINER",
        "EXACT",
    ];

    #[test]
    fn merged_site_index_is_a_superset_of_the_per_category_oracle() {
        let mut geo = GeoData::new();
        geo.load_geosite(GEOSITE_DAT).expect("real geosite parses");
        let domains = [
            "nodejs.org",
            "a.nodejs.org",
            "NODEJS.ORG.",
            "bootstrapcdn.com",
            "oemssl.cn",
            "sectigo.com",
            "123.dkr.ecr.us-east-1.amazonaws.com",
            "not-a-registry.example",
            "full.example.com",
            "sub.full.example.com",
            "example.com",
            "",
            ".",
            "a..b",
            "x.y.z.example",
        ];
        for domain in domains {
            let set = geo.geosite_matches(domain);
            assert!(
                set.complete,
                "merged index must be available after a load: {domain:?}"
            );
            for code in FIXTURE_SITE_CODES {
                let expected = geo.geosite_match(domain, code);
                match set.contains(code_hash(code)) {
                    // Conservative superset: a hit may be a hash collision or
                    // an attribute mismatch, but a miss must be a true miss.
                    Some(matched) => assert!(
                        matched || !expected,
                        "{domain:?} in {code}: oracle {expected}, merged {matched}"
                    ),
                    None => panic!("unexpected uncertain answer for {domain:?}"),
                }
            }
        }
    }

    #[test]
    fn merged_ip_index_agrees_with_per_category_oracle() {
        let mut geo = GeoData::new();
        geo.load_geoip(GEOIP_DAT).expect("real geoip parses");
        let addresses = [
            "10.0.0.1",
            "192.168.1.1",
            "fd00::1",
            "8.8.8.8",
            "2001:4860::1",
            "2.152.216.1",
            "0.0.0.0",
            "255.255.255.255",
        ];
        for address in addresses {
            let ip = ip(address);
            let set = geo.geoip_matches(ip);
            assert!(set.complete, "merged index must be available after a load");
            for code in ["PRIVATE", "AD", "NODEJS"] {
                assert_eq!(
                    set.contains(code_hash(code)),
                    Some(geo.geoip_match(ip, code)),
                    "{address} in {code}"
                );
            }
        }
    }

    #[test]
    fn reversed_geoip_rule_still_matches_through_the_merged_index() {
        let mut geo = GeoData::new();
        geo.load_geoip(GEOIP_DAT).expect("real geoip parses");
        let mut reversed = rule("reversed");
        reversed.geo_ip = vec!["!PRIVATE".into()];
        let table = RoutingTable::new(vec![reversed], "direct", Some(geo));
        assert_eq!(
            table.match_flow(&tcp(None, Some("8.8.8.8"), 443)),
            "reversed",
            "a public address is not private"
        );
        assert_eq!(
            table.match_flow(&tcp(None, Some("10.0.0.1"), 443)),
            "direct",
            "a private address is not !private"
        );
    }

    #[test]
    fn attribute_filtered_geosite_rule_still_matches_through_the_merged_index() {
        let mut geo = GeoData::new();
        geo.load_geosite(GEOSITE_DAT).expect("real geosite parses");
        let mut attributed = rule("attributed");
        attributed.geo_domain = vec!["SECTIGO@cn".into()];
        let table = RoutingTable::new(vec![attributed], "direct", Some(geo));
        assert_eq!(
            table.match_flow(&tcp(Some("oemssl.cn"), None, 443)),
            "attributed"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("sectigo.com"), None, 443)),
            "direct",
            "the category matches but the attribute does not"
        );
    }

    #[test]
    fn merged_index_is_rebuilt_when_a_category_loads_later() {
        let geo = GeoData::new();
        let shared = geo.clone();
        let mut gated = rule("gated");
        gated.geo_domain = vec!["TEST".into()];
        let table = RoutingTable::new(vec![gated], "direct", Some(geo));
        let flow = tcp(Some("a.example.com"), None, 443);
        // Prime the merged index while the category is absent.
        assert_eq!(table.match_flow(&flow), "direct");
        let mut shared = shared;
        shared.load_geosite(&geosite_file()).expect("geosite");
        assert_eq!(
            table.match_flow(&flow),
            "gated",
            "a later category load must be seen through the rebuilt index"
        );
    }

    /// Synthetic `geosite.dat`: `CAT{i}` contains `s{i}.example`, and every
    /// category also contains `shared.example`.
    fn synthetic_geosite(categories: usize) -> Vec<u8> {
        let mut file = Vec::new();
        for i in 0..categories {
            let mut site = len_field(1, format!("CAT{i}").as_bytes());
            site.extend(len_field(2, &domain_message(2, &format!("s{i}.example"))));
            site.extend(len_field(2, &domain_message(2, "shared.example")));
            file.extend(len_field(1, &site));
        }
        file
    }

    #[test]
    fn a_hundred_geo_categories_keep_declaration_priority() {
        let mut geo = GeoData::new();
        geo.load_geosite(&synthetic_geosite(100))
            .expect("synthetic geosite");
        let rules = |reverse: bool| -> Vec<Rule> {
            let ids: Vec<usize> = if reverse {
                (0..100).rev().collect()
            } else {
                (0..100).collect()
            };
            ids.into_iter()
                .map(|i| {
                    let mut rule = rule(&format!("cat-{i}"));
                    rule.geo_domain = vec![format!("CAT{i}")];
                    rule
                })
                .collect()
        };
        LINEAR_FALLBACKS.with(|count| count.set(0));
        let reversed = RoutingTable::new(rules(true), "fallback", Some(geo.clone()));
        assert_eq!(
            reversed.match_flow(&tcp(Some("a.s42.example"), None, 443)),
            "cat-42",
            "only the category that contains the name may match"
        );
        assert_eq!(
            reversed.match_flow(&tcp(Some("shared.example"), None, 443)),
            "cat-99",
            "the first declared matching rule wins, whichever category it names"
        );
        let forward = RoutingTable::new(rules(false), "fallback", Some(geo));
        assert_eq!(
            forward.match_flow(&tcp(Some("shared.example"), None, 443)),
            "cat-0"
        );
        assert_eq!(
            LINEAR_FALLBACKS.with(std::cell::Cell::get),
            0,
            "geo categories must stay on the indexed path"
        );
    }

    #[test]
    fn many_matched_categories_fall_back_to_exact_checks_without_losing_a_rule() {
        // 20 categories match the same name: more than the inline capacity of
        // the merged answer, so `contains` is uncertain and the walk must run
        // the exact per-category check instead of trusting a `false`.
        let mut geo = GeoData::new();
        geo.load_geosite(&synthetic_geosite(20))
            .expect("synthetic geosite");
        let mut last = rule("cat-19");
        last.geo_domain = vec!["CAT19".into()];
        let table = RoutingTable::new(vec![last], "fallback", Some(geo));
        assert_eq!(
            table.match_flow(&tcp(Some("shared.example"), None, 443)),
            "cat-19"
        );
    }

    // --- real v2fly .dat fixtures (tiny excerpts, committed) ----------------

    /// Categories NODEJS, SECTIGO, BOOTSTRAP and CATEGORY-CONTAINER extracted
    /// byte-for-byte from a v2fly `geosite.dat`.
    const GEOSITE_DAT: &[u8] = include_bytes!("../tests/data/geo/geosite.dat");
    /// Categories PRIVATE and AD extracted from a v2fly `geoip.dat`.
    const GEOIP_DAT: &[u8] = include_bytes!("../tests/data/geo/geoip.dat");

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("test IP")
    }

    /// Writes `data` to a unique temporary `.dat` path.
    fn temp_geo(name: &str, data: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("svwin-geo-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("data.dat");
        std::fs::write(&path, data).expect("write temp geo file");
        path
    }

    #[test]
    fn real_v2fly_geosite_fixture_matches() {
        let mut geo = GeoData::new();
        geo.load_geosite(GEOSITE_DAT).expect("real geosite parses");

        assert!(
            geo.geosite_match("nodejs.org", "nodejs"),
            "codes are case-insensitive"
        );
        assert!(
            geo.geosite_match("a.nodejs.org", "NODEJS"),
            "suffix matches subdomains"
        );
        assert!(!geo.geosite_match("example.com", "NODEJS"));
        assert!(geo.geosite_match("bootstrapcdn.com", "BOOTSTRAP"));

        // SECTIGO carries @cn on some domains only.
        assert!(geo.geosite_match("oemssl.cn", "SECTIGO@cn"));
        assert!(!geo.geosite_match("sectigo.com", "SECTIGO@cn"));
        assert!(geo.geosite_match("sectigo.com", "SECTIGO"));
        assert!(
            !geo.geosite_match("oemssl.cn", "SECTIGO@ads"),
            "an attribute the category does not use never matches"
        );

        // CATEGORY-CONTAINER has one regex entry.
        assert!(geo.geosite_match("123.dkr.ecr.us-east-1.amazonaws.com", "CATEGORY-CONTAINER"));
        assert!(!geo.geosite_match("not-a-registry.example", "CATEGORY-CONTAINER"));
    }

    #[test]
    fn real_v2fly_geoip_fixture_matches() {
        let mut geo = GeoData::new();
        geo.load_geoip(GEOIP_DAT).expect("real geoip parses");

        assert!(geo.geoip_match(ip("10.0.0.1"), "private"));
        assert!(geo.geoip_match(ip("192.168.1.1"), "PRIVATE"));
        assert!(geo.geoip_match(ip("fd00::1"), "PRIVATE"));
        assert!(!geo.geoip_match(ip("8.8.8.8"), "PRIVATE"));
        assert!(!geo.geoip_match(ip("2001:4860::1"), "PRIVATE"));
        assert!(geo.geoip_match(ip("2.152.216.1"), "AD"));
        assert!(!geo.geoip_match(ip("2.152.216.1"), "PRIVATE"));
    }

    #[test]
    fn geoip_rule_matches_v4_mapped_addresses_as_ipv4() {
        let mut geo = GeoData::new();
        geo.load_geoip(GEOIP_DAT).expect("real geoip parses");
        let mapped: IpAddr = "::ffff:10.0.0.1".parse().expect("mapped");
        assert!(
            geo.geoip_match(mapped, "PRIVATE"),
            "Go's To4 makes the mapped address an IPv4 one for GeoIP too"
        );
        assert!(geo.geoip_matches(mapped).contains(code_hash("PRIVATE")) == Some(true));
        let mut private = rule("private");
        private.geo_ip = vec!["PRIVATE".into()];
        let table = RoutingTable::new(vec![private], "direct", Some(geo));
        assert_eq!(
            table.match_flow(&tcp(None, Some("::ffff:10.0.0.1"), 443)),
            "private"
        );
        assert_eq!(
            table.match_flow(&tcp(None, Some("::ffff:8.8.8.8"), 443)),
            "direct"
        );
    }

    #[test]
    fn geo_file_is_read_lazily_and_categories_are_cached() {
        let path = temp_geo("lazy", GEOSITE_DAT);
        let geo = GeoData::from_paths(None, Some(path.clone()));
        assert_eq!(
            geo.stats(),
            GeoStats::default(),
            "no file is read before a lookup"
        );

        assert!(geo.geosite_match("nodejs.org", "NODEJS"));
        assert_eq!(geo.stats().geosite, 1);
        assert!(geo.geosite_match("bootstrapcdn.com", "BOOTSTRAP"));
        assert_eq!(geo.stats().geosite, 2);
        // A repeated lookup hits the cache: the counters do not move.
        assert!(geo.geosite_match("x.nodejs.org", "NODEJS"));
        assert_eq!(geo.stats().geosite, 2);
        assert_eq!(geo.stats().failed, 0);

        std::fs::remove_dir_all(path.parent().expect("temp dir")).expect("cleanup");
    }

    #[test]
    fn missing_geo_file_is_not_fatal() {
        let geo = GeoData::from_paths(Some("/nonexistent/svwin/geoip.dat".into()), None);
        assert!(!geo.geoip_match(ip("10.0.0.1"), "PRIVATE"));
        let stats = geo.stats();
        assert_eq!(stats.failed, 1);
        assert_eq!(stats.geoip, 0);
        // The failure is cached: a second lookup reports the same state.
        assert!(!geo.geoip_match(ip("10.0.0.1"), "PRIVATE"));
        assert_eq!(geo.stats(), stats);
    }

    #[test]
    fn corrupt_geo_file_is_not_fatal() {
        let path = temp_geo("corrupt", b"\x0a\xff\xff\xff\xff\xff garbage");
        let geo = GeoData::from_paths(None, Some(path.clone()));
        assert!(!geo.geosite_match("nodejs.org", "NODEJS"));
        assert_eq!(geo.stats().failed, 1);
        std::fs::remove_dir_all(path.parent().expect("temp dir")).expect("cleanup");
    }

    #[test]
    fn mmap_file_path_matches_in_memory_path_on_real_fixtures() {
        // The file path (mmap + index + zero-copy category slices) must
        // agree with the in-memory path on the real v2fly excerpts, and
        // must decode only the categories actually queried.
        let site_path = temp_geo("equiv-site", GEOSITE_DAT);
        let ip_path = temp_geo("equiv-ip", GEOIP_DAT);
        let from_file = GeoData::from_paths(Some(ip_path.clone()), Some(site_path.clone()));

        let mut from_memory = GeoData::new();
        from_memory.load_geosite(GEOSITE_DAT).expect("geosite");
        from_memory.load_geoip(GEOIP_DAT).expect("geoip");

        for domain in [
            "nodejs.org",
            "a.nodejs.org",
            "example.com",
            "bootstrapcdn.com",
            "oemssl.cn",
            "sectigo.com",
            "123.dkr.ecr.us-east-1.amazonaws.com",
            "not-a-registry.example",
        ] {
            for code in [
                "NODEJS",
                "BOOTSTRAP",
                "SECTIGO",
                "SECTIGO@cn",
                "CATEGORY-CONTAINER",
            ] {
                assert_eq!(
                    from_file.geosite_match(domain, code),
                    from_memory.geosite_match(domain, code),
                    "{domain} vs {code}"
                );
            }
        }
        for addr in [
            "10.0.0.1",
            "192.168.1.1",
            "fd00::1",
            "8.8.8.8",
            "2.152.216.1",
        ] {
            for code in ["PRIVATE", "AD", "!PRIVATE"] {
                assert_eq!(
                    from_file.geoip_match(ip(addr), code),
                    from_memory.geoip_match(ip(addr), code),
                    "{addr} vs {code}"
                );
            }
        }
        // Lazy on the mmap path too: only the queried categories decoded
        // (4 geosite codes + 2 geoip codes above), not every fixture entry.
        assert_eq!(from_file.stats().geosite, 4);
        assert_eq!(from_file.stats().geoip, 2);
        assert_eq!(from_file.stats().failed, 0);
        assert_eq!(from_memory.stats().geosite, 4);
        assert_eq!(from_memory.stats().geoip, 2);

        std::fs::remove_dir_all(site_path.parent().expect("temp dir")).expect("cleanup");
        std::fs::remove_dir_all(ip_path.parent().expect("temp dir")).expect("cleanup");
    }

    #[test]
    fn empty_geo_file_is_not_fatal() {
        let path = temp_geo("empty", b"");
        let geo = GeoData::from_paths(None, Some(path.clone()));
        assert!(!geo.geosite_match("nodejs.org", "NODEJS"));
        assert_eq!(geo.stats().failed, 1);
        assert_eq!(geo.stats().geosite, 0);
        // Cached failure, same counters on a second lookup.
        assert!(!geo.geosite_match("nodejs.org", "NODEJS"));
        assert_eq!(geo.stats().failed, 1);
        std::fs::remove_dir_all(path.parent().expect("temp dir")).expect("cleanup");
    }

    #[test]
    fn repeated_geoip_code_entries_merge() {
        // Two entries with the same code in one payload, plus a second
        // payload repeating the code: all CIDRs must match (the old
        // map-accumulating path merged them; streaming must too).
        let mut first = len_field(1, b"DUP");
        first.extend(len_field(2, &cidr_message(&[10, 0, 0, 0], 8)));
        let mut second = len_field(1, b"dup");
        second.extend(len_field(2, &cidr_message(&[192, 168, 0, 0], 16)));
        let mut payload = len_field(1, &first);
        payload.extend(len_field(1, &second));

        let mut geo = GeoData::new();
        geo.load_geoip(&payload).expect("geoip");
        assert!(geo.geoip_match(ip("10.1.2.3"), "DUP"));
        assert!(geo.geoip_match(ip("192.168.9.9"), "DUP"));
        assert!(!geo.geoip_match(ip("172.16.0.1"), "DUP"));

        let mut third = len_field(1, b"DUP");
        third.extend(len_field(2, &cidr_message(&[172, 16, 0, 0], 12)));
        geo.load_geoip(&len_field(1, &third)).expect("geoip again");
        assert!(geo.geoip_match(ip("172.16.5.5"), "DUP"));
        assert!(
            geo.geoip_match(ip("10.1.2.3"), "DUP"),
            "earlier ranges kept"
        );
        assert_eq!(geo.stats().geoip, 1);
    }

    #[test]
    fn uppercase_geosite_domains_are_lowercased_into_the_arena() {
        let mut site = len_field(1, b"UPPER");
        site.extend(len_field(2, &domain_message(2, "ExAmPle.COM")));
        let mut geo = GeoData::new();
        geo.load_geosite(&len_field(1, &site)).expect("geosite");
        assert!(geo.geosite_match("example.com", "UPPER"));
        assert!(geo.geosite_match("WWW.EXAMPLE.COM", "upper"));
        assert!(!geo.geosite_match("notexample.com", "UPPER"));
    }

    #[test]
    fn preload_reports_a_missing_category() {
        let path = temp_geo("preload", GEOSITE_DAT);
        let geo = GeoData::from_paths(None, Some(path.clone()));
        geo.preload([], ["NODEJS"]).expect("known category");
        match geo.preload([], ["NO-SUCH-CATEGORY"]) {
            Err(GeoError::UnknownCategory { code, .. }) => assert_eq!(code, "NO-SUCH-CATEGORY"),
            other => panic!("unexpected: {other:?}"),
        }
        std::fs::remove_dir_all(path.parent().expect("temp dir")).expect("cleanup");
    }

    #[test]
    fn validate_categories_checks_existence_without_decoding() {
        let site_path = temp_geo("validate-site", GEOSITE_DAT);
        let ip_path = temp_geo("validate-ip", GEOIP_DAT);
        let geo = GeoData::from_paths(Some(ip_path.clone()), Some(site_path.clone()));
        geo.validate_categories(
            &["PRIVATE".to_owned(), "!AD".to_owned()],
            &["NODEJS".to_owned(), "SECTIGO@cn".to_owned()],
        )
        .expect("known categories validate");
        assert_eq!(geo.stats().geoip, 0, "validation decodes nothing");
        assert_eq!(geo.stats().geosite, 0, "validation decodes nothing");
        match geo.validate_categories(&[], &["NO-SUCH-CATEGORY".to_owned()]) {
            Err(GeoError::UnknownCategory { code, .. }) => {
                assert_eq!(code, "NO-SUCH-CATEGORY");
            }
            other => panic!("unexpected: {other:?}"),
        }
        // In-memory-only data is not validated (eager semantics).
        GeoData::new()
            .validate_categories(&["WHATEVER".to_owned()], &[])
            .expect("no file, no validation");
        std::fs::remove_dir_all(site_path.parent().expect("temp dir")).expect("cleanup");
        std::fs::remove_dir_all(ip_path.parent().expect("temp dir")).expect("cleanup");
    }

    #[test]
    fn deferred_preload_loads_categories_in_the_background() {
        let site_path = temp_geo("deferred-site", GEOSITE_DAT);
        let ip_path = temp_geo("deferred-ip", GEOIP_DAT);
        let geo = GeoData::from_paths(Some(ip_path.clone()), Some(site_path.clone()));
        let handle = geo.preload_deferred(vec!["PRIVATE".to_owned()], vec!["NODEJS".to_owned()]);
        // The thread may or may not have landed yet; either way a lookup
        // decodes on demand and the answer is the same.
        assert!(geo.geosite_match("nodejs.org", "NODEJS"));
        assert!(geo.geoip_match(ip("10.0.0.1"), "PRIVATE"));
        assert_eq!(handle.join(), GeoPreloadOutcome::Completed);
        assert_eq!(geo.stats().geosite, 1);
        assert_eq!(geo.stats().geoip, 1);
        assert_eq!(geo.stats().failed, 0);
        std::fs::remove_dir_all(site_path.parent().expect("temp dir")).expect("cleanup");
        std::fs::remove_dir_all(ip_path.parent().expect("temp dir")).expect("cleanup");
    }

    #[test]
    fn deferred_preload_reports_a_broken_category_without_panicking() {
        let path = temp_geo("deferred-broken", GEOSITE_DAT);
        let geo = GeoData::from_paths(None, Some(path.clone()));
        let handle = geo.preload_deferred(vec![], vec!["NO-SUCH-CATEGORY".to_owned()]);
        match handle.join() {
            GeoPreloadOutcome::Failed(GeoError::UnknownCategory { code, .. }) => {
                assert_eq!(code, "NO-SUCH-CATEGORY");
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert_eq!(geo.stats().failed, 1);
        assert!(!geo.geosite_match("nodejs.org", "NO-SUCH-CATEGORY"));
        std::fs::remove_dir_all(path.parent().expect("temp dir")).expect("cleanup");
    }

    #[test]
    fn preload_cancellation_stops_between_categories() {
        let path = temp_geo("preload-cancel", GEOSITE_DAT);
        let geo = GeoData::from_paths(None, Some(path.clone()));
        let cancel = AtomicBool::new(true);
        geo.preload_codes(&[], &["NODEJS".to_owned(), "BOOTSTRAP".to_owned()], &cancel)
            .expect("cancelled preload is not an error");
        assert_eq!(geo.stats().geosite, 0, "nothing decoded after cancel");
        // A handle cancelled before it runs reports Cancelled or Completed
        // (the tiny fixture may finish first) — never Failed, never a panic.
        let handle = geo.preload_deferred(vec![], vec!["NODEJS".to_owned()]);
        handle.cancel();
        let outcome = handle.join();
        assert!(
            matches!(
                outcome,
                GeoPreloadOutcome::Completed | GeoPreloadOutcome::Cancelled
            ),
            "unexpected outcome: {outcome:?}"
        );
        std::fs::remove_dir_all(path.parent().expect("temp dir")).expect("cleanup");
    }

    #[test]
    fn parallel_preload_loads_both_files() {
        let site_path = temp_geo("parallel-site", GEOSITE_DAT);
        let ip_path = temp_geo("parallel-ip", GEOIP_DAT);
        let geo = GeoData::from_paths(Some(ip_path.clone()), Some(site_path.clone()));
        geo.preload_parallel(["PRIVATE"], ["NODEJS", "BOOTSTRAP"])
            .expect("known categories");
        assert!(geo.geoip_match(ip("10.0.0.1"), "PRIVATE"));
        assert!(geo.geosite_match("nodejs.org", "NODEJS"));
        assert_eq!(geo.stats().failed, 0);
        match geo.preload_parallel(["PRIVATE"], ["NO-SUCH-CATEGORY"]) {
            Err(GeoError::UnknownCategory { .. }) => {}
            other => panic!("unexpected: {other:?}"),
        }
        std::fs::remove_dir_all(site_path.parent().expect("temp dir")).expect("cleanup");
        std::fs::remove_dir_all(ip_path.parent().expect("temp dir")).expect("cleanup");
    }

    #[test]
    fn geoip_reverse_prefix_complements_the_category() {
        let path = temp_geo("reverse", GEOIP_DAT);
        let geo = GeoData::from_paths(Some(path.clone()), None);
        assert!(geo.geoip_match(ip("10.0.0.1"), "PRIVATE"));
        assert!(!geo.geoip_match(ip("10.0.0.1"), "!PRIVATE"));
        assert!(geo.geoip_match(ip("8.8.8.8"), "!PRIVATE"));
        assert!(
            !geo.geoip_match(ip("8.8.8.8"), "!NO-SUCH-CATEGORY"),
            "a missing category never matches, not even reversed"
        );
        std::fs::remove_dir_all(path.parent().expect("temp dir")).expect("cleanup");
    }

    #[test]
    fn domain_strategy_parses_xray_names() {
        assert_eq!(DomainStrategy::from_config(None), DomainStrategy::AsIs);
        assert_eq!(
            DomainStrategy::from_config(Some("IPIfNonMatch")),
            DomainStrategy::IpIfNonMatch
        );
        assert_eq!(
            DomainStrategy::from_config(Some("ipondemand")),
            DomainStrategy::IpOnDemand
        );
        assert_eq!(
            DomainStrategy::from_config(Some("AsIs")),
            DomainStrategy::AsIs
        );
        assert_eq!(
            DomainStrategy::from_config(Some("unknown")),
            DomainStrategy::AsIs
        );
    }

    // --- decision cache / fast matchers --------------------------------------

    fn cached_table(rules: Vec<Rule>, capacity: usize, ttl: Duration) -> RoutingTable {
        RoutingTable::new_with_cache(rules, "direct", None, CacheConfig { capacity, ttl })
    }

    #[test]
    fn decision_cache_key_covers_all_flow_fields() {
        let mut web = rule("web");
        web.domain = vec![DomainRule::Suffix("example.com".into())];
        web.port = Some(443..=443);
        web.network = Some(Network::Tcp);
        let mut lan = rule("lan");
        lan.ip = vec![IpRule {
            cidr: "10.0.0.0/8".parse().expect("cidr"),
            port: None,
        }];
        let table = cached_table(vec![web, lan], 64, Duration::ZERO);

        let hit = tcp(Some("a.example.com"), None, 443);
        assert_eq!(table.match_flow(&hit), "web");
        assert_eq!(table.match_flow(&hit), "web", "second lookup must hit");
        // Case and trailing dot normalize to the same key.
        assert_eq!(
            table.match_flow(&tcp(Some("A.EXAMPLE.COM."), None, 443)),
            "web"
        );
        let stats = table.decision_cache_stats();
        assert!(stats.hits >= 2 && stats.misses == 1, "{stats:?}");

        // Port, network and IP are part of the key: no cross-flow hits.
        assert_eq!(
            table.match_flow(&tcp(Some("a.example.com"), None, 80)),
            "direct"
        );
        assert_eq!(
            table.match_flow(&flow(Some("a.example.com"), None, 443, Network::Udp, None)),
            "direct"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("other.org"), Some("10.1.2.3"), 443)),
            "lan"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("other.org"), Some("11.1.2.3"), 443)),
            "direct"
        );
    }

    #[test]
    fn decision_cache_expires_after_ttl() {
        let mut suffix = rule("proxy");
        suffix.domain = vec![DomainRule::Suffix("example.com".into())];
        // 50 ms TTL: a 1 ms TTL expired between two lookups on a loaded host
        // and made this test flaky; the property is the same with a margin.
        let table = cached_table(vec![suffix], 64, Duration::from_millis(50));
        let flow = tcp(Some("a.example.com"), None, 443);
        assert_eq!(table.match_flow(&flow), "proxy");
        assert_eq!(table.match_flow(&flow), "proxy");
        assert_eq!(table.decision_cache_stats().misses, 1);
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(table.match_flow(&flow), "proxy");
        assert_eq!(
            table.decision_cache_stats().misses,
            2,
            "expired entry is recomputed"
        );
    }

    #[test]
    fn decision_cache_evicts_least_recently_used() {
        let table = cached_table(Vec::new(), 2, Duration::ZERO);
        let flow_a = tcp(Some("a.example"), None, 443);
        let flow_b = tcp(Some("b.example"), None, 443);
        let flow_c = tcp(Some("c.example"), None, 443);
        table.match_flow(&flow_a);
        table.match_flow(&flow_b);
        table.match_flow(&flow_a); // A is now most-recently used.
        table.match_flow(&flow_c); // evicts B
        let stats = table.decision_cache_stats();
        assert_eq!(stats.len, 2);
        let hits = stats.hits;
        table.match_flow(&flow_a);
        assert_eq!(table.decision_cache_stats().hits, hits + 1, "A survived");
        table.match_flow(&flow_b);
        assert_eq!(
            table.decision_cache_stats().hits,
            hits + 1,
            "B was evicted and recomputed"
        );
    }

    #[test]
    fn decision_cache_never_exceeds_capacity() {
        let table = cached_table(Vec::new(), 3, Duration::ZERO);
        for i in 0..100 {
            table.match_flow(&tcp(Some(&format!("d{i}.example")), None, 443));
        }
        let stats = table.decision_cache_stats();
        assert_eq!(stats.len, 3);
        assert!(stats.approx_bytes > 0);
    }

    /// A sniffed Host/SNI is bounded by the sniffer, not by a DNS name: the
    /// cache must not store a tens-of-KiB name per entry (capacity counts
    /// entries, not bytes).
    #[test]
    fn an_oversized_domain_is_not_cached() {
        let table = cached_table(Vec::new(), 16, Duration::ZERO);
        let probe = format!("{}.example", "a".repeat(8 * 1024));
        table.match_parts(Some(&probe), None, 443, Network::Tcp, None, None);
        let first = table.decision_cache_stats();
        assert_eq!(first.len, 0, "an 8 KiB domain took a cache slot");
        table.match_parts(Some(&probe), None, 443, Network::Tcp, None, None);
        let second = table.decision_cache_stats();
        assert_eq!(
            second.hits, first.hits,
            "an oversized domain must not be served from the cache"
        );
        assert!(second.approx_bytes < 64 * 1024);
    }

    #[test]
    fn decision_cache_invalidates_when_geo_loads_later() {
        let geo = GeoData::new();
        let shared = geo.clone();
        let mut geo_rule = rule("geo");
        geo_rule.geo_domain = vec!["TEST".into()];
        let table = RoutingTable::new(vec![geo_rule], "direct", Some(geo));
        let flow = tcp(Some("a.example.com"), None, 443);
        assert_eq!(table.match_flow(&flow), "direct", "no category loaded yet");
        let mut shared = shared;
        shared.load_geosite(&geosite_file()).expect("geosite");
        assert_eq!(
            table.match_flow(&flow),
            "geo",
            "geo generation change drops cached decisions"
        );
        assert_eq!(table.match_flow(&flow), "geo");
    }

    #[test]
    fn many_geo_rules_stay_on_the_candidate_path() {
        let mut geo = GeoData::new();
        geo.load_geosite(&geosite_file()).expect("geosite");
        geo.load_geoip(&geoip_file()).expect("geoip");
        // 100 GeoIP + 100 GeoSite rules: as always-candidates they were 200
        // entries, overflowing the 64-slot buffer and forcing every cold
        // flow into a linear scan of the whole table.
        let mut rules: Vec<Rule> = (0..100)
            .map(|i| {
                let mut rule = rule(&format!("geo-ip-{i}"));
                rule.geo_ip = vec!["TEST".into()];
                rule
            })
            .collect();
        rules.extend((0..100).map(|i| {
            let mut rule = rule(&format!("geo-site-{i}"));
            rule.geo_domain = vec!["TEST".into()];
            rule
        }));
        let table = RoutingTable::new(rules, "fallback", Some(geo));

        LINEAR_FALLBACKS.with(|count| count.set(0));
        assert_eq!(
            table.match_flow(&tcp(Some("a.example.com"), Some("93.184.216.34"), 443)),
            "geo-ip-0",
            "the first matching rule wins across geo categories"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("a.example.com"), Some("8.8.8.8"), 443)),
            "geo-site-0",
            "the GeoSite half still matches when the GeoIP half does not"
        );
        assert_eq!(
            table.match_flow(&tcp(Some("nope.invalid"), Some("8.8.8.8"), 443)),
            "fallback"
        );
        assert_eq!(
            LINEAR_FALLBACKS.with(std::cell::Cell::get),
            0,
            "geo rules must not overflow the candidate buffer"
        );
    }

    #[test]
    fn cached_decisions_match_uncached_oracle_on_geo_fixtures() {
        let mut geo = GeoData::new();
        geo.load_geosite(GEOSITE_DAT).expect("real geosite parses");
        geo.load_geoip(GEOIP_DAT).expect("real geoip parses");

        let mut private = rule("private");
        private.geo_ip = vec!["PRIVATE".into()];
        let mut nodejs = rule("nodejs");
        nodejs.geo_domain = vec!["NODEJS".into()];
        let mut suffix = rule("suffix");
        suffix.domain = vec![DomainRule::Suffix("example.com".into())];
        let mut keyword = rule("keyword");
        keyword.domain = vec![DomainRule::Keyword("ads".into())];
        let rules = vec![private, nodejs, suffix, keyword];

        let flows: Vec<FlowMeta> = [
            ("nodejs.org", Some("10.0.0.1")),
            ("nodejs.org", Some("8.8.8.8")),
            ("a.example.com", None),
            ("my-ads.example.org", Some("8.8.8.8")),
            ("example.com", Some("192.168.1.1")),
            ("nothing.invalid", Some("2001:db8::1")),
        ]
        .into_iter()
        .map(|(domain, ip)| tcp(Some(domain), ip, 443))
        .collect();

        let oracle = RoutingTable::new(rules.clone(), "fallback", Some(geo.clone()));
        let cached = RoutingTable::new(rules, "fallback", Some(geo));
        for flow in &flows {
            let expected = oracle.match_flow_opt(flow).map(str::to_string);
            assert_eq!(cached.match_flow_opt(flow).map(str::to_string), expected);
        }
        let hits_before = cached.decision_cache_stats().hits;
        for flow in &flows {
            let expected = oracle.match_flow_opt(flow).map(str::to_string);
            assert_eq!(cached.match_flow_opt(flow).map(str::to_string), expected);
        }
        assert_eq!(
            cached.decision_cache_stats().hits,
            hits_before + flows.len() as u64,
            "second pass is served entirely by the cache"
        );
    }

    #[test]
    fn port_only_rules_are_indexed_by_port() {
        let mut rules: Vec<Rule> = (0..1000)
            .map(|i| {
                let mut rule = rule(&format!("out-{i}"));
                rule.port = Some((10_000 + i as u16)..=(10_000 + i as u16));
                rule
            })
            .collect();
        let mut broad = rule("broad");
        broad.port = Some(80..=443);
        let mut specific = rule("specific");
        specific.port = Some(443..=443);
        rules.push(broad);
        rules.push(specific);
        let table = table(rules);

        assert_eq!(table.match_flow(&tcp(None, None, 10_999)), "out-999");
        assert_eq!(table.match_flow(&tcp(None, None, 10_000)), "out-0");
        assert_eq!(table.match_flow(&tcp(None, None, 443)), "broad");
        assert_eq!(table.match_flow(&tcp(None, None, 1)), "direct");
    }

    #[test]
    fn geosite_keywords_use_automaton_over_many_patterns() {
        let mut site = len_field(1, b"BIGCAT");
        for i in 0..500 {
            site.extend(len_field(2, &domain_message(0, &format!("marker{i}"))));
        }
        site.extend(len_field(2, &domain_message(2, "suffix.example")));
        let file = len_field(1, &site);
        let mut geo = GeoData::new();
        geo.load_geosite(&file).expect("geosite");

        assert!(geo.geosite_match("x-marker250-y.example", "BIGCAT"));
        assert!(geo.geosite_match("X-MARKER499.example", "bigcat"));
        assert!(geo.geosite_match("deep.suffix.example", "BIGCAT"));
        assert!(
            geo.geosite_match("x-marker2500.example", "BIGCAT"),
            "marker250 is a substring"
        );
        assert!(!geo.geosite_match("nothing.example", "BIGCAT"));
        assert!(!geo.geosite_match("marker.example", "BIGCAT"));
    }

    #[test]
    fn geoip_overlapping_and_adjacent_ranges_merge() {
        let mut entry = len_field(1, b"MERGED");
        for (ip, prefix) in [
            (&[10u8, 0, 0, 0][..], 8u64),
            (&[10u8, 1, 0, 0][..], 16),
            (&[192u8, 168, 0, 0][..], 16),
            (&[172u8, 16, 0, 0][..], 17),
            (&[172u8, 16, 128, 0][..], 17),
        ] {
            entry.extend(len_field(2, &cidr_message(ip, prefix)));
        }
        let file = len_field(1, &entry);
        let mut geo = GeoData::new();
        geo.load_geoip(&file).expect("geoip");

        assert!(geo.geoip_match(ip("10.1.2.3"), "MERGED"), "inside overlap");
        assert!(geo.geoip_match(ip("10.9.9.9"), "MERGED"));
        assert!(
            geo.geoip_match(ip("172.16.200.1"), "MERGED"),
            "adjacent merge"
        );
        assert!(
            geo.geoip_match(ip("192.168.5.5"), "merged"),
            "lowercase code"
        );
        assert!(!geo.geoip_match(ip("11.0.0.1"), "MERGED"));
        assert!(!geo.geoip_match(ip("172.17.0.1"), "MERGED"));
    }

    #[test]
    fn malformed_geo_data_is_rejected() {
        let mut geo = GeoData::new();
        // Field 1, length-delimited, declares 5 bytes but only one follows.
        let truncated = [0x0a, 0x05, 0x01];
        assert!(matches!(
            geo.load_geosite(&truncated),
            Err(GeoError::Truncated(_))
        ));
        assert!(matches!(
            geo.load_geoip(&truncated),
            Err(GeoError::Truncated(_))
        ));
        // An entry without a country code is invalid.
        let cidr = cidr_message(&[10, 0, 0, 0], 8);
        let entry = len_field(2, &cidr);
        let no_code = len_field(1, &entry);
        assert_eq!(geo.load_geoip(&no_code), Err(GeoError::MissingCountryCode));
        // A CIDR with a bad IP byte length is invalid.
        let mut entry = len_field(1, b"BAD");
        entry.extend(len_field(2, &cidr_message(&[1, 2, 3], 8)));
        let bad_ip = len_field(1, &entry);
        assert_eq!(geo.load_geoip(&bad_ip), Err(GeoError::InvalidIpLength(3)));
    }

    #[test]
    fn protocol_entries_match_by_prefix_and_require_a_protocol() {
        let mut r = rule("block");
        r.protocol = vec!["http".to_string(), "bittorrent".to_string()];
        let table = table(vec![r]);
        let with = |protocol: &str| FlowMeta {
            dst_ip: Some(ip("10.0.0.1")),
            dst_port: 80,
            network: Network::Tcp,
            protocol: Some(protocol.to_string()),
            ..FlowMeta::default()
        };
        // Xray's prefix semantics: `http` covers both HTTP versions.
        assert_eq!(table.match_flow(&with("http1")), "block");
        assert_eq!(table.match_flow(&with("http2")), "block");
        assert_eq!(table.match_flow(&with("bittorrent")), "block");
        assert_eq!(table.match_flow(&with("tls")), "direct");
        // A flow that was not sniffed carries no protocol and never matches.
        assert_eq!(table.match_flow(&tcp(None, None, 80)), "direct");
    }

    #[test]
    fn protocol_is_part_of_the_cached_decision() {
        let mut r = rule("block");
        r.protocol = vec!["bittorrent".to_string()];
        let table = table(vec![r]);
        let plain = tcp(None, None, 9);
        assert_eq!(table.match_flow(&plain), "direct");
        // Same domain/IP/port/network/uid, only the protocol differs: the
        // cached no-match of the plain flow must not answer this one.
        let mut torrent = plain.clone();
        torrent.protocol = Some("bittorrent".to_string());
        assert_eq!(table.match_flow(&torrent), "block");
        assert_eq!(table.match_flow(&plain), "direct");
    }

    // --- merged geo index limits and layouts (T481) -------------------------

    #[test]
    fn merged_ip_sweep_is_capped_on_overlapping_ranges() {
        // N nested ranges [i, MAX] stay active to the end, so the sweep's value
        // list grows quadratically (the sum of the active sets). 4096 ranges
        // alone would emit ~8M values (~32 MiB) before the cap (T481).
        let ranges = |n: u32| (0..n).map(|i| (i, u32::MAX, i)).collect::<Vec<_>>();
        assert!(
            MergedIntervals::build(ranges(4096)).is_none(),
            "the sweep must not allocate O(n^2) values"
        );

        let bounded = MergedIntervals::build(ranges(512)).expect("small sweep builds");
        assert!(bounded.values.len() <= MERGED_IP_VALUE_LIMIT);
        // Same answer as the linear oracle for every probe.
        for probe in [0u32, 100, 511, 512, 600, u32::MAX] {
            let mut hits = Vec::new();
            bounded.for_each_match(probe, |slot| hits.push(slot));
            let expected: Vec<u32> = (0..512).filter(|&i| i <= probe).collect();
            assert_eq!(hits, expected, "probe {probe}");
        }
    }

    #[test]
    fn hostile_overlapping_geoip_categories_stay_bounded_and_correct() {
        // 2048 categories, each covering [i << 16, MAX): with distinct starts
        // and a common end the sweep would emit millions of slots (~8 MiB
        // measured); the cap must report the index incomplete instead.
        let mut payload = Vec::new();
        for i in 0..2048u32 {
            let mut entry = len_field(1, format!("OVER{i}").as_bytes());
            let mut address = i << 16;
            loop {
                let block = if address == 0 {
                    1u64 << 32
                } else {
                    1u64 << address.trailing_zeros().min(32)
                };
                let prefix = 32 - block.trailing_zeros();
                entry.extend(len_field(
                    2,
                    &cidr_message(&address.to_be_bytes(), u64::from(prefix)),
                ));
                match address.checked_add(block as u32) {
                    Some(next) if next != 0 => address = next,
                    _ => break,
                }
            }
            payload.extend(len_field(1, &entry));
        }
        let mut geo = GeoData::new();
        geo.load_geoip(&payload)
            .expect("overlapping geoip payload parses");
        let merged = geo.geoip_matches(ip("200.0.0.1"));
        assert!(
            !merged.complete,
            "the value cap must report the merged index incomplete"
        );
        // The fallback per-category checks stay exact: OVER_i covers
        // [i << 16, MAX), so OVER300 has 200.0.0.1 but not 1.0.0.1.
        assert!(geo.geoip_match(ip("200.0.0.1"), "OVER300"));
        assert!(!geo.geoip_match(ip("1.0.0.1"), "OVER300"));
        let mut gated = rule("geo");
        gated.geo_ip = vec!["OVER300".into()];
        let table = RoutingTable::new(vec![gated], "direct", Some(geo));
        assert_eq!(table.match_flow(&tcp(None, Some("200.0.0.1"), 443)), "geo");
        assert_eq!(table.match_flow(&tcp(None, Some("1.0.0.1"), 443)), "direct");
    }

    #[test]
    fn merged_geoip_ranges_agree_with_the_cidr_oracle() {
        // Mixed-family CIDRs in one category: the v4 intervals live in `u32`,
        // the v6 ones in `u128`, and both must answer exactly like IpNet.
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut cidrs: Vec<IpNet> = Vec::new();
        let mut entry = len_field(1, b"MIX");
        for _ in 0..300 {
            let cidr = if next() & 1 == 0 {
                IpNet::new(
                    IpAddr::V4(Ipv4Addr::from(next() as u32)),
                    (next() % 33) as u8,
                )
                .expect("v4 prefix")
            } else {
                let address = (u128::from(next()) << 64) | u128::from(next());
                IpNet::new(IpAddr::V6(Ipv6Addr::from(address)), (next() % 129) as u8)
                    .expect("v6 prefix")
            };
            let network = match cidr {
                IpNet::V4(net) => net.network().octets().to_vec(),
                IpNet::V6(net) => net.network().octets().to_vec(),
            };
            entry.extend(len_field(
                2,
                &cidr_message(&network, u64::from(cidr.prefix_len())),
            ));
            cidrs.push(cidr);
        }
        let mut geo = GeoData::new();
        geo.load_geoip(&len_field(1, &entry))
            .expect("mixed payload");
        for _ in 0..2000 {
            let probe = if next() & 1 == 0 {
                IpAddr::V4(Ipv4Addr::from(next() as u32))
            } else {
                IpAddr::V6(Ipv6Addr::from(
                    (u128::from(next()) << 64) | u128::from(next()),
                ))
            };
            let expected = cidrs.iter().any(|cidr| cidr.contains(&probe));
            assert_eq!(geo.geoip_match(probe, "MIX"), expected, "{probe}");
        }
    }

    // --- real .dat files at full size (T481) --------------------------------

    fn real_dat_dir() -> Option<PathBuf> {
        std::env::var_os("SVWIN_GEO_DAT_DIR").map(PathBuf::from)
    }

    /// Samples `(code, domain, attributes, kind)` from a raw geosite payload:
    /// every `step`-th suffix/exact domain of each category, read straight
    /// from the wire format rather than through the category machinery (so the
    /// oracle and the code under test only share the protobuf primitives).
    fn sample_geosite(data: &[u8], step: usize) -> Vec<(String, String, Vec<String>, u64)> {
        let mut samples = Vec::new();
        let mut reader = ProtoReader::new(data);
        while let Some((field, wire)) = reader.next_tag().expect("valid fixture") {
            if field != 1 || wire != WIRE_LEN {
                reader.skip(wire).expect("skip");
                continue;
            }
            let entry = reader.read_len_delimited().expect("entry");
            let mut code = String::new();
            let mut domains: Vec<(String, Vec<String>, u64)> = Vec::new();
            let mut inner = ProtoReader::new(entry);
            while let Some((field, wire)) = inner.next_tag().expect("entry field") {
                match (field, wire) {
                    (1, WIRE_LEN) => code = inner.read_string("code").expect("code").to_owned(),
                    (2, WIRE_LEN) => {
                        let domain = inner.read_len_delimited().expect("domain");
                        let mut domain_reader = ProtoReader::new(domain);
                        let (mut value, mut kind) = (String::new(), 0u64);
                        let mut attrs: Vec<String> = Vec::new();
                        while let Some((field, wire)) = domain_reader.next_tag().expect("domain") {
                            match (field, wire) {
                                (1, WIRE_VARINT) => {
                                    kind = domain_reader.read_varint().expect("kind")
                                }
                                (2, WIRE_LEN) => {
                                    value = domain_reader
                                        .read_string("domain")
                                        .expect("value")
                                        .to_owned()
                                }
                                (3, WIRE_LEN) => {
                                    let attribute =
                                        domain_reader.read_len_delimited().expect("attr");
                                    let mut attribute_reader = ProtoReader::new(attribute);
                                    while let Some((field, wire)) =
                                        attribute_reader.next_tag().expect("attr field")
                                    {
                                        match (field, wire) {
                                            (1, WIRE_LEN) => attrs.push(
                                                attribute_reader
                                                    .read_string("attr")
                                                    .expect("attr")
                                                    .to_owned(),
                                            ),
                                            _ => attribute_reader.skip(wire).expect("skip"),
                                        }
                                    }
                                }
                                _ => domain_reader.skip(wire).expect("skip"),
                            }
                        }
                        if !value.is_empty() {
                            domains.push((value, attrs, kind));
                        }
                    }
                    _ => inner.skip(wire).expect("skip"),
                }
            }
            for (position, (domain, attrs, kind)) in domains.into_iter().enumerate() {
                if position % step == 0 {
                    samples.push((code.clone(), domain, attrs, kind));
                }
            }
        }
        samples
    }

    /// Number of regex (`kind = 1`) entries per category in a raw payload.
    fn geosite_regex_counts(data: &[u8]) -> RapidHashMap<String, usize> {
        let mut counts = RapidHashMap::new();
        let mut reader = ProtoReader::new(data);
        while let Some((field, wire)) = reader.next_tag().expect("valid fixture") {
            if field != 1 || wire != WIRE_LEN {
                reader.skip(wire).expect("skip");
                continue;
            }
            let entry = reader.read_len_delimited().expect("entry");
            let mut code = String::new();
            let mut regexes = 0usize;
            let mut inner = ProtoReader::new(entry);
            while let Some((field, wire)) = inner.next_tag().expect("entry field") {
                match (field, wire) {
                    (1, WIRE_LEN) => code = inner.read_string("code").expect("code").to_owned(),
                    (2, WIRE_LEN) => {
                        let domain = inner.read_len_delimited().expect("domain");
                        let mut domain_reader = ProtoReader::new(domain);
                        while let Some((field, wire)) = domain_reader.next_tag().expect("domain") {
                            match (field, wire) {
                                (1, WIRE_VARINT) => {
                                    if domain_reader.read_varint().expect("kind") == 1 {
                                        regexes += 1;
                                    }
                                }
                                _ => domain_reader.skip(wire).expect("skip"),
                            }
                        }
                    }
                    _ => inner.skip(wire).expect("skip"),
                }
            }
            if regexes > 0 {
                counts.insert(normalize_code(&code).into_owned(), regexes);
            }
        }
        counts
    }

    /// Samples `(code, address)` pairs from a raw geoip payload, one address
    /// per `step`-th CIDR of each category.
    fn sample_geoip(data: &[u8], step: usize) -> Vec<(String, IpAddr)> {
        let mut samples = Vec::new();
        let mut reader = ProtoReader::new(data);
        while let Some((field, wire)) = reader.next_tag().expect("valid fixture") {
            if field != 1 || wire != WIRE_LEN {
                reader.skip(wire).expect("skip");
                continue;
            }
            let entry = reader.read_len_delimited().expect("entry");
            let mut code = String::new();
            let mut networks: Vec<IpAddr> = Vec::new();
            let mut inner = ProtoReader::new(entry);
            while let Some((field, wire)) = inner.next_tag().expect("entry field") {
                match (field, wire) {
                    (1, WIRE_LEN) => code = inner.read_string("code").expect("code").to_owned(),
                    (2, WIRE_LEN) => {
                        let cidr = inner.read_len_delimited().expect("cidr");
                        let net = parse_cidr(cidr).expect("valid CIDR");
                        networks.push(net.network());
                    }
                    _ => inner.skip(wire).expect("skip"),
                }
            }
            for (position, address) in networks.into_iter().enumerate() {
                if position % step == 0 {
                    samples.push((code.clone(), address));
                }
            }
        }
        samples
    }

    #[test]
    #[ignore = "needs real v2fly geoip.dat/geosite.dat; set SVWIN_GEO_DAT_DIR"]
    fn real_geo_files_agree_with_the_merged_index_oracle() {
        // Longest text of every sampled category is checked exactly; the
        // merged index must never disagree on a positive (it may only be
        // incomplete, which is reported, not wrong).
        let Some(dir) = real_dat_dir() else {
            eprintln!("SVWIN_GEO_DAT_DIR is not set; nothing checked");
            return;
        };
        let site_bytes = std::fs::read(dir.join("geosite.dat")).expect("geosite.dat");
        let ip_bytes = std::fs::read(dir.join("geoip.dat")).expect("geoip.dat");
        let mut geo = GeoData::new();
        geo.load_geosite(&site_bytes)
            .expect("all geosite categories parse");
        geo.load_geoip(&ip_bytes)
            .expect("all geoip categories parse");
        assert!(geo.geosite_match("doubleclick.net", "CATEGORY-ADS-ALL"));
        assert!(geo.geoip_match(ip("10.0.0.1"), "PRIVATE"));
        assert!(geo.geoip_match(ip("::ffff:10.0.0.1"), "PRIVATE"));
        assert!(geo.geoip_match(ip("fd00::1"), "PRIVATE"));

        let mut checked = 0usize;
        for (code, domain, attrs, _kind) in sample_geosite(&site_bytes, 997) {
            assert!(
                geo.geosite_match(&domain, &code),
                "{domain:?} must be in {code}"
            );
            for attr in &attrs {
                assert!(
                    geo.geosite_match(&domain, &format!("{code}@{attr}")),
                    "{domain:?} must be in {code}@{attr}"
                );
            }
            let set = geo.geosite_matches(&domain);
            assert!(set.complete, "the merged site index must be available");
            // A short name can match more categories than the inline set
            // holds: the answer is then `None` (uncertain), never a false
            // negative.
            assert!(
                matches!(set.contains(code_hash(&code)), Some(true) | None),
                "merged index lost {domain:?} of {code}"
            );
            checked += 1;
        }
        assert!(checked > 100, "too few sampled geosite entries: {checked}");

        // Every regex entry of the real file compiled: `GeoSite::push` drops
        // one it cannot compile, and the count is the only visible trace.
        let expected_regex = geosite_regex_counts(&site_bytes);
        let expected_total: usize = expected_regex.values().sum();
        assert!(expected_total > 0, "the real file has regex entries");
        let mut loaded_total = 0usize;
        let categories = geo.inner.geosite.categories.read().expect("category map");
        for bucket in categories.values() {
            for (key, value) in bucket {
                let Ok(site) = value else { continue };
                let want = expected_regex.get(key.0.as_ref()).copied().unwrap_or(0);
                assert_eq!(site.regex.len(), want, "regex entries of {key:?} dropped");
                loaded_total += site.regex.len();
            }
        }
        assert_eq!(loaded_total, expected_total);
        drop(categories);

        let mut checked_ip = 0usize;
        let mut complete_answers = 0usize;
        for (code, address) in sample_geoip(&ip_bytes, 997) {
            assert!(
                geo.geoip_match(address, &code),
                "{address} must be in {code}"
            );
            let set = geo.geoip_matches(address);
            if set.complete {
                assert!(
                    matches!(set.contains(code_hash(&code)), Some(true) | None),
                    "merged index lost {address} of {code}"
                );
                complete_answers += 1;
            }
            checked_ip += 1;
        }
        assert!(checked_ip > 100, "too few sampled geoip entries");
        eprintln!(
            "checked {checked} geosite + {checked_ip} geoip samples \
             ({complete_answers} answered by the merged ip index)"
        );
    }

    #[test]
    #[ignore = "needs real v2fly geoip.dat/geosite.dat; set SVWIN_GEO_DAT_DIR"]
    fn truncated_real_geo_files_fail_cleanly() {
        let Some(dir) = real_dat_dir() else {
            eprintln!("SVWIN_GEO_DAT_DIR is not set; nothing checked");
            return;
        };
        for (name, probe_domain) in [("geosite.dat", Some("nodejs.org")), ("geoip.dat", None)] {
            let bytes = std::fs::read(dir.join(name)).expect("real .dat");
            for cut in [1usize, bytes.len() / 4, bytes.len() / 2, bytes.len() - 1] {
                let path = temp_geo(&format!("{name}-{cut}"), &bytes[..cut]);
                let geo = GeoData::from_paths(
                    (name == "geoip.dat").then(|| path.clone()),
                    (name == "geosite.dat").then(|| path.clone()),
                );
                // A truncated file must answer "no match", cache the error and
                // never panic or read past the mapping.
                if let Some(domain) = probe_domain {
                    assert!(!geo.geosite_match(domain, "NODEJS"));
                } else {
                    assert!(!geo.geoip_match(ip("10.0.0.1"), "PRIVATE"));
                }
                assert!(geo.stats().failed >= 1, "{name} cut at {cut}");
                std::fs::remove_dir_all(path.parent().expect("temp dir")).expect("cleanup");
            }
        }
    }
}
