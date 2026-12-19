//! DNS interception and resolution for the tunnel.
//!
//! [`DnsResolver`] answers DNS queries captured from the TUN (UDP port 53 and
//! the TCP stream handler in `svwin-core::relay`) from three sources, in
//! order: static `hosts` entries, an internal TTL-aware cache, and the
//! configured upstream servers over plain UDP or DNS over HTTPS (RFC 8484).
//! UDP responses are capped to the client's advertised EDNS0 payload size (at
//! most `MAX_REPLY`) and truncated with the TC bit when they do not fit; TCP
//! responses are not capped (RFC 7766), so the client gets the full answer.
//!
//! Design notes (see `docs/design/transport.md` §5):
//!
//! - every upstream gets exactly one datagram per query: no retries, so the
//!   resolver cannot be used as an amplifier;
//! - the cache is keyed by `(name, type, class)`; entries expire on the
//!   clamped smallest answer TTL, negative answers included (Xray ignores the
//!   SOA record in the authority section); a truncated upstream answer is
//!   retried over TCP (RFC 7766) before it is handed to the client;
//! - the cache persists across restarts (T253): still-valid A/AAAA answers
//!   are serialized (name, type, class, stored/expiry wall-clock stamps and
//!   the raw response bytes) to `$XDG_CACHE_HOME/svwin/dns-cache.bin`
//!   (mode `0600`, atomic replace, 512 KiB LRU cap, whole-file SHA-256),
//!   flushed periodically when dirty and on
//!   [`DnsResolver::flush_persistent_cache`], and reloaded at construction
//!   with expired or corrupt entries dropped. A network change
//!   ([`DnsResolver::on_network_change`]) clears the cache and the file:
//!   answers may be network-specific (split-horizon, CDN locality);
//! - a query that cannot be answered upstream gets SERVFAIL, never a panic;
//! - DoH upstreams share a keep-alive connection pool per resolver
//!   authority ([`DohPool`]): one idle connection per authority (two at
//!   most) for 60 s, HTTP/2 multiplexing where negotiated so parallel
//!   A/AAAA queries ride a single TLS connection, and a fresh dial after
//!   an error, a GOAWAY or a network change
//!   ([`DnsResolver::on_network_change`]);
//! - DoH host names are bootstrapped over a protected plain-DNS socket and
//!   every DoH socket is excluded from the tunnel before it connects
//!   (design §5.4): inside the tunnel both would loop;
//! - in fake-IP mode (design §5.6) every A/AAAA query is answered locally with
//!   a synthetic address and never reaches an upstream; the mapping is kept in
//!   [`FakeIpPool`] and the relay reverse-resolves it with
//!   [`DnsResolver::domain_for_fake_ip`]. Other record types (MX, TXT, HTTPS,
//!   ...) are still resolved upstream. No upstream query is made on behalf of a
//!   fake-IP flow: the outbound receives the domain and lets the proxy server
//!   (or the direct connector) resolve it, so IP routing rules simply do not
//!   match those flows (`dst_ip` is unknown) while domain, port and network
//!   rules keep working.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{
    DNSClass, Name, RData, Record, RecordType,
    rdata::{A, AAAA},
};
use hickory_proto::serialize::binary::BinEncodable as _;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use ip_network::IpNetwork;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::net::{TcpSocket, UdpSocket};
use tokio::sync::{Notify, Semaphore, watch};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::protect::{ProtectError, SharedProtector};
use crate::stack::UdpMeta;

/// Port intercepted from the tunnel.
const DNS_PORT: u16 = 53;
/// Timeout of one upstream attempt (design §9.2: 5 s).
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
/// Total time one query may spend across all upstream attempts.
const MAX_TOTAL_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on upstream datagrams in flight at once.
const MAX_CONCURRENT_UPSTREAMS: usize = 64;
/// Hard cap of a DNS reply we send to the client.
const MAX_REPLY: usize = 4096;
/// Classic UDP DNS limit when the query has no EDNS0 OPT record.
const MAX_REPLY_WITHOUT_EDNS: usize = 512;
/// Hard cap of a DNS reply sent over TCP: the 2-byte length prefix itself
/// (RFC 1035 §4.2.2, RFC 7766 §8).
const MAX_TCP_REPLY: usize = u16::MAX as usize;
/// Largest datagram an upstream may send; bigger replies are truncated later.
const MAX_UPSTREAM_REPLY: usize = u16::MAX as usize;
/// Media type of a DNS message sent over HTTPS (RFC 8484 §4.1).
const DOH_CONTENT_TYPE: &str = "application/dns-message";
/// Hard cap of a DoH response body.
const MAX_DOH_REPLY: usize = MAX_REPLY;
/// How long an idle DoH keep-alive connection stays pooled.
const DOH_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Interval between HTTP/2 PINGs on a pooled DoH connection (T444).
///
/// The connection future is the only reader of the socket, so a peer that
/// vanished without a FIN/RST (NAT expiry, tunnel rebind, dead middlebox)
/// leaves every stream waiting for its own timeout. A PING every interval
/// bounds that detection; it never fires more often than one per interval and
/// costs 17 bytes on the wire.
const DOH_H2_PING_INTERVAL: Duration = Duration::from_secs(30);
/// How long one PING may stay unanswered before the connection is dropped.
///
/// After this the h2 sender fails immediately instead of stalling the next
/// query for the whole upstream timeout, and the pool redials on the retry.
const DOH_H2_PING_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle DoH connections kept per resolver authority: one steady-state
/// connection (h2 multiplexes A/AAAA over it), plus one spare so a
/// reconnect or a second in-flight h1 exchange never waits for the first
/// to come back.
const DOH_POOL_MAX_PER_AUTHORITY: usize = 2;
/// Plain DNS servers used to bootstrap DoH host names when the config has no
/// plain upstream (design §5.4: the resolver must bypass the tunnel).
const BOOTSTRAP_FALLBACK_SERVERS: [SocketAddr; 2] = [
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)),
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53)),
];
/// Deadline of one bootstrap DNS server, covering both address families.
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(3);
/// Upper bound for negative caching (design §5.3).
const NEGATIVE_TTL_MAX: Duration = Duration::from_secs(300);
/// TTL when a response carries no usable record TTL (Xray DefaultTTL).
const DEFAULT_TTL: u32 = 300;
/// TTL of synthesized `hosts` answers (Xray StaticHosts returns 10).
const HOSTS_TTL: u32 = 10;
/// TTL of synthesized fake-IP answers (Xray FakeDNSServer returns 1).
const FAKE_IP_ANSWER_TTL: u32 = 1;

// Fast cache-path hits taken on this thread (tests only): a fresh cache hit
// must really bypass the parse/encode path, not merely agree with it.
#[cfg(test)]
thread_local! {
    static FAST_CACHE_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// On-disk DNS cache persistence (T253). Format (all integers big-endian):
///
/// ```text
/// header: magic "SVWDNS01" | entry_count u32
/// entry:  name_len u16 | name | record_type u16 | class u16
///         | stored_unix u64 | expires_unix u64 | last_used u64
///         | response_len u32 | response bytes
/// footer: sha256(all preceding bytes)[32]
/// ```
///
/// The magic carries the format version: any mismatch (old/new format,
/// truncation, bad checksum, implausible lengths) rejects the whole file
/// and the resolver starts with an empty cache. The file is mode `0600`
/// in a `0700` directory (names reveal browsing history), replaced
/// atomically, and never logged.
const PERSIST_MAGIC: &[u8; 8] = b"SVWDNS01";
/// magic + entry_count.
const PERSIST_HEADER_LEN: usize = 12;
const PERSIST_CHECKSUM_LEN: usize = 32;
/// Hard cap of the persisted file; LRU entries are evicted beyond it.
const MAX_PERSIST_BYTES: usize = 512 * 1024;
/// How often a dirty cache is flushed by the background task.
const PERSIST_INTERVAL: Duration = Duration::from_secs(15);
/// Environment override for the cache file location (tests, benches).
const PERSIST_FILE_ENV: &str = "SVWIN_DNS_CACHE_FILE";

/// One upstream DNS server.
/// Transport of one upstream DNS server.
#[derive(Clone, PartialEq, Eq)]
pub enum UpstreamTarget {
    /// Plain DNS over UDP.
    Plain(SocketAddr),
    /// DNS over HTTPS (RFC 8484): a POST of the raw message to `url`.
    Doh(Url),
}

impl std::fmt::Debug for UpstreamTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain(address) => f.debug_tuple("Plain").field(address).finish(),
            Self::Doh(url) => f.debug_tuple("Doh").field(&RedactedUrl(url)).finish(),
        }
    }
}

/// A DoH URL with its credentials and query string removed for display.
struct RedactedUrl<'a>(&'a Url);

impl std::fmt::Display for RedactedUrl<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&redacted_url(self.0))
    }
}

impl std::fmt::Debug for RedactedUrl<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Url").field(&redacted_url(self.0)).finish()
    }
}

/// Scheme and host of `url` only: userinfo and the query string can carry
/// credentials, and neither an error message nor a `Debug` line may print
/// them (design security.md SEC-PRIV-10).
fn redacted_url(url: &Url) -> String {
    match (url.scheme(), url.host_str()) {
        (scheme, Some(host)) => match url.port() {
            Some(port) => format!("{scheme}://{host}:{port}"),
            None => format!("{scheme}://{host}"),
        },
        (scheme, None) => format!("{scheme}://"),
    }
}

/// One upstream DNS server with its Xray-style policy.
///
/// `domains` makes the server selective (Xray `dns.servers[].domains`): a
/// matching name queries it before every other server. `expected_ips` and
/// `unexpected_ips` filter address answers (Xray `expectedIPs` /
/// `unexpectedIPs`): an answer that keeps no address is treated as a failure
/// and the next server is tried. `skip_fallback` keeps the server out of the
/// fallback chain for names its `domains` do not match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// Where queries are sent.
    pub target: UpstreamTarget,
    /// Names this server is preferred for; empty means every name.
    pub domains: Vec<DomainPattern>,
    /// When non-empty, an address answer must contain one of these networks.
    pub expected_ips: Vec<IpNetwork>,
    /// Address answers inside these networks are dropped.
    pub unexpected_ips: Vec<IpNetwork>,
    /// Never use this server as a fallback for unmatched names.
    pub skip_fallback: bool,
}

impl Upstream {
    /// A plain UDP server without policy.
    pub fn plain(address: SocketAddr) -> Self {
        Self::from_target(UpstreamTarget::Plain(address))
    }

    /// A DoH server without policy.
    pub fn doh(url: Url) -> Self {
        Self::from_target(UpstreamTarget::Doh(url))
    }

    fn from_target(target: UpstreamTarget) -> Self {
        Self {
            target,
            domains: Vec::new(),
            expected_ips: Vec::new(),
            unexpected_ips: Vec::new(),
            skip_fallback: false,
        }
    }

    /// Adds domain selectors (chainable).
    pub fn with_domains(mut self, domains: Vec<DomainPattern>) -> Self {
        self.domains = domains;
        self
    }

    /// Adds the expected-address filter (chainable).
    pub fn with_expected_ips(mut self, networks: Vec<IpNetwork>) -> Self {
        self.expected_ips = networks;
        self
    }

    /// Adds the unexpected-address filter (chainable).
    pub fn with_unexpected_ips(mut self, networks: Vec<IpNetwork>) -> Self {
        self.unexpected_ips = networks;
        self
    }

    /// Keeps the server out of the fallback chain (chainable).
    pub fn with_skip_fallback(mut self, skip: bool) -> Self {
        self.skip_fallback = skip;
        self
    }

    /// Whether one of the configured `domains` matches `domain`.
    pub fn matches_domain(&self, domain: &str) -> bool {
        self.domains.iter().any(|pattern| pattern.matches(domain))
    }
}

/// One `dns.servers[].domains` entry.
///
/// The Xray rule syntax is shared with routing: `full:example.com`,
/// `domain:example.com`, `keyword:sub`, a plain name (suffix match) and
/// `regexp:` (not supported here, the parser drops it with a warning).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainPattern {
    /// The whole name (Xray `full:`).
    Exact(String),
    /// The name itself or any subdomain (Xray `domain:` and plain names).
    Suffix(String),
    /// Case-insensitive substring (Xray `keyword:`).
    Keyword(String),
}

impl DomainPattern {
    /// Parses one Xray domain rule; `None` for empty and unsupported rules.
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
        if value.is_empty() {
            return None;
        }
        if let Some(rest) = value.strip_prefix("full:") {
            let rest = rest.trim_end_matches('.');
            return (!rest.is_empty()).then(|| Self::Exact(normalize_name(rest)));
        }
        if let Some(rest) = value.strip_prefix("domain:") {
            let rest = rest.trim_end_matches('.');
            return (!rest.is_empty()).then(|| Self::Suffix(normalize_name(rest)));
        }
        if let Some(rest) = value.strip_prefix("keyword:") {
            return (!rest.is_empty()).then(|| Self::Keyword(rest.to_string()));
        }
        if value.contains(':') {
            // `regexp:`, `geosite:` and other rules are not modeled.
            return None;
        }
        Some(Self::Suffix(normalize_name(&value)))
    }

    /// Matches `domain` case-insensitively, ignoring a trailing dot.
    ///
    /// The name is folded byte by byte against the pattern instead of being
    /// lowercased into a fresh `String` for every pattern of every server:
    /// patterns are stored lowercase by [`DomainPattern::parse`], so folding
    /// only the name gives the same answer with no allocation.
    pub fn matches(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.');
        match self {
            Self::Exact(pattern) => eq_folded(domain.as_bytes(), pattern.as_bytes()),
            Self::Suffix(pattern) => {
                if pattern.is_empty() {
                    // Preserves the historical semantics of an empty suffix:
                    // only an empty name (after trailing dots) matches.
                    return domain.is_empty();
                }
                let Some(tail_at) = domain.len().checked_sub(pattern.len()) else {
                    return false;
                };
                let Some(tail) = domain.get(tail_at..) else {
                    return false;
                };
                if !eq_folded(tail.as_bytes(), pattern.as_bytes()) {
                    return false;
                }
                let head = &domain[..tail_at];
                head.is_empty() || head.ends_with('.')
            }
            Self::Keyword(keyword) => {
                if keyword.is_empty() {
                    return true;
                }
                let needle = keyword.as_bytes();
                domain
                    .as_bytes()
                    .windows(needle.len())
                    .any(|window| eq_folded(window, needle))
            }
        }
    }
}

/// Byte-wise equality where the left side is folded to lowercase: the right
/// side is already lowercase (`DomainPattern` patterns).
fn eq_folded(value: &[u8], lowercase: &[u8]) -> bool {
    value.len() == lowercase.len()
        && value
            .iter()
            .zip(lowercase)
            .all(|(&byte, &want)| byte.to_ascii_lowercase() == want)
}

/// Parses one `expectedIPs`/`unexpectedIPs` entry: a CIDR or a bare address.
pub fn parse_ip_network(value: &str) -> Option<IpNetwork> {
    let value = value.trim();
    if let Ok(network) = value.parse::<IpNetwork>() {
        return Some(network);
    }
    value.parse::<IpAddr>().ok().map(IpNetwork::from)
}

/// Address families the operating system has a route for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RouteSupport {
    pub ipv4: bool,
    pub ipv6: bool,
}

/// Probes the OS routing table for both address families.
///
/// Connecting an unbound UDP socket makes the kernel pick a route and source
/// address without sending a packet; it fails with `ENETUNREACH` when the
/// family has no route. This is Xray's `utils.CheckRoutes` probe (same public
/// addresses) and is what `UseSys` consults.
pub fn probe_system_routes() -> RouteSupport {
    RouteSupport {
        ipv4: udp_route_available("0.0.0.0:0", "192.33.4.12:53"),
        ipv6: udp_route_available("[::]:0", "[2001:500:2::c]:53"),
    }
}

fn udp_route_available(bind: &str, peer: &str) -> bool {
    let Ok(socket) = std::net::UdpSocket::bind(bind) else {
        return false;
    };
    socket.connect(peer).is_ok()
}

/// Address families DNS may use (Xray `dns.queryStrategy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum QueryStrategy {
    /// Both families, IPv4 answers first (Xray `UseIP`).
    #[default]
    UseIp,
    /// IPv4 only (Xray `UseIPv4`).
    UseIpv4,
    /// IPv6 only (Xray `UseIPv6`).
    UseIpv6,
    /// Both families, minus the ones the OS has no route for (Xray `UseSys`).
    UseSys,
}

impl QueryStrategy {
    /// Xray names; unknown values fall back to `UseIP`.
    pub fn from_config(value: Option<&str>) -> Self {
        match value.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("useipv4") => Self::UseIpv4,
            Some("useipv6") => Self::UseIpv6,
            Some("usesys") => Self::UseSys,
            _ => Self::UseIp,
        }
    }

    /// Enabled `(IPv4, IPv6)` families; `UseSys` follows `routes`.
    ///
    /// When the route probe finds neither family there is no useful answer to
    /// suppress: falling back to [`QueryStrategy::UseIp`] keeps DNS working
    /// instead of answering every A/AAAA query empty.
    pub fn families(self, routes: RouteSupport) -> (bool, bool) {
        match self {
            Self::UseIp => (true, true),
            Self::UseIpv4 => (true, false),
            Self::UseIpv6 => (false, true),
            Self::UseSys => match (routes.ipv4, routes.ipv6) {
                (false, false) => (true, true),
                families => families,
            },
        }
    }
}

/// Default on-disk location of the persistent DNS cache (T253):
/// `$SVWIN_DNS_CACHE_FILE`, else `$XDG_CACHE_HOME/svwin/dns-cache.bin`,
/// else `$HOME/.cache/svwin/dns-cache.bin`. `None` when no base directory
/// is discoverable (the cache then stays in memory only). In-crate unit
/// tests get no default path so they never touch the developer's real
/// cache directory; tests pass an explicit
/// [`DnsConfig::persist_cache_path`] instead (same guard as the TLS
/// ticket store, T236).
pub fn default_persist_path() -> Option<PathBuf> {
    if let Some(value) = std::env::var_os(PERSIST_FILE_ENV).filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(value));
    }
    if cfg!(test) {
        return None;
    }
    let base = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))?;
    Some(base.join("svwin").join("dns-cache.bin"))
}

/// Static configuration of a [`DnsResolver`].
#[derive(Debug, Clone)]
pub struct DnsConfig {
    /// Upstream servers tried in order.
    pub upstreams: Vec<Upstream>,
    /// Whether AAAA answers are handed to the tunnel client.
    ///
    /// When `false` the tunnel is IPv4-only: AAAA queries get an empty
    /// NOERROR answer (never an upstream query) and AAAA records are stripped
    /// from every other reply, so apps do not attempt an IPv6 path the tunnel
    /// cannot carry.
    pub ipv6: bool,
    /// Maximum number of cached responses (0 disables the cache).
    pub cache_capacity: usize,
    /// Fake-IP mode (design §5.6): A/AAAA queries are answered locally with
    /// synthetic addresses and never reach an upstream.
    pub fake_ip: bool,
    /// Limits of the fake-IP pool; ignored unless [`DnsConfig::fake_ip`].
    pub fake_ip_config: FakeIpConfig,
    /// Lower bound applied to cached TTLs.
    pub ttl_min: Duration,
    /// Upper bound applied to cached TTLs.
    pub ttl_max: Duration,
    /// Static name to address overrides.
    pub hosts: HashMap<String, Vec<IpAddr>>,
    /// Address families the resolver may query or answer.
    pub query_strategy: QueryStrategy,
    /// OS routes consulted by [`QueryStrategy::UseSys`]; `None` probes them
    /// once when the resolver is built.
    pub system_routes: Option<RouteSupport>,
    /// Query every eligible upstream at once and take the first answer
    /// (Xray `enableParallelQuery`).
    pub parallel_query: bool,
    /// Serve an expired cache entry while refreshing it in the background
    /// (Xray `serveStale`).
    pub serve_stale: bool,
    /// How long an expired entry may still be served; zero means no limit
    /// (Xray `serveExpiredTTL`).
    pub serve_expired_ttl: Duration,
    /// Persist the answer cache across restarts (T253); see
    /// [`DnsResolver::flush_persistent_cache`]. Enabled by default.
    pub persist_cache: bool,
    /// Cache file location; `None` resolves [`default_persist_path`]
    /// (`$SVWIN_DNS_CACHE_FILE`, else `$XDG_CACHE_HOME/svwin/dns-cache.bin`,
    /// else `$HOME/.cache/svwin/dns-cache.bin`). Ignored when
    /// [`DnsConfig::persist_cache`] is `false`.
    pub persist_cache_path: Option<PathBuf>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            upstreams: Vec::new(),
            ipv6: true,
            cache_capacity: 1024,
            fake_ip: false,
            fake_ip_config: FakeIpConfig::default(),
            ttl_min: Duration::from_secs(1),
            ttl_max: Duration::from_secs(86_400),
            hosts: HashMap::new(),
            query_strategy: QueryStrategy::UseIp,
            system_routes: None,
            parallel_query: false,
            serve_stale: false,
            serve_expired_ttl: Duration::ZERO,
            persist_cache: true,
            persist_cache_path: None,
        }
    }
}

/// Default fake-IP range for A answers: 198.18.0.0/15 (RFC 2544, design §5.6).
const DEFAULT_FAKE_IPV4_START: u32 = 0xC612_0000;
const DEFAULT_FAKE_IPV4_END: u32 = 0xC613_FFFF;
/// Default fake-IP range for AAAA answers (design §5.6).
const DEFAULT_FAKE_IPV6_START: u128 = 0xfd00_0001_0000_0000_0000_0000_0000_0000;
const DEFAULT_FAKE_IPV6_END: u128 = DEFAULT_FAKE_IPV6_START | (u64::MAX as u128);
/// Default number of live fake-IP mappings.
const DEFAULT_FAKE_IP_CAPACITY: usize = 4096;
/// Default lifetime of one fake-IP mapping (design §5.3).
const DEFAULT_FAKE_IP_TTL: Duration = Duration::from_secs(60);

/// Limits of the fake-IP pool.
///
/// A fake address is not a destination: it only carries the name from the DNS
/// answer to the relay, which reverse-resolves it before routing and connects
/// by domain. Mappings are LRU-evicted beyond [`FakeIpConfig::capacity`] and
/// expire after [`FakeIpConfig::ttl`] without use.
#[derive(Debug, Clone)]
pub struct FakeIpConfig {
    /// Ranges handed out, at most one per address family. Empty means
    /// `198.18.0.0/15` for A and `fd00:1::/64` for AAAA.
    pub pools: Vec<IpNetwork>,
    /// Maximum number of live name to address mappings across both families.
    pub capacity: usize,
    /// Lifetime of a mapping; refreshed every time it is used.
    pub ttl: Duration,
}

impl Default for FakeIpConfig {
    fn default() -> Self {
        Self {
            pools: Vec::new(),
            capacity: DEFAULT_FAKE_IP_CAPACITY,
            ttl: DEFAULT_FAKE_IP_TTL,
        }
    }
}

/// Address family of one fake-IP mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

/// Inclusive address range of one family, in its own numeric space.
#[derive(Debug, Clone, Copy)]
struct AddressRange {
    start: u128,
    end: u128,
}

impl AddressRange {
    fn contains(&self, value: u128) -> bool {
        self.start <= value && value <= self.end
    }
}

/// One live mapping.
struct FakeEntry {
    domain: Arc<str>,
    expires: Instant,
    /// LRU stamp; larger is more recently used.
    last_used: u64,
}

/// Mutable state behind the pool lock.
struct FakeIpState {
    entries: HashMap<IpAddr, FakeEntry>,
    v4_names: HashMap<Box<str>, Ipv4Addr>,
    v6_names: HashMap<Box<str>, Ipv6Addr>,
    next_v4: u32,
    next_v6: u128,
    clock: u64,
}

/// LRU mapping between fake addresses and the domain names they stand for.
///
/// Both directions are kept consistent: a mapping is removed from the address
/// table and the name table together, whether it expired, was evicted or was
/// replaced. The pool never panics: a full address space or a poisoned lock
/// degrades to "no mapping" and the resolver falls back to a normal answer.
pub struct FakeIpPool {
    v4: AddressRange,
    v6: AddressRange,
    capacity: usize,
    ttl: Duration,
    state: Mutex<FakeIpState>,
}

impl FakeIpPool {
    /// Builds a pool from `config`; empty pools fall back to the defaults.
    pub fn new(config: FakeIpConfig) -> Self {
        let mut v4 = AddressRange {
            start: u128::from(DEFAULT_FAKE_IPV4_START),
            end: u128::from(DEFAULT_FAKE_IPV4_END),
        };
        let mut v6 = AddressRange {
            start: DEFAULT_FAKE_IPV6_START,
            end: DEFAULT_FAKE_IPV6_END,
        };
        for pool in &config.pools {
            match pool {
                IpNetwork::V4(net) => {
                    v4 = AddressRange {
                        start: u128::from(u32::from(net.network_address())),
                        end: u128::from(u32::from(net.broadcast_address())),
                    };
                }
                IpNetwork::V6(net) => {
                    v6 = AddressRange {
                        start: u128::from(net.network_address()),
                        end: u128::from(net.last_address()),
                    };
                }
            }
        }
        let state = FakeIpState {
            entries: HashMap::new(),
            v4_names: HashMap::new(),
            v6_names: HashMap::new(),
            next_v4: u32::try_from(v4.start).unwrap_or(DEFAULT_FAKE_IPV4_START),
            next_v6: v6.start,
            clock: 0,
        };
        Self {
            v4,
            v6,
            capacity: config.capacity.max(1),
            ttl: config.ttl,
            state: Mutex::new(state),
        }
    }

    /// Lifetime of one mapping, also used as the TTL of synthesized answers.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Whether `ip` belongs to one of the configured pools.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => self.v4.contains(u128::from(u32::from(ip))),
            IpAddr::V6(ip) => self.v6.contains(u128::from(ip)),
        }
    }

    /// Returns the fake address for `domain` and record type, allocating or
    /// refreshing the mapping.
    ///
    /// `None` for record types other than A/AAAA or when the family pool is
    /// exhausted.
    pub fn allocate(&self, domain: &str, record_type: RecordType) -> Option<IpAddr> {
        let family = match record_type {
            RecordType::A => Family::V4,
            RecordType::AAAA => Family::V6,
            _ => return None,
        };
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let range = match family {
            Family::V4 => self.v4,
            Family::V6 => self.v6,
        };
        state.allocate(range, family, domain, self.capacity, self.ttl, now)
    }

    /// Domain mapped to `ip`, if the mapping is still alive.
    ///
    /// Using a mapping refreshes its TTL and LRU position.
    pub fn domain(&self, ip: IpAddr) -> Option<Arc<str>> {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = state.entries.get(&ip)?;
        if entry.expires <= now {
            state.remove(ip);
            return None;
        }
        let domain = Arc::clone(&entry.domain);
        state.touch(ip, self.ttl, now);
        Some(domain)
    }
}

impl FakeIpState {
    fn allocate(
        &mut self,
        range: AddressRange,
        family: Family,
        domain: &str,
        capacity: usize,
        ttl: Duration,
        now: Instant,
    ) -> Option<IpAddr> {
        if let Some(ip) = self.name_lookup(family, domain) {
            let alive = self
                .entries
                .get(&ip)
                .is_some_and(|entry| entry.expires > now);
            if alive {
                self.touch(ip, ttl, now);
                return Some(ip);
            }
            self.remove(ip);
        }
        if self.entries.len() >= capacity {
            self.evict(now);
        }
        let ip = self.next_free(range, family, capacity)?;
        self.clock = self.clock.wrapping_add(1);
        let domain: Arc<str> = Arc::from(domain);
        self.entries.insert(
            ip,
            FakeEntry {
                domain: Arc::clone(&domain),
                expires: now.checked_add(ttl).unwrap_or(now),
                last_used: self.clock,
            },
        );
        self.name_insert(family, domain, ip);
        Some(ip)
    }

    fn name_lookup(&self, family: Family, domain: &str) -> Option<IpAddr> {
        match family {
            Family::V4 => self.v4_names.get(domain).copied().map(IpAddr::V4),
            Family::V6 => self.v6_names.get(domain).copied().map(IpAddr::V6),
        }
    }

    fn name_insert(&mut self, family: Family, domain: Arc<str>, ip: IpAddr) {
        match (family, ip) {
            (Family::V4, IpAddr::V4(ip)) => {
                self.v4_names.insert(domain.as_ref().into(), ip);
            }
            (Family::V6, IpAddr::V6(ip)) => {
                self.v6_names.insert(domain.as_ref().into(), ip);
            }
            _ => {}
        }
    }

    fn touch(&mut self, ip: IpAddr, ttl: Duration, now: Instant) {
        self.clock = self.clock.wrapping_add(1);
        let clock = self.clock;
        if let Some(entry) = self.entries.get_mut(&ip) {
            entry.last_used = clock;
            entry.expires = now.checked_add(ttl).unwrap_or(now);
        }
    }

    fn remove(&mut self, ip: IpAddr) {
        if let Some(entry) = self.entries.remove(&ip) {
            match ip {
                IpAddr::V4(_) => {
                    self.v4_names.remove(entry.domain.as_ref());
                }
                IpAddr::V6(_) => {
                    self.v6_names.remove(entry.domain.as_ref());
                }
            }
        }
    }

    /// Frees one slot: an expired entry first, then the least recently used.
    fn evict(&mut self, now: Instant) {
        let expired = self
            .entries
            .iter()
            .find(|(_, entry)| entry.expires <= now)
            .map(|(ip, _)| *ip);
        let victim = expired.or_else(|| {
            self.entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(ip, _)| *ip)
        });
        if let Some(victim) = victim {
            self.remove(victim);
        }
    }

    /// Next address of `range` not currently mapped.
    ///
    /// At most `capacity + 1` candidates are inspected: with `capacity` live
    /// mappings a free address is guaranteed within that window.
    fn next_free(
        &mut self,
        range: AddressRange,
        family: Family,
        capacity: usize,
    ) -> Option<IpAddr> {
        let size = range.end.saturating_sub(range.start).saturating_add(1);
        let limit = size.min(capacity as u128 + 1);
        for _ in 0..limit {
            let (candidate, ip) = match family {
                Family::V4 => {
                    let candidate = u128::from(self.next_v4);
                    (
                        candidate,
                        IpAddr::V4(Ipv4Addr::from(u32::try_from(candidate).ok()?)),
                    )
                }
                Family::V6 => {
                    let candidate = self.next_v6;
                    (candidate, IpAddr::V6(Ipv6Addr::from(candidate)))
                }
            };
            let next = if candidate >= range.end {
                range.start
            } else {
                candidate + 1
            };
            match family {
                Family::V4 => self.next_v4 = u32::try_from(next).ok()?,
                Family::V6 => self.next_v6 = next,
            }
            if !self.entries.contains_key(&ip) {
                return Some(ip);
            }
        }
        None
    }
}

/// Errors of DNS resolution.
#[derive(Debug, Error)]
pub enum DnsError {
    /// The packet is not a valid DNS query or is not supported.
    #[error("malformed DNS packet: {0}")]
    Malformed(String),
    /// No upstream is configured.
    #[error("no upstream configured")]
    NoUpstream,
    /// The upstream did not answer in time.
    #[error("upstream timed out")]
    Timeout,
    /// The upstream socket failed.
    #[error("upstream I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The upstream socket could not be excluded from the tunnel.
    #[error("upstream socket protection: {0}")]
    Protect(#[from] ProtectError),
    /// The DoH URL does not use HTTPS.
    #[error("DoH URL must use HTTPS: {0}")]
    DohUrl(String),
    /// The shared DoH HTTP client could not be created.
    #[error("DoH client unavailable: {0}")]
    DohClient(String),
    /// The DoH request failed below HTTP (connect, TLS, reset).
    #[error("DoH transport: {0}")]
    DohTransport(String),
    /// The DoH server answered with a non-success HTTP status.
    #[error("DoH HTTP status {0}")]
    DohStatus(u16),
    /// The DoH server answered with an unexpected content type.
    #[error("DoH content type {0:?}, expected application/dns-message")]
    DohContentType(String),
    /// The DoH response body exceeds the DNS reply cap.
    #[error("DoH response too large: {0} bytes")]
    DohTooLarge(u64),
    /// The DoH response is not a valid DNS reply to our query.
    #[error("DoH malformed response: {0}")]
    DohMalformed(String),
}

/// Cancellation token for one name resolution.
///
/// Cloned tokens share one flag: cancelling any clone wakes every waiter and
/// makes later resolutions return immediately. Dropping the token does not
/// cancel anything; cancellation is always explicit.
#[derive(Clone, Default)]
pub struct CancelToken {
    inner: Arc<CancelState>,
}

#[derive(Default)]
struct CancelState {
    cancelled: AtomicBool,
    notify: Notify,
}

impl CancelToken {
    /// Creates a token that is not cancelled.
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels the resolution and wakes every waiter; idempotent.
    pub fn cancel(&self) {
        if !self.inner.cancelled.swap(true, Ordering::SeqCst) {
            self.inner.notify.notify_waiters();
        }
    }

    /// Whether the token has been cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// Completes when the token is cancelled (immediately when it already is).
    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let notified = self.inner.notify.notified();
        tokio::pin!(notified);
        // Register before the second check: a cancel between the first check
        // and `notified()` would otherwise be a lost wakeup.
        notified.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

/// Name-to-address resolution interface: cache-backed, cancellable.
///
/// [`DnsResolver`] implements it on top of the intercepted-query pipeline, so
/// callers that only need addresses for a routing decision do not have to
/// build and parse raw DNS messages themselves. Implementations are shared
/// (`&self`) and must be safe to call concurrently.
pub trait Resolver: Send + Sync {
    /// Resolves `name` to its addresses, IPv4 first; empty when nothing
    /// answers. Repeated names are served from the implementation's cache.
    fn resolve(&self, name: &str) -> impl Future<Output = Vec<IpAddr>> + Send;

    /// Like [`Resolver::resolve`], but returns immediately with an empty
    /// answer once `cancel` fires.
    fn resolve_cancellable(
        &self,
        name: &str,
        cancel: &CancelToken,
    ) -> impl Future<Output = Vec<IpAddr>> + Send {
        async move {
            if cancel.is_cancelled() {
                return Vec::new();
            }
            tokio::select! {
                addresses = self.resolve(name) => addresses,
                _ = cancel.cancelled() => Vec::new(),
            }
        }
    }
}

impl Resolver for DnsResolver {
    fn resolve(&self, name: &str) -> impl Future<Output = Vec<IpAddr>> + Send {
        self.lookup_routing(name)
    }
}

/// DNS resolver with a TTL-aware response cache.
#[derive(Clone)]
pub struct DnsResolver {
    inner: Arc<DnsResolverInner>,
}

impl std::ops::Deref for DnsResolver {
    type Target = DnsResolverInner;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsResolver")
            .field("upstreams", &self.inner.upstreams.len())
            .finish_non_exhaustive()
    }
}

/// Shared state behind [`DnsResolver`].
///
/// Public only because [`DnsResolver`] dereferences to it; its fields are
/// private and it is not meant to be named by users.
pub struct DnsResolverInner {
    upstreams: Vec<Upstream>,
    hosts: HashMap<String, Vec<IpAddr>>,
    cache: ShardedCache,
    /// Queries currently being resolved upstream, keyed by question.
    inflight: Mutex<InFlightTable>,
    /// Bounds the number of sockets and upstream datagrams in flight.
    upstream_limit: Arc<Semaphore>,
    /// Idle connected UDP sockets, reused across queries.
    udp_pool: UdpPool,
    /// Idle receive buffers for plain-UDP queries (see [`UdpBufferPool`]).
    udp_buffers: UdpBufferPool,
    /// Shared HTTP client for DoH upstreams (keep-alive across queries).
    ///
    /// `None` when no DoH upstream is configured; the inner `Err` holds the
    /// client construction error so the resolver can report it per query
    /// instead of panicking at startup.
    doh_client: Option<Result<DohClient, String>>,
    /// Fake-IP mappings; `None` unless [`DnsConfig::fake_ip`] is set.
    fake_ip: Option<FakeIpPool>,
    /// Whether AAAA answers are handed to the tunnel client.
    ipv6: bool,
    ttl_min: Duration,
    ttl_max: Duration,
    query_strategy: QueryStrategy,
    /// Routes `UseSys` consults; probed once unless the config overrides it.
    route_support: RouteSupport,
    /// Race all eligible upstreams instead of trying them in order.
    parallel_query: bool,
    /// How long expired cache entries may still be served.
    stale: StalePolicy,
    upstream_timeout: Duration,
    /// Excludes upstream sockets from the VPN tunnel.
    protector: SharedProtector,
    /// Persistent-cache file (T253); `None` keeps the cache in memory only.
    persist_path: Option<PathBuf>,
    /// Set when a cache insert happened after the last flush.
    persist_dirty: AtomicBool,
    /// Serializes flushes against each other and against the file removal
    /// in [`DnsResolver::on_network_change`].
    persist_lock: Mutex<()>,
    /// Bumped by [`DnsResolver::on_network_change`]. Answers resolved under
    /// an older generation are not inserted into the fresh cache: they may be
    /// network-specific (see the cache clear there), and an in-flight query
    /// finishing after the clear used to repopulate it with the old network's
    /// answer.
    network_generation: AtomicU64,
}

/// Idle connected UDP sockets per upstream address.
///
/// Every upstream miss used to pay `bind` + `protect` + `connect` for a
/// socket that lived for exactly one datagram. A pooled socket is connected
/// to one upstream, so it can only receive that server's replies, and the
/// per-query id/question check drops anything late.
#[derive(Default)]
struct UdpPool {
    idle: Mutex<HashMap<SocketAddr, Vec<UdpSocket>>>,
}

/// Idle sockets kept per upstream address.
const UDP_POOL_PER_UPSTREAM: usize = 8;

/// Idle 64 KiB receive buffers kept for reuse.
const UDP_BUFFER_POOL_MAX: usize = 8;

/// Pool of receive buffers for plain-UDP upstream queries.
///
/// Every miss used to allocate (and free) a `MAX_UPSTREAM_REPLY` buffer just to
/// receive a few hundred bytes. A used buffer keeps its capacity and goes back
/// here instead, so the steady state allocates nothing on the receive path.
#[derive(Default)]
struct UdpBufferPool {
    idle: Mutex<Vec<BytesMut>>,
}

impl UdpBufferPool {
    fn take(&self) -> BytesMut {
        self.idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop()
            .unwrap_or_else(|| BytesMut::with_capacity(MAX_UPSTREAM_REPLY))
    }

    fn put(&self, buffer: BytesMut) {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        if idle.len() < UDP_BUFFER_POOL_MAX {
            idle.push(buffer);
        }
    }
}

impl UdpPool {
    /// An idle socket for `upstream`, or a fresh protected, connected one.
    async fn acquire(
        &self,
        upstream: SocketAddr,
        protector: &SharedProtector,
    ) -> Result<UdpSocket, DnsError> {
        if let Some(socket) = self
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&upstream)
            .and_then(Vec::pop)
        {
            return Ok(socket);
        }
        let bind = if upstream.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let socket = UdpSocket::bind(bind).await?;
        // The socket must leave the tunnel before it can send anything,
        // otherwise the query is routed back into our own TUN.
        protector.protect(socket.as_raw_fd())?;
        socket.connect(upstream).await?;
        Ok(socket)
    }

    /// Drops every idle socket: bound to the old physical path after a
    /// network change (T225).
    fn clear(&self) {
        self.idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Returns a used socket to the pool, bounded per upstream.
    fn release(&self, upstream: SocketAddr, socket: UdpSocket) {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let pool = idle.entry(upstream).or_default();
        if pool.len() < UDP_POOL_PER_UPSTREAM {
            pool.push(socket);
        }
    }
}

impl DnsResolver {
    /// Creates a resolver from `config`.
    ///
    /// `protector` is applied to every upstream socket right after creation,
    /// before the first datagram is sent or the TCP connection is opened.
    /// DoH host names are bootstrapped on first use over a protected plain
    /// DNS socket, never through this resolver (design §5.4).
    pub fn new(config: DnsConfig, protector: SharedProtector) -> Self {
        let hosts = config
            .hosts
            .into_iter()
            .map(|(name, addresses)| (normalize_name(&name), addresses))
            .collect();
        let fake_ip = config
            .fake_ip
            .then(|| FakeIpPool::new(config.fake_ip_config));
        let route_support = if config.query_strategy == QueryStrategy::UseSys {
            config.system_routes.unwrap_or_else(probe_system_routes)
        } else {
            // Only `UseSys` consults the OS routes; probing on every resolver
            // would open sockets for a decision nobody reads.
            config.system_routes.unwrap_or_default()
        };
        let doh_client = config
            .upstreams
            .iter()
            .any(|upstream| matches!(upstream.target, UpstreamTarget::Doh(_)))
            .then(|| {
                DohClient::new_with_strategy(
                    &config.upstreams,
                    Arc::clone(&protector),
                    config.query_strategy,
                    route_support,
                )
            });
        let stale = if !config.serve_stale {
            StalePolicy::Disabled
        } else if config.serve_expired_ttl.is_zero() {
            StalePolicy::Unlimited
        } else {
            StalePolicy::Window(config.serve_expired_ttl)
        };
        let persist_path = config
            .persist_cache
            .then(|| {
                config
                    .persist_cache_path
                    .clone()
                    .or_else(default_persist_path)
            })
            .flatten();
        let inner = Arc::new(DnsResolverInner {
            upstreams: config.upstreams,
            hosts,
            cache: ShardedCache::new(config.cache_capacity),
            inflight: Mutex::new(InFlightTable::default()),
            upstream_limit: Arc::new(Semaphore::new(MAX_CONCURRENT_UPSTREAMS)),
            udp_pool: UdpPool::default(),
            udp_buffers: UdpBufferPool::default(),
            doh_client,
            fake_ip,
            ipv6: config.ipv6,
            ttl_min: config.ttl_min,
            ttl_max: config.ttl_max,
            query_strategy: config.query_strategy,
            route_support,
            parallel_query: config.parallel_query,
            stale,
            upstream_timeout: UPSTREAM_TIMEOUT,
            protector,
            persist_path,
            persist_dirty: AtomicBool::new(false),
            persist_lock: Mutex::new(()),
            network_generation: AtomicU64::new(0),
        });
        if let Some(path) = &inner.persist_path {
            // Best-effort warm start: a missing, corrupt or expired-only
            // file simply leaves the cache cold (T253).
            load_persisted_cache(&inner.cache, path);
            spawn_persist_flush_task(&inner);
        }
        Self { inner }
    }

    /// Writes the current persistent cache to
    /// [`DnsConfig::persist_cache_path`] (or [`default_persist_path`]),
    /// atomically and with mode `0600`; an empty cache removes the file.
    /// No-op when persistence is disabled or no path is discoverable.
    ///
    /// A background task also flushes every 15 s when the
    /// cache changed, so an abrupt exit loses at most one interval of
    /// answers; callers with a graceful shutdown point should call this
    /// (via `spawn_blocking` in async code) to lose none. Names are never
    /// logged; failures are returned, never panicked on.
    pub fn flush_persistent_cache(&self) -> std::io::Result<()> {
        self.inner.flush_persistent_cache()
    }

    /// Network change (T225 rebind): the physical path changed under the
    /// live tunnel, so pooled upstream state is dropped — idle DoH
    /// keep-alive connections and their bootstrapped addresses, plus idle
    /// plain-UDP sockets — and the next query redials on the new path.
    /// The DNS answer cache is also cleared, in memory and on disk
    /// (T253): answers can be network-specific (split-horizon DNS, CDN
    /// locality), so the new network re-resolves from scratch. Callers
    /// wire this into their rebind fast path (`svwin-jni` `rebind`,
    /// desktop supervisor route watcher).
    pub fn on_network_change(&self) {
        // Invalidate first: an in-flight answer that lands during the clear
        // must not be cached (double-checked in `cache_store`).
        self.network_generation.fetch_add(1, Ordering::AcqRel);
        if let Some(Ok(client)) = &self.doh_client {
            client.on_network_change();
        }
        self.udp_pool.clear();
        self.cache.clear();
        if let Some(path) = &self.persist_path {
            self.persist_dirty.store(true, Ordering::Relaxed);
            let _guard = self
                .persist_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let _ = std::fs::remove_file(path);
        }
    }

    /// Resolves one raw DNS query and returns the raw reply.
    ///
    /// Unparseable packets are rejected with [`DnsError::Malformed`]. A
    /// parseable query always gets a reply: when no upstream answers, the
    /// reply is SERVFAIL.
    pub async fn resolve(&self, query: &[u8]) -> Result<Vec<u8>, DnsError> {
        self.resolve_message(query, true, ReplyTransport::Udp).await
    }

    /// Resolves one raw DNS query for a stream transport (DNS over TCP,
    /// RFC 7766) and returns the unframed reply.
    ///
    /// Same as [`DnsResolver::resolve`] except that the reply is not capped to
    /// the UDP payload size: a TCP client carries the full message behind its
    /// 2-byte length prefix, which is exactly why applications fall back to
    /// TCP for answers that do not fit a datagram.
    pub async fn resolve_tcp(&self, query: &[u8]) -> Result<Vec<u8>, DnsError> {
        self.resolve_message(query, true, ReplyTransport::Tcp).await
    }

    /// Resolves one query; `allow_fake_ip` is false for internal lookups that
    /// must reach the real address space (Xray `FakeEnable: false`).
    async fn resolve_message(
        &self,
        query: &[u8],
        allow_fake_ip: bool,
        transport: ReplyTransport,
    ) -> Result<Vec<u8>, DnsError> {
        let request =
            Message::from_vec(query).map_err(|err| DnsError::Malformed(err.to_string()))?;
        if request.metadata.message_type != MessageType::Query {
            return Err(DnsError::Malformed("not a query".into()));
        }
        if request.queries.len() != 1 {
            return Err(DnsError::Malformed(
                "query must have exactly one question".into(),
            ));
        }
        self.resolve_parsed(query, &request, allow_fake_ip, transport)
            .await
    }

    /// The pipeline behind [`DnsResolverInner::resolve_message`] for a request
    /// that is already parsed and known to be a well-formed single-question
    /// query.
    ///
    /// Internal callers that build the query themselves ([`Self::resolve_type`])
    /// enter here directly: they already own the `Message`, and re-parsing the
    /// bytes they just encoded was pure overhead on every routing lookup.
    async fn resolve_parsed(
        &self,
        query: &[u8],
        request: &Message,
        allow_fake_ip: bool,
        transport: ReplyTransport,
    ) -> Result<Vec<u8>, DnsError> {
        let Some(question) = request.queries.first() else {
            return Err(DnsError::Malformed("query has no question".into()));
        };
        // The name is user data and is never logged (design security.md
        // SEC-PRIV-10); the record type and the answer source are enough to
        // tell where a resolution went.
        log::debug!(
            "dns: query type={:?} class={:?}",
            question.query_type(),
            question.query_class()
        );
        if request.metadata.op_code != OpCode::Query {
            let mut response = response_for(request);
            response.metadata.response_code = ResponseCode::NotImp;
            return self.finalize(request, &response, transport);
        }

        // IPv4-only tunnel: an AAAA query is answered locally with an empty
        // NOERROR instead of reaching an upstream that would hand the app an
        // IPv6 address the tunnel cannot carry.
        if !self.ipv6
            && question.query_class() == DNSClass::IN
            && question.query_type() == RecordType::AAAA
        {
            log::debug!("dns: AAAA suppressed, the tunnel is IPv4-only");
            return self.finalize(request, &response_for(request), transport);
        }

        // A disabled family is answered empty, like Xray's ErrEmptyResponse:
        // hosts and fake-IP never override the strategy. `UseSys` follows the
        // OS routes probed at construction.
        if question.query_class() == DNSClass::IN {
            let (ipv4, ipv6) = self.query_strategy.families(self.route_support);
            let disabled = match question.query_type() {
                RecordType::A => !ipv4,
                RecordType::AAAA => !ipv6,
                _ => false,
            };
            if disabled {
                return finalize(request, &response_for(request), transport);
            }
        }

        if question.query_class() == DNSClass::IN
            && matches!(question.query_type(), RecordType::A | RecordType::AAAA)
            && let Some(addresses) = self.hosts_lookup(question.name())
        {
            log::debug!("dns: answered from hosts");
            let response = hosts_response(request, addresses);
            return self.finalize(request, &response, transport);
        }

        // Fake-IP answers are synthesized before the cache and the upstream
        // chain: an address query must never leave the device in this mode.
        if allow_fake_ip
            && question.query_class() == DNSClass::IN
            && let Some(pool) = &self.fake_ip
            && let Some(response) = fake_ip_response(request, question, pool)
        {
            log::debug!("dns: answered with a fake IP");
            return self.finalize(request, &response, transport);
        }

        if let Some(hit) = self.cache_lookup(request) {
            // Fresh hit: patch the cached bytes instead of parsing and
            // re-encoding them (see `patch_cached_reply`).
            if !hit.stale
                && let Some(reply) = patch_cached_reply(
                    &hit.response,
                    request,
                    hit.elapsed,
                    transport.reply_limit(request),
                    !self.ipv6,
                )
            {
                log::debug!("dns: answered from cache");
                #[cfg(test)]
                FAST_CACHE_HITS.with(|hits| hits.set(hits.get() + 1));
                return Ok(reply);
            }
            if let Some((response, stale)) = self.cache_response(hit, request) {
                if stale {
                    log::debug!("dns: answered from stale cache");
                    self.refresh_stale(query, request, question);
                } else {
                    log::debug!("dns: answered from cache");
                }
                return self.finalize(request, &response, transport);
            }
        }

        match self.upstream_shared(query, request, question).await {
            Some(mut response) => {
                // An upstream may echo the question in a different letter
                // case (DNS names compare case-insensitively), but the reply
                // to the client must carry the client's own spelling:
                // 0x20-style stubs verify it. Followers already get this via
                // `with_request_flags`; this covers the leader.
                response.queries = request.queries.clone();
                log::debug!("dns: answered upstream");
                self.finalize(request, &response, transport)
            }
            None => {
                log::debug!("dns: no upstream answer, replying SERVFAIL");
                let mut response = response_for(request);
                response.metadata.response_code = ResponseCode::ServFail;
                self.finalize(request, &response, transport)
            }
        }
    }

    /// Encodes a reply, dropping IPv6 addresses first when the tunnel is
    /// IPv4-only.
    fn finalize(
        &self,
        request: &Message,
        response: &Message,
        transport: ReplyTransport,
    ) -> Result<Vec<u8>, DnsError> {
        if self.ipv6 {
            return finalize(request, response, transport);
        }
        let mut response = response.clone();
        strip_ipv6(&mut response);
        finalize(request, &response, transport)
    }

    /// Handles one UDP datagram received from the tunnel.
    ///
    /// Only port 53 is intercepted; any other datagram returns `None` so the
    /// caller can keep routing it normally. The reply metadata has `src` and
    /// `dst` swapped relative to `meta`.
    pub async fn handle_packet(&self, meta: UdpMeta, payload: &[u8]) -> Option<(UdpMeta, Vec<u8>)> {
        if meta.dst.port() != DNS_PORT {
            return None;
        }
        let reply = self.resolve(payload).await.ok()?;
        if reply.is_empty() {
            return None;
        }
        Some((
            UdpMeta {
                src: meta.dst,
                dst: meta.src,
            },
            reply,
        ))
    }

    /// Whether `ip` belongs to the fake-IP pools of this resolver.
    ///
    /// A fake address is only meaningful together with
    /// [`DnsResolver::domain_for_fake_ip`]; when the mapping is gone the flow
    /// must be rejected instead of dialing the synthetic address.
    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.fake_ip.as_ref().is_some_and(|pool| pool.contains(ip))
    }

    /// Domain that the fake address `ip` stands for, if the mapping is alive.
    ///
    /// This is the reverse half of fake-IP mode (design §5.2): the relay asks
    /// it before routing a flow, so the rule set sees the domain instead of the
    /// synthetic address. Using the mapping refreshes its TTL.
    pub fn domain_for_fake_ip(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.fake_ip.as_ref()?.domain(ip)
    }

    /// Resolves `domain` for a routing decision.
    ///
    /// Mirrors Xray's routing resolution (`FakeEnable: false`): static hosts
    /// first, then A and/or AAAA according to [`QueryStrategy`], with
    /// fake-IP synthesis bypassed so a synthetic address never feeds IP
    /// rules. IPv4 answers come before IPv6 ones, like Xray's `merge`.
    pub async fn lookup_routing(&self, domain: &str) -> Vec<IpAddr> {
        let Ok(mut name) = Name::from_ascii(domain) else {
            return Vec::new();
        };
        name.set_fqdn(true);
        let (ipv4, ipv6) = self.query_strategy.families(self.route_support);
        // A tunnel that cannot carry IPv6 must not feed IPv6 addresses to a
        // routing decision either. The query pipeline already answers AAAA
        // empty when `ipv6` is off; the hosts table is the one source that
        // bypassed that suppression.
        let ipv6 = ipv6 && self.ipv6;
        if let Some(addresses) = self.hosts_lookup(&name) {
            return addresses
                .iter()
                .copied()
                .filter(|address| match address {
                    IpAddr::V4(_) => ipv4,
                    IpAddr::V6(_) => ipv6,
                })
                .collect();
        }
        // A and AAAA are independent questions: ask them together (the
        // slowest family used to double the wait) and keep IPv4 first in the
        // merged answer.
        let (name_a, name_aaaa) = (name.clone(), name);
        let (mut addresses, v6) = tokio::join!(
            async {
                if ipv4 {
                    self.resolve_type(&name_a, RecordType::A).await
                } else {
                    Vec::new()
                }
            },
            async {
                if ipv6 {
                    self.resolve_type(&name_aaaa, RecordType::AAAA).await
                } else {
                    Vec::new()
                }
            },
        );
        addresses.extend(v6);
        addresses
    }

    /// Resolves one record type through the normal pipeline (fake-IP
    /// bypassed) and returns the address records of the reply.
    async fn resolve_type(&self, name: &Name, record_type: RecordType) -> Vec<IpAddr> {
        let mut request = Message::query();
        // Recursive query, like Xray's routing lookup: public resolvers
        // answer REFUSED to RD=0 (observed with 1.1.1.1), which silently
        // turned every second-pass resolution into "no address".
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(name.clone(), record_type));
        let Ok(query) = request.to_vec() else {
            return Vec::new();
        };
        // Enter the pipeline with the request already parsed: it was just
        // built here, so resolve_message would re-parse our own encoding.
        // The reply is consumed here, not sent to a UDP client, so it is not
        // capped to the client payload size: a large address answer must
        // keep every record (a truncated one would silently drop IP rules).
        let Ok(reply) = self
            .resolve_parsed(&query, &request, false, ReplyTransport::Tcp)
            .await
        else {
            return Vec::new();
        };
        let Ok(message) = Message::from_vec(&reply) else {
            return Vec::new();
        };
        let mut addresses = Vec::new();
        for record in &message.answers {
            match &record.data {
                RData::A(address) => addresses.push(IpAddr::V4(address.0)),
                RData::AAAA(address) => addresses.push(IpAddr::V6(address.0)),
                _ => {}
            }
        }
        addresses
    }

    fn hosts_lookup(&self, name: &Name) -> Option<&[IpAddr]> {
        // No static entries: skip building the lookup key at all.
        if self.hosts.is_empty() {
            return None;
        }
        let key = normalized_name_of(name);
        self.hosts.get(&key).map(Vec::as_slice)
    }

    /// Raw cache lookup: the stored reply bytes plus their age and staleness.
    fn cache_lookup(&self, request: &Message) -> Option<CacheHit> {
        let question = request.queries.first()?;
        let key = CacheKey::new(question);
        self.cache.get(&key, Instant::now(), self.stale)
    }

    /// Turns a cache hit into the reply message: current transaction id and
    /// request flags, the client's EDNS0 echoed, and record TTLs aged (or
    /// pinned to one second for a stale answer).
    fn cache_response(&self, hit: CacheHit, request: &Message) -> Option<(Message, bool)> {
        let mut response = Message::from_vec(&hit.response).ok()?;
        response.metadata.id = request.metadata.id;
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.checking_disabled = request.metadata.checking_disabled;
        response.metadata.recursion_available = true;
        // The cache key is case-insensitive, so the stored reply may carry the
        // spelling of the query that filled the cache. RFC 1035 §4.1.1 wants
        // the question copied from the current request; clients that encode
        // randomness into the name's case (0x20) reject anything else.
        response.queries = request.queries.clone();
        // OPT is not cached; echo the current client's EDNS0 instead.
        response.edns = request.edns.clone();
        if hit.stale {
            // Xray serves stale records with a one-second TTL so the client
            // comes back soon and sees the refreshed answer.
            for record in response
                .answers
                .iter_mut()
                .chain(response.authorities.iter_mut())
                .chain(response.additionals.iter_mut())
            {
                record.ttl = 1;
            }
        } else {
            for record in &mut response.answers {
                record.decrement_ttl(hit.elapsed);
            }
            for record in &mut response.authorities {
                record.decrement_ttl(hit.elapsed);
            }
            for record in &mut response.additionals {
                record.decrement_ttl(hit.elapsed);
            }
        }
        Some((response, hit.stale))
    }

    /// Refreshes a stale cache entry in the background.
    ///
    /// The resolver is cheap to clone (shared state behind one `Arc`), so the
    /// refresh runs as its own task; the single-flight table keeps a burst of
    /// stale hits from multiplying the upstream query. The caller already got
    /// the stale answer and does not wait for it.
    fn refresh_stale(&self, query: &[u8], request: &Message, question: &Query) {
        let key = CacheKey::new(question);
        // Check-and-insert under one lock: two stale hits must not both decide
        // that no refresh is running and spawn one each.
        let Some((generation, sender)) = self.claim_refresh(key.clone()) else {
            return;
        };
        let resolver = self.clone();
        let query = query.to_vec();
        let request = request.clone();
        let question = question.clone();
        let network_generation = self.network_generation();
        tokio::spawn(async move {
            let guard = LeaderGuard {
                table: &resolver.inflight,
                key,
                generation,
            };
            let result = resolver
                .query_upstream(&query, &request, &question)
                .await
                .ok();
            if let Some(response) = &result {
                resolver.cache_store(&request, response, network_generation);
            }
            drop(guard);
            let _ = sender.send(FlightState::Done(result));
        });
    }

    /// Claims the single-flight slot for a stale refresh.
    ///
    /// Returns the generation and result sender when this caller owns the
    /// refresh, or `None` when another refresh for the same question is
    /// already in flight.
    fn claim_refresh(&self, key: CacheKey) -> Option<(u64, watch::Sender<FlightState>)> {
        let mut inflight = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
        if inflight.entries.contains_key(&key) {
            return None;
        }
        let (sender, receiver) = watch::channel(FlightState::Pending);
        let generation = inflight.insert(key, receiver);
        Some((generation, sender))
    }

    /// Stores a successful upstream answer, unless the network changed since
    /// the attempt started under `generation`: a rebind clears the cache
    /// exactly because answers may be network-specific.
    ///
    /// The generation is checked again after the insert and the entry is
    /// removed on a mismatch: a change racing between the first check and the
    /// insert would otherwise leave one old-network answer in the cleared
    /// cache. Removing may also drop a newer entry for the same key; that
    /// only costs one re-resolution.
    fn cache_store(&self, request: &Message, response: &Message, generation: u64) {
        if self.network_generation() != generation {
            return;
        }
        let Some(question) = request.queries.first() else {
            return;
        };
        // Only address lookups are cached; everything else is proxied as is.
        if !matches!(question.query_type(), RecordType::A | RecordType::AAAA) {
            return;
        }
        if response.metadata.truncation {
            return;
        }
        let ttl = match response.metadata.response_code {
            ResponseCode::NoError | ResponseCode::NXDomain => self.answer_ttl(response),
            // Errors and unsupported codes are not cached.
            _ => return,
        };
        if ttl.is_zero() {
            return;
        }
        let mut stored = response.clone();
        stored.edns = None;
        let Ok(bytes) = stored.to_vec() else {
            return;
        };
        let key = CacheKey::new(question);
        self.cache.insert(key.clone(), bytes, ttl, Instant::now());
        if self.network_generation() != generation {
            self.cache.remove(&key);
            return;
        }
        if self.persist_path.is_some() {
            self.persist_dirty.store(true, Ordering::Relaxed);
        }
    }

    fn network_generation(&self) -> u64 {
        self.network_generation.load(Ordering::Acquire)
    }

    /// Cache TTL of one response, Xray-style: the smallest answer TTL (a
    /// zero TTL counts as one second), or the 300 s default when no answer
    /// carries one. Negative answers use the same rule (Xray ignores the SOA).
    fn answer_ttl(&self, response: &Message) -> Duration {
        let seconds = response
            .answers
            .iter()
            .map(|record| record.ttl.max(1))
            .min()
            .unwrap_or(DEFAULT_TTL);
        let negative =
            response.metadata.response_code != ResponseCode::NoError || response.answers.is_empty();
        self.clamp_ttl(Duration::from_secs(u64::from(seconds)), negative)
    }

    fn clamp_ttl(&self, ttl: Duration, negative: bool) -> Duration {
        let max = if negative {
            self.ttl_max.min(NEGATIVE_TTL_MAX)
        } else {
            self.ttl_max
        };
        ttl.max(self.ttl_min).min(max)
    }

    /// Resolves `question` upstream, sharing one attempt between all
    /// concurrent callers that ask the same question.
    ///
    /// The first caller becomes the leader and performs the query; the others
    /// wait on its result. This keeps a flood of identical queries from
    /// multiplying sockets and upstream traffic. `None` means every upstream
    /// failed.
    async fn upstream_shared(
        &self,
        query: &[u8],
        request: &Message,
        question: &Query,
    ) -> Option<Message> {
        let key = CacheKey::new(question);
        loop {
            let flight = {
                let mut inflight = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
                match inflight.entries.get(&key) {
                    Some(entry) => Flight::Follower {
                        generation: entry.generation,
                        receiver: entry.state.clone(),
                    },
                    None => {
                        let (sender, receiver) = watch::channel(FlightState::Pending);
                        let generation = inflight.insert(key.clone(), receiver);
                        Flight::Leader { generation, sender }
                    }
                }
            };
            match flight {
                Flight::Follower {
                    generation,
                    mut receiver,
                } => loop {
                    let state = receiver.borrow_and_update().clone();
                    match state {
                        FlightState::Done(result) => {
                            return result.map(|response| with_request_flags(response, request));
                        }
                        FlightState::Pending => {}
                    }
                    if receiver.changed().await.is_err() {
                        // The leader was cancelled or panicked without
                        // publishing a result. Remove its dead entry (only if
                        // it is still the same generation) and retry; the
                        // yield keeps a crowd of followers from spinning.
                        {
                            let mut inflight =
                                self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
                            let dead = inflight
                                .entries
                                .get(&key)
                                .is_some_and(|entry| entry.generation == generation);
                            if dead {
                                inflight.entries.remove(&key);
                            }
                        }
                        tokio::task::yield_now().await;
                        break;
                    }
                },
                Flight::Leader { generation, sender } => {
                    // Removes this flight on drop, including on cancellation
                    // or panic, so followers never wait on a dead leader.
                    let guard = LeaderGuard {
                        table: &self.inflight,
                        key: key.clone(),
                        generation,
                    };
                    let network_generation = self.network_generation();
                    let result = self.query_upstream(query, request, question).await.ok();
                    if let Some(response) = &result {
                        self.cache_store(request, response, network_generation);
                    }
                    drop(guard);
                    let _ = sender.send(FlightState::Done(result.clone()));
                    return result;
                }
            }
        }
    }

    /// Upstreams for `domain` in Xray order: servers whose `domains` match
    /// the name first, then every other server that does not `skipFallback`.
    ///
    /// The iterator borrows the upstream list, so the common case (no domain
    /// selectors) costs no allocation per query.
    fn ordered_upstreams<'a>(&'a self, domain: &'a str) -> impl Iterator<Item = &'a Upstream> + 'a {
        let matched = self
            .upstreams
            .iter()
            .filter(move |upstream| upstream.matches_domain(domain));
        let fallback = self
            .upstreams
            .iter()
            .filter(move |upstream| !upstream.matches_domain(domain) && !upstream.skip_fallback);
        matched.chain(fallback)
    }

    /// Whether [`DnsResolverInner::ordered_upstreams`] yields anything.
    fn has_ordered_upstream(&self, domain: &str) -> bool {
        self.upstreams
            .iter()
            .any(|upstream| upstream.matches_domain(domain) || !upstream.skip_fallback)
    }

    /// Queries one upstream and applies its expected/unexpected address
    /// filter. A bounded number of sockets is in flight at once; the permit
    /// is held only for this attempt, so parallel attempts cannot deadlock.
    async fn query_one(
        &self,
        upstream: &Upstream,
        query: &[u8],
        request: &Message,
        question: &Query,
        timeout: Duration,
    ) -> Result<Message, DnsError> {
        // The permit wait is part of this attempt's deadline: a query queued
        // behind `MAX_CONCURRENT_UPSTREAMS` hung for as long as the queue kept
        // the semaphore, outliving the whole-chain budget on the serial path
        // (T332/D2). The socket work keeps its own inner timeout.
        let attempt = async {
            let _permit = self
                .upstream_limit
                .acquire()
                .await
                .map_err(|_| DnsError::Timeout)?;
            match &upstream.target {
                UpstreamTarget::Plain(address) => {
                    self.query_plain(*address, query, request, question, timeout)
                        .await
                }
                UpstreamTarget::Doh(url) => {
                    self.query_doh(url, query, request, question, timeout).await
                }
            }
        };
        let result = match tokio::time::timeout(timeout, attempt).await {
            Ok(result) => result,
            Err(_) => Err(DnsError::Timeout),
        };
        let mut response = result?;
        // A server that answers with a failure rcode resolved nothing: Xray's
        // serialQuery keeps trying the next server while no IP came back
        // (app/dns/dns.go), and getIPs turns every non-success rcode into an
        // error (app/dns/dnscommon.go). NXDOMAIN is the one exception kept
        // here: it is a real negative answer and is cached (T477). FORMERR,
        // NOTIMP and the other error codes mean the server could not answer
        // this query at all, so the chain must continue instead of handing
        // the error back as if it were an answer.
        if !matches!(
            response.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ) {
            return Err(DnsError::NoUpstream);
        }
        if accept_answer(upstream, question, &mut response) {
            Ok(response)
        } else {
            // Xray turns a filtered-empty answer into ErrEmptyResponse and
            // keeps falling back.
            Err(DnsError::NoUpstream)
        }
    }

    /// Sequential fallback chain, bounded as a whole.
    async fn query_serial<'a>(
        &'a self,
        query: &[u8],
        request: &Message,
        question: &Query,
        upstreams: impl IntoIterator<Item = &'a Upstream>,
    ) -> Result<Message, DnsError> {
        let mut last_error = DnsError::NoUpstream;
        let deadline = Instant::now() + MAX_TOTAL_UPSTREAM_TIMEOUT;
        for upstream in upstreams {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(DnsError::Timeout);
            }
            let timeout = self.upstream_timeout.min(remaining);
            match self
                .query_one(upstream, query, request, question, timeout)
                .await
            {
                Ok(response) => return Ok(response),
                Err(err) => last_error = err,
            }
        }
        Err(last_error)
    }

    /// Queries every eligible upstream at once and returns the first accepted
    /// answer (Xray `enableParallelQuery`).
    ///
    /// Servers sharing a policy id are one race group in Xray; without policy
    /// ids every server is in the same group, so first success wins.
    async fn query_parallel<'a>(
        &'a self,
        query: &[u8],
        request: &Message,
        question: &Query,
        upstreams: impl IntoIterator<Item = &'a Upstream>,
    ) -> Result<Message, DnsError> {
        let deadline = Instant::now() + MAX_TOTAL_UPSTREAM_TIMEOUT;
        let mut tasks = tokio::task::JoinSet::new();
        for upstream in upstreams {
            let resolver = self.clone();
            let upstream = upstream.clone();
            let query = query.to_vec();
            let request = request.clone();
            let question = question.clone();
            tasks.spawn(async move {
                // A task queued behind the semaphore must not get a fresh
                // timeout: the whole race shares one deadline.
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(DnsError::Timeout);
                }
                let timeout = resolver.upstream_timeout.min(remaining);
                match tokio::time::timeout(
                    remaining,
                    resolver.query_one(&upstream, &query, &request, &question, timeout),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err(DnsError::Timeout),
                }
            });
        }
        let mut last_error = DnsError::NoUpstream;
        let mut timed_out = false;
        loop {
            match tokio::time::timeout_at(deadline, tasks.join_next()).await {
                Ok(Some(Ok(Ok(response)))) => {
                    tasks.abort_all();
                    return Ok(response);
                }
                Ok(Some(Ok(Err(err)))) => last_error = err,
                Ok(Some(Err(_))) => {}
                Ok(None) => break,
                Err(_) => {
                    timed_out = true;
                    break;
                }
            }
        }
        tasks.abort_all();
        if timed_out {
            Err(DnsError::Timeout)
        } else {
            Err(last_error)
        }
    }

    async fn query_upstream(
        &self,
        query: &[u8],
        request: &Message,
        question: &Query,
    ) -> Result<Message, DnsError> {
        // The name is only needed when some server is domain-selective;
        // otherwise the empty string matches no selector and skips the
        // lowercase allocation on the hot path.
        let domain = if self
            .upstreams
            .iter()
            .any(|upstream| !upstream.domains.is_empty())
        {
            normalized_name_of(question.name())
        } else {
            String::new()
        };
        if self.has_ordered_upstream(&domain) {
            let upstreams = self.ordered_upstreams(&domain);
            if self.parallel_query {
                self.query_parallel(query, request, question, upstreams)
                    .await
            } else {
                self.query_serial(query, request, question, upstreams).await
            }
        } else if let Some(first) = self.upstreams.first() {
            // Xray falls back to the first server when every server is
            // skipped for this domain.
            if self.parallel_query {
                self.query_parallel(query, request, question, std::iter::once(first))
                    .await
            } else {
                self.query_serial(query, request, question, std::iter::once(first))
                    .await
            }
        } else {
            Err(DnsError::NoUpstream)
        }
    }

    async fn query_plain(
        &self,
        upstream: SocketAddr,
        query: &[u8],
        request: &Message,
        question: &Query,
        timeout: Duration,
    ) -> Result<Message, DnsError> {
        let deadline = Instant::now() + timeout;
        let socket = self.udp_pool.acquire(upstream, &self.protector).await?;
        // Exactly one datagram per upstream: no retries, so an off-path
        // attacker gains nothing from triggering our resolver.
        if let Err(err) = socket.send(query).await {
            // A query too large for one datagram still has a chance over TCP
            // (RFC 7766). The socket is not pooled after a send error.
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero()
                && let Ok(response) = self
                    .query_tcp(upstream, query, request, question, remaining)
                    .await
            {
                return Ok(response);
            }
            return Err(DnsError::Io(err));
        }

        // Receive into a pooled buffer: a reply is a few hundred bytes, and
        // allocating 64 KiB per query was the cost this pool removes.
        let mut buffer = self.udp_buffers.take();
        let result = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break Err(DnsError::Timeout);
            }
            buffer.clear();
            let len = match tokio::time::timeout(remaining, socket.recv_buf(&mut buffer)).await {
                Ok(Ok(len)) => len,
                Ok(Err(err)) => break Err(DnsError::Io(err)),
                Err(_) => break Err(DnsError::Timeout),
            };
            let Ok(response) = Message::from_vec(&buffer[..len]) else {
                continue;
            };
            if response.metadata.id != request.metadata.id
                || response.metadata.message_type != MessageType::Response
            {
                continue;
            }
            if !same_question(response.queries.first(), question) {
                continue;
            }
            break Ok(response);
        };
        self.udp_buffers.put(buffer);
        let response = match result {
            // Reuse on success only: after an error or timeout the socket may
            // still receive a late reply, and a fresh one is cheaper than
            // reasoning about that.
            Ok(response) => {
                self.udp_pool.release(upstream, socket);
                response
            }
            Err(err) => return Err(err),
        };
        // A truncated UDP answer is retried over TCP (RFC 7766 §5): the client
        // may have asked us over TCP exactly to avoid truncation, and a
        // truncated reply over TCP gives it nothing to retry. When TCP fails
        // the truncated answer is still better than nothing.
        if response.metadata.truncation {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero()
                && let Ok(full) = self
                    .query_tcp(upstream, query, request, question, remaining)
                    .await
            {
                return Ok(full);
            }
        }
        Ok(response)
    }

    /// One DNS exchange over TCP to `upstream` (RFC 7766): 2-byte length
    /// framing, a protected socket like the UDP path, and the same
    /// id/response/question validation of every received message.
    ///
    /// Only used when the UDP answer was truncated or the query did not fit
    /// one datagram; the caller keeps the truncated UDP answer as fallback.
    async fn query_tcp(
        &self,
        upstream: SocketAddr,
        query: &[u8],
        request: &Message,
        question: &Query,
        timeout: Duration,
    ) -> Result<Message, DnsError> {
        let query_len = u16::try_from(query.len())
            .map_err(|_| DnsError::Malformed("query exceeds DNS TCP framing".into()))?;
        let attempt = async {
            let socket = match upstream {
                SocketAddr::V4(_) => TcpSocket::new_v4()?,
                SocketAddr::V6(_) => TcpSocket::new_v6()?,
            };
            // Same rule as the UDP path: the socket must leave the tunnel
            // before it can send anything.
            self.protector.protect(socket.as_raw_fd())?;
            crate::sockopts::tune_tcp_socket(socket.as_raw_fd());
            let mut stream = socket.connect(upstream).await?;
            let _ = stream.set_nodelay(true);
            let mut framed = Vec::with_capacity(2 + query.len());
            framed.extend_from_slice(&query_len.to_be_bytes());
            framed.extend_from_slice(query);
            tokio::io::AsyncWriteExt::write_all(&mut stream, &framed).await?;
            loop {
                let mut length = [0u8; 2];
                tokio::io::AsyncReadExt::read_exact(&mut stream, &mut length).await?;
                let length = usize::from(u16::from_be_bytes(length));
                let mut buffer = vec![0u8; length];
                tokio::io::AsyncReadExt::read_exact(&mut stream, &mut buffer).await?;
                let Ok(response) = Message::from_vec(&buffer) else {
                    continue;
                };
                if response.metadata.id != request.metadata.id
                    || response.metadata.message_type != MessageType::Response
                    || !same_question(response.queries.first(), question)
                {
                    continue;
                }
                return Ok::<Message, DnsError>(response);
            }
        };
        match tokio::time::timeout(timeout, attempt).await {
            Ok(result) => result,
            Err(_) => Err(DnsError::Timeout),
        }
    }

    /// One RFC 8484 exchange: POST the raw DNS message, check the HTTP status,
    /// content type and size, and validate that the reply matches the query.
    async fn query_doh(
        &self,
        url: &Url,
        query: &[u8],
        request: &Message,
        question: &Query,
        timeout: Duration,
    ) -> Result<Message, DnsError> {
        if url.scheme() != "https" {
            return Err(DnsError::DohUrl(redacted_url(url)));
        }
        let client = self
            .doh_client
            .as_ref()
            .ok_or_else(|| DnsError::DohClient("client is not initialized".into()))?
            .as_ref()
            .map_err(|err| DnsError::DohClient(err.clone()))?;
        let response = client.post(url, query.to_vec(), timeout).await?;
        if !(200..300).contains(&response.status) {
            return Err(DnsError::DohStatus(response.status));
        }
        let content_type = response.content_type.unwrap_or_default();
        let media_type = content_type.split(';').next().unwrap_or_default().trim();
        if !media_type.eq_ignore_ascii_case(DOH_CONTENT_TYPE) {
            return Err(DnsError::DohContentType(content_type));
        }
        let message = Message::from_vec(&response.body)
            .map_err(|err| DnsError::DohMalformed(err.to_string()))?;
        if message.metadata.message_type != MessageType::Response
            || message.metadata.id != request.metadata.id
            || !same_question(message.queries.first(), question)
        {
            return Err(DnsError::DohMalformed(
                "response does not match the query".into(),
            ));
        }
        Ok(message)
    }
}

/// One cache key: the question identity, without the transaction id.
///
/// The name is kept as its normalized UTF-8 text (lowercase, no trailing
/// dot): one small allocation per lookup instead of the several a `Name`
/// clone makes, and its byte hash is cheaper than hashing labels.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    name: Box<str>,
    record_type: RecordType,
    class: DNSClass,
}

impl CacheKey {
    fn new(question: &Query) -> Self {
        Self {
            name: normalized_name_of(question.name()).into_boxed_str(),
            record_type: question.query_type(),
            class: question.query_class(),
        }
    }
}

/// State of one shared upstream attempt.
#[derive(Clone)]
enum FlightState {
    Pending,
    Done(Option<Message>),
}

/// Role of a caller in a shared upstream attempt.
enum Flight {
    Leader {
        generation: u64,
        sender: watch::Sender<FlightState>,
    },
    Follower {
        generation: u64,
        receiver: watch::Receiver<FlightState>,
    },
}

/// One entry of the in-flight table.
struct InFlightEntry {
    /// Unique per attempt; lets a guard remove only its own entry.
    generation: u64,
    state: watch::Receiver<FlightState>,
}

/// In-flight attempts, keyed by question.
#[derive(Default)]
struct InFlightTable {
    entries: HashMap<CacheKey, InFlightEntry>,
    next_generation: u64,
}

impl InFlightTable {
    fn insert(&mut self, key: CacheKey, state: watch::Receiver<FlightState>) -> u64 {
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;
        self.entries
            .insert(key, InFlightEntry { generation, state });
        generation
    }
}

/// Removes the leader's in-flight entry when the leader goes away, whether it
/// finished, was cancelled, or panicked.
///
/// Removal compares the generation first: by the time a stale leader is
/// dropped a newer attempt for the same question may already own the entry,
/// and that one must survive.
struct LeaderGuard<'a> {
    table: &'a Mutex<InFlightTable>,
    key: CacheKey,
    generation: u64,
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        let own = table
            .entries
            .get(&self.key)
            .is_some_and(|entry| entry.generation == self.generation);
        if own {
            table.entries.remove(&self.key);
        }
    }
}

struct CacheEntry {
    response: Vec<u8>,
    stored: Instant,
    ttl: Duration,
    last_used: u64,
}

/// How long an expired entry may still be served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StalePolicy {
    /// Expired entries are dropped on lookup (Xray `serveStale: false`).
    Disabled,
    /// Keep serving until the LRU evicts the entry (`serveExpiredTTL: 0`).
    Unlimited,
    /// Serve at most this long after expiry.
    Window(Duration),
}

/// One cache lookup.
struct CacheHit {
    /// Stored reply bytes.
    response: Vec<u8>,
    /// Whole seconds since the reply was stored.
    elapsed: u32,
    /// The entry is past its TTL and is served under the stale policy.
    stale: bool,
}

/// Tiny LRU cache of raw responses.
///
/// Eviction scans for the smallest `last_used`. With the default capacity of
/// 1024 entries the scan runs only when a full cache misses and costs far less
/// than the upstream round trip that triggered it; an intrusive list would add
/// unsafe pointer churn and a bigger lock hold for no measurable gain.
struct Cache {
    entries: HashMap<CacheKey, CacheEntry>,
    capacity: usize,
    clock: u64,
}

impl Cache {
    fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
            clock: 0,
        }
    }

    /// Returns the cached response, how many whole seconds ago it was stored
    /// (so the caller can age the record TTLs) and whether it is stale.
    fn get(&mut self, key: &CacheKey, now: Instant, stale: StalePolicy) -> Option<CacheHit> {
        // One map probe: the old shape did `get` and then `get_mut` (two full
        // hashes) on every hit. The clock advances even for a discarded entry;
        // only monotonicity matters.
        self.clock = self.clock.wrapping_add(1);
        let clock = self.clock;
        let (expired, elapsed, response) = {
            let entry = self.entries.get_mut(key)?;
            let age = now.saturating_duration_since(entry.stored);
            let expired = age >= entry.ttl;
            let serve_stale = match stale {
                StalePolicy::Disabled => false,
                StalePolicy::Unlimited => true,
                StalePolicy::Window(window) => age < entry.ttl.saturating_add(window),
            };
            if expired && !serve_stale {
                (true, 0, None)
            } else {
                entry.last_used = clock;
                let elapsed = age.as_secs().min(u64::from(u32::MAX)) as u32;
                (expired, elapsed, Some(entry.response.clone()))
            }
        };
        let response = match response {
            Some(response) => response,
            None => {
                self.entries.remove(key);
                return None;
            }
        };
        Some(CacheHit {
            response,
            elapsed,
            stale: expired,
        })
    }

    fn insert(&mut self, key: CacheKey, response: Vec<u8>, ttl: Duration, now: Instant) {
        if self.capacity == 0 {
            return;
        }
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&key) {
            let evicted = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone());
            if let Some(evicted) = evicted {
                self.entries.remove(&evicted);
            }
        }
        self.clock = self.clock.wrapping_add(1);
        self.entries.insert(
            key,
            CacheEntry {
                response,
                stored: now,
                ttl,
                last_used: self.clock,
            },
        );
    }

    fn clear(&mut self) {
        // Keep the clock: LRU stamps stay monotonic across the clear.
        self.entries.clear();
    }

    /// Drops one entry (a stale-generation insert rolled back, T477).
    fn remove(&mut self, key: &CacheKey) {
        self.entries.remove(key);
    }

    /// Copies the still-valid entries for persistence (T253), converting
    /// the monotonic age of each entry into wall-clock stamps:
    /// `stored_unix = wall_now - age`, `expires_unix = wall_now + remaining`.
    /// Sub-second remainders floor to whole seconds, matching DNS TTL
    /// granularity. Expired entries are not persisted.
    fn snapshot(&self, now: Instant, wall_now_unix: u64, out: &mut Vec<PersistedEntry>) {
        for (key, entry) in &self.entries {
            let age = now.saturating_duration_since(entry.stored);
            if age >= entry.ttl {
                continue;
            }
            let remaining = entry.ttl - age;
            out.push(PersistedEntry {
                key: key.clone(),
                response: entry.response.clone(),
                stored_unix: wall_now_unix.saturating_sub(age.as_secs()),
                expires_unix: wall_now_unix.saturating_add(remaining.as_secs()),
                last_used: entry.last_used,
            });
        }
    }
}

/// Number of cache shards used when the configured capacity can fill them.
const CACHE_SHARDS: usize = 16;

/// The response cache split into independently locked LRU shards.
///
/// One mutex around the whole cache serializes every DNS lookup of every
/// connection; with the default capacity each shard holds `capacity / 16`
/// entries, so unrelated names rarely contend. Small caches stay one shard:
/// splitting them would evict entries the single LRU kept.
struct ShardedCache {
    shards: Vec<Mutex<Cache>>,
}

impl ShardedCache {
    fn new(capacity: usize) -> Self {
        let shards = if capacity >= CACHE_SHARDS {
            CACHE_SHARDS
        } else {
            1
        };
        let per_shard = capacity.div_ceil(shards);
        Self {
            shards: (0..shards)
                .map(|_| Mutex::new(Cache::new(per_shard)))
                .collect(),
        }
    }

    fn shard(&self, key: &CacheKey) -> &Mutex<Cache> {
        if self.shards.len() == 1 {
            return &self.shards[0];
        }
        // FNV-1a over the key: the shard map hashes the key again with its own
        // hasher, so this one only has to spread shards evenly and stay cheap
        // (the previous `DefaultHasher` is SipHash-1-3, overkill here).
        let mut hash = 0xcbf2_9ce4_8422_2325u64
            ^ (u64::from(u16::from(key.record_type)) << 32)
            ^ u64::from(u16::from(key.class));
        for &byte in key.name.as_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        &self.shards[(hash as usize) % self.shards.len()]
    }

    fn get(&self, key: &CacheKey, now: Instant, stale: StalePolicy) -> Option<CacheHit> {
        self.shard(key)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key, now, stale)
    }

    fn insert(&self, key: CacheKey, response: Vec<u8>, ttl: Duration, now: Instant) {
        self.shard(&key)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, response, ttl, now);
    }

    /// Drops one entry from its shard (T477 generation rollback).
    fn remove(&self, key: &CacheKey) {
        self.shard(key)
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
    }

    /// Drops every entry (network change, T253). Shards are locked one at
    /// a time, so lookups on other shards keep running during the clear.
    fn clear(&self) {
        for shard in &self.shards {
            shard.lock().unwrap_or_else(PoisonError::into_inner).clear();
        }
    }

    /// Copies every still-valid entry across all shards for persistence.
    /// `last_used` stamps are shard-local clocks, so their order is only
    /// comparable within one shard; the 512 KiB cap eviction is therefore
    /// approximate across shards (exact for single-shard caches).
    fn snapshot(&self, now: Instant, wall_now_unix: u64) -> Vec<PersistedEntry> {
        let mut out = Vec::new();
        for shard in &self.shards {
            shard
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .snapshot(now, wall_now_unix, &mut out);
        }
        out
    }
}

/// Seconds since the Unix epoch, or `None` if the clock is set before it.
fn persist_now_unix_secs() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// One cache entry in on-disk form (T253).
struct PersistedEntry {
    key: CacheKey,
    response: Vec<u8>,
    stored_unix: u64,
    expires_unix: u64,
    /// Shard-local LRU stamp; comparable only within one shard.
    last_used: u64,
}

impl PersistedEntry {
    fn encoded_len(&self) -> usize {
        // name_len | name | type | class | stored | expires | last_used | response_len | response
        2 + self.key.name.len() + 2 + 2 + 8 + 8 + 8 + 4 + self.response.len()
    }
}

/// Serializes entries most-recently-used first, keeping the longest prefix
/// that fits `max_bytes` (header and checksum included). The caller
/// guarantees nothing about the order; sorting happens here.
fn serialize_persisted(mut entries: Vec<PersistedEntry>, max_bytes: usize) -> Vec<u8> {
    entries.sort_by_key(|e| std::cmp::Reverse(e.last_used));
    let mut body = Vec::new();
    let mut kept = 0u32;
    let mut total = PERSIST_HEADER_LEN + PERSIST_CHECKSUM_LEN;
    for entry in &entries {
        // `parse_persisted` rejects names outside 1..=253 text octets and
        // responses above the DNS reply cap. An entry that cannot round-trip
        // is skipped here instead of poisoning the whole file: escaped wire
        // names (non-printable label bytes) can exceed 253 text octets even
        // though the name itself is valid, and one such query would have made
        // the next start discard every entry.
        let Ok(name_len) = u16::try_from(entry.key.name.len()) else {
            continue;
        };
        if name_len == 0 || name_len > 253 || entry.response.len() > MAX_UPSTREAM_REPLY {
            continue;
        }
        let len = entry.encoded_len();
        if total + len > max_bytes {
            continue;
        }
        total += len;
        kept += 1;
        let name = entry.key.name.as_bytes();
        body.extend_from_slice(&name_len.to_be_bytes());
        body.extend_from_slice(name);
        body.extend_from_slice(&u16::from(entry.key.record_type).to_be_bytes());
        body.extend_from_slice(&u16::from(entry.key.class).to_be_bytes());
        body.extend_from_slice(&entry.stored_unix.to_be_bytes());
        body.extend_from_slice(&entry.expires_unix.to_be_bytes());
        body.extend_from_slice(&entry.last_used.to_be_bytes());
        body.extend_from_slice(&(entry.response.len() as u32).to_be_bytes());
        body.extend_from_slice(&entry.response);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(PERSIST_MAGIC);
    out.extend_from_slice(&kept.to_be_bytes());
    out.extend_from_slice(&body);
    let digest = Sha256::digest(&out);
    out.extend_from_slice(&digest);
    out
}

/// Strict parser: any deviation (bad magic/version, truncation, trailing
/// bytes, implausible lengths, checksum mismatch) rejects the whole file.
fn parse_persisted(bytes: &[u8], max_bytes: usize) -> Option<Vec<PersistedEntry>> {
    if bytes.len() < PERSIST_HEADER_LEN + PERSIST_CHECKSUM_LEN || bytes.len() > max_bytes {
        return None;
    }
    let (payload, checksum) = bytes.split_at(bytes.len() - PERSIST_CHECKSUM_LEN);
    if Sha256::digest(payload).as_slice() != checksum {
        return None;
    }
    if &payload[..8] != PERSIST_MAGIC {
        return None;
    }
    let count = u32::from_be_bytes(payload[8..12].try_into().ok()?) as usize;
    // Fixed part per entry: 2 (name_len) + 1 (shortest name) + 2 + 2 + 8 + 8 + 8 + 4.
    const MIN_ENTRY_LEN: usize = 2 + 1 + 2 + 2 + 8 + 8 + 8 + 4;
    if count > (max_bytes - PERSIST_HEADER_LEN - PERSIST_CHECKSUM_LEN) / MIN_ENTRY_LEN {
        return None;
    }
    let mut pos = PERSIST_HEADER_LEN;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if payload.len() - pos < 2 {
            return None;
        }
        let name_len = u16::from_be_bytes(payload[pos..pos + 2].try_into().ok()?) as usize;
        pos += 2;
        // A DNS name is at most 253 octets of text; anything near the u16
        // range is corruption by construction.
        if name_len == 0 || name_len > 253 || payload.len() - pos < name_len + 32 {
            return None;
        }
        let name = std::str::from_utf8(&payload[pos..pos + name_len]).ok()?;
        pos += name_len;
        let record_type =
            RecordType::from(u16::from_be_bytes(payload[pos..pos + 2].try_into().ok()?));
        let class = DNSClass::from(u16::from_be_bytes(
            payload[pos + 2..pos + 4].try_into().ok()?,
        ));
        let stored_unix = u64::from_be_bytes(payload[pos + 4..pos + 12].try_into().ok()?);
        let expires_unix = u64::from_be_bytes(payload[pos + 12..pos + 20].try_into().ok()?);
        let last_used = u64::from_be_bytes(payload[pos + 20..pos + 28].try_into().ok()?);
        pos += 28;
        if expires_unix <= stored_unix {
            return None;
        }
        let response_len = u32::from_be_bytes(payload[pos..pos + 4].try_into().ok()?) as usize;
        pos += 4;
        if response_len == 0
            || response_len > MAX_UPSTREAM_REPLY
            || payload.len() - pos < response_len
        {
            return None;
        }
        let response = payload[pos..pos + response_len].to_vec();
        pos += response_len;
        entries.push(PersistedEntry {
            key: CacheKey {
                name: normalize_name(name).into_boxed_str(),
                record_type,
                class,
            },
            response,
            stored_unix,
            expires_unix,
            last_used,
        });
    }
    (pos == payload.len()).then_some(entries)
}

fn read_persisted_file(path: &Path) -> Vec<PersistedEntry> {
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(metadata) = file.metadata() else {
        return Vec::new();
    };
    if metadata.len() > MAX_PERSIST_BYTES as u64 {
        return Vec::new();
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    if file
        .take(MAX_PERSIST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Vec::new();
    }
    parse_persisted(&bytes, MAX_PERSIST_BYTES).unwrap_or_default()
}

/// Loads still-valid entries into `cache`, backdating each entry's
/// monotonic stamp by its wall-clock age so record TTLs age correctly
/// across the restart. Entries are inserted least-recently-used first so
/// shard LRU clocks reproduce the persisted order. A missing, corrupt or
/// foreign-version file leaves the cache empty.
fn load_persisted_cache(cache: &ShardedCache, path: &Path) {
    let Some(now_unix) = persist_now_unix_secs() else {
        return;
    };
    let mut entries: Vec<PersistedEntry> = read_persisted_file(path)
        .into_iter()
        .filter(|e| e.expires_unix > now_unix)
        .collect();
    entries.sort_by_key(|e| e.last_used);
    let now = Instant::now();
    for entry in entries {
        let ttl = Duration::from_secs(entry.expires_unix - entry.stored_unix);
        let age = Duration::from_secs(now_unix.saturating_sub(entry.stored_unix));
        let stored = now.checked_sub(age).unwrap_or(now);
        cache.insert(entry.key, entry.response, ttl, stored);
    }
}

impl DnsResolverInner {
    fn flush_persistent_cache(&self) -> std::io::Result<()> {
        let Some(path) = &self.persist_path else {
            return Ok(());
        };
        let _guard = self
            .persist_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Clear dirty before the snapshot: inserts landing during the
        // write set it again and survive for the next flush.
        self.persist_dirty.swap(false, Ordering::Relaxed);
        let wall_now = persist_now_unix_secs().unwrap_or(0);
        let entries = self.cache.snapshot(Instant::now(), wall_now);
        if entries.is_empty() {
            let _ = std::fs::remove_file(path);
            return Ok(());
        }
        let bytes = serialize_persisted(entries, MAX_PERSIST_BYTES);
        match persist_write_atomic(path, &bytes) {
            Ok(()) => Ok(()),
            Err(err) => {
                self.persist_dirty.store(true, Ordering::Relaxed);
                Err(err)
            }
        }
    }
}

/// Background flusher (T253): every [`PERSIST_INTERVAL`], a dirty cache is
/// written out on a blocking thread. Holds only a `Weak` reference, so the
/// task ends with the resolver instead of keeping it alive forever.
fn spawn_persist_flush_task(inner: &Arc<DnsResolverInner>) {
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let weak = Arc::downgrade(inner);
    handle.spawn(async move {
        loop {
            tokio::time::sleep(PERSIST_INTERVAL).await;
            let Some(inner) = weak.upgrade() else {
                break;
            };
            if inner.persist_dirty.load(Ordering::Relaxed)
                && let Err(err) =
                    tokio::task::spawn_blocking(move || inner.flush_persistent_cache())
                        .await
                        .unwrap_or_else(|err| Err(std::io::Error::other(err.to_string())))
            {
                log::debug!("dns: persistent cache flush failed: {err}");
            }
        }
    });
}

fn persist_ensure_parent(path: &Path) -> std::io::Result<()> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        // 0700 applies only to directories created here; an existing
        // cache dir keeps its owner's chosen mode.
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(parent)?;
    }
    Ok(())
}

/// Atomic replace: write a private temp file in the same directory,
/// fsync it, rename over the target, fsync the directory. Readers see
/// the old or the new file, never a torn one; a crash mid-write leaves
/// the previous file intact. The file is mode `0600`.
fn persist_write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    persist_ensure_parent(path)?;
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().map_or_else(
        || "dns-cache.bin".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let mut last_err = None;
    for _ in 0..8 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let temporary = path.with_file_name(format!(".{name}.tmp.{}.{}", std::process::id(), seq));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        match options.open(&temporary) {
            Ok(mut file) => {
                let result = file.write_all(bytes).and_then(|()| file.sync_all());
                drop(file);
                if let Err(err) = result {
                    let _ = std::fs::remove_file(&temporary);
                    return Err(err);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ = std::fs::set_permissions(
                        &temporary,
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
                if let Err(err) = std::fs::rename(&temporary, path) {
                    let _ = std::fs::remove_file(&temporary);
                    return Err(err);
                }
                persist_sync_parent(path);
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "dns cache temp file exists",
        )
    }))
}

/// Best-effort fsync of the containing directory so the rename itself
/// is durable. Unix only; elsewhere the rename is the atomicity story.
fn persist_sync_parent(path: &Path) {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
            && let Ok(dir) = std::fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn normalize_name(name: &str) -> String {
    // The same text form the query side uses (see `normalized_name_of`):
    // `Name`'s display form expands `xn--` labels to Unicode, so a hosts
    // entry or domain rule written in punycode would otherwise never match
    // the name the client asks for. Strings that are not names at all keep
    // the plain normalization.
    match Name::from_ascii(name) {
        Ok(parsed) => normalized_name_of(&parsed),
        Err(_) => name.trim_end_matches('.').to_ascii_lowercase(),
    }
}

/// Normalized text of `name` (lowercase, no trailing dot) in one allocation.
///
/// `Name::to_utf8` goes through `Display` into a fresh `String`, which grows
/// several times for a short name, and lowercasing the result allocates a
/// second time. Reserving the encoded length up front and lowercasing in
/// place keeps the exact same text with a single allocation.
fn normalized_name_of(name: &Name) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(name.len() + 1);
    let _ = write!(out, "{name}");
    if out.ends_with('.') {
        out.pop();
    }
    out.make_ascii_lowercase();
    out
}

fn same_question(candidate: Option<&Query>, question: &Query) -> bool {
    candidate.is_some_and(|candidate| {
        candidate.query_type() == question.query_type()
            && candidate.query_class() == question.query_class()
            // `Name` compares case-insensitively (DNS names are), so this
            // needs no lowercased copies.
            && candidate.name() == question.name()
    })
}

/// Applies `expectedIPs`/`unexpectedIPs` to an address answer, like Xray's
/// `Client.QueryIP`: `expectedIPs` keeps only matching addresses,
/// `unexpectedIPs` drops matching ones, and an answer left without any
/// address is a failure (`false`) that moves the query to the next server.
fn accept_answer(upstream: &Upstream, question: &Query, response: &mut Message) -> bool {
    if !matches!(question.query_type(), RecordType::A | RecordType::AAAA) {
        return true;
    }
    if !upstream.expected_ips.is_empty() {
        response.answers.retain(|record| {
            address_of(record).is_none_or(|address| {
                upstream
                    .expected_ips
                    .iter()
                    .any(|net| net.contains(address))
            })
        });
        if !has_address_answer(response) {
            return false;
        }
    }
    if !upstream.unexpected_ips.is_empty() {
        response.answers.retain(|record| {
            address_of(record).is_none_or(|address| {
                !upstream
                    .unexpected_ips
                    .iter()
                    .any(|net| net.contains(address))
            })
        });
        if !has_address_answer(response) {
            return false;
        }
    }
    true
}

/// Address carried by a record, if it is an A or AAAA record.
fn address_of(record: &Record) -> Option<IpAddr> {
    match &record.data {
        RData::A(address) => Some(IpAddr::V4(address.0)),
        RData::AAAA(address) => Some(IpAddr::V6(address.0)),
        _ => None,
    }
}

/// Whether the answer section still contains at least one address record.
fn has_address_answer(response: &Message) -> bool {
    response
        .answers
        .iter()
        .any(|record| address_of(record).is_some())
}

/// One completed DoH HTTP exchange.
#[derive(Debug)]
struct DohResponse {
    status: u16,
    content_type: Option<String>,
    body: Vec<u8>,
    /// Whether the connection may go back into the pool for the next query.
    keep_alive: bool,
}

/// Sender half of one pooled keep-alive connection to a DoH server.
///
/// The variant records what ALPN negotiated on that connection: HTTP/2
/// multiplexes any number of concurrent streams (parallel A/AAAA share the
/// one TLS connection), HTTP/1.1 carries a single exchange at a time and
/// relies on the pool holding a second connection for the parallel query.
enum DohSender {
    Http1(SendRequest<Full<Bytes>>),
    Http2(h2::client::SendRequest<Bytes>),
}

impl DohSender {
    /// A second handle to the same h2 connection (multiplex shares it).
    /// HTTP/1.1 senders are not Clone, so the pool hands those out
    /// exclusively instead (see [`DohPool::take`]).
    fn clone_h2(&self) -> Self {
        match self {
            Self::Http2(sender) => Self::Http2(sender.clone()),
            Self::Http1(_) => unreachable!("http/1.1 senders are popped, not cloned"),
        }
    }

    fn is_h2(&self) -> bool {
        matches!(self, Self::Http2(_))
    }

    /// One POST of `request` (already addressed to `authority`) and its
    /// capped body. A transport failure (reset, GOAWAY, closed idle
    /// connection) is an `Err` and the caller drops the sender instead of
    /// pooling it; a successful exchange reports whether the connection
    /// stays reusable.
    async fn exchange(
        &mut self,
        authority: &str,
        request: http::Request<Bytes>,
    ) -> Result<DohResponse, DnsError> {
        match self {
            Self::Http1(sender) => {
                let (parts, body) = request.into_parts();
                let request = http::Request::from_parts(parts, Full::new(body));
                sender
                    .ready()
                    .await
                    .map_err(|err| DnsError::DohTransport(err.to_string()))?;
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|err| DnsError::DohTransport(err.to_string()))?;
                let status = response.status().as_u16();
                let content_type = response
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                let keep_alive = keep_alive(&response);
                let body = read_doh_body(response).await?;
                Ok(DohResponse {
                    status,
                    content_type,
                    body,
                    keep_alive,
                })
            }
            Self::Http2(sender) => {
                // h2 needs an absolute URI to derive `:authority` from;
                // the request builder only set the origin-form target.
                let mut request = request;
                let target = request.uri().path_and_query().map_or("/", |pq| pq.as_str());
                *request.uri_mut() = format!("https://{authority}{target}")
                    .parse()
                    .map_err(|err| DnsError::DohTransport(format!("bad h2 uri: {err}")))?;
                // `ready()` consumes the sender: work on a clone and
                // leave the pooled handle itself untouched.
                let mut sender = sender
                    .clone()
                    .ready()
                    .await
                    .map_err(|err| DnsError::DohTransport(err.to_string()))?;
                // h2 0.4: headers go through send_request with an empty
                // body type; the payload follows through the SendStream.
                // The request must declare HTTP/2 so the crate encodes
                // `:authority` instead of h1-style host semantics.
                let (parts, body) = request.into_parts();
                let mut headers_only = http::Request::from_parts(parts, ());
                *headers_only.version_mut() = http::Version::HTTP_2;
                let (future, mut send_stream) = sender
                    .send_request(headers_only, false)
                    .map_err(|err| DnsError::DohTransport(err.to_string()))?;
                // A DNS query is a few hundred bytes against a fresh
                // 64 KiB stream window, so one send_data suffices.
                send_stream
                    .send_data(body, true)
                    .map_err(|err| DnsError::DohTransport(err.to_string()))?;
                drop(send_stream);
                let response = future
                    .await
                    .map_err(|err| DnsError::DohTransport(err.to_string()))?;
                let status = response.status().as_u16();
                let content_type = response
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                let mut stream = response.into_body();
                let mut body = Vec::new();
                while let Some(chunk) = stream.data().await {
                    let chunk = chunk.map_err(|err| DnsError::DohTransport(err.to_string()))?;
                    let length = body.len() + chunk.len();
                    if length > MAX_DOH_REPLY {
                        return Err(DnsError::DohTooLarge(length as u64));
                    }
                    body.extend_from_slice(&chunk);
                    // Return the flow-control window space we consumed, or
                    // a large answer would stall the connection.
                    stream
                        .flow_control()
                        .release_capacity(chunk.len())
                        .map_err(|err| DnsError::DohTransport(err.to_string()))?;
                }
                Ok(DohResponse {
                    status,
                    content_type,
                    body,
                    // h2 has no per-response close: the connection stays
                    // pooled until a send fails (reset/GOAWAY), after
                    // which the caller evicts and redials.
                    keep_alive: true,
                })
            }
        }
    }
}

/// One pooled idle connection.
struct DohConnection {
    sender: DohSender,
    /// When the connection was returned to the idle pool.
    idle_since: Instant,
    /// Identifies this occupant so the idle timer evicts only its own.
    generation: u64,
    /// Identity of the TLS connection behind `sender`, shared by every h2
    /// clone: parallel releases refresh one occupant instead of inserting
    /// the same connection twice.
    identity: Arc<()>,
    /// Network generation the connection was dialed under (T225 rebind).
    network_generation: u64,
}

/// Mutable pool state behind the lock.
struct DohPoolState {
    /// Idle connections per `host[:port]` authority.
    idle: HashMap<String, Vec<DohConnection>>,
    /// Bumped by every network change; occupants dialed under an older
    /// generation are dropped instead of pooled again.
    network_generation: u64,
    next_generation: u64,
}

/// How a checked-out sender must be returned to the pool.
enum DohLease {
    /// HTTP/1.1: the pool entry was popped; releasing re-inserts it.
    Exclusive {
        /// Network generation the connection was dialed under.
        network_generation: u64,
    },
    /// HTTP/2: the sender was cloned and the entry stayed pooled, so
    /// parallel streams multiplex the one connection. Releasing
    /// refreshes that occupant (new generation, restarted idle timer).
    Shared {
        /// Generation of the pooled occupant this clone came from.
        generation: u64,
        /// TLS-connection identity shared by every clone of the occupant.
        identity: Arc<()>,
        /// Network generation the connection was dialed under.
        network_generation: u64,
    },
}

impl DohLease {
    fn network_generation(&self) -> u64 {
        match self {
            Self::Exclusive { network_generation }
            | Self::Shared {
                network_generation, ..
            } => *network_generation,
        }
    }
}

/// Keep-alive connection pool for DoH upstreams (T240).
///
/// One idle connection per resolver authority in steady state (two at
/// most, [`DOH_POOL_MAX_PER_AUTHORITY`]), evicted after
/// [`DohPool::idle_timeout`] of idleness by one janitor task per pool (it
/// sleeps until the next occupant expires) and lazily on checkout. HTTP/2
/// connections are shared by clone, so parallel A/AAAA queries multiplex
/// one TLS connection; HTTP/1.1 connections are checked out exclusively, so
/// a parallel query uses the second pooled slot (or dials once) instead of
/// queueing behind the first on a single h1 connection.
struct DohPool {
    state: Mutex<DohPoolState>,
    /// Per-authority dial locks: while one query dials, parallel queries
    /// for the same authority wait and then take the pooled connection
    /// instead of racing their own TLS handshake. Entries live as long
    /// as the pool (one per configured resolver authority).
    dial_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Wakes the janitor when a release may have moved the next deadline
    /// (or when the pool went from empty to non-empty).
    wake_janitor: Notify,
    /// Whether the janitor task is running; one per pool, not one timer
    /// task per release (T332/D1).
    janitor_started: AtomicBool,
    /// Janitor tasks spawned so far (tests): exactly one per pool.
    #[cfg(test)]
    eviction_tasks: AtomicU64,
    idle_timeout: Duration,
    max_per_authority: usize,
}

impl DohPool {
    fn new(idle_timeout: Duration) -> Self {
        Self {
            state: Mutex::new(DohPoolState {
                idle: HashMap::new(),
                network_generation: 0,
                next_generation: 0,
            }),
            dial_locks: Mutex::new(HashMap::new()),
            wake_janitor: Notify::new(),
            janitor_started: AtomicBool::new(false),
            #[cfg(test)]
            eviction_tasks: AtomicU64::new(0),
            idle_timeout,
            max_per_authority: DOH_POOL_MAX_PER_AUTHORITY,
        }
    }

    fn dial_lock(&self, authority: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .dial_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(
            locks
                .entry(authority.to_owned())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn network_generation(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .network_generation
    }

    /// An idle, unexpired connection for `authority` plus its lease.
    ///
    /// HTTP/2 senders are cloned (the entry stays pooled, so the next
    /// parallel query multiplexes the same connection); HTTP/1.1 entries
    /// are popped exclusively. Expired or previous-network occupants are
    /// dropped (closing them) on the way.
    fn take(&self, authority: &str) -> Option<(DohSender, DohLease)> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let network_generation = state.network_generation;
        let now = Instant::now();
        let occupants = state.idle.get_mut(authority)?;
        loop {
            let connection = occupants.last_mut()?;
            let reusable = connection.network_generation == network_generation
                && now.saturating_duration_since(connection.idle_since) < self.idle_timeout;
            if !reusable {
                // Expired or from a previous network: drop it (closes the
                // connection) and look at the next occupant.
                occupants.pop();
                continue;
            }
            if connection.sender.is_h2() {
                return Some((
                    connection.sender.clone_h2(),
                    DohLease::Shared {
                        generation: connection.generation,
                        identity: Arc::clone(&connection.identity),
                        network_generation: connection.network_generation,
                    },
                ));
            }
            let connection = occupants.pop().expect("last occupant seen above");
            return Some((
                connection.sender,
                DohLease::Exclusive {
                    network_generation: connection.network_generation,
                },
            ));
        }
    }

    /// Returns `sender` under `lease` to the idle pool for `authority`,
    /// unless the network changed while it was in flight or the
    /// per-authority limit is already reached — then the connection is
    /// closed by dropping it.
    fn release(self: &Arc<Self>, authority: String, sender: DohSender, lease: DohLease) {
        let network_generation = lease.network_generation();
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if network_generation != state.network_generation {
                return;
            }
            state.next_generation = state.next_generation.wrapping_add(1);
            let generation = state.next_generation;
            let occupants = state.idle.entry(authority.clone()).or_default();
            if let DohLease::Shared { identity, .. } = &lease {
                // Refresh the shared occupant in place: every clone of one
                // h2 connection carries the same identity, so parallel
                // releases update one entry instead of pushing duplicates
                // (which made `idle_count` exceed the number of TLS
                // connections). The idle deadline only moves later, so the
                // running janitor needs no wake-up.
                if let Some(occupant) = occupants
                    .iter_mut()
                    .find(|connection| Arc::ptr_eq(&connection.identity, identity))
                {
                    occupant.idle_since = Instant::now();
                    occupant.generation = generation;
                    return;
                }
            }
            if occupants.len() >= self.max_per_authority {
                return;
            }
            let identity = match &lease {
                DohLease::Shared { identity, .. } => Arc::clone(identity),
                DohLease::Exclusive { .. } => Arc::new(()),
            };
            occupants.push(DohConnection {
                sender,
                idle_since: Instant::now(),
                generation,
                identity,
                network_generation,
            });
        }
        self.kick_janitor();
    }

    /// Wakes the pool janitor, starting it on first use.
    ///
    /// One task per pool sleeps until the next occupant expires instead of
    /// one `sleep` task per release (T332/D1): at 1000 DoH qps the old shape
    /// kept ~60 000 sleeping tasks alive, each waking only to re-check a
    /// generation under the state mutex. The janitor holds a [`Weak`] so it
    /// never extends the pool's life, and it is skipped outside a runtime
    /// (lazy expiry on checkout still applies).
    fn kick_janitor(self: &Arc<Self>) {
        self.wake_janitor.notify_one();
        if self.janitor_started.load(Ordering::Acquire) {
            return;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if self.janitor_started.swap(true, Ordering::AcqRel) {
            return;
        }
        #[cfg(test)]
        self.eviction_tasks.fetch_add(1, Ordering::Relaxed);
        let pool = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let Some(pool) = pool.upgrade() else { return };
                match pool.next_expiry() {
                    Some(deadline) => {
                        tokio::select! {
                            _ = tokio::time::sleep_until(deadline) => {}
                            _ = pool.wake_janitor.notified() => {}
                        }
                        pool.sweep_expired();
                    }
                    // Nothing left to evict: stop instead of keeping the
                    // pool alive through this task's own handle. The next
                    // release starts a fresh janitor.
                    None => {
                        if pool.janitor_may_exit() {
                            return;
                        }
                    }
                }
            }
        });
    }

    /// Ends the janitor when the pool is empty; returns whether it may
    /// exit. The emptiness check and the flag reset happen under the state
    /// lock, so a concurrent [`DohPool::release`] either is seen here or
    /// observes `janitor_started == false` and spawns a new janitor.
    fn janitor_may_exit(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.idle.values().any(|occupants| !occupants.is_empty()) {
            return false;
        }
        self.janitor_started.store(false, Ordering::Release);
        true
    }

    /// Earliest idle deadline over every pooled occupant.
    fn next_expiry(&self) -> Option<Instant> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .idle
            .values()
            .flatten()
            .map(|connection| connection.idle_since + self.idle_timeout)
            .min()
    }

    /// Closes occupants that outlived [`DohPool::idle_timeout`] or were
    /// dialed under a previous network generation.
    fn sweep_expired(&self) {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let network_generation = state.network_generation;
        state.idle.retain(|_, occupants| {
            occupants.retain(|connection| {
                connection.network_generation == network_generation
                    && now.saturating_duration_since(connection.idle_since) < self.idle_timeout
            });
            !occupants.is_empty()
        });
    }

    /// Drops the pooled occupant behind `lease` (a connection whose
    /// exchange just failed, e.g. server GOAWAY), so the next checkout
    /// cannot rediscover the corpse. Exclusive leases already popped
    /// their entry, so only a shared occupant needs eviction.
    fn evict_lease(&self, authority: &str, lease: &DohLease) {
        let DohLease::Shared { generation, .. } = lease else {
            return;
        };
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(occupants) = state.idle.get_mut(authority) {
            occupants.retain(|connection| connection.generation != *generation);
            if occupants.is_empty() {
                state.idle.remove(authority);
            }
        }
    }

    /// Drops every idle connection and forgets the generation: the next
    /// query for any authority dials fresh (T225 network change).
    /// Returns how many idle connections were closed.
    fn clear(&self) -> usize {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.network_generation = state.network_generation.wrapping_add(1);
        let closed = state.idle.values().map(Vec::len).sum();
        state.idle.clear();
        closed
    }

    /// Idle connections currently pooled for `authority` (tests).
    #[cfg(test)]
    fn idle_count(&self, authority: &str) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .idle
            .get(authority)
            .map_or(0, Vec::len)
    }

    /// Eviction timer tasks spawned for this pool (tests): the janitor is
    /// one task for the pool's whole life, not one per release.
    #[cfg(test)]
    fn eviction_task_count(&self) -> u64 {
        self.eviction_tasks.load(Ordering::Relaxed)
    }
}

/// DoH client over protected sockets and bootstrapped addresses.
///
/// Every socket - the bootstrap UDP socket and the DoH TCP socket - is
/// excluded from the tunnel with the [`SharedProtector`] right after creation
/// and before it connects: on Android an unprotected socket would already
/// have sent its SYN into our own TUN.
///
/// A DoH host is resolved on first use by a plain DNS query (A, then AAAA)
/// sent from that protected UDP socket to a configured plain upstream, or to
/// a public resolver when there is none. `getaddrinfo` is deliberately never
/// used: after `VpnService.establish` the system resolver points into our TUN,
/// whose stack may not be running yet. Successful addresses are cached per
/// authority; failures are retried on the next query. The `Host` header and
/// the TLS SNI always keep the original name.
struct DohClient {
    protector: SharedProtector,
    tls: Arc<ClientConfig>,
    /// Plain DNS servers used for bootstrap, in order.
    bootstrap_servers: Vec<SocketAddr>,
    /// Deadline of one bootstrap server.
    bootstrap_timeout: Duration,
    /// Successful bootstrap addresses per `host[:port]`.
    addresses: Mutex<HashMap<String, Vec<SocketAddr>>>,
    /// Keep-alive connections per resolver authority (T240): at most
    /// [`DOH_POOL_MAX_PER_AUTHORITY`] idle each, h2 shared by clone,
    /// h1 checked out exclusively.
    pool: Arc<DohPool>,
    /// Successful TLS handshakes to DoH servers (diagnostics/tests).
    connects: AtomicU64,
    /// Address families queried while bootstrapping.
    query_strategy: QueryStrategy,
    /// OS routes consulted when the strategy is `UseSys`.
    route_support: RouteSupport,
    /// HTTP/2 keepalive: how often an idle connection is PINGed and how long
    /// one PING may stay unanswered (fixed constants in production; tests
    /// shorten them to observe the behavior in milliseconds).
    h2_ping_interval: Duration,
    h2_ping_timeout: Duration,
}

impl DohClient {
    /// Builds the client for `upstreams`.
    ///
    /// Nothing is resolved here: bootstrap runs on the first DoH query, from
    /// an async context, over a protected socket.
    #[cfg(test)]
    fn new(upstreams: &[Upstream], protector: SharedProtector) -> Result<Self, String> {
        Self::new_with_strategy(
            upstreams,
            protector,
            QueryStrategy::UseIp,
            RouteSupport::default(),
        )
    }

    fn new_with_strategy(
        upstreams: &[Upstream],
        protector: SharedProtector,
        query_strategy: QueryStrategy,
        route_support: RouteSupport,
    ) -> Result<Self, String> {
        let tls = crate::tls::doh_client_config().map_err(|err| err.to_string())?;
        let mut bootstrap_servers: Vec<SocketAddr> = upstreams
            .iter()
            .filter_map(|upstream| match &upstream.target {
                UpstreamTarget::Plain(address) => Some(*address),
                UpstreamTarget::Doh(_) => None,
            })
            .collect();
        if bootstrap_servers.is_empty() {
            bootstrap_servers.extend(BOOTSTRAP_FALLBACK_SERVERS);
        }
        let mut client = Self::with_config(protector, bootstrap_servers, tls);
        client.query_strategy = query_strategy;
        client.route_support = route_support;
        Ok(client)
    }

    /// Builds the client with explicit bootstrap servers and TLS config.
    fn with_config(
        protector: SharedProtector,
        bootstrap_servers: Vec<SocketAddr>,
        tls: ClientConfig,
    ) -> Self {
        Self {
            protector,
            tls: Arc::new(tls),
            bootstrap_servers,
            bootstrap_timeout: BOOTSTRAP_TIMEOUT,
            addresses: Mutex::new(HashMap::new()),
            pool: Arc::new(DohPool::new(DOH_IDLE_TIMEOUT)),
            connects: AtomicU64::new(0),
            query_strategy: QueryStrategy::UseIp,
            route_support: RouteSupport::default(),
            h2_ping_interval: DOH_H2_PING_INTERVAL,
            h2_ping_timeout: DOH_H2_PING_TIMEOUT,
        }
    }

    /// One POST of `body` to `url`, bounded by `timeout`.
    async fn post(
        &self,
        url: &Url,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<DohResponse, DnsError> {
        match tokio::time::timeout(timeout, self.exchange(url, body)).await {
            Ok(result) => result,
            Err(_) => Err(DnsError::Timeout),
        }
    }

    async fn exchange(&self, url: &Url, body: Vec<u8>) -> Result<DohResponse, DnsError> {
        let host = doh_host(url)?;
        let port = url.port_or_known_default().unwrap_or(443);
        let authority = authority(&host, port);
        let request = self.request(url, &authority, body)?;

        let (mut sender, lease) = self.checkout(&authority, &host, port).await?;
        let response = match sender.exchange(&authority, request.clone()).await {
            Ok(response) => response,
            // The server may close an idle keep-alive connection at any
            // time (h1 EOF, h2 GOAWAY): evict the corpse so it cannot
            // poison the next parallel query, then retry once through a
            // fresh checkout. The retry itself is not retried, so a dead
            // resolver costs at most two attempts per query.
            Err(_err) => {
                self.pool.evict_lease(&authority, &lease);
                let (mut sender, lease) = self.checkout(&authority, &host, port).await?;
                let result = sender.exchange(&authority, request).await?;
                if result.keep_alive {
                    self.pool.release(authority.clone(), sender, lease);
                }
                return Ok(result);
            }
        };
        if response.keep_alive {
            self.pool.release(authority, sender, lease);
        }
        // Not keep-alive: `sender` drops with this frame, closing the
        // connection (h1 `Connection: close`) instead of pooling it.
        Ok(response)
    }

    /// A pooled sender for `authority`, dialing one when the pool is
    /// empty.
    ///
    /// The dial is single-flight per authority: concurrent queries wait
    /// for the in-progress dial, then take the connection it pooled (an
    /// h2 clone to multiplex, or — h1 — an exclusive pop that leaves the
    /// next waiter to dial the second pooled slot). Without this,
    /// parallel cold A/AAAA queries would each pay a TLS handshake.
    async fn checkout(
        &self,
        authority: &str,
        host: &str,
        port: u16,
    ) -> Result<(DohSender, DohLease), DnsError> {
        loop {
            if let Some(taken) = self.pool.take(authority) {
                return Ok(taken);
            }
            let lock = self.pool.dial_lock(authority);
            let _permit = lock.lock().await;
            if let Some(taken) = self.pool.take(authority) {
                return Ok(taken);
            }
            let sender = self.connect(host, port).await?;
            // Pool it before releasing the dial lock, so waiters find an
            // occupant instead of dialing their own; then loop and take
            // our share. If the network changed during the dial, the
            // release drops the connection and the loop redials.
            self.pool.release(
                authority.to_owned(),
                sender,
                DohLease::Exclusive {
                    network_generation: self.pool.network_generation(),
                },
            );
        }
    }

    /// Network change (T225 rebind): pooled connections belong to the
    /// old physical path and bootstrapped addresses may be stale, so
    /// both are dropped; the next query redials. In-flight exchanges
    /// keep their clone but cannot rejoin the pool (generation check in
    /// [`DohPool::release`]).
    fn on_network_change(&self) {
        let closed = self.pool.clear();
        let addresses = self
            .addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        self.addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        log::debug!(
            "dns: network changed, closed {closed} pooled DoH connections ({addresses} cached addresses)"
        );
    }

    fn request(
        &self,
        url: &Url,
        authority: &str,
        body: Vec<u8>,
    ) -> Result<http::Request<Bytes>, DnsError> {
        let mut target = url.path().to_owned();
        if target.is_empty() {
            target.push('/');
        }
        if let Some(query) = url.query() {
            target.push('?');
            target.push_str(query);
        }
        http::Request::builder()
            .method(http::Method::POST)
            .uri(target)
            .header(http::header::HOST, authority)
            .header(http::header::CONTENT_TYPE, DOH_CONTENT_TYPE)
            .header(http::header::ACCEPT, DOH_CONTENT_TYPE)
            // Some DoH frontends reject a POST body without an explicit
            // length (observed: 400 from 1.1.1.1 over h2).
            .header(http::header::CONTENT_LENGTH, body.len())
            .body(Bytes::from(body))
            .map_err(|err| DnsError::DohTransport(err.to_string()))
    }

    /// Opens a protected TLS connection to a bootstrapped address.
    async fn connect(&self, host: &str, port: u16) -> Result<DohSender, DnsError> {
        let addresses = self.lookup(host, port).await?;
        let server_name = ServerName::try_from(host.to_owned()).map_err(|err| {
            DnsError::DohClient(format!("invalid DoH server name {host:?}: {err}"))
        })?;
        let mut last_error = DnsError::DohClient(format!("cannot connect to {host}:{port}"));
        for address in addresses {
            match self.connect_address(address, server_name.clone()).await {
                Ok(sender) => return Ok(sender),
                Err(err) => last_error = err,
            }
        }
        Err(last_error)
    }

    /// Returns the addresses of `host:port`, bootstrapping them on first use.
    ///
    /// Only successful results are cached: a failed bootstrap (no network,
    /// plain upstream down) is retried by the next query instead of
    /// disabling DoH for the whole session.
    async fn lookup(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, DnsError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let authority = authority(host, port);
        if let Some(addresses) = self
            .addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&authority)
            .cloned()
        {
            return Ok(addresses);
        }
        // Remember the network generation the bootstrap started under: a
        // rebind while it runs clears the map, and re-caching an address of
        // the old path here would hand it to every later dial.
        let generation = self.pool.network_generation();
        let addresses = self.bootstrap(host, port).await?;
        self.addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(authority.clone(), addresses.clone());
        if self.pool.network_generation() != generation {
            self.addresses
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&authority);
        }
        Ok(addresses)
    }

    /// Resolves `host` over a protected plain-DNS socket.
    async fn bootstrap(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, DnsError> {
        let mut last_error =
            DnsError::DohClient(format!("no bootstrap server configured for {host}"));
        for server in &self.bootstrap_servers {
            match tokio::time::timeout(self.bootstrap_timeout, self.bootstrap_from(*server, host))
                .await
            {
                Ok(Ok(addresses)) if !addresses.is_empty() => {
                    return Ok(addresses
                        .into_iter()
                        .map(|address| SocketAddr::new(address, port))
                        .collect());
                }
                Ok(Ok(_)) => {
                    last_error = DnsError::DohClient(format!(
                        "bootstrap server {server} returned no address for {host}"
                    ));
                }
                Ok(Err(err)) => last_error = err,
                Err(_) => last_error = DnsError::Timeout,
            }
        }
        Err(last_error)
    }

    /// One bootstrap server: A first, AAAA when A has no answer or failed.
    async fn bootstrap_from(
        &self,
        server: SocketAddr,
        host: &str,
    ) -> Result<Vec<IpAddr>, DnsError> {
        let mut name = Name::from_ascii(host)
            .map_err(|err| DnsError::DohClient(format!("invalid DoH host {host:?}: {err}")))?;
        name.set_fqdn(true);
        let bind = if server.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        };
        let socket = UdpSocket::bind(bind).await?;
        // The bootstrap socket must leave the tunnel too.
        self.protector.protect(socket.as_raw_fd())?;
        socket.connect(server).await?;
        let mut addresses = Vec::new();
        let mut last_error = None;
        let (ipv4, ipv6) = self.query_strategy.families(self.route_support);
        if ipv4 {
            match self.query_bootstrap(&socket, &name, RecordType::A).await {
                Ok(found) => addresses = found,
                Err(err) => last_error = Some(err),
            }
        }
        // An empty *or failed* A answer leaves the AAAA question as the only
        // way to reach an IPv6-only DoH server.
        if addresses.is_empty() && ipv6 {
            match self.query_bootstrap(&socket, &name, RecordType::AAAA).await {
                Ok(found) => addresses = found,
                Err(err) => last_error = Some(err),
            }
        }
        match (addresses.is_empty(), last_error) {
            (true, Some(err)) => Err(err),
            _ => Ok(addresses),
        }
    }

    /// Sends one bootstrap query and collects the A/AAAA answers.
    async fn query_bootstrap(
        &self,
        socket: &UdpSocket,
        name: &Name,
        record_type: RecordType,
    ) -> Result<Vec<IpAddr>, DnsError> {
        let mut message = Message::query();
        message.metadata.recursion_desired = true;
        message.metadata.id = random_id()?;
        message.add_query(Query::query(name.clone(), record_type));
        let question = message
            .queries
            .first()
            .cloned()
            .ok_or_else(|| DnsError::Malformed("bootstrap query has no question".into()))?;
        let id = message.metadata.id;
        let query = message
            .to_vec()
            .map_err(|err| DnsError::Malformed(err.to_string()))?;
        socket.send(&query).await?;
        let mut buffer = BytesMut::with_capacity(MAX_UPSTREAM_REPLY);
        loop {
            buffer.clear();
            let len = socket.recv_buf(&mut buffer).await?;
            let Ok(response) = Message::from_vec(&buffer[..len]) else {
                continue;
            };
            if response.metadata.id != id || response.metadata.message_type != MessageType::Response
            {
                continue;
            }
            if !same_question(response.queries.first(), &question) {
                continue;
            }
            if response.metadata.response_code != ResponseCode::NoError {
                return Err(DnsError::DohClient(format!(
                    "bootstrap {record_type} for {} failed: {:?}",
                    name.to_utf8(),
                    response.metadata.response_code
                )));
            }
            return Ok(response
                .answers
                .iter()
                .filter_map(|record| match &record.data {
                    RData::A(address) => Some(IpAddr::V4(address.0)),
                    RData::AAAA(address) => Some(IpAddr::V6(address.0)),
                    _ => None,
                })
                .collect());
        }
    }

    async fn connect_address(
        &self,
        address: SocketAddr,
        server_name: ServerName<'static>,
    ) -> Result<DohSender, DnsError> {
        let socket = match address {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        }?;
        // The socket must leave the tunnel before connect: otherwise the
        // SYN is routed into our own TUN (design §5.4).
        self.protector.protect(socket.as_raw_fd())?;
        crate::sockopts::tune_tcp_socket(socket.as_raw_fd());
        let tcp = socket.connect(address).await?;
        let _ = tcp.set_nodelay(true);
        let tls = TlsConnector::from(Arc::clone(&self.tls))
            .connect(server_name, tcp)
            .await
            .map_err(|err| {
                DnsError::DohTransport(format!("TLS handshake with {address}: {err}"))
            })?;
        self.connects.fetch_add(1, Ordering::Relaxed);
        // ALPN decides the HTTP flavor of this connection (T240): h2
        // multiplexes, http/1.1 serializes one exchange at a time.
        let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
        if negotiated_h2 {
            // h2 0.4 here bounds on tokio::io traits, unlike hyper's
            // handshake below: the TlsStream goes in unwrapped.
            let (sender, mut connection) = h2::client::Builder::new()
                .handshake(tls)
                .await
                .map_err(|err| {
                    DnsError::DohTransport(format!("HTTP/2 handshake with {address}: {err}"))
                })?;
            // Drives the connection and PINGs it so a silently dead peer is
            // detected while idle, not by the next query's timeout (T444).
            let pings = connection.ping_pong();
            let ping_interval = self.h2_ping_interval;
            let ping_timeout = self.h2_ping_timeout;
            tokio::spawn(async move {
                drive_h2_connection(connection, pings, ping_interval, ping_timeout).await;
            });
            Ok(DohSender::Http2(sender))
        } else {
            let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|err| {
                    DnsError::DohTransport(format!("HTTP handshake with {address}: {err}"))
                })?;
            // Drives the connection; it ends when the sender is dropped.
            tokio::spawn(async move {
                let _ = connection.await;
            });
            Ok(DohSender::Http1(sender))
        }
    }
}

/// Drives one pooled HTTP/2 connection, PINGing it while it would otherwise
/// sit silent (T444).
///
/// The connection future is the only reader of the socket, so a peer that
/// vanished without a FIN/RST leaves every stream waiting for its own
/// timeout. A PING every `ping_interval` with a `ping_timeout` deadline turns
/// that into bounded detection: the connection is dropped, the h2 sender then
/// fails immediately instead of stalling the next query, and the pool redials
/// on the retry. A healthy peer acks in one RTT, so the ping costs nothing on
/// the hot path. The pong is only delivered while the connection is polled,
/// hence the nested select instead of awaiting the ping alone.
async fn drive_h2_connection<T>(
    connection: h2::client::Connection<T, Bytes>,
    mut pings: Option<h2::PingPong>,
    ping_interval: Duration,
    ping_timeout: Duration,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::pin!(connection);
    let Some(pings) = pings.as_mut() else {
        let _ = connection.await;
        return;
    };
    let mut ticker =
        tokio::time::interval_at(tokio::time::Instant::now() + ping_interval, ping_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = &mut connection => return,
            _ = ticker.tick() => {
                let ping = pings.ping(h2::Ping::opaque());
                tokio::pin!(ping);
                let deadline = tokio::time::sleep(ping_timeout);
                tokio::pin!(deadline);
                tokio::select! {
                    _ = &mut connection => return,
                    // No pong in time: dropping the connection makes every
                    // sender fail fast.
                    () = &mut deadline => return,
                    result = &mut ping => {
                        if result.is_err() {
                            return;
                        }
                    }
                }
            }
        }
    }
}

/// Host name of a DoH URL, lowercased, without IPv6 brackets.
fn doh_host(url: &Url) -> Result<String, DnsError> {
    let host = url
        .host_str()
        .ok_or_else(|| DnsError::DohUrl(redacted_url(url)))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host.is_empty() {
        return Err(DnsError::DohUrl(redacted_url(url)));
    }
    Ok(host)
}

/// `Host` header value for `host` and `port`.
fn authority(host: &str, port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// Random transaction id for a bootstrap query.
fn random_id() -> Result<u16, DnsError> {
    let mut raw = [0u8; 2];
    getrandom::fill(&mut raw)
        .map_err(|err| DnsError::DohClient(format!("random generator: {err}")))?;
    Ok(u16::from_ne_bytes(raw))
}

/// Whether the connection can be reused after this response.
fn keep_alive(response: &http::Response<Incoming>) -> bool {
    let close = response
        .headers()
        .get(http::header::CONNECTION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("close"));
    !close && response.version() == http::Version::HTTP_11
}

/// Reads a DoH response body, refusing anything above [`MAX_DOH_REPLY`].
async fn read_doh_body(response: http::Response<Incoming>) -> Result<Vec<u8>, DnsError> {
    if let Some(length) = response
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        && length > MAX_DOH_REPLY as u64
    {
        return Err(DnsError::DohTooLarge(length));
    }
    let mut body = response.into_body();
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| DnsError::DohTransport(err.to_string()))?;
        if let Some(data) = frame.data_ref() {
            let length = out.len() + data.len();
            if length > MAX_DOH_REPLY {
                return Err(DnsError::DohTooLarge(length as u64));
            }
            out.extend_from_slice(data);
        }
    }
    Ok(out)
}

fn response_for(request: &Message) -> Message {
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.checking_disabled = request.metadata.checking_disabled;
    response.queries = request.queries.clone();
    response.edns = request.edns.clone();
    response
}

fn hosts_response(request: &Message, addresses: &[IpAddr]) -> Message {
    let mut response = response_for(request);
    let Some(question) = request.queries.first() else {
        return response;
    };
    for address in addresses {
        let record = match (question.query_type(), address) {
            (RecordType::A, IpAddr::V4(address)) => Some(Record::from_rdata(
                question.name().clone(),
                HOSTS_TTL,
                RData::A(A(*address)),
            )),
            (RecordType::AAAA, IpAddr::V6(address)) => Some(Record::from_rdata(
                question.name().clone(),
                HOSTS_TTL,
                RData::AAAA(AAAA(*address)),
            )),
            _ => None,
        };
        if let Some(record) = record {
            response.add_answer(record);
        }
    }
    response
}

/// Synthesizes the fake-IP answer for an A/AAAA question.
///
/// The TTL is the pool lifetime: the client re-asks before the mapping
/// expires, and every use refreshes it anyway.
fn fake_ip_response(request: &Message, question: &Query, pool: &FakeIpPool) -> Option<Message> {
    let name = normalized_name_of(question.name());
    let address = pool.allocate(&name, question.query_type())?;
    let ttl = FAKE_IP_ANSWER_TTL;
    let mut response = response_for(request);
    let record = match address {
        IpAddr::V4(address) => {
            Record::from_rdata(question.name().clone(), ttl, RData::A(A(address)))
        }
        IpAddr::V6(address) => {
            Record::from_rdata(question.name().clone(), ttl, RData::AAAA(AAAA(address)))
        }
    };
    response.add_answer(record);
    Some(response)
}

fn reply_limit(request: &Message) -> usize {
    match &request.edns {
        Some(edns) => usize::from(edns.max_payload()).min(MAX_REPLY),
        None => MAX_REPLY_WITHOUT_EDNS,
    }
}

/// Copies the per-request fields onto a response shared between callers.
///
/// Followers of one coalesced upstream attempt may differ from the leader in
/// transaction id, flags and EDNS0 payload size; the question may differ only
/// in name case (the cache key is case-insensitive). Each follower must get
/// its own values echoed, not the leader's.
fn with_request_flags(mut response: Message, request: &Message) -> Message {
    response.metadata.id = request.metadata.id;
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.checking_disabled = request.metadata.checking_disabled;
    response.edns = request.edns.clone();
    response.queries = request.queries.clone();
    response
}

/// Encodes `message`, truncating it (TC bit, no records) when it exceeds
/// `limit`. Returns `None` when it cannot be encoded at all.
fn encode_capped(message: &Message, limit: usize) -> Option<Vec<u8>> {
    match message.to_vec() {
        Ok(bytes) if bytes.len() <= limit => Some(bytes),
        Ok(_) => {
            let mut truncated = message.truncate();
            match truncated.to_vec() {
                Ok(bytes) if bytes.len() <= limit => Some(bytes),
                Ok(_) => {
                    // Even the bare question does not fit; drop EDNS0 too.
                    truncated.edns = None;
                    match truncated.to_vec() {
                        Ok(bytes) if bytes.len() <= limit => Some(bytes),
                        _ => None,
                    }
                }
                Err(_) => None,
            }
        }
        Err(_) => None,
    }
}

/// Final encoding step: cap the reply and fall back to SERVFAIL when the
/// response cannot be encoded (never an empty reply).
/// Removes every IPv6 address from a reply: AAAA records in the answer,
/// authority and additional sections. The query itself stays untouched.
fn strip_ipv6(response: &mut Message) {
    response
        .answers
        .retain(|record| !matches!(record.data, RData::AAAA(_)));
    response
        .authorities
        .retain(|record| !matches!(record.data, RData::AAAA(_)));
    response
        .additionals
        .retain(|record| !matches!(record.data, RData::AAAA(_)));
}

/// Transport a DNS reply is encoded for.
///
/// A UDP reply must fit the client's advertised payload size (512 bytes
/// without EDNS0) and is truncated with the TC bit; a TCP stream carries the
/// full message behind its 2-byte length prefix (RFC 7766 §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplyTransport {
    Udp,
    Tcp,
}

/// Bytes-level fast path for a fresh cache hit.
///
/// The cached bytes were encoded by this resolver with the OPT record
/// stripped, so a fresh hit needs only:
///
/// - the transaction id and the request flags patched into the header
///   (RD and CD echoed, RA set), exactly as `cache_response` does on the
///   parsed message;
/// - the question name rewritten in the current request's spelling: the
///   cache key is case-insensitive, and a client that randomizes case
///   (0x20) rejects a reply carrying the first query's spelling;
/// - every record TTL aged by `elapsed` whole seconds (saturating, like
///   `Record::decrement_ttl`);
/// - the current client's OPT record appended and the additional count
///   bumped.
///
/// It returns `None` for anything it cannot reproduce exactly, and the
/// caller takes the parsed path instead: a malformed cached message, an
/// appended OPT that pushes the reply over `limit` (the parsed path
/// truncates with the TC bit), a stale entry (TTLs are rewritten to one
/// second and the refresh needs the parsed request), or - with
/// `strip_ipv6` - any AAAA record, which only the parsed path removes
/// before encoding (a persisted entry may predate the IPv4-only setting).
fn patch_cached_reply(
    cached: &[u8],
    request: &Message,
    elapsed: u32,
    limit: usize,
    strip_ipv6: bool,
) -> Option<Vec<u8>> {
    if cached.len() < 12 {
        return None;
    }
    let mut out = cached.to_vec();
    // Echo the current client's question spelling: the cache key is
    // case-insensitive, so a later query may differ from the stored reply
    // only in case, and clients that randomize the case (0x20) reject a reply
    // that carries the first query's spelling. The name is identical
    // otherwise, so this copies the same bytes back on the common hit.
    echo_question_name(&mut out, request.queries.first()?.name())?;
    out[0..2].copy_from_slice(&request.metadata.id.to_be_bytes());
    let mut flags = u16::from_be_bytes([out[2], out[3]]);
    flags |= 0x0080; // RA: this resolver always offers recursion.
    if request.metadata.recursion_desired {
        flags |= 0x0100;
    } else {
        flags &= !0x0100;
    }
    if request.metadata.checking_disabled {
        flags |= 0x0010;
    } else {
        flags &= !0x0010;
    }
    out[2..4].copy_from_slice(&flags.to_be_bytes());
    if !age_record_ttls(&mut out, elapsed, strip_ipv6) {
        return None;
    }
    if let Some(edns) = &request.edns {
        // Encode the OPT record with hickory's own encoder, the same code
        // `Message::to_vec` runs, so option bytes cannot diverge.
        let mut edns = edns.clone();
        // The parsed path re-derives the high rcode bits from the cached
        // header, which carries only the low four: the emitted OPT has none.
        edns.set_rcode_high(0);
        let opt = Record::from(&edns).to_bytes().ok()?;
        let additionals = u16::from_be_bytes([out[10], out[11]]).checked_add(1)?;
        out[10..12].copy_from_slice(&additionals.to_be_bytes());
        out.extend_from_slice(&opt);
    }
    (out.len() <= limit).then_some(out)
}

/// Copies the label spelling of `name` over the question name of the cached
/// message (which starts at offset 12 and is never compressed in a message
/// this resolver stored). Returns the offset just past that name.
///
/// Only the letter case can differ: the cache key already proved the names
/// equal ignoring case. A structurally different cached name (damaged or
/// foreign bytes) returns `None`, and the caller takes the parsed path.
fn echo_question_name(message: &mut [u8], name: &Name) -> Option<usize> {
    let mut pos = 12usize;
    for label in name.iter() {
        let length = usize::from(*message.get(pos)?);
        if length != label.len() {
            return None;
        }
        let cached = message.get(pos + 1..pos + 1 + length)?;
        if !cached.eq_ignore_ascii_case(label) {
            return None;
        }
        message[pos] = length as u8;
        message[pos + 1..pos + 1 + length].copy_from_slice(label);
        pos += 1 + length;
    }
    (*message.get(pos)? == 0).then_some(pos + 1)
}

/// Ages every record TTL in the encoded `message` by `elapsed` seconds.
///
/// Walks the wire format directly (names may be compressed, so each one is
/// skipped by its label encoding) and returns `false` on anything that does
/// not walk cleanly, leaving the caller to fall back to the parsed path.
/// With `strip_ipv6` an AAAA record also returns `false`: the fast path
/// cannot remove it, the parsed path can. The header counts are trusted only
/// as bounds-checked walk lengths.
fn age_record_ttls(message: &mut [u8], elapsed: u32, strip_ipv6: bool) -> bool {
    let mut pos = 12usize;
    let count = |index: usize| u32::from(u16::from_be_bytes([message[index], message[index + 1]]));
    let questions = count(4);
    let records = count(6) + count(8) + count(10);
    for _ in 0..questions {
        pos = match skip_wire_name(message, pos) {
            Some(next) => next,
            None => return false,
        };
        pos = match pos.checked_add(4) {
            Some(next) if next <= message.len() => next,
            _ => return false,
        };
    }
    for _ in 0..records {
        pos = match skip_wire_name(message, pos) {
            Some(next) => next,
            None => return false,
        };
        let Some(rest) = message.get_mut(pos..pos.saturating_add(10)) else {
            return false;
        };
        // type(2) class(2) ttl(4) rdlen(2)
        let record_type = u16::from_be_bytes([rest[0], rest[1]]);
        if strip_ipv6 && record_type == u16::from(RecordType::AAAA) {
            return false;
        }
        // A TSIG record must stay last on the wire; appending an OPT after it
        // would differ from the parsed path (which emits OPT before the
        // signature), so those leave the whole reply to the parsed path.
        if record_type == 250 {
            return false;
        }
        let ttl = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]);
        rest[4..8].copy_from_slice(&ttl.saturating_sub(elapsed).to_be_bytes());
        let rdlen = usize::from(u16::from_be_bytes([rest[8], rest[9]]));
        pos = match pos.checked_add(10).and_then(|next| next.checked_add(rdlen)) {
            Some(next) if next <= message.len() => next,
            _ => return false,
        };
    }
    true
}

/// End of the (possibly compressed) name starting at `pos`, or `None` when it
/// runs past the message.
fn skip_wire_name(message: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let byte = *message.get(pos)?;
        match byte & 0xC0 {
            // Compression pointer: two bytes end the name.
            0xC0 => return pos.checked_add(2).filter(|&end| end <= message.len()),
            // Length-prefixed label.
            0 => {
                if byte == 0 {
                    return Some(pos + 1);
                }
                pos = pos.checked_add(1 + usize::from(byte))?;
                if pos > message.len() {
                    return None;
                }
            }
            // 0x40/0x80 are not name labels on the wire.
            _ => return None,
        }
    }
}

impl ReplyTransport {
    /// Largest encoded reply this transport can carry for `request`.
    fn reply_limit(self, request: &Message) -> usize {
        match self {
            Self::Udp => reply_limit(request),
            Self::Tcp => MAX_TCP_REPLY,
        }
    }
}

fn finalize(
    request: &Message,
    response: &Message,
    transport: ReplyTransport,
) -> Result<Vec<u8>, DnsError> {
    let limit = transport.reply_limit(request);
    if let Some(bytes) = encode_capped(response, limit) {
        return Ok(bytes);
    }
    let mut servfail = response_for(request);
    servfail.metadata.response_code = ResponseCode::ServFail;
    encode_capped(&servfail, limit)
        .ok_or_else(|| DnsError::Malformed("failed to encode SERVFAIL".into()))
}

#[cfg(test)]
mod tests {
    use std::os::fd::RawFd;
    use std::sync::Arc;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use hickory_proto::op::{Edns, OpCode};
    use hickory_proto::rr::rdata::{SOA, TXT};
    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::protect::{NoopProtector, SharedProtector, SocketProtector};

    fn query(name: &str, record_type: RecordType, id: u16) -> Message {
        let mut message = Message::query();
        message.metadata.id = id;
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(Name::from_ascii(name).unwrap(), record_type));
        message
    }

    fn query_with_edns(name: &str, record_type: RecordType, id: u16, payload: u16) -> Message {
        let mut message = query(name, record_type, id);
        let mut edns = Edns::new();
        edns.set_max_payload(payload);
        message.set_edns(edns);
        message
    }

    fn encode(message: &Message) -> Vec<u8> {
        message.to_vec().unwrap()
    }

    fn decode(bytes: &[u8]) -> Message {
        Message::from_vec(bytes).unwrap()
    }

    fn answer_a(name: &str, ttl: u32, ip: [u8; 4]) -> Record {
        Record::from_rdata(
            Name::from_ascii(name).unwrap(),
            ttl,
            RData::A(A(Ipv4Addr::from(ip))),
        )
    }

    fn reply_to(request: &Message, answers: Vec<Record>) -> Message {
        let mut response = Message::response(request.metadata.id, request.metadata.op_code);
        response.metadata.recursion_available = true;
        response.queries = request.queries.clone();
        response.edns = request.edns.clone();
        response.answers = answers;
        response
    }

    struct MockUpstream {
        addr: SocketAddr,
        queries: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockUpstream {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Spawns a UDP DNS server on localhost. `responder` returns `None` to
    /// stay silent (used by the timeout test).
    async fn mock_upstream<F>(responder: F) -> MockUpstream
    where
        F: Fn(&Message) -> Option<Message> + Send + 'static,
    {
        mock_upstream_with_delay(Duration::ZERO, responder).await
    }

    /// Like [`mock_upstream`], but answers after `delay` so concurrent
    /// callers overlap.
    async fn mock_upstream_with_delay<F>(delay: Duration, responder: F) -> MockUpstream
    where
        F: Fn(&Message) -> Option<Message> + Send + 'static,
    {
        mock_upstream_at("127.0.0.1:0", delay, responder)
            .await
            .expect("bind")
    }

    /// UDP DNS mock on `bind`; `None` when the address is unavailable (the
    /// caller skips, e.g. a host without IPv6).
    async fn mock_upstream_at<F>(bind: &str, delay: Duration, responder: F) -> Option<MockUpstream>
    where
        F: Fn(&Message) -> Option<Message> + Send + 'static,
    {
        let socket = UdpSocket::bind(bind).await.ok()?;
        let addr = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&queries);
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_UPSTREAM_REPLY];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                    break;
                };
                counter.fetch_add(1, Ordering::Relaxed);
                let Ok(request) = Message::from_vec(&buffer[..len]) else {
                    continue;
                };
                if let Some(response) = responder(&request)
                    && let Ok(bytes) = response.to_vec()
                {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let _ = socket.send_to(&bytes, peer).await;
                }
            }
        });
        Some(MockUpstream {
            addr,
            queries,
            task,
        })
    }

    fn resolver(upstreams: Vec<Upstream>, configure: impl FnOnce(&mut DnsConfig)) -> DnsResolver {
        let mut config = DnsConfig {
            upstreams,
            ..DnsConfig::default()
        };
        configure(&mut config);
        DnsResolver::new(config, Arc::new(NoopProtector))
    }

    impl DnsResolver {
        /// Mutable access for tests that tweak a field after construction.
        fn inner_mut(&mut self) -> &mut DnsResolverInner {
            Arc::get_mut(&mut self.inner).expect("test resolver is not shared")
        }
    }

    /// Protector that records every descriptor and can fail on demand.
    #[derive(Debug, Default)]
    struct RecordingProtector {
        fds: Mutex<Vec<RawFd>>,
        failure: Option<String>,
    }

    impl RecordingProtector {
        fn failing(message: &str) -> Self {
            Self {
                fds: Mutex::new(Vec::new()),
                failure: Some(message.to_string()),
            }
        }

        fn fds(&self) -> Vec<RawFd> {
            self.fds.lock().expect("protector lock").clone()
        }
    }

    impl SocketProtector for RecordingProtector {
        fn protect(&self, fd: RawFd) -> Result<(), ProtectError> {
            self.fds.lock().expect("protector lock").push(fd);
            match &self.failure {
                Some(message) => Err(ProtectError::new(fd, message.clone())),
                None => Ok(()),
            }
        }
    }

    async fn closed_port() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.local_addr().unwrap()
    }

    #[tokio::test]
    async fn hosts_answer_a() {
        let resolver = resolver(vec![], |config| {
            config.hosts.insert(
                "Example.COM.".into(),
                vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            );
        });
        let reply = resolver
            .resolve(&encode(&query("example.com", RecordType::A, 7)))
            .await
            .unwrap();
        let message = decode(&reply);
        assert_eq!(message.metadata.id, 7);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(message.answers.len(), 1);
        match &message.answers[0].data {
            RData::A(address) => assert_eq!(address.0, Ipv4Addr::new(1, 2, 3, 4)),
            other => panic!("unexpected answer: {other:?}"),
        }
    }

    #[tokio::test]
    async fn hosts_aaaa_without_v6_is_nodata() {
        let resolver = resolver(vec![], |config| {
            config.hosts.insert(
                "example.com".into(),
                vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            );
        });
        let reply = resolver
            .resolve(&encode(&query("example.com", RecordType::AAAA, 1)))
            .await
            .unwrap();
        let message = decode(&reply);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty());
    }

    fn answer_aaaa(name: &str, ttl: u32, ip: Ipv6Addr) -> Record {
        Record::from_rdata(Name::from_ascii(name).unwrap(), ttl, RData::AAAA(AAAA(ip)))
    }

    #[tokio::test]
    async fn aaaa_query_is_answered_empty_and_never_sent_upstream_when_ipv6_is_off() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_aaaa("example.com", 60, Ipv6Addr::LOCALHOST)],
            ))
        })
        .await;
        let queries = Arc::clone(&upstream.queries);
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.ipv6 = false;
        });
        let reply = resolver
            .resolve(&encode(&query("example.com", RecordType::AAAA, 3)))
            .await
            .unwrap();
        let message = decode(&reply);
        assert_eq!(message.metadata.id, 3);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(message.answers.is_empty(), "no AAAA may reach the app");
        assert_eq!(
            queries.load(Ordering::Relaxed),
            0,
            "the AAAA query must not reach the upstream"
        );
    }

    #[tokio::test]
    async fn aaaa_answer_passes_when_ipv6_is_on() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_aaaa("example.com", 60, Ipv6Addr::LOCALHOST)],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let reply = resolver
            .resolve(&encode(&query("example.com", RecordType::AAAA, 4)))
            .await
            .unwrap();
        let message = decode(&reply);
        assert_eq!(message.answers.len(), 1);
        assert!(matches!(message.answers[0].data, RData::AAAA(_)));
    }

    #[tokio::test]
    async fn ipv6_glue_is_stripped_from_a_reply_when_ipv6_is_off() {
        let upstream = mock_upstream(|request| {
            let mut response = reply_to(request, vec![answer_a("example.com", 60, [1, 2, 3, 4])]);
            response
                .additionals
                .push(answer_aaaa("ns.example.com", 60, Ipv6Addr::LOCALHOST));
            Some(response)
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.ipv6 = false;
        });
        let reply = resolver
            .resolve(&encode(&query("example.com", RecordType::A, 5)))
            .await
            .unwrap();
        let message = decode(&reply);
        assert_eq!(message.answers.len(), 1, "the A answer stays");
        assert!(message.additionals.is_empty(), "no AAAA glue");
    }

    #[tokio::test]
    async fn ipv6_upstream_resolves_a_and_aaaa() {
        let Some(upstream) = mock_upstream_at("[::1]:0", Duration::ZERO, |request| {
            let question = request.queries.first().expect("question");
            let name = question.name().to_utf8();
            let answers = match question.query_type() {
                RecordType::AAAA => vec![answer_aaaa(&name, 60, Ipv6Addr::LOCALHOST)],
                _ => vec![answer_a(&name, 60, [192, 0, 2, 1])],
            };
            Some(reply_to(request, answers))
        })
        .await
        else {
            return;
        };
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let a = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .expect("A over an IPv6 upstream"),
        );
        assert_eq!(first_a(&a), Some(Ipv4Addr::new(192, 0, 2, 1)));
        let aaaa = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::AAAA, 2)))
                .await
                .expect("AAAA over an IPv6 upstream"),
        );
        assert!(matches!(aaaa.answers[0].data, RData::AAAA(_)));
    }

    /// An AAAA-only name: the A question comes back empty and the IPv6 answer
    /// is the one the routing lookup must return. The upstream is IPv4, so
    /// this also proves AAAA resolution does not depend on the host's own
    /// IPv6 connectivity.
    #[tokio::test]
    async fn aaaa_only_name_resolves_over_a_v4_upstream() {
        let upstream = mock_upstream(|request| {
            let question = request.queries.first().expect("question");
            let answers = match question.query_type() {
                RecordType::AAAA => vec![answer_aaaa(
                    &question.name().to_utf8(),
                    60,
                    Ipv6Addr::LOCALHOST,
                )],
                _ => Vec::new(),
            };
            Some(reply_to(request, answers))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        assert_eq!(
            resolver.lookup_routing("v6only.example").await,
            vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]
        );
    }

    /// With IPv6 off (the tunnel is IPv4-only) the routing lookup must not
    /// return IPv6 addresses from the hosts table: the query pipeline already
    /// suppresses AAAA, hosts used to bypass that.
    #[tokio::test]
    async fn lookup_routing_honors_the_ipv6_switch() {
        let resolver = resolver(vec![], |config| {
            config.ipv6 = false;
            config.hosts.insert(
                "example.com".into(),
                vec![
                    IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                ],
            );
        });
        assert_eq!(
            resolver.lookup_routing("example.com").await,
            vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
        );
    }

    /// A routing lookup is internal, not a UDP client: the 512-byte client
    /// reply cap must not silently truncate a large address answer to nothing
    /// (an IP rule would then never see the resolved address).
    #[tokio::test]
    async fn lookup_routing_sees_every_address_of_a_large_answer() {
        let upstream = mock_upstream(|request| {
            let question = request.queries.first().expect("question");
            let name = question.name().clone();
            let answers = match question.query_type() {
                RecordType::A => (0..40u8)
                    .map(|i| {
                        Record::from_rdata(
                            name.clone(),
                            60,
                            RData::A(A(Ipv4Addr::new(10, 0, 0, i))),
                        )
                    })
                    .collect(),
                _ => Vec::new(),
            };
            Some(reply_to(request, answers))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let addresses = resolver.lookup_routing("big.example").await;
        assert_eq!(
            addresses.len(),
            40,
            "the internal lookup lost addresses: {addresses:?}"
        );
    }

    /// Host name bootstrap of a DoH server: when the A question errors (e.g.
    /// SERVFAIL from a resolver that cannot answer it), AAAA must still be
    /// tried - an IPv6-only DoH server is otherwise unreachable.
    #[tokio::test]
    async fn bootstrap_falls_back_to_aaaa_when_the_a_query_fails() {
        let plain = mock_upstream(|request| {
            let question = request.queries.first().expect("question");
            match question.query_type() {
                RecordType::A => {
                    let mut response = reply_to(request, Vec::new());
                    response.metadata.response_code = ResponseCode::ServFail;
                    Some(response)
                }
                _ => Some(reply_to(
                    request,
                    vec![answer_aaaa(
                        &question.name().to_utf8(),
                        60,
                        Ipv6Addr::LOCALHOST,
                    )],
                )),
            }
        })
        .await;
        let client = DohClient::new(
            &[Upstream::doh(
                Url::parse("https://doh.test/dns-query").expect("URL"),
            )],
            Arc::new(NoopProtector),
        )
        .expect("DoH client");
        let addresses = client
            .bootstrap_from(plain.addr, "doh.test")
            .await
            .expect("AAAA fallback after a failed A query");
        assert_eq!(addresses, vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]);
    }

    #[tokio::test]
    async fn cache_serves_repeated_query_from_memory() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let query = encode(&query("example.com", RecordType::A, 1));
        resolver.resolve(&query).await.unwrap();
        resolver.resolve(&query).await.unwrap();
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn cache_entry_expires() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.ttl_max = Duration::from_millis(20);
        });
        let query = encode(&query("example.com", RecordType::A, 1));
        resolver.resolve(&query).await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        resolver.resolve(&query).await.unwrap();
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 2);
    }

    /// Xray-style negative caching: NXDOMAIN is cached, and (like Xray) the
    /// TTL comes from the answer section only - the SOA is parsed but ignored.
    #[tokio::test]
    async fn negative_answer_is_cached() {
        let upstream = mock_upstream(|request| {
            let mut response = reply_to(request, vec![]);
            response.metadata.response_code = ResponseCode::NXDomain;
            response.add_authority(Record::from_rdata(
                Name::from_ascii("example.com").unwrap(),
                30,
                RData::SOA(SOA::new(
                    Name::from_ascii("ns.example.com").unwrap(),
                    Name::from_ascii("hostmaster.example.com").unwrap(),
                    1,
                    3600,
                    600,
                    86400,
                    30,
                )),
            ));
            Some(response)
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let query = encode(&query("missing.example.com", RecordType::A, 1));
        let first = decode(&resolver.resolve(&query).await.unwrap());
        let second = decode(&resolver.resolve(&query).await.unwrap());
        assert_eq!(first.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(second.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn cache_ttl_follows_xray() {
        let resolver = resolver(vec![], |_| {});
        let mut response = Message::response(1, OpCode::Query);
        response.metadata.response_code = ResponseCode::NXDomain;
        // No answer record: Xray's 300 s default.
        assert_eq!(resolver.answer_ttl(&response), Duration::from_secs(300));
        // The SOA is ignored by Xray; only answer TTLs count.
        response.add_authority(Record::from_rdata(
            Name::from_ascii("example.com").unwrap(),
            10,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.com").unwrap(),
                Name::from_ascii("hostmaster.example.com").unwrap(),
                1,
                3600,
                600,
                86400,
                30,
            )),
        ));
        assert_eq!(resolver.answer_ttl(&response), Duration::from_secs(300));
        // The smallest answer TTL wins, and a zero TTL counts as one second.
        response.metadata.response_code = ResponseCode::NoError;
        response.add_answer(answer_a("example.com", 0, [1, 2, 3, 4]));
        response.add_answer(answer_a("example.com", 120, [1, 2, 3, 5]));
        assert_eq!(resolver.answer_ttl(&response), Duration::from_secs(1));
        response.answers.clear();
        response.add_answer(answer_a("example.com", 120, [1, 2, 3, 4]));
        assert_eq!(resolver.answer_ttl(&response), Duration::from_secs(120));
    }

    #[tokio::test]
    async fn falls_back_on_upstream_error() {
        let dead = closed_port().await;
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [5, 6, 7, 8])],
            ))
        })
        .await;
        let resolver = resolver(
            vec![Upstream::plain(dead), Upstream::plain(upstream.addr)],
            |_| {},
        );
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
    }

    /// T332/D2: with every upstream permit held, a serial attempt must give
    /// up at its own deadline instead of waiting for a permit indefinitely.
    #[tokio::test(start_paused = true)]
    async fn serial_query_times_out_while_waiting_for_an_upstream_permit() {
        let upstream = Upstream::plain("127.0.0.1:9".parse().expect("addr"));
        let resolver = resolver(vec![upstream.clone()], |_| {});
        // Hold every permit: the queued attempt can never start.
        let _held: Vec<_> = (0..MAX_CONCURRENT_UPSTREAMS)
            .map(|_| {
                Arc::clone(&resolver.inner.upstream_limit)
                    .try_acquire_owned()
                    .expect("a free permit")
            })
            .collect();
        let message = query("queued.example.com", RecordType::A, 7);
        let bytes = encode(&message);
        let question = message.queries[0].clone();
        let started = Instant::now();
        // The outer guard turns a regression (waiting forever) into a failure
        // instead of a hung test.
        let result = tokio::time::timeout(
            MAX_TOTAL_UPSTREAM_TIMEOUT * 2,
            resolver.query_serial(&bytes, &message, &question, std::iter::once(&upstream)),
        )
        .await;
        assert!(
            matches!(result, Ok(Err(DnsError::Timeout))),
            "queued serial query must time out by itself, got {result:?}"
        );
        assert!(
            started.elapsed() <= MAX_TOTAL_UPSTREAM_TIMEOUT,
            "the permit wait outlived the chain budget: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn falls_back_on_upstream_timeout() {
        let silent = mock_upstream(|_| None).await;
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [5, 6, 7, 8])],
            ))
        })
        .await;
        let mut resolver = resolver(
            vec![Upstream::plain(silent.addr), Upstream::plain(upstream.addr)],
            |_| {},
        );
        resolver.inner_mut().upstream_timeout = Duration::from_millis(50);
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(reply.answers.len(), 1);
    }

    #[tokio::test]
    async fn malformed_packet_is_an_error() {
        let resolver = resolver(vec![], |_| {});
        assert!(matches!(
            resolver.resolve(b"definitely not dns").await,
            Err(DnsError::Malformed(_))
        ));
        assert!(resolver.resolve(&[]).await.is_err());
    }

    #[tokio::test]
    async fn non_address_type_is_proxied() {
        let upstream = mock_upstream(|request| {
            let mut response = reply_to(request, vec![]);
            response.add_answer(Record::from_rdata(
                request.queries[0].name().clone(),
                30,
                RData::TXT(
                    TXT::try_new(["hello".as_bytes().to_vec().into_boxed_slice()].into_iter())
                        .unwrap(),
                ),
            ));
            Some(response)
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        for _ in 0..2 {
            let reply = decode(
                &resolver
                    .resolve(&encode(&query("example.com", RecordType::TXT, 9)))
                    .await
                    .unwrap(),
            );
            assert_eq!(reply.metadata.id, 9);
            assert_eq!(reply.answers.len(), 1);
        }
        // Non-address types are proxied, not cached.
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn cache_evicts_least_recently_used() {
        let upstream = mock_upstream(|request| {
            let name = request.queries[0].name().to_utf8();
            Some(reply_to(request, vec![answer_a(&name, 60, [1, 2, 3, 4])]))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.cache_capacity = 2;
        });
        for name in [
            "a.example.com",
            "b.example.com",
            "a.example.com", // touch a, b is now the LRU entry
            "c.example.com", // evicts b
            "b.example.com", // miss again
        ] {
            resolver
                .resolve(&encode(&query(name, RecordType::A, 1)))
                .await
                .unwrap();
        }
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 4);
    }

    #[tokio::test]
    async fn concurrent_identical_queries_share_one_upstream_query() {
        let upstream = mock_upstream_with_delay(Duration::from_millis(50), |request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = Arc::new(resolver(vec![Upstream::plain(upstream.addr)], |_| {}));
        let query = encode(&query("example.com", RecordType::A, 1));
        let mut tasks = Vec::new();
        for _ in 0..50 {
            let resolver = Arc::clone(&resolver);
            let query = query.clone();
            tasks.push(tokio::spawn(async move {
                resolver.resolve(&query).await.unwrap()
            }));
        }
        for task in tasks {
            let reply = decode(&task.await.unwrap());
            assert_eq!(reply.answers.len(), 1);
        }
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn concurrent_queries_keep_their_own_ids() {
        let upstream = mock_upstream_with_delay(Duration::from_millis(50), |request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = Arc::new(resolver(vec![Upstream::plain(upstream.addr)], |_| {}));
        let first = {
            let resolver = Arc::clone(&resolver);
            tokio::spawn(async move {
                resolver
                    .resolve(&encode(&query("example.com", RecordType::A, 1)))
                    .await
                    .unwrap()
            })
        };
        let second = {
            let resolver = Arc::clone(&resolver);
            tokio::spawn(async move {
                resolver
                    .resolve(&encode(&query("example.com", RecordType::A, 2)))
                    .await
                    .unwrap()
            })
        };
        assert_eq!(decode(&first.await.unwrap()).metadata.id, 1);
        assert_eq!(decode(&second.await.unwrap()).metadata.id, 2);
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn cancelled_leader_does_not_wedge_the_name() {
        let upstream = mock_upstream_with_delay(Duration::from_millis(100), |request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = Arc::new(resolver(vec![Upstream::plain(upstream.addr)], |_| {}));
        let query = encode(&query("example.com", RecordType::A, 1));
        let cancelled =
            tokio::time::timeout(Duration::from_millis(20), resolver.resolve(&query)).await;
        assert!(cancelled.is_err(), "leader must be cancelled");

        // A new request for the same name must complete instead of waiting
        // forever on the stale in-flight entry.
        let reply = tokio::time::timeout(Duration::from_secs(5), resolver.resolve(&query))
            .await
            .expect("retry must not hang")
            .unwrap();
        assert_eq!(decode(&reply).answers.len(), 1);
        assert!(upstream.queries.load(Ordering::Relaxed) <= 2);
    }

    #[tokio::test]
    async fn follower_recovers_when_leader_is_aborted() {
        let upstream = mock_upstream_with_delay(Duration::from_millis(100), |request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = Arc::new(resolver(vec![Upstream::plain(upstream.addr)], |_| {}));
        let query = encode(&query("example.com", RecordType::A, 1));

        let leader = {
            let resolver = Arc::clone(&resolver);
            let query = query.clone();
            tokio::spawn(async move { resolver.resolve(&query).await })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        let follower = {
            let resolver = Arc::clone(&resolver);
            let query = query.clone();
            tokio::spawn(async move { resolver.resolve(&query).await })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        leader.abort();

        let reply = tokio::time::timeout(Duration::from_secs(5), follower)
            .await
            .expect("follower must not hang on the dead leader")
            .unwrap()
            .unwrap();
        assert_eq!(decode(&reply).answers.len(), 1);
    }

    #[tokio::test]
    async fn responses_with_foreign_id_or_question_are_ignored() {
        let wrong_id = mock_upstream(|request| {
            let mut response = reply_to(request, vec![answer_a("example.com", 60, [6, 6, 6, 6])]);
            response.metadata.id = response.metadata.id.wrapping_add(1);
            Some(response)
        })
        .await;
        let mut wrong_id_resolver = resolver(vec![Upstream::plain(wrong_id.addr)], |_| {});
        wrong_id_resolver.inner_mut().upstream_timeout = Duration::from_millis(50);
        let reply = decode(
            &wrong_id_resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert!(reply.answers.is_empty());

        let wrong_question = mock_upstream(|request| {
            let mut response = reply_to(request, vec![answer_a("example.com", 60, [6, 6, 6, 6])]);
            if let Some(question) = response.queries.first_mut() {
                question.set_name(Name::from_ascii("evil.example.com").unwrap());
            }
            Some(response)
        })
        .await;
        let mut wrong_question_resolver =
            resolver(vec![Upstream::plain(wrong_question.addr)], |_| {});
        wrong_question_resolver.inner_mut().upstream_timeout = Duration::from_millis(50);
        let reply = decode(
            &wrong_question_resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn cache_hit_echoes_current_edns() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let first = decode(
            &resolver
                .resolve(&encode(&query_with_edns(
                    "example.com",
                    RecordType::A,
                    1,
                    1232,
                )))
                .await
                .unwrap(),
        );
        let second = decode(
            &resolver
                .resolve(&encode(&query_with_edns(
                    "example.com",
                    RecordType::A,
                    2,
                    4096,
                )))
                .await
                .unwrap(),
        );
        assert_eq!(first.edns.map(|edns| edns.max_payload()), Some(1232));
        assert_eq!(second.edns.map(|edns| edns.max_payload()), Some(4096));
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn cache_separates_by_query_type() {
        let upstream = mock_upstream(|request| {
            let name = request.queries[0].name().clone();
            let answer = match request.queries[0].query_type() {
                RecordType::AAAA => {
                    Record::from_rdata(name, 60, RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)))
                }
                _ => answer_a("example.com", 60, [1, 2, 3, 4]),
            };
            Some(reply_to(request, vec![answer]))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let a = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        let aaaa = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::AAAA, 2)))
                .await
                .unwrap(),
        );
        assert!(matches!(a.answers[0].data, RData::A(_)));
        assert!(matches!(aaaa.answers[0].data, RData::AAAA(_)));
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn edns0_is_forwarded_and_echoed() {
        let saw_edns = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&saw_edns);
        let upstream = mock_upstream(move |request| {
            flag.store(request.edns.is_some(), Ordering::Relaxed);
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let reply = decode(
            &resolver
                .resolve(&encode(&query_with_edns(
                    "example.com",
                    RecordType::A,
                    1,
                    1232,
                )))
                .await
                .unwrap(),
        );
        assert!(saw_edns.load(Ordering::Relaxed));
        assert_eq!(reply.edns.map(|edns| edns.max_payload()), Some(1232));
    }

    #[tokio::test]
    async fn edns0_is_attached_to_synthesized_answers() {
        let resolver = resolver(vec![], |config| {
            config.hosts.insert(
                "example.com".into(),
                vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            );
        });
        let reply = decode(
            &resolver
                .resolve(&encode(&query_with_edns(
                    "example.com",
                    RecordType::A,
                    1,
                    4096,
                )))
                .await
                .unwrap(),
        );
        assert_eq!(reply.edns.map(|edns| edns.max_payload()), Some(4096));
    }

    #[tokio::test]
    async fn oversized_response_is_truncated_with_tc() {
        let upstream = mock_upstream(|request| {
            let name = request.queries[0].name().clone();
            let answers = (0..25)
                .map(|_| {
                    Record::from_rdata(
                        name.clone(),
                        60,
                        RData::TXT(
                            TXT::try_new(std::iter::once(
                                "x".repeat(200).as_bytes().to_vec().into_boxed_slice(),
                            ))
                            .unwrap(),
                        ),
                    )
                })
                .collect();
            Some(reply_to(request, answers))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let reply = resolver
            .resolve(&encode(&query_with_edns(
                "example.com",
                RecordType::TXT,
                1,
                4096,
            )))
            .await
            .unwrap();
        assert!(reply.len() <= MAX_REPLY);
        let message = decode(&reply);
        assert!(message.metadata.truncation);
        assert_eq!(message.metadata.id, 1);
    }

    #[tokio::test]
    async fn tcp_response_is_not_truncated() {
        let upstream = mock_upstream(|request| {
            let name = request.queries[0].name().clone();
            let answers = (0..25)
                .map(|_| {
                    Record::from_rdata(
                        name.clone(),
                        60,
                        RData::TXT(
                            TXT::try_new(std::iter::once(
                                "x".repeat(200).as_bytes().to_vec().into_boxed_slice(),
                            ))
                            .unwrap(),
                        ),
                    )
                })
                .collect();
            Some(reply_to(request, answers))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let query = encode(&query_with_edns("example.com", RecordType::TXT, 1, 4096));
        let udp = decode(&resolver.resolve(&query).await.unwrap());
        assert!(
            udp.metadata.truncation,
            "UDP truncates the oversized answer"
        );
        let reply = resolver.resolve_tcp(&query).await.unwrap();
        assert!(reply.len() > MAX_REPLY, "TCP carries the whole answer");
        let message = decode(&reply);
        assert!(!message.metadata.truncation);
        assert_eq!(message.answers.len(), 25);
        assert_eq!(message.metadata.id, 1);
    }

    #[tokio::test]
    async fn cache_hit_keeps_the_new_query_id() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let mut first_query = query("example.com", RecordType::A, 1);
        first_query.metadata.checking_disabled = true;
        let mut second_query = query("example.com", RecordType::A, 2);
        second_query.metadata.checking_disabled = true;
        let first = decode(&resolver.resolve(&encode(&first_query)).await.unwrap());
        let second = decode(&resolver.resolve(&encode(&second_query)).await.unwrap());
        assert_eq!(first.metadata.id, 1);
        assert_eq!(second.metadata.id, 2);
        // The CD bit of the request is copied onto the cached response.
        assert!(second.metadata.checking_disabled);
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn handle_packet_swaps_addresses() {
        let resolver = resolver(vec![], |config| {
            config.hosts.insert(
                "example.com".into(),
                vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            );
        });
        let meta = UdpMeta {
            src: "10.0.0.2:5555".parse().unwrap(),
            dst: "10.111.222.2:53".parse().unwrap(),
        };
        let (reply_meta, reply) = resolver
            .handle_packet(meta, &encode(&query("example.com", RecordType::A, 3)))
            .await
            .unwrap();
        assert_eq!(reply_meta.src, meta.dst);
        assert_eq!(reply_meta.dst, meta.src);
        assert_eq!(decode(&reply).metadata.id, 3);
    }

    #[tokio::test]
    async fn handle_packet_ignores_other_ports() {
        let resolver = resolver(vec![], |_| {});
        let meta = UdpMeta {
            src: "10.0.0.2:5555".parse().unwrap(),
            dst: "10.0.0.1:443".parse().unwrap(),
        };
        assert!(
            resolver
                .handle_packet(meta, &encode(&query("example.com", RecordType::A, 3)))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn servfail_when_every_upstream_fails() {
        let dead = closed_port().await;
        let resolver = resolver(vec![Upstream::plain(dead)], |_| {});
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(reply.metadata.id, 1);
    }

    #[tokio::test]
    async fn tcp_servfail_when_every_upstream_fails() {
        let dead = closed_port().await;
        let resolver = resolver(vec![Upstream::plain(dead)], |_| {});
        let reply = decode(
            &resolver
                .resolve_tcp(&encode(&query("example.com", RecordType::A, 2)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(reply.metadata.id, 2);
    }

    #[tokio::test]
    async fn tcp_rejects_a_message_that_is_not_a_query() {
        let resolver = resolver(vec![], |_| {});
        let mut response = query("example.com", RecordType::A, 3);
        response.metadata.message_type = MessageType::Response;
        assert!(matches!(
            resolver.resolve_tcp(&encode(&response)).await,
            Err(DnsError::Malformed(_))
        ));
    }

    /// One HTTP request seen by the DoH mock.
    #[derive(Debug, Clone)]
    struct DohRequest {
        method: String,
        path: String,
        host: Option<String>,
        content_type: Option<String>,
        body: Vec<u8>,
    }

    /// HTTP reply the DoH mock sends.
    #[derive(Debug, Clone)]
    struct DohReply {
        status: u16,
        content_type: Option<String>,
        /// `Location` header (used by the redirect test).
        location: Option<String>,
        body: Vec<u8>,
        /// Delay before the status line and headers.
        delay: Duration,
        /// Delay between the headers and the body.
        body_delay: Duration,
        /// Send the body with `Transfer-Encoding: chunked` instead of a
        /// `Content-Length` header.
        chunked: bool,
        /// Close the connection right after this reply (h1 branch):
        /// simulates a server dropping an idle keep-alive connection.
        close_after: bool,
        /// Send this `Content-Length` instead of the body length (a lying
        /// server, used by the oversized-header test).
        content_length: Option<usize>,
    }

    impl DohReply {
        /// A well-formed RFC 8484 reply carrying `body`.
        fn dns(body: Vec<u8>) -> Self {
            Self {
                status: 200,
                content_type: Some(DOH_CONTENT_TYPE.into()),
                location: None,
                body,
                delay: Duration::ZERO,
                body_delay: Duration::ZERO,
                chunked: false,
                close_after: false,
                content_length: None,
            }
        }
    }

    struct MockDoh {
        url: Url,
        cert: CertificateDer<'static>,
        connections: Arc<AtomicUsize>,
        requests: Arc<StdMutex<Vec<DohRequest>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl MockDoh {
        fn requests(&self) -> Vec<DohRequest> {
            self.requests
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    impl Drop for MockDoh {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Spawns a local HTTPS server speaking just enough HTTP/1.1 for DoH.
    /// `responder` decides the status, content type, body and delay.
    async fn mock_doh<F>(responder: F) -> MockDoh
    where
        F: Fn(&DohRequest) -> DohReply + Send + Sync + 'static,
    {
        mock_doh_named("127.0.0.1", responder).await
    }

    /// Like [`mock_doh`], but the certificate is issued for the DNS `name`.
    async fn mock_doh_named<F>(name: &str, responder: F) -> MockDoh
    where
        F: Fn(&DohRequest) -> DohReply + Send + Sync + 'static,
    {
        mock_doh_named_stallable(name, responder).await.0
    }

    /// Like [`mock_doh`], but the returned flag can make the server stop
    /// reading its HTTP/2 connection (`true`): the peer goes silent without a
    /// FIN/RST, which is exactly the state only a PING can detect. `false`
    /// resumes service.
    async fn mock_doh_stallable<F>(responder: F) -> (MockDoh, Arc<AtomicBool>)
    where
        F: Fn(&DohRequest) -> DohReply + Send + Sync + 'static,
    {
        mock_doh_named_stallable("127.0.0.1", responder).await
    }

    async fn mock_doh_named_stallable<F>(name: &str, responder: F) -> (MockDoh, Arc<AtomicBool>)
    where
        F: Fn(&DohRequest) -> DohReply + Send + Sync + 'static,
    {
        mock_doh_at("127.0.0.1:0", "127.0.0.1", name, responder)
            .await
            .expect("bind")
    }

    /// [`mock_doh_named_stallable`] on an explicit bind address; the URL uses
    /// `url_host` (which must match the certificate name for TLS to verify)
    /// and `cert_name` is the certificate's DNS name. `None` when `bind` is
    /// unavailable (the caller skips, e.g. no IPv6).
    async fn mock_doh_at<F>(
        bind: &str,
        url_host: &str,
        cert_name: &str,
        responder: F,
    ) -> Option<(MockDoh, Arc<AtomicBool>)>
    where
        F: Fn(&DohRequest) -> DohReply + Send + Sync + 'static,
    {
        let certified = rcgen::generate_simple_self_signed(vec![cert_name.to_owned()])
            .expect("generate certificate");
        let cert = certified.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .expect("valid server certificate");
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let listener = TcpListener::bind(bind).await.ok()?;
        let addr = listener.local_addr().expect("local addr");
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let responder = Arc::new(responder);
        let stall = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn({
            let connections = Arc::clone(&connections);
            let requests = Arc::clone(&requests);
            let stall = Arc::clone(&stall);
            async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    connections.fetch_add(1, Ordering::Relaxed);
                    // No Nagle delay on the mock side: a 40 ms delayed-ACK
                    // stall per request would swamp the client-side numbers
                    // the T240 bench measures.
                    let _ = tcp.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let responder = Arc::clone(&responder);
                    let requests = Arc::clone(&requests);
                    let stall = Arc::clone(&stall);
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        if tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice()) {
                            serve_mock_h2(Stallable::new(tls, stall), responder, requests).await;
                            return;
                        }
                        while let Some((head, body)) = read_http_request(&mut tls).await {
                            let request = parse_doh_request(&head, body);
                            requests
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .push(request.clone());
                            let reply = responder(&request);
                            if !reply.delay.is_zero() {
                                tokio::time::sleep(reply.delay).await;
                            }
                            if write_http_head(&mut tls, &reply).await.is_err() {
                                return;
                            }
                            if !reply.body_delay.is_zero() {
                                tokio::time::sleep(reply.body_delay).await;
                            }
                            if write_http_body(&mut tls, &reply).await.is_err() {
                                return;
                            }
                            if reply.close_after {
                                return;
                            }
                        }
                    });
                }
            }
        });
        Some((
            MockDoh {
                url: Url::parse(&format!("https://{url_host}:{}/dns-query", addr.port()))
                    .expect("mock URL"),
                cert,
                connections,
                requests,
                task,
            },
            stall,
        ))
    }

    async fn read_http_request<S>(stream: &mut S) -> Option<(String, Vec<u8>)>
    where
        S: AsyncRead + Unpin,
    {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let read = stream.read(&mut chunk).await.ok()?;
            if read == 0 {
                return None;
            }
            buffer.extend_from_slice(&chunk[..read]);
            let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
            let mut content_length = 0;
            for line in head.lines() {
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                    && let Ok(length) = value.trim().parse::<usize>()
                {
                    content_length = length;
                }
            }
            let mut body = buffer[end + 4..].to_vec();
            while body.len() < content_length {
                let read = stream.read(&mut chunk).await.ok()?;
                if read == 0 {
                    return None;
                }
                body.extend_from_slice(&chunk[..read]);
            }
            body.truncate(content_length);
            return Some((head, body));
        }
    }

    fn parse_doh_request(head: &str, body: Vec<u8>) -> DohRequest {
        let mut lines = head.lines();
        let request_line = lines.next().unwrap_or_default();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_owned();
        let path = parts.next().unwrap_or_default().to_owned();
        let mut content_type = None;
        let mut host = None;
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-type") {
                    content_type = Some(value.trim().to_owned());
                }
                if name.eq_ignore_ascii_case("host") {
                    host = Some(value.trim().to_owned());
                }
            }
        }
        DohRequest {
            method,
            path,
            host,
            content_type,
            body,
        }
    }

    async fn write_http_head<S>(stream: &mut S, reply: &DohReply) -> std::io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        let reason = match reply.status {
            200 => "OK",
            307 => "Temporary Redirect",
            500 => "Internal Server Error",
            _ => "Error",
        };
        let mut head = format!("HTTP/1.1 {} {}\r\n", reply.status, reason);
        if let Some(content_type) = &reply.content_type {
            head.push_str(&format!("Content-Type: {content_type}\r\n"));
        }
        if let Some(location) = &reply.location {
            head.push_str(&format!("Location: {location}\r\n"));
        }
        if reply.chunked {
            head.push_str("Transfer-Encoding: chunked\r\n");
        } else {
            let length = reply.content_length.unwrap_or(reply.body.len());
            head.push_str(&format!("Content-Length: {length}\r\n"));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).await
    }

    async fn write_http_body<S>(stream: &mut S, reply: &DohReply) -> std::io::Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        if !reply.chunked {
            return stream.write_all(&reply.body).await;
        }
        // Two data chunks, then the terminating zero-length chunk.
        let middle = reply.body.len() / 2;
        for part in [&reply.body[..middle], &reply.body[middle..]] {
            if part.is_empty() {
                continue;
            }
            stream
                .write_all(format!("{:x}\r\n", part.len()).as_bytes())
                .await?;
            stream.write_all(part).await?;
            stream.write_all(b"\r\n").await?;
        }
        stream.write_all(b"0\r\n\r\n").await
    }

    /// TLS stream wrapper that stops reading and writing while `stall` is set.
    ///
    /// The h2 server keeps polling its connection normally (so this costs one
    /// atomic load per poll in the steady state), but no byte of the client's
    /// PING ever leaves the socket buffer: the peer looks vanished without a
    /// FIN/RST. Waking after `false` is not needed by the test - the stalled
    /// connection is abandoned and the client redials a new one.
    struct Stallable<S> {
        inner: S,
        stall: Arc<AtomicBool>,
    }

    impl<S> Stallable<S> {
        fn new(inner: S, stall: Arc<AtomicBool>) -> Self {
            Self { inner, stall }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for Stallable<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.stall.load(Ordering::Acquire) {
                return std::task::Poll::Pending;
            }
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Stallable<S> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            data: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if self.stall.load(Ordering::Acquire) {
                return std::task::Poll::Pending;
            }
            std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// Serves one negotiated-h2 mock connection: a task per stream, so
    /// parallel client streams really do overlap on one connection.
    async fn serve_mock_h2<S, F>(
        tls: S,
        responder: Arc<F>,
        requests: Arc<StdMutex<Vec<DohRequest>>>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Fn(&DohRequest) -> DohReply + Send + Sync + 'static,
    {
        let Ok(mut connection) = h2::server::handshake(tls).await else {
            return;
        };
        while let Some(accepted) = connection.accept().await {
            let Ok((request, respond)) = accepted else {
                continue;
            };
            let responder = Arc::clone(&responder);
            let requests = Arc::clone(&requests);
            tokio::spawn(async move {
                let (parts, mut recv_stream) = request.into_parts();
                // Real DoH frontends reject a POST over h2 without an
                // explicit Content-Length (observed: 400 from 1.1.1.1,
                // PROTOCOL_ERROR from dns.google), so the mock does too:
                // otherwise a client regression hides behind a lenient mock.
                if !parts.headers.contains_key(http::header::CONTENT_LENGTH) {
                    let mut respond = respond;
                    let mut response = http::Response::new(());
                    *response.status_mut() = http::StatusCode::BAD_REQUEST;
                    let _ = respond.send_response(response, true);
                    return;
                }
                let mut body = Vec::new();
                while let Some(chunk) = recv_stream.data().await {
                    let Ok(chunk) = chunk else { return };
                    let len = chunk.len();
                    body.extend_from_slice(&chunk);
                    let _ = recv_stream.flow_control().release_capacity(len);
                }
                let header = |name: &str| {
                    parts
                        .headers
                        .get(name)
                        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
                };
                let doh_request = DohRequest {
                    method: parts.method.as_str().to_owned(),
                    path: parts
                        .uri
                        .path_and_query()
                        .map_or("/", |pq| pq.as_str())
                        .to_owned(),
                    host: header("host").or_else(|| header("authority")),
                    content_type: header("content-type"),
                    body,
                };
                requests
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(doh_request.clone());
                let reply = responder(&doh_request);
                if !reply.delay.is_zero() {
                    tokio::time::sleep(reply.delay).await;
                }
                let mut response = http::Response::new(());
                *response.status_mut() =
                    http::StatusCode::from_u16(reply.status).unwrap_or(http::StatusCode::OK);
                if let Some(content_type) = &reply.content_type
                    && let Ok(value) = http::HeaderValue::from_str(content_type)
                {
                    response
                        .headers_mut()
                        .insert(http::header::CONTENT_TYPE, value);
                }
                if let Some(location) = &reply.location
                    && let Ok(value) = http::HeaderValue::from_str(location)
                {
                    response.headers_mut().insert(http::header::LOCATION, value);
                }
                // `connection.accept` drives the connection from the
                // outer loop; this task only writes its own stream.
                let mut respond = respond;
                let mut send = match respond.send_response(response, false) {
                    Ok(send) => send,
                    Err(_) => return,
                };
                if !reply.body_delay.is_zero() {
                    tokio::time::sleep(reply.body_delay).await;
                }
                let _ = send.send_data(Bytes::from(reply.body), true);
            });
        }
    }

    /// TLS config trusting only the mock's self-signed certificate.
    fn doh_tls(cert: &CertificateDer<'static>) -> ClientConfig {
        doh_tls_alpn(cert, vec![b"h2".to_vec(), b"http/1.1".to_vec()])
    }

    /// Same, but HTTP/1.1 only: keeps the h1 pool path under test.
    fn doh_tls_h1(cert: &CertificateDer<'static>) -> ClientConfig {
        doh_tls_alpn(cert, vec![b"http/1.1".to_vec()])
    }

    fn doh_tls_alpn(cert: &CertificateDer<'static>, alpn: Vec<Vec<u8>>) -> ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.clone()).expect("add mock certificate");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid client versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = alpn;
        config
    }

    fn with_doh_client(resolver: DnsResolver, doh: &MockDoh) -> DnsResolver {
        with_doh_client_protected(resolver, doh, Arc::new(NoopProtector))
    }

    fn with_doh_client_protected(
        mut resolver: DnsResolver,
        doh: &MockDoh,
        protector: SharedProtector,
    ) -> DnsResolver {
        // The mock URL is an IP literal, so no bootstrap server is needed.
        let mut client =
            DohClient::new(&[Upstream::doh(doh.url.clone())], protector).expect("build DoH client");
        client.tls = Arc::new(doh_tls(&doh.cert));
        resolver.inner_mut().doh_client = Some(Ok(client));
        resolver
    }

    #[tokio::test]
    async fn doh_posts_rfc8484_request_and_returns_answer() {
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            DohReply::dns(encode(&reply_to(
                &query,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            )))
        })
        .await;
        let resolver =
            with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
        let query = encode(&query("example.com", RecordType::A, 1));
        let reply = decode(&resolver.resolve(&query).await.unwrap());
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(reply.answers.len(), 1);
        let requests = doh.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, "/dns-query");
        assert_eq!(
            requests[0].content_type.as_deref(),
            Some("application/dns-message")
        );
        assert_eq!(requests[0].body, query);
    }

    #[tokio::test]
    async fn doh_wrong_content_type_gets_servfail() {
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            DohReply {
                content_type: Some("text/html".into()),
                ..DohReply::dns(encode(&reply_to(
                    &query,
                    vec![answer_a("example.com", 60, [1, 2, 3, 4])],
                )))
            }
        })
        .await;
        let resolver =
            with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn doh_http_error_status_gets_servfail() {
        // Status is the only defect: content type and body are valid.
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            DohReply {
                status: 500,
                ..DohReply::dns(encode(&reply_to(
                    &query,
                    vec![answer_a("example.com", 60, [1, 2, 3, 4])],
                )))
            }
        })
        .await;
        let resolver =
            with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn doh_timeout_gets_servfail() {
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            DohReply {
                delay: Duration::from_secs(5),
                ..DohReply::dns(encode(&reply_to(
                    &query,
                    vec![answer_a("example.com", 60, [1, 2, 3, 4])],
                )))
            }
        })
        .await;
        let mut resolver =
            with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
        resolver.inner_mut().upstream_timeout = Duration::from_millis(50);
        let started = Instant::now();
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn doh_malformed_dns_body_gets_servfail() {
        let doh = mock_doh(|_| DohReply::dns(b"definitely not dns".to_vec())).await;
        let resolver =
            with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn doh_oversized_body_gets_servfail() {
        // The body is a *valid* DNS reply larger than the cap, sent chunked
        // (no Content-Length): only the size check can reject it.
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            let name = query.queries[0].name().clone();
            let answers = (0..30)
                .map(|_| {
                    Record::from_rdata(
                        name.clone(),
                        60,
                        RData::TXT(
                            TXT::try_new(std::iter::once(vec![b'x'; 200].into_boxed_slice()))
                                .expect("txt"),
                        ),
                    )
                })
                .collect();
            let body = encode(&reply_to(&query, answers));
            assert!(body.len() > MAX_DOH_REPLY);
            DohReply {
                chunked: true,
                ..DohReply::dns(body)
            }
        })
        .await;
        let resolver =
            with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn doh_redirect_is_not_followed() {
        // A plain HTTP listener that must never see the DNS query.
        let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let http_addr = http_listener.local_addr().expect("local addr");
        let http_connections = Arc::new(AtomicUsize::new(0));
        let http_task = tokio::spawn({
            let http_connections = Arc::clone(&http_connections);
            async move {
                let mut buffer = [0u8; 1024];
                while let Ok((mut tcp, _)) = http_listener.accept().await {
                    http_connections.fetch_add(1, Ordering::Relaxed);
                    let _ = tcp.read(&mut buffer).await;
                }
            }
        });
        let doh = mock_doh(move |_| DohReply {
            status: 307,
            location: Some(format!("http://{http_addr}/dns-query")),
            ..DohReply::dns(Vec::new())
        })
        .await;
        let resolver =
            with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(doh.requests().len(), 1);
        assert_eq!(http_connections.load(Ordering::Relaxed), 0);
        http_task.abort();
    }

    #[tokio::test]
    async fn doh_rejects_plain_http_url() {
        let resolver = resolver(vec![], |_| {});
        let request = query("example.com", RecordType::A, 1);
        let question = request.queries.first().expect("question");
        let url = Url::parse("http://127.0.0.1/dns-query").expect("URL");
        let err = resolver
            .query_doh(
                &url,
                &encode(&request),
                &request,
                question,
                Duration::from_secs(1),
            )
            .await
            .expect_err("http URL must be refused");
        assert!(matches!(err, DnsError::DohUrl(_)), "unexpected: {err:?}");
    }

    #[tokio::test]
    async fn doh_timeout_while_reading_body_gets_servfail() {
        // Headers arrive at once; the body stalls past the deadline.
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            DohReply {
                body_delay: Duration::from_secs(5),
                ..DohReply::dns(encode(&reply_to(
                    &query,
                    vec![answer_a("example.com", 60, [1, 2, 3, 4])],
                )))
            }
        })
        .await;
        let mut resolver =
            with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
        resolver.inner_mut().upstream_timeout = Duration::from_millis(50);
        let started = Instant::now();
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn doh_error_falls_back_to_plain() {
        let doh = mock_doh(|_| DohReply {
            status: 500,
            ..DohReply::dns(Vec::new())
        })
        .await;
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [5, 6, 7, 8])],
            ))
        })
        .await;
        let resolver = with_doh_client(
            resolver(
                vec![
                    Upstream::doh(doh.url.clone()),
                    Upstream::plain(upstream.addr),
                ],
                |_| {},
            ),
            &doh,
        );
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(doh.requests().len(), 1);
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn doh_reuses_the_http_connection() {
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            let name = query.queries[0].name().to_utf8();
            DohReply::dns(encode(&reply_to(
                &query,
                vec![answer_a(&name, 60, [1, 2, 3, 4])],
            )))
        })
        .await;
        let resolver =
            with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
        for (name, id) in [("a.example.com", 1), ("b.example.com", 2)] {
            resolver
                .resolve(&encode(&query(name, RecordType::A, id)))
                .await
                .unwrap();
        }
        assert_eq!(doh.requests().len(), 2);
        assert_eq!(doh.connections.load(Ordering::Relaxed), 1);
    }

    fn mock_authority(doh: &MockDoh) -> String {
        authority(
            &doh_host(&doh.url).expect("mock host"),
            doh.url.port().expect("mock port"),
        )
    }

    /// A client whose TLS trusts both mocks (per-authority pool test).
    fn doh_client_for_two(a: &MockDoh, b: &MockDoh) -> DohClient {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(a.cert.clone()).expect("add cert a");
        roots.add(b.cert.clone()).expect("add cert b");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid client versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let mut client = DohClient::new(
            &[Upstream::doh(a.url.clone()), Upstream::doh(b.url.clone())],
            Arc::new(NoopProtector),
        )
        .expect("DoH client");
        client.tls = Arc::new(config);
        client
    }

    #[tokio::test]
    async fn doh_parallel_a_aaaa_share_one_h2_connection() {
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            let question = &query.queries[0];
            let record = match question.query_type() {
                RecordType::AAAA => {
                    answer_aaaa(&question.name().to_utf8(), 60, Ipv6Addr::LOCALHOST)
                }
                _ => answer_a(&question.name().to_utf8(), 60, [1, 2, 3, 4]),
            };
            DohReply::dns(encode(&reply_to(&query, vec![record])))
        })
        .await;
        let resolver = with_doh_client(
            resolver(vec![Upstream::doh(doh.url.clone())], |c| {
                c.cache_capacity = 0;
            }),
            &doh,
        );
        // Cold pool: the A/AAAA pair runs concurrently inside one lookup.
        let addresses = resolver.lookup_routing("parallel.example.com").await;
        assert_eq!(addresses.len(), 2);
        assert_eq!(doh.requests().len(), 2);
        assert_eq!(
            doh.connections.load(Ordering::Relaxed),
            1,
            "parallel A/AAAA must multiplex one TLS connection, not race two dials"
        );
    }

    #[tokio::test]
    async fn doh_pool_keeps_one_connection_per_authority() {
        let answer = |request: &DohRequest| {
            let query = Message::from_vec(&request.body).expect("query");
            let name = query.queries[0].name().to_utf8();
            DohReply::dns(encode(&reply_to(
                &query,
                vec![answer_a(&name, 60, [1, 2, 3, 4])],
            )))
        };
        let a = mock_doh(answer).await;
        let b = mock_doh(answer).await;
        let client = doh_client_for_two(&a, &b);
        for i in 0..2 {
            client
                .post(
                    &a.url,
                    encode(&query("example.com", RecordType::A, i)),
                    Duration::from_secs(2),
                )
                .await
                .expect("post a");
            client
                .post(
                    &b.url,
                    encode(&query("example.com", RecordType::A, i)),
                    Duration::from_secs(2),
                )
                .await
                .expect("post b");
        }
        assert_eq!(
            a.connections.load(Ordering::Relaxed),
            1,
            "resolver A pooled"
        );
        assert_eq!(
            b.connections.load(Ordering::Relaxed),
            1,
            "resolver B pooled"
        );
        assert_eq!(client.connects.load(Ordering::Relaxed), 2);
        assert_eq!(client.pool.idle_count(&mock_authority(&a)), 1);
        assert_eq!(client.pool.idle_count(&mock_authority(&b)), 1);
    }

    #[tokio::test]
    async fn doh_pool_holds_at_most_two_idle_per_authority() {
        // h1: no multiplex, so three concurrent exchanges need three
        // connections in flight, but only two may be pooled afterwards.
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            DohReply {
                delay: Duration::from_millis(150),
                ..DohReply::dns(encode(&reply_to(
                    &query,
                    vec![answer_a("example.com", 60, [1, 2, 3, 4])],
                )))
            }
        })
        .await;
        let mut client = DohClient::new(&[Upstream::doh(doh.url.clone())], Arc::new(NoopProtector))
            .expect("DoH client");
        client.tls = Arc::new(doh_tls_h1(&doh.cert));
        let client = Arc::new(client);
        let mut tasks = Vec::new();
        for id in 1..=3u16 {
            let client = Arc::clone(&client);
            let url = doh.url.clone();
            tasks.push(tokio::spawn(async move {
                client
                    .post(
                        &url,
                        encode(&query("example.com", RecordType::A, id)),
                        Duration::from_secs(3),
                    )
                    .await
                    .expect("post")
            }));
        }
        for task in tasks {
            task.await.expect("post task");
        }
        assert_eq!(doh.connections.load(Ordering::Relaxed), 3);
        assert_eq!(
            client.pool.idle_count(&mock_authority(&doh)),
            DOH_POOL_MAX_PER_AUTHORITY,
            "the third returned connection is closed, not pooled"
        );
    }

    /// Two parallel exchanges multiplex one h2 connection. Each release must
    /// refresh that one pooled occupant, not insert another copy of it: the
    /// old `retain(generation)` never matched after the first release had
    /// re-inserted the clone under a new generation, so `idle_count` grew to
    /// two for a single TLS connection.
    #[tokio::test]
    async fn parallel_h2_exchanges_pool_one_connection_once() {
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            DohReply {
                delay: Duration::from_millis(100),
                ..DohReply::dns(encode(&reply_to(
                    &query,
                    vec![answer_a("example.com", 60, [1, 2, 3, 4])],
                )))
            }
        })
        .await;
        let mut client = DohClient::new(&[Upstream::doh(doh.url.clone())], Arc::new(NoopProtector))
            .expect("DoH client");
        client.tls = Arc::new(doh_tls(&doh.cert));
        let client = Arc::new(client);
        let authority = mock_authority(&doh);

        // Warm one h2 connection into the pool.
        client
            .post(
                &doh.url,
                encode(&query("example.com", RecordType::A, 1)),
                Duration::from_secs(3),
            )
            .await
            .expect("warm-up");
        assert_eq!(client.pool.idle_count(&authority), 1);

        let (first, second) = tokio::join!(
            client.post(
                &doh.url,
                encode(&query("example.com", RecordType::A, 2)),
                Duration::from_secs(3),
            ),
            client.post(
                &doh.url,
                encode(&query("example.com", RecordType::A, 3)),
                Duration::from_secs(3),
            ),
        );
        first.expect("first parallel exchange");
        second.expect("second parallel exchange");
        assert_eq!(
            doh.connections.load(Ordering::Relaxed),
            1,
            "h2 multiplexes both exchanges on one TLS connection"
        );
        assert_eq!(
            client.pool.idle_count(&authority),
            1,
            "one TLS connection must be pooled once, not once per h2 clone"
        );
    }

    /// One h2 stall scenario: warm one connection, make the server stop
    /// reading it, then query again with a PING keepalive (`Some`) or without
    /// one (`None`, the pre-T444 shape). Returns (second query succeeded, its
    /// wall time, TLS connections the mock accepted).
    async fn h2_stall_scenario(ping: Option<Duration>) -> (bool, Duration, usize) {
        let (doh, stall) = mock_doh_stallable(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            DohReply::dns(encode(&reply_to(
                &query,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            )))
        })
        .await;
        let mut client = DohClient::new(&[Upstream::doh(doh.url.clone())], Arc::new(NoopProtector))
            .expect("DoH client");
        client.tls = Arc::new(doh_tls(&doh.cert));
        match ping {
            Some(ping) => {
                client.h2_ping_interval = ping;
                client.h2_ping_timeout = ping;
            }
            None => {
                client.h2_ping_interval = Duration::from_secs(3600);
                client.h2_ping_timeout = Duration::from_secs(3600);
            }
        }
        client
            .post(
                &doh.url,
                encode(&query("example.com", RecordType::A, 1)),
                Duration::from_secs(2),
            )
            .await
            .expect("warm-up post");
        assert_eq!(doh.connections.load(Ordering::Relaxed), 1);

        // The peer goes silent without closing TCP: only a PING can notice.
        stall.store(true, Ordering::Release);
        if ping.is_some() {
            // Let one PING fire and time out while the connection is idle,
            // then bring the peer back: the old connection is already dead,
            // a fresh dial must be served.
            tokio::time::sleep(Duration::from_millis(400)).await;
            stall.store(false, Ordering::Release);
        }
        let started = Instant::now();
        let timeout = if ping.is_some() {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(300)
        };
        let ok = client
            .post(
                &doh.url,
                encode(&query("example.com", RecordType::A, 2)),
                timeout,
            )
            .await
            .is_ok();
        let elapsed = started.elapsed();
        stall.store(false, Ordering::Release);
        (ok, elapsed, doh.connections.load(Ordering::Relaxed))
    }

    /// T444: a silently dead h2 peer (no FIN/RST) is detected by the keepalive
    /// PING while idle, so the next query redials instead of waiting out the
    /// whole upstream timeout. The same scenario without a PING is the
    /// control: it times out on the one connection.
    #[tokio::test]
    async fn doh_h2_ping_detects_a_silently_dead_connection() {
        let (ok_without, _, connections_without) = h2_stall_scenario(None).await;
        assert!(
            !ok_without,
            "without a PING the query must time out on the silent peer"
        );
        assert_eq!(
            connections_without, 1,
            "without detection nothing is redialed"
        );

        let (ok_with, elapsed, connections_with) =
            h2_stall_scenario(Some(Duration::from_millis(50))).await;
        assert!(
            ok_with,
            "the query must succeed after the dead peer was detected"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "the redial must not wait for the upstream timeout: {elapsed:?}"
        );
        assert_eq!(connections_with, 2, "the dead h2 connection was replaced");
    }

    /// T444: a burst of parallel h2 exchanges keeps multiplexing one TLS
    /// connection - the pool entry is refreshed, never duplicated, however
    /// many streams finish at once.
    #[tokio::test]
    async fn doh_parallel_burst_multiplexes_one_h2_connection() {
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            DohReply {
                delay: Duration::from_millis(10),
                ..DohReply::dns(encode(&reply_to(
                    &query,
                    vec![answer_a("example.com", 60, [1, 2, 3, 4])],
                )))
            }
        })
        .await;
        let mut client = DohClient::new(&[Upstream::doh(doh.url.clone())], Arc::new(NoopProtector))
            .expect("DoH client");
        client.tls = Arc::new(doh_tls(&doh.cert));
        let client = Arc::new(client);
        let authority = mock_authority(&doh);
        // Warm one h2 connection into the pool.
        client
            .post(
                &doh.url,
                encode(&query("example.com", RecordType::A, 0)),
                Duration::from_secs(3),
            )
            .await
            .expect("warm-up");
        let mut tasks = Vec::new();
        for id in 1..=64u16 {
            let client = Arc::clone(&client);
            let url = doh.url.clone();
            tasks.push(tokio::spawn(async move {
                client
                    .post(
                        &url,
                        encode(&query("example.com", RecordType::A, id)),
                        Duration::from_secs(5),
                    )
                    .await
            }));
        }
        for task in tasks {
            task.await.expect("task").expect("parallel post");
        }
        assert_eq!(
            doh.connections.load(Ordering::Relaxed),
            1,
            "64 parallel exchanges must multiplex one TLS connection"
        );
        assert_eq!(
            client.pool.idle_count(&authority),
            1,
            "the one connection is pooled once after 64 concurrent releases"
        );
    }

    #[tokio::test]
    async fn doh_network_change_closes_the_pool() {
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            let name = query.queries[0].name().to_utf8();
            DohReply::dns(encode(&reply_to(
                &query,
                vec![answer_a(&name, 60, [1, 2, 3, 4])],
            )))
        })
        .await;
        let resolver =
            with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
        let pool = Arc::clone(
            &resolver
                .doh_client
                .as_ref()
                .expect("client")
                .as_ref()
                .expect("client ok")
                .pool,
        );
        resolver
            .resolve(&encode(&query("a.example.com", RecordType::A, 1)))
            .await
            .expect("first resolve");
        assert_eq!(pool.idle_count(&mock_authority(&doh)), 1);
        resolver.on_network_change();
        assert_eq!(
            pool.idle_count(&mock_authority(&doh)),
            0,
            "network change closes pooled connections"
        );
        // T253: a network change also clears the answer cache (answers
        // may be network-specific), so even a previously cached name is
        // re-resolved upstream and dials a fresh connection.
        resolver
            .resolve(&encode(&query("a.example.com", RecordType::A, 2)))
            .await
            .expect("resolve after rebind");
        assert_eq!(
            doh.connections.load(Ordering::Relaxed),
            2,
            "cache cleared and redialed after rebind"
        );
        resolver
            .resolve(&encode(&query("b.example.com", RecordType::A, 3)))
            .await
            .expect("resolve after rebind");
        assert_eq!(
            doh.connections.load(Ordering::Relaxed),
            2,
            "b reuses the connection redialed for a after rebind"
        );
    }

    #[tokio::test]
    async fn doh_reconnects_when_server_closes_idle_connection() {
        let seen = Arc::new(AtomicUsize::new(0));
        let doh = mock_doh(move |request| {
            let query = Message::from_vec(&request.body).expect("query");
            DohReply {
                close_after: seen.fetch_add(1, Ordering::Relaxed) == 0,
                ..DohReply::dns(encode(&reply_to(
                    &query,
                    vec![answer_a("example.com", 60, [1, 2, 3, 4])],
                )))
            }
        })
        .await;
        let mut client = DohClient::new(&[Upstream::doh(doh.url.clone())], Arc::new(NoopProtector))
            .expect("DoH client");
        client.tls = Arc::new(doh_tls_h1(&doh.cert));
        client
            .post(
                &doh.url,
                encode(&query("example.com", RecordType::A, 1)),
                Duration::from_secs(2),
            )
            .await
            .expect("first post pools the soon-dead connection");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let second = client
            .post(
                &doh.url,
                encode(&query("example.com", RecordType::A, 2)),
                Duration::from_secs(2),
            )
            .await
            .expect("dead pooled connection is retried on a fresh one");
        assert_eq!(second.status, 200);
        assert_eq!(doh.requests().len(), 2);
        assert_eq!(doh.connections.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn doh_expired_pool_entry_is_not_reused() {
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            let name = query.queries[0].name().to_utf8();
            DohReply::dns(encode(&reply_to(
                &query,
                vec![answer_a(&name, 60, [1, 2, 3, 4])],
            )))
        })
        .await;
        let mut client = DohClient::new(&[Upstream::doh(doh.url.clone())], Arc::new(NoopProtector))
            .expect("DoH client");
        client.tls = Arc::new(doh_tls(&doh.cert));
        client
            .post(
                &doh.url,
                encode(&query("example.com", RecordType::A, 1)),
                Duration::from_secs(2),
            )
            .await
            .expect("first post");
        // Age the pooled occupant past the idle TTL without waiting it
        // out: checkout must drop it and dial again (lazy expiry).
        {
            let mut state = client
                .pool
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for occupants in state.idle.values_mut() {
                for connection in occupants {
                    connection.idle_since = Instant::now() - Duration::from_secs(120);
                }
            }
        }
        client
            .post(
                &doh.url,
                encode(&query("example.com", RecordType::A, 2)),
                Duration::from_secs(2),
            )
            .await
            .expect("second post redials");
        assert_eq!(doh.connections.load(Ordering::Relaxed), 2);
        assert_eq!(client.connects.load(Ordering::Relaxed), 2);
    }

    /// T240 measurement harness: 10 000 routing lookups (A+AAAA each) over
    /// 100 domains against the local DoH mock, cold cache (unbounded
    /// upstream hits) and warm cache, sequential and in parallel batches.
    /// Prints qps, p50/p99 latency and the server-side connection count
    /// (one per TLS handshake). Run with `--ignored --nocapture`.
    #[tokio::test]
    #[ignore = "measurement harness (T240): needs --ignored --nocapture"]
    async fn doh_pool_bench_10k() {
        const DOMAINS: usize = 100;
        const LOOKUPS: usize = 10_000;
        let doh = mock_doh(|request| {
            let query = Message::from_vec(&request.body).expect("query");
            let question = &query.queries[0];
            let name = question.name().to_utf8();
            let record = match question.query_type() {
                RecordType::AAAA => answer_aaaa(&name, 60, Ipv6Addr::LOCALHOST),
                _ => answer_a(&name, 60, [1, 2, 3, 4]),
            };
            DohReply::dns(encode(&reply_to(&query, vec![record])))
        })
        .await;
        let names: Vec<String> = (0..DOMAINS)
            .map(|i| format!("d{i}.bench.example.com"))
            .collect();

        fn percentile(sorted: &[Duration], pct: f64) -> Duration {
            let index = ((sorted.len() as f64 * pct) as usize).min(sorted.len() - 1);
            sorted[index]
        }
        fn report(label: &str, latencies: &mut [Duration], elapsed: Duration, handshakes: usize) {
            latencies.sort();
            let qps = LOOKUPS as f64 / elapsed.as_secs_f64();
            println!(
                "BENCH {label}: lookups={LOOKUPS} elapsed={elapsed:?} qps={qps:.0} \
                 p50={:?} p99={:?} tls_handshakes={handshakes}",
                percentile(latencies, 0.50),
                percentile(latencies, 0.99),
            );
        }

        // Cold cache, sequential: every lookup goes upstream (A+AAAA).
        let cold = with_doh_client(
            resolver(vec![Upstream::doh(doh.url.clone())], |c| {
                c.cache_capacity = 0;
            }),
            &doh,
        );
        let before = doh.connections.load(Ordering::Relaxed);
        let mut latencies = Vec::with_capacity(LOOKUPS);
        let started = Instant::now();
        for i in 0..LOOKUPS {
            let t = Instant::now();
            let got = cold.lookup_routing(&names[i % DOMAINS]).await;
            assert_eq!(got.len(), 2, "A+AAAA");
            latencies.push(t.elapsed());
        }
        report(
            "cold-sequential",
            &mut latencies,
            started.elapsed(),
            doh.connections.load(Ordering::Relaxed) - before,
        );

        // Cold cache, parallel batches of 100 (A/AAAA pairs race upstream).
        let before = doh.connections.load(Ordering::Relaxed);
        let mut latencies = Vec::with_capacity(LOOKUPS);
        let started = Instant::now();
        for batch in 0..LOOKUPS / DOMAINS {
            let mut tasks = Vec::with_capacity(DOMAINS);
            for (i, name) in names.iter().enumerate() {
                let resolver = cold.clone();
                let name = name.clone();
                let t = Instant::now();
                tasks.push(tokio::spawn(async move {
                    let got = resolver.lookup_routing(&name).await;
                    assert_eq!(got.len(), 2, "A+AAAA");
                    (batch, i, t.elapsed())
                }));
            }
            for task in tasks {
                latencies.push(task.await.expect("lookup").2);
            }
        }
        report(
            "cold-parallel-100",
            &mut latencies,
            started.elapsed(),
            doh.connections.load(Ordering::Relaxed) - before,
        );

        // Warm cache, sequential: prime all 100 domains, then measure.
        let warm = with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
        for name in &names {
            assert_eq!(warm.lookup_routing(name).await.len(), 2);
        }
        let before = doh.connections.load(Ordering::Relaxed);
        let mut latencies = Vec::with_capacity(LOOKUPS);
        let started = Instant::now();
        for i in 0..LOOKUPS {
            let t = Instant::now();
            assert_eq!(warm.lookup_routing(&names[i % DOMAINS]).await.len(), 2);
            latencies.push(t.elapsed());
        }
        report(
            "warm-sequential",
            &mut latencies,
            started.elapsed(),
            doh.connections.load(Ordering::Relaxed) - before,
        );

        // T332/D1: one janitor per pool instead of one sleeping task per
        // release (the cold scenarios release ~40 000 connections).
        let eviction_tasks = |resolver: &DnsResolver| {
            resolver
                .doh_client
                .as_ref()
                .and_then(|client| client.as_ref().ok())
                .map_or(0, |client| client.pool.eviction_task_count())
        };
        println!(
            "BENCH eviction_tasks: cold={} warm={}",
            eviction_tasks(&cold),
            eviction_tasks(&warm)
        );
    }

    // --- T444: live DoH measurement ----------------------------------------

    /// Protector that pins upstream sockets to `mark` (`SO_MARK`, root): the
    /// real direct path while a TUN device owns the default route. With mark
    /// 0 the test follows the live tunnel instead ("DoH через туннель").
    #[derive(Debug)]
    struct MarkProtector(u32);

    impl SocketProtector for MarkProtector {
        fn protect(&self, fd: RawFd) -> Result<(), ProtectError> {
            let mark = libc::c_int::try_from(self.0).unwrap_or(0);
            // SAFETY: setsockopt reads exactly `size_of::<c_int>()` bytes from
            // `&mark`, which outlives the call.
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    std::ptr::from_ref(&mark).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(ProtectError::new(
                    fd,
                    std::io::Error::last_os_error().to_string(),
                ))
            }
        }
    }

    fn live_percentile(sorted: &[Duration], pct: f64) -> Duration {
        let index = ((sorted.len() as f64 * pct) as usize).min(sorted.len() - 1);
        sorted[index]
    }

    /// Resolves every name `rounds` times through the routing lookup
    /// (A+AAAA) and returns the per-lookup latencies and empty answers.
    async fn live_lookup_series(
        resolver: &DnsResolver,
        names: &[String],
        rounds: usize,
    ) -> (Vec<Duration>, usize) {
        let mut latencies = Vec::with_capacity(names.len() * rounds);
        let mut failed = 0;
        for _ in 0..rounds {
            for name in names {
                let started = Instant::now();
                let addresses = resolver.lookup_routing(name).await;
                latencies.push(started.elapsed());
                if addresses.is_empty() {
                    failed += 1;
                }
            }
        }
        (latencies, failed)
    }

    /// Prints one live series: percentiles over the sorted latencies.
    fn live_report(label: &str, mut latencies: Vec<Duration>, failed: usize) {
        latencies.sort();
        println!(
            "LIVE {label}: n={} failed={failed} p50={:?} p95={:?} p99={:?} max={:?}",
            latencies.len(),
            live_percentile(&latencies, 0.50),
            live_percentile(&latencies, 0.95),
            live_percentile(&latencies, 0.99),
            latencies.last().copied().unwrap_or_default(),
        );
    }

    /// Live DoH measurement against a real resolver (T444): cold cache,
    /// sequential A and A+AAAA lookups over DoH and the same names over plain
    /// UDP, reporting p50/p95/p99, TLS connections dialed and failures.
    ///
    /// Network-dependent, so `#[ignore]`d; driven by
    /// `scripts/bench/doh-live.sh`, which builds the binary first and runs it
    /// under `sudo -n` for `SO_MARK`. Environment:
    /// - `SVWIN_DOH_LIVE_URL` (default `https://1.1.1.1/dns-query`),
    /// - `SVWIN_DOH_LIVE_MARK` (hex, default `0x5300`; `0` = follow the live
    ///   tunnel instead of bypassing it),
    /// - `SVWIN_DOH_LIVE_ROUNDS` (default 20).
    #[tokio::test]
    #[ignore = "live network measurement: run through scripts/bench/doh-live.sh"]
    async fn doh_live_bench() {
        let url = std::env::var("SVWIN_DOH_LIVE_URL")
            .unwrap_or_else(|_| "https://1.1.1.1/dns-query".to_owned());
        let mark = std::env::var("SVWIN_DOH_LIVE_MARK")
            .ok()
            .and_then(|value| u32::from_str_radix(value.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0x5300);
        let rounds: usize = std::env::var("SVWIN_DOH_LIVE_ROUNDS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(20);
        let names: Vec<String> = [
            "example.com",
            "one.one.one.one",
            "cloudflare.com",
            "github.com",
            "wikipedia.org",
            "rust-lang.org",
        ]
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
        let protector: SharedProtector = if mark == 0 {
            Arc::new(NoopProtector)
        } else {
            Arc::new(MarkProtector(mark))
        };
        // SO_MARK needs root: probe once and skip with a reason instead of
        // failing every query.
        if mark != 0 {
            let probe = UdpSocket::bind("127.0.0.1:0").await.expect("probe socket");
            if let Err(err) = protector.protect(probe.as_raw_fd()) {
                println!("LIVE skipped: cannot set SO_MARK {mark:#x} ({err}); run under sudo -n");
                return;
            }
        }
        let doh_url = Url::parse(&url).expect("DoH URL");
        let doh = DnsResolver::new(
            DnsConfig {
                upstreams: vec![Upstream::doh(doh_url)],
                cache_capacity: 0,
                persist_cache: false,
                ..DnsConfig::default()
            },
            Arc::clone(&protector),
        );
        let plain = DnsResolver::new(
            DnsConfig {
                upstreams: vec![Upstream::plain("1.1.1.1:53".parse().expect("addr"))],
                cache_capacity: 0,
                persist_cache: false,
                ..DnsConfig::default()
            },
            Arc::clone(&protector),
        );

        // Warm-up: one TLS connection per DoH resolver, nothing cached.
        let _ = doh
            .resolve(&encode(&query("example.com", RecordType::A, 0)))
            .await;
        let connects = || {
            doh.doh_client
                .as_ref()
                .and_then(|client| client.as_ref().ok())
                .map_or(0, |client| client.connects.load(Ordering::Relaxed))
        };
        let dialed_after_warmup = connects();
        // One record type at a time, then the routing lookup (A+AAAA).
        for (label, resolver) in [("doh", &doh), ("plain", &plain)] {
            let mut latencies = Vec::with_capacity(names.len() * rounds);
            let mut failed = 0;
            for round in 0..rounds {
                for name in &names {
                    let query = encode(&query(name, RecordType::A, round as u16));
                    let started = Instant::now();
                    let reply = resolver.resolve(&query).await.expect("resolver reply");
                    latencies.push(started.elapsed());
                    if decode(&reply).metadata.response_code != ResponseCode::NoError {
                        failed += 1;
                    }
                }
            }
            live_report(&format!("{label} A"), latencies, failed);
        }
        for (label, resolver) in [("doh", &doh), ("plain", &plain)] {
            let (latencies, failed) = live_lookup_series(resolver, &names, rounds).await;
            live_report(
                &format!("{label} A+AAAA (lookup_routing)"),
                latencies,
                failed,
            );
        }
        println!(
            "LIVE doh TLS connections: warmup={dialed_after_warmup} total={} (one per authority expected)",
            connects()
        );
    }

    #[tokio::test]
    async fn upstream_socket_is_protected_exactly_once() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let protector = Arc::new(RecordingProtector::default());
        let resolver = DnsResolver::new(
            DnsConfig {
                upstreams: vec![Upstream::plain(upstream.addr)],
                ..DnsConfig::default()
            },
            protector.clone(),
        );
        resolver
            .resolve(&encode(&query("example.com", RecordType::A, 1)))
            .await
            .unwrap();
        let fds = protector.fds();
        assert_eq!(fds.len(), 1, "one upstream socket, one protect call");
        assert!(fds[0] >= 0);
        // A cached answer creates no socket and therefore no second call.
        resolver
            .resolve(&encode(&query("example.com", RecordType::A, 1)))
            .await
            .unwrap();
        assert_eq!(protector.fds().len(), 1);
    }

    #[tokio::test]
    async fn upstream_protect_failure_stops_before_sending() {
        let upstream = mock_upstream(|request| Some(reply_to(request, vec![]))).await;
        let protector = Arc::new(RecordingProtector::failing("denied by test"));
        let resolver = DnsResolver::new(
            DnsConfig {
                upstreams: vec![Upstream::plain(upstream.addr)],
                ..DnsConfig::default()
            },
            protector.clone(),
        );
        let request = query("example.com", RecordType::A, 1);
        let question = request.queries.first().expect("question").clone();
        let error = resolver
            .query_plain(
                upstream.addr,
                &encode(&request),
                &request,
                &question,
                Duration::from_secs(1),
            )
            .await
            .expect_err("protect failure must fail the query");
        assert!(
            matches!(error, DnsError::Protect(_)),
            "unexpected: {error:?}"
        );
        assert_eq!(protector.fds().len(), 1);
        // Nothing was sent: the upstream never saw a datagram.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 0);
    }

    /// A TCP port that nothing listens on.
    async fn closed_tcp_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);
        port
    }

    /// Plain-DNS mock answering `A 127.0.0.1` for any name.
    async fn bootstrap_upstream() -> MockUpstream {
        mock_upstream(|request| {
            let question = request.queries.first().expect("question");
            let answers = match question.query_type() {
                RecordType::A => vec![answer_a(&question.name().to_utf8(), 60, [127, 0, 0, 1])],
                _ => Vec::new(),
            };
            Some(reply_to(request, answers))
        })
        .await
    }

    /// DoH client for `doh` that bootstraps `host` through `bootstrap`.
    fn bootstrapped_doh_client(
        doh: &MockDoh,
        host: &str,
        bootstrap: SocketAddr,
        protector: SharedProtector,
    ) -> DohClient {
        let port = doh.url.port().expect("port");
        let url = Url::parse(&format!("https://{host}:{port}/dns-query")).expect("URL");
        let mut client =
            DohClient::new(&[Upstream::doh(url), Upstream::plain(bootstrap)], protector)
                .expect("DoH client");
        client.tls = Arc::new(doh_tls(&doh.cert));
        client
    }

    /// DoH mock answering every query with an A record for the asked name.
    async fn address_doh(name: &str) -> MockDoh {
        mock_doh_named(name, |request| {
            let query = Message::from_vec(&request.body).expect("query");
            let asked = query.queries[0].name().to_utf8();
            DohReply::dns(encode(&reply_to(
                &query,
                vec![answer_a(&asked, 60, [1, 2, 3, 4])],
            )))
        })
        .await
    }

    #[tokio::test]
    async fn doh_socket_is_protected_before_connect() {
        // The DoH port is closed: protect() can only have run if it happens
        // before the connect attempt. The URL is an IP, so no bootstrap
        // socket exists and exactly one socket is protected.
        let port = closed_tcp_port().await;
        let doh = mock_doh(|_| DohReply::dns(Vec::new())).await;
        let protector = Arc::new(RecordingProtector::default());
        let url = Url::parse(&format!("https://127.0.0.1:{port}/dns-query")).expect("URL");
        let mut client =
            DohClient::new(&[Upstream::doh(url.clone())], protector.clone()).expect("DoH client");
        client.tls = Arc::new(doh_tls(&doh.cert));
        let request = query("example.com", RecordType::A, 1);
        let error = client
            .post(&url, encode(&request), Duration::from_secs(1))
            .await
            .expect_err("connect must fail");
        assert!(
            matches!(error, DnsError::Io(_) | DnsError::DohTransport(_)),
            "unexpected: {error:?}"
        );
        let fds = protector.fds();
        assert_eq!(fds.len(), 1, "one socket, protected before connect");
        assert!(fds[0] >= 0);
    }

    #[tokio::test]
    async fn doh_protect_failure_is_an_error() {
        let doh = mock_doh(|_| DohReply::dns(Vec::new())).await;
        let protector = Arc::new(RecordingProtector::failing("denied by test"));
        let mut client = DohClient::new(&[Upstream::doh(doh.url.clone())], protector.clone())
            .expect("DoH client");
        client.tls = Arc::new(doh_tls(&doh.cert));
        let error = client
            .post(&doh.url, vec![0u8; 12], Duration::from_secs(1))
            .await
            .expect_err("protect failure must fail the query");
        assert!(
            matches!(error, DnsError::Protect(_)),
            "unexpected: {error:?}"
        );
        assert_eq!(protector.fds().len(), 1);
        assert!(doh.requests().is_empty(), "nothing may reach the server");
    }

    #[tokio::test]
    async fn doh_bootstrap_socket_is_protected() {
        let doh = address_doh("doh.test").await;
        let plain = bootstrap_upstream().await;
        let protector = Arc::new(RecordingProtector::default());
        let client = bootstrapped_doh_client(&doh, "doh.test", plain.addr, protector.clone());
        let mut resolver = resolver(vec![Upstream::doh(client_url(&doh, "doh.test"))], |_| {});
        resolver.inner_mut().doh_client = Some(Ok(client));
        resolver
            .resolve(&encode(&query("example.com", RecordType::A, 1)))
            .await
            .expect("resolve");
        // Bootstrap UDP socket first, then the DoH TCP socket.
        assert_eq!(protector.fds().len(), 2);
    }

    #[tokio::test]
    async fn doh_bootstrap_protect_failure_is_an_error() {
        let doh = address_doh("doh.test").await;
        let plain = bootstrap_upstream().await;
        let protector = Arc::new(RecordingProtector::failing("denied by test"));
        let client = bootstrapped_doh_client(&doh, "doh.test", plain.addr, protector.clone());
        let error = client
            .post(
                &client_url(&doh, "doh.test"),
                vec![0u8; 12],
                Duration::from_secs(1),
            )
            .await
            .expect_err("bootstrap protect failure must fail the query");
        assert!(
            matches!(error, DnsError::Protect(_)),
            "unexpected: {error:?}"
        );
        assert_eq!(protector.fds().len(), 1, "bootstrap socket only");
    }

    fn client_url(doh: &MockDoh, host: &str) -> Url {
        Url::parse(&format!(
            "https://{host}:{}/dns-query",
            doh.url.port().expect("port")
        ))
        .expect("URL")
    }

    #[tokio::test]
    async fn doh_works_with_bootstrapped_hostname() {
        let doh = address_doh("doh.test").await;
        let plain = bootstrap_upstream().await;
        let url = client_url(&doh, "doh.test");
        let client = bootstrapped_doh_client(&doh, "doh.test", plain.addr, Arc::new(NoopProtector));
        let mut resolver = resolver(vec![Upstream::doh(url)], |_| {});
        resolver.inner_mut().doh_client = Some(Ok(client));
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .expect("resolve"),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(reply.answers.len(), 1);
        let requests = doh.requests();
        assert_eq!(requests.len(), 1);
        // The Host header keeps the original name, not the bootstrap IP.
        assert_eq!(
            requests[0].host,
            Some(format!("doh.test:{}", doh.url.port().expect("port")))
        );
        assert!(plain.queries.load(Ordering::Relaxed) >= 1);
    }

    /// End-to-end DoH over IPv6 loopback: the DoH host is bootstrapped over an
    /// IPv6 plain-DNS socket (A empty, AAAA `::1`) and the TLS/HTTP exchange
    /// then runs on `::1` too.
    #[tokio::test]
    async fn doh_connects_over_ipv6_loopback() {
        let Some((doh, _stall)) = mock_doh_at("[::1]:0", "localhost", "localhost", |request| {
            let query = Message::from_vec(&request.body).expect("query");
            DohReply::dns(encode(&reply_to(
                &query,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            )))
        })
        .await
        else {
            return;
        };
        let Some(plain) = mock_upstream_at("[::1]:0", Duration::ZERO, |request| {
            let question = request.queries.first().expect("question");
            let answers = match question.query_type() {
                RecordType::AAAA => vec![answer_aaaa(
                    &question.name().to_utf8(),
                    60,
                    Ipv6Addr::LOCALHOST,
                )],
                _ => Vec::new(),
            };
            Some(reply_to(request, answers))
        })
        .await
        else {
            return;
        };
        let port = doh.url.port().expect("port");
        let url = Url::parse(&format!("https://localhost:{port}/dns-query")).expect("URL");
        let mut client = DohClient::new(
            &[Upstream::doh(url.clone()), Upstream::plain(plain.addr)],
            Arc::new(NoopProtector),
        )
        .expect("DoH client");
        client.tls = Arc::new(doh_tls(&doh.cert));
        let mut resolver = resolver(vec![Upstream::doh(url)], |_| {});
        resolver.inner_mut().doh_client = Some(Ok(client));
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .expect("resolve over IPv6 DoH"),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(doh.requests().len(), 1);
    }

    #[tokio::test]
    async fn doh_bootstrap_never_uses_getaddrinfo() {
        // `.invalid` can never resolve through the system resolver: success
        // proves the address came from the protected plain-DNS bootstrap.
        let doh = address_doh("doh.invalid").await;
        let plain = bootstrap_upstream().await;
        let url = client_url(&doh, "doh.invalid");
        let client =
            bootstrapped_doh_client(&doh, "doh.invalid", plain.addr, Arc::new(NoopProtector));
        let mut resolver = resolver(vec![Upstream::doh(url)], |_| {});
        resolver.inner_mut().doh_client = Some(Ok(client));
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .expect("resolve"),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(reply.answers.len(), 1);
    }

    #[tokio::test]
    async fn doh_bootstrap_does_not_use_our_resolver() {
        let marker = Ipv4Addr::new(203, 0, 113, 7);
        let doh = address_doh("doh.test").await;
        let plain = bootstrap_upstream().await;
        let url = client_url(&doh, "doh.test");
        let client = bootstrapped_doh_client(&doh, "doh.test", plain.addr, Arc::new(NoopProtector));
        let mut resolver = resolver(vec![Upstream::doh(url)], |config| {
            config
                .hosts
                .insert("doh.test".into(), vec![IpAddr::V4(marker)]);
        });
        resolver.inner_mut().doh_client = Some(Ok(client));
        // Our resolver would send doh.test to the marker...
        let hosts = decode(
            &resolver
                .resolve(&encode(&query("doh.test", RecordType::A, 2)))
                .await
                .expect("hosts answer"),
        );
        assert!(matches!(hosts.answers[0].data, RData::A(address) if address.0 == marker));
        // ...but the DoH query still reaches the mock, bootstrapped to
        // 127.0.0.1 through the plain upstream.
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .expect("resolve"),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
        assert_eq!(doh.requests().len(), 1);
    }

    #[tokio::test]
    async fn doh_bootstrap_address_is_cached() {
        let doh = address_doh("doh.test").await;
        let plain = bootstrap_upstream().await;
        let client = bootstrapped_doh_client(&doh, "doh.test", plain.addr, Arc::new(NoopProtector));
        let mut resolver = resolver(vec![Upstream::doh(client_url(&doh, "doh.test"))], |_| {});
        resolver.inner_mut().doh_client = Some(Ok(client));
        for (name, id) in [("a.example.com", 1), ("b.example.com", 2)] {
            resolver
                .resolve(&encode(&query(name, RecordType::A, id)))
                .await
                .expect("resolve");
        }
        assert_eq!(
            plain.queries.load(Ordering::Relaxed),
            1,
            "one bootstrap for the shared authority"
        );
        assert_eq!(doh.requests().len(), 2);
    }

    #[tokio::test]
    async fn doh_bootstrap_error_is_retried_not_cached() {
        let answering = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&answering);
        let plain = mock_upstream(move |request| {
            if flag.load(Ordering::Relaxed) {
                let question = request.queries.first().expect("question");
                return Some(reply_to(
                    request,
                    vec![answer_a(&question.name().to_utf8(), 60, [127, 0, 0, 1])],
                ));
            }
            let mut response = reply_to(request, vec![]);
            response.metadata.response_code = ResponseCode::ServFail;
            Some(response)
        })
        .await;
        let doh = address_doh("doh.test").await;
        let client = bootstrapped_doh_client(&doh, "doh.test", plain.addr, Arc::new(NoopProtector));
        let mut resolver = resolver(vec![Upstream::doh(client_url(&doh, "doh.test"))], |_| {});
        resolver.inner_mut().doh_client = Some(Ok(client));
        let query = encode(&query("example.com", RecordType::A, 1));
        let first = decode(&resolver.resolve(&query).await.expect("servfail reply"));
        assert_eq!(first.metadata.response_code, ResponseCode::ServFail);
        // A failed bootstrap costs both questions (A then the AAAA fallback)
        // and is not cached.
        let after_failure = plain.queries.load(Ordering::Relaxed);
        assert!(after_failure >= 1, "the failed bootstrap queried upstream");
        answering.store(true, Ordering::Relaxed);
        let second = decode(&resolver.resolve(&query).await.expect("retry reply"));
        assert_eq!(second.metadata.response_code, ResponseCode::NoError);
        assert_eq!(second.answers.len(), 1);
        assert_eq!(
            plain.queries.load(Ordering::Relaxed),
            after_failure + 1,
            "the failed bootstrap was retried; a successful A answer needs no AAAA"
        );
    }

    #[tokio::test]
    async fn doh_bootstrap_cache_is_per_authority() {
        let doh = address_doh("doh.test").await;
        let plain = bootstrap_upstream().await;
        let port = doh.url.port().expect("port");
        let closed = closed_tcp_port().await;
        let open_url = Url::parse(&format!("https://doh.test:{port}/dns-query")).expect("URL");
        let closed_url = Url::parse(&format!("https://doh.test:{closed}/dns-query")).expect("URL");
        let client = bootstrapped_doh_client(&doh, "doh.test", plain.addr, Arc::new(NoopProtector));
        let mut resolver = resolver(vec![Upstream::doh(open_url)], |_| {});
        resolver.inner_mut().doh_client = Some(Ok(client));
        resolver
            .resolve(&encode(&query("a.example.com", RecordType::A, 1)))
            .await
            .expect("first resolve");
        // Same host, different port: the cached address of :port must not be
        // reused for :closed.
        resolver.inner_mut().upstreams = vec![Upstream::doh(closed_url)];
        let reply = decode(
            &resolver
                .resolve(&encode(&query("b.example.com", RecordType::A, 2)))
                .await
                .expect("second resolve"),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert_eq!(doh.requests().len(), 1);
        assert_eq!(
            plain.queries.load(Ordering::Relaxed),
            2,
            "a new authority bootstraps again"
        );
    }

    #[tokio::test]
    async fn doh_idle_connection_is_evicted() {
        let doh = address_doh("127.0.0.1").await;
        let mut client = DohClient::new(&[Upstream::doh(doh.url.clone())], Arc::new(NoopProtector))
            .expect("DoH client");
        client.tls = Arc::new(doh_tls(&doh.cert));
        Arc::get_mut(&mut client.pool)
            .expect("pool not shared yet")
            .idle_timeout = Duration::from_millis(50);
        let pool = Arc::clone(&client.pool);
        let authority = authority(
            &doh_host(&doh.url).expect("host"),
            doh.url.port().expect("port"),
        );
        client
            .post(
                &doh.url,
                encode(&query("example.com", RecordType::A, 1)),
                Duration::from_secs(1),
            )
            .await
            .expect("post");
        assert_eq!(
            pool.idle_count(&authority),
            1,
            "connection pooled after the reply"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            pool.idle_count(&authority),
            0,
            "idle timer closed the connection"
        );
    }

    /// T332/D1: releases arm one janitor for the pool, not one sleeping
    /// timer task per release (the T321 hot-path finding).
    #[tokio::test]
    async fn doh_pool_arms_one_janitor_for_many_releases() {
        let doh = address_doh("127.0.0.1").await;
        let mut client = DohClient::new(&[Upstream::doh(doh.url.clone())], Arc::new(NoopProtector))
            .expect("DoH client");
        client.tls = Arc::new(doh_tls(&doh.cert));
        let pool = Arc::clone(&client.pool);
        for id in 0..32u16 {
            client
                .post(
                    &doh.url,
                    encode(&query("example.com", RecordType::A, id)),
                    Duration::from_secs(1),
                )
                .await
                .expect("post");
        }
        assert_eq!(
            pool.eviction_task_count(),
            1,
            "one janitor for the pool instead of a timer per release"
        );
    }

    #[test]
    fn plain_upstream_has_no_doh_client() {
        let resolver = resolver(
            vec![Upstream::plain("127.0.0.1:53".parse().expect("addr"))],
            |_| {},
        );
        assert!(resolver.doh_client.is_none());
    }

    // --- fake-IP mode -------------------------------------------------------

    fn fake_resolver(configure: impl FnOnce(&mut DnsConfig)) -> DnsResolver {
        resolver(vec![], |config| {
            config.fake_ip = true;
            configure(config);
        })
    }

    fn answer_ip(message: &Message) -> Option<IpAddr> {
        message
            .answers
            .first()
            .and_then(|record| match &record.data {
                RData::A(address) => Some(IpAddr::V4(address.0)),
                RData::AAAA(address) => Some(IpAddr::V6(address.0)),
                _ => None,
            })
    }

    async fn resolve_fake(resolver: &DnsResolver, name: &str, record_type: RecordType) -> IpAddr {
        let reply = resolver
            .resolve(&encode(&query(name, record_type, 1)))
            .await
            .expect("fake-IP reply");
        let message = decode(&reply);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        answer_ip(&message).expect("address answer")
    }

    #[tokio::test]
    async fn fake_ip_answers_a_without_upstream() {
        let resolver = fake_resolver(|_| {});
        let address = resolve_fake(&resolver, "example.com", RecordType::A).await;
        assert!(
            matches!(address, IpAddr::V4(ip) if ip.octets()[0] == 198 && ip.octets()[1] & 0xfe == 18),
            "A answer comes from 198.18.0.0/15, got {address}"
        );
        assert!(resolver.is_fake_ip(address));
        assert_eq!(
            resolver.domain_for_fake_ip(address).as_deref(),
            Some("example.com")
        );
    }

    #[tokio::test]
    async fn fake_ip_answers_aaaa_from_the_v6_pool() {
        let resolver = fake_resolver(|_| {});
        let address = resolve_fake(&resolver, "example.com", RecordType::AAAA).await;
        assert!(
            matches!(address, IpAddr::V6(ip) if ip.segments()[0..2] == [0xfd00, 1]),
            "AAAA answer comes from fd00:1::/64, got {address}"
        );
        assert!(resolver.is_fake_ip(address));
        assert_eq!(
            resolver.domain_for_fake_ip(address).as_deref(),
            Some("example.com")
        );
    }

    #[tokio::test]
    async fn fake_ip_mapping_is_stable_for_one_name() {
        let resolver = fake_resolver(|_| {});
        let first = resolve_fake(&resolver, "Example.COM.", RecordType::A).await;
        let second = resolve_fake(&resolver, "example.com", RecordType::A).await;
        assert_eq!(first, second, "the name keeps its address");
        // A and AAAA of one name are different mappings in different pools.
        let v6 = resolve_fake(&resolver, "example.com", RecordType::AAAA).await;
        assert_ne!(first, v6);
        assert_eq!(
            resolver.domain_for_fake_ip(v6).as_deref(),
            Some("example.com")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fake_ip_mapping_expires_after_ttl() {
        let resolver = fake_resolver(|config| {
            config.fake_ip_config.ttl = Duration::from_secs(30);
        });
        let address = resolve_fake(&resolver, "example.com", RecordType::A).await;
        tokio::time::advance(Duration::from_secs(31)).await;
        assert_eq!(resolver.domain_for_fake_ip(address), None, "TTL expired");
        // The pool still owns the range, but the stale address has no name.
        assert!(resolver.is_fake_ip(address));
        let fresh = resolve_fake(&resolver, "example.com", RecordType::A).await;
        assert_ne!(fresh, address, "an expired address is never reused blindly");
        assert_eq!(
            resolver.domain_for_fake_ip(fresh).as_deref(),
            Some("example.com")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fake_ip_ttl_is_refreshed_by_use() {
        let resolver = fake_resolver(|config| {
            config.fake_ip_config.ttl = Duration::from_secs(30);
        });
        let address = resolve_fake(&resolver, "example.com", RecordType::A).await;
        tokio::time::advance(Duration::from_secs(20)).await;
        assert_eq!(
            resolver.domain_for_fake_ip(address).as_deref(),
            Some("example.com")
        );
        tokio::time::advance(Duration::from_secs(20)).await;
        assert!(
            resolver.domain_for_fake_ip(address).is_some(),
            "the lookup at t=20s refreshed the mapping"
        );
        tokio::time::advance(Duration::from_secs(31)).await;
        assert_eq!(resolver.domain_for_fake_ip(address), None);
    }

    #[tokio::test]
    async fn fake_ip_capacity_evicts_least_recently_used() {
        let resolver = fake_resolver(|config| {
            config.fake_ip_config.capacity = 2;
        });
        let a = resolve_fake(&resolver, "a.example.com", RecordType::A).await;
        let b = resolve_fake(&resolver, "b.example.com", RecordType::A).await;
        // Touch a so b becomes the least recently used mapping.
        assert_eq!(
            resolve_fake(&resolver, "a.example.com", RecordType::A).await,
            a
        );
        let c = resolve_fake(&resolver, "c.example.com", RecordType::A).await;
        assert_eq!(resolver.domain_for_fake_ip(b), None, "b was evicted");
        assert_eq!(
            resolver.domain_for_fake_ip(a).as_deref(),
            Some("a.example.com")
        );
        assert_eq!(
            resolver.domain_for_fake_ip(c).as_deref(),
            Some("c.example.com")
        );
    }

    #[tokio::test]
    async fn fake_ip_honors_a_custom_cidr() {
        let resolver = fake_resolver(|config| {
            config.fake_ip_config.pools = vec!["10.99.0.0/24".parse().expect("CIDR")];
        });
        let address = resolve_fake(&resolver, "example.com", RecordType::A).await;
        assert!(
            matches!(address, IpAddr::V4(ip) if ip.octets()[..3] == [10, 99, 0]),
            "answer comes from the configured pool, got {address}"
        );
        assert!(resolver.is_fake_ip(address));
    }

    #[tokio::test]
    async fn fake_ip_never_queries_the_upstream_for_addresses() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.fake_ip = true;
        });
        resolve_fake(&resolver, "example.com", RecordType::A).await;
        resolve_fake(&resolver, "example.com", RecordType::AAAA).await;
        resolve_fake(&resolver, "other.example.org", RecordType::A).await;
        assert_eq!(
            upstream.queries.load(Ordering::Relaxed),
            0,
            "fake-IP answers are local"
        );
    }

    #[tokio::test]
    async fn fake_ip_keeps_resolving_other_types_upstream() {
        let upstream = mock_upstream(|request| {
            let mut response = reply_to(request, vec![]);
            response.add_answer(Record::from_rdata(
                request.queries[0].name().clone(),
                30,
                RData::TXT(
                    TXT::try_new(std::iter::once(b"hello".to_vec().into_boxed_slice()))
                        .expect("TXT"),
                ),
            ));
            Some(response)
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.fake_ip = true;
        });
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::TXT, 1)))
                .await
                .expect("TXT reply"),
        );
        assert_eq!(reply.answers.len(), 1);
        resolve_fake(&resolver, "example.com", RecordType::A).await;
        assert_eq!(
            upstream.queries.load(Ordering::Relaxed),
            1,
            "only the TXT query went upstream"
        );
    }

    #[tokio::test]
    async fn fake_ip_hosts_overrides_win() {
        let resolver = fake_resolver(|config| {
            config.hosts.insert(
                "example.com".into(),
                vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            );
        });
        let address = resolve_fake(&resolver, "example.com", RecordType::A).await;
        assert_eq!(address, IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
        assert!(!resolver.is_fake_ip(address));
    }

    #[tokio::test]
    async fn fake_ip_disabled_resolves_upstream() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let address = resolve_fake(&resolver, "example.com", RecordType::A).await;
        assert_eq!(address, IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)));
        assert!(!resolver.is_fake_ip(address));
        assert_eq!(resolver.domain_for_fake_ip(address), None);
    }

    #[tokio::test]
    async fn query_strategy_disables_a_family() {
        let resolver = resolver(vec![], |config| {
            config.query_strategy = QueryStrategy::UseIpv4;
            config.hosts.insert(
                "example.com".into(),
                vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            );
        });
        let a = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(a.answers.len(), 1);
        let aaaa = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::AAAA, 2)))
                .await
                .unwrap(),
        );
        assert_eq!(aaaa.metadata.response_code, ResponseCode::NoError);
        assert!(aaaa.answers.is_empty(), "AAAA disabled by the strategy");
    }

    #[tokio::test]
    async fn fake_ip_honors_query_strategy() {
        let resolver = fake_resolver(|config| {
            config.query_strategy = QueryStrategy::UseIpv4;
        });
        let a = resolve_fake(&resolver, "example.com", RecordType::A).await;
        assert!(resolver.is_fake_ip(a));
        let aaaa = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::AAAA, 1)))
                .await
                .unwrap(),
        );
        assert!(aaaa.answers.is_empty(), "no fake AAAA when IPv6 is off");
    }

    #[tokio::test]
    async fn lookup_routing_bypasses_fake_ip_and_puts_v4_first() {
        let upstream = mock_upstream(|request| {
            let name = request.queries[0].name().clone();
            let answer = match request.queries[0].query_type() {
                RecordType::AAAA => {
                    Record::from_rdata(name, 60, RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)))
                }
                _ => answer_a("example.com", 60, [1, 2, 3, 4]),
            };
            Some(reply_to(request, vec![answer]))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.fake_ip = true;
        });
        let addresses = resolver.lookup_routing("example.com").await;
        assert_eq!(
            addresses,
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ]
        );
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn lookup_routing_respects_strategy_and_hosts() {
        let upstream = mock_upstream(|request| {
            let name = request.queries[0].name().clone();
            Some(reply_to(
                request,
                vec![Record::from_rdata(
                    name,
                    60,
                    RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
                )],
            ))
        })
        .await;
        let v6_resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.query_strategy = QueryStrategy::UseIpv6;
        });
        assert_eq!(
            v6_resolver.lookup_routing("example.com").await,
            vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]
        );
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);

        let hosts_resolver = resolver(vec![], |config| {
            config.hosts.insert(
                "example.com".into(),
                vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))],
            );
        });
        assert_eq!(
            hosts_resolver.lookup_routing("example.com").await,
            vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]
        );
    }

    #[tokio::test]
    async fn fake_ip_answer_ttl_is_one() {
        let resolver = fake_resolver(|_| {});
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.answers[0].ttl, 1);
    }

    #[tokio::test]
    async fn fake_ip_reverse_lookup_of_unknown_address_is_none() {
        let resolver = fake_resolver(|_| {});
        let unknown = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        assert!(!resolver.is_fake_ip(unknown));
        assert_eq!(resolver.domain_for_fake_ip(unknown), None);
        assert!(resolver.is_fake_ip("198.18.0.1".parse().expect("v4")));
        assert!(resolver.is_fake_ip("fd00:1::1".parse().expect("v6")));
    }

    /// A-record address of the first answer, if any.
    fn first_a(reply: &Message) -> Option<Ipv4Addr> {
        reply.answers.iter().find_map(|record| match &record.data {
            RData::A(address) => Some(address.0),
            _ => None,
        })
    }

    #[test]
    fn use_sys_follows_probed_routes() {
        let both = RouteSupport {
            ipv4: true,
            ipv6: true,
        };
        let v4 = RouteSupport {
            ipv4: true,
            ipv6: false,
        };
        let v6 = RouteSupport {
            ipv4: false,
            ipv6: true,
        };
        let none = RouteSupport::default();
        assert_eq!(QueryStrategy::UseSys.families(both), (true, true));
        assert_eq!(QueryStrategy::UseSys.families(v4), (true, false));
        assert_eq!(QueryStrategy::UseSys.families(v6), (false, true));
        assert_eq!(QueryStrategy::UseSys.families(none), (true, true));
        assert_eq!(QueryStrategy::UseIpv4.families(both), (true, false));
        assert_eq!(QueryStrategy::UseIpv6.families(both), (false, true));
        assert_eq!(QueryStrategy::UseIp.families(none), (true, true));
        assert_eq!(
            QueryStrategy::from_config(Some("UseSys")),
            QueryStrategy::UseSys
        );
    }

    #[tokio::test]
    async fn use_sys_suppresses_the_family_without_a_route() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.query_strategy = QueryStrategy::UseSys;
            config.system_routes = Some(RouteSupport {
                ipv4: true,
                ipv6: false,
            });
        });
        let aaaa = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::AAAA, 1)))
                .await
                .unwrap(),
        );
        assert!(aaaa.answers.is_empty());
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 0);

        let a = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 2)))
                .await
                .unwrap(),
        );
        assert_eq!(first_a(&a), Some(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn use_sys_without_any_route_falls_back_to_use_ip() {
        let upstream = mock_upstream(|request| {
            let answers = match request.queries[0].query_type() {
                RecordType::A => vec![answer_a("example.com", 60, [1, 2, 3, 4])],
                RecordType::AAAA => vec![answer_aaaa(
                    "example.com",
                    60,
                    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                )],
                _ => Vec::new(),
            };
            Some(reply_to(request, answers))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.query_strategy = QueryStrategy::UseSys;
            // A host with no route for either family must not turn every
            // address query into an empty answer.
            config.system_routes = Some(RouteSupport::default());
        });
        let a = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(first_a(&a), Some(Ipv4Addr::new(1, 2, 3, 4)));
        let aaaa = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::AAAA, 2)))
                .await
                .unwrap(),
        );
        assert_eq!(aaaa.answers.len(), 1);
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn stale_refresh_claim_is_single_flight() {
        let resolver = resolver(vec![], |_| {});
        let question = query("example.com", RecordType::A, 1).queries[0].clone();
        let key = CacheKey::new(&question);

        let first = resolver.claim_refresh(key.clone());
        assert!(first.is_some(), "the first stale hit owns the refresh");
        assert!(
            resolver.claim_refresh(key.clone()).is_none(),
            "a burst of stale hits must not spawn another refresh"
        );

        // Releasing the claim lets a later refresh through.
        drop(first);
        resolver.inflight.lock().unwrap().entries.remove(&key);
        assert!(resolver.claim_refresh(key).is_some());
    }

    #[test]
    fn domain_pattern_parses_xray_rules() {
        assert_eq!(
            DomainPattern::parse("Example.COM."),
            Some(DomainPattern::Suffix("example.com".into()))
        );
        assert_eq!(
            DomainPattern::parse("full:example.com"),
            Some(DomainPattern::Exact("example.com".into()))
        );
        assert_eq!(
            DomainPattern::parse("domain:example.com"),
            Some(DomainPattern::Suffix("example.com".into()))
        );
        assert_eq!(
            DomainPattern::parse("keyword:ample"),
            Some(DomainPattern::Keyword("ample".into()))
        );
        assert_eq!(DomainPattern::parse("regexp:.*"), None);
        assert_eq!(DomainPattern::parse(""), None);

        let suffix = DomainPattern::parse("example.com").unwrap();
        assert!(suffix.matches("example.com"));
        assert!(suffix.matches("a.example.com"));
        assert!(!suffix.matches("notexample.com"));
        let exact = DomainPattern::parse("full:example.com").unwrap();
        assert!(exact.matches("example.com"));
        assert!(!exact.matches("a.example.com"));
        let keyword = DomainPattern::parse("keyword:ample").unwrap();
        assert!(keyword.matches("example.org"));
        assert!(!keyword.matches("other.org"));
    }

    #[tokio::test]
    async fn domain_selective_upstream_is_tried_first() {
        let generic = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 1, 1, 1])],
            ))
        })
        .await;
        let special = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [2, 2, 2, 2])],
            ))
        })
        .await;
        let resolver = resolver(
            vec![
                Upstream::plain(generic.addr),
                Upstream::plain(special.addr)
                    .with_domains(vec![DomainPattern::parse("special.example").unwrap()]),
            ],
            |_| {},
        );

        let reply = decode(
            &resolver
                .resolve(&encode(&query("www.special.example", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(first_a(&reply), Some(Ipv4Addr::new(2, 2, 2, 2)));
        assert_eq!(special.queries.load(Ordering::Relaxed), 1);
        assert_eq!(generic.queries.load(Ordering::Relaxed), 0);

        let reply = decode(
            &resolver
                .resolve(&encode(&query("other.example", RecordType::A, 2)))
                .await
                .unwrap(),
        );
        assert_eq!(first_a(&reply), Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(generic.queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn domain_selective_upstream_falls_back_when_it_fails() {
        let fallback = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 1, 1, 1])],
            ))
        })
        .await;
        let silent = mock_upstream(|_| None).await;
        let mut resolver = resolver(
            vec![
                Upstream::plain(fallback.addr),
                Upstream::plain(silent.addr)
                    .with_domains(vec![DomainPattern::parse("special.example").unwrap()]),
            ],
            |_| {},
        );
        resolver.inner_mut().upstream_timeout = Duration::from_millis(50);
        let reply = decode(
            &resolver
                .resolve(&encode(&query("special.example", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(first_a(&reply), Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(silent.queries.load(Ordering::Relaxed), 1);
        assert_eq!(fallback.queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn skip_fallback_keeps_a_server_out_of_the_chain() {
        let generic = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 1, 1, 1])],
            ))
        })
        .await;
        let skipped = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [2, 2, 2, 2])],
            ))
        })
        .await;
        let resolver = resolver(
            vec![
                Upstream::plain(generic.addr),
                Upstream::plain(skipped.addr)
                    .with_domains(vec![DomainPattern::parse("special.example").unwrap()])
                    .with_skip_fallback(true),
            ],
            |_| {},
        );
        let reply = decode(
            &resolver
                .resolve(&encode(&query("other.example", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(first_a(&reply), Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(skipped.queries.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn expected_ips_reject_an_answer_and_fall_back() {
        let wrong = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [9, 9, 9, 9])],
            ))
        })
        .await;
        let right = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [10, 1, 2, 3])],
            ))
        })
        .await;
        let resolver = resolver(
            vec![
                Upstream::plain(wrong.addr).with_expected_ips(vec!["10.0.0.0/8".parse().unwrap()]),
                Upstream::plain(right.addr),
            ],
            |_| {},
        );
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(first_a(&reply), Some(Ipv4Addr::new(10, 1, 2, 3)));
        assert_eq!(wrong.queries.load(Ordering::Relaxed), 1);
        assert_eq!(right.queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn expected_ips_keep_only_matching_records() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![
                    answer_a("example.com", 60, [9, 9, 9, 9]),
                    answer_a("example.com", 60, [10, 1, 1, 1]),
                ],
            ))
        })
        .await;
        let resolver = resolver(
            vec![
                Upstream::plain(upstream.addr)
                    .with_expected_ips(vec!["10.0.0.0/8".parse().unwrap()]),
            ],
            |_| {},
        );
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(first_a(&reply), Some(Ipv4Addr::new(10, 1, 1, 1)));
    }

    #[tokio::test]
    async fn unexpected_ips_reject_an_answer_and_fall_back() {
        let bad = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [10, 0, 0, 1])],
            ))
        })
        .await;
        let good = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [8, 8, 8, 8])],
            ))
        })
        .await;
        let resolver = resolver(
            vec![
                Upstream::plain(bad.addr).with_unexpected_ips(vec!["10.0.0.0/8".parse().unwrap()]),
                Upstream::plain(good.addr),
            ],
            |_| {},
        );
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(first_a(&reply), Some(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(bad.queries.load(Ordering::Relaxed), 1);
        assert_eq!(good.queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn parallel_query_takes_the_first_answer() {
        let slow = mock_upstream_with_delay(Duration::from_millis(100), |request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 1, 1, 1])],
            ))
        })
        .await;
        let fast = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [2, 2, 2, 2])],
            ))
        })
        .await;
        let resolver = resolver(
            vec![Upstream::plain(slow.addr), Upstream::plain(fast.addr)],
            |config| config.parallel_query = true,
        );
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(first_a(&reply), Some(Ipv4Addr::new(2, 2, 2, 2)));
        // Every eligible upstream is asked exactly once; the slow one is
        // dropped when the fast answer wins.
        assert_eq!(slow.queries.load(Ordering::Relaxed), 1);
        assert_eq!(fast.queries.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn serial_query_waits_for_the_first_server() {
        let slow = mock_upstream_with_delay(Duration::from_millis(30), |request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 1, 1, 1])],
            ))
        })
        .await;
        let fast = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [2, 2, 2, 2])],
            ))
        })
        .await;
        let resolver = resolver(
            vec![Upstream::plain(slow.addr), Upstream::plain(fast.addr)],
            |_| {},
        );
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(first_a(&reply), Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(slow.queries.load(Ordering::Relaxed), 1);
        assert_eq!(fast.queries.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn serve_stale_answers_while_refreshing() {
        let answer = Arc::new(AtomicUsize::new(1));
        let counter = Arc::clone(&answer);
        let upstream = mock_upstream(move |request| {
            let value = counter.load(Ordering::Relaxed) as u8;
            Some(reply_to(
                request,
                vec![answer_a("example.com", 1, [10, 0, 0, value])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.serve_stale = true;
            config.serve_expired_ttl = Duration::from_secs(30);
        });
        let query = encode(&query("example.com", RecordType::A, 1));
        let first = decode(&resolver.resolve(&query).await.unwrap());
        assert_eq!(first_a(&first), Some(Ipv4Addr::new(10, 0, 0, 1)));

        // The entry expires, the upstream now has a new address.
        answer.store(2, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let stale = decode(&resolver.resolve(&query).await.unwrap());
        assert_eq!(first_a(&stale), Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(stale.answers[0].ttl, 1);

        // The background refresh replaces the entry.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let reply = decode(&resolver.resolve(&query).await.unwrap());
                if first_a(&reply) == Some(Ipv4Addr::new(10, 0, 0, 2)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("stale entry refreshed");
    }

    #[tokio::test]
    async fn stale_refresh_runs_at_most_once_per_question() {
        let answer = Arc::new(AtomicUsize::new(1));
        let counter = Arc::clone(&answer);
        // The delay keeps the refresh in flight long enough for the second
        // stale query to arrive while it runs.
        let upstream = mock_upstream_with_delay(Duration::from_millis(200), move |request| {
            let value = counter.load(Ordering::Relaxed) as u8;
            Some(reply_to(
                request,
                vec![answer_a("example.com", 1, [10, 0, 0, value])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.serve_stale = true;
            config.serve_expired_ttl = Duration::from_secs(30);
        });
        let query = encode(&query("example.com", RecordType::A, 1));
        let first = decode(&resolver.resolve(&query).await.unwrap());
        assert_eq!(first_a(&first), Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);

        answer.store(2, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let (left, right) = tokio::join!(resolver.resolve(&query), resolver.resolve(&query));
        assert_eq!(
            first_a(&decode(&left.unwrap())),
            Some(Ipv4Addr::new(10, 0, 0, 1))
        );
        assert_eq!(
            first_a(&decode(&right.unwrap())),
            Some(Ipv4Addr::new(10, 0, 0, 1))
        );

        // Wait for the single background refresh to land, then check that a
        // burst of stale hits produced exactly one upstream query.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let reply = decode(&resolver.resolve(&query).await.unwrap());
                if first_a(&reply) == Some(Ipv4Addr::new(10, 0, 0, 2)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("stale entry refreshed");
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn upstream_error_keeps_stale_answer_until_window_expires() {
        let silent = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&silent);
        let upstream = mock_upstream(move |request| {
            if flag.load(Ordering::Relaxed) {
                return None;
            }
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [10, 0, 0, 1])],
            ))
        })
        .await;
        let mut resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.ttl_max = Duration::from_millis(100);
            config.serve_stale = true;
            config.serve_expired_ttl = Duration::from_millis(200);
        });
        resolver.inner_mut().upstream_timeout = Duration::from_millis(50);
        let query = encode(&query("example.com", RecordType::A, 1));
        resolver.resolve(&query).await.unwrap();

        // Past the TTL but inside the serve-stale window: the stale answer is
        // served even though the refresh fails.
        silent.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let stale = decode(&resolver.resolve(&query).await.unwrap());
        assert_eq!(stale.metadata.response_code, ResponseCode::NoError);
        assert_eq!(first_a(&stale), Some(Ipv4Addr::new(10, 0, 0, 1)));

        // Past the window the entry is dropped and a failing upstream is a
        // SERVFAIL, never a panic or an empty reply.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let expired = decode(&resolver.resolve(&query).await.unwrap());
        assert_eq!(expired.metadata.response_code, ResponseCode::ServFail);
        assert!(expired.answers.is_empty());
    }

    #[tokio::test]
    async fn upstream_error_without_cache_is_servfail() {
        let silent = mock_upstream(|_| None).await;
        let mut resolver = resolver(vec![Upstream::plain(silent.addr)], |_| {});
        resolver.inner_mut().upstream_timeout = Duration::from_millis(50);
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert!(reply.answers.is_empty());
    }

    // --- cache correctness --------------------------------------------------

    #[test]
    fn claim_refresh_is_released_when_its_guard_drops() {
        let resolver = resolver(vec![], |_| {});
        let question = query("example.com", RecordType::A, 1).queries[0].clone();
        let key = CacheKey::new(&question);
        let (generation, _sender) = resolver.claim_refresh(key.clone()).expect("first claim");
        assert!(resolver.claim_refresh(key.clone()).is_none());
        drop(LeaderGuard {
            table: &resolver.inflight,
            key: key.clone(),
            generation,
        });
        assert!(
            resolver.claim_refresh(key).is_some(),
            "the claim must be released with its guard"
        );
    }

    #[test]
    fn negative_ttl_is_clamped_to_five_minutes() {
        let resolver = resolver(vec![], |_| {});
        assert_eq!(
            resolver.clamp_ttl(Duration::from_secs(3600), true),
            Duration::from_secs(300)
        );
        assert_eq!(
            resolver.clamp_ttl(Duration::from_secs(3600), false),
            Duration::from_secs(3600)
        );
        assert_eq!(
            resolver.clamp_ttl(Duration::ZERO, false),
            Duration::from_secs(1),
            "ttl_min is a lower bound"
        );
    }

    #[tokio::test]
    async fn concurrent_queries_share_a_failed_upstream_attempt() {
        let silent = mock_upstream(|_| None).await;
        let mut resolver = resolver(vec![Upstream::plain(silent.addr)], |_| {});
        resolver.inner_mut().upstream_timeout = Duration::from_millis(50);
        let resolver = Arc::new(resolver);
        let query = encode(&query("example.com", RecordType::A, 1));
        let mut tasks = Vec::new();
        for _ in 0..10 {
            let resolver = Arc::clone(&resolver);
            let query = query.clone();
            tasks.push(tokio::spawn(async move {
                resolver.resolve(&query).await.unwrap()
            }));
        }
        for task in tasks {
            let reply = decode(&task.await.unwrap());
            assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        }
        assert_eq!(
            silent.queries.load(Ordering::Relaxed),
            1,
            "followers reuse the leader's failed attempt"
        );
    }

    #[tokio::test]
    async fn serve_stale_window_expires() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 1, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.serve_stale = true;
            config.serve_expired_ttl = Duration::from_millis(100);
        });
        let query = encode(&query("example.com", RecordType::A, 1));
        resolver.resolve(&query).await.unwrap();
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 1);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        resolver.resolve(&query).await.unwrap();
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 2);
    }

    // ----------------------------------------------------------------------
    // Cache unit tests: deterministic, no network, no clock dependence.
    // ----------------------------------------------------------------------

    fn cache_key(name: &str, record_type: RecordType) -> CacheKey {
        CacheKey::new(&query(name, record_type, 1).queries[0])
    }

    #[test]
    fn cache_capacity_zero_disables_caching() {
        let mut cache = Cache::new(0);
        let key = cache_key("example.com", RecordType::A);
        let now = Instant::now();
        cache.insert(key.clone(), vec![1, 2, 3], Duration::from_secs(60), now);
        assert!(
            cache.entries.is_empty(),
            "a zero-capacity cache stores nothing"
        );
        assert!(cache.get(&key, now, StalePolicy::Disabled).is_none());
    }

    #[test]
    fn cache_never_exceeds_capacity() {
        const CAPACITY: usize = 3;
        let mut cache = Cache::new(CAPACITY);
        let now = Instant::now();
        for index in 0..10 {
            let key = cache_key(&format!("host{index}.example.com"), RecordType::A);
            cache.insert(key, vec![index as u8], Duration::from_secs(60), now);
            assert!(
                cache.entries.len() <= CAPACITY,
                "after insert {index}: {} entries",
                cache.entries.len()
            );
        }
        assert_eq!(cache.entries.len(), CAPACITY);
    }

    #[test]
    fn cache_get_refreshes_lru_order() {
        let mut cache = Cache::new(2);
        let now = Instant::now();
        let a = cache_key("a.example.com", RecordType::A);
        let b = cache_key("b.example.com", RecordType::A);
        let c = cache_key("c.example.com", RecordType::A);
        cache.insert(a.clone(), vec![1], Duration::from_secs(60), now);
        cache.insert(b.clone(), vec![2], Duration::from_secs(60), now);
        // Touch a so b becomes the least recently used entry.
        assert!(cache.get(&a, now, StalePolicy::Disabled).is_some());
        cache.insert(c.clone(), vec![3], Duration::from_secs(60), now);
        assert!(cache.get(&a, now, StalePolicy::Disabled).is_some());
        assert!(cache.get(&c, now, StalePolicy::Disabled).is_some());
        assert!(
            cache.get(&b, now, StalePolicy::Disabled).is_none(),
            "b must have been evicted as the LRU entry"
        );
    }

    #[test]
    fn cache_updating_existing_key_does_not_evict() {
        let mut cache = Cache::new(1);
        let now = Instant::now();
        let key = cache_key("example.com", RecordType::A);
        cache.insert(key.clone(), vec![1], Duration::from_secs(60), now);
        cache.insert(key.clone(), vec![2], Duration::from_secs(60), now);
        assert_eq!(cache.entries.len(), 1);
        let hit = cache.get(&key, now, StalePolicy::Disabled).unwrap();
        assert_eq!(
            hit.response,
            vec![2],
            "the newer response replaced the old one"
        );
    }

    #[test]
    fn cache_expired_entry_is_removed_on_get() {
        let mut cache = Cache::new(4);
        let stored = Instant::now();
        let key = cache_key("example.com", RecordType::A);
        cache.insert(key.clone(), vec![1], Duration::from_secs(10), stored);
        let later = stored + Duration::from_secs(11);
        assert!(cache.get(&key, later, StalePolicy::Disabled).is_none());
        assert!(
            cache.entries.is_empty(),
            "an expired entry is dropped, not kept"
        );
    }

    #[test]
    fn cache_hit_reports_elapsed_whole_seconds() {
        let mut cache = Cache::new(4);
        let stored = Instant::now();
        let key = cache_key("example.com", RecordType::A);
        cache.insert(key.clone(), vec![1], Duration::from_secs(60), stored);
        let hit = cache
            .get(
                &key,
                stored + Duration::from_millis(5500),
                StalePolicy::Disabled,
            )
            .unwrap();
        assert_eq!(hit.elapsed, 5);
        assert!(!hit.stale);
    }

    #[test]
    fn cache_serves_stale_only_inside_the_window() {
        let mut cache = Cache::new(4);
        let stored = Instant::now();
        let key = cache_key("example.com", RecordType::A);
        cache.insert(key.clone(), vec![1], Duration::from_secs(10), stored);
        let window = StalePolicy::Window(Duration::from_secs(5));

        // Past the TTL but inside the window: served as stale.
        let hit = cache
            .get(&key, stored + Duration::from_secs(12), window)
            .unwrap();
        assert!(hit.stale);
        // Exactly at ttl + window the entry is no longer served.
        assert!(
            cache
                .get(&key, stored + Duration::from_secs(15), window)
                .is_none()
        );
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn cache_unlimited_stale_keeps_serving() {
        let mut cache = Cache::new(4);
        let stored = Instant::now();
        let key = cache_key("example.com", RecordType::A);
        cache.insert(key.clone(), vec![1], Duration::from_secs(1), stored);
        let hit = cache
            .get(
                &key,
                stored + Duration::from_secs(86_400),
                StalePolicy::Unlimited,
            )
            .unwrap();
        assert!(hit.stale);
    }

    /// Seeded linear congruential generator: the property test is fully
    /// deterministic, with no dependency on a random number crate.
    fn next_seed(seed: &mut u64) -> u64 {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *seed >> 33
    }

    #[test]
    fn cache_random_insert_get_sequence_stays_within_capacity() {
        const CAPACITY: usize = 8;
        let mut cache = Cache::new(CAPACITY);
        let keys: Vec<CacheKey> = (0..12)
            .map(|index| cache_key(&format!("host{index}.example.com"), RecordType::A))
            .collect();
        let mut now = Instant::now();
        let mut seed = 0x5eed_u64;
        for step in 0..2_000 {
            let key = keys[(next_seed(&mut seed) as usize) % keys.len()].clone();
            if next_seed(&mut seed).is_multiple_of(3) {
                let ttl = Duration::from_millis(next_seed(&mut seed) % 5_000);
                cache.insert(key, vec![step as u8], ttl, now);
            } else {
                let _ = cache.get(&key, now, StalePolicy::Window(Duration::from_secs(1)));
            }
            assert!(
                cache.entries.len() <= CAPACITY,
                "step {step}: {} entries exceed the cap",
                cache.entries.len()
            );
            now += Duration::from_millis(next_seed(&mut seed) % 2_000);
        }
    }

    // ----------------------------------------------------------------------
    // Persistent cache tests (T253): save/load, TTL, corruption, cap,
    // network change, concurrency. Explicit temp paths only — the default
    // path is disabled under cfg(test).
    // ----------------------------------------------------------------------

    fn persist_temp_path(tag: &str) -> (PathBuf, PathBuf) {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "svwin-dns-persist-test-{}-{seq}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("dns-cache.bin");
        (path, dir)
    }

    fn persist_resolver(upstreams: Vec<Upstream>, path: &Path) -> DnsResolver {
        let path = path.to_path_buf();
        resolver(upstreams, move |config| {
            config.persist_cache_path = Some(path);
        })
    }

    fn persisted_entry(
        name: &str,
        record_type: RecordType,
        stored_unix: u64,
        expires_unix: u64,
        last_used: u64,
    ) -> PersistedEntry {
        let request = query(name, record_type, 1);
        let response = encode(&reply_to(&request, vec![answer_a(name, 60, [1, 2, 3, 4])]));
        PersistedEntry {
            key: cache_key(name, record_type),
            response,
            stored_unix,
            expires_unix,
            last_used,
        }
    }

    #[tokio::test]
    async fn persist_roundtrip_serves_after_restart_without_upstream() {
        let (path, dir) = persist_temp_path("roundtrip");
        let upstream = mock_upstream(|request| {
            let name = request.queries[0].name().to_utf8();
            Some(reply_to(request, vec![answer_a(&name, 60, [9, 9, 9, 9])]))
        })
        .await;
        let queries = Arc::clone(&upstream.queries);

        let first = persist_resolver(vec![Upstream::plain(upstream.addr)], &path);
        first
            .resolve(&encode(&query("example.com", RecordType::A, 1)))
            .await
            .expect("first resolve");
        assert_eq!(queries.load(Ordering::Relaxed), 1);
        first.flush_persistent_cache().expect("flush");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("cache file")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "cache file mode {mode:o}");
        }
        let residue: Vec<_> = std::fs::read_dir(&dir)
            .expect("read dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(residue.is_empty(), "temp residue: {residue:?}");

        // A fresh resolver over the same file is the post-restart client:
        // the answer must come from the loaded cache, not the network.
        drop(first);
        let second = persist_resolver(vec![Upstream::plain(upstream.addr)], &path);
        let reply = second
            .resolve(&encode(&query("example.com", RecordType::A, 2)))
            .await
            .expect("resolve after restart");
        let message = decode(&reply);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.metadata.id, 2);
        assert_eq!(
            queries.load(Ordering::Relaxed),
            1,
            "post-restart resolve must not reach the upstream"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn persist_load_drops_expired_and_backdates_survivors() {
        let (path, dir) = persist_temp_path("ttl");
        let now = persist_now_unix_secs().expect("clock after epoch");
        let entries = vec![
            // Expired 60 s ago: must not load.
            persisted_entry("gone.example.com", RecordType::A, now - 120, now - 60, 1),
            // Stored 30 s ago with a 60 s TTL: loads with 30 s of age, so
            // record TTLs are decremented as if it never restarted.
            persisted_entry("kept.example.com", RecordType::A, now - 30, now + 30, 2),
        ];
        persist_write_atomic(&path, &serialize_persisted(entries, MAX_PERSIST_BYTES))
            .expect("write cache file");

        let cache = ShardedCache::new(16);
        load_persisted_cache(&cache, &path);
        let now_instant = Instant::now();
        assert!(
            cache
                .get(
                    &cache_key("gone.example.com", RecordType::A),
                    now_instant,
                    StalePolicy::Disabled
                )
                .is_none(),
            "expired entry must not load"
        );
        let hit = cache
            .get(
                &cache_key("kept.example.com", RecordType::A),
                now_instant,
                StalePolicy::Disabled,
            )
            .expect("survivor loads");
        assert!(
            (25..=35).contains(&hit.elapsed),
            "loaded entry is backdated by its wall-clock age, elapsed={}",
            hit.elapsed
        );
        assert!(!hit.stale);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn persist_corrupt_and_foreign_files_are_ignored() {
        let (path, dir) = persist_temp_path("corrupt");
        let upstream = mock_upstream(|request| {
            let name = request.queries[0].name().to_utf8();
            Some(reply_to(request, vec![answer_a(&name, 60, [5, 5, 5, 5])]))
        })
        .await;
        let queries = Arc::clone(&upstream.queries);
        let now = persist_now_unix_secs().expect("clock after epoch");
        let good = serialize_persisted(
            vec![persisted_entry(
                "example.com",
                RecordType::A,
                now,
                now + 600,
                1,
            )],
            MAX_PERSIST_BYTES,
        );

        // One flipped payload byte breaks the whole-file checksum.
        let mut flipped = good.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0xFF;
        assert!(parse_persisted(&flipped, MAX_PERSIST_BYTES).is_none());

        // Foreign version magic with a *valid* checksum is still rejected.
        let mut foreign = good.clone();
        foreign[..8].copy_from_slice(b"SVWDNS99");
        let digest = Sha256::digest(&foreign[..foreign.len() - PERSIST_CHECKSUM_LEN]);
        let tail = foreign.len() - PERSIST_CHECKSUM_LEN;
        foreign[tail..].copy_from_slice(&digest);
        assert!(parse_persisted(&foreign, MAX_PERSIST_BYTES).is_none());

        // Trailing garbage and truncation are rejected too.
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(parse_persisted(&trailing, MAX_PERSIST_BYTES).is_none());
        assert!(parse_persisted(&good[..good.len() - 3], MAX_PERSIST_BYTES).is_none());
        assert!(parse_persisted(b"not a dns cache", MAX_PERSIST_BYTES).is_none());
        assert!(parse_persisted(&vec![0u8; MAX_PERSIST_BYTES + 1], MAX_PERSIST_BYTES).is_none());

        // Each corrupt variant on disk: the resolver starts cold and the
        // upstream answers normally (never a failed resolve).
        for (index, bytes) in [flipped, foreign, trailing].into_iter().enumerate() {
            std::fs::write(&path, &bytes).expect("write corrupt cache");
            let resolver = persist_resolver(vec![Upstream::plain(upstream.addr)], &path);
            let before = queries.load(Ordering::Relaxed);
            resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .expect("resolve with corrupt cache file");
            assert_eq!(
                queries.load(Ordering::Relaxed),
                before + 1,
                "corrupt variant {index} must start cold"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn persist_size_cap_keeps_most_recently_used() {
        let now = persist_now_unix_secs().expect("clock after epoch");
        let entries: Vec<PersistedEntry> = (0..20u64)
            .map(|i| {
                let mut entry = persisted_entry(
                    &format!("host{i}.example.com"),
                    RecordType::A,
                    now,
                    now + 600,
                    i,
                );
                entry.response = vec![i as u8; 200];
                entry
            })
            .collect();
        let bytes = serialize_persisted(entries, 1024);
        assert!(bytes.len() <= 1024, "size {}", bytes.len());
        let loaded = parse_persisted(&bytes, 1024).expect("capped file parses");
        assert!(!loaded.is_empty() && loaded.len() < 20);
        assert_eq!(
            loaded[0].last_used, 19,
            "most recently used entry is kept first"
        );
        assert!(
            loaded.iter().all(|e| e.last_used > 10),
            "oldest entries are evicted, kept: {:?}",
            loaded.iter().map(|e| e.last_used).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn persist_network_change_clears_cache_and_file() {
        let (path, dir) = persist_temp_path("netchange");
        let upstream = mock_upstream(|request| {
            let name = request.queries[0].name().to_utf8();
            Some(reply_to(request, vec![answer_a(&name, 60, [7, 7, 7, 7])]))
        })
        .await;
        let queries = Arc::clone(&upstream.queries);
        let resolver = persist_resolver(vec![Upstream::plain(upstream.addr)], &path);
        resolver
            .resolve(&encode(&query("example.com", RecordType::A, 1)))
            .await
            .expect("prime");
        resolver.flush_persistent_cache().expect("flush");
        assert!(path.exists(), "cache persisted before rebind");

        resolver.on_network_change();
        assert!(!path.exists(), "rebind removes the persisted cache");
        resolver
            .resolve(&encode(&query("example.com", RecordType::A, 2)))
            .await
            .expect("resolve after rebind");
        assert_eq!(
            queries.load(Ordering::Relaxed),
            2,
            "in-memory cache cleared on rebind"
        );

        // Flush, rebind again, restart: nothing may come back from disk.
        resolver.flush_persistent_cache().expect("flush");
        resolver.on_network_change();
        let restarted = persist_resolver(vec![Upstream::plain(upstream.addr)], &path);
        restarted
            .resolve(&encode(&query("example.com", RecordType::A, 3)))
            .await
            .expect("resolve after restart");
        assert_eq!(
            queries.load(Ordering::Relaxed),
            3,
            "post-rebind restart starts cold"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn persist_concurrent_resolves_and_flushes() {
        let (path, dir) = persist_temp_path("concurrent");
        let upstream = mock_upstream_with_delay(Duration::from_millis(1), |request| {
            let name = request.queries[0].name().to_utf8();
            Some(reply_to(request, vec![answer_a(&name, 60, [3, 3, 3, 3])]))
        })
        .await;
        let queries = Arc::clone(&upstream.queries);
        let resolver = Arc::new(persist_resolver(
            vec![Upstream::plain(upstream.addr)],
            &path,
        ));

        let mut handles = Vec::new();
        for host in 0..8 {
            let resolver = Arc::clone(&resolver);
            handles.push(tokio::spawn(async move {
                let name = format!("host{host}.example.com");
                for id in 0..5u16 {
                    resolver
                        .resolve(&encode(&query(&name, RecordType::A, id)))
                        .await
                        .expect("concurrent resolve");
                }
            }));
        }
        for _ in 0..2 {
            let resolver = Arc::clone(&resolver);
            handles.push(tokio::spawn(async move {
                for _ in 0..10 {
                    resolver.flush_persistent_cache().expect("concurrent flush");
                }
            }));
        }
        for handle in handles {
            handle.await.expect("task");
        }
        resolver.flush_persistent_cache().expect("final flush");
        let primed = queries.load(Ordering::Relaxed);

        let restarted = persist_resolver(vec![Upstream::plain(upstream.addr)], &path);
        for host in 0..8 {
            let name = format!("host{host}.example.com");
            restarted
                .resolve(&encode(&query(&name, RecordType::A, 1)))
                .await
                .expect("post-restart resolve");
        }
        assert_eq!(
            queries.load(Ordering::Relaxed),
            primed,
            "every concurrently resolved name survived the restart"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn persist_disabled_never_touches_the_file() {
        let (path, dir) = persist_temp_path("disabled");
        let upstream = mock_upstream(|request| {
            let name = request.queries[0].name().to_utf8();
            Some(reply_to(request, vec![answer_a(&name, 60, [4, 4, 4, 4])]))
        })
        .await;
        let off_path = path.clone();
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], move |config| {
            config.persist_cache = false;
            config.persist_cache_path = Some(off_path);
        });
        resolver
            .resolve(&encode(&query("example.com", RecordType::A, 1)))
            .await
            .expect("resolve");
        resolver.flush_persistent_cache().expect("flush is a no-op");
        resolver.on_network_change();
        assert!(!path.exists(), "disabled persistence writes nothing");
        let _ = std::fs::remove_dir_all(dir);
    }

    // ----------------------------------------------------------------------
    // Cache correctness at the resolver level.
    // ----------------------------------------------------------------------

    #[tokio::test]
    async fn upstream_servfail_is_not_cached() {
        let upstream = mock_upstream(|request| {
            let mut response = reply_to(request, vec![]);
            response.metadata.response_code = ResponseCode::ServFail;
            Some(response)
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let query = encode(&query("example.com", RecordType::A, 1));
        for _ in 0..2 {
            let reply = decode(&resolver.resolve(&query).await.unwrap());
            assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        }
        assert_eq!(
            upstream.queries.load(Ordering::Relaxed),
            2,
            "SERVFAIL must not be cached"
        );
    }

    #[tokio::test]
    async fn truncated_response_is_not_cached() {
        let upstream = mock_upstream(|request| {
            let mut response = reply_to(request, vec![answer_a("example.com", 60, [1, 2, 3, 4])]);
            response.metadata.truncation = true;
            Some(response)
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let query = encode(&query("example.com", RecordType::A, 1));
        for _ in 0..2 {
            resolver.resolve(&query).await.unwrap();
        }
        assert_eq!(
            upstream.queries.load(Ordering::Relaxed),
            2,
            "a truncated answer must not be cached"
        );
    }

    #[tokio::test]
    async fn cancelled_leader_leaves_no_inflight_entry() {
        let upstream = mock_upstream_with_delay(Duration::from_millis(100), |request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let query = encode(&query("example.com", RecordType::A, 1));
        let cancelled =
            tokio::time::timeout(Duration::from_millis(20), resolver.resolve(&query)).await;
        assert!(cancelled.is_err(), "the leader must be cancelled");
        assert!(
            resolver.inflight.lock().unwrap().entries.is_empty(),
            "a cancelled leader must not leak its in-flight entry"
        );
    }

    #[test]
    fn leader_guard_only_removes_its_own_generation() {
        let table = Mutex::new(InFlightTable::default());
        let key = cache_key("example.com", RecordType::A);
        let (_, receiver) = watch::channel(FlightState::Pending);
        let old_generation = table.lock().unwrap().insert(key.clone(), receiver.clone());
        let new_generation = table.lock().unwrap().insert(key.clone(), receiver);
        assert_ne!(old_generation, new_generation);

        // The stale leader goes away after a newer attempt owns the entry.
        drop(LeaderGuard {
            table: &table,
            key: key.clone(),
            generation: old_generation,
        });
        assert_eq!(
            table
                .lock()
                .unwrap()
                .entries
                .get(&key)
                .map(|entry| entry.generation),
            Some(new_generation),
            "the newer attempt must survive the stale guard"
        );

        // The matching guard removes it.
        drop(LeaderGuard {
            table: &table,
            key: key.clone(),
            generation: new_generation,
        });
        assert!(table.lock().unwrap().entries.is_empty());
    }

    // ----------------------------------------------------------------------
    // T174: Resolver interface, cancellation, sharded cache, UDP pool.
    // ----------------------------------------------------------------------

    #[tokio::test]
    async fn resolver_trait_resolves_hosts_and_honours_cancel() {
        let resolver = resolver(vec![], |config| {
            config.hosts.insert(
                "trait.example".into(),
                vec![IpAddr::V4(Ipv4Addr::new(7, 7, 7, 7))],
            );
        });
        assert_eq!(
            Resolver::resolve(&resolver, "trait.example").await,
            vec![IpAddr::V4(Ipv4Addr::new(7, 7, 7, 7))]
        );

        let token = CancelToken::new();
        token.cancel();
        let addresses = resolver.resolve_cancellable("other.example", &token).await;
        assert!(
            addresses.is_empty(),
            "an already cancelled token must return no answer"
        );
    }

    #[tokio::test]
    async fn cancel_token_wakes_a_waiter() {
        let token = CancelToken::new();
        let cancelled = token.cancelled();
        tokio::pin!(cancelled);
        let mut fired = false;
        tokio::select! {
            _ = &mut cancelled => fired = true,
            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
        assert!(!fired, "the token is not cancelled yet");
        token.cancel();
        tokio::time::timeout(Duration::from_secs(1), cancelled)
            .await
            .expect("cancelled() must wake after cancel()");
    }

    #[test]
    fn sharded_cache_splits_capacity_only_when_worth_it() {
        let large = ShardedCache::new(1024);
        assert_eq!(large.shards.len(), CACHE_SHARDS);
        assert_eq!(
            large.shards[0].lock().unwrap().capacity,
            1024 / CACHE_SHARDS
        );
        let tiny = ShardedCache::new(4);
        assert_eq!(tiny.shards.len(), 1, "a tiny cache keeps one LRU");
        let disabled = ShardedCache::new(0);
        assert_eq!(disabled.shards.len(), 1);
        assert_eq!(disabled.shards[0].lock().unwrap().capacity, 0);
    }

    #[test]
    fn sharded_cache_serves_entries_from_any_shard() {
        let cache = ShardedCache::new(1024);
        let now = Instant::now();
        let key = CacheKey::new(&query("shard.example.com", RecordType::A, 1).queries[0]);
        cache.insert(key.clone(), vec![9], Duration::from_secs(60), now);
        let hit = cache
            .get(&key, now, StalePolicy::Disabled)
            .expect("entry must be found in its shard");
        assert_eq!(hit.response, vec![9]);
    }

    #[tokio::test]
    async fn udp_socket_is_reused_across_uncached_queries() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let protector = Arc::new(RecordingProtector::default());
        let resolver = DnsResolver::new(
            DnsConfig {
                upstreams: vec![Upstream::plain(upstream.addr)],
                // No cache: every query really goes upstream.
                cache_capacity: 0,
                ..DnsConfig::default()
            },
            protector.clone(),
        );
        for id in 0..3 {
            resolver
                .resolve(&encode(&query("example.com", RecordType::A, id)))
                .await
                .unwrap();
        }
        assert_eq!(upstream.queries.load(Ordering::Relaxed), 3);
        assert_eq!(
            protector.fds().len(),
            1,
            "three queries reuse one protected socket"
        );
    }

    #[tokio::test]
    async fn lookup_routing_asks_recursively() {
        // Public resolvers answer REFUSED to RD=0 (observed with 1.1.1.1),
        // so the routing lookup must set RD like Xray does.
        let recursive = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&recursive);
        let upstream = mock_upstream(move |request| {
            seen.store(request.metadata.recursion_desired, Ordering::Relaxed);
            match request.queries[0].query_type() {
                RecordType::A => Some(reply_to(
                    request,
                    vec![answer_a("example.com", 60, [1, 2, 3, 4])],
                )),
                _ => Some(reply_to(request, Vec::new())),
            }
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        assert_eq!(
            resolver.lookup_routing("example.com").await,
            vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
        );
        assert!(
            recursive.load(Ordering::Relaxed),
            "routing lookups must be recursive"
        );
    }

    // --- T396: byte-level cache fast path -----------------------------------

    /// Cached reply as `cache_store` persists it: a full response with
    /// authority/additional sections and the OPT record stripped.
    fn cached_fixture() -> Vec<u8> {
        let request = query("cached.example.com", RecordType::A, 7);
        let mut response = reply_to(
            &request,
            vec![
                answer_a("cached.example.com", 300, [1, 2, 3, 4]),
                answer_a("cached.example.com", 120, [5, 6, 7, 8]),
            ],
        );
        response.add_authority(Record::from_rdata(
            Name::from_ascii("example.com").expect("name"),
            60,
            RData::SOA(SOA::new(
                Name::from_ascii("ns.example.com").expect("name"),
                Name::from_ascii("hostmaster.example.com").expect("name"),
                1,
                3600,
                600,
                86400,
                30,
            )),
        ));
        response.add_additional(answer_a("ns.example.com", 90, [9, 9, 9, 9]));
        response.edns = None;
        encode(&response)
    }

    /// The byte fast path must produce exactly what the parse/encode path
    /// produces - the existing code is the oracle, the fast path is the
    /// candidate - for every elapsed time and with or without EDNS0.
    #[test]
    fn patched_cache_reply_matches_the_parsed_path() {
        let resolver = resolver(vec![], |_| {});
        let cached = cached_fixture();
        let mut request = query("cached.example.com", RecordType::A, 42);
        for elapsed in [0u32, 1, 59, 120, 3600, u32::MAX] {
            for with_edns in [false, true] {
                if with_edns {
                    let mut edns = Edns::new();
                    edns.set_max_payload(1232);
                    edns.set_dnssec_ok(true);
                    request.set_edns(edns);
                } else {
                    request.edns = None;
                }
                let hit = CacheHit {
                    response: cached.clone(),
                    elapsed,
                    stale: false,
                };
                let (slow, stale) = resolver.cache_response(hit, &request).expect("slow path");
                assert!(!stale);
                let slow = finalize(&request, &slow, ReplyTransport::Udp).expect("slow encodes");
                let fast =
                    patch_cached_reply(&cached, &request, elapsed, reply_limit(&request), false)
                        .expect("fast path");
                assert_eq!(
                    decode(&fast),
                    decode(&slow),
                    "elapsed={elapsed} edns={with_edns}"
                );
            }
        }
    }

    #[test]
    fn patched_cache_reply_gives_up_when_it_cannot_reproduce_the_reply() {
        let request = query("cached.example.com", RecordType::A, 1);
        let cached = cached_fixture();
        // A limit below the message size is left to `finalize` (TC bit).
        assert!(patch_cached_reply(&cached, &request, 0, 8, false).is_none());
        // A cached message that does not walk cleanly.
        assert!(patch_cached_reply(&cached[..20], &request, 0, 4096, false).is_none());
    }

    #[test]
    fn patched_cache_reply_never_panics_on_damaged_input() {
        let request = query("cached.example.com", RecordType::A, 1);
        let cached = cached_fixture();
        for len in 0..cached.len() {
            let _ = patch_cached_reply(&cached[..len], &request, 5, 4096, false);
        }
        for index in 0..cached.len() {
            let mut flipped = cached.clone();
            flipped[index] ^= 0xFF;
            let _ = patch_cached_reply(&flipped, &request, 5, 4096, false);
        }
    }

    #[tokio::test]
    async fn repeated_query_uses_the_byte_fast_path() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let query = encode(&query("example.com", RecordType::A, 1));
        resolver.resolve(&query).await.unwrap();
        let before = FAST_CACHE_HITS.with(std::cell::Cell::get);
        let reply = decode(&resolver.resolve(&query).await.unwrap());
        assert_eq!(
            FAST_CACHE_HITS.with(std::cell::Cell::get),
            before + 1,
            "the second resolve must take the byte fast path"
        );
        assert_eq!(reply.answers.len(), 1);
    }

    // ----------------------------------------------------------------------
    // T477: hardening oracles - hostile inputs, cache generations, TC -> TCP.
    // ----------------------------------------------------------------------

    /// Deterministic xorshift64 generator (same shape as the proto fuzz
    /// tests): every failure is reproducible from the iteration index.
    struct FuzzRng(u64);

    impl FuzzRng {
        fn next(&mut self) -> u64 {
            let mut state = self.0;
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            self.0 = state;
            state
        }
    }

    /// A UDP upstream that sends `reply` verbatim for every query, with the
    /// query id patched into the first two header bytes when present: the
    /// hostile-response oracle.
    async fn raw_upstream(reply: Vec<u8>) -> MockUpstream {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let addr = socket.local_addr().expect("addr");
        let queries = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&queries);
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_UPSTREAM_REPLY];
            loop {
                let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                    break;
                };
                counter.fetch_add(1, Ordering::Relaxed);
                let mut bytes = reply.clone();
                if bytes.len() >= 2 && len >= 2 {
                    bytes[..2].copy_from_slice(&buffer[..2]);
                }
                let _ = socket.send_to(&bytes, peer).await;
            }
        });
        MockUpstream {
            addr,
            queries,
            task,
        }
    }

    /// Reads one length-prefixed DNS message from a TCP stream.
    async fn read_tcp_dns(stream: &mut tokio::net::TcpStream) -> std::io::Result<Message> {
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).await?;
        let mut buffer = vec![0u8; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut buffer).await?;
        Message::from_vec(&buffer).map_err(std::io::Error::other)
    }

    /// TCP DNS mock on `address` (the same port as a UDP mock is fine: TCP
    /// and UDP port spaces are independent). One query per connection.
    /// `None` when the address is taken (the caller skips, like a host
    /// without IPv6).
    async fn tcp_upstream_at<F>(
        address: SocketAddr,
        responder: F,
    ) -> Option<tokio::task::JoinHandle<()>>
    where
        F: Fn(&Message) -> Option<Message> + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(address).await.ok()?;
        let responder = Arc::new(responder);
        Some(tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let responder = Arc::clone(&responder);
                tokio::spawn(async move {
                    let Ok(request) = read_tcp_dns(&mut stream).await else {
                        return;
                    };
                    let Some(response) = responder(&request) else {
                        return;
                    };
                    let Ok(bytes) = response.to_vec() else {
                        return;
                    };
                    let Ok(length) = u16::try_from(bytes.len()) else {
                        return;
                    };
                    if stream.write_all(&length.to_be_bytes()).await.is_err() {
                        return;
                    }
                    let _ = stream.write_all(&bytes).await;
                });
            }
        }))
    }

    #[tokio::test]
    async fn coalesced_follower_echoes_its_own_request_fields() {
        let upstream = mock_upstream_with_delay(Duration::from_millis(100), |request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        // Capacity 0 keeps the follower off the cache path: it must join the
        // leader's in-flight attempt.
        let resolver = Arc::new(resolver(vec![Upstream::plain(upstream.addr)], |config| {
            config.cache_capacity = 0;
        }));
        let leader = {
            let resolver = Arc::clone(&resolver);
            tokio::spawn(async move {
                resolver
                    .resolve(&encode(&query_with_edns(
                        "example.com",
                        RecordType::A,
                        1,
                        4096,
                    )))
                    .await
                    .unwrap()
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let follower = resolver
            .resolve(&encode(&query_with_edns(
                "EXAMPLE.com",
                RecordType::A,
                2,
                512,
            )))
            .await
            .unwrap();
        let leader = decode(&leader.await.unwrap());
        let follower = decode(&follower);
        assert_eq!(leader.edns.map(|edns| edns.max_payload()), Some(4096));
        assert_eq!(
            follower.edns.map(|edns| edns.max_payload()),
            Some(512),
            "a coalesced follower must get its own OPT echoed, not the leader's"
        );
        assert_eq!(
            follower.queries[0].name().to_utf8(),
            "EXAMPLE.com.",
            "the follower's question spelling is echoed back"
        );
    }

    #[test]
    fn persist_skips_a_name_that_cannot_roundtrip() {
        let now = persist_now_unix_secs().expect("clock after epoch");
        // A valid wire name whose *escaped text* exceeds the on-disk cap:
        // non-printable label bytes are written as \DDD.
        let escaped = Name::from_labels(vec![vec![1u8; 63]; 3]).expect("valid wire name");
        let long = normalized_name_of(&escaped);
        assert!(
            long.len() > 253,
            "escaped text must exceed the on-disk name cap: {}",
            long.len()
        );
        let mut hostile = persisted_entry("long.example.com", RecordType::A, now, now + 600, 2);
        hostile.key.name = long.into_boxed_str();
        let good = persisted_entry("kept.example.com", RecordType::A, now, now + 600, 1);
        let bytes = serialize_persisted(vec![hostile, good], MAX_PERSIST_BYTES);
        let loaded = parse_persisted(&bytes, MAX_PERSIST_BYTES)
            .expect("one unpersistable name must not reject the whole file");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].key.name.as_ref(), "kept.example.com");
    }

    #[tokio::test]
    async fn answer_in_flight_across_a_network_change_is_not_cached() {
        let upstream = mock_upstream_with_delay(Duration::from_millis(150), |request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = Arc::new(resolver(vec![Upstream::plain(upstream.addr)], |_| {}));
        let query = encode(&query("example.com", RecordType::A, 1));
        let first = {
            let resolver = Arc::clone(&resolver);
            let query = query.clone();
            tokio::spawn(async move { resolver.resolve(&query).await.unwrap() })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        resolver.on_network_change();
        assert_eq!(decode(&first.await.unwrap()).answers.len(), 1);
        resolver.resolve(&query).await.unwrap();
        assert_eq!(
            upstream.queries.load(Ordering::Relaxed),
            2,
            "an answer from the old network must not repopulate the cleared cache"
        );
    }

    #[tokio::test]
    async fn truncated_udp_answer_is_retried_over_tcp() {
        let truncated = mock_upstream(|request| {
            let mut response = reply_to(request, Vec::new());
            response.metadata.truncation = true;
            Some(response)
        })
        .await;
        let address = truncated.addr;
        let Some(tcp) = tcp_upstream_at(address, |request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [9, 9, 9, 9])],
            ))
        })
        .await
        else {
            return;
        };
        let protector = Arc::new(RecordingProtector::default());
        let resolver = DnsResolver::new(
            DnsConfig {
                upstreams: vec![Upstream::plain(address)],
                ..DnsConfig::default()
            },
            protector.clone(),
        );
        let reply = decode(
            &resolver
                .resolve_tcp(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .expect("tcp retry"),
        );
        assert!(
            !reply.metadata.truncation,
            "a TCP client must not receive a truncated answer"
        );
        assert_eq!(first_a(&reply), Some(Ipv4Addr::new(9, 9, 9, 9)));
        assert_eq!(
            protector.fds().len(),
            2,
            "the UDP socket then the TCP fallback socket are both protected"
        );
        tcp.abort();
    }

    #[tokio::test]
    async fn truncated_udp_answer_is_kept_when_tcp_fails() {
        let truncated = mock_upstream(|request| {
            let mut response = reply_to(request, Vec::new());
            response.metadata.truncation = true;
            Some(response)
        })
        .await;
        // A TCP peer that accepts and immediately closes: the retry fails
        // fast and the truncated answer is delivered as before.
        let Ok(failing) = TcpListener::bind(truncated.addr).await else {
            return;
        };
        let fail_task = tokio::spawn(async move {
            while let Ok((stream, _)) = failing.accept().await {
                drop(stream);
            }
        });
        let resolver = resolver(vec![Upstream::plain(truncated.addr)], |_| {});
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .expect("truncated answer"),
        );
        assert!(
            reply.metadata.truncation,
            "when TCP fails the truncated UDP answer is still delivered"
        );
        fail_task.abort();
    }

    #[tokio::test]
    async fn query_too_large_for_a_datagram_goes_over_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
        let address = listener.local_addr().expect("addr");
        let tcp = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let Ok(request) = read_tcp_dns(&mut stream).await else {
                    continue;
                };
                let Some(question) = request.queries.first() else {
                    continue;
                };
                let response = reply_to(
                    &request,
                    vec![answer_a(&question.name().to_utf8(), 60, [7, 7, 7, 7])],
                );
                // The giant query carried a huge OPT; do not echo it back.
                let mut response = response;
                response.edns = None;
                let Ok(bytes) = response.to_vec() else {
                    continue;
                };
                let Ok(length) = u16::try_from(bytes.len()) else {
                    continue;
                };
                if stream.write_all(&length.to_be_bytes()).await.is_err() {
                    continue;
                }
                let _ = stream.write_all(&bytes).await;
            }
        });
        let protector = Arc::new(RecordingProtector::default());
        let resolver = DnsResolver::new(
            DnsConfig {
                upstreams: vec![Upstream::plain(address)],
                ..DnsConfig::default()
            },
            protector.clone(),
        );
        let mut big = query("example.com", RecordType::A, 5);
        let mut edns = Edns::new();
        edns.set_max_payload(4096);
        edns.options_mut()
            .insert(hickory_proto::rr::rdata::opt::EdnsOption::Unknown(
                65001,
                vec![0u8; 65_480],
            ));
        big.set_edns(edns);
        let encoded = encode(&big);
        assert!(
            encoded.len() > 65_507,
            "the query must exceed one IPv4 datagram: {}",
            encoded.len()
        );
        let reply_bytes = resolver
            .resolve_tcp(&encoded)
            .await
            .expect("a large query falls back to TCP");
        let reply = decode(&reply_bytes);
        assert_eq!(
            first_a(&reply),
            Some(Ipv4Addr::new(7, 7, 7, 7)),
            "reply_len={} protects={}",
            reply_bytes.len(),
            protector.fds().len()
        );
        assert_eq!(
            protector.fds().len(),
            2,
            "the failed UDP attempt then the TCP fallback are both protected"
        );
        tcp.abort();
    }

    #[tokio::test]
    async fn hostile_query_bytes_never_panic_or_hang() {
        let resolver = resolver(vec![], |_| {});
        let base = encode(&query_with_edns("example.com", RecordType::A, 7, 1232));
        let mut rng = FuzzRng(0x477_5eed);
        for iteration in 0..2_000 {
            let mut bytes = base.clone();
            for _ in 0..=(rng.next() % 3) {
                let index = (rng.next() as usize) % bytes.len();
                bytes[index] ^= (rng.next() & 0xFF) as u8;
            }
            if rng.next().is_multiple_of(4) {
                let keep = (rng.next() as usize) % (bytes.len() + 1);
                bytes.truncate(keep);
            }
            // No upstream is configured: a parseable query is answered with
            // SERVFAIL locally, so nothing here waits on the network.
            let outcome = tokio::time::timeout(Duration::from_secs(1), resolver.resolve(&bytes))
                .await
                .unwrap_or_else(|_| panic!("iteration {iteration}: resolve hung"));
            if let Ok(reply) = outcome {
                let message = Message::from_vec(&reply).expect("reply is a DNS message");
                assert_eq!(message.metadata.message_type, MessageType::Response);
            }
        }
    }

    #[test]
    fn hostile_response_bytes_never_panic_the_parser() {
        let request = query("example.com", RecordType::A, 1);
        let base = encode(&reply_to(
            &request,
            vec![answer_a("example.com", 60, [1, 2, 3, 4])],
        ));
        let mut rng = FuzzRng(0x477_0f0d);
        for _ in 0..5_000 {
            let mut bytes = base.clone();
            for _ in 0..=(rng.next() % 4) {
                let index = (rng.next() as usize) % bytes.len();
                bytes[index] ^= (rng.next() & 0xFF) as u8;
            }
            if rng.next().is_multiple_of(3) {
                let keep = (rng.next() as usize) % (bytes.len() + 1);
                bytes.truncate(keep);
            }
            // The oracle is the absence of a panic or a hang: hickory is the
            // only consumer of these bytes.
            let _ = Message::from_vec(&bytes);
        }
    }

    #[tokio::test]
    async fn hostile_upstream_responses_are_rejected_not_fatal() {
        let base_request = query("example.com", RecordType::A, 0x4242);
        let base = encode(&reply_to(
            &base_request,
            vec![answer_a("example.com", 60, [1, 2, 3, 4])],
        ));
        // Compression pointer loop in the question name (points at itself).
        let mut looped = base.clone();
        looped[12..14].copy_from_slice(&[0xC0, 12]);
        // Counts far beyond the payload.
        let mut counts = base.clone();
        counts[4..12].fill(0xFF);
        // An answer whose RDLENGTH runs past the message (the A rdata is the
        // last four bytes, its RDLENGTH the two before).
        let mut rdlen = base.clone();
        let rdlen_at = base.len() - 6;
        rdlen[rdlen_at..rdlen_at + 2].copy_from_slice(&[0xFF, 0xFF]);
        // A label length that runs past the message.
        let mut label = base.clone();
        label[12] = 0xFF;
        let mut cases: Vec<Vec<u8>> = vec![Vec::new(), vec![0u8; 11], looped, counts, rdlen, label];
        for len in [13, 20, base.len() / 2, base.len() - 1] {
            cases.push(base[..len].to_vec());
        }
        for (index, hostile) in cases.into_iter().enumerate() {
            let upstream = raw_upstream(hostile).await;
            let mut resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
            resolver.inner_mut().upstream_timeout = Duration::from_millis(50);
            let outcome = tokio::time::timeout(
                Duration::from_secs(2),
                resolver.resolve(&encode(&query("example.com", RecordType::A, 0x4242))),
            )
            .await
            .unwrap_or_else(|_| panic!("case {index}: resolve hung"));
            let reply = decode(
                &outcome.unwrap_or_else(|err| panic!("case {index}: malformed reply: {err:?}")),
            );
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::ServFail,
                "case {index}: a hostile upstream answer must be dropped"
            );
        }
    }

    #[test]
    fn persisted_cache_parser_never_panics_on_hostile_bytes() {
        let now = persist_now_unix_secs().expect("clock after epoch");
        let good = serialize_persisted(
            vec![persisted_entry(
                "example.com",
                RecordType::A,
                now,
                now + 600,
                1,
            )],
            MAX_PERSIST_BYTES,
        );
        assert!(good.len() > PERSIST_CHECKSUM_LEN);
        let mut rng = FuzzRng(0x477_253);
        for _ in 0..500 {
            let mut bytes = good.clone();
            for _ in 0..=(rng.next() % 4) {
                let index = (rng.next() as usize) % (bytes.len() - PERSIST_CHECKSUM_LEN);
                bytes[index] ^= (rng.next() & 0xFF) as u8;
            }
            // Recompute the checksum so the parser reaches the payload checks
            // instead of rejecting at the integrity gate.
            let payload_len = bytes.len() - PERSIST_CHECKSUM_LEN;
            let digest = Sha256::digest(&bytes[..payload_len]);
            bytes[payload_len..].copy_from_slice(&digest);
            let _ = parse_persisted(&bytes, MAX_PERSIST_BYTES);
        }
    }

    /// A persisted A answer can carry AAAA glue from a run where IPv6 was
    /// on; after a restart with the tunnel IPv4-only the byte fast path must
    /// not hand that AAAA to the client (the parsed path strips it).
    #[tokio::test]
    async fn byte_fast_path_keeps_ipv6_out_when_disabled() {
        let upstream = mock_upstream(|request| {
            let mut response = reply_to(request, vec![answer_a("example.com", 60, [1, 2, 3, 4])]);
            response
                .additionals
                .push(answer_aaaa("ns.example.com", 60, Ipv6Addr::LOCALHOST));
            Some(response)
        })
        .await;
        let (path, dir) = persist_temp_path("ipv6-off");
        let first = persist_resolver(vec![Upstream::plain(upstream.addr)], &path);
        let query = encode(&query("example.com", RecordType::A, 1));
        assert_eq!(
            decode(&first.resolve(&query).await.expect("prime"))
                .additionals
                .len(),
            1,
            "the priming answer carries the AAAA glue"
        );
        first.flush_persistent_cache().expect("flush");
        drop(first);

        let restart_path = path.clone();
        let second = resolver(vec![Upstream::plain(upstream.addr)], move |config| {
            config.ipv6 = false;
            config.persist_cache_path = Some(restart_path);
        });
        let reply = decode(&second.resolve(&query).await.expect("cached after restart"));
        assert_eq!(first_a(&reply), Some(Ipv4Addr::new(1, 2, 3, 4)));
        assert!(
            reply
                .additionals
                .iter()
                .all(|record| !matches!(record.data, RData::AAAA(_))),
            "AAAA glue must not leak through the fast path when IPv6 is off: {:?}",
            reply.additionals
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A failing upstream rcode is not an answer: the next server is tried,
    /// like Xray's serialQuery (dns.go) over getIPs' RCodeError
    /// (dnscommon.go).
    #[tokio::test]
    async fn upstream_error_rcode_falls_back_to_the_next_server() {
        for code in [ResponseCode::ServFail, ResponseCode::Refused] {
            let failing = mock_upstream(move |request| {
                let mut response = reply_to(request, Vec::new());
                response.metadata.response_code = code;
                Some(response)
            })
            .await;
            let answering = mock_upstream(|request| {
                Some(reply_to(
                    request,
                    vec![answer_a("example.com", 60, [5, 6, 7, 8])],
                ))
            })
            .await;
            let resolver = resolver(
                vec![
                    Upstream::plain(failing.addr),
                    Upstream::plain(answering.addr),
                ],
                |_| {},
            );
            let reply = decode(
                &resolver
                    .resolve(&encode(&query("example.com", RecordType::A, 1)))
                    .await
                    .unwrap(),
            );
            assert_eq!(
                first_a(&reply),
                Some(Ipv4Addr::new(5, 6, 7, 8)),
                "{code:?} from the first server must not stop the chain"
            );
            assert_eq!(failing.queries.load(Ordering::Relaxed), 1);
            assert_eq!(answering.queries.load(Ordering::Relaxed), 1);
        }
    }

    #[tokio::test]
    async fn doh_response_with_foreign_id_or_question_is_rejected() {
        for poison in ["id", "question"] {
            let doh = mock_doh(move |request| {
                let query = Message::from_vec(&request.body).expect("query");
                let mut response =
                    reply_to(&query, vec![answer_a("example.com", 60, [1, 2, 3, 4])]);
                match poison {
                    "id" => response.metadata.id = response.metadata.id.wrapping_add(1),
                    _ => {
                        if let Some(question) = response.queries.first_mut() {
                            question.set_name(Name::from_ascii("evil.example.com").unwrap());
                        }
                    }
                }
                DohReply::dns(encode(&response))
            })
            .await;
            let resolver =
                with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
            let reply = decode(
                &resolver
                    .resolve(&encode(&query("example.com", RecordType::A, 1)))
                    .await
                    .unwrap(),
            );
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::ServFail,
                "a DoH answer mismatching the {poison} must be dropped"
            );
        }
    }

    #[tokio::test]
    async fn doh_response_that_is_a_query_or_empty_is_rejected() {
        for body in ["query", "empty"] {
            let doh = mock_doh(move |request| match body {
                "empty" => DohReply::dns(Vec::new()),
                // Echo the query unchanged: QR is still 0.
                _ => DohReply::dns(request.body.clone()),
            })
            .await;
            let resolver =
                with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
            let reply = decode(
                &resolver
                    .resolve(&encode(&query("example.com", RecordType::A, 1)))
                    .await
                    .unwrap(),
            );
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::ServFail,
                "a DoH body that is not a matching response ({body}) must be dropped"
            );
        }
    }

    /// RFC 8484 media type: parameters after `;` and a different case are
    /// still `application/dns-message`.
    #[tokio::test]
    async fn doh_content_type_parameters_and_case_are_accepted() {
        for content_type in [
            "Application/DNS-Message",
            "application/dns-message; charset=utf-8",
        ] {
            let doh = mock_doh(move |request| {
                let query = Message::from_vec(&request.body).expect("query");
                DohReply {
                    content_type: Some(content_type.into()),
                    ..DohReply::dns(encode(&reply_to(
                        &query,
                        vec![answer_a("example.com", 60, [1, 2, 3, 4])],
                    )))
                }
            })
            .await;
            let resolver =
                with_doh_client(resolver(vec![Upstream::doh(doh.url.clone())], |_| {}), &doh);
            let reply = decode(
                &resolver
                    .resolve(&encode(&query("example.com", RecordType::A, 1)))
                    .await
                    .unwrap(),
            );
            assert_eq!(
                reply.metadata.response_code,
                ResponseCode::NoError,
                "content type {content_type:?} must be accepted"
            );
            assert_eq!(reply.answers.len(), 1);
        }
    }

    /// A DoH server that announces a body above the cap is refused from the
    /// header alone (h1: the only transport where Content-Length is read
    /// before the body).
    #[tokio::test]
    async fn doh_content_length_over_the_cap_is_rejected() {
        let doh = mock_doh(|_| DohReply {
            content_length: Some(MAX_DOH_REPLY + 1),
            ..DohReply::dns(vec![0u8; 12])
        })
        .await;
        let mut client = DohClient::new(&[Upstream::doh(doh.url.clone())], Arc::new(NoopProtector))
            .expect("DoH client");
        client.tls = Arc::new(doh_tls_h1(&doh.cert));
        let error = client
            .post(&doh.url, vec![0u8; 12], Duration::from_secs(1))
            .await
            .expect_err("an oversized announced body must be refused");
        assert!(
            matches!(error, DnsError::DohTooLarge(length) if length == (MAX_DOH_REPLY + 1) as u64),
            "unexpected: {error:?}"
        );
    }

    /// A reply with the right id and question but from another source port
    /// must be ignored: the upstream socket is connected, so only the
    /// configured server can answer.
    #[tokio::test]
    async fn replies_from_another_port_are_ignored() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let addr = socket.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_UPSTREAM_REPLY];
            let Ok((len, peer)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            let request = Message::from_vec(&buffer[..len]).expect("query");
            let response = reply_to(&request, vec![answer_a("example.com", 60, [6, 6, 6, 6])]);
            let bytes = response.to_vec().expect("encode");
            let spoof = UdpSocket::bind("127.0.0.1:0").await.expect("spoof bind");
            let _ = spoof.send_to(&bytes, peer).await;
            // The real upstream stays silent; keep the socket alive until the
            // resolver gave up.
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let mut resolver = resolver(vec![Upstream::plain(addr)], |_| {});
        resolver.inner_mut().upstream_timeout = Duration::from_millis(100);
        let reply = decode(
            &resolver
                .resolve(&encode(&query("example.com", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert!(reply.answers.is_empty());
        task.abort();
    }

    #[tokio::test]
    async fn doh_bootstrap_in_flight_across_a_network_change_is_not_cached() {
        let doh = address_doh("doh.test").await;
        // The bootstrap answer arrives after the network change.
        let plain = mock_upstream_with_delay(Duration::from_millis(100), |request| {
            let question = request.queries.first().expect("question");
            Some(reply_to(
                request,
                vec![answer_a(&question.name().to_utf8(), 60, [127, 0, 0, 1])],
            ))
        })
        .await;
        let client = bootstrapped_doh_client(&doh, "doh.test", plain.addr, Arc::new(NoopProtector));
        let mut resolver = resolver(vec![Upstream::doh(client_url(&doh, "doh.test"))], |_| {});
        resolver.inner_mut().doh_client = Some(Ok(client));
        let resolver = Arc::new(resolver);
        let first = {
            let resolver = Arc::clone(&resolver);
            tokio::spawn(async move {
                resolver
                    .resolve(&encode(&query("a.example.com", RecordType::A, 1)))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        resolver.on_network_change();
        let _ = first.await;
        let client = resolver
            .doh_client
            .as_ref()
            .expect("client")
            .as_ref()
            .expect("client ok");
        assert!(
            client
                .addresses
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_empty(),
            "an old-path bootstrap must not repopulate the address cache after a rebind"
        );
    }

    #[tokio::test]
    async fn doh_network_change_forgets_bootstrapped_addresses() {
        let doh = address_doh("doh.test").await;
        let plain = bootstrap_upstream().await;
        let client = bootstrapped_doh_client(&doh, "doh.test", plain.addr, Arc::new(NoopProtector));
        let mut resolver = resolver(vec![Upstream::doh(client_url(&doh, "doh.test"))], |_| {});
        resolver.inner_mut().doh_client = Some(Ok(client));
        resolver
            .resolve(&encode(&query("a.example.com", RecordType::A, 1)))
            .await
            .expect("first resolve");
        assert_eq!(plain.queries.load(Ordering::Relaxed), 1);
        resolver.on_network_change();
        resolver
            .resolve(&encode(&query("b.example.com", RecordType::A, 2)))
            .await
            .expect("resolve after rebind");
        assert_eq!(
            plain.queries.load(Ordering::Relaxed),
            2,
            "a rebind drops bootstrapped DoH addresses too"
        );
    }

    // --- T629 audit: DNS hardening oracles ---

    #[tokio::test]
    async fn formerr_and_notimp_fall_back_to_the_next_server() {
        for code in [ResponseCode::FormErr, ResponseCode::NotImp] {
            let failing = mock_upstream(move |request| {
                let mut response = reply_to(request, Vec::new());
                response.metadata.response_code = code;
                Some(response)
            })
            .await;
            let answering = mock_upstream(|request| {
                Some(reply_to(
                    request,
                    vec![answer_a("example.com", 60, [5, 6, 7, 8])],
                ))
            })
            .await;
            let resolver = resolver(
                vec![
                    Upstream::plain(failing.addr),
                    Upstream::plain(answering.addr),
                ],
                |_| {},
            );
            let reply = decode(
                &resolver
                    .resolve(&encode(&query("example.com", RecordType::A, 1)))
                    .await
                    .unwrap(),
            );
            assert_eq!(
                first_a(&reply),
                Some(Ipv4Addr::new(5, 6, 7, 8)),
                "{code:?} from the first server must not stop the chain"
            );
            assert_eq!(answering.queries.load(Ordering::Relaxed), 1);
        }
    }

    #[tokio::test]
    async fn cache_hit_echoes_the_current_question_spelling() {
        let upstream = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 2, 3, 4])],
            ))
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let first = decode(
            &resolver
                .resolve(&encode(&query("Example.COM", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(first.queries[0].name().to_utf8(), "Example.COM.");
        let before = FAST_CACHE_HITS.with(std::cell::Cell::get);
        let second = decode(
            &resolver
                .resolve(&encode(&query("eXaMpLe.cOm", RecordType::A, 2)))
                .await
                .unwrap(),
        );
        assert_eq!(
            second.queries[0].name().to_utf8(),
            "eXaMpLe.cOm.",
            "the cached reply must echo the current query's question"
        );
        assert_eq!(
            FAST_CACHE_HITS.with(std::cell::Cell::get),
            before + 1,
            "the case difference must not push the hit off the fast path"
        );

        // The parsed path (stale hits, damaged fast-path input) echoes the
        // request too.
        let stored = encode(&reply_to(
            &query("Example.COM.", RecordType::A, 1),
            vec![answer_a("Example.COM", 60, [1, 2, 3, 4])],
        ));
        let request = query("eXaMpLe.cOm.", RecordType::A, 2);
        let (parsed, stale) = resolver
            .cache_response(
                CacheHit {
                    response: stored,
                    elapsed: 1,
                    stale: false,
                },
                &request,
            )
            .expect("parsed path");
        assert!(!stale);
        assert_eq!(parsed.queries[0].name().to_utf8(), "eXaMpLe.cOm.");
    }

    #[tokio::test]
    async fn upstream_question_case_is_echoed_from_the_client() {
        let upstream = mock_upstream(|request| {
            let mut response = reply_to(request, vec![answer_a("example.com", 60, [1, 2, 3, 4])]);
            // A resolver that normalizes the question to lowercase is within
            // DNS (names compare case-insensitively), so this is accepted.
            response.queries[0].set_name(Name::from_ascii("example.com.").unwrap());
            Some(response)
        })
        .await;
        let resolver = resolver(vec![Upstream::plain(upstream.addr)], |_| {});
        let reply = decode(
            &resolver
                .resolve(&encode(&query("Example.COM", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(
            reply.queries[0].name().to_utf8(),
            "Example.COM.",
            "the reply must echo the client's spelling, not the upstream's"
        );
    }

    #[tokio::test]
    async fn doh_url_error_does_not_leak_credentials() {
        let resolver = resolver(vec![], |_| {});
        let request = query("example.com", RecordType::A, 1);
        let question = request.queries.first().expect("question");
        let url = Url::parse("http://user:supersecret@127.0.0.1/dns-query").expect("URL");
        let err = resolver
            .query_doh(
                &url,
                &encode(&request),
                &request,
                question,
                Duration::from_secs(1),
            )
            .await
            .expect_err("http URL must be refused");
        let text = format!("{err} | {err:?}");
        assert!(
            !text.contains("supersecret"),
            "the DoH URL credential leaked into the error: {text}"
        );
    }

    #[test]
    fn upstream_debug_redacts_doh_credentials() {
        let url = Url::parse("https://user:supersecret@doh.example/dns-query?token=alsosecret")
            .expect("URL");
        let debug = format!("{:?}", Upstream::doh(url));
        assert!(!debug.contains("supersecret"), "userinfo leaked: {debug}");
        assert!(!debug.contains("alsosecret"), "query token leaked: {debug}");
    }

    #[tokio::test]
    async fn hosts_lookup_matches_a_punycode_name() {
        let resolver = resolver(vec![], |config| {
            config.hosts.insert(
                "xn--bcher-kva.example".into(),
                vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            );
        });
        let reply = decode(
            &resolver
                .resolve(&encode(&query("xn--bcher-kva.example", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(
            first_a(&reply),
            Some(Ipv4Addr::new(1, 2, 3, 4)),
            "a hosts entry written in punycode must match the same queried name"
        );
    }

    #[tokio::test]
    async fn domain_selective_upstream_matches_punycode() {
        let generic = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [1, 1, 1, 1])],
            ))
        })
        .await;
        let special = mock_upstream(|request| {
            Some(reply_to(
                request,
                vec![answer_a("example.com", 60, [2, 2, 2, 2])],
            ))
        })
        .await;
        let resolver = resolver(
            vec![
                Upstream::plain(generic.addr),
                Upstream::plain(special.addr)
                    .with_domains(vec![DomainPattern::parse("xn--bcher-kva.example").unwrap()]),
            ],
            |_| {},
        );
        let reply = decode(
            &resolver
                .resolve(&encode(&query("xn--bcher-kva.example", RecordType::A, 1)))
                .await
                .unwrap(),
        );
        assert_eq!(
            first_a(&reply),
            Some(Ipv4Addr::new(2, 2, 2, 2)),
            "a domain-selective server written in punycode must be selected"
        );
    }
}
