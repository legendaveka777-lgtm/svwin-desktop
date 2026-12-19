//! Shared TLS 1.3 session cache for QUIC 0-RTT (Hysteria2, TUIC).
//!
//! TLS 1.3 tickets are single-use: rustls removes a ticket from the store
//! when a connection attempts resumption. Every QUIC connection here builds
//! a fresh [`rustls::ClientConfig`], so the store must live outside the
//! config and be shared by all of them, or the second connection would never
//! see the ticket the first one received.
//!
//! Entries expire after [`DEFAULT_TTL`] (or the TTL the cache was built
//! with), each server keeps at most [`MAX_TICKETS_PER_SERVER`] tickets and
//! the cache remembers at most [`MAX_SERVERS`] servers. The server's own
//! ticket lifetime still applies on top: an expired ticket is rejected by
//! the server and the connection falls back to a full handshake.
//!
//! ## On-disk persistence (T249)
//!
//! Each protocol owns one process-wide cache ([`hysteria2_session_cache`],
//! [`tuic_session_cache`]) whose tickets also persist to
//! `$XDG_CACHE_HOME/svwin/quic-tickets.bin` (override
//! `$SVWIN_QUIC_TICKETS_FILE`), so the first dial after a process restart
//! resumes with 0-RTT instead of paying a full handshake. The format,
//! mirror of rustls' private session value, MAC, atomic write and locking
//! follow the T236 TLS store in `svwin-transport::session`, with one
//! difference: entries bind to (protocol, server name, ALPN) rather than a
//! peer socket address, so port hopping and DNS changes do not orphan a
//! ticket. See the persistence section below for the byte layout.
//!
//! Replay policy is unchanged by persistence: only what each outbound
//! already sent as early data travels in 0-RTT. Hysteria2 sends its
//! idempotent `/auth` request (fresh random padding, one-time-token
//! guarded); TUIC sends nothing before the handshake completes, because
//! its auth token is a TLS exporter. Relayed TCP requests and UDP payloads
//! are never early data in either protocol.
//!
//! Any failure — missing, corrupt, oversized or foreign file, layout
//! mismatch, expired entry — silently degrades to the in-memory cache and
//! a full handshake. Ticket secrets are never logged.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, Weak};

// Under the `loom` feature the drain gate is loom's, so `loom_tests` can
// explore the interleavings of concurrent lookups; production keeps std.
#[cfg(feature = "loom")]
use loom::sync::Mutex as GateMutex;
#[cfg(not(feature = "loom"))]
use std::sync::Mutex as GateMutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::NamedGroup;
use rustls::client::Tls13ClientSessionValue;
use rustls::client::danger::ServerCertVerifier;
use rustls::client::{ClientSessionStore, ResolvesClientCert, Tls12ClientSessionValue};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{CipherSuite, SupportedCipherSuite, Tls13CipherSuite};
use svwin_transport::ticket_key::{KeyringPolicy, OpenOutcome, SealedEntry, TicketKeyring};

/// How long a cached ticket is offered for resumption.
///
/// Server tickets usually live for hours to days; a shorter client-side TTL
/// bounds memory and avoids offering stale tickets after a server restart.
pub(crate) const DEFAULT_TTL: Duration = Duration::from_secs(6 * 60 * 60);

/// Servers remembered at once.
const MAX_SERVERS: usize = 64;

/// TLS 1.3 tickets kept per server (rustls' own default is 8).
const MAX_TICKETS_PER_SERVER: usize = 8;

/// One cached TLS 1.3 ticket with its insertion time.
struct Ticket {
    stored: Instant,
    value: Tls13ClientSessionValue,
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("stored", &self.stored)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct ServerData {
    kx_hint: Option<NamedGroup>,
    tls12: Option<Tls12ClientSessionValue>,
    tls13: VecDeque<Ticket>,
}

#[derive(Debug, Default)]
struct Inner {
    /// Insertion order of server entries, for eviction.
    order: VecDeque<ServerName<'static>>,
    servers: HashMap<ServerName<'static>, ServerData>,
}

impl Inner {
    fn data(&mut self, server_name: ServerName<'static>, max_servers: usize) -> &mut ServerData {
        if !self.servers.contains_key(&server_name) {
            while self.servers.len() >= max_servers {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                self.servers.remove(&oldest);
            }
            self.order.push_back(server_name.clone());
        }
        self.servers.entry(server_name).or_default()
    }
}

/// Identity a persisted ticket is bound to: the QUIC protocol and its
/// negotiated ALPN list. The server name travels inside each entry (it is
/// the trait's lookup key); the protocol keeps a Hysteria2 ticket from
/// being drained by a TUIC dial to the same SNI, and the ALPN list keeps a
/// ticket issued for one ALPN from being offered under another.
#[derive(Clone, Debug)]
struct PersistBinding {
    protocol: String,
    alpn: Vec<Vec<u8>>,
}

/// Serializes disk drains of one ticket cache.
///
/// The fast path pops from memory without the gate. A miss enters it,
/// re-checks memory (another lookup may have drained while this one
/// waited) and only then loads from disk. The load runs under the gate so
/// two lookups cannot read the same file entries and hand one ticket to two
/// handshakes; the loaded values are published into memory before the gate
/// is released, so the next waiter finds them in the re-check. The
/// interleavings are explored by `loom_tests` under the `loom` feature.
struct DrainGate {
    drain: GateMutex<()>,
}

impl DrainGate {
    fn new() -> Self {
        Self {
            drain: GateMutex::new(()),
        }
    }

    fn take<M>(
        &self,
        pop: impl Fn() -> Option<M>,
        load: impl FnOnce() -> Vec<M>,
        publish: impl FnOnce(Vec<M>),
    ) -> Option<M> {
        if let Some(value) = pop() {
            return Some(value);
        }
        let _draining = self.drain.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(value) = pop() {
            return Some(value);
        }
        publish(load());
        pop()
    }
}

/// Process-wide, TTL-bounded TLS session store shared by every QUIC
/// outbound connection of one protocol.
pub(crate) struct SessionCache {
    ttl: Duration,
    max_servers: usize,
    inner: Mutex<Inner>,
    /// Serializes disk loads: a load is a read-modify-write of the persisted
    /// file (match, remove, push into memory), and two concurrent loads of
    /// the same entries would hand one ticket to two handshakes.
    drain: DrainGate,
    /// On-disk store, when persistence is enabled (production caches).
    persist: Option<Arc<QuicPersistStore>>,
    /// Binding applied to newly persisted tickets and required when
    /// draining persisted ones. `None` for memory-only caches.
    binding: RwLock<Option<PersistBinding>>,
    /// Verifier/creds of the configs this cache serves, registered by the
    /// outbounds' `client_config`. A ticket reconstructed from disk
    /// carries `Weak`s to these exact allocations, which is what rustls'
    /// `compatible_config` compares by identity; the production
    /// verifiers are process-wide singletons.
    verifier: RwLock<Option<Weak<dyn ServerCertVerifier>>>,
    creds: RwLock<Option<Weak<dyn ResolvesClientCert>>>,
}

impl fmt::Debug for SessionCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCache")
            .field("ttl", &self.ttl)
            .field("max_servers", &self.max_servers)
            .field("persist", &self.persist.is_some())
            .finish_non_exhaustive()
    }
}

impl SessionCache {
    /// Creates an empty, memory-only cache whose tickets expire after `ttl`.
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            max_servers: MAX_SERVERS,
            inner: Mutex::new(Inner::default()),
            drain: DrainGate::new(),
            persist: None,
            binding: RwLock::new(None),
            verifier: RwLock::new(None),
            creds: RwLock::new(None),
        }
    }

    /// Creates a cache that also persists tickets to `path` (tests pass a
    /// temp file; production passes [`persist_default_path`]), bound to
    /// `protocol` + `alpn`. A `None` path keeps the cache memory-only.
    pub(crate) fn with_persist_path(
        ttl: Duration,
        path: Option<PathBuf>,
        protocol: &str,
        alpn: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            persist: path
                .map(|path| Arc::new(QuicPersistStore::new(path, KeyringPolicy::from_ttl(ttl)))),
            binding: RwLock::new(Some(PersistBinding {
                protocol: protocol.to_owned(),
                alpn,
            })),
            ..Self::new(ttl)
        }
    }

    /// Registers the certificate verifier of the configs served by this
    /// cache (called from each outbound's `client_config`).
    pub(crate) fn register_verifier(&self, verifier: &Arc<dyn ServerCertVerifier>) {
        *self
            .verifier
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(verifier));
    }

    /// Registers the client-credentials resolver (see
    /// [`Self::register_verifier`]).
    pub(crate) fn register_creds(&self, creds: &Arc<dyn ResolvesClientCert>) {
        *self.creds.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(creds));
    }

    /// Refreshes the ALPN half of the persist binding from the config
    /// about to dial (TUIC's ALPN is configurable; Hysteria2's is fixed).
    pub(crate) fn register_persist_alpn(&self, alpn: &[Vec<u8>]) {
        let mut binding = self.binding.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(binding) = binding.as_mut() {
            binding.alpn = alpn.to_vec();
        }
    }

    fn binding_snapshot(&self) -> Option<PersistBinding> {
        self.binding
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn registered_verifier(&self) -> Option<Weak<dyn ServerCertVerifier>> {
        self.verifier
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn registered_creds(&self) -> Option<Weak<dyn ResolvesClientCert>> {
        self.creds
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn expired(&self, ticket: &Ticket) -> bool {
        ticket.stored.elapsed() >= self.ttl
    }

    /// Drops expired tickets from the front of `data`.
    fn drop_expired(&self, data: &mut ServerData) {
        while data.tls13.front().is_some_and(|t| self.expired(t)) {
            data.tls13.pop_front();
        }
    }

    /// Test-only: does a live ticket exist for `server_name`?
    #[cfg(test)]
    pub(crate) fn has_ticket(&self, server_name: &ServerName<'static>) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(data) = inner.servers.get_mut(server_name) else {
            return false;
        };
        self.drop_expired(data);
        !data.tls13.is_empty()
    }

    /// Test-only: is a still-valid ticket for `server_name` on disk under
    /// this cache's current binding? The file write happens on the
    /// handshake driver thread right after the in-memory insert, so tests
    /// poll this instead of assuming the write already landed.
    #[cfg(test)]
    pub(crate) fn has_persisted_ticket(&self, server_name: &ServerName<'_>) -> bool {
        let (Some(persist), Some(binding)) = (&self.persist, self.binding_snapshot()) else {
            return false;
        };
        !persist
            .matching(&binding, &server_name_string(server_name))
            .is_empty()
    }

    /// Pops the oldest live in-memory ticket for `server_name`.
    fn take_memory_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let data = inner.servers.get_mut(server_name)?;
        self.drop_expired(data);
        data.tls13.pop_front().map(|ticket| ticket.value)
    }

    /// Disk half of a drain: matches this binding's entries, reconstructs
    /// them and removes them from disk. Takes no cache lock; the caller
    /// holds the drain gate.
    fn load_persisted(&self, server_name: &ServerName<'static>) -> Vec<Tls13ClientSessionValue> {
        let (Some(persist), Some(binding)) = (&self.persist, self.binding_snapshot()) else {
            return Vec::new();
        };
        let entries = persist.matching(&binding, &server_name_string(server_name));
        if entries.is_empty() {
            return Vec::new();
        }
        let (Some(verifier), Some(creds)) = (self.registered_verifier(), self.registered_creds())
        else {
            // No config has registered its verifier yet: reconstructed
            // tickets would fail rustls' identity check anyway. Keep the
            // entries on disk for a config that does register.
            return Vec::new();
        };
        let mut values = Vec::with_capacity(entries.len());
        let mut loaded_ids = Vec::new();
        for entry in &entries {
            if let Some(value) = reconstruct_ticket(entry, &verifier, &creds) {
                values.push(value);
                loaded_ids.push(entry.id());
            }
        }
        if values.is_empty() {
            return values;
        }
        if let Err(err) = persist.remove_ids(&loaded_ids) {
            // The entries are still on disk: handing them out would let a
            // later drain give these one-use tickets to a second handshake.
            // Keep them for the next attempt instead.
            log::debug!("quic ticket unpersist failed: {err}");
            return Vec::new();
        }
        values
    }

    /// Memory half of a drain: adopts loaded tickets oldest first, dropping
    /// expired ones and keeping the per-server bound.
    fn publish(&self, server_name: &ServerName<'static>, values: Vec<Tls13ClientSessionValue>) {
        if values.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let data = inner.data(server_name.clone(), self.max_servers);
        self.drop_expired(data);
        for value in values {
            if data.tls13.len() >= MAX_TICKETS_PER_SERVER {
                data.tls13.pop_front();
            }
            data.tls13.push_back(Ticket {
                stored: Instant::now(),
                value,
            });
        }
    }
}

impl ClientSessionStore for SessionCache {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.data(server_name, self.max_servers).kx_hint = Some(group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.servers.get(server_name).and_then(|data| data.kx_hint)
    }

    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.data(server_name, self.max_servers).tls12 = Some(value);
    }

    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner
            .servers
            .get(server_name)
            .and_then(|data| data.tls12.clone())
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(data) = inner.servers.get_mut(server_name) {
            data.tls12 = None;
        }
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        // Extract the persistable form before the value moves into memory;
        // extraction failure only disables persistence, never the ticket.
        let persisted = match (&self.persist, self.binding_snapshot()) {
            (Some(persist), Some(binding)) => {
                extract_ticket(&binding, &server_name, &value, self.ttl)
                    .map(|entry| (Arc::clone(persist), entry))
            }
            _ => None,
        };
        {
            let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let data = inner.data(server_name, self.max_servers);
            self.drop_expired(data);
            if data.tls13.len() >= MAX_TICKETS_PER_SERVER {
                data.tls13.pop_front();
            }
            data.tls13.push_back(Ticket {
                stored: Instant::now(),
                value,
            });
        }
        // File IO outside the cache lock: a slow disk must not stall other
        // connections' ticket lookups. Best-effort by design; the error
        // carries no ticket material.
        if let Some((persist, entry)) = persisted {
            persist_behind(persist, entry);
        }
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        // One loader at a time: the second waiter re-checks memory after the
        // first drain instead of loading the same entries again (see
        // [`DrainGate`]).
        self.drain.take(
            || self.take_memory_ticket(server_name),
            || self.load_persisted(server_name),
            |values| self.publish(server_name, values),
        )
    }
}

/// Persists one ticket without blocking the async caller.
///
/// The store write is a read-modify-write with an `fsync` of the file and of
/// its directory under a cross-process lock: milliseconds to tens of
/// milliseconds on a loaded disk, running on the QUIC driver task right after
/// a handshake. The blocking pool keeps that task (and every other connection
/// on the same runtime thread) free; the store's own lock keeps concurrent
/// writes consistent. Without a runtime (unit tests, teardown) it writes
/// inline, as before.
fn persist_behind(persist: Arc<QuicPersistStore>, entry: StoredEntry) {
    let write = move || {
        if let Err(err) = persist.put(entry) {
            log::debug!("quic ticket persist failed: {err}");
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => {
            handle.spawn_blocking(write);
        }
        Err(_) => write(),
    }
}

/// Default on-disk location: `$SVWIN_QUIC_TICKETS_FILE`, else
/// `$XDG_CACHE_HOME/svwin/quic-tickets.bin`, else
/// `$HOME/.cache/svwin/quic-tickets.bin`. `None` when no base directory
/// is discoverable (tickets then stay in memory only, as before T249).
pub(crate) fn persist_default_path() -> Option<PathBuf> {
    if let Some(value) = std::env::var_os("SVWIN_QUIC_TICKETS_FILE").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(value));
    }
    let base = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))?;
    Some(base.join("svwin").join("quic-tickets.bin"))
}

/// Process-wide Hysteria2 cache. Tickets persist so the first dial after
/// a restart still resumes (T249). In-crate unit tests build explicit
/// caches with temp paths instead of writing the developer's real cache.
pub(crate) fn hysteria2_session_cache() -> Arc<SessionCache> {
    static CACHE: OnceLock<Arc<SessionCache>> = OnceLock::new();
    Arc::clone(CACHE.get_or_init(|| {
        let path = if cfg!(test) {
            None
        } else {
            persist_default_path()
        };
        Arc::new(SessionCache::with_persist_path(
            DEFAULT_TTL,
            path,
            "hysteria2",
            vec![b"h3".to_vec()],
        ))
    }))
}

/// Process-wide TUIC cache; same persistence contract as
/// [`hysteria2_session_cache`], a separate binding so the two protocols
/// never drain each other's tickets.
pub(crate) fn tuic_session_cache() -> Arc<SessionCache> {
    static CACHE: OnceLock<Arc<SessionCache>> = OnceLock::new();
    Arc::clone(CACHE.get_or_init(|| {
        let path = if cfg!(test) {
            None
        } else {
            persist_default_path()
        };
        Arc::new(SessionCache::with_persist_path(
            DEFAULT_TTL,
            path,
            "tuic",
            vec![b"h3".to_vec()],
        ))
    }))
}

/// A client-auth resolver that never has a certificate.
#[derive(Debug)]
struct NoClientCert;

impl rustls::client::ResolvesClientCert for NoClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

/// The one shared "no client certificate" resolver.
///
/// rustls resumes a TLS session only when both the certificate verifier and
/// the client-auth resolver are the same allocations as when the ticket was
/// issued (`ClientSessionCommon::compatible_config`). A fresh
/// `with_no_client_auth()` per connection would silently disable resumption
/// (and 0-RTT), so every QUIC config uses this instance.
pub(crate) fn no_client_auth() -> Arc<dyn rustls::client::ResolvesClientCert> {
    static RESOLVER: OnceLock<Arc<NoClientCert>> = OnceLock::new();
    let resolver = RESOLVER.get_or_init(|| Arc::new(NoClientCert));
    resolver.clone()
}

/// Test-only: one shared webpki verifier per set of roots.
///
/// rustls only resumes a session when the verifier is the same allocation
/// (`ClientSessionCommon::compatible_config`). Production uses the cached
/// platform verifier, but host tests pass fresh roots per call, so without
/// this cache every connection would get a new verifier and resumption (and
/// therefore 0-RTT) would never happen.
#[cfg(test)]
pub(crate) fn root_verifier(
    roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<Arc<rustls::client::WebPkiServerVerifier>, String> {
    type Cache = Mutex<HashMap<Vec<Vec<u8>>, Arc<rustls::client::WebPkiServerVerifier>>>;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let key: Vec<Vec<u8>> = roots.iter().map(|root| root.as_ref().to_vec()).collect();
    let mut cache = CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .map_err(|_| "root verifier cache poisoned".to_owned())?;
    if let Some(verifier) = cache.get(&key) {
        return Ok(Arc::clone(verifier));
    }
    let mut store = rustls::RootCertStore::empty();
    for root in roots {
        store.add(root.clone()).map_err(|error| error.to_string())?;
    }
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(store),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .map_err(|error| error.to_string())?;
    cache.insert(key, Arc::clone(&verifier));
    Ok(verifier)
}

// ---------------------------------------------------------------------------
// On-disk persistence (T249), mirroring the T236 TLS store
// (`svwin-transport::session`) with a QUIC-shaped binding.
//
// Format (all integers big-endian):
//
// ```text
// header: magic "SVWQKT01" | layout_id u32 | entry_count u32
// entry:  protocol_len u16 | protocol | sni_len u16 | sni
//         | alpn_count u16 | (len u16 | bytes)*
//         | suite u16 | age_add u32 | max_early u32
//         | quic_len u16 | quic
//         | epoch u64 | lifetime_secs u32
//         | ticket_len u16 | ticket | secret_len u16 | secret
//         | cert_count u16 | (len u32 | der)*
//         | expires_unix u64 | last_used_ms u64 | mac[32]
// ```
//
// `protocol` + `sni` + `alpn` reproduce the [`PersistBinding`] + trait
// lookup key, so a ticket can never be replayed to a different protocol,
// server name or ALPN. The MAC is HMAC-SHA256 keyed with the ticket
// secret itself over the whole entry prefix: a flipped byte, a
// transplanted entry or a foreign secret fail verification and the whole
// file is ignored (degrading to a full handshake, never a failed one).
// The file is a secret (it holds PSK material): mode `0600` in a `0700`
// directory, atomic replace via temp file + fsync + rename, cross-process
// `flock` around read-modify-write, 64 KiB LRU cap, never logged.
//
// `rustls` 0.23.48 exposes no serialization for
// [`Tls13ClientSessionValue`]: its fields are private, it has no public
// constructor, and its `Debug` output hides the secret. Persistence
// therefore goes through the mirror types below, guarded by size
// equality (a compile-time `transmute` check), cross-checks against the
// public getters, field sanity validation, and a `layout_id` fingerprint
// in the file header that must match the running binary. Any mismatch
// disables persistence for that build and falls back to the in-memory
// cache. TLS 1.2 sessions stay memory-only (QUIC here is TLS 1.3 only).

/// Hard cap on the serialized store; LRU entries are evicted beyond it.
const MAX_STORE_BYTES: usize = 64 * 1024;
/// Legacy (T249) plaintext store, still read once after an upgrade.
const MAGIC_V1: &[u8; 8] = b"SVWQKT01";
/// Keyring-sealed store (T345).
const MAGIC_V2: &[u8; 8] = b"SVWQKT02";
/// AEAD context of this store: a sealed entry of another store never opens.
const ENTRY_CONTEXT: &[u8] = b"svwin-quic-ticket-store-v2";
/// magic + layout_id + entry_count.
const HEADER_LEN: usize = 16;
const MAC_LEN: usize = 32;
const MAX_TICKET_LEN: usize = 16 * 1024;
const MAX_SECRET_LEN: usize = 64;
const MAX_NAME_LEN: usize = 512;
const MAX_PROTOCOL_LEN: usize = 32;
const MAX_ALPN_COUNT: usize = 16;
const MAX_ALPN_LEN: usize = 255;
const MAX_QUIC_PARAMS_LEN: usize = 4096;
const MAX_CERTS: usize = 32;
const MAX_CERT_LEN: usize = 16 * 1024;
/// Mirror of rustls' `MAX_TICKET_LIFETIME`.
const MAX_TICKET_LIFETIME_SECS: u32 = 7 * 24 * 60 * 60;
/// Earliest plausible ticket epoch (2020-01-01); sanity bound only.
const MIN_EPOCH_SECS: u64 = 1_577_836_800;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn server_name_string(name: &ServerName<'_>) -> String {
    match name {
        ServerName::DnsName(dns) => dns.as_ref().to_owned(),
        ServerName::IpAddress(rustls::pki_types::IpAddr::V4(ip)) => {
            std::net::Ipv4Addr::from(*ip).to_string()
        }
        ServerName::IpAddress(rustls::pki_types::IpAddr::V6(ip)) => {
            std::net::Ipv6Addr::from(*ip).to_string()
        }
        _ => String::new(),
    }
}

/// Identity of one persisted entry for upsert/removal: the binding plus
/// the ticket bytes themselves.
#[derive(PartialEq, Eq)]
struct EntryId {
    protocol: String,
    sni: String,
    alpn: Vec<Vec<u8>>,
    ticket: Vec<u8>,
}

/// One persisted TLS 1.3 ticket: everything needed to rebuild a
/// [`Tls13ClientSessionValue`] after a process restart.
#[derive(Clone)]
struct StoredEntry {
    protocol: String,
    sni: String,
    alpn: Vec<Vec<u8>>,
    suite_code: u16,
    age_add: u32,
    max_early: u32,
    quic_params: Vec<u8>,
    epoch: u64,
    lifetime_secs: u32,
    ticket: Vec<u8>,
    secret: Vec<u8>,
    cert_chain: Vec<Vec<u8>>,
    expires_unix: u64,
    last_used_ms: u64,
}

impl StoredEntry {
    fn id(&self) -> EntryId {
        EntryId {
            protocol: self.protocol.clone(),
            sni: self.sni.clone(),
            alpn: self.alpn.clone(),
            ticket: self.ticket.clone(),
        }
    }

    fn expired(&self, now_secs: u64) -> bool {
        if self.expires_unix <= now_secs {
            return true;
        }
        self.lifetime_secs != 0
            && self.epoch.saturating_add(u64::from(self.lifetime_secs)) <= now_secs
    }

    fn encoded_len(&self) -> usize {
        let mut len = 2 + self.protocol.len();
        len += 2 + self.sni.len();
        len += 2;
        for a in &self.alpn {
            len += 2 + a.len();
        }
        len += 2 + 4 + 4; // suite, age_add, max_early
        len += 2 + self.quic_params.len();
        len += 8 + 4; // epoch, lifetime
        len += 2 + self.ticket.len();
        len += 2 + self.secret.len();
        len += 2;
        for c in &self.cert_chain {
            len += 4 + c.len();
        }
        len += 8 + 8 + MAC_LEN; // expires, last_used, mac
        // Sealed envelope: generation, nonce, length and the AEAD tag.
        len += SealedEntry::PREFIX_LEN + svwin_transport::ticket_key::TAG_LEN;
        len
    }
}

/// File-backed ticket store shared by every cache bound to one path.
struct QuicPersistStore {
    path: PathBuf,
    lock: Mutex<()>,
    /// Rotating keyring the entries are sealed with (T345).
    keyring: TicketKeyring,
}

impl QuicPersistStore {
    fn new(path: PathBuf, policy: KeyringPolicy) -> Self {
        Self {
            keyring: TicketKeyring::for_ticket_file(&path, policy),
            path,
            lock: Mutex::new(()),
        }
    }

    #[cfg(test)]
    fn keyring(&self) -> &TicketKeyring {
        &self.keyring
    }

    /// Upserts one entry, drops expired ones and evicts LRU entries
    /// until the serialized store fits [`MAX_STORE_BYTES`].
    fn put(&self, mut entry: StoredEntry) -> std::io::Result<()> {
        self.update_locked(|entries| {
            let floor = entries.iter().map(|e| e.last_used_ms).max().unwrap_or(0);
            entry.last_used_ms = now_ms().max(floor.saturating_add(1));
            let id = entry.id();
            entries.retain(|e| e.id() != id);
            entries.push(entry);
            true
        })
    }

    /// Still-valid entries bound to `binding` + server name `sni`.
    fn matching(&self, binding: &PersistBinding, sni: &str) -> Vec<StoredEntry> {
        let now = now_unix_secs();
        let entries = self.with_lock(|| {
            self.keyring.maybe_rotate();
            read_entries(&self.path, &self.keyring)
        });
        entries
            .into_iter()
            .filter(|e| {
                !e.expired(now)
                    && e.protocol == binding.protocol
                    && e.sni == sni
                    && e.alpn == binding.alpn
            })
            .collect()
    }

    /// Removes entries by id (they were loaded into memory).
    fn remove_ids(&self, ids: &[EntryId]) -> std::io::Result<()> {
        self.update_locked(|entries| {
            let before = entries.len();
            entries.retain(|e| !ids.contains(&e.id()));
            entries.len() != before
        })
    }

    fn update_locked(
        &self,
        mutate: impl FnOnce(&mut Vec<StoredEntry>) -> bool,
    ) -> std::io::Result<()> {
        self.with_lock_result(|| {
            self.keyring.maybe_rotate();
            let now = now_unix_secs();
            let mut entries = read_entries(&self.path, &self.keyring);
            entries.retain(|e| !e.expired(now));
            if !mutate(&mut entries) {
                return Ok(());
            }
            entries.sort_by_key(|e| std::cmp::Reverse(e.last_used_ms));
            let mut total = HEADER_LEN;
            let mut kept = Vec::with_capacity(entries.len());
            for entry in entries {
                let len = entry.encoded_len();
                if total + len > MAX_STORE_BYTES {
                    continue;
                }
                total += len;
                kept.push(entry);
            }
            if kept.is_empty() {
                // A failed unlink would leave the drained entries on disk
                // for a second drain: report it instead of pretending the
                // store is empty (a missing file is fine).
                return match std::fs::remove_file(&self.path) {
                    Ok(()) => Ok(()),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(err) => Err(err),
                };
            }
            let bytes = serialize(&kept, &self.keyring)
                .ok_or_else(|| std::io::Error::other("ticket key unavailable"))?;
            write_atomic(&self.path, &bytes)
        })
    }

    fn with_lock<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let _file_lock = FileLock::acquire(&self.path);
        f()
    }

    fn with_lock_result<R>(
        &self,
        f: impl FnOnce() -> Result<R, std::io::Error>,
    ) -> std::io::Result<R> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let _file_lock = FileLock::acquire(&self.path);
        f()
    }
}

fn entry_mac(secret: &[u8], prefix: &[u8]) -> [u8; MAC_LEN] {
    use hmac::{Hmac, Mac as _};
    use sha2::Sha256;
    let mut mac =
        <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(secret).expect("HMAC accepts any key");
    mac.update(prefix);
    mac.finalize().into_bytes().into()
}

fn serialize(entries: &[StoredEntry], keyring: &TicketKeyring) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(
        HEADER_LEN + entries.iter().map(StoredEntry::encoded_len).sum::<usize>(),
    );
    out.extend_from_slice(MAGIC_V2);
    out.extend_from_slice(&layout_id().to_be_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for e in entries {
        let mut inner = Vec::with_capacity(e.encoded_len());
        encode_entry(&mut inner, e);
        keyring.seal(ENTRY_CONTEXT, &inner)?.write_to(&mut out);
    }
    Some(out)
}

fn encode_entry(out: &mut Vec<u8>, e: &StoredEntry) {
    let start = out.len();
    push_bytes(out, e.protocol.as_bytes());
    push_bytes(out, e.sni.as_bytes());
    out.extend_from_slice(&(e.alpn.len() as u16).to_be_bytes());
    for a in &e.alpn {
        push_bytes(out, a);
    }
    out.extend_from_slice(&e.suite_code.to_be_bytes());
    out.extend_from_slice(&e.age_add.to_be_bytes());
    out.extend_from_slice(&e.max_early.to_be_bytes());
    push_bytes(out, &e.quic_params);
    out.extend_from_slice(&e.epoch.to_be_bytes());
    out.extend_from_slice(&e.lifetime_secs.to_be_bytes());
    push_bytes(out, &e.ticket);
    push_bytes(out, &e.secret);
    out.extend_from_slice(&(e.cert_chain.len() as u16).to_be_bytes());
    for c in &e.cert_chain {
        out.extend_from_slice(&(c.len() as u32).to_be_bytes());
        out.extend_from_slice(c);
    }
    out.extend_from_slice(&e.expires_unix.to_be_bytes());
    out.extend_from_slice(&e.last_used_ms.to_be_bytes());
    let mac = entry_mac(&e.secret, &out[start..]);
    out.extend_from_slice(&mac);
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let end = self.pos.checked_add(n)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }

    fn bytes16(&mut self, max: usize) -> Option<Vec<u8>> {
        let len = self.u16()? as usize;
        if len > max {
            return None;
        }
        Some(self.take(len)?.to_vec())
    }

    fn string16(&mut self, max: usize) -> Option<String> {
        String::from_utf8(self.bytes16(max)?).ok()
    }
}

/// Strict parser: bad magic, layout mismatch, truncation, trailing
/// bytes, implausible lengths or an AEAD/MAC failure reject the whole
/// file. Legacy plaintext files are still accepted once after an
/// upgrade; the next write re-seals them under the keyring.
fn parse(bytes: &[u8], keyring: &TicketKeyring) -> Option<Vec<StoredEntry>> {
    if bytes.len() < HEADER_LEN {
        return None;
    }
    if bytes.starts_with(MAGIC_V1) {
        parse_v1(bytes)
    } else if bytes.starts_with(MAGIC_V2) {
        parse_v2(bytes, keyring)
    } else {
        None
    }
}

fn parse_v1(bytes: &[u8]) -> Option<Vec<StoredEntry>> {
    if bytes.len() < HEADER_LEN || !bytes.starts_with(MAGIC_V1) {
        return None;
    }
    if u32::from_be_bytes(bytes[8..12].try_into().ok()?) != layout_id() {
        return None;
    }
    let count = u32::from_be_bytes(bytes[12..16].try_into().ok()?) as usize;
    if count > (MAX_STORE_BYTES - HEADER_LEN) / 80 {
        return None;
    }
    let mut cur = Cursor {
        bytes,
        pos: HEADER_LEN,
    };
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        entries.push(parse_entry(&mut cur)?);
    }
    (cur.pos == bytes.len()).then_some(entries)
}

/// Parses one plaintext entry: the v1 body. v2 opens the sealed envelope
/// and runs this over the plaintext.
fn parse_entry(cur: &mut Cursor<'_>) -> Option<StoredEntry> {
    let start = cur.pos;
    let protocol = cur.string16(MAX_PROTOCOL_LEN)?;
    let sni = cur.string16(MAX_NAME_LEN)?;
    let alpn_count = cur.u16()? as usize;
    if alpn_count > MAX_ALPN_COUNT {
        return None;
    }
    let mut alpn = Vec::with_capacity(alpn_count);
    for _ in 0..alpn_count {
        alpn.push(cur.bytes16(MAX_ALPN_LEN)?);
    }
    let suite_code = cur.u16()?;
    let age_add = cur.u32()?;
    let max_early = cur.u32()?;
    let quic_params = cur.bytes16(MAX_QUIC_PARAMS_LEN)?;
    let epoch = cur.u64()?;
    let lifetime_secs = cur.u32()?;
    let ticket = cur.bytes16(MAX_TICKET_LEN)?;
    let secret = cur.bytes16(MAX_SECRET_LEN)?;
    if ticket.is_empty() || secret.is_empty() {
        return None;
    }
    let cert_count = cur.u16()? as usize;
    if cert_count > MAX_CERTS {
        return None;
    }
    let mut cert_chain = Vec::with_capacity(cert_count);
    for _ in 0..cert_count {
        let len = cur.u32()? as usize;
        if len == 0 || len > MAX_CERT_LEN {
            return None;
        }
        cert_chain.push(cur.take(len)?.to_vec());
    }
    let expires_unix = cur.u64()?;
    let last_used_ms = cur.u64()?;
    let mac_start = cur.pos;
    let stored_mac: [u8; MAC_LEN] = cur.take(MAC_LEN)?.try_into().ok()?;
    let expected = entry_mac(&secret, &cur.bytes[start..mac_start]);
    if stored_mac != expected {
        return None;
    }
    Some(StoredEntry {
        protocol,
        sni,
        alpn,
        suite_code,
        age_add,
        max_early,
        quic_params,
        epoch,
        lifetime_secs,
        ticket,
        secret,
        cert_chain,
        expires_unix,
        last_used_ms,
    })
}

/// Sealed store: each entry carries its key generation. Entries whose
/// generation was already retired are dropped (stale tickets), while an
/// AEAD failure under a live key rejects the whole file (tampering).
fn parse_v2(bytes: &[u8], keyring: &TicketKeyring) -> Option<Vec<StoredEntry>> {
    if u32::from_be_bytes(bytes[8..12].try_into().ok()?) != layout_id() {
        return None;
    }
    let count = u32::from_be_bytes(bytes[12..16].try_into().ok()?) as usize;
    if count > (MAX_STORE_BYTES - HEADER_LEN) / 80 {
        return None;
    }
    let mut rest = &bytes[HEADER_LEN..];
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let sealed = SealedEntry::read_from(&mut rest, MAX_STORE_BYTES)?;
        match keyring.open(ENTRY_CONTEXT, &sealed) {
            OpenOutcome::Opened(plaintext) => {
                let mut cur = Cursor {
                    bytes: &plaintext,
                    pos: 0,
                };
                let entry = parse_entry(&mut cur)?;
                if cur.pos != plaintext.len() {
                    return None;
                }
                entries.push(entry);
            }
            // Retired generation: the ticket is stale, not corrupt.
            OpenOutcome::Retired => {}
            // Authenticated failure under a live key: ignore the file, as
            // every other corruption does.
            OpenOutcome::Corrupt => return None,
        }
    }
    rest.is_empty().then_some(entries)
}

fn read_entries(path: &Path, keyring: &TicketKeyring) -> Vec<StoredEntry> {
    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let Ok(metadata) = file.metadata() else {
        return Vec::new();
    };
    if metadata.len() > MAX_STORE_BYTES as u64 {
        return Vec::new();
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    if file
        .take(MAX_STORE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Vec::new();
    }
    parse(&bytes, keyring).unwrap_or_default()
}

fn ensure_parent(path: &Path) -> std::io::Result<()> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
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

/// Atomic replace: private temp file in the same directory, fsync,
/// rename over the target, fsync the directory.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    ensure_parent(path)?;
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().map_or_else(
        || "quic-tickets.bin".to_owned(),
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
                sync_parent(path);
                return Ok(());
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AlreadyExists, "ticket temp file exists")
    }))
}

fn sync_parent(path: &Path) {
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

/// Cross-process exclusion for read-modify-write via `flock(2)` on a
/// sibling lock file (Linux/Android). Elsewhere the in-process lock
/// plus the atomic rename still guarantee readers see a whole file.
#[cfg(any(target_os = "linux", target_os = "android"))]
struct FileLock {
    file: std::fs::File,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl FileLock {
    fn acquire(path: &Path) -> Option<Self> {
        ensure_parent(path).ok()?;
        let lock_path = {
            let mut name = path.file_name().map_or_else(
                || "quic-tickets.bin".to_owned(),
                |n| n.to_string_lossy().into_owned(),
            );
            name.push_str(".lock");
            path.with_file_name(name)
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(lock_path).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd as _;
            // SAFETY: fd is owned by `file` for the lock's lifetime.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return None;
            }
        }
        Some(Self { file })
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Drop for FileLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd as _;
            // SAFETY: fd still owned by `self.file` here.
            unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
struct FileLock;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl FileLock {
    fn acquire(_path: &Path) -> Option<Self> {
        Some(Self)
    }
}

// --- Mirror of rustls 0.23.48's private session-value layout -----------

struct MirrorPayloadU16(Vec<u8>);
struct MirrorPayloadU8(Vec<u8>);
struct MirrorCertChain(Vec<CertificateDer<'static>>);

struct MirrorCommon {
    ticket: Arc<MirrorPayloadU16>,
    secret: MirrorPayloadU8,
    epoch: u64,
    lifetime_secs: u32,
    server_cert_chain: Arc<MirrorCertChain>,
    server_cert_verifier: Weak<dyn ServerCertVerifier>,
    client_creds: Weak<dyn ResolvesClientCert>,
}

struct MirrorTls13 {
    suite: &'static Tls13CipherSuite,
    age_add: u32,
    max_early_data_size: u32,
    common: MirrorCommon,
    quic_params: MirrorPayloadU16,
}

/// FNV-1a over the sizes/offsets of the real and mirror layouts. A file
/// written by a binary with a different `Tls13ClientSessionValue`
/// layout carries a different id and is ignored wholesale.
fn layout_id() -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    let mut mix = |value: u64| {
        for byte in value.to_le_bytes() {
            hash ^= u32::from(byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
    };
    mix(std::mem::size_of::<Tls13ClientSessionValue>() as u64);
    mix(std::mem::size_of::<MirrorTls13>() as u64);
    mix(std::mem::size_of::<MirrorCommon>() as u64);
    mix(std::mem::align_of::<Tls13ClientSessionValue>() as u64);
    mix(std::mem::offset_of!(MirrorTls13, suite) as u64);
    mix(std::mem::offset_of!(MirrorTls13, age_add) as u64);
    mix(std::mem::offset_of!(MirrorTls13, max_early_data_size) as u64);
    mix(std::mem::offset_of!(MirrorTls13, common) as u64);
    mix(std::mem::offset_of!(MirrorTls13, quic_params) as u64);
    mix(std::mem::offset_of!(MirrorCommon, ticket) as u64);
    mix(std::mem::offset_of!(MirrorCommon, secret) as u64);
    mix(std::mem::offset_of!(MirrorCommon, epoch) as u64);
    mix(std::mem::offset_of!(MirrorCommon, lifetime_secs) as u64);
    mix(std::mem::offset_of!(MirrorCommon, server_cert_chain) as u64);
    mix(std::mem::offset_of!(MirrorCommon, server_cert_verifier) as u64);
    mix(std::mem::offset_of!(MirrorCommon, client_creds) as u64);
    hash
}

fn suite_code(suite: CipherSuite) -> Option<u16> {
    Some(match suite {
        CipherSuite::TLS13_AES_128_GCM_SHA256 => 0x1301,
        CipherSuite::TLS13_AES_256_GCM_SHA384 => 0x1302,
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => 0x1303,
        CipherSuite::TLS13_AES_128_CCM_SHA256 => 0x1304,
        CipherSuite::TLS13_AES_128_CCM_8_SHA256 => 0x1305,
        _ => return None,
    })
}

/// The `&'static` suite for `code` from the same aws-lc-rs provider the
/// outbounds use (statically registered suites only).
fn static_suite(code: u16) -> Option<&'static Tls13CipherSuite> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites.iter().find_map(|cs| match cs {
        SupportedCipherSuite::Tls13(suite) if suite_code(cs.suite()) == Some(code) => Some(*suite),
        _ => None,
    })
}

fn plausible_epoch(epoch: u64) -> bool {
    epoch >= MIN_EPOCH_SECS && epoch <= now_unix_secs().saturating_add(2 * 24 * 60 * 60)
}

/// Extracts the persistable form of a live ticket, or `None` when the
/// running rustls layout does not match the mirror (see module notes).
fn extract_ticket(
    binding: &PersistBinding,
    sni: &ServerName<'static>,
    value: &Tls13ClientSessionValue,
    ttl: Duration,
) -> Option<StoredEntry> {
    // Total size must match (the `transmute` in reconstruction checks
    // this again at compile time). The inner `ClientSessionCommon`
    // size cannot be queried from outside rustls (the type is not
    // nameable); its fields are validated by the cross-checks and
    // sanity bounds below instead.
    if std::mem::size_of::<MirrorTls13>() != std::mem::size_of_val(value) {
        return None;
    }
    // SAFETY: sizes are checked equal above; the mirror has the same
    // field shapes as rustls 0.23.48's `Tls13ClientSessionValue`. The
    // reads below only *borrow* the value (nothing is dropped through
    // the mirror), and every field is cross-checked against a public
    // getter or a sanity bound before its bytes are trusted.
    let mirror: &MirrorTls13 =
        unsafe { &*(value as *const Tls13ClientSessionValue as *const MirrorTls13) };
    if !std::ptr::eq(mirror.suite, value.suite())
        || mirror.max_early_data_size != value.max_early_data_size()
        || mirror.quic_params.0 != value.quic_params()
    {
        return None;
    }
    let common = &mirror.common;
    if (common.secret.0.len() != 32 && common.secret.0.len() != 48)
        || common.ticket.0.is_empty()
        || common.ticket.0.len() > MAX_TICKET_LEN
        || common.lifetime_secs > MAX_TICKET_LIFETIME_SECS
        || !plausible_epoch(common.epoch)
    {
        return None;
    }
    if common.server_cert_chain.0.is_empty() || common.server_cert_chain.0.len() > MAX_CERTS {
        return None;
    }
    let mut cert_chain = Vec::with_capacity(common.server_cert_chain.0.len());
    for cert in &common.server_cert_chain.0 {
        let der = cert.as_ref();
        if der.is_empty() || der.len() > MAX_CERT_LEN || der[0] != 0x30 {
            return None;
        }
        cert_chain.push(der.to_vec());
    }
    Some(StoredEntry {
        protocol: binding.protocol.clone(),
        sni: server_name_string(sni),
        alpn: binding.alpn.clone(),
        suite_code: suite_code(value.suite().common.suite)?,
        age_add: mirror.age_add,
        max_early: mirror.max_early_data_size,
        quic_params: mirror.quic_params.0.clone(),
        epoch: common.epoch,
        lifetime_secs: common.lifetime_secs,
        ticket: common.ticket.0.clone(),
        secret: common.secret.0.clone(),
        cert_chain,
        // Wall-clock expiry has one-second granularity; a sub-second TTL
        // still gets a full second rather than expiring at issuance.
        expires_unix: now_unix_secs().saturating_add(ttl.as_secs().max(1)),
        last_used_ms: 0,
    })
}

/// Rebuilds a live ticket from its persisted form. The verifier/creds
/// `Weak`s come from the serving config's registration, which is what
/// rustls' `compatible_config` identity check compares.
fn reconstruct_ticket(
    entry: &StoredEntry,
    verifier: &Weak<dyn ServerCertVerifier>,
    creds: &Weak<dyn ResolvesClientCert>,
) -> Option<Tls13ClientSessionValue> {
    if (entry.secret.len() != 32 && entry.secret.len() != 48)
        || entry.ticket.is_empty()
        || entry.ticket.len() > MAX_TICKET_LEN
        || entry.lifetime_secs > MAX_TICKET_LIFETIME_SECS
        || !plausible_epoch(entry.epoch)
        || entry.cert_chain.is_empty()
        || entry.cert_chain.len() > MAX_CERTS
        || entry.quic_params.len() > MAX_QUIC_PARAMS_LEN
        || entry
            .cert_chain
            .iter()
            .any(|der| der.is_empty() || der.len() > MAX_CERT_LEN || der[0] != 0x30)
    {
        return None;
    }
    let suite = static_suite(entry.suite_code)?;
    if std::mem::size_of::<MirrorTls13>() != std::mem::size_of::<Tls13ClientSessionValue>() {
        return None;
    }
    let cert_chain: Vec<CertificateDer<'static>> = entry
        .cert_chain
        .iter()
        .map(|der| CertificateDer::from(der.clone()))
        .collect();
    let mirror = MirrorTls13 {
        suite,
        age_add: entry.age_add,
        max_early_data_size: entry.max_early,
        common: MirrorCommon {
            ticket: Arc::new(MirrorPayloadU16(entry.ticket.clone())),
            secret: MirrorPayloadU8(entry.secret.clone()),
            epoch: entry.epoch,
            lifetime_secs: entry.lifetime_secs,
            server_cert_chain: Arc::new(MirrorCertChain(cert_chain)),
            server_cert_verifier: verifier.clone(),
            client_creds: creds.clone(),
        },
        quic_params: MirrorPayloadU16(entry.quic_params.clone()),
    };
    // SAFETY: sizes are equal (checked above; `transmute` also verifies
    // at compile time). The value is only handed to rustls after a
    // read-back through both the public getters and the mirror matches
    // the stored entry exactly.
    let value: Tls13ClientSessionValue = unsafe { std::mem::transmute(mirror) };
    if !std::ptr::eq(value.suite(), suite)
        || value.max_early_data_size() != entry.max_early
        || value.quic_params() != entry.quic_params
    {
        return None;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn server(name: &str) -> ServerName<'static> {
        ServerName::try_from(name.to_owned()).expect("server name")
    }

    #[test]
    fn kx_hint_roundtrip() {
        let cache = SessionCache::new(DEFAULT_TTL);
        let name = server("example.com");
        assert_eq!(cache.kx_hint(&name), None);
        cache.set_kx_hint(name.clone(), NamedGroup::X25519);
        assert_eq!(cache.kx_hint(&name), Some(NamedGroup::X25519));
    }

    #[test]
    fn poisoned_cache_keeps_serving() {
        let cache = SessionCache::new(DEFAULT_TTL);
        let name = server("example.com");
        cache.set_kx_hint(name.clone(), NamedGroup::X25519);
        // A panic elsewhere while the cache lock is held must not turn every
        // later QUIC connection into a panic of its own.
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = cache.inner.lock().expect("lock");
            panic!("poison the cache");
        }));
        assert!(poisoned.is_err());
        assert_eq!(cache.kx_hint(&name), Some(NamedGroup::X25519));
        cache.set_kx_hint(name.clone(), NamedGroup::X25519MLKEM768);
        assert_eq!(cache.kx_hint(&name), Some(NamedGroup::X25519MLKEM768));
    }

    // --- Disk persistence (T249) ---------------------------------------

    pub(super) fn temp_persist() -> (Arc<QuicPersistStore>, PathBuf, PathBuf) {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "svwin-quic-tickets-test-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("quic-tickets.bin");
        (
            Arc::new(QuicPersistStore::new(
                path.clone(),
                KeyringPolicy::default(),
            )),
            dir,
            path,
        )
    }

    fn sample_binding() -> PersistBinding {
        PersistBinding {
            protocol: "hysteria2".to_owned(),
            alpn: vec![b"h3".to_vec()],
        }
    }

    pub(super) fn sample_entry(seed: u8, expires_unix: u64) -> StoredEntry {
        StoredEntry {
            protocol: "hysteria2".to_owned(),
            sni: "example.com".to_owned(),
            alpn: vec![b"h3".to_vec()],
            suite_code: 0x1301,
            age_add: 0x1122_3344,
            max_early: u32::MAX,
            quic_params: vec![0xAA; 24],
            epoch: now_unix_secs(),
            lifetime_secs: 3600,
            ticket: vec![seed; 64],
            secret: vec![seed.wrapping_add(1); 32],
            cert_chain: vec![vec![0x30; 100]],
            expires_unix,
            last_used_ms: 0,
        }
    }

    #[test]
    fn rotated_ticket_key_keeps_old_tickets_in_window_then_drops_them() {
        let policy = KeyringPolicy {
            rotate_after: Duration::from_secs(100),
            retain_for: Duration::from_secs(200),
        };
        let dir = std::env::temp_dir().join(format!(
            "svwin-quic-tickets-rotate-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = QuicPersistStore::new(dir.join("quic-tickets.bin"), policy);
        store.put(sample_entry(21, now_unix_secs() + 600)).unwrap();
        let now = now_unix_secs();
        store.keyring().maybe_rotate_at(now + 101);
        assert_eq!(store.keyring().generations().len(), 2, "old key kept");
        assert_eq!(
            store.matching(&sample_binding(), "example.com").len(),
            1,
            "old ticket accepted in the window"
        );
        store.keyring().maybe_rotate_at(now + 400);
        assert!(
            store.matching(&sample_binding(), "example.com").is_empty(),
            "old ticket rejected after the window"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn persist_round_trip_and_binding() {
        let (store, dir, _path) = temp_persist();
        let entry = sample_entry(7, now_unix_secs() + 600);
        store.put(entry.clone()).unwrap();

        // A fresh store over the same path (simulated restart) sees the
        // entry; other bindings do not.
        let reopened = QuicPersistStore::new(store.path.clone(), KeyringPolicy::default());
        let got = reopened.matching(&sample_binding(), "example.com");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].ticket, entry.ticket);
        assert_eq!(got[0].secret, entry.secret);
        assert_eq!(got[0].cert_chain, entry.cert_chain);
        assert_eq!(got[0].quic_params, entry.quic_params);
        assert_eq!(got[0].age_add, entry.age_add);
        assert!(
            reopened
                .matching(&sample_binding(), "other.example")
                .is_empty()
        );
        let other_protocol = PersistBinding {
            protocol: "tuic".to_owned(),
            ..sample_binding()
        };
        assert!(reopened.matching(&other_protocol, "example.com").is_empty());
        let other_alpn = PersistBinding {
            alpn: vec![b"h2".to_vec()],
            ..sample_binding()
        };
        assert!(reopened.matching(&other_alpn, "example.com").is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn expired_persisted_entries_are_not_matched_and_pruned_on_put() {
        let (store, dir, path) = temp_persist();
        let now = now_unix_secs();
        store.put(sample_entry(1, now - 10)).unwrap();
        assert!(
            store.matching(&sample_binding(), "example.com").is_empty(),
            "expired entry must not match"
        );
        store.put(sample_entry(2, now + 600)).unwrap();
        let all = read_entries(&path, store.keyring());
        assert_eq!(all.len(), 1, "expired entry pruned on the second put");
        assert_eq!(all[0].ticket, vec![2u8; 64]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_tampered_foreign_and_layout_mismatched_files_are_ignored() {
        let (store, dir, path) = temp_persist();
        store.put(sample_entry(9, now_unix_secs() + 600)).unwrap();
        let good = std::fs::read(&path).unwrap();
        let none = |label: &str| {
            assert!(
                store.matching(&sample_binding(), "example.com").is_empty(),
                "{label}"
            );
        };

        // Truncated.
        std::fs::write(&path, &good[..good.len() - 3]).unwrap();
        none("truncated");

        // One flipped byte in a sealed entry fails the AEAD: the file is
        // rejected, never half-opened.
        let mut tampered = good.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        std::fs::write(&path, &tampered).unwrap();
        none("tampered ciphertext");

        // A forged generation with no key in the ring is a stale entry: it
        // is dropped, not opened.
        let mut tampered = good.clone();
        tampered[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&u64::MAX.to_be_bytes());
        std::fs::write(&path, &tampered).unwrap();
        none("unknown generation");

        // Layout fingerprint from another binary/layout.
        let mut tampered = good.clone();
        tampered[8] ^= 0xFF;
        std::fs::write(&path, &tampered).unwrap();
        none("layout mismatch");

        // Garbage and oversized files.
        std::fs::write(&path, b"not a ticket store").unwrap();
        none("garbage");
        std::fs::write(&path, vec![0u8; MAX_STORE_BYTES + 1]).unwrap();
        none("oversized");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn persist_file_is_private_and_writes_leave_no_temp_residue() {
        let (store, dir, path) = temp_persist();
        store.put(sample_entry(3, now_unix_secs() + 600)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "store mode {mode:o}");
        }
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().all(|n| !n.contains(".tmp.")),
            "temp residue: {names:?}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn persist_size_cap_evicts_least_recently_used() {
        let (store, dir, path) = temp_persist();
        let expires = now_unix_secs() + 3600;
        let count = 400u32;
        let mut newest_ticket = Vec::new();
        let mut oldest_ticket = Vec::new();
        for i in 0..count {
            let mut entry = sample_entry((i % 251) as u8, expires);
            // Distinct ticket bytes per entry (id includes the ticket).
            entry.ticket = {
                let mut t = i.to_be_bytes().repeat(8);
                t.truncate(32);
                t
            };
            if i == 0 {
                oldest_ticket = entry.ticket.clone();
            }
            if i == count - 1 {
                newest_ticket = entry.ticket.clone();
            }
            store.put(entry).unwrap();
        }
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.len() <= MAX_STORE_BYTES, "size {}", bytes.len());
        let kept = read_entries(&path, store.keyring());
        assert!(kept.len() < count as usize, "cap must evict");
        assert!(
            kept.iter().any(|e| e.ticket == newest_ticket),
            "newest entry kept"
        );
        assert!(
            !kept.iter().any(|e| e.ticket == oldest_ticket),
            "oldest entry evicted"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn persist_concurrent_puts_all_survive() {
        let (store, dir, path) = temp_persist();
        let expires = now_unix_secs() + 600;
        let handles: Vec<_> = (0..4u8)
            .map(|seed| {
                let store = Arc::clone(&store);
                std::thread::spawn(move || {
                    for i in 0..10u8 {
                        let mut entry = sample_entry(seed, expires);
                        entry.ticket = vec![seed, i];
                        entry.ticket.resize(32, seed);
                        store.put(entry).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(
            read_entries(&path, store.keyring()).len(),
            40,
            "lost concurrent updates"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn persist_remove_ids_deletes_loaded_entries() {
        let (store, dir, path) = temp_persist();
        store.put(sample_entry(5, now_unix_secs() + 600)).unwrap();
        let got = store.matching(&sample_binding(), "example.com");
        assert_eq!(got.len(), 1);
        store.remove_ids(&[got[0].id()]).unwrap();
        assert!(store.matching(&sample_binding(), "example.com").is_empty());
        assert!(!path.exists(), "empty store removes the file");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unregistered_verifier_keeps_persisted_tickets_on_disk() {
        let (_store, dir, path) = temp_persist();
        let cache = SessionCache::with_persist_path(
            DEFAULT_TTL,
            Some(path.clone()),
            "hysteria2",
            vec![b"h3".to_vec()],
        );
        cache
            .persist
            .as_ref()
            .expect("persist store")
            .put(sample_entry(11, now_unix_secs() + 600))
            .unwrap();
        let name = server("example.com");
        // No config registered a verifier: nothing is drained, and the
        // entry stays on disk for a config that does register.
        assert!(cache.take_tls13_ticket(&name).is_none());
        assert!(cache.has_persisted_ticket(&name));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn persist_behind_without_a_runtime_is_inline() {
        let (store, dir, path) = temp_persist();
        persist_behind(Arc::clone(&store), sample_entry(4, now_unix_secs() + 600));
        // No runtime to hand the write to: it ran on this thread and the
        // entry is on disk when the call returns.
        assert_eq!(read_entries(&path, store.keyring()).len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The QUIC driver calls this right after a handshake: the write must be
    /// handed to the blocking pool and still land.
    #[tokio::test]
    async fn persist_behind_with_a_runtime_writes_eventually() {
        let (store, dir, path) = temp_persist();
        persist_behind(Arc::clone(&store), sample_entry(6, now_unix_secs() + 600));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while read_entries(&path, store.keyring()).is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "the queued ticket write never landed"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    // --- Concurrent disk load (T304, #48) -------------------------------

    /// `reconstruct_ticket` only stores the verifier/creds weak references,
    /// so the test never calls into them.
    #[derive(Debug)]
    pub(super) struct AcceptAny;

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![rustls::SignatureScheme::RSA_PKCS1_SHA256]
        }
    }

    #[derive(Debug)]
    pub(super) struct NoCreds;

    impl ResolvesClientCert for NoCreds {
        fn resolve(
            &self,
            _root_hint_subjects: &[&[u8]],
            _sigschemes: &[rustls::SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            None
        }

        fn has_certs(&self) -> bool {
            false
        }
    }

    pub(super) fn persisted_cache(
        path: &Path,
        entries: &[StoredEntry],
        verifier: &Arc<dyn ServerCertVerifier>,
        creds: &Arc<dyn ResolvesClientCert>,
    ) -> SessionCache {
        let persist = Arc::new(QuicPersistStore::new(
            path.to_owned(),
            KeyringPolicy::default(),
        ));
        for entry in entries {
            persist.put(entry.clone()).unwrap();
        }
        let mut cache = SessionCache::with_persist_path(
            DEFAULT_TTL,
            Some(path.to_owned()),
            "hysteria2",
            vec![b"h3".to_vec()],
        );
        cache.persist = Some(persist);
        *cache.verifier.get_mut().unwrap() = Some(Arc::downgrade(verifier));
        *cache.creds.get_mut().unwrap() = Some(Arc::downgrade(creds));
        cache
    }

    pub(super) fn memory_tickets(cache: &SessionCache, name: &ServerName<'static>) -> usize {
        let inner = cache.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.servers.get(name).map_or(0, |data| data.tls13.len())
    }

    #[test]
    fn concurrent_disk_loads_hand_out_each_ticket_once() {
        let (_unused, dir, path) = temp_persist();
        let name = server("example.com");
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(AcceptAny);
        let creds: Arc<dyn ResolvesClientCert> = Arc::new(NoCreds);
        let expires = now_unix_secs() + 600;
        for round in 0..50u8 {
            let entries: Vec<_> = (0..8u8)
                .map(|seed| {
                    let mut entry = sample_entry(seed.wrapping_add(round), expires);
                    entry.ticket = vec![seed; 32];
                    entry
                })
                .collect();
            let cache = Arc::new(persisted_cache(&path, &entries, &verifier, &creds));
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    let cache = Arc::clone(&cache);
                    let name = name.clone();
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        cache.take_tls13_ticket(&name)
                    })
                })
                .collect();
            let taken: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            assert!(
                taken.iter().all(Option::is_some),
                "round {round}: every thread must get a ticket"
            );
            assert_eq!(
                memory_tickets(&cache, &name),
                6,
                "round {round}: the same persisted ticket was loaded twice"
            );
            let _ = std::fs::remove_file(&path);
        }
        let _ = std::fs::remove_dir_all(dir);
    }
    /// A failed removal from disk must not hand the ticket out anyway: the
    /// entry stays on disk and a later drain would give the same one-shot
    /// ticket to a second handshake.
    #[cfg(unix)]
    #[test]
    fn failed_unpersist_does_not_hand_out_a_ticket_twice() {
        let (_unused, dir, path) = temp_persist();
        let name = server("example.com");
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(AcceptAny);
        let creds: Arc<dyn ResolvesClientCert> = Arc::new(NoCreds);
        let entries = vec![sample_entry(5, now_unix_secs() + 600)];
        let cache = persisted_cache(&path, &entries, &verifier, &creds);

        // Read-only directory: matching can read the store, the rewrite of
        // the removal cannot land.
        let original = std::fs::metadata(&dir).unwrap().permissions();
        let mut readonly = original.clone();
        {
            use std::os::unix::fs::PermissionsExt as _;
            readonly.set_mode(0o555);
        }
        std::fs::set_permissions(&dir, readonly).unwrap();

        assert!(
            cache.take_tls13_ticket(&name).is_none(),
            "a ticket whose disk removal failed must not be handed out"
        );

        std::fs::set_permissions(&dir, original).unwrap();
        assert!(
            cache.take_tls13_ticket(&name).is_some(),
            "the ticket is still on disk and must be handed out on the retry"
        );
        assert!(
            cache.take_tls13_ticket(&name).is_none(),
            "the one-shot ticket was handed out twice"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Exhaustive interleavings of the disk-drain gate: every schedule of the
/// fast path, the double check and the load/publish is explored.
#[cfg(all(test, feature = "loom"))]
mod loom_tests {
    use loom::sync::{Arc, Mutex};
    use loom::thread;

    use super::DrainGate;

    type Tickets = Arc<Mutex<Vec<u64>>>;

    /// One lookup: pop, enter the gate, re-check, load the mock disk, publish.
    /// The mock disk is read-then-remove, like the persisted file: the gap
    /// between the read and the removal is exactly where a second loader
    /// could read the same entries and hand one ticket to two handshakes.
    fn take(gate: Arc<DrainGate>, memory: Tickets, disk: Tickets) -> Option<u64> {
        gate.take(
            || memory.lock().unwrap().pop(),
            || {
                let entries = disk.lock().unwrap().clone();
                disk.lock()
                    .unwrap()
                    .retain(|entry| !entries.contains(entry));
                entries
            },
            |values| memory.lock().unwrap().extend(values),
        )
    }

    fn race(disk_entries: Vec<u64>) -> Vec<u64> {
        let gate = Arc::new(DrainGate::new());
        let memory = Arc::new(Mutex::new(Vec::new()));
        let disk = Arc::new(Mutex::new(disk_entries));
        let handshake = |gate: Arc<DrainGate>, memory: Tickets, disk: Tickets| {
            thread::spawn(move || take(gate, memory, disk))
        };
        let first = handshake(Arc::clone(&gate), Arc::clone(&memory), Arc::clone(&disk));
        let second = handshake(Arc::clone(&gate), Arc::clone(&memory), Arc::clone(&disk));
        let mut got: Vec<u64> = [first.join().unwrap(), second.join().unwrap()]
            .into_iter()
            .flatten()
            .collect();
        got.sort_unstable();
        assert!(
            memory.lock().unwrap().is_empty(),
            "adopted ticket left behind"
        );
        assert!(
            disk.lock().unwrap().is_empty(),
            "drained ticket still on disk"
        );
        got
    }

    /// Two handshakes race for one persisted ticket: exactly one gets it.
    #[test]
    fn one_persisted_ticket_goes_to_exactly_one_handshake() {
        loom::model(|| {
            assert_eq!(
                race(vec![7]),
                vec![7],
                "the one-shot ticket was duplicated or lost"
            );
        });
    }

    /// Two persisted tickets, two handshakes: both get distinct ones.
    #[test]
    fn two_persisted_tickets_go_to_two_distinct_handshakes() {
        loom::model(|| {
            assert_eq!(
                race(vec![7, 9]),
                vec![7, 9],
                "a persisted ticket was handed out twice"
            );
        });
    }
}

#[cfg(test)]
mod stress_tests {
    use std::sync::{Arc, Barrier};

    use super::tests::{AcceptAny, NoCreds, memory_tickets, persisted_cache, sample_entry, server};
    use super::*;

    /// Random bytes (biased to the two magics) must be rejected by the strict
    /// parser, never panic: length prefixes, AEAD envelopes and MAC checks
    /// all run on untrusted file content.
    #[test]
    fn stress_random_ticket_files_never_panic() {
        let (_unused, dir, path) = super::tests::temp_persist();
        let keyring = TicketKeyring::for_ticket_file(&path, KeyringPolicy::default());
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        };
        for len in [0usize, 1, 15, 16, 17, 31, 80, 200, 1000, 4096] {
            for _ in 0..64 {
                let mut bytes: Vec<u8> = (0..len).map(|_| next()).collect();
                if bytes.len() >= 8 {
                    let magic = if next() % 2 == 0 { MAGIC_V1 } else { MAGIC_V2 };
                    bytes[..8].copy_from_slice(magic);
                }
                std::fs::write(&path, &bytes).expect("write fuzz file");
                let entries = read_entries(&path, &keyring);
                assert!(entries.is_empty(), "random bytes parsed as tickets");
                let _ = parse(&bytes, &keyring);
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Eight handshakes drain the same persisted tickets at once, 30 rounds:
    /// every ticket is handed out exactly once and no drain deadlocks on the
    /// gate (the loom tests explore the interleavings; this proves the real
    /// file store under real threads).
    #[test]
    fn stress_eight_concurrent_drains_hand_out_each_ticket_once() {
        let (_unused, dir, path) = super::tests::temp_persist();
        let name = server("example.com");
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(AcceptAny);
        let creds: Arc<dyn ResolvesClientCert> = Arc::new(NoCreds);
        let expires = now_unix_secs() + 600;
        for round in 0..30u32 {
            let entries: Vec<_> = (0..8u8)
                .map(|seed| {
                    let mut entry = sample_entry(seed.wrapping_add(round as u8), expires);
                    entry.ticket = vec![seed, round as u8];
                    entry.ticket.resize(32, seed);
                    entry
                })
                .collect();
            let cache = Arc::new(persisted_cache(&path, &entries, &verifier, &creds));
            let barrier = Arc::new(Barrier::new(8));
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let cache = Arc::clone(&cache);
                    let name = name.clone();
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        cache.take_tls13_ticket(&name)
                    })
                })
                .collect();
            let taken: Vec<_> = handles
                .into_iter()
                .map(|handle| handle.join().expect("drain thread"))
                .collect();
            assert!(
                taken.iter().all(Option::is_some),
                "round {round}: a handshake got no ticket"
            );
            assert_eq!(
                memory_tickets(&cache, &name),
                0,
                "round {round}: one persisted ticket was loaded twice"
            );
            let _ = std::fs::remove_file(&path);
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
