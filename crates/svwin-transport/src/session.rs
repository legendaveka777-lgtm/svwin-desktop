//! Client-side TLS session cache: TLS 1.3 tickets (and one TLS 1.2 session)
//! per server endpoint, with a TTL and a size bound.
//!
//! `rustls` asks a [`ClientSessionStore`] for the tickets a server sent on a
//! previous handshake; a ticket turns the next handshake into a 1-RTT
//! resumption (no certificate exchange, no certificate verify). The store is
//! keyed by endpoint - peer address, SNI, ALPN and the uTLS fingerprint, none of
//! which the trait passes to the store - so every endpoint gets its own
//! [`EndpointStore`] and a ticket can never be replayed to a different server.
//!
//! Limits: at most [`MAX_ENDPOINTS`] endpoints, [`MAX_TICKETS_PER_ENDPOINT`]
//! tickets each, and a [`DEFAULT_TTL`] age cap. The server's own ticket
//! lifetime is enforced separately by rustls; the TTL only bounds memory.
//!
//! Locking: the hot path is a read lock on the registry to find the endpoint
//! store and a short write lock inside it to take one ticket. No lock is held
//! across I/O.

use std::collections::HashMap;
use std::fmt;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// Under the `loom` feature the load handshake's lock and condvar are loom's,
// so `loom_tests` can explore wakeup races; production keeps std.
#[cfg(feature = "loom")]
use loom::sync::{Condvar as WakeCondvar, Mutex as WakeMutex};
#[cfg(not(feature = "loom"))]
use std::sync::{Condvar as WakeCondvar, Mutex as WakeMutex};

use rustls::client::danger::ServerCertVerifier;
use rustls::client::{ClientSessionStore, ResolvesClientCert};
use rustls::client::{Tls12ClientSessionValue, Tls13ClientSessionValue};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{CipherSuite, NamedGroup, SupportedCipherSuite, Tls13CipherSuite};

use crate::ticket_key::{KeyringPolicy, OpenOutcome, SealedEntry, TicketKeyring};

/// Age cap for cached tickets. Servers usually issue tickets valid for hours;
/// one hour is well inside that and bounds stale state after sleep.
pub(crate) const DEFAULT_TTL: Duration = Duration::from_secs(60 * 60);

/// Maximum number of endpoints kept in the registry.
pub(crate) const MAX_ENDPOINTS: usize = 128;

/// Maximum number of TLS 1.3 tickets kept per endpoint, the same bound the
/// rustls in-memory cache uses.
pub(crate) const MAX_TICKETS_PER_ENDPOINT: usize = 8;

/// Maximum number of server names kept inside one store. Only the shared DoH
/// store sees more than one name.
const MAX_SERVERS_PER_ENDPOINT: usize = 16;

/// Identity of one TLS endpoint. A ticket is only offered when all of these
/// match, so a changed server, SNI, ALPN list or fingerprint starts a fresh
/// full handshake.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct EndpointKey {
    peer: SocketAddr,
    server_name: String,
    alpn: Vec<Vec<u8>>,
    fingerprint: Option<String>,
}

impl EndpointKey {
    pub(crate) fn new(
        peer: SocketAddr,
        server_name: impl Into<String>,
        alpn: &[Vec<u8>],
        fingerprint: Option<&str>,
    ) -> Self {
        Self {
            peer,
            server_name: server_name.into(),
            alpn: alpn.to_vec(),
            fingerprint: fingerprint.map(str::to_owned),
        }
    }
}

impl fmt::Debug for EndpointKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointKey")
            .field("peer", &self.peer)
            .field("server_name", &self.server_name)
            .field("alpn", &self.alpn)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// Counters of one endpoint store, for tests and benchmarks.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SessionStats {
    /// Tickets accepted from servers.
    pub inserted: u64,
    /// Ticket lookups that returned a live ticket (resumption attempts).
    pub hits: u64,
    /// Ticket lookups with nothing cached.
    pub misses: u64,
    /// Tickets dropped because they outlived the TTL.
    pub expired: u64,
}

/// Counters of one endpoint store.
#[derive(Debug, Default)]
struct Stats {
    inserted: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    expired: AtomicU64,
}

struct CachedTicket {
    value: Tls13ClientSessionValue,
    stored: Instant,
}

#[derive(Default)]
struct ServerData {
    kx_hint: Option<NamedGroup>,
    tls12: Option<Tls12ClientSessionValue>,
    /// Oldest first; [`ClientSessionStore::take_tls13_ticket`] pops the newest.
    tls13: Vec<CachedTicket>,
    last_used: Option<Instant>,
}

#[derive(Default)]
struct EndpointState {
    servers: HashMap<ServerName<'static>, ServerData>,
}

/// Session store of one endpoint: a bounded set of tickets under one lock.
pub(crate) struct EndpointStore {
    ttl: Duration,
    max_tickets: usize,
    state: RwLock<EndpointState>,
    stats: Stats,
    /// Monotonic use marker for registry eviction.
    last_used: AtomicU64,
    /// Endpoint identity + on-disk store, set once by [`SessionCache::store`]
    // before the store is published. `None` keeps tickets in memory only
    // (tests, caches built without persistence).
    endpoint_key: Option<EndpointKey>,
    persist: Option<Arc<PersistStore>>,
    /// Verifier/creds of the configs this store serves, registered by
    /// `tls::client_config` at config build. A ticket reconstructed from
    /// disk carries `Weak`s to these exact allocations, which is what
    /// rustls' `compatible_config` compares by identity.
    verifier: RwLock<Option<Weak<dyn ServerCertVerifier>>>,
    creds: RwLock<Option<Weak<dyn ResolvesClientCert>>>,
}

impl EndpointStore {
    fn new(ttl: Duration, max_tickets: usize) -> Self {
        Self {
            ttl,
            max_tickets,
            state: RwLock::new(EndpointState::default()),
            stats: Stats::default(),
            last_used: AtomicU64::new(0),
            endpoint_key: None,
            persist: None,
            verifier: RwLock::new(None),
            creds: RwLock::new(None),
        }
    }

    /// Registers the certificate verifier of the configs served by this
    /// store (called from `tls::client_config`). Only the newest
    /// registration matters: rustls itself only resumes between configs
    /// sharing one verifier allocation, and the production verifiers are
    /// process-wide singletons.
    pub(crate) fn register_verifier(&self, verifier: &Arc<dyn ServerCertVerifier>) {
        *self.verifier.write().unwrap_or_else(|err| err.into_inner()) =
            Some(Arc::downgrade(verifier));
    }

    /// Registers the client-credentials resolver (see [`Self::register_verifier`]).
    pub(crate) fn register_creds(&self, creds: &Arc<dyn ResolvesClientCert>) {
        *self.creds.write().unwrap_or_else(|err| err.into_inner()) = Some(Arc::downgrade(creds));
    }

    fn registered_verifier(&self) -> Option<Weak<dyn ServerCertVerifier>> {
        self.verifier
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    fn registered_creds(&self) -> Option<Weak<dyn ResolvesClientCert>> {
        self.creds
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn stats(&self) -> SessionStats {
        SessionStats {
            inserted: self.stats.inserted.load(Ordering::Relaxed),
            hits: self.stats.hits.load(Ordering::Relaxed),
            misses: self.stats.misses.load(Ordering::Relaxed),
            expired: self.stats.expired.load(Ordering::Relaxed),
        }
    }

    /// Drops every cached session. Used by tests and benchmarks to measure the
    /// full-handshake path with the same code that runs warm.
    #[cfg(test)]
    pub(crate) fn clear(&self) {
        let mut state = self.state.write().unwrap_or_else(|err| err.into_inner());
        state.servers.clear();
    }

    fn with_server<R>(
        &self,
        server_name: ServerName<'static>,
        edit: impl FnOnce(&mut ServerData) -> R,
    ) -> R {
        let mut state = self.state.write().unwrap_or_else(|err| err.into_inner());
        if !state.servers.contains_key(&server_name)
            && state.servers.len() >= MAX_SERVERS_PER_ENDPOINT
            && let Some(oldest) = state
                .servers
                .iter()
                .min_by_key(|(_, data)| data.last_used)
                .map(|(name, _)| name.clone())
        {
            state.servers.remove(&oldest);
        }
        let data = state.servers.entry(server_name).or_default();
        data.last_used = Some(Instant::now());
        edit(data)
    }

    fn read_server<R>(
        &self,
        server_name: &ServerName<'_>,
        read: impl FnOnce(&ServerData) -> R,
    ) -> Option<R> {
        // A linear scan over at most MAX_SERVERS_PER_ENDPOINT entries: the
        // HashMap lookup would need an owned ServerName, i.e. one allocation
        // on every handshake that checks its kx hint or offers a ticket.
        self.state
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .servers
            .iter()
            .find(|(name, _)| same_server_name(name, server_name))
            .map(|(_, data)| read(data))
    }
    /// Pops the newest live in-memory ticket, counting expirations.
    fn pop_memory_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        let ttl = self.ttl;
        let mut state = self.state.write().unwrap_or_else(|err| err.into_inner());
        let data = state.servers.get_mut(server_name)?;
        data.last_used = Some(Instant::now());
        loop {
            let ticket = data.tls13.pop()?;
            if ticket.stored.elapsed() <= ttl {
                break Some(ticket.value);
            }
            self.stats.expired.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn take_memory_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        let ticket = self.pop_memory_ticket(server_name)?;
        self.stats.hits.fetch_add(1, Ordering::Relaxed);
        self.forget_persisted_copy(server_name, &ticket);
        Some(ticket)
    }

    /// Removes the on-disk copy of a ticket that was just handed out.
    ///
    /// The file is a transport across restarts, not a second cache: a
    /// ticket taken from memory must never be adopted again by a later
    /// drain, or the same ticket would be replayed (single use, T304/T331).
    /// The removal is queued on the same worker as the writes and applied
    /// after them in a batch, so a put that stored this ticket cannot
    /// resurrect it.
    fn forget_persisted_copy(
        &self,
        server_name: &ServerName<'static>,
        value: &Tls13ClientSessionValue,
    ) {
        let (Some(persist), Some(key)) = (&self.persist, &self.endpoint_key) else {
            return;
        };
        let Some(ticket) = ticket_bytes(value) else {
            return;
        };
        persist.enqueue_remove(EntryId {
            peer: key.peer,
            label: key.server_name.clone(),
            sni: server_name_string(server_name),
            alpn: key.alpn.clone(),
            fingerprint: key.fingerprint.clone(),
            ticket,
        });
    }

    /// Loads this endpoint's persisted tickets into memory (the first
    /// dial after a process restart), removing the loaded ones from
    /// disk: the file is a transport across restarts, not a second cache.
    ///
    /// Entries another endpoint already drained from disk sit in the shared
    /// staging area: they are adopted without touching the disk again.
    /// Only when staging has nothing for this endpoint is a load queued,
    /// and the worker drains the whole file once (one rewrite for every
    /// endpoint, not one per endpoint).
    ///
    /// The disk work runs on the persist worker; this handshake only
    /// waits for the result (no file lock and no fsync is held here).
    fn load_persisted(&self, server_name: &ServerName<'static>) {
        let (Some(persist), Some(key)) = (&self.persist, &self.endpoint_key) else {
            return;
        };
        let sni = server_name_string(server_name);
        if self.adopt_staged(server_name, key, &sni) {
            return;
        }
        // Nothing new can be on disk since the last drain (this process
        // writes tickets through the same worker): no load, no wakeup.
        if persist.shared.loaded_epoch() == persist.shared.write_epoch() {
            return;
        }
        let request = Arc::new(LoadRequest::new());
        if persist
            .queue
            .send(PersistJob::Load(Arc::clone(&request)))
            .is_err()
        {
            return;
        }
        request.wait();
        let _ = self.adopt_staged(server_name, key, &sni);
    }

    /// Moves the staged entries of this endpoint into the in-memory cache.
    /// Returns whether anything was adopted. Entries of other endpoints stay
    /// staged; expired or unverifiable ones are dropped or kept as before.
    fn adopt_staged(
        &self,
        server_name: &ServerName<'static>,
        key: &EndpointKey,
        sni: &str,
    ) -> bool {
        let Some(persist) = &self.persist else {
            return false;
        };
        let (Some(verifier), Some(creds)) = (self.registered_verifier(), self.registered_creds())
        else {
            // No config has registered its verifier yet: reconstructed
            // tickets would fail rustls' identity check anyway. Keep the
            // entries staged for a config that does register.
            return false;
        };
        let now = now_unix_secs();
        // Cheap pre-check without taking the endpoint lock: staging usually
        // holds entries of other endpoints only.
        {
            let staged = persist
                .shared
                .staging
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            if !staged
                .iter()
                .any(|entry| !entry.expired(now) && staged_entry_matches(entry, key, sni))
            {
                return false;
            }
        }
        // Lock order staging -> state; no other path takes the reverse.
        let mut staged = persist
            .shared
            .staging
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let mut kept = Vec::with_capacity(staged.len());
        let mut adopted = Vec::new();
        for entry in staged.drain(..) {
            if !entry.expired(now) && staged_entry_matches(&entry, key, sni) {
                match reconstruct_ticket(&entry, &verifier, &creds) {
                    Some(value) => adopted.push(value),
                    // Keep it staged: a later config may still validate.
                    None => kept.push(entry),
                }
            } else {
                kept.push(entry);
            }
        }
        *staged = kept;
        if adopted.is_empty() {
            return false;
        }
        let ttl = self.ttl;
        let max_tickets = self.max_tickets;
        self.with_server(server_name.clone(), |data| {
            data.tls13.retain(|ticket| ticket.stored.elapsed() <= ttl);
            for value in adopted {
                if data.tls13.len() >= max_tickets {
                    data.tls13.remove(0);
                }
                data.tls13.push(CachedTicket {
                    value,
                    stored: Instant::now(),
                });
            }
        });
        true
    }
}

impl fmt::Debug for EndpointStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print cached secrets or server data.
        f.debug_struct("EndpointStore")
            .field("ttl", &self.ttl)
            .field("max_tickets", &self.max_tickets)
            .finish_non_exhaustive()
    }
}

impl ClientSessionStore for EndpointStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.with_server(server_name, |data| data.kx_hint = Some(group));
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.read_server(server_name, |data| data.kx_hint).flatten()
    }

    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        self.with_server(server_name, |data| data.tls12 = Some(value));
    }

    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.read_server(server_name, |data| data.tls12.clone())
            .flatten()
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.with_server(server_name.clone(), |data| data.tls12 = None);
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        // Extract the persistable form before the value moves into memory;
        // extraction failure only disables persistence, never the ticket.
        let persisted = match (&self.persist, &self.endpoint_key) {
            (Some(persist), Some(key)) => extract_ticket(key, &server_name, &value, self.ttl)
                .map(|entry| (persist.clone(), entry)),
            _ => None,
        };
        let ttl = self.ttl;
        let max_tickets = self.max_tickets;
        self.with_server(server_name, |data| {
            data.tls13.retain(|ticket| ticket.stored.elapsed() <= ttl);
            if data.tls13.len() >= max_tickets {
                data.tls13.remove(0);
            }
            data.tls13.push(CachedTicket {
                value,
                stored: Instant::now(),
            });
        });
        self.stats.inserted.fetch_add(1, Ordering::Relaxed);
        // Queued to the persist worker, never written inline: a slow disk
        // must not stall this handshake or any other (T331 T1).
        if let Some((persist, entry)) = persisted {
            persist.enqueue_put(entry);
        }
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        if let Some(ticket) = self.take_memory_ticket(server_name) {
            return Some(ticket);
        }
        self.load_persisted(server_name);
        match self.take_memory_ticket(server_name) {
            Some(ticket) => Some(ticket),
            None => {
                self.stats.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }
}

/// Process-wide registry of endpoint stores.
pub(crate) struct SessionCache {
    ttl: Duration,
    max_tickets: usize,
    max_endpoints: usize,
    endpoints: RwLock<HashMap<EndpointKey, Arc<EndpointStore>>>,
    clock: AtomicU64,
    /// On-disk ticket store shared by every endpoint store, when enabled.
    persist: Option<Arc<PersistStore>>,
}

impl SessionCache {
    /// Memory-only cache (tests); production uses [`Self::with_persist_path`]
    /// via [`cache`].
    #[cfg(test)]
    fn new(ttl: Duration, max_tickets: usize, max_endpoints: usize) -> Self {
        Self::with_persist_path(ttl, max_tickets, max_endpoints, None)
    }

    /// Cache whose stores persist tickets to `path` (tests pass a temp
    /// file; production passes [`persist_default_path`]).
    pub(crate) fn with_persist_path(
        ttl: Duration,
        max_tickets: usize,
        max_endpoints: usize,
        path: Option<PathBuf>,
    ) -> Self {
        Self {
            ttl,
            max_tickets,
            max_endpoints,
            endpoints: RwLock::new(HashMap::new()),
            clock: AtomicU64::new(0),
            persist: path
                .map(|path| Arc::new(PersistStore::new(path, KeyringPolicy::from_ttl(ttl)))),
        }
    }

    /// Returns the store of `key`, creating it on first use. The write lock is
    /// only taken on a miss.
    pub(crate) fn store(&self, key: EndpointKey) -> Arc<EndpointStore> {
        if let Some(store) = self
            .endpoints
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .get(&key)
        {
            store.last_used.store(
                self.clock.fetch_add(1, Ordering::Relaxed),
                Ordering::Relaxed,
            );
            return Arc::clone(store);
        }
        let mut endpoints = self
            .endpoints
            .write()
            .unwrap_or_else(|err| err.into_inner());
        if let Some(store) = endpoints.get(&key) {
            return Arc::clone(store);
        }
        if endpoints.len() >= self.max_endpoints {
            // Evict the least recently used endpoint. The registry is small,
            // so a scan under the (rare) write lock is cheaper than an LRU
            // list that every lookup would have to touch.
            if let Some(oldest) = endpoints
                .iter()
                .min_by_key(|(_, store)| store.last_used.load(Ordering::Relaxed))
                .map(|(key, _)| key.clone())
            {
                endpoints.remove(&oldest);
            }
        }
        // Context is set once, before the store is published in the map.
        let mut fresh = EndpointStore::new(self.ttl, self.max_tickets);
        fresh.endpoint_key = Some(key.clone());
        fresh.persist = self.persist.clone();
        let store = Arc::new(fresh);
        store.last_used.store(
            self.clock.fetch_add(1, Ordering::Relaxed),
            Ordering::Relaxed,
        );
        endpoints.insert(key, Arc::clone(&store));
        store
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.endpoints
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .len()
    }
}

/// Default on-disk location: `$SVWIN_TLS_TICKETS_FILE`, else
/// `$XDG_CACHE_HOME/svwin/tls-tickets.bin`, else
/// `$HOME/.cache/svwin/tls-tickets.bin`. `None` when no base directory is
/// discoverable (tickets then stay in memory only, as before T236).
pub(crate) fn persist_default_path() -> Option<PathBuf> {
    if let Some(value) = std::env::var_os("SVWIN_TLS_TICKETS_FILE").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(value));
    }
    let base = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))?;
    Some(base.join("svwin").join("tls-tickets.bin"))
}

/// Process-wide cache with the production limits. Tickets persist to
/// [`persist_default_path`] so the first dial after a process restart
/// still resumes (T236).
pub(crate) fn cache() -> &'static SessionCache {
    static CACHE: OnceLock<SessionCache> = OnceLock::new();
    CACHE.get_or_init(|| {
        // In-crate unit tests must not write ticket secrets to the
        // developer's real cache directory: they build explicit caches
        // with temp paths instead. Production and integration-test builds
        // (where `cfg(test)` is off for this crate) persist normally.
        let path = if cfg!(test) {
            None
        } else {
            persist_default_path()
        };
        SessionCache::with_persist_path(DEFAULT_TTL, MAX_TICKETS_PER_ENDPOINT, MAX_ENDPOINTS, path)
    })
}

/// Store for one endpoint, shared by every connection to it.
pub(crate) fn store_for(
    peer: SocketAddr,
    server_name: &str,
    alpn: &[Vec<u8>],
) -> Arc<EndpointStore> {
    cache().store(EndpointKey::new(peer, server_name, alpn, None))
}

/// Store with an explicit TTL, for tests that need an expired ticket.
#[cfg(test)]
pub(crate) fn test_store(ttl: Duration) -> Arc<EndpointStore> {
    Arc::new(EndpointStore::new(ttl, MAX_TICKETS_PER_ENDPOINT))
}

/// Store for the DoH client config: one config serves several upstreams, so
/// the store is shared and keyed by server name inside.
pub(crate) fn shared_store(name: &str) -> Arc<EndpointStore> {
    cache().store(EndpointKey::new(
        SocketAddr::from(([0, 0, 0, 0], 0)),
        name,
        &[],
        None,
    ))
}

// ---------------------------------------------------------------------------
// On-disk persistence (T236)
//
// Format (all integers big-endian):
//
// ```text
// header: magic "SVWTLS02" | layout_id u32 | entry_count u32
// entry:  generation u64 | nonce[12] | ciphertext_len u32 | ciphertext
// ```
//
// The ciphertext is AES-256-GCM (AAD: store context + generation) over
// the plaintext entry below, keyed by the generation's key from the
// rotating keyring (`crate::ticket_key`); the legacy `"SVWTLS01"` header
// is still read once after an upgrade. Plaintext entry:
//
// ```text
// entry:  peer_tag u8 | peer_addr | peer_port u16
//         | label_len u16 | label | sni_len u16 | sni
//         | alpn_count u16 | (len u16 | bytes)*
//         | fingerprint_flag u8 [| len u16 | bytes]
//         | suite u16 | age_add u32 | max_early u32
//         | quic_len u16 | quic
//         | epoch u64 | lifetime_secs u32
//         | ticket_len u16 | ticket | secret_len u16 | secret
//         | cert_count u16 | (len u32 | der)*
//         | expires_unix u64 | last_used_ms u64 | mac[32]
// ```
//
// `label` is the endpoint-store label and `sni` the inner server name:
// together with peer + ALPN + fingerprint they reproduce the
// [`EndpointKey`] binding, so a ticket can never be replayed to a
// different endpoint. The MAC is HMAC-SHA256 keyed with the ticket
// secret itself over the whole entry prefix: a flipped byte, a
// transplanted entry or a foreign secret all fail verification and the
// whole file is ignored (degrading to a full handshake, never a failed
// one). The file is a secret (it holds PSK material): mode `0600` in a
// `0700` directory, atomic replace via temp file + fsync + rename,
// cross-process `flock` around read-modify-write, 64 KiB LRU cap, and
// never logged.
//
// `rustls` 0.23.48 exposes no serialization for
// [`Tls13ClientSessionValue`]: its fields are private, it has no public
// constructor, and its `Debug` output hides the secret. Persistence
// therefore goes through the mirror types below, guarded by size and
// alignment checks (a compile-time `transmute` check for the size),
// cross-checks against the public getters, field sanity validation, and
// a `layout_id` fingerprint in the file header that must match the
// running binary. Any mismatch disables persistence for that build and
// falls back to the in-memory cache. TLS 1.2 sessions stay memory-only
// (the proxy path defaults to TLS 1.3); REALITY never uses this store.
//
// Residual risk and the condition for correctness: rustls makes no
// layout contract, and a change that keeps the total size and alignment
// (for example `u32` -> `[u8; 4]`) is invisible to the fingerprint. The
// unsafe code is correct only for the rustls version pinned in
// `Cargo.lock`; every rustls update must re-read `msgs/persist.rs`
// against the mirror. `mirror_matches_a_real_rustls_ticket` (tests) pins
// the layout hash and probes a real ticket from a live handshake so an
// update fails the suite instead of silently reinterpreting pointers.

/// Hard cap on the serialized store; LRU entries are evicted beyond it.
const MAX_STORE_BYTES: usize = 64 * 1024;
/// Legacy (T236) plaintext store, still read once after an upgrade.
const MAGIC_V1: &[u8; 8] = b"SVWTLS01";
/// Keyring-sealed store (T345).
const MAGIC_V2: &[u8; 8] = b"SVWTLS02";
/// AEAD context of this store: a sealed entry of another store never opens.
const ENTRY_CONTEXT: &[u8] = b"svwin-tls-ticket-store-v2";
/// magic + layout_id + entry_count.
const HEADER_LEN: usize = 16;
const MAC_LEN: usize = 32;
const MAX_TICKET_LEN: usize = 16 * 1024;
const MAX_SECRET_LEN: usize = 64;
const MAX_NAME_LEN: usize = 512;
const MAX_ALPN_COUNT: usize = 16;
const MAX_ALPN_LEN: usize = 255;
const MAX_FINGERPRINT_LEN: usize = 256;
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

/// Identity of one persisted entry for upsert/removal: the endpoint
/// binding plus the ticket bytes themselves.
#[derive(PartialEq, Eq)]
struct EntryId {
    peer: SocketAddr,
    label: String,
    sni: String,
    alpn: Vec<Vec<u8>>,
    fingerprint: Option<String>,
    ticket: Vec<u8>,
}

/// One persisted TLS 1.3 ticket: everything needed to rebuild a
/// [`Tls13ClientSessionValue`] after a process restart.
#[derive(Clone)]
struct StoredEntry {
    peer: SocketAddr,
    label: String,
    sni: String,
    alpn: Vec<Vec<u8>>,
    fingerprint: Option<String>,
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
            peer: self.peer,
            label: self.label.clone(),
            sni: self.sni.clone(),
            alpn: self.alpn.clone(),
            fingerprint: self.fingerprint.clone(),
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
        // peer_tag + addr + port
        let mut len = 1 + if self.peer.is_ipv4() { 4 } else { 16 } + 2;
        len += 2 + self.label.len();
        len += 2 + self.sni.len();
        len += 2;
        for a in &self.alpn {
            len += 2 + a.len();
        }
        len += 1;
        if let Some(fp) = &self.fingerprint {
            len += 2 + fp.len();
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
        len += SealedEntry::PREFIX_LEN + crate::ticket_key::TAG_LEN;
        len
    }
}

/// Whether one staged entry belongs to the endpoint `key` + inner `sni`.
fn staged_entry_matches(entry: &StoredEntry, key: &EndpointKey, sni: &str) -> bool {
    entry.peer == key.peer
        && entry.label == key.server_name
        && entry.sni == sni
        && entry.alpn == key.alpn
        && entry.fingerprint == key.fingerprint
}

/// Compares two server names without owning either.
fn same_server_name(a: &ServerName<'_>, b: &ServerName<'_>) -> bool {
    match (a, b) {
        (ServerName::DnsName(a), ServerName::DnsName(b)) => a == b,
        (ServerName::IpAddress(a), ServerName::IpAddress(b)) => a == b,
        _ => false,
    }
}

/// One queued disk operation of the persist worker (T331 T1).
enum PersistJob {
    Put(Box<StoredEntry>),
    /// Drops the on-disk copy of a ticket that was handed out.
    Remove(EntryId),
    Load(Arc<LoadRequest>),
}

/// A disk load a handshake is waiting on. The worker owns the file I/O;
/// the waiter only sleeps on the condvar, holding no store or file lock.
struct LoadRequest {
    done: WakeMutex<bool>,
    ready: WakeCondvar,
}

impl LoadRequest {
    fn new() -> Self {
        Self {
            done: WakeMutex::new(false),
            ready: WakeCondvar::new(),
        }
    }

    fn complete(&self) {
        *self.done.lock().unwrap_or_else(|err| err.into_inner()) = true;
        self.ready.notify_all();
    }

    fn wait(&self) {
        let mut done = self.done.lock().unwrap_or_else(|err| err.into_inner());
        while !*done {
            done = self.ready.wait(done).unwrap_or_else(|err| err.into_inner());
        }
    }
}

/// State shared with the persist worker thread.
struct PersistShared {
    path: PathBuf,
    /// Serializes file read-modify-write cycles of this process.
    lock: Mutex<()>,
    /// Rotating keyring the entries are sealed with (T345).
    keyring: Arc<TicketKeyring>,
    /// Entries loaded from disk by the worker, waiting to be adopted by a
    /// ticket lookup.
    staging: Mutex<Vec<StoredEntry>>,
    /// Number of file rewrites done by the worker (test observability:
    /// a burst of operations must not become a burst of fsyncs).
    write_batches: AtomicU64,
    /// Number of whole-file drains done by the worker (test observability:
    /// every endpoint must not re-read the file).
    loads: AtomicU64,
    /// Bumped on every change to the on-disk store (rewrite or drain), and
    /// on every completed drain set to the value it drained. A lookup whose
    /// endpoint found nothing skips the disk when the two are equal: nothing
    /// can have appeared since, because this process is the only writer.
    write_epoch: AtomicU64,
    drained_epoch: AtomicU64,
}

impl PersistShared {
    fn loaded_epoch(&self) -> u64 {
        self.drained_epoch.load(Ordering::Acquire)
    }

    fn write_epoch(&self) -> u64 {
        self.write_epoch.load(Ordering::Acquire)
    }

    /// Upserts, removes and prunes under the in-process and cross-process
    /// locks. Returns whether the file was rewritten.
    fn update_locked(
        &self,
        mutate: impl FnOnce(&mut Vec<StoredEntry>) -> bool,
    ) -> std::io::Result<bool> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _file_lock = FileLock::acquire(&self.path);
        self.keyring.maybe_rotate();
        let now = now_unix_secs();
        let mut entries = read_entries(&self.path, &self.keyring);
        entries.retain(|e| !e.expired(now));
        if !mutate(&mut entries) {
            return Ok(false);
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
            // A failed unlink would leave the drained entries on disk for a
            // second drain: report it instead of pretending the store is
            // empty (a missing file is fine).
            let result = match std::fs::remove_file(&self.path) {
                Ok(()) => Ok(true),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(true),
                Err(err) => Err(err),
            };
            if result.is_ok() {
                self.write_epoch.fetch_add(1, Ordering::Release);
            }
            return result;
        }
        let Some(bytes) = serialize(&kept, &self.keyring) else {
            return Ok(false);
        };
        write_atomic(&self.path, &bytes)?;
        self.write_epoch.fetch_add(1, Ordering::Release);
        Ok(true)
    }

    /// Reads every entry of the file into staging and removes the file: the
    /// file is a transport across restarts, not a second cache.
    ///
    /// Draining all entries at once (instead of one endpoint's) keeps the
    /// one rewrite per process start: every endpoint then adopts its own
    /// entries from staging without touching the disk again.
    fn load_into_staging(&self) -> std::io::Result<()> {
        self.loads.fetch_add(1, Ordering::Relaxed);
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _file_lock = FileLock::acquire(&self.path);
        self.keyring.maybe_rotate();
        let now = now_unix_secs();
        let mut entries = read_entries(&self.path, &self.keyring);
        entries.retain(|e| !e.expired(now));
        // The drain is complete even when the file held nothing: the epoch
        // pair then lets later lookups skip the disk entirely.
        let drained = self.write_epoch.load(Ordering::Acquire);
        if entries.is_empty() {
            self.drained_epoch.store(drained, Ordering::Release);
            return Ok(());
        }
        // Unlink first: staging the entries while they are still on disk
        // would hand the same tickets out twice after a restart.
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        self.write_epoch.fetch_add(1, Ordering::Release);
        self.drained_epoch
            .store(self.write_epoch.load(Ordering::Acquire), Ordering::Release);
        self.staging
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(entries);
        Ok(())
    }
}

/// File-backed ticket store shared by all endpoint stores of one cache.
///
/// All disk I/O runs on one worker thread: handshakes enqueue writes and
/// (for the first dial after a restart) wait for a load, so a slow flash
/// never blocks the async runtime inside `flock`/`fsync`.
struct PersistStore {
    shared: Arc<PersistShared>,
    queue: mpsc::Sender<PersistJob>,
}

impl PersistStore {
    fn new(path: PathBuf, policy: KeyringPolicy) -> Self {
        let keyring = Arc::new(TicketKeyring::for_ticket_file(&path, policy));
        let shared = Arc::new(PersistShared {
            path,
            lock: Mutex::new(()),
            keyring,
            staging: Mutex::new(Vec::new()),
            write_batches: AtomicU64::new(0),
            loads: AtomicU64::new(0),
            write_epoch: AtomicU64::new(0),
            // Nothing was drained yet: the first lookup must read the disk.
            drained_epoch: AtomicU64::new(u64::MAX),
        });
        let (queue, jobs) = mpsc::channel();
        let worker_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("svwin-tls-ticket-persist".to_owned())
            .spawn(move || run_persist_worker(worker_shared, jobs))
            .expect("spawn TLS ticket persist worker");
        Self { shared, queue }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn path(&self) -> &Path {
        &self.shared.path
    }

    #[cfg(test)]
    fn keyring(&self) -> &Arc<TicketKeyring> {
        &self.shared.keyring
    }

    /// Upserts one entry synchronously (tests and direct store users).
    #[cfg_attr(not(test), allow(dead_code))]
    fn put(&self, mut entry: StoredEntry) -> std::io::Result<()> {
        self.shared
            .update_locked(|entries| {
                let floor = entries.iter().map(|e| e.last_used_ms).max().unwrap_or(0);
                entry.last_used_ms = now_ms().max(floor.saturating_add(1));
                let id = entry.id();
                entries.retain(|e| e.id() != id);
                entries.push(entry);
                true
            })
            .map(|_| ())
    }

    /// Queues one entry for the worker; returns immediately.
    fn enqueue_put(&self, entry: StoredEntry) {
        self.queue.send(PersistJob::Put(Box::new(entry))).ok();
    }

    /// Queues the removal of one handed-out ticket; returns immediately.
    fn enqueue_remove(&self, id: EntryId) {
        self.queue.send(PersistJob::Remove(id)).ok();
    }

    /// Still-valid entries bound to `key` + inner server name `sni`.
    #[cfg_attr(not(test), allow(dead_code))]
    fn matching(&self, key: &EndpointKey, sni: &str) -> Vec<StoredEntry> {
        let _guard = self.shared.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _file_lock = FileLock::acquire(&self.shared.path);
        self.shared.keyring.maybe_rotate();
        let now = now_unix_secs();
        read_entries(&self.shared.path, &self.shared.keyring)
            .into_iter()
            .filter(|e| {
                !e.expired(now)
                    && e.peer == key.peer
                    && e.label == key.server_name
                    && e.sni == sni
                    && e.alpn == key.alpn
                    && e.fingerprint == key.fingerprint
            })
            .collect()
    }

    /// Removes entries by id synchronously (tests).
    #[cfg(test)]
    fn remove_ids(&self, ids: &[EntryId]) -> std::io::Result<()> {
        self.shared
            .update_locked(|entries| {
                let before = entries.len();
                entries.retain(|e| !ids.contains(&e.id()));
                entries.len() != before
            })
            .map(|_| ())
    }

    /// Test observability: file rewrites performed by the worker.
    #[cfg(test)]
    fn write_batches(&self) -> u64 {
        self.shared.write_batches.load(Ordering::Relaxed)
    }
}

fn run_persist_worker(shared: Arc<PersistShared>, jobs: mpsc::Receiver<PersistJob>) {
    while let Ok(first) = jobs.recv() {
        // Coalesce everything already queued into one file rewrite: a burst
        // of handshakes costs one fsync, not one per ticket.
        let mut puts = Vec::new();
        let mut removes = Vec::new();
        let mut loads = Vec::new();
        let mut next = Some(first);
        while let Some(job) = next {
            match job {
                PersistJob::Put(entry) => puts.push(*entry),
                PersistJob::Remove(id) => removes.push(id),
                PersistJob::Load(request) => loads.push(request),
            }
            next = jobs.try_recv().ok();
        }
        if !puts.is_empty() || !removes.is_empty() {
            let result = shared.update_locked(|entries| {
                let mut changed = false;
                for mut entry in puts {
                    let floor = entries.iter().map(|e| e.last_used_ms).max().unwrap_or(0);
                    entry.last_used_ms = now_ms().max(floor.saturating_add(1));
                    let id = entry.id();
                    entries.retain(|e| e.id() != id);
                    entries.push(entry);
                    changed = true;
                }
                // After the puts: a ticket is stored before it is taken, so
                // the removal is the later event and must win.
                let before = entries.len();
                entries.retain(|e| !removes.contains(&e.id()));
                changed || entries.len() != before
            });
            match result {
                Ok(true) => {
                    shared.write_batches.fetch_add(1, Ordering::Relaxed);
                }
                Ok(false) => {}
                Err(err) => log::debug!("tls ticket persist failed: {err}"),
            }
        }
        for request in loads {
            if let Err(err) = shared.load_into_staging() {
                log::debug!("tls ticket load failed: {err}");
            }
            request.complete();
        }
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
    match e.peer.ip() {
        std::net::IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        std::net::IpAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&e.peer.port().to_be_bytes());
    push_bytes(out, e.label.as_bytes());
    push_bytes(out, e.sni.as_bytes());
    out.extend_from_slice(&(e.alpn.len() as u16).to_be_bytes());
    for a in &e.alpn {
        push_bytes(out, a);
    }
    match &e.fingerprint {
        Some(fp) => {
            out.push(1);
            push_bytes(out, fp.as_bytes());
        }
        None => out.push(0),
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

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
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
    if bytes.len() < HEADER_LEN || &bytes[..8] != MAGIC_V1 {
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
    let tag = cur.u8()?;
    let ip: std::net::IpAddr = match tag {
        4 => {
            let b: [u8; 4] = cur.take(4)?.try_into().ok()?;
            std::net::IpAddr::from(b)
        }
        6 => {
            let b: [u8; 16] = cur.take(16)?.try_into().ok()?;
            std::net::IpAddr::from(b)
        }
        _ => return None,
    };
    let peer = SocketAddr::new(ip, cur.u16()?);
    let label = cur.string16(MAX_NAME_LEN)?;
    let sni = cur.string16(MAX_NAME_LEN)?;
    let alpn_count = cur.u16()? as usize;
    if alpn_count > MAX_ALPN_COUNT {
        return None;
    }
    let mut alpn = Vec::with_capacity(alpn_count);
    for _ in 0..alpn_count {
        alpn.push(cur.bytes16(MAX_ALPN_LEN)?);
    }
    let fingerprint = match cur.u8()? {
        0 => None,
        1 => Some(cur.string16(MAX_FINGERPRINT_LEN)?),
        _ => return None,
    };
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
        peer,
        label,
        sni,
        alpn,
        fingerprint,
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
        || "tls-tickets.bin".to_owned(),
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
                || "tls-tickets.bin".to_owned(),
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

/// The `&'static` suite for `code` from the same aws-lc-rs provider
/// `tls::crypto_provider` uses (statically registered suites only).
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

/// Borrows the mirror view of a live session value.
///
/// `None` when the running rustls layout does not match the mirror (total
/// size or alignment), or when the most significant field disagrees with
/// its public getter (a same-size layout change). Callers still cross-check
/// every other field they read.
fn mirror_of(value: &Tls13ClientSessionValue) -> Option<&MirrorTls13> {
    // Total size must match (the `transmute` in reconstruction checks
    // this again at compile time). The inner `ClientSessionCommon`
    // size cannot be queried from outside rustls (the type is not
    // nameable); its fields are validated by the cross-checks and
    // sanity bounds in `extract_ticket` instead.
    if std::mem::size_of::<MirrorTls13>() != std::mem::size_of_val(value)
        // A reference cast is only sound when the mirror does not demand
        // more alignment than the real value has.
        || std::mem::align_of::<MirrorTls13>() > std::mem::align_of::<Tls13ClientSessionValue>()
    {
        return None;
    }
    // SAFETY: total size is equal and the mirror's alignment does not
    // exceed the real type's (both checked above); the mirror has the same
    // field shapes as rustls 0.23.48's `Tls13ClientSessionValue`. The
    // reads only *borrow* the value (nothing is dropped through the
    // mirror), and every field is cross-checked against a public getter
    // or a sanity bound before its bytes are trusted.
    let mirror: &MirrorTls13 =
        unsafe { &*(value as *const Tls13ClientSessionValue as *const MirrorTls13) };
    std::ptr::eq(mirror.suite, value.suite()).then_some(mirror)
}

/// Ticket bytes of a live session value, through the same guarded mirror
/// as [`extract_ticket`]. Used to name the on-disk copy of a handed-out
/// ticket for removal.
fn ticket_bytes(value: &Tls13ClientSessionValue) -> Option<Vec<u8>> {
    let mirror = mirror_of(value)?;
    let ticket = &mirror.common.ticket.0;
    if ticket.is_empty() || ticket.len() > MAX_TICKET_LEN {
        return None;
    }
    Some(ticket.clone())
}

/// Extracts the persistable form of a live ticket, or `None` when the
/// running rustls layout does not match the mirror (see module notes).
fn extract_ticket(
    key: &EndpointKey,
    sni: &ServerName<'static>,
    value: &Tls13ClientSessionValue,
    ttl: Duration,
) -> Option<StoredEntry> {
    let mirror = mirror_of(value)?;
    if mirror.max_early_data_size != value.max_early_data_size()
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
        peer: key.peer,
        label: key.server_name.clone(),
        sni: server_name_string(sni),
        alpn: key.alpn.clone(),
        fingerprint: key.fingerprint.clone(),
        suite_code: suite_code(value.suite().common.suite)?,
        age_add: mirror.age_add,
        max_early: mirror.max_early_data_size,
        quic_params: mirror.quic_params.0.clone(),
        epoch: common.epoch,
        lifetime_secs: common.lifetime_secs,
        ticket: common.ticket.0.clone(),
        secret: common.secret.0.clone(),
        cert_chain,
        expires_unix: now_unix_secs().saturating_add(ttl.as_secs()),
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
    // at compile time) and the mirror has the same field shapes as
    // rustls 0.23.48's `Tls13ClientSessionValue`. `ManuallyDrop` keeps a
    // value that fails the read-back from being dropped: if the layout
    // ever mismatched, its fields could be invalid and dropping them
    // would free garbage. The mismatch is then a leak of one cache entry,
    // not UB at the drop.
    let value = std::mem::ManuallyDrop::new(unsafe {
        std::mem::transmute::<MirrorTls13, Tls13ClientSessionValue>(mirror)
    });
    if !std::ptr::eq(value.suite(), suite)
        || value.max_early_data_size() != entry.max_early
        || value.quic_params() != entry.quic_params
    {
        return None;
    }
    Some(std::mem::ManuallyDrop::into_inner(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(port: u16, name: &str) -> EndpointKey {
        EndpointKey::new(
            SocketAddr::from(([127, 0, 0, 1], port)),
            name,
            &[b"h2".to_vec()],
            None,
        )
    }

    #[test]
    fn same_endpoint_shares_one_store() {
        let cache = SessionCache::new(DEFAULT_TTL, MAX_TICKETS_PER_ENDPOINT, MAX_ENDPOINTS);
        let first = cache.store(key(443, "example.com"));
        let second = cache.store(key(443, "example.com"));
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn different_server_or_sni_or_alpn_gets_another_store() {
        let cache = SessionCache::new(DEFAULT_TTL, MAX_TICKETS_PER_ENDPOINT, MAX_ENDPOINTS);
        let base = cache.store(key(443, "example.com"));
        assert!(!Arc::ptr_eq(&base, &cache.store(key(8443, "example.com"))));
        assert!(!Arc::ptr_eq(&base, &cache.store(key(443, "other.example"))));
        let other_alpn = EndpointKey::new(
            SocketAddr::from(([127, 0, 0, 1], 443)),
            "example.com",
            &[b"http/1.1".to_vec()],
            None,
        );
        assert!(!Arc::ptr_eq(&base, &cache.store(other_alpn)));
        assert_eq!(cache.len(), 4);
    }

    #[test]
    fn registry_evicts_least_recently_used_endpoint() {
        let cache = SessionCache::new(DEFAULT_TTL, MAX_TICKETS_PER_ENDPOINT, 2);
        let first = cache.store(key(1, "a.example"));
        let second = cache.store(key(2, "b.example"));
        // Touch the first endpoint so the second becomes the eviction victim.
        let _ = cache.store(key(1, "a.example"));
        let third = cache.store(key(3, "c.example"));
        assert_eq!(cache.len(), 2);
        assert!(Arc::ptr_eq(&cache.store(key(3, "c.example")), &third));
        assert!(Arc::ptr_eq(&cache.store(key(1, "a.example")), &first));
        // The least recently used endpoint was evicted and is rebuilt.
        assert!(!Arc::ptr_eq(&cache.store(key(2, "b.example")), &second));
    }

    #[test]
    fn empty_store_misses() {
        let store = EndpointStore::new(DEFAULT_TTL, MAX_TICKETS_PER_ENDPOINT);
        let name = ServerName::try_from("example.com").unwrap();
        assert!(store.take_tls13_ticket(&name).is_none());
        assert_eq!(
            store.stats(),
            SessionStats {
                misses: 1,
                ..SessionStats::default()
            }
        );
    }

    #[test]
    fn kx_hint_is_kept_per_server_name() {
        let store = EndpointStore::new(DEFAULT_TTL, MAX_TICKETS_PER_ENDPOINT);
        let a = ServerName::try_from("a.example").unwrap();
        let b = ServerName::try_from("b.example").unwrap();
        store.set_kx_hint(a.clone(), NamedGroup::X25519);
        assert_eq!(store.kx_hint(&a), Some(NamedGroup::X25519));
        assert_eq!(store.kx_hint(&b), None);
    }

    // --- Disk persistence (T236) ---------------------------------------

    fn temp_persist() -> (Arc<PersistStore>, PathBuf, PathBuf) {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "svwin-tls-tickets-test-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tls-tickets.bin");
        (
            Arc::new(PersistStore::new(path.clone(), KeyringPolicy::default())),
            dir,
            path,
        )
    }

    fn sample_entry(seed: u8, expires_unix: u64) -> StoredEntry {
        StoredEntry {
            peer: SocketAddr::from(([127, 0, 0, 1], 443)),
            label: "example.com".to_owned(),
            sni: "example.com".to_owned(),
            alpn: vec![b"h2".to_vec()],
            fingerprint: None,
            suite_code: 0x1301,
            age_add: 0x1122_3344,
            max_early: 0,
            quic_params: Vec::new(),
            epoch: now_unix_secs(),
            lifetime_secs: 3600,
            ticket: vec![seed; 64],
            secret: vec![seed.wrapping_add(1); 32],
            cert_chain: vec![vec![0x30; 100]],
            expires_unix,
            last_used_ms: 0,
        }
    }

    fn sample_key() -> EndpointKey {
        EndpointKey::new(
            SocketAddr::from(([127, 0, 0, 1], 443)),
            "example.com",
            &[b"h2".to_vec()],
            None,
        )
    }

    #[test]
    fn persist_round_trip_and_endpoint_binding() {
        let (store, dir, _path) = temp_persist();
        let entry = sample_entry(7, now_unix_secs() + 600);
        store.put(entry.clone()).unwrap();

        // A fresh PersistStore over the same path (simulated restart)
        // sees the entry; other bindings do not.
        let reopened = PersistStore::new(store.path().to_path_buf(), KeyringPolicy::default());
        let got = reopened.matching(&sample_key(), "example.com");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].ticket, entry.ticket);
        assert_eq!(got[0].secret, entry.secret);
        assert_eq!(got[0].cert_chain, entry.cert_chain);
        assert_eq!(got[0].age_add, entry.age_add);
        assert!(reopened.matching(&sample_key(), "other.example").is_empty());
        let other_label = EndpointKey::new(
            SocketAddr::from(([127, 0, 0, 1], 443)),
            "other.example",
            &[b"h2".to_vec()],
            None,
        );
        assert!(reopened.matching(&other_label, "example.com").is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn expired_persisted_entries_are_not_matched_and_pruned_on_put() {
        let (store, dir, path) = temp_persist();
        let now = now_unix_secs();
        store.put(sample_entry(1, now - 10)).unwrap();
        assert!(
            store.matching(&sample_key(), "example.com").is_empty(),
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
                store.matching(&sample_key(), "example.com").is_empty(),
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

        // A sealed entry transplanted into a file of another context does
        // not open: the store name is bound into the AEAD.
        assert_eq!(
            store.keyring().open(b"other-store", &{
                let mut rest = &good[HEADER_LEN..];
                SealedEntry::read_from(&mut rest, MAX_STORE_BYTES).expect("sealed entry")
            }),
            OpenOutcome::Corrupt
        );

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

    /// Deterministic mutation fuzz of the on-disk parser: truncated,
    /// bit-flipped, extended and spliced files must never panic or hand out
    /// entries that violate the entry invariants (a corrupt file degrades to
    /// a full handshake).
    #[test]
    fn hostile_ticket_store_bytes_never_panic_or_break_entry_invariants() {
        let (store, dir, path) = temp_persist();
        store.put(sample_entry(1, now_unix_secs() + 600)).unwrap();
        let good = std::fs::read(&path).unwrap();
        let mut rng = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for round in 0..500usize {
            let mut bytes = good.clone();
            match round % 6 {
                0 => {
                    let cut = (next() as usize) % (bytes.len() + 1);
                    bytes.truncate(cut);
                }
                1 => {
                    let at = (next() as usize) % bytes.len();
                    bytes[at] ^= (next() as u8) | 1;
                }
                2 => {
                    let at = (next() as usize) % bytes.len();
                    bytes[at] = 0xff;
                }
                3 => {
                    let extra = (next() as usize) % 256;
                    bytes.extend(std::iter::repeat_n(0xff, extra));
                }
                4 => {
                    let at = (next() as usize) % bytes.len();
                    let len = (next() as usize) % 1024;
                    bytes.splice(at..at, std::iter::repeat_n(0x55, len));
                }
                _ => {
                    // Keep the header, replace the entry area with noise.
                    let header = HEADER_LEN.min(bytes.len());
                    for byte in &mut bytes[header..] {
                        *byte = next() as u8;
                    }
                }
            }
            if let Some(entries) = parse(&bytes, store.keyring()) {
                for entry in &entries {
                    assert!(!entry.ticket.is_empty() && entry.ticket.len() <= MAX_TICKET_LEN);
                    assert!(!entry.secret.is_empty() && entry.secret.len() <= MAX_SECRET_LEN);
                    assert!(entry.cert_chain.len() <= MAX_CERTS);
                    assert!(entry.cert_chain.iter().all(|der| !der.is_empty()));
                }
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A store sealed by another install's keyring (a copied file, a restored
    /// backup) never opens here: entries under unknown generations are stale
    /// and an AEAD failure under the same generation number is corruption.
    /// Both degrade to a full handshake, never to a wrong ticket.
    #[test]
    fn a_store_sealed_under_a_foreign_keyring_is_not_adopted() {
        let (store, dir, path) = temp_persist();
        store.put(sample_entry(17, now_unix_secs() + 600)).unwrap();
        let foreign_dir = dir.join("foreign");
        std::fs::create_dir_all(&foreign_dir).unwrap();
        let foreign_path = foreign_dir.join("tls-tickets.bin");
        // Only the sealed store is copied; the keyring stays behind.
        std::fs::copy(&path, &foreign_path).unwrap();
        let foreign = PersistStore::new(foreign_path, KeyringPolicy::default());
        assert!(
            foreign.matching(&sample_key(), "example.com").is_empty(),
            "a foreign key must not open the ticket"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_plaintext_store_is_read_once_and_resealed() {
        let (store, dir, path) = temp_persist();
        let entry = sample_entry(13, now_unix_secs() + 600);
        let mut legacy = Vec::new();
        legacy.extend_from_slice(MAGIC_V1);
        legacy.extend_from_slice(&layout_id().to_be_bytes());
        legacy.extend_from_slice(&1u32.to_be_bytes());
        encode_entry(&mut legacy, &entry);
        std::fs::write(&path, &legacy).unwrap();
        assert_eq!(
            store.matching(&sample_key(), "example.com").len(),
            1,
            "a T236 file still resumes after the upgrade"
        );
        store.put(sample_entry(14, now_unix_secs() + 600)).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(&bytes[..8], MAGIC_V2, "next write seals the store");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rotated_ticket_key_keeps_old_tickets_in_window_then_drops_them() {
        let policy = KeyringPolicy {
            rotate_after: Duration::from_secs(100),
            retain_for: Duration::from_secs(200),
        };
        let dir = std::env::temp_dir().join(format!(
            "svwin-tls-tickets-rotate-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tls-tickets.bin");
        let store = PersistStore::new(path.clone(), policy);
        store.put(sample_entry(21, now_unix_secs() + 600)).unwrap();
        let now = now_unix_secs();
        store.keyring().maybe_rotate_at(now + 101);
        assert_eq!(store.keyring().generations().len(), 2, "old key kept");
        assert_eq!(
            store.matching(&sample_key(), "example.com").len(),
            1,
            "old ticket accepted in the window"
        );
        store.keyring().maybe_rotate_at(now + 400);
        assert!(
            store.matching(&sample_key(), "example.com").is_empty(),
            "old ticket rejected after the window"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rotation_races_with_ticket_writes_without_corruption() {
        let policy = KeyringPolicy {
            rotate_after: Duration::from_secs(1),
            retain_for: Duration::from_secs(3600),
        };
        let dir = std::env::temp_dir().join(format!(
            "svwin-tls-tickets-race-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tls-tickets.bin");
        let store = Arc::new(PersistStore::new(path.clone(), policy));
        let now = now_unix_secs();
        let writers: Vec<_> = (0..4u8)
            .map(|seed| {
                let store = Arc::clone(&store);
                std::thread::spawn(move || {
                    for i in 0..10u8 {
                        let mut entry = sample_entry(seed, now + 600);
                        entry.ticket = vec![seed, i, 0, 0];
                        entry.ticket.resize(32, seed);
                        store.put(entry).unwrap();
                    }
                })
            })
            .collect();
        for step in 0..10u64 {
            store.keyring().maybe_rotate_at(now + 1 + step);
        }
        for writer in writers {
            writer.join().expect("writer panicked");
        }
        assert_eq!(
            read_entries(&path, store.keyring()).len(),
            40,
            "a rotation race lost or corrupted entries"
        );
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
        let got = store.matching(&sample_key(), "example.com");
        assert_eq!(got.len(), 1);
        store.remove_ids(&[got[0].id()]).unwrap();
        assert!(store.matching(&sample_key(), "example.com").is_empty());
        assert!(!path.exists(), "empty store removes the file");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A failed unlink must be an error, not a silently empty store: the
    /// entries are still on disk and a later drain would hand them out
    /// again.
    #[cfg(unix)]
    #[test]
    fn failed_store_unlink_is_reported() {
        use std::os::unix::fs::PermissionsExt as _;

        let (store, dir, _path) = temp_persist();
        let entry = sample_entry(21, now_unix_secs() + 600);
        store.put(entry.clone()).unwrap();
        let ids = [entry.id()];

        let original = std::fs::metadata(&dir).unwrap().permissions();
        let mut readonly = original.clone();
        readonly.set_mode(0o555);
        std::fs::set_permissions(&dir, readonly).unwrap();
        assert!(
            store.remove_ids(&ids).is_err(),
            "the unlink failed but the store reported success"
        );
        std::fs::set_permissions(&dir, original).unwrap();

        assert_eq!(
            store.matching(&sample_key(), "example.com").len(),
            1,
            "the entry is still on disk and must be drained, not assumed gone"
        );
        store.remove_ids(&ids).unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A load whose unlink fails must not stage a copy: the entry stays on
    /// disk and the next load would stage it again (one ticket twice).
    #[cfg(unix)]
    #[test]
    fn failed_staging_unlink_stages_nothing() {
        use std::os::unix::fs::PermissionsExt as _;

        let (store, dir, _path) = temp_persist();
        store.put(sample_entry(22, now_unix_secs() + 600)).unwrap();

        let original = std::fs::metadata(&dir).unwrap().permissions();
        let mut readonly = original.clone();
        readonly.set_mode(0o555);
        std::fs::set_permissions(&dir, readonly).unwrap();
        assert!(store.shared.load_into_staging().is_err());
        assert!(
            store.shared.staging.lock().unwrap().is_empty(),
            "a copy that is still on disk was staged"
        );
        std::fs::set_permissions(&dir, original).unwrap();

        store.shared.load_into_staging().unwrap();
        assert_eq!(store.shared.staging.lock().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    // --- Concurrent disk load (T304, #48) -------------------------------

    /// `reconstruct_ticket` only stores the verifier/creds weak references,
    /// so the test never calls into them.
    #[derive(Debug)]
    struct AcceptAny;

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
    struct NoCreds;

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

    /// An endpoint store over `path` with `entries` on disk and the
    /// verifier/creds a real config would have registered.
    fn persisted_store(
        path: &Path,
        entries: &[StoredEntry],
        verifier: &Arc<dyn ServerCertVerifier>,
        creds: &Arc<dyn ResolvesClientCert>,
    ) -> Arc<EndpointStore> {
        let persist = Arc::new(PersistStore::new(path.to_owned(), KeyringPolicy::default()));
        for entry in entries {
            persist.put(entry.clone()).unwrap();
        }
        let mut store = EndpointStore::new(DEFAULT_TTL, MAX_TICKETS_PER_ENDPOINT);
        store.endpoint_key = Some(sample_key());
        store.persist = Some(persist);
        *store.verifier.get_mut().unwrap() = Some(Arc::downgrade(verifier));
        *store.creds.get_mut().unwrap() = Some(Arc::downgrade(creds));
        Arc::new(store)
    }

    fn memory_tickets(store: &EndpointStore, name: &ServerName<'static>) -> usize {
        store
            .state
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .servers
            .get(name)
            .map_or(0, |data| data.tls13.len())
    }

    /// Two handshakes racing for the same persisted tickets: each gets a
    /// distinct one and nothing is loaded twice. Before the drain lock both
    /// threads could match the same file entries and push them twice.
    #[test]
    fn concurrent_disk_loads_hand_out_each_ticket_once() {
        let name = ServerName::try_from("example.com").unwrap();
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(AcceptAny);
        let creds: Arc<dyn ResolvesClientCert> = Arc::new(NoCreds);
        let expires = now_unix_secs() + 600;
        for round in 0..50u8 {
            // A fresh path per round: the persist worker of a finished round
            // may still apply its queued removals, and every round stores the
            // same synthetic ticket bytes, so on a shared file those removals
            // would delete the next round's entries before the race starts
            // (seen: 6 entries instead of 8, assertion said "loaded twice").
            let (_unused, dir, path) = temp_persist();
            let entries: Vec<_> = (0..8u8)
                .map(|seed| {
                    let mut entry = sample_entry(seed.wrapping_add(round), expires);
                    entry.ticket = vec![seed; 32];
                    entry
                })
                .collect();
            let store = persisted_store(&path, &entries, &verifier, &creds);
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    let store = Arc::clone(&store);
                    let name = name.clone();
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        store.take_tls13_ticket(&name)
                    })
                })
                .collect();
            let taken: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            assert!(
                taken.iter().all(Option::is_some),
                "round {round}: every thread must get a ticket"
            );
            assert_eq!(
                memory_tickets(&store, &name),
                6,
                "round {round}: the same persisted ticket was loaded twice"
            );
            let _ = std::fs::remove_file(&path);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// One disk drain serves every endpoint: the first lookup removes the
    /// whole file from disk, a second endpoint adopts its ticket from the
    /// shared staging without another worker round trip, and a third
    /// endpoint with nothing on disk does not read it again either.
    #[test]
    fn one_disk_drain_serves_every_endpoint() {
        let (persist, dir, _path) = temp_persist();
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(AcceptAny);
        let creds: Arc<dyn ResolvesClientCert> = Arc::new(NoCreds);
        let expires = now_unix_secs() + 600;

        let key_a = EndpointKey::new(
            SocketAddr::from(([127, 0, 0, 1], 443)),
            "a.example",
            &[b"h2".to_vec()],
            None,
        );
        let key_b = EndpointKey::new(
            SocketAddr::from(([127, 0, 0, 1], 8443)),
            "b.example",
            &[b"h2".to_vec()],
            None,
        );
        let key_c = EndpointKey::new(
            SocketAddr::from(([127, 0, 0, 1], 9443)),
            "c.example",
            &[b"h2".to_vec()],
            None,
        );
        for (seed, key, sni) in [(41u8, &key_a, "a.example"), (42, &key_b, "b.example")] {
            let mut entry = sample_entry(seed, expires);
            entry.peer = key.peer;
            entry.label = key.server_name.clone();
            entry.sni = sni.to_owned();
            entry.alpn = key.alpn.clone();
            persist.put(entry).unwrap();
        }

        let endpoint = |key: &EndpointKey| {
            let mut store = EndpointStore::new(DEFAULT_TTL, MAX_TICKETS_PER_ENDPOINT);
            store.endpoint_key = Some(key.clone());
            store.persist = Some(Arc::clone(&persist));
            *store.verifier.get_mut().unwrap() = Some(Arc::downgrade(&verifier));
            *store.creds.get_mut().unwrap() = Some(Arc::downgrade(&creds));
            store
        };
        let store_a = endpoint(&key_a);
        let store_b = endpoint(&key_b);
        let store_c = endpoint(&key_c);
        let name_a = ServerName::try_from("a.example").unwrap();
        let name_b = ServerName::try_from("b.example").unwrap();
        let name_c = ServerName::try_from("c.example").unwrap();

        assert!(store_a.take_tls13_ticket(&name_a).is_some());
        assert_eq!(persist.shared.loads.load(Ordering::Relaxed), 1);
        assert!(
            store_b.take_tls13_ticket(&name_b).is_some(),
            "staging must serve the second endpoint"
        );
        assert_eq!(
            persist.shared.loads.load(Ordering::Relaxed),
            1,
            "the second endpoint re-read the file"
        );
        assert!(
            store_c.take_tls13_ticket(&name_c).is_none(),
            "nothing persisted for C"
        );
        assert_eq!(
            persist.shared.loads.load(Ordering::Relaxed),
            1,
            "an empty miss re-read the drained file"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A ticket handed out once must not come back from disk: the persisted
    /// copy is removed when the ticket is taken, so a later drain cannot
    /// replay it (single use, T304/T331/T405).
    ///
    /// The reuse is only possible when the ticket was taken *before* its
    /// queued put was written: the file then still holds it and the next
    /// memory miss drains it again.
    #[test]
    fn a_taken_ticket_is_not_readopted_from_disk() {
        let (persist, dir, _path) = temp_persist();
        let name = ServerName::try_from("example.com").unwrap();
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(AcceptAny);
        let creds: Arc<dyn ResolvesClientCert> = Arc::new(NoCreds);
        let mut store = EndpointStore::new(DEFAULT_TTL, MAX_TICKETS_PER_ENDPOINT);
        store.endpoint_key = Some(sample_key());
        store.persist = Some(Arc::clone(&persist));
        *store.verifier.get_mut().unwrap() = Some(Arc::downgrade(&verifier));
        *store.creds.get_mut().unwrap() = Some(Arc::downgrade(&creds));
        let value = reconstruct_ticket(
            &sample_entry(31, now_unix_secs() + 600),
            &store.registered_verifier().unwrap(),
            &store.registered_creds().unwrap(),
        )
        .expect("reconstruct a live ticket");

        store.insert_tls13_ticket(name.clone(), value);
        assert!(store.take_tls13_ticket(&name).is_some(), "fresh ticket");
        // The put of the taken ticket reaches the file; a later lookup
        // would drain it again if the removal had not been queued after it.
        let deadline = Instant::now() + Duration::from_secs(10);
        while persist.write_batches() == 0 {
            assert!(Instant::now() < deadline, "worker never wrote the ticket");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            store.take_tls13_ticket(&name).is_none(),
            "the handed-out ticket was served twice"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Taking a ticket drops its on-disk copy: the file is a transport
    /// across restarts, not a second cache.
    #[test]
    fn taking_a_ticket_removes_its_persisted_copy() {
        let (persist, dir, path) = temp_persist();
        let name = ServerName::try_from("example.com").unwrap();
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(AcceptAny);
        let creds: Arc<dyn ResolvesClientCert> = Arc::new(NoCreds);
        let mut store = EndpointStore::new(DEFAULT_TTL, MAX_TICKETS_PER_ENDPOINT);
        store.endpoint_key = Some(sample_key());
        store.persist = Some(Arc::clone(&persist));
        *store.verifier.get_mut().unwrap() = Some(Arc::downgrade(&verifier));
        *store.creds.get_mut().unwrap() = Some(Arc::downgrade(&creds));
        let value = reconstruct_ticket(
            &sample_entry(33, now_unix_secs() + 600),
            &store.registered_verifier().unwrap(),
            &store.registered_creds().unwrap(),
        )
        .expect("reconstruct a live ticket");

        store.insert_tls13_ticket(name.clone(), value);
        assert!(store.take_tls13_ticket(&name).is_some());
        let deadline = Instant::now() + Duration::from_secs(10);
        while persist.write_batches() == 0 {
            assert!(Instant::now() < deadline, "worker never wrote the ticket");
            std::thread::sleep(Duration::from_millis(5));
        }
        while !read_entries(&path, persist.keyring()).is_empty() {
            assert!(
                Instant::now() < deadline,
                "the handed-out ticket stayed on disk"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Many endpoints, one ticket file: the old shape paid one full
    /// read+decrypt+rewrite+fsync per endpoint's first dial, the drain pays it
    /// once. The old shape is reproduced exactly (the same read-modify-write
    /// under the same locks) in the same process, so the two numbers are
    /// comparable.
    ///
    /// Run in release:
    /// `cargo test --release -p svwin-transport --lib ticket_load_across_endpoints_benchmark -- --ignored --nocapture`
    #[test]
    #[ignore = "benchmark: persisted ticket load for many endpoints"]
    fn ticket_load_across_endpoints_benchmark() {
        const ENDPOINTS: usize = 16;
        const PER_ENDPOINT: usize = 8;
        let (persist, dir, path) = temp_persist();
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(AcceptAny);
        let creds: Arc<dyn ResolvesClientCert> = Arc::new(NoCreds);
        let expires = now_unix_secs() + 600;
        let mut keys = Vec::new();
        for index in 0..ENDPOINTS {
            let key = EndpointKey::new(
                SocketAddr::from(([127, 0, 0, 1], 4000 + index as u16)),
                format!("server{index}.example"),
                &[b"h2".to_vec()],
                None,
            );
            for seed in 0..PER_ENDPOINT {
                let mut entry = sample_entry((index * PER_ENDPOINT + seed) as u8, expires);
                entry.peer = key.peer;
                entry.label = key.server_name.clone();
                entry.sni = key.server_name.clone();
                entry.alpn = key.alpn.clone();
                persist.put(entry).unwrap();
            }
            keys.push(key);
        }
        let file_bytes = std::fs::read(&path).unwrap();

        // The old shape: every endpoint's first dial reads the file, decrypts
        // every entry, rewrites the rest and fsyncs.
        let started = Instant::now();
        for key in &keys {
            std::fs::write(&path, &file_bytes).unwrap();
            let sni = key.server_name.clone();
            persist
                .shared
                .update_locked(|entries| {
                    let before = entries.len();
                    entries.retain(|entry| !staged_entry_matches(entry, key, &sni));
                    entries.len() != before
                })
                .unwrap();
        }
        let old = started.elapsed();

        // The new shape: one drain, every endpoint then adopts from staging.
        std::fs::write(&path, &file_bytes).unwrap();
        let started = Instant::now();
        for key in &keys {
            let mut store = EndpointStore::new(DEFAULT_TTL, MAX_TICKETS_PER_ENDPOINT);
            store.endpoint_key = Some(key.clone());
            store.persist = Some(Arc::clone(&persist));
            *store.verifier.get_mut().unwrap() = Some(Arc::downgrade(&verifier));
            *store.creds.get_mut().unwrap() = Some(Arc::downgrade(&creds));
            let name = ServerName::try_from(key.server_name.clone()).unwrap();
            assert!(store.take_tls13_ticket(&name).is_some(), "endpoint served");
        }
        let new = started.elapsed();
        println!(
            "ticket load, {ENDPOINTS} endpoints x {PER_ENDPOINT} tickets, {} bytes: old={old:?} new={new:?}",
            file_bytes.len()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// T331 T1: inserting a ticket must not touch the disk inline. With the
    /// store file locked by another owner, the old synchronous `put` blocked
    /// the handshake thread inside `flock`; now the write is queued.
    #[test]
    fn ticket_insert_does_not_block_on_a_locked_persist_file() {
        let (persist, dir, path) = temp_persist();
        let name = ServerName::try_from("example.com").unwrap();
        let verifier: Arc<dyn ServerCertVerifier> = Arc::new(AcceptAny);
        let creds: Arc<dyn ResolvesClientCert> = Arc::new(NoCreds);
        let mut endpoint = EndpointStore::new(DEFAULT_TTL, MAX_TICKETS_PER_ENDPOINT);
        endpoint.endpoint_key = Some(sample_key());
        endpoint.persist = Some(Arc::clone(&persist));
        *endpoint.verifier.get_mut().unwrap() = Some(Arc::downgrade(&verifier));
        *endpoint.creds.get_mut().unwrap() = Some(Arc::downgrade(&creds));
        let endpoint = Arc::new(endpoint);
        let entry = sample_entry(11, now_unix_secs() + 600);
        let value = reconstruct_ticket(
            &entry,
            &endpoint.registered_verifier().expect("verifier"),
            &endpoint.registered_creds().expect("creds"),
        )
        .expect("reconstruct a live ticket");

        let file_lock = FileLock::acquire(&path).expect("lock the store file");
        let (done, wait) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            endpoint.insert_tls13_ticket(name, value);
            done.send(()).expect("signal");
        });
        wait.recv_timeout(Duration::from_secs(2))
            .expect("insert blocked on the ticket file lock");
        drop(file_lock);
        handle.join().unwrap();
        // Let the worker finish its write before the directory goes away.
        let deadline = Instant::now() + Duration::from_secs(10);
        while persist.write_batches() == 0 {
            assert!(Instant::now() < deadline, "worker never wrote the ticket");
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// T331 T1: a burst of queued writes is one read-modify-write, one fsync.
    #[test]
    fn queued_ticket_writes_are_coalesced_into_one_batch() {
        let (persist, dir, path) = temp_persist();
        let expires = now_unix_secs() + 600;
        let file_lock = FileLock::acquire(&path).expect("lock the store file");
        for seed in 0..8u8 {
            persist.enqueue_put(sample_entry(seed, expires));
        }
        drop(file_lock);
        let deadline = Instant::now() + Duration::from_secs(10);
        while persist.write_batches() == 0 || read_entries(&path, persist.keyring()).len() < 8 {
            assert!(
                Instant::now() < deadline,
                "worker did not persist the burst"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        // The worker may drain the queue in two passes when jobs arrive
        // while it is already blocked on the store lock (same bound as the
        // VLESS worker test); 8 writes must never become 8 fsyncs.
        assert!(
            persist.write_batches() <= 2,
            "8 queued writes must coalesce, got {} fsync batches",
            persist.write_batches()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    // --- Mirror layout canary (T386) -------------------------------------

    /// Captures the real ticket rustls stores after a handshake.
    struct CaptureTicket(Arc<Mutex<Option<Tls13ClientSessionValue>>>);

    impl fmt::Debug for CaptureTicket {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("CaptureTicket")
        }
    }

    impl ClientSessionStore for CaptureTicket {
        fn set_kx_hint(&self, _server_name: ServerName<'static>, _group: NamedGroup) {}

        fn kx_hint(&self, _server_name: &ServerName<'_>) -> Option<NamedGroup> {
            None
        }

        fn set_tls12_session(
            &self,
            _server_name: ServerName<'static>,
            _value: Tls12ClientSessionValue,
        ) {
        }

        fn tls12_session(&self, _server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
            None
        }

        fn remove_tls12_session(&self, _server_name: &ServerName<'static>) {}

        fn insert_tls13_ticket(
            &self,
            _server_name: ServerName<'static>,
            value: Tls13ClientSessionValue,
        ) {
            *self.0.lock().unwrap_or_else(|err| err.into_inner()) = Some(value);
        }

        fn take_tls13_ticket(
            &self,
            _server_name: &ServerName<'static>,
        ) -> Option<Tls13ClientSessionValue> {
            self.0.lock().unwrap_or_else(|err| err.into_inner()).take()
        }
    }

    /// The pinned `layout_id` of rustls 0.23.48 (x86_64/arm64: 64-bit
    /// pointers). A rustls update that changes the total size or alignment,
    /// or any edit of the mirror, changes the id and fails here: re-read
    /// `rustls/src/msgs/persist.rs` against the mirror before updating it.
    const PINNED_LAYOUT_ID: u32 = 419_124_425;

    /// Proves at test time that the mirror still matches rustls' private
    /// layout: a real TLS 1.3 handshake yields a real ticket, and every
    /// mirror field with a public getter or a sanity bound must agree. This
    /// catches same-size field changes the `layout_id` fingerprint cannot
    /// see (the fingerprint only knows the real type's size/alignment).
    #[test]
    fn mirror_matches_a_real_rustls_ticket() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        use rustls::client::Resumption;
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{
            ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
            StreamOwned,
        };

        // The pinned id depends on pointer width: only the 64-bit layout
        // (x86_64/arm64, what ships) has a recorded constant.
        if cfg!(target_pointer_width = "64") {
            assert_eq!(
                layout_id(),
                PINNED_LAYOUT_ID,
                "the mirror layout changed: re-audit it against rustls"
            );
        }
        assert!(
            std::mem::align_of::<MirrorTls13>() <= std::mem::align_of::<Tls13ClientSessionValue>(),
            "the mirror must not demand more alignment than the real type"
        );

        let name = "mirror.example";
        let certified = rcgen::generate_simple_self_signed(vec![name.to_owned()])
            .expect("generate certificate");
        let cert = certified.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

        let server_config = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("server versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .expect("server certificate");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().expect("accept");
            let connection = ServerConnection::new(Arc::new(server_config)).expect("server");
            let mut stream = StreamOwned::new(connection, socket);
            stream.write_all(b"x").expect("server application data");
            stream.flush().expect("flush");
            let mut byte = [0u8; 1];
            stream
                .read_exact(&mut byte)
                .expect("client application data");
        });

        let captured = Arc::new(Mutex::new(None));
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("client versions")
            .with_root_certificates({
                let mut roots = RootCertStore::empty();
                roots.add(cert.clone()).expect("root certificate");
                roots
            })
            .with_no_client_auth();
        config.resumption = Resumption::store(Arc::new(CaptureTicket(Arc::clone(&captured))));
        let server_name = ServerName::try_from(name).expect("server name").to_owned();
        let connection = ClientConnection::new(Arc::new(config), server_name).expect("client");
        let socket = TcpStream::connect(address).expect("connect");
        let mut stream = StreamOwned::new(connection, socket);
        stream.write_all(b"y").expect("client application data");
        stream.flush().expect("flush");
        let mut byte = [0u8; 1];
        stream
            .read_exact(&mut byte)
            .expect("server application data");
        // The server closes after reading the client byte: draining to EOF
        // processes any record queued after the application data (an
        // unclean EOF is reported as an error by rustls; records already
        // received are processed either way).
        let mut rest = [0u8; 1];
        let _ = stream.read(&mut rest);
        server.join().expect("server thread");

        let value = captured
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .take()
            .expect("rustls stored a TLS 1.3 ticket");
        assert_eq!(
            std::mem::size_of::<MirrorTls13>(),
            std::mem::size_of_val(&value)
        );
        // SAFETY: same total size and mirror alignment <= real alignment
        // (asserted above); the reads only borrow and are checked against
        // public getters and sanity bounds.
        let mirror: &MirrorTls13 =
            unsafe { &*(&value as *const Tls13ClientSessionValue as *const MirrorTls13) };
        assert!(
            std::ptr::eq(mirror.suite, value.suite()),
            "suite field offset"
        );
        assert_eq!(
            mirror.max_early_data_size,
            value.max_early_data_size(),
            "max_early_data_size field offset"
        );
        assert_eq!(
            mirror.quic_params.0,
            value.quic_params(),
            "quic_params field offset"
        );
        let now = now_unix_secs();
        assert!(
            mirror.common.epoch <= now + 5 && mirror.common.epoch + 60 >= now,
            "epoch field offset: {} vs now {now}",
            mirror.common.epoch
        );
        assert!(mirror.common.lifetime_secs <= MAX_TICKET_LIFETIME_SECS);
        assert!(!mirror.common.ticket.0.is_empty());
        assert!(mirror.common.ticket.0.len() <= MAX_TICKET_LEN);
        assert!(
            mirror.common.secret.0.len() == 32 || mirror.common.secret.0.len() == 48,
            "secret field offset: {} bytes",
            mirror.common.secret.0.len()
        );
        assert_eq!(
            mirror
                .common
                .server_cert_chain
                .0
                .first()
                .map(|der| der.as_ref()),
            Some(cert.as_ref()),
            "server_cert_chain field offset"
        );
    }
}

/// Exhaustive interleavings of the handshake/worker load handshake.
#[cfg(all(test, feature = "loom"))]
mod loom_tests {
    use loom::sync::Arc;
    use loom::thread;

    use super::LoadRequest;

    fn request() -> LoadRequest {
        LoadRequest::new()
    }

    /// Two handshakes wait for one worker load: the completion must wake
    /// both, whether a waiter reaches the wait before or after it, and no
    /// interleaving may leave a waiter asleep (lost wakeup) or deadlock.
    #[test]
    fn completion_wakes_every_waiter() {
        loom::model(|| {
            let request = Arc::new(request());
            let waiters: Vec<_> = (0..2)
                .map(|_| {
                    let request = Arc::clone(&request);
                    thread::spawn(move || request.wait())
                })
                .collect();
            let worker = {
                let request = Arc::clone(&request);
                thread::spawn(move || request.complete())
            };
            worker.join().unwrap();
            for waiter in waiters {
                waiter.join().unwrap();
            }
        });
    }
}
