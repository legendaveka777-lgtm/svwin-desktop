//! On-disk persistence for 0-RTT resumption tickets (T192).
//!
//! A ticket entry is the shared secret of one finished 1-RTT handshake
//! (`pfs_key`, 64 bytes) plus the 16-byte resumption ticket the server
//! issued for it. Whoever holds this file can impersonate the client
//! towards that server until the ticket expires, so the file is a
//! secret: created with mode `0600` in a `0700` directory, written
//! atomically (temp file + fsync + rename), and never logged.
//!
//! Format (all integers big-endian):
//!
//! ```text
//! header:  magic "SVWTKT01" | u32 entry_count
//! entry:   fingerprint[32] | expires_unix u64 | last_used_ms u64
//!          | pfs_len u16 | ticket_len u16 | pfs_key | ticket | mac[32]
//! ```
//!
//! The fingerprint binds an entry to one server identity: a BLAKE3 hash
//! of the `encryption` relay keys, the XOR mode and an optional server
//! label (the configured endpoint host). An entry whose fingerprint
//! does not match the keys at hand is ignored, as is any file that is
//! truncated, oversized or fails a MAC check — corruption degrades to
//! a plain 1-RTT dial, never to a failed one.
//!
//! The MAC is a BLAKE3 keyed hash whose key is derived from the entry's
//! own `pfs_key` (see [`entry_mac`]). It detects torn writes, bit rot
//! and entries transplanted between servers; it is not a defence
//! against a local attacker who can already read the file — for that
//! reader the `0600` mode is the boundary, as with any session cache.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use svwin_transport::ticket_key::{KeyringPolicy, OpenOutcome, SealedEntry, TicketKeyring};

use super::XorMode;

/// Hard cap on the serialized store: beyond it, least-recently-used
/// entries are evicted on write.
pub(super) const MAX_STORE_BYTES: usize = 64 * 1024;

/// Legacy plaintext store, still read once after an upgrade.
const MAGIC_V1: &[u8; 8] = b"SVWTKT01";
/// Keyring-sealed store (T345).
const MAGIC_V2: &[u8; 8] = b"SVWTKT02";
/// AEAD context of this store: a sealed entry of another store never opens.
const ENTRY_CONTEXT: &[u8] = b"svwin-vless-ticket-store-v2";
const HEADER_LEN: usize = 12;
/// fingerprint + expires + last_used + two lengths.
const ENTRY_FIXED_LEN: usize = 32 + 8 + 8 + 2 + 2;
const MAC_LEN: usize = 32;
/// Sanity bound for one variable-length field; the protocol uses 64 and
/// 16, anything near this bound is corruption by construction.
const MAX_FIELD_LEN: usize = 1024;
/// Environment override for the store location (tests, benches, sandboxes).
const STORE_FILE_ENV: &str = "SVWIN_TICKETS_FILE";

/// One persisted ticket: the secrets of a finished 1-RTT handshake.
#[derive(Clone)]
pub(super) struct StoredTicket {
    pub(super) fingerprint: [u8; 32],
    /// Wall-clock expiry, seconds since the Unix epoch.
    pub(super) expires_unix: u64,
    /// Issuance stamp for LRU eviction, Unix milliseconds. A load does
    /// not rewrite the file just to bump it (that would put an fsync on
    /// every startup); an active server's stamp refreshes whenever a
    /// fresh ticket is issued, at most one ticket lifetime later.
    pub(super) last_used_ms: u64,
    pub(super) pfs_key: Vec<u8>,
    pub(super) ticket: Vec<u8>,
}

impl StoredTicket {
    fn encoded_len(&self) -> usize {
        // Sealed envelope: generation, nonce, length and the AEAD tag.
        ENTRY_FIXED_LEN
            + self.pfs_key.len()
            + self.ticket.len()
            + MAC_LEN
            + SealedEntry::PREFIX_LEN
            + svwin_transport::ticket_key::TAG_LEN
    }

    fn expired(&self, now_unix: u64) -> bool {
        self.expires_unix <= now_unix
    }
}

/// BLAKE3 fingerprint of the identity a ticket is bound to: the relay
/// keys in order, the XOR mode and the optional server label. Two
/// configurations that differ in any of these never share a ticket.
pub(super) fn fingerprint(
    keys: &[Vec<u8>],
    xor_mode: XorMode,
    server_id: Option<&str>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"svwin-ticket-fingerprint-v1\0");
    match server_id {
        Some(id) => {
            hasher.update(&[1]);
            hasher.update(&(id.len() as u64).to_be_bytes());
            hasher.update(id.as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hasher.update(&[match xor_mode {
        XorMode::Native => 0,
        XorMode::XorPub => 1,
        XorMode::Random => 2,
    }]);
    hasher.update(&(keys.len() as u64).to_be_bytes());
    for key in keys {
        hasher.update(&(key.len() as u64).to_be_bytes());
        hasher.update(key);
    }
    *hasher.finalize().as_bytes()
}

/// Keyed BLAKE3 over one entry's canonical form. The key is derived
/// from the entry's `pfs_key`, which only the client and the issuing
/// server share: flipping any stored byte breaks the MAC.
fn entry_mac(
    fingerprint: &[u8; 32],
    expires_unix: u64,
    last_used_ms: u64,
    pfs_key: &[u8],
    ticket: &[u8],
) -> [u8; 32] {
    let key = blake3::derive_key("svwin ticket store mac v1", pfs_key);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(b"svwin-ticket-store-v1\0");
    hasher.update(fingerprint);
    hasher.update(&expires_unix.to_be_bytes());
    hasher.update(&last_used_ms.to_be_bytes());
    hasher.update(&(pfs_key.len() as u64).to_be_bytes());
    hasher.update(pfs_key);
    hasher.update(&(ticket.len() as u64).to_be_bytes());
    hasher.update(ticket);
    *hasher.finalize().as_bytes()
}

/// Seconds since the Unix epoch, or `None` if the clock is set before it.
pub(super) fn now_unix_secs() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Milliseconds since the Unix epoch; `0` before the epoch (LRU only).
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Wall-clock expiry `ttl` from now, saturating.
pub(super) fn expiry_unix(ttl: Duration) -> u64 {
    now_unix_secs().unwrap_or(0).saturating_add(ttl.as_secs())
}

/// File-backed, multi-entry ticket store shared by every
/// [`super::ClientInstance`] configured with the same path.
pub(super) struct TicketStore {
    path: PathBuf,
    /// Rotating keyring the entries are sealed with (T345).
    keyring: TicketKeyring,
    /// Persist worker of this path, resolved on first use: every queued
    /// operation would otherwise take the process-wide worker map lock.
    worker: OnceLock<Arc<Worker>>,
}

impl TicketStore {
    pub(super) fn new(path: PathBuf) -> Self {
        Self::with_policy(path, KeyringPolicy::default())
    }

    /// The one store of `path` in this process.
    ///
    /// Every `ClientInstance` of the same ticket file shares it, so the file
    /// is read and decrypted once at startup instead of once per configured
    /// server, and all instances share one in-memory keyring. The registry
    /// holds a `Weak`: the store dies with the last instance that uses it.
    pub(super) fn shared(path: &Path) -> Arc<Self> {
        static STORES: OnceLock<Mutex<HashMap<PathBuf, std::sync::Weak<TicketStore>>>> =
            OnceLock::new();
        let stores = STORES.get_or_init(|| Mutex::new(HashMap::new()));
        let mut map = stores.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, store| store.strong_count() > 0);
        if let Some(store) = map.get(path).and_then(std::sync::Weak::upgrade) {
            return store;
        }
        let store = Arc::new(Self::new(path.to_path_buf()));
        map.insert(path.to_path_buf(), Arc::downgrade(&store));
        store
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn with_policy(path: PathBuf, policy: KeyringPolicy) -> Self {
        Self {
            keyring: TicketKeyring::for_ticket_file(&path, policy),
            worker: OnceLock::new(),
            path,
        }
    }

    #[cfg(test)]
    pub(super) fn keyring(&self) -> &TicketKeyring {
        &self.keyring
    }

    /// Default location: `$SVWIN_TICKETS_FILE`, else
    /// `$XDG_CACHE_HOME/svwin/tickets.bin`, else
    /// `$HOME/.cache/svwin/tickets.bin`. `None` when no base directory
    /// is discoverable (the caller then keeps tickets in memory only).
    pub(super) fn default_path() -> Option<PathBuf> {
        if let Some(value) = std::env::var_os(STORE_FILE_ENV).filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(value));
        }
        let base = std::env::var_os("XDG_CACHE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))?;
        Some(base.join("svwin").join("tickets.bin"))
    }

    #[cfg(test)]
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// The still-valid ticket for `fingerprint`, if the file holds one.
    /// A missing, corrupt or expired entry is simply absent.
    pub(super) fn load(&self, fingerprint: &[u8; 32]) -> Option<StoredTicket> {
        let now = now_unix_secs()?;
        let entries = self.with_lock(|| read_entries(&self.path, &self.keyring));
        entries
            .into_iter()
            .filter(|e| &e.fingerprint == fingerprint && !e.expired(now))
            .max_by_key(|e| e.last_used_ms)
    }

    /// Upserts one entry, drops expired ones and evicts LRU entries
    /// until the serialized store fits [`MAX_STORE_BYTES`].
    ///
    /// Synchronous: callers on the handshake path use
    /// [`Self::enqueue_put`] so a slow disk never blocks the async runtime.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn put(&self, ticket: StoredTicket) -> std::io::Result<()> {
        update_path(&self.path, &self.keyring, |entries| upsert(entries, ticket)).map(|_| ())
    }

    /// Queues one entry for the background persist worker (T331 T1).
    /// Returns immediately; the worker coalesces consecutive operations
    /// into one read-modify-write (one fsync) per batch.
    pub(super) fn enqueue_put(&self, ticket: StoredTicket) {
        self.worker().queue.send(StoreJob::Put(ticket)).ok();
    }

    /// Removes one entry (the server rejected its ticket).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn remove(&self, fingerprint: &[u8; 32]) {
        let _ = update_path(&self.path, &self.keyring, |entries| {
            remove_fingerprint(entries, fingerprint)
        });
    }

    /// Queues a conditional removal: only the entry holding exactly
    /// `ticket` is deleted. A newer ticket stored under the same
    /// fingerprint by a concurrent dial survives (T331 T4).
    pub(super) fn enqueue_remove_if(&self, fingerprint: &[u8; 32], ticket: &[u8]) {
        self.worker()
            .queue
            .send(StoreJob::RemoveIf {
                fingerprint: *fingerprint,
                ticket: ticket.to_vec(),
            })
            .ok();
    }

    /// Synchronous form of [`Self::enqueue_remove_if`] (tests).
    #[cfg(test)]
    pub(super) fn remove_if(&self, fingerprint: &[u8; 32], ticket: &[u8]) {
        let _ = update_path(&self.path, &self.keyring, |entries| {
            remove_matching(entries, fingerprint, ticket)
        });
    }

    fn worker(&self) -> &Arc<Worker> {
        self.worker.get_or_init(|| worker_for(&self.path))
    }

    fn with_lock<R>(&self, f: impl FnOnce() -> R) -> R {
        let mutex = lock_for_path(&self.path);
        let _guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
        let _file_lock = FileLock::acquire(&self.path);
        self.keyring.maybe_rotate();
        f()
    }
}

/// Upserts one entry in memory, keeping the newest stamp even within one
/// millisecond.
fn upsert(entries: &mut Vec<StoredTicket>, mut ticket: StoredTicket) -> bool {
    let floor = entries.iter().map(|e| e.last_used_ms).max().unwrap_or(0);
    ticket.last_used_ms = now_ms().max(floor.saturating_add(1));
    entries.retain(|e| e.fingerprint != ticket.fingerprint);
    entries.push(ticket);
    true
}

#[cfg_attr(not(test), allow(dead_code))]
fn remove_fingerprint(entries: &mut Vec<StoredTicket>, fingerprint: &[u8; 32]) -> bool {
    let before = entries.len();
    entries.retain(|e| &e.fingerprint != fingerprint);
    entries.len() != before
}

/// Applies one drained worker batch: puts first, then conditional removals.
///
/// The same batch can hold a Put and the RemoveIf of that very ticket (it was
/// taken right after it was stored); the removal is the later event and must
/// win, so it is applied last.
fn apply_batch(
    entries: &mut Vec<StoredTicket>,
    puts: Vec<StoredTicket>,
    remove_ifs: &[([u8; 32], Vec<u8>)],
) -> bool {
    let mut changed = false;
    for ticket in puts {
        changed |= upsert(entries, ticket);
    }
    for (fingerprint, ticket) in remove_ifs {
        changed |= remove_matching(entries, fingerprint, ticket);
    }
    changed
}

fn remove_matching(entries: &mut Vec<StoredTicket>, fingerprint: &[u8; 32], ticket: &[u8]) -> bool {
    let before = entries.len();
    entries.retain(|e| !(&e.fingerprint == fingerprint && e.ticket == ticket));
    entries.len() != before
}

/// Read-modify-write under the in-process and cross-process locks:
/// concurrent writers merge instead of clobbering each other, and
/// readers only ever see a complete old or new file (rename).
///
/// Returns whether the file was rewritten. This is the one place that
/// touches the disk; the handshake path only enqueues operations for it.
fn update_path(
    path: &Path,
    keyring: &TicketKeyring,
    mutate: impl FnOnce(&mut Vec<StoredTicket>) -> bool,
) -> std::io::Result<bool> {
    // In-process writers for the same path serialize here even on
    // platforms without flock; the file lock covers other processes.
    let mutex = lock_for_path(path);
    let _guard = mutex.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = FileLock::acquire(path);
    keyring.maybe_rotate();
    let now = now_unix_secs().unwrap_or(0);
    let mut entries = read_entries(path, keyring);
    entries.retain(|e| !e.expired(now));
    if !mutate(&mut entries) {
        return Ok(false);
    }
    // Most recently used first; keep the longest prefix that
    // fits the cap (the just-written entry is newest, so it
    // always survives unless it alone exceeds the cap).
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
        // An empty store is an absent file, not a 12-byte one.
        let _ = std::fs::remove_file(path);
        return Ok(true);
    }
    let bytes =
        serialize(&kept, keyring).ok_or_else(|| std::io::Error::other("ticket key unavailable"))?;
    write_atomic(path, &bytes)?;
    Ok(true)
}

/// One queued disk operation of the persist worker (T331 T1).
enum StoreJob {
    Put(StoredTicket),
    RemoveIf {
        fingerprint: [u8; 32],
        ticket: Vec<u8>,
    },
}

/// Serializes all disk I/O for one ticket path off the async runtime.
struct Worker {
    queue: mpsc::Sender<StoreJob>,
    /// Number of read-modify-write batches executed (test observability:
    /// N queued operations must not become N fsyncs).
    #[cfg_attr(not(test), allow(dead_code))]
    write_batches: Arc<AtomicU64>,
}

/// Process-wide worker per store path: every `TicketStore` (one per
/// `ClientInstance`) feeds the same queue, so concurrent handshakes share
/// one writer instead of taking turns on `flock` inside the runtime.
fn worker_for(path: &Path) -> Arc<Worker> {
    static WORKERS: OnceLock<Mutex<HashMap<PathBuf, Arc<Worker>>>> = OnceLock::new();
    let workers = WORKERS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = workers.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(worker) = map.get(path) {
        return Arc::clone(worker);
    }
    let (queue, jobs) = mpsc::channel();
    let write_batches = Arc::new(AtomicU64::new(0));
    let worker = Arc::new(Worker {
        queue,
        write_batches: Arc::clone(&write_batches),
    });
    let path = path.to_path_buf();
    let keyring = TicketKeyring::for_ticket_file(&path, KeyringPolicy::default());
    std::thread::Builder::new()
        .name("svwin-ticket-persist".to_owned())
        .spawn({
            let path = path.clone();
            move || run_worker(path, jobs, write_batches, keyring)
        })
        .expect("spawn ticket persist worker");
    map.insert(path, Arc::clone(&worker));
    worker
}

fn run_worker(
    path: PathBuf,
    jobs: mpsc::Receiver<StoreJob>,
    write_batches: Arc<AtomicU64>,
    keyring: TicketKeyring,
) {
    while let Ok(first) = jobs.recv() {
        // Coalesce everything already queued into one file rewrite: a burst
        // of handshakes costs one fsync, not one per ticket.
        let mut puts = Vec::new();
        let mut remove_ifs = Vec::new();
        let mut next = Some(first);
        while let Some(job) = next {
            match job {
                StoreJob::Put(ticket) => puts.push(ticket),
                StoreJob::RemoveIf {
                    fingerprint,
                    ticket,
                } => remove_ifs.push((fingerprint, ticket)),
            }
            next = jobs.try_recv().ok();
        }
        let result = update_path(&path, &keyring, |entries| {
            apply_batch(entries, puts, &remove_ifs)
        });
        match result {
            Ok(true) => {
                write_batches.fetch_add(1, Ordering::Relaxed);
            }
            Ok(false) => {}
            Err(err) => log::debug!("vless encryption: ticket persistence failed: {err}"),
        }
    }
}

/// One mutex per store path, shared by every `TicketStore` in the process.
fn lock_for_path(path: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let locks = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = locks.lock().unwrap_or_else(|e| e.into_inner());
    map.entry(path.to_path_buf())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

/// Serializes entries already sorted most-recently-used first; the
/// caller guarantees the total fits [`MAX_STORE_BYTES`].
fn serialize(entries: &[StoredTicket], keyring: &TicketKeyring) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(
        HEADER_LEN + entries.iter().map(StoredTicket::encoded_len).sum::<usize>(),
    );
    out.extend_from_slice(MAGIC_V2);
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for e in entries {
        let mut inner = Vec::with_capacity(e.encoded_len());
        encode_entry(&mut inner, e);
        keyring.seal(ENTRY_CONTEXT, &inner)?.write_to(&mut out);
    }
    Some(out)
}

fn encode_entry(out: &mut Vec<u8>, e: &StoredTicket) {
    out.extend_from_slice(&e.fingerprint);
    out.extend_from_slice(&e.expires_unix.to_be_bytes());
    out.extend_from_slice(&e.last_used_ms.to_be_bytes());
    out.extend_from_slice(&(e.pfs_key.len() as u16).to_be_bytes());
    out.extend_from_slice(&(e.ticket.len() as u16).to_be_bytes());
    out.extend_from_slice(&e.pfs_key);
    out.extend_from_slice(&e.ticket);
    out.extend_from_slice(&entry_mac(
        &e.fingerprint,
        e.expires_unix,
        e.last_used_ms,
        &e.pfs_key,
        &e.ticket,
    ));
}

/// Strict parser: any deviation (bad magic, truncation, trailing
/// bytes, implausible lengths, AEAD/MAC mismatch) rejects the whole
/// file. Returns an empty vec for a missing or oversized file. Legacy
/// plaintext files are still accepted once after an upgrade.
fn parse(bytes: &[u8], keyring: &TicketKeyring) -> Option<Vec<StoredTicket>> {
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

fn parse_v1(bytes: &[u8]) -> Option<Vec<StoredTicket>> {
    if bytes.len() < HEADER_LEN || !bytes.starts_with(MAGIC_V1) {
        return None;
    }
    let count = u32::from_be_bytes(bytes[8..12].try_into().ok()?) as usize;
    // Each entry costs at least the fixed part plus one byte per field.
    if count > (MAX_STORE_BYTES - HEADER_LEN) / (ENTRY_FIXED_LEN + MAC_LEN + 2) {
        return None;
    }
    let mut pos = HEADER_LEN;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        entries.push(parse_entry(bytes, &mut pos)?);
    }
    // Trailing garbage means the file was not written by one serialize.
    (pos == bytes.len()).then_some(entries)
}

/// Sealed store: each entry carries its key generation. Entries whose
/// generation was already retired are dropped (stale tickets), while an
/// AEAD failure under a live key rejects the whole file (tampering).
fn parse_v2(bytes: &[u8], keyring: &TicketKeyring) -> Option<Vec<StoredTicket>> {
    let count = u32::from_be_bytes(bytes[8..12].try_into().ok()?) as usize;
    if count > (MAX_STORE_BYTES - HEADER_LEN) / (ENTRY_FIXED_LEN + MAC_LEN + 2) {
        return None;
    }
    let mut rest = &bytes[HEADER_LEN..];
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let sealed = SealedEntry::read_from(&mut rest, MAX_STORE_BYTES)?;
        match keyring.open(ENTRY_CONTEXT, &sealed) {
            OpenOutcome::Opened(plaintext) => {
                let mut pos = 0;
                let entry = parse_entry(&plaintext, &mut pos)?;
                if pos != plaintext.len() {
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

/// Parses one plaintext entry at `*pos`, advancing it.
fn parse_entry(bytes: &[u8], pos: &mut usize) -> Option<StoredTicket> {
    if bytes.len().checked_sub(*pos)? < ENTRY_FIXED_LEN {
        return None;
    }
    let mut fingerprint = [0u8; 32];
    fingerprint.copy_from_slice(&bytes[*pos..*pos + 32]);
    let expires_unix = u64::from_be_bytes(bytes[*pos + 32..*pos + 40].try_into().ok()?);
    let last_used_ms = u64::from_be_bytes(bytes[*pos + 40..*pos + 48].try_into().ok()?);
    let pfs_len = u16::from_be_bytes(bytes[*pos + 48..*pos + 50].try_into().ok()?) as usize;
    let ticket_len = u16::from_be_bytes(bytes[*pos + 50..*pos + 52].try_into().ok()?) as usize;
    *pos += ENTRY_FIXED_LEN;
    if pfs_len == 0 || ticket_len == 0 || pfs_len > MAX_FIELD_LEN || ticket_len > MAX_FIELD_LEN {
        return None;
    }
    if bytes.len().checked_sub(*pos)? < pfs_len + ticket_len + MAC_LEN {
        return None;
    }
    let pfs_key = bytes[*pos..*pos + pfs_len].to_vec();
    let ticket = bytes[*pos + pfs_len..*pos + pfs_len + ticket_len].to_vec();
    *pos += pfs_len + ticket_len;
    let stored_mac: [u8; 32] = bytes[*pos..*pos + MAC_LEN].try_into().ok()?;
    *pos += MAC_LEN;
    let expected = entry_mac(&fingerprint, expires_unix, last_used_ms, &pfs_key, &ticket);
    if stored_mac != expected {
        return None;
    }
    Some(StoredTicket {
        fingerprint,
        expires_unix,
        last_used_ms,
        pfs_key,
        ticket,
    })
}

fn read_entries(path: &Path, keyring: &TicketKeyring) -> Vec<StoredTicket> {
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
    // Read at most cap+1 so a concurrently growing file cannot balloon.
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
/// the previous store intact.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    ensure_parent(path)?;
    static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let name = path.file_name().map_or_else(
        || "tickets.bin".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let mut last_err = None;
    for _ in 0..8 {
        let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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

/// Best-effort fsync of the containing directory so the rename itself
/// is durable. Unix only; elsewhere the rename is the atomicity story.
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

/// Cross-process exclusion for the read-modify-write cycle, via
/// `flock(2)` on a sibling lock file (Linux/Android, where the core
/// links libc). Other platforms rely on the in-process lock plus the
/// atomic rename: writers can still lose each other's update, but no
/// reader ever sees a torn file.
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
                || "tickets.bin".to_owned(),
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
            // SAFETY: fd is owned by `file` for the lock's lifetime;
            // flock only touches the kernel lock table for that fd.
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    /// Unique temp dir per test (the test harness runs tests in parallel).
    fn temp_store() -> (TicketStore, PathBuf) {
        let seq = SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("svwin-tickets-test-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tickets.bin");
        (TicketStore::new(path.clone()), dir)
    }

    fn ticket(fingerprint: [u8; 32], expires_unix: u64, seed: u8) -> StoredTicket {
        StoredTicket {
            fingerprint,
            expires_unix,
            last_used_ms: 0,
            pfs_key: vec![seed; 64],
            ticket: vec![seed.wrapping_add(1); 16],
        }
    }

    #[test]
    fn round_trip_and_lookup() {
        let (store, dir) = temp_store();
        let fp = [7u8; 32];
        let expires = now_unix_secs().unwrap() + 600;
        store.put(ticket(fp, expires, 1)).unwrap();
        let got = store.load(&fp).expect("stored ticket");
        assert_eq!(got.pfs_key, vec![1u8; 64]);
        assert_eq!(got.ticket, vec![2u8; 16]);
        assert!(store.load(&[8u8; 32]).is_none(), "foreign fingerprint");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn expired_tickets_are_not_loaded_and_are_pruned_on_write() {
        let (store, dir) = temp_store();
        let now = now_unix_secs().unwrap();
        store.put(ticket([1u8; 32], now - 10, 3)).unwrap();
        store.put(ticket([2u8; 32], now + 600, 4)).unwrap();
        assert!(store.load(&[1u8; 32]).is_none(), "expired");
        let all = read_entries(store.path(), store.keyring());
        assert_eq!(
            all.len(),
            1,
            "expired entry pruned on the second put: {all:?}",
            all = all.len()
        );
        assert_eq!(all[0].fingerprint, [2u8; 32]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_and_tampered_files_are_ignored() {
        let (store, dir) = temp_store();
        let fp = [9u8; 32];
        store
            .put(ticket(fp, now_unix_secs().unwrap() + 600, 5))
            .unwrap();
        let good = std::fs::read(store.path()).unwrap();

        // Truncated.
        std::fs::write(store.path(), &good[..good.len() - 3]).unwrap();
        assert!(store.load(&fp).is_none(), "truncated");

        // One flipped byte in the ticket payload breaks the MAC.
        let mut tampered = good.clone();
        tampered[HEADER_LEN + ENTRY_FIXED_LEN + 10] ^= 0xFF;
        std::fs::write(store.path(), &tampered).unwrap();
        assert!(store.load(&fp).is_none(), "tampered ticket");

        // One flipped byte in the MAC itself.
        let mut tampered = good.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        std::fs::write(store.path(), &tampered).unwrap();
        assert!(store.load(&fp).is_none(), "tampered mac");

        // Foreign fingerprint transplanted over the entry's: the MAC
        // covers the fingerprint, so the swap is detected.
        let mut tampered = good.clone();
        tampered[HEADER_LEN] = 0xAB;
        std::fs::write(store.path(), &tampered).unwrap();
        assert!(store.load(&fp).is_none());
        assert!(
            store.load(&[0xAB; 32]).is_none(),
            "transplanted fingerprint"
        );

        // Garbage and oversized files.
        std::fs::write(store.path(), b"not a ticket store").unwrap();
        assert!(store.load(&fp).is_none(), "garbage");
        std::fs::write(store.path(), vec![0u8; MAX_STORE_BYTES + 1]).unwrap();
        assert!(store.load(&fp).is_none(), "oversized");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn file_is_private_and_writes_are_atomic() {
        let (store, dir) = temp_store();
        store
            .put(ticket([3u8; 32], now_unix_secs().unwrap() + 600, 6))
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(store.path())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "store mode {mode:o}");
        }
        // No temp residue after a successful write.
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
    fn size_cap_evicts_least_recently_used() {
        let (store, dir) = temp_store();
        let expires = now_unix_secs().unwrap() + 3600;
        // Entry is 164 bytes: ~396 fit. Insert well past the cap.
        let count = 500;
        for i in 0..count {
            let mut fp = [0u8; 32];
            fp[..4].copy_from_slice(&(i as u32).to_be_bytes());
            // Distinct, increasing last_used so LRU order is insertion order.
            let mut t = ticket(fp, expires, (i % 251) as u8);
            t.last_used_ms = u64::try_from(i).unwrap();
            store.put(t).unwrap();
        }
        let bytes = std::fs::read(store.path()).unwrap();
        assert!(bytes.len() <= MAX_STORE_BYTES, "size {}", bytes.len());
        // The newest entries survive; the oldest are gone.
        let mut newest = [0u8; 32];
        newest[..4].copy_from_slice(&((count - 1) as u32).to_be_bytes());
        assert!(store.load(&newest).is_some(), "newest kept");
        let mut oldest = [0u8; 32];
        oldest[..4].copy_from_slice(&0u32.to_be_bytes());
        assert!(store.load(&oldest).is_none(), "oldest evicted");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_puts_from_many_stores_all_survive() {
        let (store, dir) = temp_store();
        let path = store.path().to_path_buf();
        let expires = now_unix_secs().unwrap() + 600;
        let handles: Vec<_> = (0..8u8)
            .map(|seed| {
                let path = path.clone();
                std::thread::spawn(move || {
                    // Each thread owns a store object for the same path,
                    // like separate ClientInstances in one process.
                    let store = TicketStore::new(path);
                    for i in 0..20u32 {
                        let mut fp = [seed; 32];
                        fp[30..].copy_from_slice(&i.to_be_bytes()[2..]);
                        store.put(ticket(fp, expires, seed)).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let keyring = TicketKeyring::for_ticket_file(&path, KeyringPolicy::default());
        let entries = read_entries(&path, &keyring);
        assert_eq!(entries.len(), 8 * 20, "lost updates: {}", entries.len());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rotated_ticket_key_keeps_old_tickets_in_window_then_drops_them() {
        let seq = SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("svwin-tickets-rotate-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tickets.bin");
        let policy = KeyringPolicy {
            rotate_after: Duration::from_secs(100),
            retain_for: Duration::from_secs(200),
        };
        let store = TicketStore::with_policy(path.clone(), policy);
        let fp = [7u8; 32];
        store
            .put(ticket(fp, now_unix_secs().unwrap() + 600, 8))
            .unwrap();
        let now = now_unix_secs().unwrap();
        store.keyring().maybe_rotate_at(now + 101);
        assert_eq!(store.keyring().generations().len(), 2, "old key kept");
        assert!(
            store.load(&fp).is_some(),
            "old ticket accepted in the window"
        );
        // A fresh store over the same file (restart) still opens it.
        assert!(
            TicketStore::with_policy(path, policy).load(&fp).is_some(),
            "keyring survives a restart"
        );
        store.keyring().maybe_rotate_at(now + 400);
        assert!(
            store.load(&fp).is_none(),
            "old ticket rejected after the window"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn remove_deletes_entry_and_then_the_file() {
        let (store, dir) = temp_store();
        let fp = [4u8; 32];
        store
            .put(ticket(fp, now_unix_secs().unwrap() + 600, 9))
            .unwrap();
        store.remove(&fp);
        assert!(store.load(&fp).is_none());
        assert!(!store.path().exists(), "empty store removes the file");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fingerprints_bind_keys_mode_and_server() {
        let keys_a = vec![vec![1u8; 32]];
        let keys_b = vec![vec![2u8; 32]];
        let base = fingerprint(&keys_a, XorMode::Native, None);
        assert_eq!(base, fingerprint(&keys_a, XorMode::Native, None));
        assert_ne!(base, fingerprint(&keys_b, XorMode::Native, None), "key");
        assert_ne!(base, fingerprint(&keys_a, XorMode::Random, None), "mode");
        assert_ne!(
            base,
            fingerprint(&keys_a, XorMode::Native, Some("host")),
            "server"
        );
        assert_eq!(
            fingerprint(&keys_a, XorMode::Native, Some("host")),
            fingerprint(&keys_a, XorMode::Native, Some("host"))
        );
        // Key order matters: relay chains [A,B] and [B,A] are different.
        let ab = fingerprint(&[vec![1u8; 32], vec![2u8; 32]], XorMode::Native, None);
        let ba = fingerprint(&[vec![2u8; 32], vec![1u8; 32]], XorMode::Native, None);
        assert_ne!(ab, ba);
    }

    /// T331 T1: enqueuing a ticket must not touch the disk. The path lock is
    /// held by the test, so the old synchronous `put` would block here; the
    /// worker then coalesces the whole burst into one file rewrite.
    #[test]
    fn enqueue_does_not_block_on_a_locked_store_and_batches_writes() {
        let (store, dir) = temp_store();
        let expires = now_unix_secs().unwrap() + 600;
        let mutex = lock_for_path(store.path());
        let guard = mutex.lock().unwrap();

        let started = std::time::Instant::now();
        for i in 0..20u8 {
            let mut fp = [0u8; 32];
            fp[0] = i;
            store.enqueue_put(ticket(fp, expires, i));
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "enqueue blocked on the disk lock: {:?}",
            started.elapsed()
        );
        drop(guard);

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while read_entries(store.path(), store.keyring()).len() < 20 {
            assert!(
                std::time::Instant::now() < deadline,
                "worker did not persist the queued tickets"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let batches = worker_for(store.path())
            .write_batches
            .load(AtomicOrdering::Relaxed);
        assert!(
            batches <= 2,
            "20 queued puts must coalesce, got {batches} fsync batches"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Every instance of one ticket file shares the same store: the file is
    /// read and decrypted once at startup, not once per configured server.
    #[test]
    fn one_store_per_path_is_shared() {
        let (store, dir) = temp_store();
        let path = store.path().to_path_buf();
        drop(store);
        let first = TicketStore::shared(&path);
        let second = TicketStore::shared(&path);
        assert!(Arc::ptr_eq(&first, &second), "same path, same store");
        let other = TicketStore::shared(&dir.join("other.bin"));
        assert!(
            !Arc::ptr_eq(&first, &other),
            "different path, different store"
        );
        // Dropping the last user removes the entry: a later call builds anew.
        let weak = Arc::downgrade(&first);
        drop(first);
        drop(second);
        assert!(
            weak.upgrade().is_none(),
            "the registry does not keep it alive"
        );
        let _ = TicketStore::shared(&path);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A Put and the RemoveIf of that same ticket can land in one worker
    /// batch (the ticket is taken right after it was stored). The removal is
    /// the later event: the entry must not survive on disk.
    #[test]
    fn a_taken_ticket_is_not_resurrected_by_its_queued_put() {
        let fp = [6u8; 32];
        let entry = ticket(fp, now_unix_secs().unwrap() + 600, 11);
        let bytes = entry.ticket.clone();
        let mut entries = Vec::new();
        assert!(apply_batch(&mut entries, vec![entry], &[(fp, bytes)]));
        assert!(entries.is_empty(), "the taken ticket stayed on disk");
    }

    /// T331 T4: invalidating an old 0-RTT ticket must not delete a newer
    /// ticket stored under the same fingerprint by a concurrent dial. The
    /// conditional removal is keyed on the ticket bytes, not just the
    /// server identity.
    #[test]
    fn remove_if_keeps_a_newer_ticket() {
        let (store, dir) = temp_store();
        let fp = [5u8; 32];
        let expires = now_unix_secs().unwrap() + 600;
        store.put(ticket(fp, expires, 1)).unwrap();
        store.put(ticket(fp, expires, 2)).unwrap();
        // The older dial rejects its ticket (seed 1 -> ticket bytes [2]).
        store.remove_if(&fp, &[2u8; 16]);
        let kept = store.load(&fp).expect("newer ticket survives");
        assert_eq!(kept.ticket, vec![3u8; 16]);
        // Rejecting the current one removes it.
        store.remove_if(&fp, &[3u8; 16]);
        assert!(store.load(&fp).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Concurrent bursts of puts from independent store objects (the shape of
    /// one process per ClientInstance) never lose an update, never exceed the
    /// file cap, and the matching removals bring the store back to absent.
    #[test]
    fn concurrent_bursts_keep_every_entry_and_stay_under_the_cap() {
        let (store, dir) = temp_store();
        let path = store.path().to_path_buf();
        let expires = now_unix_secs().unwrap() + 600;
        let fingerprint_of = |seed: u8, index: u32| {
            let mut fp = [seed; 32];
            fp[28..].copy_from_slice(&index.to_be_bytes());
            fp
        };
        let threads: Vec<_> = (0..8u8)
            .map(|seed| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let store = TicketStore::new(path);
                    for index in 0..25u32 {
                        store
                            .put(ticket(fingerprint_of(seed, index), expires, seed))
                            .unwrap();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let keyring = TicketKeyring::for_ticket_file(&path, KeyringPolicy::default());
        let entries = read_entries(&path, &keyring);
        assert_eq!(entries.len(), 8 * 25, "lost updates: {}", entries.len());
        assert!(
            std::fs::metadata(&path).unwrap().len() <= MAX_STORE_BYTES as u64,
            "store exceeded its cap"
        );

        let threads: Vec<_> = (0..8u8)
            .map(|seed| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let store = TicketStore::new(path);
                    for index in 0..25u32 {
                        store.remove_if(&fingerprint_of(seed, index), &[seed.wrapping_add(1); 16]);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert!(
            read_entries(&path, &keyring).is_empty(),
            "entries survived their removal"
        );
        assert!(!path.exists(), "an empty store removes the file");
        let _ = std::fs::remove_dir_all(dir);
    }
}
