//! Forward-secure keyring for persisted resumption tickets.
//!
//! The ticket stores ([`crate::session`] for rustls TLS tickets, the QUIC
//! cache in `svwin-core` and the VLESS-encryption ticket store) keep PSK
//! material in files. This module gives such a file a small keyring:
//! every entry is sealed with AES-256-GCM under the key of its
//! generation, and the keyring rotates on a policy (by default once per
//! ticket TTL).
//!
//! A retired key stays on disk for a bounded window so tickets written
//! before a rotation still open. After the window it is deleted, so a
//! compromise of the *current* key does not reveal sessions sealed under
//! older generations - forward secrecy for the tickets that are already
//! gone from the ring.
//!
//! The keyring file (`<ticket file>.keyring`, mode `0600` in a `0700`
//! directory) is written atomically. Every rotation is a read-modify-write
//! under `flock(2)`: it re-reads the on-disk ring and only ever retires or
//! adds keys, so a process with a stale in-memory view can never
//! resurrect a key another process already deleted.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, AeadCore, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroize;

/// Length of one keyring key (AES-256).
pub const KEY_LEN: usize = 32;
/// AES-GCM nonce length.
pub const NONCE_LEN: usize = 12;
/// AES-GCM tag length (the ciphertext returned by the AEAD includes it).
pub const TAG_LEN: usize = 16;

const MAGIC: &[u8; 8] = b"SVWKEY01";
const VERSION: u32 = 1;
const CHECKSUM_LEN: usize = 32;
/// A ring never needs more than a few generations; anything larger is
/// corruption, not a policy.
const MAX_KEYS: usize = 16;
const MAX_KEYRING_BYTES: u64 = 4096;
/// `retire_at` marker of the current generation.
const CURRENT: u64 = u64::MAX;

/// Rotation policy of one keyring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyringPolicy {
    /// Rotate the current key once it is this old.
    pub rotate_after: Duration,
    /// Keep a retired key this long after retirement (decryption window).
    pub retain_for: Duration,
}

impl Default for KeyringPolicy {
    fn default() -> Self {
        Self {
            rotate_after: Duration::from_secs(24 * 60 * 60),
            retain_for: Duration::from_secs(48 * 60 * 60),
        }
    }
}

impl KeyringPolicy {
    /// Policy scaled to a ticket TTL: rotate once per TTL, keep the
    /// previous key for two more TTLs. A ticket is offered for at most one
    /// TTL after it was written, so its key is still in the ring when the
    /// ticket expires.
    pub fn from_ttl(ttl: Duration) -> Self {
        let unit = ttl.max(Duration::from_secs(60 * 60));
        Self {
            rotate_after: unit,
            retain_for: unit.saturating_mul(2),
        }
    }
}

/// One generation key, zeroized on drop.
struct KeyMaterial {
    generation: u64,
    key: [u8; KEY_LEN],
    created_unix: u64,
    /// [`CURRENT`] while this is the active key, else the purge deadline.
    retire_at_unix: u64,
}

impl KeyMaterial {
    /// `None` only when the OS RNG fails; callers then keep the old ring.
    fn fresh(generation: u64, now: u64) -> Option<Self> {
        let mut key = [0u8; KEY_LEN];
        getrandom::fill(&mut key).ok()?;
        Some(Self {
            generation,
            key,
            created_unix: now,
            retire_at_unix: CURRENT,
        })
    }

    fn is_current(&self) -> bool {
        self.retire_at_unix == CURRENT
    }
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Default)]
struct State {
    loaded: bool,
    /// The in-memory ring was created or changed and is not on disk yet.
    dirty: bool,
    current: Option<KeyMaterial>,
    retired: Vec<KeyMaterial>,
    /// Lowest generation the on-disk ring was ever seen to hold. Keys are
    /// never resurrected, so a generation below it is retired for good and
    /// `open` can answer without re-reading the file.
    disk_floor: Option<u64>,
}

impl State {
    fn adopt(&mut self, mut keys: Vec<KeyMaterial>) {
        keys.sort_by_key(|k| k.generation);
        self.disk_floor = keys.first().map(|key| key.generation);
        let current = keys.iter().position(KeyMaterial::is_current);
        self.current = current.map(|index| keys.swap_remove(index));
        self.retired = keys;
        self.loaded = true;
        self.dirty = false;
    }

    fn key(&self, generation: u64) -> Option<&KeyMaterial> {
        self.current
            .iter()
            .chain(self.retired.iter())
            .find(|k| k.generation == generation)
    }
}

/// Rotating keyring over one file.
pub struct TicketKeyring {
    path: PathBuf,
    policy: KeyringPolicy,
    state: Mutex<State>,
    /// Test observability: whole-ring reloads triggered by [`Self::open`].
    #[cfg(test)]
    reloads: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for TicketKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print key material.
        f.debug_struct("TicketKeyring")
            .field("path", &self.path)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl TicketKeyring {
    /// Keyring for the ticket store at `ticket_path`, in
    /// `<file name>.keyring` next to it.
    pub fn for_ticket_file(ticket_path: &Path, policy: KeyringPolicy) -> Self {
        let name = ticket_path.file_name().map_or_else(
            || "tickets.bin".to_owned(),
            |n| n.to_string_lossy().into_owned(),
        );
        Self::new(
            ticket_path.with_file_name(format!("{name}.keyring")),
            policy,
        )
    }

    pub fn new(path: PathBuf, policy: KeyringPolicy) -> Self {
        Self {
            path,
            policy,
            state: Mutex::new(State::default()),
            #[cfg(test)]
            reloads: std::sync::atomic::AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Rotates and purges if the policy says so; cheap no-op otherwise.
    /// File I/O happens here and only here (callers run it on the persist
    /// worker or another non-async thread).
    pub fn maybe_rotate(&self) {
        self.maybe_rotate_at(now_unix_secs());
    }

    /// Rotates and purges as if the wall clock were `now` (tests and
    /// diagnostics; production uses [`Self::maybe_rotate`]).
    pub fn maybe_rotate_at(&self, now: u64) {
        let mut state = self.lock();
        self.ensure_loaded(&mut state);
        let rotate_due = state.current.as_ref().is_none_or(|key| {
            now >= key
                .created_unix
                .saturating_add(self.policy.rotate_after.as_secs())
        });
        let purge_due = state.retired.iter().any(|key| now >= key.retire_at_unix);
        if !state.dirty && !rotate_due && !purge_due {
            return;
        }

        let _file_lock = FileLock::acquire(&self.path);
        let mut keys = read_keyring(&self.path).unwrap_or_default();
        // Never resurrect: the on-disk ring is the authority, entries whose
        // key is gone stay gone.
        let read = keys.len();
        keys.retain(|key| key.is_current() || now < key.retire_at_unix);
        // An expired generation must leave the file even when no rotation is
        // due: otherwise a later process re-adopts it and tickets outlive
        // their decryption window (the ring is the forward-secrecy boundary).
        let purged = keys.len() != read;
        let current = keys.iter().position(KeyMaterial::is_current);
        let rotate = match current {
            Some(index) => {
                now >= keys[index]
                    .created_unix
                    .saturating_add(self.policy.rotate_after.as_secs())
            }
            None => true,
        };
        if rotate {
            let next = keys
                .iter()
                .map(|key| key.generation)
                .max()
                .unwrap_or(0)
                .saturating_add(1);
            let Some(fresh) = KeyMaterial::fresh(next, now) else {
                return;
            };
            if let Some(index) = current {
                keys[index].retire_at_unix = now.saturating_add(self.policy.retain_for.as_secs());
            }
            keys.push(fresh);
        }
        // Bound the ring no matter how the policy is configured: the oldest
        // retired keys go first.
        if keys.len() > MAX_KEYS {
            keys.sort_by_key(|key| key.generation);
            let excess = keys.len() - MAX_KEYS;
            let mut dropped = 0;
            keys.retain(|key| {
                let drop = !key.is_current() && dropped < excess;
                dropped += usize::from(drop);
                !drop
            });
        }
        if (rotate || purged) && write_atomic(&self.path, &encode(&keys)).is_err() {
            // Keep the old in-memory ring: sealing under a key that is
            // not on disk would lose the tickets at the next restart.
            return;
        }
        state.adopt(keys);
    }

    /// Seals `plaintext` under the current generation.
    ///
    /// `context` names the store and is bound into the AEAD: a ciphertext
    /// moved to another store (or another file) never opens.
    pub fn seal(&self, context: &[u8], plaintext: &[u8]) -> Option<SealedEntry> {
        let mut state = self.lock();
        self.ensure_loaded(&mut state);
        let current = state.current.as_ref()?;
        let cipher = Aes256Gcm::new_from_slice(&current.key).ok()?;
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).ok()?;
        let nonce_ref = Nonce::<<Aes256Gcm as AeadCore>::NonceSize>::try_from(&nonce[..]).ok()?;
        let aad = aad(context, current.generation);
        let ciphertext = cipher
            .encrypt(
                &nonce_ref,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .ok()?;
        Some(SealedEntry {
            generation: current.generation,
            nonce,
            ciphertext,
        })
    }

    /// Opens one sealed entry.
    pub fn open(&self, context: &[u8], entry: &SealedEntry) -> OpenOutcome {
        let mut state = self.lock();
        self.ensure_loaded(&mut state);
        if let Some(outcome) = open_with(&state, context, entry) {
            return outcome;
        }
        // A generation below the oldest one ever seen on disk was purged and
        // is never resurrected (`maybe_rotate` only adds generations above
        // the on-disk maximum): no file read can bring its key back.
        if state
            .disk_floor
            .is_some_and(|floor| entry.generation < floor)
        {
            return OpenOutcome::Retired;
        }
        // The generation may have been rotated by another process: reload
        // the authority once before declaring the key retired.
        #[cfg(test)]
        self.reloads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(keys) = read_keyring(&self.path) {
            state.adopt(keys);
            if let Some(outcome) = open_with(&state, context, entry) {
                return outcome;
            }
        }
        OpenOutcome::Retired
    }

    /// Test observability: whole-ring reloads done by [`Self::open`].
    #[cfg(test)]
    fn reloads(&self) -> u64 {
        self.reloads.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Generations currently held, current first (diagnostics and tests).
    pub fn generations(&self) -> Vec<u64> {
        let mut state = self.lock();
        self.ensure_loaded(&mut state);
        state
            .current
            .iter()
            .chain(state.retired.iter())
            .map(|key| key.generation)
            .collect()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn ensure_loaded(&self, state: &mut State) {
        if state.loaded {
            return;
        }
        if let Some(keys) = read_keyring(&self.path).filter(|keys| !keys.is_empty()) {
            state.adopt(keys);
            return;
        }
        // Missing or corrupt ring: create a fresh generation, but only
        // after re-reading under the file lock - another process or store
        // instance may have created one meanwhile, and two different keys
        // under generation 1 would silently orphan each other's tickets.
        let _file_lock = FileLock::acquire(&self.path);
        if let Some(keys) = read_keyring(&self.path).filter(|keys| !keys.is_empty()) {
            state.adopt(keys);
            return;
        }
        let now = now_unix_secs();
        state.current = KeyMaterial::fresh(1, now);
        state.retired.clear();
        state.loaded = true;
        state.dirty = true;
        if let Some(current) = &state.current {
            let encoded = encode(std::slice::from_ref(current));
            state.dirty = write_atomic(&self.path, &encoded).is_err();
        }
    }
}

/// What [`TicketKeyring::open`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum OpenOutcome {
    /// Authenticated plaintext.
    Opened(Vec<u8>),
    /// The generation key was already retired and deleted: the entry is
    /// stale, not corrupt. Callers drop it.
    Retired,
    /// Authentication failed while the key was still held: tampering or
    /// bit rot. Callers reject the entry/file.
    Corrupt,
}

fn open_with(state: &State, context: &[u8], entry: &SealedEntry) -> Option<OpenOutcome> {
    let key = state.key(entry.generation)?;
    let cipher = Aes256Gcm::new_from_slice(&key.key).ok()?;
    let nonce = Nonce::<<Aes256Gcm as AeadCore>::NonceSize>::try_from(&entry.nonce[..]).ok()?;
    let aad = aad(context, entry.generation);
    Some(
        match cipher.decrypt(
            &nonce,
            Payload {
                msg: &entry.ciphertext,
                aad: &aad,
            },
        ) {
            Ok(plaintext) => OpenOutcome::Opened(plaintext),
            Err(_) => OpenOutcome::Corrupt,
        },
    )
}

fn aad(context: &[u8], generation: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(context.len() + 8);
    aad.extend_from_slice(context);
    aad.extend_from_slice(&generation.to_be_bytes());
    aad
}

/// One sealed entry as stored by a ticket file.
#[derive(Debug, PartialEq, Eq)]
pub struct SealedEntry {
    pub generation: u64,
    pub nonce: [u8; NONCE_LEN],
    /// AEAD output: plaintext followed by the [`TAG_LEN`] tag.
    pub ciphertext: Vec<u8>,
}

impl SealedEntry {
    /// generation + nonce + ciphertext length.
    pub const PREFIX_LEN: usize = 8 + NONCE_LEN + 4;

    pub fn encoded_len(&self) -> usize {
        Self::PREFIX_LEN + self.ciphertext.len()
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
    }

    /// Parses one entry from `input`, advancing it. `max_ciphertext`
    /// bounds the ciphertext so a corrupt length cannot allocate wildly.
    pub fn read_from(input: &mut &[u8], max_ciphertext: usize) -> Option<Self> {
        let generation = u64::from_be_bytes(take(input, 8)?.try_into().ok()?);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(take(input, NONCE_LEN)?);
        let len = u32::from_be_bytes(take(input, 4)?.try_into().ok()?) as usize;
        if len < TAG_LEN || len > max_ciphertext {
            return None;
        }
        let ciphertext = take(input, len)?.to_vec();
        Some(Self {
            generation,
            nonce,
            ciphertext,
        })
    }
}

fn take<'a>(input: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if input.len() < n {
        return None;
    }
    let (head, tail) = input.split_at(n);
    *input = tail;
    Some(head)
}

// ---------------------------------------------------------------------------
// Keyring file format (all integers big-endian):
//
// ```text
// header: magic "SVWKEY01" | version u32 | key_count u16
// key:    generation u64 | created_unix u64 | retire_at_unix u64 | key[32]
// trailer: sha256[32] over everything above
// ```
//
// `retire_at_unix` is `u64::MAX` for the current key. The checksum catches
// torn writes and bit rot; the file itself is the root secret, so `0600`
// is the boundary against local readers (same model as the ticket files).

fn encode(keys: &[KeyMaterial]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 4 + 2 + keys.len() * (8 * 3 + KEY_LEN) + CHECKSUM_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&(keys.len() as u16).to_be_bytes());
    for key in keys {
        out.extend_from_slice(&key.generation.to_be_bytes());
        out.extend_from_slice(&key.created_unix.to_be_bytes());
        out.extend_from_slice(&key.retire_at_unix.to_be_bytes());
        out.extend_from_slice(&key.key);
    }
    let checksum = sha256(&out);
    out.extend_from_slice(&checksum);
    out
}

fn parse(bytes: &[u8]) -> Option<Vec<KeyMaterial>> {
    let header = 8 + 4 + 2;
    if bytes.len() < header + CHECKSUM_LEN || &bytes[..8] != MAGIC {
        return None;
    }
    if u32::from_be_bytes(bytes[8..12].try_into().ok()?) != VERSION {
        return None;
    }
    let (body, checksum) = bytes.split_at(bytes.len() - CHECKSUM_LEN);
    if sha256(body) != checksum {
        return None;
    }
    let count = u16::from_be_bytes(body[12..14].try_into().ok()?) as usize;
    if count == 0 || count > MAX_KEYS {
        return None;
    }
    let entry = 8 * 3 + KEY_LEN;
    if body.len() != header + count * entry {
        return None;
    }
    let mut keys = Vec::with_capacity(count);
    for chunk in body[header..].chunks_exact(entry) {
        let generation = u64::from_be_bytes(chunk[0..8].try_into().ok()?);
        let created_unix = u64::from_be_bytes(chunk[8..16].try_into().ok()?);
        let retire_at_unix = u64::from_be_bytes(chunk[16..24].try_into().ok()?);
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&chunk[24..]);
        keys.push(KeyMaterial {
            generation,
            key,
            created_unix,
            retire_at_unix,
        });
    }
    keys.sort_by_key(|k| k.generation);
    if keys.windows(2).any(|w| w[0].generation == w[1].generation) {
        return None;
    }
    let current = keys.iter().filter(|k| k.is_current()).count();
    if current > 1 || (current == 1 && !keys.last()?.is_current()) {
        return None;
    }
    Some(keys)
}

fn read_keyring(path: &Path) -> Option<Vec<KeyMaterial>> {
    let file = std::fs::File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if metadata.len() > MAX_KEYRING_BYTES {
        return None;
    }
    use std::io::Read as _;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_KEYRING_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    parse(&bytes)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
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
    std::fs::create_dir_all(parent)?;
    Ok(())
}

/// Atomic replace: private temp file in the same directory, fsync, rename,
/// fsync the directory. A crash leaves the previous ring intact.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    ensure_parent(path)?;
    static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let name = path.file_name().map_or_else(
        || "tickets.keyring".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temporary = path.with_file_name(format!(".{name}.tmp.{}.{}", std::process::id(), seq));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let result = options.open(&temporary).and_then(|mut file| {
        file.write_all(bytes).and_then(|()| file.sync_all())?;
        drop(file);
        std::fs::rename(&temporary, path)?;
        sync_parent(path);
        Ok(())
    });
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn sync_parent(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Cross-process exclusion for the keyring read-modify-write via `flock(2)`
/// on a sibling lock file (Linux/Android). Elsewhere the in-process mutex
/// plus the atomic rename still keep every reader on a whole file.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) struct FileLock {
    file: std::fs::File,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl FileLock {
    pub(crate) fn acquire(path: &Path) -> Option<Self> {
        ensure_parent(path).ok()?;
        let lock_path = {
            let mut name = path.file_name().map_or_else(
                || "tickets.keyring".to_owned(),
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
pub(crate) struct FileLock;

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl FileLock {
    pub(crate) fn acquire(_path: &Path) -> Option<Self> {
        Some(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_ring(policy: KeyringPolicy) -> (TicketKeyring, PathBuf) {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("svwin-keyring-test-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tickets.bin.keyring");
        (TicketKeyring::new(path, policy), dir)
    }

    const CONTEXT: &[u8] = b"svwin-test-store-v2";

    #[test]
    fn rotates_and_keeps_the_old_generation_for_the_window() {
        let policy = KeyringPolicy {
            rotate_after: Duration::from_secs(100),
            retain_for: Duration::from_secs(200),
        };
        let (ring, dir) = temp_ring(policy);
        let base = now_unix_secs();
        let old = ring.seal(CONTEXT, b"secret-1").expect("seal");
        assert_eq!(ring.generations(), vec![1]);
        ring.maybe_rotate_at(base + 101);
        assert_eq!(ring.generations(), vec![2, 1], "old key kept in the window");
        assert_eq!(
            ring.open(CONTEXT, &old),
            OpenOutcome::Opened(b"secret-1".to_vec()),
            "old ticket still opens in the window"
        );
        let new = ring.seal(CONTEXT, b"secret-2").expect("seal");
        assert_eq!(new.generation, 2, "new tickets use the current key");
        // base+302: gen1 retired at base+301 is purged, gen2 (base+101) is
        // rotated at base+201.
        ring.maybe_rotate_at(base + 302);
        assert_eq!(ring.generations(), vec![3, 2]);
        assert_eq!(ring.open(CONTEXT, &old), OpenOutcome::Retired);
        assert_eq!(
            ring.open(CONTEXT, &new),
            OpenOutcome::Opened(b"secret-2".to_vec())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn keyring_survives_restart_and_keeps_generations() {
        let (ring, dir) = temp_ring(KeyringPolicy::default());
        ring.maybe_rotate_at(now_unix_secs());
        let sealed = ring.seal(CONTEXT, b"across-restart").expect("seal");
        drop(ring);
        let reopened =
            TicketKeyring::new(dir.join("tickets.bin.keyring"), KeyringPolicy::default());
        assert_eq!(reopened.generations(), vec![1]);
        assert_eq!(
            reopened.open(CONTEXT, &sealed),
            OpenOutcome::Opened(b"across-restart".to_vec())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_rotation_creates_exactly_one_generation() {
        let policy = KeyringPolicy {
            rotate_after: Duration::from_secs(100),
            retain_for: Duration::from_secs(200),
        };
        let (ring, dir) = temp_ring(policy);
        let base = now_unix_secs();
        ring.maybe_rotate_at(base);
        let sealed = ring.seal(CONTEXT, b"raced").expect("seal");
        let path = dir.join("tickets.bin.keyring");
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let ring = TicketKeyring::new(path, policy);
                    ring.maybe_rotate_at(base + 100);
                    ring.generations()
                })
            })
            .collect();
        for thread in threads {
            let generations = thread.join().expect("no panic");
            assert_eq!(generations, vec![2, 1], "one rotation, old key kept");
        }
        let ring = TicketKeyring::new(path, policy);
        assert_eq!(ring.generations(), vec![2, 1]);
        assert_eq!(
            ring.open(CONTEXT, &sealed),
            OpenOutcome::Opened(b"raced".to_vec())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stale_process_never_resurrects_a_purged_key() {
        let policy = KeyringPolicy {
            rotate_after: Duration::from_secs(100),
            retain_for: Duration::from_secs(200),
        };
        let (stale, dir) = temp_ring(policy);
        let path = dir.join("tickets.bin.keyring");
        let base = now_unix_secs();
        stale.maybe_rotate_at(base); // gen1, persisted
        let sealed = stale.seal(CONTEXT, b"old").expect("seal");
        // Another process rotates and later purges gen1.
        let other = TicketKeyring::new(path.clone(), policy);
        other.maybe_rotate_at(base + 100); // gen2
        other.maybe_rotate_at(base + 301); // gen1 purged, gen3
        assert_eq!(other.generations(), vec![3, 2]);
        // The stale process catches up: it must not bring gen1 back.
        stale.maybe_rotate_at(base + 502);
        assert_eq!(stale.generations(), vec![4, 3]);
        assert_eq!(stale.open(CONTEXT, &sealed), OpenOutcome::Retired);
        let on_disk = read_keyring(&path).expect("ring");
        assert!(
            on_disk.iter().all(|key| key.generation != 1),
            "purged key was resurrected"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An expired generation must be deleted from the file even when no
    /// rotation is due: otherwise a restart re-adopts it and tickets outlive
    /// their decryption window (the ring is the forward-secrecy boundary).
    #[test]
    fn an_expired_generation_is_purged_from_disk_without_a_rotation() {
        let policy = KeyringPolicy {
            rotate_after: Duration::from_secs(1000),
            retain_for: Duration::from_secs(100),
        };
        let (ring, dir) = temp_ring(policy);
        let path = dir.join("tickets.bin.keyring");
        // Slack over the real clock read inside the ring (created_unix), so a
        // second ticking between statements cannot move the rotation window.
        let base = now_unix_secs() + 10;
        ring.maybe_rotate_at(base);
        let old = ring.seal(CONTEXT, b"old").expect("seal");
        ring.maybe_rotate_at(base + 1001); // gen2; gen1's window ends at base+1101
        assert_eq!(ring.generations(), vec![2, 1], "old key kept in the window");
        // Past gen1's window but before gen2 rotates: only the purge is due.
        ring.maybe_rotate_at(base + 1102);
        assert_eq!(ring.generations(), vec![2], "purged from memory");

        let restarted = TicketKeyring::new(path, policy);
        assert_eq!(
            restarted.generations(),
            vec![2],
            "the purge must be on disk, not only in memory"
        );
        assert_eq!(restarted.open(CONTEXT, &old), OpenOutcome::Retired);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tampered_or_transplanted_ciphertext_fails_closed() {
        let (ring, dir) = temp_ring(KeyringPolicy::default());
        ring.maybe_rotate_at(1000);
        let sealed = ring.seal(CONTEXT, b"payload").expect("seal");

        let mut tampered = SealedEntry {
            generation: sealed.generation,
            nonce: sealed.nonce,
            ciphertext: sealed.ciphertext.clone(),
        };
        tampered.ciphertext[0] ^= 0x01;
        assert_eq!(ring.open(CONTEXT, &tampered), OpenOutcome::Corrupt);

        // Same bytes, different store context: a ciphertext moved between
        // stores never opens.
        assert_eq!(ring.open(b"another-store", &sealed), OpenOutcome::Corrupt);

        // Truncated encoding is rejected by the parser, not panicked on.
        let mut bytes = Vec::new();
        sealed.write_to(&mut bytes);
        for cut in [0, 1, 7, 11, SealedEntry::PREFIX_LEN] {
            let mut slice = &bytes[..cut.min(bytes.len())];
            assert_eq!(SealedEntry::read_from(&mut slice, 1024), None, "cut {cut}");
        }
        let mut slice = bytes.as_slice();
        let parsed = SealedEntry::read_from(&mut slice, 1024).expect("parses");
        assert_eq!(parsed, sealed);
        assert!(slice.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_keyring_starts_a_fresh_generation_and_old_entries_fail() {
        let (ring, dir) = temp_ring(KeyringPolicy::default());
        ring.maybe_rotate_at(now_unix_secs());
        let sealed = ring.seal(CONTEXT, b"before-corruption").expect("seal");
        std::fs::write(dir.join("tickets.bin.keyring"), b"garbage").unwrap();
        let fresh = TicketKeyring::new(dir.join("tickets.bin.keyring"), KeyringPolicy::default());
        assert_ne!(
            fresh.open(CONTEXT, &sealed),
            OpenOutcome::Opened(b"before-corruption".to_vec()),
            "a corrupt ring never yields plaintext"
        );
        assert!(fresh.seal(CONTEXT, b"after").is_some());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn keyring_file_is_private_atomic_and_bounded() {
        let (ring, dir) = temp_ring(KeyringPolicy {
            rotate_after: Duration::from_secs(1),
            retain_for: Duration::from_secs(1_000_000),
        });
        let base = now_unix_secs();
        ring.maybe_rotate_at(base);
        let path = dir.join("tickets.bin.keyring");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "keyring mode {mode:o}");
        }
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().all(|name| !name.contains(".tmp.")),
            "{names:?}"
        );
        // A ring full of keys stays parseable and bounded.
        for step in 0..400u64 {
            ring.maybe_rotate_at(base + step * 100);
        }
        let keys = read_keyring(&path).expect("ring parses");
        assert!(keys.len() <= MAX_KEYS, "ring grew to {}", keys.len());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A generation that was purged from the ring is retired for good: one
    /// reload teaches the keyring the on-disk floor, the next lookups of the
    /// same stale generation answer without touching the file. A generation
    /// at or above the floor still reloads (cross-process rotation).
    #[test]
    fn a_purged_generation_is_retired_without_rereading_the_ring() {
        let policy = KeyringPolicy {
            rotate_after: Duration::from_secs(100),
            retain_for: Duration::from_secs(200),
        };
        let (ring, dir) = temp_ring(policy);
        let path = dir.join("tickets.bin.keyring");
        let base = now_unix_secs();
        ring.maybe_rotate_at(base);
        let stale = ring.seal(CONTEXT, b"stale").expect("seal");

        // Another process rotates and eventually purges generation 1.
        let other = TicketKeyring::new(path.clone(), policy);
        other.maybe_rotate_at(base + 101);
        other.maybe_rotate_at(base + 302);
        assert!(
            !other.generations().contains(&1),
            "generation 1 must be purged"
        );

        // A process that (re)loads the ring learns the floor with the load;
        // every open of the stale generation is answered from it.
        let restarted = TicketKeyring::new(path.clone(), policy);
        let started = std::time::Instant::now();
        for _ in 0..200 {
            assert_eq!(restarted.open(CONTEXT, &stale), OpenOutcome::Retired);
        }
        let elapsed = started.elapsed();
        println!(
            "200 stale opens: {elapsed:?}, reloads={}",
            restarted.reloads()
        );
        assert_eq!(
            restarted.reloads(),
            0,
            "the ring was re-read once per stale entry"
        );

        // A generation above the floor still triggers the reload: a ticket
        // from a newer generation of another process opens.
        let third = TicketKeyring::new(path, policy);
        third.maybe_rotate_at(base + 500);
        let fresh = third.seal(CONTEXT, b"fresh").expect("seal");
        assert_eq!(
            restarted.open(CONTEXT, &fresh),
            OpenOutcome::Opened(b"fresh".to_vec())
        );
        assert_eq!(restarted.reloads(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Deterministic mutation fuzz of both parsers (sealed entry, keyring
    /// file): hostile bytes never panic, and anything the keyring parser
    /// accepts still satisfies the ring invariants.
    #[test]
    fn hostile_bytes_never_panic_or_produce_an_invalid_ring() {
        let (ring, dir) = temp_ring(KeyringPolicy::default());
        ring.maybe_rotate_at(now_unix_secs());
        let sealed = ring.seal(CONTEXT, b"payload").expect("seal");
        let mut encoded = Vec::new();
        sealed.write_to(&mut encoded);
        let ring_path = dir.join("tickets.bin.keyring");
        let ring_bytes = std::fs::read(&ring_path).unwrap();

        let mut rng = 0x0bad_f00d_dead_beefu64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mutate =
            |bytes: &mut Vec<u8>, round: usize, next: &mut dyn FnMut() -> u64| match round % 4 {
                0 => bytes.truncate((next() as usize) % (bytes.len() + 1)),
                1 => {
                    let at = (next() as usize) % bytes.len();
                    bytes[at] ^= (next() as u8) | 1;
                }
                2 => {
                    let at = (next() as usize) % bytes.len();
                    let len = (next() as usize) % 64;
                    bytes.splice(at..at, std::iter::repeat_n(0xff, len));
                }
                _ => {
                    for byte in bytes.iter_mut().skip(4) {
                        *byte = next() as u8;
                    }
                }
            };

        for round in 0..400usize {
            let mut bytes = encoded.clone();
            mutate(&mut bytes, round, &mut next);
            let mut slice = bytes.as_slice();
            if let Some(parsed) = SealedEntry::read_from(&mut slice, 1024) {
                assert!(parsed.ciphertext.len() >= TAG_LEN);
                // Every outcome is a value, not a panic.
                let _ = ring.open(CONTEXT, &parsed);
            }

            let mut bytes = ring_bytes.clone();
            mutate(&mut bytes, round, &mut next);
            if let Some(keys) = parse(&bytes) {
                assert!(!keys.is_empty() && keys.len() <= MAX_KEYS);
                let mut generations: Vec<u64> = keys.iter().map(|key| key.generation).collect();
                generations.sort_unstable();
                generations.dedup();
                assert_eq!(generations.len(), keys.len(), "duplicate generations");
                let current = keys.iter().filter(|key| key.is_current()).count();
                assert!(current <= 1, "more than one current key");
                if current == 1 {
                    assert!(keys.last().expect("keys").is_current());
                }
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
