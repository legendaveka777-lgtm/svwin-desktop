//! Client-side VLESS Encryption handshake and record relay.
//!
//! Port of Xray-core `proxy/vless/encryption/client.go` (MPL-2.0 reference,
//! reimplemented by behaviour) and the data-phase framing of `common.go` /
//! `xor.go`.

use std::future::Future as _;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use ctr::cipher::StreamCipher as _;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::{EncapsulationKey, MlKem768};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::aead::{
    Aead, Aes256Ctr, MAX_CHUNK, MAX_RECORD_BODY, MLKEM768_CT_LEN, MLKEM768_EK_LEN, TAG_LEN,
    X25519_LEN, blake3_sum256, create_padding, decode_header, decode_length, encode_header,
    encode_length, new_ctr, random_array, x25519_generate, x25519_public, x25519_shared,
};
use super::ticket_store::{StoredTicket, TicketStore, expiry_unix, fingerprint, now_unix_secs};
use super::{EncryptionConfig, EncryptionError, XorMode, ZeroRttRejected};
use crate::waker::WriteWaker;

/// Longest remaining ticket lifetime adopted from disk: the server encodes
/// its lifetime in 16 bits, so anything beyond this is corruption (and the
/// bound keeps the `Instant` arithmetic from overflowing).
const MAX_REMAINING_LIFETIME: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Cached 0-RTT resumption state, shared by every dial of one instance.
#[derive(Default)]
pub(super) struct TicketCache {
    /// Identity of the current entry: bumped on every store, so a late
    /// rejection of an older ticket cannot clear a newer one (T331 T4).
    generation: u64,
    expire: Option<Instant>,
    /// Wall-clock twin of `expire`, for the on-disk store; `0` when the
    /// entry cannot be serialized (no live clock reading).
    expire_unix: u64,
    pfs_key: Vec<u8>,
    ticket: Vec<u8>,
}

impl TicketCache {
    fn valid(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        match self.expire {
            Some(expire) if Instant::now() < expire => {
                Some((self.pfs_key.clone(), self.ticket.clone()))
            }
            _ => None,
        }
    }

    /// [`Self::valid`] together with the generation the entry belongs to.
    fn valid_generation(&self) -> Option<(Vec<u8>, Vec<u8>, u64)> {
        self.valid()
            .map(|(pfs_key, ticket)| (pfs_key, ticket, self.generation))
    }

    fn store(&mut self, seconds: u32, pfs_key: &[u8], ticket: &[u8]) {
        self.generation = self.generation.wrapping_add(1);
        let ttl = Duration::from_secs(u64::from(seconds));
        self.expire = Some(Instant::now() + ttl);
        self.expire_unix = expiry_unix(ttl);
        self.pfs_key = pfs_key.to_vec();
        self.ticket = ticket.to_vec();
    }

    /// Adopts a ticket loaded from disk: the monotonic deadline is
    /// rebuilt from the remaining wall-clock lifetime. Returns `false`
    /// when the entry is malformed or has already expired.
    fn store_loaded(&mut self, pfs_key: &[u8], ticket: &[u8], expires_unix: u64) -> bool {
        // The replay path copies `pfs_key` into a fixed 64-byte key and adds
        // the remaining lifetime to an `Instant`: a corrupt store must be
        // ignored here, never panic the handshake.
        if pfs_key.len() != 64 || ticket.is_empty() {
            return false;
        }
        let Some(now) = now_unix_secs() else {
            return false;
        };
        let Some(remaining) = expires_unix.checked_sub(now) else {
            return false;
        };
        // The server encodes its ticket lifetime in 16 bits; a remaining
        // lifetime beyond this bound is corruption (and would overflow the
        // `Instant` arithmetic below).
        if remaining == 0 || remaining > MAX_REMAINING_LIFETIME.as_secs() {
            return false;
        }
        self.generation = self.generation.wrapping_add(1);
        self.expire = Some(Instant::now() + Duration::from_secs(remaining));
        self.expire_unix = expires_unix;
        self.pfs_key = pfs_key.to_vec();
        self.ticket = ticket.to_vec();
        true
    }

    /// The live entry in persistable form: `(expires_unix, pfs_key, ticket)`.
    fn snapshot(&self) -> Option<(u64, Vec<u8>, Vec<u8>)> {
        if self.expire_unix == 0 {
            return None;
        }
        self.valid()
            .map(|(pfs_key, ticket)| (self.expire_unix, pfs_key, ticket))
    }

    fn invalidate(&mut self) {
        self.expire = None;
        self.expire_unix = 0;
    }

    /// Invalidates only if `generation` still names the live entry.
    /// Returns whether anything was cleared.
    fn invalidate_if(&mut self, generation: u64) -> bool {
        if self.generation != generation || self.valid().is_none() {
            return false;
        }
        self.invalidate();
        true
    }
}

/// A ticket handed out for exactly one 0-RTT replay.
struct TakenTicket {
    pfs_key: Vec<u8>,
    ticket: Vec<u8>,
    /// Generation of the entry when it was taken (see [`TicketCache`]).
    generation: u64,
}

/// What a failed 0-RTT dial clears: the in-memory cache and, when the
/// instance is persistent, the on-disk entry — otherwise the next
/// process would replay the same rejected ticket again.
pub(super) struct TicketReset {
    cache: Arc<RwLock<TicketCache>>,
    store: Option<Arc<TicketStore>>,
    fingerprint: [u8; 32],
    /// Generation of the replayed entry: a newer ticket stored by another
    /// dial survives this reset (T331 T4).
    generation: u64,
    /// The replayed ticket bytes: the on-disk removal is conditional on
    /// them for the same reason.
    ticket: Vec<u8>,
}

impl TicketReset {
    fn invalidate(&self) {
        self.cache
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate_if(self.generation);
        if let Some(store) = &self.store {
            store.enqueue_remove_if(&self.fingerprint, &self.ticket);
        }
    }
}

/// A parsed long-term "NFS" public key from the `encryption` string.
enum NfsKey {
    X25519([u8; X25519_LEN]),
    /// Boxed: an ML-KEM-768 encapsulation key is ~1.2 KiB.
    MlKem(Box<EncapsulationKey<MlKem768>>),
}

struct Inner {
    nfs_keys: Vec<NfsKey>,
    nfs_keys_bytes: Vec<Vec<u8>>,
    hash32s: Vec<[u8; 32]>,
    relays_length: usize,
    xor_mode: XorMode,
    seconds: u32,
    padding: super::aead::Padding,
    use_aes: bool,
    cache: Arc<RwLock<TicketCache>>,
    /// Identity this instance's ticket is bound to (see
    /// [`super::ticket_store`]); meaningful only with a store.
    fingerprint: [u8; 32],
    /// `None` for memory-only instances (the historical behaviour).
    store: Option<Arc<TicketStore>>,
}

/// A shared VLESS Encryption client, mirroring Go's `ClientInstance`.
///
/// Cloning is cheap and shares the 0-RTT ticket cache, so one instance per
/// configured server should be kept for the process lifetime.
#[derive(Clone)]
pub struct ClientInstance {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ClientInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientInstance")
            .field("relays", &self.inner.nfs_keys.len())
            .field("xor_mode", &self.inner.xor_mode)
            .field("use_aes", &self.inner.use_aes)
            .field("ticket_persistent", &self.inner.store.is_some())
            .finish_non_exhaustive()
    }
}

impl ClientInstance {
    /// `ClientInstance.Init` — parses the keys and precomputes relay sizes.
    ///
    /// Memory-only: the 0-RTT ticket cache starts empty and dies with
    /// the process. Production wiring uses [`Self::new_persistent_for_server`]
    /// so a restart replays the ticket instead of paying a full 1-RTT
    /// handshake on the first dial.
    pub fn new(config: EncryptionConfig) -> Result<Self, EncryptionError> {
        Self::build(config, has_aes_hardware(), None, None)
    }

    /// Persistent instance backed by the default ticket file
    /// ([`TicketStore::default_path`]); memory-only when no cache
    /// directory is discoverable. `server_id` binds the ticket to one
    /// server label (the configured endpoint host) on top of the
    /// `encryption` keys.
    pub fn new_persistent_for_server(
        config: EncryptionConfig,
        server_id: Option<&str>,
    ) -> Result<Self, EncryptionError> {
        let store = TicketStore::default_path().map(|path| TicketStore::shared(&path));
        Self::build(config, has_aes_hardware(), store, server_id)
    }

    /// Persistent instance backed by an explicit ticket file. Any I/O
    /// problem (missing directory, corrupt file) degrades to a cold
    /// 1-RTT dial; persistence never fails the handshake.
    pub fn with_ticket_store(
        config: EncryptionConfig,
        path: &Path,
        server_id: Option<&str>,
    ) -> Result<Self, EncryptionError> {
        Self::build(
            config,
            has_aes_hardware(),
            Some(TicketStore::shared(path)),
            server_id,
        )
    }

    /// Test/bench constructor that pins the AEAD choice, so both AES-256-GCM
    /// and ChaCha20-Poly1305 paths are exercised on every machine.
    #[cfg(any(test, feature = "bench-server"))]
    pub fn new_with_cipher(
        config: EncryptionConfig,
        use_aes: bool,
    ) -> Result<Self, EncryptionError> {
        Self::build(config, use_aes, None, None)
    }

    fn build(
        config: EncryptionConfig,
        use_aes: bool,
        store: Option<Arc<TicketStore>>,
        server_id: Option<&str>,
    ) -> Result<Self, EncryptionError> {
        let EncryptionConfig {
            keys,
            xor_mode,
            rtt,
            padding,
        } = config;
        let fingerprint = fingerprint(&keys, xor_mode, server_id);
        // A 1rtt-configured instance must never replay a persisted
        // ticket, so the store is attached only to 0rtt instances.
        let seconds = rtt.cache_seconds();
        let store = if seconds > 0 { store } else { None };
        let mut nfs_keys = Vec::with_capacity(keys.len());
        let mut relay_length = 0usize;
        let mut hash32s = Vec::with_capacity(keys.len());
        // Parse each ML-KEM encapsulation key once here: `new_from_slice`
        // validates the whole 1184-byte key (6-7 µs), so `handshake` must only
        // ever encapsulate against these cached values.
        for key in &keys {
            if key.len() == X25519_LEN {
                let bytes: [u8; X25519_LEN] = key.as_slice().try_into().expect("length checked");
                nfs_keys.push(NfsKey::X25519(bytes));
                relay_length += X25519_LEN + 32;
            } else {
                let ek = EncapsulationKey::<MlKem768>::new_from_slice(key)
                    .map_err(|_| EncryptionError::Config("invalid ML-KEM-768 key".into()))?;
                nfs_keys.push(NfsKey::MlKem(Box::new(ek)));
                relay_length += MLKEM768_CT_LEN + 32;
            }
            hash32s.push(blake3_sum256(key));
        }
        relay_length -= 32;
        // Warm start: adopt the persisted ticket for this exact
        // configuration, if the store holds a live one.
        let mut cache = TicketCache::default();
        if let Some(store) = &store
            && let Some(loaded) = store.load(&fingerprint)
        {
            cache.store_loaded(&loaded.pfs_key, &loaded.ticket, loaded.expires_unix);
        }
        Ok(Self {
            inner: Arc::new(Inner {
                nfs_keys,
                nfs_keys_bytes: keys,
                hash32s,
                relays_length: relay_length,
                xor_mode,
                seconds,
                padding,
                use_aes,
                cache: Arc::new(RwLock::new(cache)),
                fingerprint,
                store,
            }),
        })
    }

    /// Configured XOR mode.
    pub fn xor_mode(&self) -> XorMode {
        self.inner.xor_mode
    }

    /// `true` when a still-valid 0-RTT ticket is cached, i.e. the next
    /// handshake would replay it instead of doing a full 1-RTT exchange.
    ///
    /// The ordinary dial replays it, so a speculative preconnect stands
    /// down while it is held (see `VlessOutbound::preconnect`), and a dial
    /// that does replay it gets the lazy 1-RTT retry (T264).
    pub(crate) fn has_cached_ticket(&self) -> bool {
        self.inner
            .cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .valid()
            .is_some()
    }

    /// Drops a cached 0-RTT ticket so the next dial performs a full 1-RTT
    /// handshake; returns `false` when there was nothing to drop.
    ///
    /// The outbound calls this when a 0-RTT handshake fails, then retries the
    /// whole dial on 1-RTT (Xray's `ClientInstance` behaviour). The removal is
    /// generation-checked: a ticket stored by a concurrent dial in the
    /// meantime is newer and survives (T331 T4).
    pub fn invalidate_ticket(&self) -> bool {
        let taken = {
            let mut cache = self.inner.cache.write().unwrap_or_else(|e| e.into_inner());
            let taken = cache.valid_generation();
            if taken.is_some() {
                cache.invalidate();
            }
            taken
        };
        if let Some((_, ticket, _)) = &taken
            && let Some(store) = &self.inner.store
        {
            store.enqueue_remove_if(&self.inner.fingerprint, ticket);
        }
        taken.is_some()
    }

    /// Test-only alias of [`Self::invalidate_ticket`].
    #[cfg(test)]
    pub(super) fn expire_ticket_for_test(&self) -> bool {
        self.invalidate_ticket()
    }

    /// Takes the cached 0-RTT ticket for exactly one replay.
    ///
    /// A TLS 1.3 ticket is single-use: replaying it twice would let two
    /// connections carry the same early-data identity, and a replayed request
    /// can be processed twice. The cache (memory and disk) is cleared as the
    /// ticket is handed out; concurrent dials therefore race for it and the
    /// losers do a full 1-RTT handshake.
    fn take_cached_ticket(&self) -> Option<TakenTicket> {
        let taken = {
            let mut cache = self.inner.cache.write().unwrap_or_else(|e| e.into_inner());
            let taken = cache
                .valid_generation()
                .map(|(pfs_key, ticket, generation)| TakenTicket {
                    pfs_key,
                    ticket,
                    generation,
                });
            if taken.is_some() {
                cache.invalidate();
            }
            taken
        };
        if let Some(taken) = &taken
            && let Some(store) = &self.inner.store
        {
            // The persisted copy must go too, or the next process would
            // replay the same ticket again. Conditional on the ticket bytes:
            // a fresher entry written meanwhile is not ours to delete.
            store.enqueue_remove_if(&self.inner.fingerprint, &taken.ticket);
        }
        taken
    }

    /// Runs the encryption handshake over `stream` and returns the record
    /// layer. The returned stream must be flushed after the caller completes
    /// a protocol exchange (writes are coalesced up to a batch).
    pub async fn handshake<S>(&self, stream: S) -> Result<EncryptedStream<S>, EncryptionError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.handshake_with(stream, true)
            .await
            .map(|(stream, _)| stream)
    }

    /// [`Self::handshake`] that also reports whether a cached ticket was
    /// actually replayed. The caller's decision to install the lazy 1-RTT
    /// retry must use this fact, not a look at the cache before the dial: a
    /// concurrent handshake may have taken the ticket (T331 T2).
    pub(crate) async fn handshake_tracked<S>(
        &self,
        stream: S,
    ) -> Result<(EncryptedStream<S>, bool), EncryptionError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.handshake_with(stream, true).await
    }

    /// Full 1-RTT handshake that ignores a cached 0-RTT ticket.
    ///
    /// Used by background preconnects: one cached ticket may be replayed only
    /// once and its acceptance is unknowable before the VLESS request, so
    /// concurrent preconnects must not share it. The ticket stored by this
    /// exchange stays available to the regular 0-RTT path.
    pub async fn handshake_full<S>(&self, stream: S) -> Result<EncryptedStream<S>, EncryptionError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.handshake_with(stream, false)
            .await
            .map(|(stream, _)| stream)
    }

    async fn handshake_with<S>(
        &self,
        mut stream: S,
        allow_0rtt: bool,
    ) -> Result<(EncryptedStream<S>, bool), EncryptionError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let inner = self.inner.as_ref();
        let use_aes = inner.use_aes;

        // ── iv: each branch composes its whole flight into one buffer ────────
        let iv: [u8; 16] = random_array()?;
        let iv_and_relays = 16 + inner.relays_length;

        // ── 0-RTT fast path: replay a cached ticket ──────────────────────────
        if allow_0rtt && let Some(taken) = self.take_cached_ticket() {
            log::debug!("vless encryption: replaying cached 0-RTT ticket");
            let mut pre_write = Vec::with_capacity(iv_and_relays + 18 + 32 + TAG_LEN);
            pre_write.extend_from_slice(&iv);
            pre_write.resize(iv_and_relays, 0);
            let nfs_key = compose_relays(inner, &iv, &mut pre_write[16..])?;
            let mut nfs_aead = Aead::new(&iv, &nfs_key, use_aes);
            nfs_aead.seal_append(&encode_length(32), &mut pre_write)?;
            let ticket_start = pre_write.len();
            nfs_aead.seal_append(&taken.ticket, &mut pre_write)?;
            // The ticket ciphertext is the AEAD context of this connection's
            // records, so it is read from the sealed bytes in place.
            let encrypted_ticket = &pre_write[ticket_start..];

            let mut united_key = [0u8; 96];
            united_key[..64].copy_from_slice(&taken.pfs_key);
            united_key[64..].copy_from_slice(&nfs_key);
            let write_ctr = (inner.xor_mode == XorMode::Random).then(|| new_ctr(&united_key, &iv));
            let write_aead = Aead::new(encrypted_ticket, &united_key, use_aes);
            let record = RecordParts {
                write_aead,
                read_aead: None,
                united_key,
                use_aes,
                write_ctr,
                read_ctr: None,
                pre_write,
                peer_padding: 0,
                reset_cache: Some(Arc::new(TicketReset {
                    cache: Arc::clone(&inner.cache),
                    store: inner.store.clone(),
                    fingerprint: inner.fingerprint,
                    generation: taken.generation,
                    ticket: taken.ticket,
                })),
                xor_record: inner.xor_mode == XorMode::Random,
                write_tail: None,
            };
            return Ok((EncryptedStream::from_parts(stream, record), true));
        }

        // ── 1-RTT: fresh ephemeral ML-KEM-768 + X25519 exchange ──────────────
        let pfs_exchange_length = 18 + MLKEM768_EK_LEN + X25519_LEN + TAG_LEN;
        let (mlkem_dk, mlkem_ek) = MlKem768::generate_keypair();
        let mlkem_ek_bytes = mlkem_ek.to_bytes();
        let x_secret = x25519_generate()?;
        let x_public = x25519_public(&x_secret);
        let mut pfs_public_key = [0u8; MLKEM768_EK_LEN + X25519_LEN];
        pfs_public_key[..MLKEM768_EK_LEN].copy_from_slice(mlkem_ek_bytes.as_slice());
        pfs_public_key[MLKEM768_EK_LEN..].copy_from_slice(&x_public);

        let (padding_length, mut padding_lens, padding_gaps) = create_padding(&inner.padding)?;
        // 18 bytes of encrypted length + at least one byte of padding body.
        if padding_length < 18 + TAG_LEN {
            return Err(EncryptionError::Handshake(
                "padding schedule sampled zero padding",
            ));
        }

        let mut client_hello =
            Vec::with_capacity(iv_and_relays + pfs_exchange_length + padding_length);
        client_hello.extend_from_slice(&iv);
        client_hello.resize(iv_and_relays, 0);
        let nfs_key = compose_relays(inner, &iv, &mut client_hello[16..])?;
        let mut nfs_aead = Aead::new(&iv, &nfs_key, use_aes);
        nfs_aead.seal_append(&encode_length(pfs_exchange_length - 18), &mut client_hello)?;
        nfs_aead.seal_append(&pfs_public_key, &mut client_hello)?;
        nfs_aead.seal_append(&encode_length(padding_length - 18), &mut client_hello)?;
        nfs_aead.seal_zeros_append(padding_length - 18 - TAG_LEN, &mut client_hello)?;

        // Fragment the clientHello with the configured gaps. The first
        // fragment always carries the whole PFS key material, so the server
        // starts answering as soon as it lands. Xray then sleeps through every
        // configured gap *before* reading that answer (up to 110 ms with the
        // default schedule); here the remaining fragments are paced in the
        // background by the record layer and the handshake reads the response
        // immediately. `padding_lens[0]` is the first fragment boundary, as in
        // the reference.
        padding_lens[0] += iv_and_relays + pfs_exchange_length;
        let key_material = iv_and_relays + pfs_exchange_length;
        let first_fragment = padding_lens[0].max(key_material).min(client_hello.len());
        stream.write_all(&client_hello[..first_fragment]).await?;
        stream.flush().await?;
        let write_tail = WriteTail::new(
            client_hello,
            first_fragment,
            &padding_lens[1..],
            &padding_gaps,
        );

        // ── Server PFS key exchange (encrypted at MaxNonce) ──────────────────
        let mut encrypted_pfs = [0u8; MLKEM768_CT_LEN + X25519_LEN + TAG_LEN];
        stream.read_exact(&mut encrypted_pfs).await?;
        let server_pfs_len = nfs_aead.open_max_in_place(&mut encrypted_pfs)?;
        let server_pfs = &encrypted_pfs[..server_pfs_len];
        let mlkem_shared = mlkem_dk
            .decapsulate_slice(&server_pfs[..MLKEM768_CT_LEN])
            .map_err(|_| EncryptionError::Handshake("ML-KEM-768 decapsulation failed"))?;
        let peer_x: [u8; X25519_LEN] = server_pfs[MLKEM768_CT_LEN..MLKEM768_CT_LEN + X25519_LEN]
            .try_into()
            .expect("32-byte X25519 public key");
        let x_shared = x25519_shared(&x_secret, &peer_x)?;

        let mut pfs_key = [0u8; 64];
        pfs_key[..32].copy_from_slice(mlkem_shared.as_slice());
        pfs_key[32..].copy_from_slice(&x_shared);
        let mut united_key = [0u8; 96];
        united_key[..64].copy_from_slice(&pfs_key);
        united_key[64..].copy_from_slice(&nfs_key);

        let write_aead = Aead::new(&pfs_public_key, &united_key, use_aes);
        let mut read_aead = Aead::new(
            &server_pfs[..MLKEM768_CT_LEN + X25519_LEN],
            &united_key,
            use_aes,
        );

        // ── Ticket (0-RTT cache) and the server's padding length ─────────────
        let mut encrypted_ticket = [0u8; 32];
        stream.read_exact(&mut encrypted_ticket).await?;
        let ticket_len = read_aead.open_in_place(&mut encrypted_ticket)?;
        let ticket = &encrypted_ticket[..ticket_len];
        let seconds = decode_length(&ticket[..2]);
        if inner.seconds > 0 && seconds > 0 {
            let snapshot = {
                let mut cache = inner.cache.write().unwrap_or_else(|e| e.into_inner());
                cache.store(seconds as u32, &pfs_key, &ticket[..16]);
                cache.snapshot()
            };
            // Persist outside the cache lock: one small atomic write
            // per issued ticket, only on this first (1-RTT) dial. It is
            // queued to the background worker, never written inline on
            // the handshake task (T331 T1).
            if let (Some(store), Some((expires_unix, pfs_key, ticket))) = (&inner.store, snapshot) {
                store.enqueue_put(StoredTicket {
                    fingerprint: inner.fingerprint,
                    expires_unix,
                    last_used_ms: 0,
                    pfs_key,
                    ticket,
                });
            }
        }

        let mut encrypted_length = [0u8; 18];
        stream.read_exact(&mut encrypted_length).await?;
        let length_len = read_aead.open_in_place(&mut encrypted_length)?;
        let peer_padding = decode_length(&encrypted_length[..length_len]);

        let ticket_iv: [u8; 16] = ticket[..16].try_into().expect("16-byte ticket");
        let xor_headers = inner.xor_mode == XorMode::Random;
        let write_ctr = xor_headers.then(|| new_ctr(&united_key, &iv));
        let read_ctr = xor_headers.then(|| new_ctr(&united_key, &ticket_iv));
        let record = RecordParts {
            write_aead,
            read_aead: Some(read_aead),
            united_key,
            use_aes,
            write_ctr,
            read_ctr,
            pre_write: Vec::new(),
            peer_padding,
            reset_cache: None,
            xor_record: xor_headers,
            write_tail,
        };
        Ok((EncryptedStream::from_parts(stream, record), false))
    }
}

/// Composes the relay block of one flight into `out` (exactly
/// `inner.relays_length` bytes) and returns the long-term shared key of the
/// last relay.
///
/// This is Xray's client relay chain: each relay carries this dial's
/// ephemeral public value (an ML-KEM ciphertext or an X25519 public key),
/// XOR-masked in the non-native modes, bound to the previous relay, and
/// separated from the next one by a 32-byte hash. Writing into the caller's
/// flight buffer keeps the block to one allocation and one copy.
fn compose_relays(
    inner: &Inner,
    iv: &[u8; 16],
    out: &mut [u8],
) -> Result<[u8; X25519_LEN], EncryptionError> {
    debug_assert_eq!(out.len(), inner.relays_length);
    let mut nfs_key = [0u8; X25519_LEN];
    let mut last_ctr: Option<Aes256Ctr> = None;
    let mut pos = 0usize;
    let key_count = inner.nfs_keys.len();
    for (j, key) in inner.nfs_keys.iter().enumerate() {
        let index = match key {
            NfsKey::X25519(server) => {
                let secret = x25519_generate()?;
                let public = x25519_public(&secret);
                out[pos..pos + X25519_LEN].copy_from_slice(&public);
                nfs_key = x25519_shared(&secret, server)?;
                X25519_LEN
            }
            NfsKey::MlKem(ek) => {
                let (ciphertext, shared) = ek.encapsulate();
                out[pos..pos + MLKEM768_CT_LEN].copy_from_slice(ciphertext.as_slice());
                nfs_key.copy_from_slice(shared.as_slice());
                MLKEM768_CT_LEN
            }
        };
        if inner.xor_mode != XorMode::Native {
            // Recoverable from the client config: makes the value look
            // random to an observer without changing its meaning.
            new_ctr(&inner.nfs_keys_bytes[j], iv).apply_keystream(&mut out[pos..pos + index]);
        }
        if let Some(ctr) = last_ctr.as_mut() {
            // Bind each relay to the previous one.
            ctr.apply_keystream(&mut out[pos..pos + 32]);
        }
        if j == key_count - 1 {
            break;
        }
        let mut ctr = new_ctr(&nfs_key, iv);
        let mut hash = inner.hash32s[j + 1];
        ctr.apply_keystream(&mut hash);
        out[pos + index..pos + index + 32].copy_from_slice(&hash);
        last_ctr = Some(ctr);
        pos += index + 32;
    }
    Ok(nfs_key)
}

/// Parameters shared by the client and the reference test server when they
/// hand a completed handshake to the record layer.
pub(super) struct RecordParts {
    pub(super) write_aead: Aead,
    /// `None` means the client's 0-RTT path: the first 16 bytes from the peer
    /// are a fresh AEAD context instead of a record.
    pub(super) read_aead: Option<Aead>,
    pub(super) united_key: [u8; 96],
    pub(super) use_aes: bool,
    pub(super) write_ctr: Option<Aes256Ctr>,
    pub(super) read_ctr: Option<Aes256Ctr>,
    /// Bytes written before the first record (0-RTT clientHello / server
    /// random). They are not covered by the record-header XOR.
    pub(super) pre_write: Vec<u8>,
    /// Server padding body to read and drop before the first record.
    pub(super) peer_padding: usize,
    /// 0-RTT only: clear the cached ticket (memory and disk) if the
    /// first record fails.
    pub(super) reset_cache: Option<Arc<TicketReset>>,
    /// `random` mode: every record header is XORed with its keystream.
    pub(super) xor_record: bool,
    /// 1-RTT client only: the padding fragments that were not written before
    /// the handshake started reading. They keep their configured gaps and are
    /// drained ahead of the first record.
    pub(super) write_tail: Option<WriteTail>,
}

/// The paced remainder of the clientHello.
///
/// Xray writes every fragment (sleeping `paddingGaps` between them) and only
/// then reads the serverHello. This tail lets the handshake return as soon as
/// the serverHello is read, while the remaining padding fragments are written
/// by the record layer on its next write/flush/read, still spaced by their
/// configured gaps.
pub(super) struct WriteTail {
    /// The whole clientHello flight; the first fragment was already written.
    bytes: Vec<u8>,
    /// `(gap before this fragment, end offset into `bytes`)`.
    chunks: Vec<(Duration, usize)>,
    next: usize,
    offset: usize,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// `true` when the current chunk's gap already elapsed, so a partially
    /// written fragment resumes without sleeping twice.
    slept: bool,
}

impl WriteTail {
    /// `bytes` is the whole clientHello (moved, not copied) with `start` bytes
    /// already written; `lens` are the fragment sizes after the first one,
    /// `gaps` the configured pauses.
    fn new(bytes: Vec<u8>, start: usize, lens: &[usize], gaps: &[Duration]) -> Option<Self> {
        if start >= bytes.len() {
            // Nothing left to pace: a trailing pause has no traffic to shape.
            return None;
        }
        let mut chunks = Vec::with_capacity(lens.len() + 1);
        let mut end = start;
        for (i, &len) in lens.iter().enumerate() {
            end = end.saturating_add(len).min(bytes.len());
            chunks.push((gaps.get(i).copied().unwrap_or_default(), end));
        }
        chunks.push((
            gaps.get(lens.len()).copied().unwrap_or_default(),
            bytes.len(),
        ));
        Some(Self {
            bytes,
            chunks,
            next: 0,
            offset: start,
            sleep: None,
            slept: false,
        })
    }

    fn poll<S>(&mut self, cx: &mut Context<'_>, inner: &mut S) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        loop {
            let Some(&(gap, end)) = self.chunks.get(self.next) else {
                return Poll::Ready(Ok(()));
            };
            if self.sleep.is_none() && !self.slept && !gap.is_zero() {
                self.sleep = Some(Box::pin(tokio::time::sleep(gap)));
            }
            if let Some(sleep) = self.sleep.as_mut() {
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.sleep = None;
                self.slept = true;
            }
            while self.offset < end {
                match Pin::new(&mut *inner).poll_write(cx, &self.bytes[self.offset..end]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    Poll::Ready(Ok(n)) => self.offset += n,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            self.next += 1;
            self.slept = false;
        }
    }
}

enum ReadState {
    ServerRandom {
        buf: [u8; 16],
        pos: usize,
    },
    Padding {
        buf: Vec<u8>,
        pos: usize,
    },
    /// Waiting for a 5-byte record header at the front of the read buffer.
    Header,
    /// Waiting for the announced record body at the front of the read buffer.
    Body {
        header: [u8; 5],
        len: usize,
    },
    Ready,
}

/// Outcome of one record-layer fill step.
enum ReadStep {
    /// At least one plaintext byte was copied into the caller's buffer.
    Filled,
    /// The peer closed the connection exactly between records.
    Eof,
}

/// Read buffer size: two maximum-size record bodies fit, and a burst of
/// ordinary 8 KiB records is read with one socket call.
const READ_BUFFER: usize = 2 * MAX_RECORD_BODY;

/// Encrypted records are coalesced up to this many bytes before a write
/// syscall: a 64 KiB relay buffer leaves as one send instead of eight.
const WRITE_BATCH: usize = 64 * 1024;

/// Record-layer stream: TLS-shaped AEAD records carrying the VLESS stream.
pub struct EncryptedStream<S> {
    inner: S,
    write_aead: Aead,
    write_ctr: Option<Aes256Ctr>,
    united_key: [u8; 96],
    use_aes: bool,
    /// Encrypted bytes not yet accepted by the inner writer.
    pending: Vec<u8>,
    pending_pos: usize,
    pre_write: Vec<u8>,
    read_aead: Option<Aead>,
    read_ctr: Option<Aes256Ctr>,
    state: ReadState,
    /// Unparsed ciphertext and decrypted plaintext share this buffer:
    /// `read_start..read_end` is unparsed, `plain_start..plain_end` is
    /// decrypted and not yet handed to the caller.
    read_buf: Box<[u8]>,
    read_start: usize,
    read_end: usize,
    plain_start: usize,
    plain_end: usize,
    reset_cache: Option<Arc<TicketReset>>,
    xor_record: bool,
    first_record_ok: bool,
    /// Paced padding fragments left over from the handshake.
    tail: Option<WriteTail>,
    /// Waker of the task waiting for write readiness (T322 W1).
    write_waker: WriteWaker,
}

impl<S> EncryptedStream<S> {
    pub(super) fn from_parts(inner: S, parts: RecordParts) -> Self {
        let state = if parts.read_aead.is_none() {
            ReadState::ServerRandom {
                buf: [0u8; 16],
                pos: 0,
            }
        } else if parts.peer_padding > 0 {
            ReadState::Padding {
                buf: vec![0u8; parts.peer_padding],
                pos: 0,
            }
        } else {
            ReadState::Header
        };
        Self {
            inner,
            write_aead: parts.write_aead,
            write_ctr: parts.write_ctr,
            united_key: parts.united_key,
            use_aes: parts.use_aes,
            pending: Vec::with_capacity(5 + MAX_CHUNK + TAG_LEN),
            pending_pos: 0,
            pre_write: parts.pre_write,
            read_aead: parts.read_aead,
            read_ctr: parts.read_ctr,
            state,
            read_buf: vec![0u8; READ_BUFFER].into_boxed_slice(),
            read_start: 0,
            read_end: 0,
            plain_start: 0,
            plain_end: 0,
            reset_cache: parts.reset_cache,
            xor_record: parts.xor_record,
            first_record_ok: false,
            tail: parts.write_tail,
            write_waker: WriteWaker::default(),
        }
    }

    /// Writes the paced handshake tail, gaps included, before any record. The
    /// tail is dropped once complete.
    fn poll_tail(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        let Some(mut tail) = self.tail.take() else {
            return Poll::Ready(Ok(()));
        };
        match tail.poll(cx, &mut self.inner) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                self.tail = Some(tail);
                Poll::Pending
            }
        }
    }

    /// Returns the transport stream underneath the record layer. Bytes the
    /// record layer already read ahead (or decrypted) are dropped, so this is
    /// only for callers that own both halves and know nothing is buffered.
    pub fn into_inner(self) -> S {
        self.inner
    }

    fn invalidate_ticket(&mut self) {
        if let Some(reset) = &self.reset_cache {
            log::debug!("vless encryption: 0-RTT ticket rejected, dropping the cache");
            reset.invalidate();
        }
    }

    #[cfg(test)]
    pub(super) fn invalidate_ticket_for_test(&mut self) {
        self.invalidate_ticket();
    }

    /// Maps an I/O failure of the first response record of a 0-RTT session
    /// to the typed rejection, exactly like an undecodable header: a server
    /// that closes the connection (or resets it) instead of answering the
    /// replayed ticket has rejected it just the same (T331 T3).
    fn first_record_failure(&mut self, error: io::Error) -> io::Error {
        if self.reset_cache.is_some() && !self.first_record_ok {
            self.invalidate_ticket();
            return io::Error::new(io::ErrorKind::InvalidData, ZeroRttRejected);
        }
        error
    }

    /// Writes out buffered ciphertext.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.pending_pos < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => self.pending_pos += n,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn encrypt_record(&mut self, chunk: &[u8]) -> Result<(), EncryptionError> {
        if !self.pre_write.is_empty() {
            let prefix = std::mem::take(&mut self.pre_write);
            self.pending.extend_from_slice(&prefix);
        }
        let header_start = self.pending.len();
        let header = encode_header(chunk.len() + TAG_LEN);
        self.pending.extend_from_slice(&header);
        let exhausted = self.write_aead.is_exhausted();
        self.write_aead
            .seal_ad_append(chunk, &header, &mut self.pending)?;
        if exhausted {
            let ctx = self.pending[header_start..].to_vec();
            self.write_aead = Aead::new(&ctx, &self.united_key, self.use_aes);
        }
        if let Some(ctr) = self.write_ctr.as_mut() {
            ctr.apply_keystream(&mut self.pending[header_start..header_start + 5]);
        }
        Ok(())
    }

    /// Fills `buf` from buffered records: parses and decrypts as many records
    /// as the caller's buffer takes. `Filled` reports at least one plaintext
    /// byte written; `Eof` reports a close exactly between records; `Pending`
    /// never follows a write.
    fn poll_record(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<ReadStep>>
    where
        S: AsyncRead + Unpin,
    {
        let mut filled = false;
        loop {
            // Hand out decrypted bytes first; one record may span several calls.
            if self.plain_start < self.plain_end {
                let take = buf.remaining().min(self.plain_end - self.plain_start);
                buf.put_slice(&self.read_buf[self.plain_start..self.plain_start + take]);
                self.plain_start += take;
                filled = true;
                if self.plain_start == self.plain_end {
                    self.plain_start = 0;
                    self.plain_end = 0;
                }
                if buf.remaining() == 0 {
                    return Poll::Ready(Ok(ReadStep::Filled));
                }
                continue;
            }
            let state = std::mem::replace(&mut self.state, ReadState::Ready);
            match state {
                ReadState::Ready => self.state = ReadState::Header,
                ReadState::ServerRandom {
                    buf: mut random,
                    mut pos,
                } => match poll_fill(&mut self.inner, cx, &mut random, &mut pos) {
                    Poll::Ready(Ok(())) => {
                        // Derive the read AEAD from the 16-byte server random
                        // (0-RTT), exactly as the server does.
                        self.read_aead = Some(Aead::new(&random, &self.united_key, self.use_aes));
                        if self.xor_record {
                            self.read_ctr = Some(new_ctr(&self.united_key, &random));
                        }
                        self.state = ReadState::Header;
                    }
                    Poll::Ready(Err(err)) => {
                        return Poll::Ready(Err(self.first_record_failure(err)));
                    }
                    Poll::Pending => {
                        self.state = ReadState::ServerRandom { buf: random, pos };
                        return if filled {
                            Poll::Ready(Ok(ReadStep::Filled))
                        } else {
                            Poll::Pending
                        };
                    }
                },
                ReadState::Padding {
                    buf: mut padding,
                    mut pos,
                } => match poll_fill(&mut self.inner, cx, &mut padding, &mut pos) {
                    Poll::Ready(Ok(())) => {
                        let Some(aead) = self.read_aead.as_mut() else {
                            return Poll::Ready(Err(io::Error::other(
                                "VLESS encryption: missing padding AEAD",
                            )));
                        };
                        if aead.open(&padding).is_err() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "VLESS encryption: server padding failed to authenticate",
                            )));
                        }
                        self.state = ReadState::Header;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => {
                        self.state = ReadState::Padding { buf: padding, pos };
                        return if filled {
                            Poll::Ready(Ok(ReadStep::Filled))
                        } else {
                            Poll::Pending
                        };
                    }
                },
                ReadState::Header => {
                    match self.ensure_read(cx, 5) {
                        Poll::Ready(Ok(0)) => {
                            // Clean EOF exactly between records. Before the
                            // first record of a replayed 0-RTT session this is
                            // the same rejection as an AEAD failure: the ticket
                            // is not proven accepted, so it is dropped and the
                            // caller decides by request semantics.
                            self.state = ReadState::Header;
                            if self.reset_cache.is_some() && !self.first_record_ok {
                                self.invalidate_ticket();
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    ZeroRttRejected,
                                )));
                            }
                            return Poll::Ready(Ok(ReadStep::Eof));
                        }
                        Poll::Ready(Ok(avail)) if avail < 5 => {
                            return Poll::Ready(Err(
                                self.first_record_failure(io::ErrorKind::UnexpectedEof.into())
                            ));
                        }
                        Poll::Ready(Ok(_)) => {}
                        Poll::Ready(Err(err)) => {
                            return Poll::Ready(Err(self.first_record_failure(err)));
                        }
                        Poll::Pending => {
                            self.state = ReadState::Header;
                            return if filled {
                                Poll::Ready(Ok(ReadStep::Filled))
                            } else {
                                Poll::Pending
                            };
                        }
                    }
                    let start = self.read_start;
                    if let Some(ctr) = self.read_ctr.as_mut() {
                        ctr.apply_keystream(&mut self.read_buf[start..start + 5]);
                    }
                    let header: [u8; 5] =
                        self.read_buf[start..start + 5].try_into().expect("5 bytes");
                    let len = match decode_header(&header) {
                        Ok(len) => len,
                        Err(_) => {
                            if !self.first_record_ok && self.reset_cache.is_some() {
                                self.invalidate_ticket();
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    ZeroRttRejected,
                                )));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "VLESS encryption: undecodable record header",
                            )));
                        }
                    };
                    self.read_start += 5;
                    self.state = ReadState::Body { header, len };
                }
                ReadState::Body { header, len } => {
                    match self.ensure_read(cx, len) {
                        Poll::Ready(Ok(avail)) if avail < len => {
                            return Poll::Ready(Err(
                                self.first_record_failure(io::ErrorKind::UnexpectedEof.into())
                            ));
                        }
                        Poll::Ready(Ok(_)) => {}
                        Poll::Ready(Err(err)) => {
                            return Poll::Ready(Err(self.first_record_failure(err)));
                        }
                        Poll::Pending => {
                            self.state = ReadState::Body { header, len };
                            return if filled {
                                Poll::Ready(Ok(ReadStep::Filled))
                            } else {
                                Poll::Pending
                            };
                        }
                    }
                    let start = self.read_start;
                    let exhausted = self.read_aead.as_ref().is_some_and(Aead::is_exhausted);
                    let rekey = exhausted.then(|| {
                        let mut ctx = Vec::with_capacity(5 + len);
                        ctx.extend_from_slice(&header);
                        ctx.extend_from_slice(&self.read_buf[start..start + len]);
                        Aead::new(&ctx, &self.united_key, self.use_aes)
                    });
                    let Some(aead) = self.read_aead.as_mut() else {
                        return Poll::Ready(Err(io::Error::other(
                            "VLESS encryption: missing record AEAD",
                        )));
                    };
                    match aead
                        .open_ad_slice_in_place(&mut self.read_buf[start..start + len], &header)
                    {
                        Ok(plain_len) => {
                            if let Some(next) = rekey {
                                self.read_aead = Some(next);
                            }
                            self.first_record_ok = true;
                            self.read_start += len;
                            self.plain_start = start;
                            self.plain_end = start + plain_len;
                            self.state = ReadState::Header;
                        }
                        Err(err) => {
                            if !self.first_record_ok {
                                self.invalidate_ticket();
                                if self.reset_cache.is_some() {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        ZeroRttRejected,
                                    )));
                                }
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                err.to_string(),
                            )));
                        }
                    }
                }
            }
        }
    }

    /// Makes at least `need` unparsed bytes available in `read_buf`, reading
    /// the transport in large chunks. A short return means EOF. `Pending`
    /// only when the transport would block.
    fn ensure_read(&mut self, cx: &mut Context<'_>, need: usize) -> Poll<io::Result<usize>>
    where
        S: AsyncRead + Unpin,
    {
        loop {
            let avail = self.read_end - self.read_start;
            if avail >= need {
                return Poll::Ready(Ok(avail));
            }
            // Plaintext is always fully handed out before parsing resumes,
            // so unparsed bytes can move to the front of the buffer. Only do
            // it when the tail cannot take the bytes we still need: parsing
            // walks forward through several records between moves.
            debug_assert_eq!(self.plain_start, self.plain_end);
            let missing = need - avail;
            if self.read_buf.len() - self.read_end < missing && self.read_start > 0 {
                self.read_buf.copy_within(self.read_start..self.read_end, 0);
                self.read_end -= self.read_start;
                self.read_start = 0;
            }
            if self.read_end == self.read_buf.len() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VLESS encryption: record exceeds the read buffer",
                )));
            }
            let mut read = ReadBuf::new(&mut self.read_buf[self.read_end..]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) => {
                    let n = read.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(avail));
                    }
                    self.read_end += n;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> AsyncRead for EncryptedStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // A partially written record (and the paced handshake tail) must keep
        // moving while the caller only reads: the server will not answer
        // before it has seen the client's padding. A pending gap does not
        // block the read; the sleep waker wakes this task and the tail
        // continues on the next poll.
        //
        // The write side has one waker slot, so this work runs under the
        // parked writer's waker, never the reader's (T322 W1).
        let writer = self.write_waker.poll_waker(cx);
        let mut uplink_cx = Context::from_waker(&writer);
        if self.tail.is_some() {
            match self.poll_tail(&mut uplink_cx) {
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                // The tail is gone: a writer parked on it must be told.
                Poll::Ready(Ok(())) => self.write_waker.wake(),
                Poll::Pending => {}
            }
        }
        if !self.pending.is_empty() {
            match self.poll_drain(&mut uplink_cx) {
                // The queued record went out under the writer's waker, so
                // its registration is gone: wake it explicitly.
                Poll::Ready(Ok(())) => self.write_waker.wake(),
                Poll::Ready(Err(_)) | Poll::Pending => {}
            }
        }
        let mut filled = false;
        loop {
            match self.poll_record(cx, buf) {
                Poll::Ready(Ok(ReadStep::Filled)) => {
                    filled = true;
                    if buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
                // EOF on a record boundary, or a short read: the untouched
                // buffer is only reported once every decrypted byte was
                // handed out.
                Poll::Ready(Ok(ReadStep::Eof)) => return Poll::Ready(Ok(())),
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {
                    return if filled {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
    }
}

impl<S> AsyncWrite for EncryptedStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_waker.register(cx);
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Fragment order on the wire: handshake padding, then records.
        ready!(self.poll_tail(cx))?;
        // Finish an oversized batch before accepting more plaintext; a small
        // one keeps accumulating so consecutive records share one write.
        if self.pending.len() - self.pending_pos >= WRITE_BATCH {
            ready!(self.poll_drain(cx))?;
        }
        let chunk = &buf[..buf.len().min(MAX_CHUNK)];
        self.encrypt_record(chunk)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        // The plaintext is accepted: the encrypted records may still be
        // partially buffered and are drained by `poll_flush`, the next
        // `poll_write`, or `poll_read`. A short write ends the caller's burst
        // (a request header, a mux frame), so it is drained right away to
        // keep latency independent of the flush.
        if (chunk.len() < MAX_CHUNK || self.pending.len() - self.pending_pos >= WRITE_BATCH)
            && let Poll::Ready(Err(err)) = self.poll_drain(cx)
        {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_waker.register(cx);
        ready!(self.poll_tail(cx))?;
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_waker.register(cx);
        ready!(self.poll_tail(cx))?;
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Reads into `buf` until it is full; `UnexpectedEof` on a short read.
fn poll_fill<S>(
    inner: &mut S,
    cx: &mut Context<'_>,
    buf: &mut [u8],
    pos: &mut usize,
) -> Poll<io::Result<()>>
where
    S: AsyncRead + Unpin,
{
    while *pos < buf.len() {
        let mut read = ReadBuf::new(&mut buf[*pos..]);
        match Pin::new(&mut *inner).poll_read(cx, &mut read) {
            Poll::Ready(Ok(())) => {
                let n = read.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                *pos += n;
            }
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        }
    }
    Poll::Ready(Ok(()))
}

/// Whether the CPU has AES-GCM hardware acceleration, mirroring Go's
/// `HasAESGCMHardwareSupport` (which drives the AES-vs-ChaCha choice). The
/// server flips its own guess if the first record fails to open, so a wrong
/// answer costs one record.
fn has_aes_hardware() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        // Go requires AES *and* PMULL; without PMULL, GHASH runs in software
        // and ChaCha20-Poly1305 is the faster choice.
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::super::aead::random_fill;
    use super::*;

    #[test]
    fn aes_hardware_probe_is_stable() {
        assert_eq!(has_aes_hardware(), has_aes_hardware());
    }

    #[test]
    fn decoded_header_holds_for_our_records() {
        assert_eq!(
            decode_header(&encode_header(MAX_CHUNK + TAG_LEN)).unwrap(),
            8208
        );
    }

    #[test]
    fn random_arrays_differ() {
        let a: [u8; 16] = random_array().unwrap();
        let b: [u8; 16] = random_array().unwrap();
        assert_ne!(a, b);
        let mut buf = [0u8; 4];
        random_fill(&mut buf).unwrap();
    }

    /// A split `EncryptedStream`: the reader drains the queued record while the
    /// writer is parked. Draining under the reader's waker overwrites the
    /// writer's only registration, so the writer sleeps forever (T322 W1).
    #[tokio::test]
    async fn read_path_drain_keeps_the_writers_waker_on_split() {
        use std::time::Duration;

        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, split};

        use crate::test_util::{GatedStream, ParkProbe, wait_until};

        let plaintext = b"server response";
        let key = b"record key";
        let header = encode_header(plaintext.len() + TAG_LEN);
        let mut record = header.to_vec();
        Aead::new(b"read ctx", key, true)
            .seal_ad_append(plaintext, &header, &mut record)
            .expect("seal response record");
        let gated = GatedStream::new(1024, record);
        let gate = gated.clone();
        let mut united_key = [0u8; 96];
        united_key[..key.len()].copy_from_slice(key);
        let parts = RecordParts {
            write_aead: Aead::new(b"write ctx", key, true),
            read_aead: Some(Aead::new(b"read ctx", key, true)),
            united_key,
            use_aes: true,
            write_ctr: None,
            read_ctr: None,
            pre_write: Vec::new(),
            peer_padding: 0,
            reset_cache: None,
            xor_record: false,
            write_tail: None,
        };
        let stream = EncryptedStream::from_parts(gated, parts);
        let (mut read_half, write_half) = split(stream);
        let (write_half, parked) = ParkProbe::new(write_half);

        let writer_gate = gate.clone();
        let writer = tokio::spawn(async move {
            let mut write_half = write_half;
            write_half
                .write_all(&vec![0x5a; 512 * 1024])
                .await
                .expect("writer");
            writer_gate.writer_done();
        });
        // The writer must be parked before the reader polls: only then does
        // the reader's drain overwrite the writer's registration.
        wait_until(
            || {
                parked.load(std::sync::atomic::Ordering::SeqCst)
                    && gate.accepted() >= gate.limit()
                    && gate.write_waker().is_some()
            },
            "the writer to park",
        )
        .await;
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; plaintext.len()];
            read_half.read_exact(&mut buf).await.expect("reader");
            buf
        });
        wait_until(|| gate.read_waker().is_some(), "the reader to park").await;
        gate.open();
        tokio::time::timeout(Duration::from_secs(5), async {
            writer.await.expect("writer task");
            assert_eq!(reader.await.expect("reader task"), plaintext);
        })
        .await
        .expect("the read-path drain must keep the writer's waker");
    }
}
