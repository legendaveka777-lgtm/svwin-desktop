//! Record-layer AEAD, BLAKE3 key derivation, TLS-record framing and padding.
//!
//! The wire format mirrors Xray-core `proxy/vless/encryption/common.go`
//! (MPL-2.0) by behaviour only. The BLAKE3 byte-context helper in
//! [`blake3_ctx`] is adapted from the MIT-licensed meow-rs implementation
//! (`meow-proxy/src/vless/encryption/aead.rs`): `blake3::derive_key` accepts
//! only `&str` contexts, while this protocol passes raw IVs, keys and whole
//! records as the context.

use std::time::Duration;

use aws_lc_rs::aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use ctr::cipher::KeyIvInit;

use super::EncryptionError;

/// X25519 public key / shared-secret length.
pub(super) const X25519_LEN: usize = 32;
/// ML-KEM-768 encapsulation-key length.
pub(super) const MLKEM768_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext ("encapsulated key") length.
pub(super) const MLKEM768_CT_LEN: usize = 1088;
/// AEAD tag length shared by AES-256-GCM and ChaCha20-Poly1305.
pub(super) const TAG_LEN: usize = 16;
/// Maximum plaintext bytes in one record (Xray `common.go`).
pub(super) const MAX_CHUNK: usize = 8192;
/// Maximum accepted encrypted record body (TLS 1.3 limit).
pub(super) const MAX_RECORD_BODY: usize = 16_640;

/// The explicit all-`0xFF` nonce the handshake uses at fixed positions.
const MAX_NONCE: [u8; 12] = [0xFF; 12];

/// AES-256-CTR with a 128-bit big-endian counter, matching Go's
/// `cipher.NewCTR(aes.NewCipher(k), iv)`.
pub(super) type Aes256Ctr = ctr::Ctr128BE<aes_gcm::aes::Aes256>;

/// `NewCTR(key, iv)` — AES-256-CTR keyed by `DeriveKey("VLESS", key)`.
pub(super) fn new_ctr(key: &[u8], iv: &[u8; 16]) -> Aes256Ctr {
    let k = blake3::derive_key("VLESS", key);
    Aes256Ctr::new((&k).into(), iv.into())
}

/// A fresh X25519 private key from the OS random source.
///
/// The scalar is 32 random bytes, exactly what `x25519-dalek`'s
/// `StaticSecret::from` used and what RFC 7748 §5 recommends; X25519 clamps it
/// internally. `PrivateKey::generate` would draw and parse the same bytes
/// through an EVP keygen, which costs ~12 µs here versus ~0 for the parse.
pub(super) fn x25519_generate() -> Result<PrivateKey, EncryptionError> {
    let bytes = random_array::<X25519_LEN>()?;
    PrivateKey::from_private_key(&X25519, &bytes)
        .map_err(|_| EncryptionError::Handshake("X25519 key generation failed"))
}

/// The 32-byte RFC 7748 public key of `secret`.
pub(super) fn x25519_public(secret: &PrivateKey) -> [u8; X25519_LEN] {
    let public = secret
        .compute_public_key()
        .expect("X25519 public key derivation");
    let mut bytes = [0u8; X25519_LEN];
    bytes.copy_from_slice(public.as_ref());
    bytes
}

/// X25519 agreement that rejects non-contributory (low-order) peer keys.
///
/// `aws-lc-rs` rejects most low-order points itself (the EVP derive fails);
/// the explicit all-zero check keeps the guarantee independent of the
/// backend's error path. A zero secret would turn the relay key into a
/// publicly computable value, so a peer that sends a low-order point must
/// fail the handshake.
pub(super) fn x25519_shared(
    secret: &PrivateKey,
    peer: &[u8; X25519_LEN],
) -> Result<[u8; X25519_LEN], EncryptionError> {
    agreement::agree(
        secret,
        UnparsedPublicKey::new(&X25519, peer),
        EncryptionError::Handshake("X25519 agreement failed (low-order or invalid peer key)"),
        |shared| {
            if shared.iter().all(|&byte| byte == 0) {
                return Err(EncryptionError::Handshake(
                    "X25519 shared secret is all zero (low-order public key)",
                ));
            }
            let mut out = [0u8; X25519_LEN];
            out.copy_from_slice(shared);
            Ok(out)
        },
    )
}

/// BLAKE3-256 hash — Go's `blake3.Sum256`.
pub(super) fn blake3_sum256(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// `NewAEAD(ctx, key, useAES)` key derivation: `blake3.DeriveKey(k, ctx, key)`.
fn derive_key(ctx: &[u8], key_material: &[u8]) -> [u8; 32] {
    use blake3::hazmat::HasherExt;
    let context_key = blake3_ctx::context_key(ctx);
    let mut hasher = blake3::Hasher::new_from_context_key(&context_key);
    hasher.update(key_material);
    *hasher.finalize().as_bytes()
}

/// `hash_derive_key_context` over arbitrary bytes.
///
/// Adapted from meow-rs (`meow-proxy/src/vless/encryption/aead.rs`, MIT).
/// Reproduces the crate's `DeriveKeyContext` tree hash; the test module
/// checks it against `blake3::derive_key` for every UTF-8 context length.
mod blake3_ctx {
    const CHUNK_LEN: usize = 1024;
    const BLOCK_LEN: usize = 64;
    const IV: [u32; 8] = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB,
        0x5BE0CD19,
    ];
    const MSG_SCHEDULE: [[usize; 16]; 7] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
        [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
        [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
        [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
        [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
        [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
    ];
    const CHUNK_START: u8 = 1;
    const CHUNK_END: u8 = 1 << 1;
    const PARENT: u8 = 1 << 2;
    const ROOT: u8 = 1 << 3;
    const DERIVE_KEY_CONTEXT: u8 = 1 << 5;

    #[inline(always)]
    fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(x);
        state[d] = (state[d] ^ state[a]).rotate_right(16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(12);
        state[a] = state[a].wrapping_add(state[b]).wrapping_add(y);
        state[d] = (state[d] ^ state[a]).rotate_right(8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = (state[b] ^ state[c]).rotate_right(7);
    }

    /// One round with a compile-time schedule index: every message word
    /// access becomes a constant, so the round inlines without bounds
    /// checks.
    #[inline(always)]
    fn round<const R: usize>(state: &mut [u32; 16], msg: &[u32; 16]) {
        let schedule = MSG_SCHEDULE[R];
        g(state, 0, 4, 8, 12, msg[schedule[0]], msg[schedule[1]]);
        g(state, 1, 5, 9, 13, msg[schedule[2]], msg[schedule[3]]);
        g(state, 2, 6, 10, 14, msg[schedule[4]], msg[schedule[5]]);
        g(state, 3, 7, 11, 15, msg[schedule[6]], msg[schedule[7]]);
        g(state, 0, 5, 10, 15, msg[schedule[8]], msg[schedule[9]]);
        g(state, 1, 6, 11, 12, msg[schedule[10]], msg[schedule[11]]);
        g(state, 2, 7, 8, 13, msg[schedule[12]], msg[schedule[13]]);
        g(state, 3, 4, 9, 14, msg[schedule[14]], msg[schedule[15]]);
    }

    fn compress(
        cv: [u32; 8],
        block: &[u8; BLOCK_LEN],
        counter: u64,
        block_len: u8,
        flags: u8,
    ) -> [u32; 8] {
        let mut words = [0u32; 16];
        for (word, chunk) in words.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
        }
        let mut state = [
            cv[0],
            cv[1],
            cv[2],
            cv[3],
            cv[4],
            cv[5],
            cv[6],
            cv[7],
            IV[0],
            IV[1],
            IV[2],
            IV[3],
            counter as u32,
            (counter >> 32) as u32,
            u32::from(block_len),
            u32::from(flags),
        ];
        round::<0>(&mut state, &words);
        round::<1>(&mut state, &words);
        round::<2>(&mut state, &words);
        round::<3>(&mut state, &words);
        round::<4>(&mut state, &words);
        round::<5>(&mut state, &words);
        round::<6>(&mut state, &words);
        let mut out = [0u32; 8];
        for (i, word) in out.iter_mut().enumerate() {
            *word = state[i] ^ state[i + 8];
        }
        out
    }

    fn words_to_bytes(words: [u32; 8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *bytes = word.to_le_bytes();
        }
        out
    }

    /// Left subtree length of the BLAKE3 tree for `input_len` bytes: the
    /// largest power-of-two number of chunks strictly below the total.
    fn left_subtree_len(input_len: usize) -> usize {
        debug_assert!(input_len > CHUNK_LEN);
        let chunks = input_len.div_ceil(CHUNK_LEN) as u64;
        let left_chunks = 1u64 << (63 - (chunks - 1).leading_zeros());
        (left_chunks as usize * CHUNK_LEN).min(input_len)
    }

    /// CV of one chunk: every block folded, the last one with `CHUNK_END`.
    fn chunk_cv(chunk: &[u8], counter: u64) -> [u32; 8] {
        let blocks = chunk.len().div_ceil(BLOCK_LEN).max(1);
        let mut cv = IV;
        for i in 0..blocks {
            let start = i * BLOCK_LEN;
            let end = (start + BLOCK_LEN).min(chunk.len());
            let mut block = [0u8; BLOCK_LEN];
            block[..end - start].copy_from_slice(&chunk[start..end]);
            let mut flags = DERIVE_KEY_CONTEXT;
            if i == 0 {
                flags |= CHUNK_START;
            }
            if i + 1 == blocks {
                flags |= CHUNK_END;
            }
            cv = compress(cv, &block, counter, (end - start) as u8, flags);
        }
        cv
    }

    /// Non-root CV of a subtree, following the spec's recursive split.
    fn subtree_cv(input: &[u8], counter: u64) -> [u32; 8] {
        if input.len() <= CHUNK_LEN {
            return chunk_cv(input, counter);
        }
        let left_len = left_subtree_len(input.len());
        let left = subtree_cv(&input[..left_len], counter);
        let right = subtree_cv(&input[left_len..], counter + (left_len / CHUNK_LEN) as u64);
        parent_cv(left, right)
    }

    fn parent_cv(left: [u32; 8], right: [u32; 8]) -> [u32; 8] {
        let mut block = [0u8; BLOCK_LEN];
        block[..32].copy_from_slice(&words_to_bytes(left));
        block[32..].copy_from_slice(&words_to_bytes(right));
        compress(IV, &block, 0, BLOCK_LEN as u8, DERIVE_KEY_CONTEXT | PARENT)
    }

    /// `hash_derive_key_context` over arbitrary bytes: the BLAKE3 tree of the
    /// context under the derive-key-context flag, without any allocation.
    pub(super) fn context_key(ctx: &[u8]) -> [u8; 32] {
        if ctx.len() <= CHUNK_LEN {
            // One chunk: the root is its final block, compressed with ROOT.
            let blocks = ctx.len().div_ceil(BLOCK_LEN).max(1);
            let mut cv = IV;
            for i in 0..blocks - 1 {
                let mut block = [0u8; BLOCK_LEN];
                block.copy_from_slice(&ctx[i * BLOCK_LEN..(i + 1) * BLOCK_LEN]);
                let flags = DERIVE_KEY_CONTEXT | if i == 0 { CHUNK_START } else { 0 };
                cv = compress(cv, &block, 0, BLOCK_LEN as u8, flags);
            }
            let tail = &ctx[(blocks - 1) * BLOCK_LEN..];
            let mut block = [0u8; BLOCK_LEN];
            block[..tail.len()].copy_from_slice(tail);
            let flags =
                DERIVE_KEY_CONTEXT | CHUNK_END | ROOT | if blocks == 1 { CHUNK_START } else { 0 };
            return words_to_bytes(compress(cv, &block, 0, tail.len() as u8, flags));
        }
        // Several chunks: the root is the parent of the two top subtrees.
        let left_len = left_subtree_len(ctx.len());
        let left = subtree_cv(&ctx[..left_len], 0);
        let right = subtree_cv(&ctx[left_len..], (left_len / CHUNK_LEN) as u64);
        let mut block = [0u8; BLOCK_LEN];
        block[..32].copy_from_slice(&words_to_bytes(left));
        block[32..].copy_from_slice(&words_to_bytes(right));
        words_to_bytes(compress(
            IV,
            &block,
            0,
            BLOCK_LEN as u8,
            DERIVE_KEY_CONTEXT | PARENT | ROOT,
        ))
    }
}

/// AES-256-GCM or ChaCha20-Poly1305, selected exactly like Xray. Both are
/// backed by `aws-lc-rs`: 4.2× / 2.2× faster than the RustCrypto record
/// implementations on this project's hardware (docs/research/vless-encryption.md).
enum Cipher {
    Aes(LessSafeKey),
    ChaCha(LessSafeKey),
}

/// A record-layer AEAD with its own 12-byte big-endian nonce counter,
/// mirroring Go's `encryption.AEAD`.
///
/// `aws-lc-rs` never generates or increments the nonce: the counter stays
/// under our control so the `MaxNonce` / rekey sequence matches the wire
/// format byte for byte.
pub(super) struct Aead {
    cipher: Cipher,
    nonce: [u8; 12],
}

impl Aead {
    /// `NewAEAD(ctx, key, useAES)`.
    pub(super) fn new(ctx: &[u8], key: &[u8], use_aes: bool) -> Self {
        let k = derive_key(ctx, key);
        let algorithm = if use_aes {
            &AES_256_GCM
        } else {
            &CHACHA20_POLY1305
        };
        let key = UnboundKey::new(algorithm, &k).expect("AEAD key is 32 bytes");
        let cipher = if use_aes {
            Cipher::Aes(LessSafeKey::new(key))
        } else {
            Cipher::ChaCha(LessSafeKey::new(key))
        };
        Self {
            cipher,
            nonce: [0u8; 12],
        }
    }

    fn key(&self) -> &LessSafeKey {
        match &self.cipher {
            Cipher::Aes(key) | Cipher::ChaCha(key) => key,
        }
    }

    fn increment_nonce(&mut self) {
        for i in 0..12 {
            let idx = 11 - i;
            self.nonce[idx] = self.nonce[idx].wrapping_add(1);
            if self.nonce[idx] != 0 {
                break;
            }
        }
    }

    /// `true` when the counter reached the maximum nonce: the next record
    /// re-keys from its own `header || ciphertext`.
    pub(super) fn is_exhausted(&self) -> bool {
        self.nonce == MAX_NONCE
    }

    /// Seal a whole message into a fresh buffer. Only the reference server
    /// and the tests use it now; the client seals in place.
    #[cfg_attr(not(any(test, feature = "bench-server")), allow(dead_code))]
    fn encrypt(
        &self,
        nonce: &[u8; 12],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, EncryptionError> {
        let mut out = plaintext.to_vec();
        self.key()
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                &mut out,
            )
            .map_err(|_| EncryptionError::Crypto("AEAD seal failed"))?;
        Ok(out)
    }

    fn decrypt(
        &self,
        nonce: &[u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, EncryptionError> {
        let mut out = ciphertext.to_vec();
        let len = self
            .key()
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                &mut out,
            )
            .map_err(|_| EncryptionError::Crypto("AEAD open failed"))?
            .len();
        out.truncate(len);
        Ok(out)
    }

    /// Seal without associated data, consuming the next nonce. Only the
    /// reference server and the tests use it now; the client seals in place.
    #[cfg_attr(not(any(test, feature = "bench-server")), allow(dead_code))]
    pub(super) fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        self.increment_nonce();
        let nonce = self.nonce;
        self.encrypt(&nonce, plaintext, &[])
    }

    /// Seal a record with its 5-byte header as associated data, appending the
    /// ciphertext (and tag) to `out`.
    pub(super) fn seal_ad_append(
        &mut self,
        plaintext: &[u8],
        aad: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), EncryptionError> {
        self.increment_nonce();
        let start = out.len();
        out.extend_from_slice(plaintext);
        // Seal the plaintext already appended to `out`, so a record costs one
        // copy and no intermediate allocation.
        let tag = self
            .key()
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(self.nonce),
                Aad::from(aad),
                &mut out[start..],
            )
            .map_err(|_| EncryptionError::Crypto("AEAD seal failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    /// Open without associated data, consuming the next nonce.
    pub(super) fn open(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        self.increment_nonce();
        let nonce = self.nonce;
        self.decrypt(&nonce, ciphertext, &[])
    }

    /// Open a record in place over a slice (its trailing tag is removed),
    /// consuming the next nonce. Returns the plaintext length, so a buffered
    /// reader can decrypt inside its own buffer without moving the record.
    pub(super) fn open_ad_slice_in_place(
        &mut self,
        ciphertext: &mut [u8],
        aad: &[u8],
    ) -> Result<usize, EncryptionError> {
        self.increment_nonce();
        let len = self
            .key()
            .open_in_place(
                Nonce::assume_unique_for_key(self.nonce),
                Aad::from(aad),
                ciphertext,
            )
            .map_err(|_| EncryptionError::Crypto("AEAD open failed"))?
            .len();
        Ok(len)
    }

    /// Open a record in place (its trailing tag is removed), consuming the
    /// next nonce.
    #[cfg(test)]
    pub(super) fn open_ad_in_place(
        &mut self,
        ciphertext: &mut Vec<u8>,
        aad: &[u8],
    ) -> Result<(), EncryptionError> {
        self.increment_nonce();
        let len = self
            .key()
            .open_in_place(
                Nonce::assume_unique_for_key(self.nonce),
                Aad::from(aad),
                ciphertext.as_mut_slice(),
            )
            .map_err(|_| EncryptionError::Crypto("AEAD open failed"))?
            .len();
        ciphertext.truncate(len);
        Ok(())
    }

    /// Seal at the explicit all-`0xFF` nonce without touching the counter.
    /// Only the (test) server uses it for `serverHello`.
    #[cfg(any(test, feature = "bench-server"))]
    pub(super) fn seal_max(&self, plaintext: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        self.encrypt(&MAX_NONCE, plaintext, &[])
    }

    /// Open at the explicit all-`0xFF` nonce in place: returns the plaintext
    /// length, the plaintext being the prefix of `buf`.
    pub(super) fn open_max_in_place(&self, buf: &mut [u8]) -> Result<usize, EncryptionError> {
        self.key()
            .open_in_place(Nonce::assume_unique_for_key(MAX_NONCE), Aad::empty(), buf)
            .map(|plaintext| plaintext.len())
            .map_err(|_| EncryptionError::Crypto("AEAD open failed"))
    }

    /// Open in place, consuming the next nonce: returns the plaintext length.
    pub(super) fn open_in_place(&mut self, buf: &mut [u8]) -> Result<usize, EncryptionError> {
        self.increment_nonce();
        let nonce = self.nonce;
        self.key()
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), buf)
            .map(|plaintext| plaintext.len())
            .map_err(|_| EncryptionError::Crypto("AEAD open failed"))
    }

    /// Seal without associated data, appending ciphertext and tag to `out`.
    pub(super) fn seal_append(
        &mut self,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), EncryptionError> {
        self.seal_ad_append(plaintext, &[], out)
    }

    /// Seal `len` zero bytes without materialising them: the zeros are written
    /// straight into `out` and sealed in place.
    pub(super) fn seal_zeros_append(
        &mut self,
        len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), EncryptionError> {
        self.increment_nonce();
        let start = out.len();
        out.resize(start + len, 0);
        let tag = self
            .key()
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(self.nonce),
                Aad::empty(),
                &mut out[start..],
            )
            .map_err(|_| EncryptionError::Crypto("AEAD seal failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }
}

// ─── Length / header framing (`common.go`) ───────────────────────────────────

/// `EncodeLength(l)` — 2-byte big-endian.
pub(super) fn encode_length(l: usize) -> [u8; 2] {
    [(l >> 8) as u8, l as u8]
}

/// `DecodeLength(b)` — 2-byte big-endian.
pub(super) fn decode_length(b: &[u8]) -> usize {
    ((b[0] as usize) << 8) | (b[1] as usize)
}

/// `EncodeHeader(h, l)` — a fake TLS 1.3 application-data record header.
pub(super) fn encode_header(l: usize) -> [u8; 5] {
    [23, 3, 3, (l >> 8) as u8, l as u8]
}

/// `DecodeHeader(h)` — the record body length (`17..=16640`) or an error.
pub(super) fn decode_header(h: &[u8; 5]) -> Result<usize, EncryptionError> {
    let mut l = ((h[3] as usize) << 8) | (h[4] as usize);
    if h[0] != 23 || h[1] != 3 || h[2] != 3 {
        l = 0;
    }
    if !(17..=MAX_RECORD_BODY).contains(&l) {
        return Err(EncryptionError::Record("invalid record header"));
    }
    Ok(l)
}

// ─── Padding (`ParsePadding` / `CreatPadding`) ───────────────────────────────

/// Maximum cumulative padding gap. Xray itself does not cap this; a dial that
/// sleeps for a provider-supplied day is a hang, so cap at one minute.
const MAX_PADDING_GAP_MS: u64 = 60_000;

/// Alternating length and gap triples from the `encryption` string.
#[derive(Clone, Debug, Default)]
pub(super) struct Padding {
    pub(super) lens: Vec<[u32; 3]>,
    pub(super) gaps: Vec<[u32; 3]>,
}

/// `ParsePadding` — `100-111-1111.75-0-111.50-0-3333` (or empty).
pub(super) fn parse_padding(padding: &str) -> Result<Padding, EncryptionError> {
    let mut out = Padding::default();
    if padding.is_empty() {
        return Ok(out);
    }
    let mut max_len: u64 = 0;
    let mut max_gap: u64 = 0;
    for (i, item) in padding.split('.').enumerate() {
        let parts: Vec<&str> = item.split('-').collect();
        if parts.len() < 3 || parts[0].is_empty() || parts[1].is_empty() || parts[2].is_empty() {
            return Err(EncryptionError::Config(format!(
                "invalid padding length/gap parameter: {item}"
            )));
        }
        let mut y = [0u32; 3];
        for (slot, part) in y.iter_mut().zip(&parts) {
            *slot = part
                .parse::<u32>()
                .map_err(|_| EncryptionError::Config(format!("invalid padding number: {part}")))?;
        }
        if i == 0 && (y[0] < 100 || y[1] < 18 + 17 || y[2] < 18 + 17) {
            return Err(EncryptionError::Config(
                "first padding length must not be smaller than 35".into(),
            ));
        }
        if i % 2 == 0 {
            out.lens.push(y);
            max_len = max_len.saturating_add(u64::from(y[1].max(y[2])));
        } else {
            out.gaps.push(y);
            max_gap = max_gap.saturating_add(u64::from(y[1].max(y[2])));
        }
    }
    if max_len > 18 + 65_535 {
        return Err(EncryptionError::Config(
            "total padding length must not be larger than 65553".into(),
        ));
    }
    if max_gap > MAX_PADDING_GAP_MS {
        return Err(EncryptionError::Config(format!(
            "total padding gap must not be larger than {MAX_PADDING_GAP_MS} ms"
        )));
    }
    Ok(out)
}

/// `CreatPadding` — samples concrete padding lengths and inter-fragment gaps.
///
/// Exact random values need not match Go: the padding is random and its length
/// is signalled to the peer via an encrypted prefix, so any in-range sample
/// interoperates.
pub(super) fn create_padding(
    padding: &Padding,
) -> Result<(usize, Vec<usize>, Vec<Duration>), EncryptionError> {
    let default_lens = [[100u32, 111, 1111], [50, 0, 3333]];
    let default_gaps = [[75u32, 0, 111]];
    let lens_spec = if padding.lens.is_empty() {
        &default_lens[..]
    } else {
        &padding.lens
    };
    let gaps_spec = if padding.lens.is_empty() {
        &default_gaps[..]
    } else {
        &padding.gaps
    };

    let mut lens = Vec::with_capacity(lens_spec.len());
    let mut length = 0usize;
    for y in lens_spec {
        let mut l = 0u32;
        if u64::from(y[0]) >= rand_between(0, 100)? {
            l = rand_between(u64::from(y[1]), u64::from(y[2]) + 1)? as u32;
        }
        lens.push(l as usize);
        length += l as usize;
    }
    let mut gaps = Vec::with_capacity(gaps_spec.len());
    for y in gaps_spec {
        let mut g = 0u32;
        if u64::from(y[0]) >= rand_between(0, 100)? {
            g = rand_between(u64::from(y[1]), u64::from(y[2]) + 1)? as u32;
        }
        gaps.push(Duration::from_millis(u64::from(g)));
    }
    Ok((length, lens, gaps))
}

/// `crypto.RandBetween(from, to)` — a uniform sample in `[from, to)`.
fn rand_between(from: u64, to: u64) -> Result<u64, EncryptionError> {
    if to <= from {
        return Ok(from);
    }
    let span = to - from;
    let mut raw = [0u8; 8];
    random_fill(&mut raw)?;
    Ok(from + u64::from_le_bytes(raw) % span)
}

/// Fills `buf` from the OS random generator.
pub(super) fn random_fill(buf: &mut [u8]) -> Result<(), EncryptionError> {
    getrandom::fill(buf).map_err(EncryptionError::Random)
}

/// A random array of `N` bytes.
pub(super) fn random_array<const N: usize>() -> Result<[u8; N], EncryptionError> {
    let mut buf = [0u8; N];
    random_fill(&mut buf)?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{Aead as _, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit as _};
    use chacha20poly1305::ChaCha20Poly1305;
    use ctr::cipher::StreamCipher as _;

    #[test]
    fn byte_context_derive_matches_str_derive_key() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        // Every length up to the first few chunks (so every tree shape and
        // block boundary is hit) plus the real record/rekey sizes.
        for len in (0..=4096).chain([7168, 8192, 15360, 16645]) {
            // ASCII only, so the context is valid UTF-8 by construction.
            let ctx: String = (0..len)
                .map(|_| char::from((next() % 95) as u8 + 32))
                .collect();
            let material: Vec<u8> = (0..64).map(|_| next() as u8).collect();
            assert_eq!(
                derive_key(ctx.as_bytes(), &material),
                blake3::derive_key(&ctx, &material),
                "context length {len}"
            );
        }
    }

    #[test]
    fn byte_context_derive_accepts_non_utf8() {
        let a = derive_key(&[0xFF; 32], b"key");
        let b = derive_key(&[0xFE; 32], b"key");
        assert_ne!(a, b);
        let _ = derive_key(&vec![0x80u8; 16 * 1024 + 7], b"key");
    }

    #[test]
    fn nonce_increments_big_endian_and_wraps() {
        let mut aead = Aead::new(b"ctx", b"key", true);
        assert_eq!(aead.nonce, [0u8; 12]);
        aead.increment_nonce();
        assert_eq!(aead.nonce[11], 1);
        aead.nonce = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF];
        aead.increment_nonce();
        assert_eq!(aead.nonce, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
        aead.nonce = MAX_NONCE;
        assert!(aead.is_exhausted());
        aead.increment_nonce();
        assert_eq!(aead.nonce, [0u8; 12]);
        assert!(!aead.is_exhausted());
    }

    #[test]
    fn aead_round_trip_both_ciphers() {
        let header = encode_header(27);
        for use_aes in [true, false] {
            let mut enc = Aead::new(b"iv", b"key", use_aes);
            let mut dec = Aead::new(b"iv", b"key", use_aes);
            let mut ct = Vec::new();
            enc.seal_ad_append(b"hello record", &header, &mut ct)
                .unwrap();
            let mut got = ct.clone();
            dec.open_ad_in_place(&mut got, &header).unwrap();
            assert_eq!(got, b"hello record");

            let sealed = enc.seal(b"plain").unwrap();
            assert_eq!(dec.open(&sealed).unwrap(), b"plain");
        }
        assert!(Aead::new(b"iv", b"key", true).open(b"garbage").is_err());
    }

    /// Records must open with an independently keyed RustCrypto AEAD: this
    /// pins key derivation, nonce counting and AAD handling to the wire format
    /// instead of only to our own implementation on both ends.
    #[test]
    fn records_interoperate_with_independent_aead() {
        let (ctx, key, header) = (b"iv".as_slice(), b"key".as_slice(), encode_header(27));
        let k = derive_key(ctx, key);
        let counter = |n: u8| {
            let mut nonce = [0u8; 12];
            nonce[11] = n;
            nonce
        };
        for use_aes in [true, false] {
            let seal = |nonce: [u8; 12], msg: &[u8], aad: &[u8]| -> Vec<u8> {
                let payload = Payload { msg, aad };
                if use_aes {
                    Aes256Gcm::new_from_slice(&k)
                        .unwrap()
                        .encrypt(&aes_gcm::Nonce::from(nonce), payload)
                } else {
                    ChaCha20Poly1305::new_from_slice(&k)
                        .unwrap()
                        .encrypt(&chacha20poly1305::Nonce::from(nonce), payload)
                }
                .unwrap()
            };
            let open = |nonce: [u8; 12], msg: &[u8], aad: &[u8]| -> Vec<u8> {
                let payload = Payload { msg, aad };
                if use_aes {
                    Aes256Gcm::new_from_slice(&k)
                        .unwrap()
                        .decrypt(&aes_gcm::Nonce::from(nonce), payload)
                } else {
                    ChaCha20Poly1305::new_from_slice(&k)
                        .unwrap()
                        .decrypt(&chacha20poly1305::Nonce::from(nonce), payload)
                }
                .unwrap()
            };

            let mut ours = Aead::new(ctx, key, use_aes);
            let mut record = Vec::new();
            ours.seal_ad_append(b"first", &header, &mut record).unwrap();
            assert_eq!(open(counter(1), &record, &header), b"first");
            let record = ours.seal(b"second").unwrap();
            assert_eq!(open(counter(2), &record, b""), b"second");

            let mut peer = Aead::new(ctx, key, use_aes);
            let mut got = seal(counter(1), b"reply", &header);
            peer.open_ad_in_place(&mut got, &header).unwrap();
            assert_eq!(got, b"reply");
            assert_eq!(peer.open(&seal(counter(2), b"next", b"")).unwrap(), b"next");
        }
    }

    #[test]
    fn ctr_round_trip() {
        let key = [7u8; 32];
        let iv = [9u8; 16];
        let mut a = new_ctr(&key, &iv);
        let mut b = new_ctr(&key, &iv);
        let mut data = b"the quick brown fox jumps over the lazy dog".to_vec();
        let original = data.clone();
        a.apply_keystream(&mut data);
        assert_ne!(data, original);
        b.apply_keystream(&mut data);
        assert_eq!(data, original);

        // Two independent instances produce the same keystream, and the
        // header XOR is stable across split writes.
        let mut whole = new_ctr(&key, &iv);
        let mut first = [0u8; 5];
        whole.apply_keystream(&mut first);
        let mut split_a = new_ctr(&key, &iv);
        let mut two = [0u8; 2];
        let mut three = [0u8; 3];
        split_a.apply_keystream(&mut two);
        split_a.apply_keystream(&mut three);
        assert_eq!(&first[..2], &two);
        assert_eq!(&first[2..], &three);
    }

    #[test]
    fn x25519_low_order_peers_are_rejected() {
        let secret = PrivateKey::from_private_key(&X25519, &[7u8; 32]).unwrap();
        let peer_secret = PrivateKey::from_private_key(&X25519, &[9u8; 32]).unwrap();
        let peer = x25519_public(&peer_secret);
        assert_eq!(
            x25519_shared(&secret, &peer).unwrap(),
            x25519_shared(&peer_secret, &x25519_public(&secret)).unwrap()
        );

        // The identity and the zero point are low order: every scalar maps
        // them to an all-zero shared secret.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        for low_order in [[0u8; 32], identity] {
            assert!(
                x25519_shared(&secret, &low_order).is_err(),
                "low-order point accepted"
            );
        }
    }

    #[test]
    fn header_round_trip_and_bounds() {
        assert_eq!(decode_header(&encode_header(20)).unwrap(), 20);
        assert!(decode_header(&encode_header(16)).is_err());
        assert!(decode_header(&encode_header(16_641)).is_err());
        assert!(decode_header(&[0, 3, 3, 0, 20]).is_err());
    }

    #[test]
    fn length_round_trip() {
        for l in [0usize, 1, 17, 642, 16640, 65535] {
            assert_eq!(decode_length(&encode_length(l)), l);
        }
    }

    #[test]
    fn parse_padding_rules() {
        assert!(parse_padding("").unwrap().lens.is_empty());
        assert!(parse_padding("10-20-30").is_err());
        assert!(parse_padding("100-11-40").is_err());
        assert!(parse_padding("100-35-35").is_ok());
        assert!(parse_padding("100-111-1111.75-0-111").is_ok());
        assert!(parse_padding("100-x-1111").is_err());
        // Two huge lens endpoints must not wrap the total below the cap.
        let huge = format!("100-{m}-{m}.1-0-0.1-{m}-{m}", m = u32::MAX);
        assert!(parse_padding(&huge).is_err());
        assert!(parse_padding("100-35-999999").is_err());
        // Gaps are bounded too, otherwise the dial sleeps for ages.
        assert!(parse_padding("100-111-1111.75-0-99999999").is_err());
    }

    /// Measurement, not an assertion: thread CPU cost of the byte-context
    /// derive by context length. Run in release:
    /// `cargo test --release -p svwin-core --lib context_key_cost -- --ignored --nocapture`
    #[test]
    #[ignore = "measurement, run manually in release"]
    fn context_key_cost() {
        fn thread_cpu() -> Duration {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: clock_gettime only writes the provided timespec.
            unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
            Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
        }
        for len in [16usize, 32, 1120, 1216, 16645] {
            let ctx = vec![0xA5u8; len];
            let iters = if len > 64 { 20_000 } else { 200_000 };
            let mut acc = 0u8;
            for _ in 0..100 {
                acc ^= blake3_ctx::context_key(&ctx)[0];
            }
            let start = thread_cpu();
            for _ in 0..iters {
                acc ^= blake3_ctx::context_key(std::hint::black_box(&ctx))[0];
            }
            let elapsed = thread_cpu() - start;
            println!(
                "context_key {len:6} B: {:8.3} µs/call",
                elapsed.as_secs_f64() * 1e6 / iters as f64
            );
            std::hint::black_box(acc);
        }
    }

    #[test]
    fn create_padding_defaults_and_bounds() {
        let (len, lens, gaps) = create_padding(&Padding::default()).unwrap();
        assert_eq!(lens.len(), 2);
        assert_eq!(gaps.len(), 1);
        assert_eq!(len, lens.iter().sum::<usize>());
        assert!(len >= 100);

        let schedule = parse_padding("100-35-40.100-0-1.100-0-5").unwrap();
        let (len, lens, gaps) = create_padding(&schedule).unwrap();
        assert_eq!(lens.len(), 2);
        assert_eq!(gaps.len(), 1);
        assert!(lens[0] >= 35 && lens[0] <= 40);
        assert_eq!(len, lens.iter().sum::<usize>());
        assert!(gaps[0] <= Duration::from_millis(1));
    }
}
